#!/usr/bin/env python3
"""Local HAProxy + Nginx + aiohttp integration; ephemeral ports, synthetic relay, no systemd."""
import asyncio
import grp
import importlib.util
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile

import aiohttp
from aiohttp import web
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, ResponseReceived, StreamEnded

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('ws_gateway', REPO / 'modules/ssh/ws_gateway.py')
gateway = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gateway)
DOMAIN = 'tunnel.example.test'
ALIAS = 'alias.example.test'
SSH_SNI = 'ssh.example.test'
REASONS = frozenset(('accepted', 'redirect', 'untrusted_proxy', 'connect_disabled',
                     'authority_mismatch', 'invalid_request_uri', 'invalid_host', 'bad_alias',
                     'not_websocket', 'not_upgrade', 'invalid_path', 'redirect_upgrade_denied',
                     'no_route', 'forbidden', 'grpc_upgrade_denied', 'grpc_method', 'grpc_content_type'))


class FixtureResolver(aiohttp.abc.AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET):
        assert host == ALIAS
        return [{'hostname': host, 'host': '127.0.0.1', 'port': port,
                 'family': socket.AF_INET, 'proto': 0, 'flags': 0}]

    async def close(self):
        pass

BANNER = b'SSH-2.0-NathayaFixture\r\n'
TOKEN = 'a' * 64  # Fixture only.


async def h2_fixture(reader, writer):
    conn = H2Connection(H2Configuration(client_side=False, header_encoding='ascii'))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    incoming = {}
    try:
        while data := await reader.read(65535):
            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    incoming[event.stream_id] = [dict(event.headers)[':path'].encode(), 0]
                elif isinstance(event, DataReceived):
                    incoming[event.stream_id][1] += len(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    path, size = incoming.pop(event.stream_id)
                    conn.send_headers(event.stream_id, [(':status', '200'), ('content-type', 'application/grpc')])
                    conn.send_data(event.stream_id, path + b':' + str(size).encode())
                    conn.send_headers(event.stream_id, [('grpc-status', '0')], end_stream=True)
            writer.write(conn.data_to_send())
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def grpc_path(https, tls, path, size=0):
    tls.set_alpn_protocols(['http/1.1', 'h2'])
    reader, writer = await asyncio.open_connection('127.0.0.1', https, ssl=tls)
    try:
        assert writer.get_extra_info('ssl_object').selected_alpn_protocol() == 'h2'
        conn = H2Connection(H2Configuration(client_side=True, header_encoding='ascii'))
        conn.initiate_connection()
        conn.send_headers(1, [(':method', 'POST'), (':authority', DOMAIN), (':path', path),
                              (':scheme', 'https'), ('content-type', 'application/grpc')], end_stream=not size)
        writer.write(conn.data_to_send())
        await writer.drain()
        body = b''
        remaining = size
        while data := await asyncio.wait_for(reader.read(65535), 5):
            for event in conn.receive_data(data):
                if isinstance(event, ResponseReceived):
                    actual = dict(event.headers).get(':status')
                    assert actual == '200', f'gRPC {path}: expected HTTP 200, got {actual!r}'
                elif isinstance(event, DataReceived):
                    body += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    return body
            while remaining and (available := min(conn.local_flow_control_window(1), conn.max_outbound_frame_size, remaining)) > 0:
                remaining -= available
                conn.send_data(1, b'x' * available, end_stream=not remaining)
            writer.write(conn.data_to_send())
            await writer.drain()
        raise AssertionError(f'gRPC {path}: stream ended without a complete reply')
    except asyncio.TimeoutError:
        raise AssertionError(f'gRPC {path}: timed out waiting for HTTP/2 progress') from None
    finally:
        writer.close()
        await writer.wait_closed()


async def exercise(work, access_dir, haproxy, nginx_bin):
    strict = os.environ.get("NATHAYA_TEST_STRICT") == "1"
    expected_relay_sessions = 3 if strict else 5
    expected_direct_sessions = 7
    expected_direct2_sessions = 1
    cert, key, pem = (work / n for n in ('cert.pem', 'key.pem', 'tls.pem'))
    subprocess.run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1',
                    '-subj', '/CN=' + DOMAIN, '-addext', f'subjectAltName=DNS:{DOMAIN},DNS:{ALIAS},DNS:{SSH_SNI}',
                    '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    pem.write_bytes(cert.read_bytes() + key.read_bytes())
    relay_captures = []
    direct_captures = []
    direct2_captures = []
    xray_hits = []
    expected_relay = f'NATHAYA1 {TOKEN} 127.0.0.1\n'.encode()

    async def fake_relay(reader, writer):
        try:
            relay_captures.append(await reader.readline() == expected_relay)
            writer.write(b'OK\n' + BANNER)
            await writer.drain()
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def fake_direct(reader, writer):
        try:
            direct_captures.append(True)
            writer.write(BANNER)
            await writer.drain()
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def fake_direct2(reader, writer):
        try:
            direct2_captures.append(True)
            writer.write(BANNER)
            await writer.drain()
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    relay_upstream = await asyncio.start_server(fake_relay, '127.0.0.1', 0)
    relay_port = relay_upstream.sockets[0].getsockname()[1]
    direct_upstream = await asyncio.start_server(fake_direct, '127.0.0.1', 0)
    direct_port = direct_upstream.sockets[0].getsockname()[1]
    direct2_upstream = await asyncio.start_server(fake_direct2, '127.0.0.1', 0)
    direct2_port = direct2_upstream.sockets[0].getsockname()[1]
    raw = await asyncio.start_unix_server(gateway.raw_handler(TOKEN, os.geteuid(), relay_port),
                                          path=str(work / "raw.sock"))
    gateway.DEFAULT_TARGET = ('127.0.0.1', direct_port)
    gateway_server = await asyncio.start_server(
        gateway.build_handler(DOMAIN, aliases=[ALIAS]), '127.0.0.1', 0)
    gateway_port = gateway_server.sockets[0].getsockname()[1]
    paths = ('/vless', '/vmess', '/trojan-ws', '/ss-ws')

    async def fake_nginx(request):
        xray_hits.append(request.path)
        if (request.headers.get('X-Forwarded-For') != '127.0.0.1' or
                any(name in request.headers for name in ('X-Nathaya-Relay-Auth', 'X-Nathaya-Source-IP',
                                                         'Proxy-Authorization', 'Forwarded', 'X-Real-IP'))):
            raise web.HTTPBadRequest()
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_bytes(request.path.encode())
        await ws.close()
        return ws

    proxy_backend = web.Application()
    for path in paths:
        proxy_backend.router.add_get(path, fake_nginx)
    xray_fixture = web.AppRunner(proxy_backend)
    await xray_fixture.setup()
    await web.TCPSite(xray_fixture, '127.0.0.1', 0).start()
    grpc_backend = await asyncio.start_server(h2_fixture, '127.0.0.1', 0)
    grpc_port = grpc_backend.sockets[0].getsockname()[1]
    with socket.socket() as ws_port, socket.socket() as tls_port, socket.socket() as web_port:
        for sock in (ws_port, tls_port, web_port):
            sock.bind(('127.0.0.1', 0))
        http, https, extra_http = [sock.getsockname()[1] for sock in (ws_port, tls_port, web_port)]
    (work / 'ws').mkdir()
    (work / 'ws/relay.key').write_text(TOKEN + '\n')
    template = subprocess.check_output([
        'bash', '-ec', 'source ./install-dashboard.sh; stage=$1; ws_domain=$2; '
        'ws_aliases=("$3"); ssh_tls_sni=$6; ssh_silent_compat=$4; render_proxy "$5"',
        'fixture', str(work), DOMAIN, ALIAS, str(int(not strict)), str(pem), SSH_SNI
    ], cwd=REPO, text=True)
    renderer_spec = importlib.util.spec_from_file_location('render_stack', REPO / 'deployment/render-stack.py')
    renderer = importlib.util.module_from_spec(renderer_spec)
    renderer_spec.loader.exec_module(renderer)
    routes = [(kind, path, grpc, xray_fixture.addresses[0][1], grpc_port)
              for kind, path, grpc, _, _ in renderer.ROUTES]
    renderer.render_nginx(work, DOMAIN, (ALIAS,), socket_dir=str(work), ssh_port=gateway_port, routes=routes)
    cfg = (template.replace('    user haproxy\n    group haproxy\n', '')
           .replace('mode 600 user haproxy group haproxy', 'mode 600')
           .replace('/run/nathaya-haproxy/', str(work) + '/')
           .replace('/run/nathaya-ws/', str(work) + '/')
           .replace('/run/nathaya-nginx/', str(work) + '/')
           .replace('[::]:80 v4v6', f'127.0.0.1:{http}')
           .replace('[::]:443 v4v6', f'127.0.0.1:{https}')
           .replace('[::]:8080 v4v6', f'127.0.0.1:{extra_http}'))
    config = work / 'haproxy.cfg'
    config.write_text(cfg)
    nginx_config = work / 'nginx.conf'
    syslog_path = access_dir / 'access.sock'
    uid, gid = os.geteuid(), os.getegid()
    worker_directive = ''
    if uid == 0:
        # Make the root-started master's worker identity deterministic, without
        # running workers as root or depending on Nginx's compiled-in user.
        worker = pwd.getpwnam('nobody')
        uid, gid = worker.pw_uid, worker.pw_gid
        assert uid != 0 and gid != 0, 'fixture needs an unprivileged Nginx worker account'
        worker_directive = f'user {worker.pw_name} {grp.getgrgid(gid).gr_name};\n'
    nginx_config.write_text(worker_directive + nginx_config.read_text().replace(
        '/run/systemd/journal/dev-log', str(syslog_path)))
    access_socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        access_dir.chmod(0o700)
        access_socket.bind(str(syslog_path))
        syslog_path.chmod(0o600)
        if os.geteuid() == 0:
            # Python already holds the receiving FD. Give the worker access to
            # only this socket and its private directory, not to the test tree.
            os.chown(syslog_path, uid, gid)
            os.chown(access_dir, uid, gid)
        access_socket.setblocking(False)
    except OSError as error:
        access_socket.close()
        raise AssertionError(f'Nginx fixture syslog setup failed: {error.strerror}; worker uid={uid} gid={gid}') from None
    records = []
    access_ready = asyncio.Event()

    async def read_access():
        while True:
            datagram = await asyncio.get_running_loop().sock_recv(access_socket, 4096)
            records.append(datagram)
            if all(any(code in line for line in records)
                   for code in (b'"status":"308"', b'"status":"400"', b'"status":"101"')):
                access_ready.set()

    access_task = asyncio.create_task(read_access())
    process = nginx_process = None
    proxy_log = work / 'haproxy.log'
    nginx_errors = work / 'nginx.stderr'
    try:
        subprocess.run([nginx_bin, '-t', '-p', str(work) + '/', '-c', str(work / 'nginx.conf')], check=True)
        with nginx_errors.open('wb') as errors:
            nginx_process = subprocess.Popen([nginx_bin, '-p', str(work) + '/', '-c', str(nginx_config),
                                              '-g', 'daemon off;'], stderr=errors)
        for _ in range(50):
            if all((work / name).is_socket() for name in renderer.NGINX_INGRESS):
                break
            await asyncio.sleep(0.1)
        else:
            raise AssertionError('Nginx sockets missing')
        subprocess.run([haproxy, '-c', '-f', str(config)], check=True)
        with proxy_log.open('wb') as log:
            process = subprocess.Popen([haproxy, '-db', '-f', str(config)], stdout=log)
        for _ in range(50):
            try:
                health, candidate = await asyncio.open_connection('127.0.0.1', http)
                candidate.write(f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\n\r\n'.encode())
                await candidate.drain()
                assert (await asyncio.wait_for(health.readline(), 3)).startswith(b'HTTP/1.1 308 ')
                candidate.close()
                await candidate.wait_closed()
                break
            except ConnectionRefusedError:
                await asyncio.sleep(0.1)
        else:
            raise AssertionError('HAProxy did not listen')
        async def ssh_exchange(port, sni=None, client_first=False):
            options = {}
            if sni:
                options = {'ssl': ssl.create_default_context(cafile=str(cert)), 'server_hostname': sni}
            reader, writer = await asyncio.open_connection('127.0.0.1', port, **options)
            try:
                if client_first:
                    # Two writes exercise inspection of a partial SSH prefix.
                    writer.write(b'SS'); await writer.drain(); await asyncio.sleep(0.1)
                    writer.write(b'H-2.0-test\r\n'); await writer.drain()
                assert await asyncio.wait_for(reader.readline(), 7) == BANNER
                if not client_first:
                    writer.write(b'fixture packet'); await writer.drain()
                expected_data = b'SSH-2.0-test\r\n' if client_first else b'fixture packet'
                assert await asyncio.wait_for(reader.readexactly(len(expected_data)), 3) == expected_data
            finally:
                writer.close()
                await writer.wait_closed()

        if strict:
            reader, writer = await asyncio.open_connection('127.0.0.1', http)
            try:
                assert await asyncio.wait_for(reader.read(1), 7) == b''
            finally:
                writer.close()
                await writer.wait_closed()
        else:
            await ssh_exchange(http)
            await ssh_exchange(https, DOMAIN)
        await ssh_exchange(http, client_first=True)
        await ssh_exchange(https, DOMAIN, client_first=True)
        await ssh_exchange(https, SSH_SNI)  # Dedicated TLS SNI works for server-first SSH.
        # Both HTTPS clients use the same domain as SSH. An idle HTTP/1.1
        # client with ALPN should still reach the web even after inspection ends.
        for alpn in ([], ['http/1.1']):
            web_tls = ssl.create_default_context(cafile=str(cert))
            web_tls.set_alpn_protocols(alpn)
            web_reader, web_writer = await asyncio.open_connection(
                '127.0.0.1', https, ssl=web_tls, server_hostname=DOMAIN)
            try:
                if alpn:
                    assert web_writer.get_extra_info('ssl_object').selected_alpn_protocol() == 'http/1.1'
                    await asyncio.sleep(5.2)
                web_writer.write(f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\n\r\n'.encode())
                await web_writer.drain()
                assert (await asyncio.wait_for(web_reader.readline(), 3)).startswith(b'HTTP/1.1 404 ')
            finally:
                web_writer.close()
                await web_writer.wait_closed()
        slow_reader, slow_writer = await asyncio.open_connection('127.0.0.1', http)
        try:
            await asyncio.sleep(1)
            slow_writer.write(b'GE')
            await slow_writer.drain()
            await asyncio.sleep(1)
            slow_writer.write(b'T /slow HTTP/1.1\r\n')
            await slow_writer.drain()
            # The method was already classified, so headers may arrive after the mux deadline.
            await asyncio.sleep(4)
            slow_writer.write(f'Host: {DOMAIN}\r\nConnection: close\r\n\r\n'.encode())
            await slow_writer.drain()
            assert (await asyncio.wait_for(slow_reader.readline(), 3)).startswith(b'HTTP/1.1 308 ')
        finally:
            slow_writer.close()
            await slow_writer.wait_closed()
        partial_reader, partial_writer = await asyncio.open_connection('127.0.0.1', http)
        try:
            partial_writer.write(b'GE'); await partial_writer.drain()
            assert await asyncio.wait_for(partial_reader.read(1), 7) == b''
        finally:
            partial_writer.close()
            await partial_writer.wait_closed()
        async def request_head(scenario, port, payload, expected_status, *, tls_context=None, check_raw=False):
            reader, writer = await asyncio.open_connection(
                '127.0.0.1', port, ssl=tls_context, server_hostname=DOMAIN if tls_context else None,
            )
            try:
                writer.write(payload.encode('ascii'))
                await writer.drain()
                try:
                    head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                    raise AssertionError(f'{scenario}: expected HTTP {expected_status!r}, no complete response') from None
                status_line = head.split(b'\r\n', 1)[0].split(None, 2)
                # Never include raw response headers or payload in a failure message.
                actual = status_line[1] if len(status_line) >= 2 and status_line[1].isdigit() else b'unknown'
                assert actual in expected_status, f'{scenario}: expected HTTP {expected_status!r}, got {actual!r}'
                if check_raw:
                    try:
                        banner = await asyncio.wait_for(reader.readexactly(len(BANNER)), 3)
                    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                        raise AssertionError(f'{scenario}: HTTP 101 but no complete SSH identification') from None
                    assert banner == BANNER, f'{scenario}: incorrect raw SSH identification'
                return head
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionError:
                    pass  # A rejected request may close before the TLS shutdown completes.

        # A permitted forward proxy's request format, without using any external proxy.
        head = await request_head('absolute-form redirect', http,
                                  f'GET http://{DOMAIN}/ordinary?x=1 HTTP/1.1\r\nhOsT: {DOMAIN}\r\n'
                                  'Proxy-Connection: keep-alive\r\nConnection: close\r\n\r\n', (b'308',))
        assert f'location: https://{DOMAIN}/ordinary?x=1\r\n'.encode() in head.lower(), 'absolute-form redirect changed path/query'
        for target_host, host_header in ((DOMAIN + ':80', DOMAIN), (DOMAIN, DOMAIN + ':80')):
            await request_head(f'absolute-form default port ({target_host}, {host_header})', http,
                               f'GET http://{target_host}/ HTTP/1.1\r\nHost: {host_header}\r\n\r\n', (b'308',))

        before_rejected = (len(relay_captures), len(direct_captures), len(direct2_captures), len(xray_hits))
        # Nginx is the only public HTTP parser; unlike the old HAProxy HTTP
        # frontend it rejects even equivalent duplicate Host field lines.
        for name, second_host in (('identical Host', DOMAIN), ('case-equivalent Host', DOMAIN.upper())):
            await request_head(name, extra_http,
                               f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nHost: {second_host}\r\n\r\n', (b'400',))
        for name, payload, expected_status in (
            ('CONNECT disabled', f'CONNECT {DOMAIN}:109 HTTP/1.1\r\nHost: {DOMAIN}:109\r\n\r\n', (b'400', b'403', b'405')),
            ('foreign absolute authority', f'GET http://foreign.example.test/ HTTP/1.1\r\nHost: {DOMAIN}\r\n\r\n', (b'400',)),
            ('invalid HTTP version', f'GET / HTTP/not-a-version\r\nHost: {DOMAIN}\r\n\r\n', (b'400',)),
            ('invalid Content-Length', f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nContent-Length: invalid\r\n\r\n', (b'400',)),
            ('conflicting Content-Length', f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n', (b'400',)),
            ('conflicting Host', f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nHost: {ALIAS}\r\n\r\n', (b'400',)),
        ):
            await request_head(name, extra_http, payload, expected_status)

        ws_headers = ('uPgRaDe: WebSocket\r\nCoNnEcTiOn: keep-alive, UpGrAdE\r\n'
                      'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n')
        probe_tls = ssl.create_default_context(cafile=str(cert))
        # Probe otherwise routable TLS upgrades, not just the redirect-only listener.
        for protocol, path in (('SSH', '/'), ('Xray', '/vless')):
            await request_head(f'{protocol} WSS with conflicting Host', https,
                               f'GET {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nHost: {ALIAS}\r\n' + ws_headers + '\r\n',
                               (b'400',), tls_context=probe_tls)
            await request_head(f'{protocol} WSS with foreign absolute authority', https,
                               f'GET https://foreign.example.test{path} HTTP/1.1\r\nHost: {DOMAIN}\r\n' + ws_headers + '\r\n',
                               (b'400',), tls_context=probe_tls)
        # Select HTTP by standard TLS ALPN so these probes reach Nginx,
        # even if the TCP mux does not recognize an extension method.
        probe_tls.set_alpn_protocols(['http/1.1'])
        for method in ('GET-RAY', 'POST'):
            await request_head(f'{method} is not a WebSocket handshake', https,
                               f'{method} / HTTP/1.1\r\nHost: {DOMAIN}\r\n' + ws_headers + '\r\n',
                               (b'400',), tls_context=probe_tls)
        await request_head('private fields excluded from access log', http,
                           f'GET /fixture-path-sentinel?fixture-query-sentinel HTTP/1.1\r\nHost: {DOMAIN}\r\n'
                           'Authorization: Basic fixture-auth-sentinel\r\n'
                           'Cookie: trial=fixture-cookie-sentinel\r\nConnection: close\r\n\r\n', (b'308',))
        assert (len(relay_captures), len(direct_captures), len(direct2_captures), len(xray_hits)) == before_rejected, 'local redirects or rejected HTTP reached an upstream'

        # Standard WS with case-insensitive header names/token, comma-separated
        # Connection options, and an absolute target normalized before Nginx.
        await request_head('absolute-form WS upgrade', http,
                           f'GET http://{DOMAIN}/ HTTP/1.1\r\nhOsT: {DOMAIN}\r\n' + ws_headers +
                           'Proxy-Authorization: Basic fixture-proxy-log-sentinel\r\n\r\n', (b'101',), check_raw=True)
        # Regression: the legacy ID1 payload advertises Connection: Keep-Alive
        # (no "upgrade" token) alongside Upgrade: websocket. Nginx must accept it
        # exactly like ID1's HAProxy path_rules did, while still requiring the
        # Upgrade header and a loopback-only backend.
        for name, port, context in (('legacy Keep-Alive payload', http, None),
                                    ('legacy Keep-Alive payload (WSS)', https, probe_tls)):
            await request_head(name, port,
                               f'GET / HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: Keep-Alive\r\n'
                               'User-Agent: nathaya-fixture\r\nUpgrade: websocket\r\n\r\n',
                               (b'101',), tls_context=context, check_raw=True)
        tls = ssl.create_default_context(cafile=str(cert))
        # Connect using loopback fixture address; chain verification stays enabled.
        tls.check_hostname = False
        headers = {'Host': DOMAIN, 'X-Forwarded-For': '198.51.100.9', 'X-Real-IP': '198.51.100.9',
                   'X-Nathaya-Source-IP': '198.51.100.9', 'X-Nathaya-Relay-Auth': 'client-value'}

        async def raw_ws(port, host, tls_context=None, extra_headers=''):
            reader, writer = await asyncio.open_connection(
                '127.0.0.1', port, ssl=tls_context, server_hostname=host if tls_context else None)
            try:
                writer.write((f'GET / HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\n'
                              'Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n'
                              'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' + extra_headers + '\r\n').encode('ascii'))
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
                status = head.split(b'\r\n', 1)[0].split(None, 2)[1]
                assert status == b'101', f'SSH WS {host}:{port}: expected HTTP 101, got {status!r}'
                return reader, writer
            except BaseException:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionError:
                    pass
                raise

        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8),
                                         connector=aiohttp.TCPConnector(resolver=FixtureResolver())) as client:
            async with client.get(f'http://127.0.0.1:{http}/ordinary', headers=headers, allow_redirects=False) as r:
                assert r.status == 308 and r.headers['Location'] == 'https://' + DOMAIN + '/ordinary'
            async with client.get(f'http://127.0.0.1:{extra_http}/', headers=headers, allow_redirects=False) as r:
                assert r.status == 308
            for path in paths:
                async with client.ws_connect(f'wss://127.0.0.1:{https}{path}', headers=headers, ssl=tls) as routed:
                    assert await routed.receive_bytes(timeout=3) == path.encode()
            for secure in (False, True):
                reader, writer = await raw_ws(https if secure else http, DOMAIN, tls if secure else None)
                try:
                    assert await asyncio.wait_for(reader.readexactly(len(BANNER)), 3) == BANNER
                    writer.write(b'fixture SSH bytes')
                    await writer.drain()
                    assert await asyncio.wait_for(reader.readexactly(len(b'fixture SSH bytes')), 3) == b'fixture SSH bytes'
                finally:
                    writer.close()
                    await writer.wait_closed()
            alias_tls = ssl.create_default_context(cafile=str(cert))
            for secure in (False, True):
                reader, writer = await raw_ws(https if secure else http, ALIAS, alias_tls if secure else None)
                try:
                    assert await asyncio.wait_for(reader.readexactly(len(BANNER)), 3) == BANNER
                finally:
                    writer.close()
                    await writer.wait_closed()
            # X-Real-Host selects a different loopback backend (ID1 routing).
            reader, writer = await raw_ws(http, DOMAIN, extra_headers=f'X-Real-Host: 127.0.0.1:{direct2_port}\r\n')
            try:
                assert await asyncio.wait_for(reader.readexactly(len(BANNER)), 3) == BANNER
                writer.write(b'routed SSH bytes')
                await writer.drain()
                assert await asyncio.wait_for(reader.readexactly(len(b'routed SSH bytes')), 3) == b'routed SSH bytes'
            finally:
                writer.close()
                await writer.wait_closed()
            async with client.get(f'http://127.0.0.1:{http}/', headers={'Host': ALIAS}, allow_redirects=False) as r:
                assert r.status == 400
            assert len(relay_captures) == expected_relay_sessions, (
                f'expected {expected_relay_sessions} relay sessions, got {len(relay_captures)}')
            assert all(relay_captures), 'SSH relay metadata mismatch'
            assert len(direct_captures) == expected_direct_sessions, (
                f'expected {expected_direct_sessions} direct SSH sessions, got {len(direct_captures)}')
            assert len(direct2_captures) == expected_direct2_sessions, (
                f'expected {expected_direct2_sessions} X-Real-Host sessions, got {len(direct2_captures)}')
            assert xray_hits == list(paths), 'unexpected Xray WebSocket routes'
            rejected = [(f'wss://{ALIAS}:{https}/vless', {'Host': DOMAIN}, 400),
                        (f'wss://127.0.0.1:{https}/vless', {'Host': ALIAS}, 400),
                        (f'ws://127.0.0.1:{http}/', {'Host': ALIAS + ':8080'}, 400),
                        (f'ws://127.0.0.1:{http}/wrong', headers, 404),
                        (f'ws://127.0.0.1:{http}/?x=y', headers, 404),
                        (f'ws://127.0.0.1:{http}/ssh', headers, 404),  # Obsolete SSH path.
                        (f'ws://127.0.0.1:{extra_http}/', headers, 404),
                        (f'wss://127.0.0.1:{https}/', {'Host': 'other.example.test'}, 400),
                        (f'ws://127.0.0.1:{gateway_port}/', {'Host': 'other.example.test'}, 400),
                        (f'ws://127.0.0.1:{gateway_port}/', {**headers, 'X-Real-Host': 'example.com:109'}, 400)]
            for case, (url, request_headers, status) in enumerate(rejected, 1):
                try:
                    ws = await client.ws_connect(url, headers=request_headers, ssl=tls)
                except aiohttp.WSServerHandshakeError as error:
                    actual = error.status
                    if actual != status:
                        raise AssertionError(f'WS rejection case {case}: expected HTTP {status}, got {actual}') from None
                else:
                    await ws.close()
                    raise AssertionError(f'WS rejection case {case}: expected HTTP {status}, got 101')
            assert len(relay_captures) == expected_relay_sessions, 'rejected WebSocket reached the SSH relay'
            assert len(direct_captures) == expected_direct_sessions, 'rejected WebSocket reached the direct SSH backend'
            assert len(direct2_captures) == expected_direct2_sessions, 'rejected WebSocket reached the X-Real-Host backend'
            assert xray_hits == list(paths), 'rejected WebSocket reached Xray'
        for name in ('vless-grpc', 'vmess-grpc', 'trojan-grpc', 'ss-grpc'):
            path = '/' + name + '/Tun'
            size = 1024 * 1024 + 32 if name == 'vless-grpc' else 0
            assert await grpc_path(https, tls, path, size) == f'{path}:{size}'.encode(), f'gRPC {path}: incorrect upstream reply'
        try:
            await asyncio.wait_for(access_ready.wait(), 4)
        except asyncio.TimeoutError:
            permission_denied = any(b'Permission denied' in line and b'while logging to syslog' in line
                                    for line in nginx_errors.read_bytes().splitlines())
            socket_stat, dir_stat = syslog_path.stat(), access_dir.stat()
            missing = [code for code in ('308', '400', '101')
                       if not any(f'"status":"{code}"'.encode() in line for line in records)]
            detail = 'Permission denied while logging to syslog' if permission_denied else 'missing access datagrams'
            raise AssertionError(
                f'Nginx fixture syslog: {detail}; worker uid={uid} gid={gid}; '
                f'directory uid={dir_stat.st_uid} gid={dir_stat.st_gid} mode={stat.S_IMODE(dir_stat.st_mode):04o}; '
                f'socket uid={socket_stat.st_uid} gid={socket_stat.st_gid} mode={stat.S_IMODE(socket_stat.st_mode):04o}; '
                f'missing HTTP statuses: {", ".join(missing)}'
            ) from None
        for line in records:
            prefix, separator, body = line.partition(b'{')
            assert separator and b'nathaya_nginx_access:' in prefix, 'wrong Nginx log format'
            try:
                record = json.loads(separator + body)
            except ValueError:
                raise AssertionError('invalid Nginx access JSON') from None
            assert set(record) == {'method', 'version', 'status', 'upstream_status', 'reason', 'duration_s'}, (
                'unexpected fields in Nginx access log')
            assert len(record['status']) == 3 and record['status'].isdigit(), 'invalid access status'
            assert record['method'] == '' or record['method'].isupper(), 'invalid access method'
            assert record['version'] == '' or record['version'].startswith('HTTP/'), 'invalid access version'
            assert record['upstream_status'] == '' or all(
                part.isdigit() and len(part) == 3 for part in record['upstream_status'].split(',')), 'invalid upstream status'
            assert record['reason'] == '' or record['reason'] in REASONS, 'invalid rejection reason'
            assert float(record['duration_s']) >= 0, 'invalid access duration'
            assert not any(s in line for s in (b'fixture-path-sentinel', b'fixture-query-sentinel',
                                               b'fixture-auth-sentinel', b'fixture-cookie-sentinel',
                                               b'fixture-proxy-log-sentinel', TOKEN.encode())), 'private field in access log'
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        raw.close()
        await raw.wait_closed()
        grpc_backend.close()
        await grpc_backend.wait_closed()
        if nginx_process is not None:
            nginx_process.terminate()
            try:
                nginx_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                nginx_process.kill()
                nginx_process.wait()
        access_task.cancel()
        await asyncio.gather(access_task, return_exceptions=True)
        access_socket.close()
        await xray_fixture.cleanup()
        gateway_server.close()
        await gateway_server.wait_closed()
        relay_upstream.close()
        await relay_upstream.wait_closed()
        direct_upstream.close()
        await direct_upstream.wait_closed()
        direct2_upstream.close()
        await direct2_upstream.wait_closed()

    logs = proxy_log.read_text(errors='replace')
    assert 'nathaya_tcp80' in logs and 'nathaya_http8080' in logs, 'missing TCP ingress logs'
    assert 'fixture-proxy-log-sentinel' not in logs
    assert TOKEN not in logs
    assert '/ordinary?x=1' not in logs


if __name__ == '__main__':
    haproxy = shutil.which('haproxy') or '/usr/sbin/haproxy'
    if not os.access(haproxy, os.X_OK):
        raise SystemExit('HAProxy diperlukan untuk uji integrasi lokal.')
    nginx = shutil.which('nginx') or '/usr/sbin/nginx'
    if not os.access(nginx, os.X_OK):
        raise SystemExit('Nginx diperlukan untuk uji integrasi lokal.')
    # Even under root with a private TMPDIR, the unprivileged worker must be
    # able to traverse the parent of its separate mode-0700 log directory.
    log_parent = '/tmp' if os.geteuid() == 0 else None
    with tempfile.TemporaryDirectory() as directory:
        with tempfile.TemporaryDirectory(prefix='nathaya-log-', dir=log_parent) as log_directory:
            asyncio.run(asyncio.wait_for(exercise(Path(directory), Path(log_directory), haproxy, nginx), 75))
    print('OK: banner raw/TLS, bytes fixture, WS/WSS, routing X-Real-Host, dan HTTP lambat.')
