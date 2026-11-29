#!/usr/bin/env python3
"""Internal RFC 6455 and raw SSH gateway. The upstream is always Nathaya."""
import asyncio
import grp
import ipaddress
import os
from pathlib import Path
import pwd
import re
import secrets
import sys

from aiohttp import WSMsgType, web

# -I does not include the script directory. This directory is owned by the installer.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import transport as tr


def credentials():
    directory = Path(os.environ['CREDENTIALS_DIRECTORY'])
    token = (directory / 'relay').read_text(encoding='ascii').strip()
    domain = (directory / 'domain').read_text(encoding='ascii').strip()
    aliases = (directory / 'aliases').read_text(encoding='ascii').splitlines()
    if not re.fullmatch('[a-f0-9]{64}', token) or not domain:
        raise ValueError('gateway_credentials_invalid')
    return token, domain, aliases


def source_ip(request, token, allowed_hosts):
    hosts = request.headers.getall('Host', [])
    if len(hosts) != 1 or hosts[0].lower() not in allowed_hosts:
        tr.event('websocket', 'invalid_host')
        raise web.HTTPBadRequest()
    auth = request.headers.getall('X-Nathaya-Relay-Auth', [])
    sources = request.headers.getall('X-Nathaya-Source-IP', [])
    if (len(auth) != 1 or not auth[0].isascii() or not secrets.compare_digest(auth[0], token)
            or len(sources) != 1 or '%' in sources[0]):
        tr.event('websocket', 'untrusted_proxy')
        raise web.HTTPForbidden()
    try:
        return str(ipaddress.ip_address(sources[0]))
    except ValueError:
        tr.event('websocket', 'invalid_proxy_metadata')
        raise web.HTTPForbidden() from None


def build_app(token, domain, upstream_port=18091, pool=None, aliases=()):
    allowed_hosts = {name + port for name in (domain, *aliases) for port in ('', ':80', ':443')}
    pool = pool if pool is not None else tr.Pool('websocket', 64)

    async def relay(request):
        if not pool.enter():
            raise web.HTTPServiceUnavailable()
        target = None
        ws = web.WebSocketResponse(heartbeat=30, max_msg_size=262144, compress=False)
        try:
            source = source_ip(request, token, allowed_hosts)
            if request.raw_path != '/':
                tr.event('websocket', 'invalid_http_request')
                raise web.HTTPNotFound()
            versions = request.headers.getall('Sec-WebSocket-Version', [])
            keys = request.headers.getall('Sec-WebSocket-Key', [])
            if versions != ['13'] or len(keys) != 1 or not ws.can_prepare(request).ok:
                tr.event('websocket', 'invalid_websocket_handshake')
                raise web.HTTPBadRequest()
            try:
                reader, target = await tr.open_relay(token, source, upstream_port)
                identification = await tr.ssh_identification(reader)
            except tr.Failure as exc:
                tr.event('websocket', exc.args[0])
                raise web.HTTPBadGateway() from None
            await asyncio.wait_for(ws.prepare(request), tr.HANDSHAKE)
            await asyncio.wait_for(ws.send_bytes(identification), tr.DRAIN)

            async def upload():
                while True:
                    msg = await ws.receive(timeout=tr.IDLE)
                    if msg.type == WSMsgType.BINARY:
                        await tr.write_to(target, msg.data)
                    elif msg.type == WSMsgType.TEXT:
                        await asyncio.wait_for(ws.close(code=1003), tr.HANDSHAKE)
                        return
                    elif msg.type in (WSMsgType.CLOSED, WSMsgType.CLOSE, WSMsgType.CLOSING, WSMsgType.ERROR):
                        return

            async def download():
                while data := await asyncio.wait_for(reader.read(tr.CHUNK), tr.IDLE):
                    await asyncio.wait_for(ws.send_bytes(data), tr.DRAIN)

            await tr.pumps(upload(), download())
            return ws
        except (OSError, asyncio.TimeoutError):
            tr.event('websocket', 'upstream_timeout_or_disconnect')
            if not ws.prepared:
                raise web.HTTPBadGateway() from None
            return ws
        finally:
            try:
                if target is not None:
                    await tr.close_writer(target)
                if ws.prepared and not ws.closed:
                    try:
                        await asyncio.wait_for(ws.close(), 2)
                    except (OSError, asyncio.TimeoutError):
                        if request.transport is not None:
                            request.transport.abort()
            finally:
                pool.leave()

    app = web.Application()
    app.router.add_get('/', relay, allow_head=False)
    return app


def raw_handler(token, trusted_uid, upstream_port=18091, pool=None):
    pool = pool if pool is not None else tr.Pool('ssh_tcp_tls', 64)

    async def handle(reader, client):
        if not pool.enter():
            client.close()
            return
        target = None
        try:
            peer = await asyncio.wait_for(tr.proxy_ip(reader, client, trusted_uid), tr.HANDSHAKE)
            incoming, target = await tr.open_relay(token, peer, upstream_port)
            await tr.pumps(tr.pipe(reader, target), tr.pipe(incoming, client), half_close=True)
        except tr.Failure as exc:
            tr.event('ssh_tcp_tls', exc.args[0])
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            tr.event('ssh_tcp_tls', 'handshake_failed_or_disconnect')
        finally:
            try:
                client.close()
                if target is not None:
                    await tr.close_writer(target)
            finally:
                pool.leave()
    return handle


async def main():
    stop = tr.stop_signal()
    token, domain, aliases = credentials()
    proxy_uid = pwd.getpwnam('haproxy').pw_uid
    group = grp.getgrnam('haproxy').gr_gid
    path = Path('/run/nathaya-ws/raw.sock')
    websockets, raw = tr.Pool('websocket', 64), tr.Pool('ssh_tcp_tls', 64)
    runner = web.AppRunner(build_app(token, domain, pool=websockets, aliases=aliases), access_log=None, shutdown_timeout=5)
    await runner.setup()
    server = None
    try:
        await web.TCPSite(runner, '127.0.0.1', 18080).start()
        server = await tr.unix_server(path, group, raw_handler(token, proxy_uid, pool=raw))
        tr.notify_ready()
        tr.event('ssh_gateway', 'startup')
        await stop.wait()
    finally:
        if server is not None:
            server.close()
            await server.wait_closed()
            path.unlink(missing_ok=True)
        for site in tuple(runner.sites):
            await site.stop()
        await asyncio.gather(raw.shutdown(), websockets.shutdown())
        await runner.cleanup()
        tr.event('ssh_gateway', 'shutdown')


if __name__ == '__main__':
    asyncio.run(main())
