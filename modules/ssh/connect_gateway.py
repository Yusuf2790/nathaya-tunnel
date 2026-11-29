#!/usr/bin/env python3
"""Authenticated HTTP CONNECT forwarded by HAProxy over a private Unix socket."""
import asyncio
import base64
import binascii
import grp
import os
from pathlib import Path
import pwd
import re
import secrets
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import transport as tr

STATUS = {200: b'Connection Established', 400: b'Bad Request', 403: b'Forbidden',
          407: b'Proxy Authentication Required', 502: b'Bad Gateway'}


def request_status(raw, authority, password):
    request, *lines = raw[:-4].split(b'\r\n')
    parts = request.split(b' ')
    if len(parts) != 3 or parts[2] not in (b'HTTP/1.0', b'HTTP/1.1'):
        return 400
    if parts[0] != b'CONNECT' or parts[1].lower() != authority:
        return 403
    headers = {}
    for line in lines:
        key, separator, value = line.partition(b':')
        key = key.lower()
        if (not separator or not re.fullmatch(rb'[a-z0-9-]+', key) or key in headers
                or b'\x00' in value or b'\r' in value or b'\n' in value):
            return 400
        headers[key] = value.strip()
    if (b'transfer-encoding' in headers or headers.get(b'content-length', b'0') != b'0'
            or headers.get(b'host', authority).lower() != authority):
        return 400
    scheme, _, encoded = headers.get(b'proxy-authorization', b'').partition(b' ')
    if scheme.lower() != b'basic':
        return 407
    try:
        credential = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return 407
    return 200 if secrets.compare_digest(credential, b'nathaya:' + password) else 407


STATUS = {200: b'Connection Established', 400: b'Bad Request', 403: b'Forbidden',
          407: b'Proxy Authentication Required', 502: b'Bad Gateway', 503: b'Service Unavailable'}


def handler(authority, password, relay_key, trusted_uid, upstream_port=18091, pool=None):
    pool = pool if pool is not None else tr.Pool('connect', 32)

    async def connect(reader, client):
        async def respond(code):
            headers = b'HTTP/1.1 %d %s\r\n' % (code, STATUS[code])
            if code == 407:
                headers += b'Proxy-Authenticate: Basic realm="Nathaya"\r\n'
            if code != 200:
                headers += b'Connection: close\r\nContent-Length: 0\r\n'
            await tr.write_to(client, headers + b'\r\n')

        if not pool.enter():
            client.close()
            return
        upstream = None
        try:
            peer = await asyncio.wait_for(tr.proxy_ip(reader, client, trusted_uid), tr.HANDSHAKE)
            try:
                raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 8)
            except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
                tr.event('connect', 'invalid_http_request')
                await respond(400)
                return
            status = request_status(raw, authority, password)
            if status != 200:
                tr.event('connect', {400: 'invalid_http_request', 403: 'invalid_authority',
                                     407: 'proxy_authentication_failed'}[status])
                await respond(status)
                return
            try:
                incoming, upstream = await tr.open_relay(relay_key, peer, upstream_port)
                identification = await tr.ssh_identification(incoming)
            except tr.Failure as exc:
                tr.event('connect', exc.args[0])
                await respond(502)
                return
            await respond(200)
            await tr.write_to(client, identification)
            await tr.pumps(tr.pipe(reader, upstream), tr.pipe(incoming, client), half_close=True)
        except tr.Failure as exc:
            tr.event('connect', exc.args[0])
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            tr.event('connect', 'handshake_failed_or_disconnect')
        finally:
            try:
                client.close()
                if upstream is not None:
                    await tr.close_writer(upstream)
            finally:
                pool.leave()
    return connect


async def main():
    stop = tr.stop_signal()
    directory = Path(os.environ['CREDENTIALS_DIRECTORY'])
    relay_key = (directory / 'relay').read_text(encoding='ascii').strip()
    password = (directory / 'proxy_auth').read_bytes().strip()
    authority = (directory / 'domain').read_bytes().strip().lower() + b':109'
    if not re.fullmatch('[a-f0-9]{64}', relay_key) or not re.fullmatch(rb'[a-f0-9]{48,128}', password):
        raise ValueError('invalid_connect_credentials')
    proxy_uid = pwd.getpwnam('haproxy').pw_uid
    group = grp.getgrnam('haproxy').gr_gid
    path = Path('/run/nathaya-connect/proxy.sock')
    pool = tr.Pool('connect', 32)
    server = await tr.unix_server(path, group, handler(authority, password, relay_key, proxy_uid, pool=pool))
    try:
        tr.notify_ready()
        tr.event('connect', 'startup')
        await stop.wait()
    finally:
        server.close()
        await server.wait_closed()
        path.unlink(missing_ok=True)
        await pool.shutdown()
        tr.event('connect', 'shutdown')


if __name__ == '__main__':
    asyncio.run(main())
