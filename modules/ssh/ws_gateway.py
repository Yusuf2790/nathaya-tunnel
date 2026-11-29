#!/usr/bin/env python3
"""Internal raw SSH gateway (ID1-style WebSocket handshake). Backend is a loopback SSH target.

The public WS/WSS path is adapted from ID1's ``websocket/ws.py`` but kept inside
Nathaya's modular layout: Nginx terminates HTTP, validates Host/authority, and
forwards the proxied request. This gateway reproduces ID1's outward behavior:

* it never computes RFC 6455 accept or frames,
* it answers ``101`` unconditionally for an allowed request, and
* after ``101`` it relays raw bytes straight to a loopback SSH backend.

Unlike the raw SSH socket (which reaches Nathaya's authenticated relay through
``raw_gateway.py``), the WS path skips the ``NATHAYA1`` relay handshake and trusts
the local proxy, exactly like ID1. The backend is selected ID1-style:

* ``X-Real-Host: <host>:<port>`` picks a loopback SSH/OpenVPN target, and
* with no ``X-Real-Host`` the default is ``127.0.0.1:109`` (direct SSH).

``X-Split`` carries no state here: asyncio's ``readuntil`` already reassembles a
split request head, so the header is accepted but has no routing effect.
"""
import asyncio
import grp
import ipaddress
import os
from http import HTTPStatus
from pathlib import Path
import pwd
import re
import sys

# -I does not include the script directory. This directory is owned by the installer.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import transport as tr
from raw_gateway import raw_handler, stop_raw_listener

# Byte-for-byte ID1 response. No Sec-WebSocket-Accept computation, no RFC 6455 framing.
FAKE_101 = (b'HTTP/1.1 101 Switching Protocol\r\n'
            b'Upgrade: websocket\r\n'
            b'Connection: Upgrade\r\n'
            b'Sec-WebSocket-Accept: foo\r\n'
            b'\r\n')

# ID1 defaults to its first host; Nathaya's first direct SSH listener is 109.
DEFAULT_TARGET = ('127.0.0.1', 109)


class Rejected(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def credentials():
    directory = Path(os.environ['CREDENTIALS_DIRECTORY'])
    token = (directory / 'relay').read_text(encoding='ascii').strip()
    domain = (directory / 'domain').read_text(encoding='ascii').strip()
    aliases = (directory / 'aliases').read_text(encoding='ascii').splitlines()
    if not re.fullmatch('[a-f0-9]{64}', token) or not domain:
        raise ValueError('gateway_credentials_invalid')
    return token, domain, aliases


def parse_head(head):
    lines = head.split(b'\r\n')
    if len(lines) < 2:
        raise ValueError('short request head')
    parts = lines[0].split()
    if len(parts) != 3:
        raise ValueError('bad request line')
    method = parts[0].decode('ascii')
    target = parts[1].decode('ascii')
    version = parts[2].decode('ascii')
    headers = {}
    for line in lines[1:]:
        if not line:
            break
        name, sep, value = line.partition(b':')
        if not sep or not name.strip():
            raise ValueError('bad header')
        key = name.strip().decode('ascii').lower()
        headers.setdefault(key, []).append(value.strip().decode('iso-8859-1'))
    return method, target, version, headers


def parse_host_port(spec):
    """Parse an ID1-style ``host:port`` and permit only loopback addresses."""
    if spec.startswith('['):
        host, sep, rest = spec.partition(']')
        if not sep:
            raise ValueError
        host = host[1:]
        if rest and not rest.startswith(':'):
            raise ValueError
        port = rest[1:] if rest else ''
    else:
        host, sep, port = spec.rpartition(':')
        if not sep:
            raise ValueError
    if not host or not port or not port.isdigit():
        raise ValueError
    address = ipaddress.ip_address(host)
    if not address.is_loopback:
        raise ValueError
    number = int(port)
    if not 0 < number <= 65535:
        raise ValueError
    return str(address), number


def backend_target(headers):
    values = [value for value in headers.get('x-real-host', []) if value.strip()]
    if not values:
        return DEFAULT_TARGET
    if len(values) != 1:
        raise Rejected(400, 'invalid_backend')
    try:
        return parse_host_port(values[0])
    except ValueError:
        raise Rejected(400, 'invalid_backend') from None


def request_head(head, allowed_hosts):
    try:
        method, target, version, headers = parse_head(head)
    except ValueError:
        raise Rejected(400, 'invalid_http_request') from None
    if method != 'GET' or not version.startswith('HTTP/'):
        raise Rejected(400, 'invalid_http_request')
    if target != '/':
        raise Rejected(404, 'invalid_http_request')
    hosts = headers.get('host', [])
    if len(hosts) != 1 or hosts[0].lower() not in allowed_hosts:
        raise Rejected(400, 'invalid_host')
    return headers


async def respond(client, status):
    phrase = HTTPStatus(status).phrase
    client.write(f'HTTP/1.1 {status} {phrase}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'.encode('ascii'))
    try:
        await asyncio.wait_for(client.drain(), tr.DRAIN)
    except (OSError, asyncio.TimeoutError):
        pass


def build_handler(domain, pool=None, aliases=()):
    allowed_hosts = {name + port for name in (domain, *aliases) for port in ('', ':80', ':443')}
    pool = pool if pool is not None else tr.Pool('websocket', 64)

    async def handle(reader, client):
        if not pool.enter():
            client.close()
            return
        target = None
        try:
            head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), tr.HANDSHAKE)
            headers = request_head(head, allowed_hosts)
            host, port = backend_target(headers)
            incoming, target = await tr.open_target(host, port)
            client.write(FAKE_101)
            await asyncio.wait_for(client.drain(), tr.DRAIN)
            await tr.pumps(tr.pipe(reader, target), tr.pipe(incoming, client), half_close=True)
        except Rejected as exc:
            tr.event('websocket', exc.args[0])
            await respond(client, exc.status)
        except tr.Failure as exc:
            tr.event('websocket', exc.args[0])
            await respond(client, 502)
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            tr.event('websocket', 'handshake_failed_or_disconnect')
        finally:
            try:
                await asyncio.gather(tr.close_writer(client),
                                     *([tr.close_writer(target)] if target is not None else []))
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
    ws_server = await asyncio.start_server(
        build_handler(domain, pool=websockets, aliases=aliases), '127.0.0.1', 18080)
    server = None
    try:
        server = await tr.unix_server(path, group, raw_handler(token, proxy_uid, pool=raw))
        tr.notify_ready()
        tr.event('ssh_gateway', 'startup')
        await stop.wait()
    finally:
        ws_server.close()
        await websockets.shutdown()
        if server is not None:
            await stop_raw_listener(server, raw)
            path.unlink(missing_ok=True)
        else:
            await raw.shutdown()
        await ws_server.wait_closed()
        tr.event('ssh_gateway', 'shutdown')


if __name__ == '__main__':
    asyncio.run(main())
