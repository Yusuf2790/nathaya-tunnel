"""Bounded transport plumbing. Upstreams are Nathaya's loopback relay or a direct SSH backend."""
import asyncio
from collections import deque
import ipaddress
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import sys
import time

HANDSHAKE = 5
IDLE = 900
DRAIN = 15
CHUNK = 32768
_events = deque()
_dropped = 0


def event(transport, reason):
    # Only callers' fixed event names, never payloads, exception text, credentials or peer IPs.
    global _dropped
    now = time.monotonic()
    while _events and now - _events[0] >= 10:
        _events.popleft()
    if len(_events) >= 20 and reason not in ('startup', 'shutdown'):
        _dropped += 1
        return
    _events.append(now)
    print(f'transport={transport} event={reason} suppressed={_dropped}', file=sys.stderr, flush=True)
    _dropped = 0


class Failure(Exception):
    pass


async def proxy_ip(reader, writer, trusted_uid):
    sock = writer.get_extra_info('socket')
    if sock is None or sock.family != socket.AF_UNIX:
        raise Failure('untrusted_proxy')
    _, uid, _ = struct.unpack('iII', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != trusted_uid:
        raise Failure('untrusted_proxy')
    magic, version, family, size = struct.unpack('!12sBBH', await reader.readexactly(16))
    length = {0x11: 4, 0x21: 16}.get(family)
    if magic != b'\r\n\r\n\x00\r\nQUIT\n' or version != 0x21 or length is None or not 2 * length + 4 <= size <= 512:
        raise Failure('invalid_proxy_metadata')
    data = await reader.readexactly(size)
    return str(ipaddress.ip_address(data[:length]))


async def close_writer(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 2)
    except (OSError, asyncio.TimeoutError):
        writer.transport.abort()


async def write_to(writer, data):
    writer.write(data)
    await asyncio.wait_for(writer.drain(), DRAIN)


async def open_target(host, port):
    try:
        return await asyncio.wait_for(asyncio.open_connection(host, port), HANDSHAKE)
    except OSError:
        raise Failure('backend_unavailable') from None
    except asyncio.TimeoutError:
        raise Failure('upstream_timeout') from None


async def open_relay(token, peer, port):
    reader, writer = await open_target('127.0.0.1', port)
    try:
        if isinstance(token, bytes):
            token = token.decode('ascii')
        writer.write(f'NATHAYA1 {token} {peer}\n'.encode('ascii'))
        await asyncio.wait_for(writer.drain(), HANDSHAKE)
        if await asyncio.wait_for(reader.readexactly(3), HANDSHAKE) != b'OK\n':
            raise Failure('relay_authentication_failed')
        return reader, writer
    except asyncio.IncompleteReadError:
        await close_writer(writer)
        raise Failure('relay_authentication_failed') from None
    except asyncio.TimeoutError:
        await close_writer(writer)
        raise Failure('upstream_timeout') from None
    except BaseException:
        writer.transport.abort()
        raise


async def ssh_identification(reader):
    """Dropbear sends its identification first; relay OK by itself only authenticates metadata."""
    async def line():
        banner = bytearray()
        while len(banner) < 255:
            banner.extend(await reader.readexactly(1))
            if banner[-1] == 10:
                if banner.startswith(b'SSH-2.0-') and banner.endswith(b'\r\n'):
                    return bytes(banner)
                break
        raise Failure('backend_unavailable')

    try:
        return await asyncio.wait_for(line(), HANDSHAKE)
    except asyncio.TimeoutError:
        raise Failure('upstream_timeout') from None
    except (asyncio.IncompleteReadError, OSError):
        raise Failure('backend_unavailable') from None


async def pumps(first, second, half_close=False):
    tasks = [asyncio.create_task(first), asyncio.create_task(second)]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        if half_close and pending:
            await asyncio.wait_for(asyncio.gather(*pending), DRAIN)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def pipe(source, target):
    while data := await asyncio.wait_for(source.read(CHUNK), IDLE):
        await write_to(target, data)
    if target.can_write_eof():
        target.write_eof()


class Pool:
    def __init__(self, name, limit):
        self.name, self.limit = name, limit
        self.active = set()
        self.closing = False

    def enter(self):
        if self.closing:
            return False
        if len(self.active) >= self.limit:
            event(self.name, 'resource_limit_reached')
            return False
        self.active.add(asyncio.current_task())
        event(self.name, 'accepted')
        return True

    def leave(self):
        self.active.discard(asyncio.current_task())
        event(self.name, 'closed')

    async def shutdown(self):
        self.closing = True
        tasks = tuple(self.active)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


def stop_signal():
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    loop.add_signal_handler(signal.SIGINT, stop.set)
    return stop


def notify_ready():
    if address := os.environ.get('NOTIFY_SOCKET'):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifier:
            notifier.connect('\0' + address[1:] if address.startswith('@') else address)
            notifier.sendall(b'READY=1')


async def unix_server(path, group, handler, limit=8192):
    path = Path(path)
    os.chown(path.parent, -1, group)
    try:
        info = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise Failure('unsafe_socket')
        path.unlink()
    server = await asyncio.start_unix_server(handler, path=str(path), limit=limit)
    try:
        os.chown(path, -1, group)
        path.chmod(0o660)
    except OSError:
        server.close()
        await server.wait_closed()
        raise
    return server
