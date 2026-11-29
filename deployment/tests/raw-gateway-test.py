#!/usr/bin/env python3
"""Exercise the private raw transport without HAProxy, Nginx, systemd or Dropbear."""
import asyncio
import ipaddress
import os
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'modules/ssh'))
from raw_gateway import raw_handler, stop_raw_listener
from transport import Pool


TOKEN = 'b' * 64  # Synthetic credential.
SIG = b'\r\n\r\n\x00\r\nQUIT\n'
CLIENT_ID = b'SSH-2.0-fixture-client\r\n'
SERVER_ID = b'SSH-2.0-fixture-server\r\n'


def envelope(source):
    address = ipaddress.ip_address(source)
    destination = ipaddress.ip_address('::1' if address.version == 6 else '127.0.0.1')
    body = address.packed + destination.packed + struct.pack('!HH', 32000, 80)
    return struct.pack('!12sBBH', SIG, 0x21, 0x21 if address.version == 6 else 0x11, len(body)) + body


async def exercise(work):
    sources = []
    refuse = False

    async def fake_relay(reader, writer):
        try:
            prefix, credential, source = (await reader.readline()).strip().split(b' ')
            if prefix != b'NATHAYA1' or credential != TOKEN.encode():
                return
            sources.append(source.decode('ascii'))
            if refuse:
                writer.write(b'NO\n')
                await writer.drain()
                return
            writer.write(b'OK\n' + SERVER_ID)
            await writer.drain()
            # Wait for the raw client's half-close and still send a reply.
            received = await reader.read()
            writer.write(received)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    relay = await asyncio.start_server(fake_relay, '127.0.0.1', 0)
    port = relay.sockets[0].getsockname()[1]
    async with relay:
        for name, uid in (('trusted', os.geteuid()), ('untrusted', os.geteuid() + 1)):
            path = str(work / name)
            async with await asyncio.start_unix_server(raw_handler(TOKEN, uid, port), path):
                for source in ('192.0.2.10', '2001:db8::10'):
                    reader, writer = await asyncio.open_unix_connection(path)
                    try:
                        if name == 'untrusted':
                            assert await reader.read() == b''  # UID is checked before any bytes are read.
                            continue
                        metadata = envelope(source)
                        # Fragment the header, then send its tail and SSH bytes in one write.
                        writer.write(metadata[:4])
                        await writer.drain()
                        await asyncio.sleep(0.01)
                        writer.write(metadata[4:] + CLIENT_ID)
                        await writer.drain()
                        assert await reader.readline() == SERVER_ID
                        writer.write_eof()
                        assert await reader.read() == CLIENT_ID
                    finally:
                        writer.close()
                        try:
                            await writer.wait_closed()
                        except ConnectionError:
                            pass
                if name == 'trusted':
                    reader, writer = await asyncio.open_unix_connection(path)
                    writer.write(b'\x00' * 16)
                    await writer.drain()
                    assert await reader.read() == b''
                    writer.close()
                    await writer.wait_closed()
                    refuse = True
                    reader, writer = await asyncio.open_unix_connection(path)
                    writer.write(envelope('192.0.2.11'))
                    await writer.drain()
                    assert await reader.read() == b''
                    writer.close()
                    await writer.wait_closed()
        # Keep both streams live while stopping the listener. Newer asyncio
        # wait_closed() will hang if the accepted handler is not stopped first.
        refuse = False
        path = str(work / 'shutdown')
        pool = Pool('fixture_raw', 1)
        async with await asyncio.start_unix_server(raw_handler(TOKEN, os.geteuid(), port, pool=pool), path) as server:
            reader, writer = await asyncio.open_unix_connection(path)
            try:
                writer.write(envelope('192.0.2.12'))
                await writer.drain()
                assert await reader.readline() == SERVER_ID
                await asyncio.wait_for(stop_raw_listener(server, pool), 4)
                assert await reader.read() == b''
            finally:
                writer.close()
                await writer.wait_closed()
    assert sources == ['192.0.2.10', '2001:db8::10', '192.0.2.11', '192.0.2.12'], 'unexpected upstream connections or source metadata'


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        asyncio.run(asyncio.wait_for(exercise(Path(directory)), 20))
    print('OK: raw PROXY v2 IPv4/IPv6, peer UID, relay ACK, SSH unframed, and half-close (fixture).')
