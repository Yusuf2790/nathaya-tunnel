"""Private raw SSH transport: trusted PROXY v2, authenticated relay, unframed bytes."""
import asyncio

import transport as tr


async def stop_raw_listener(server, pool):
    # On newer asyncio, wait_closed may wait for accepted connections too.
    server.close()
    await pool.shutdown()
    await server.wait_closed()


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
                await asyncio.gather(tr.close_writer(client), *([tr.close_writer(target)] if target is not None else []))
            finally:
                pool.leave()
    return handle


