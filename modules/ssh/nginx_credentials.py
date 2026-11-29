"""Wait for Nginx's private Unix listeners to come up.

The relay token is no longer surfaced to Nginx: the WS gateway skips the
``NATHAYA1`` relay handshake and trusts the local proxy, so Nginx has no
credential to materialize. This module only remains to give the service an
ordered readiness probe.
"""
import socket
from pathlib import Path
import sys
import time


RUNTIME = Path('/run/nathaya-nginx')
SOCKETS = ('clear.sock', 'redirect.sock', 'secure.sock', 'h2.sock', 'alias.sock')


def wait_ready():
    deadline = time.monotonic() + 10
    for name in SOCKETS:
        while time.monotonic() < deadline:
            try:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(0.2)
                    probe.connect(str(RUNTIME / name))
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise SystemExit(f'Nginx private listener not ready: {name}')


if __name__ == '__main__':
    if sys.argv[1:] != ['--wait-ready']:
        raise SystemExit('Invalid invocation')
    wait_ready()
