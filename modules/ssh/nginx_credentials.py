"""Materialize a root-provisioned systemd credential as a private Nginx include."""
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import time


RUNTIME = Path('/run/nathaya-nginx')
SOCKETS = ('clear.sock', 'redirect.sock', 'secure.sock', 'h2.sock', 'alias.sock')


def main():
    credential = Path(os.environ['CREDENTIALS_DIRECTORY']) / 'relay'
    token = credential.read_bytes().strip()
    if not re.fullmatch(rb'[a-f0-9]{64}', token):
        raise SystemExit('Invalid Nginx relay credential')
    fd, filename = tempfile.mkstemp(prefix='.relay-', dir=RUNTIME)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(b'set $nathaya_relay_token ' + token + b';\n')
        os.replace(filename, RUNTIME / 'relay-token.conf')
    finally:
        Path(filename).unlink(missing_ok=True)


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
    if sys.argv[1:] == ['--wait-ready']:
        wait_ready()
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit('Invalid invocation')
