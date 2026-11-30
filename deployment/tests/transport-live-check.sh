#!/usr/bin/env bash
# Non-destructive smoke test for an already installed, authorized systemd test VPS.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
[[ $(id -u) == 0 ]] || { printf 'Jalankan sebagai root di VPS uji.\n' >&2; exit 2; }
domain=$(cat /etc/nathaya-tunnel/managed-ws/domain)
for svc in nathaya-{dropbear,ws,nginx,haproxy,xray,openvpn-tcp,openvpn-udp}.service; do
    systemctl is-active --quiet "$svc" || { printf 'Inactive: %s\n' "$svc" >&2; exit 1; }
done
for sock in /run/nathaya-nginx/{clear,redirect,secure,h2,alias}.sock /run/nathaya-ws/raw.sock; do
    [[ -S "$sock" && ! -L "$sock" ]]
done
[[ $(stat -c '%a:%G' /run/nathaya-nginx) == 750:haproxy ]]
ss -Hltn | awk '$4 ~ /:(1010|1013)$/ { print "Unexpected old TCP listener: " $4; bad=1 }
    $4 ~ /:8443$/ { print "Retired listener is still open: " $4; bad=1 }
    $4 ~ /:(18080|18091|1000[1-8])$/ && $4 !~ /^(127\.0\.0\.1|\[::1\]):/ { print "Unexpected public listener: " $4; bad=1 }
    END { exit bad }'
/usr/sbin/haproxy -c -f /etc/nathaya-tunnel/managed-ws/haproxy.cfg
# nginx -t tests the same configuration with isolated paths so live sockets are never touched.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
sed "s|/run/nathaya-nginx/|$tmp/|g" /etc/nathaya-tunnel/managed-stack/nginx.conf > "$tmp/nginx.conf"
/usr/sbin/nginx -t -p "$tmp/" -c "$tmp/nginx.conf"
python3 -IB - "$domain" <<'PY'
import socket, ssl, sys
from pathlib import Path
host = sys.argv[1]
context = ssl.create_default_context()
context.load_verify_locations(cafile='/etc/nathaya-tunnel/managed-ws/tls.pem')

def direct(port, tls=False):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with (context.wrap_socket(raw, server_hostname=host) if tls else raw) as conn:
            if port in (80, 443):
                conn.sendall(b'SSH-2.0-NathayaSmoke\r\n')
            with conn.makefile('rb') as reader:
                assert reader.readline(256).startswith(b'SSH-2.0-'), port

portfile = Path('/etc/nathaya-tunnel/ssh-ports.conf')
for port in map(int, portfile.read_text().split() if portfile.exists() else ('109',)):
    direct(port)
direct(80)
if not Path('/etc/nathaya-tunnel/ssh-tls-sni.conf').exists():
    direct(443, tls=True)
else:
    print('Uji SSH TLS juga dengan SNI SSH khusus (pengujian manual).')

def status(port, tls, authority, version=None, target='/'):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with (context.wrap_socket(raw, server_hostname=host) if tls else raw) as conn:
            request = f'GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n'
            if version is not None:
                request = request.replace('Connection: close', 'Connection: Upgrade')
                request += (f'Upgrade: websocket\r\nSec-WebSocket-Version: {version}\r\n'
                            'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n')
            conn.sendall((request + '\r\n').encode('ascii'))
            with conn.makefile('rb') as reader:
                return int(reader.readline(512).split()[1])

def legacy_status(port, tls, authority):
    with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
        with (context.wrap_socket(raw, server_hostname=host) if tls else raw) as conn:
            request = (f'GET / HTTP/1.1\r\nHost: {authority}\r\nConnection: Keep-Alive\r\n'
                       'User-Agent: nathaya-smoke\r\nUpgrade: websocket\r\n\r\n')
            conn.sendall(request.encode('ascii'))
            with conn.makefile('rb') as reader:
                return int(reader.readline(512).split()[1])

assert status(80, False, host) == 308
assert status(80, False, host, target=f'http://{host}/?nathaya-smoke=1') == 308
assert status(8080, False, host, target='http://not-owned.invalid/') == 400
assert status(80, False, 'not-owned.invalid') == 400
assert status(443, True, host, version=8) == 101
assert legacy_status(80, False, host) == 101
assert legacy_status(443, True, host) == 101
PY
printf 'OK: listener, SSH identification, batas internal, TLS/HTTP dan port transport lama ditutup. Bukan uji login/forwarding.\n'
