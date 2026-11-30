#!/usr/bin/env python3
"""Render Nathaya configs from preserved, root-only enrollment credentials."""
import json
from pathlib import Path
import re
import secrets
import sys
import uuid

ROUTES = (
    ('vless', '/vless', 'vless-grpc', 10001, 10005),
    ('vmess', '/vmess', 'vmess-grpc', 10002, 10006),
    ('trojan', '/trojan-ws', 'trojan-grpc', 10003, 10007),
    ('shadowsocks', '/ss-ws', 'ss-grpc', 10004, 10008),
)


def write(path, text, mode=0o600):
    path.write_text(text, encoding='ascii')
    path.chmod(mode)


def render_xray(directory):
    path = directory / 'xray-credentials.json'
    if path.exists():
        creds = json.loads(path.read_text())
    else:
        creds = {kind: str(uuid.uuid4()) if kind in ('vmess', 'vless') else secrets.token_hex(24)
                 for kind, *_ in ROUTES}
        write(path, json.dumps(creds, indent=2) + '\n')
    inbounds = []
    for kind, ws, grpc, port_ws, port_grpc in ROUTES:
        value = creds[kind]
        if kind in ('vless', 'vmess'):
            uuid.UUID(value)
            settings = {'clients': [{'id': value}]}
            if kind == 'vless':
                settings['decryption'] = 'none'
        elif not re.fullmatch('[a-f0-9]{48}', value):
            raise ValueError('invalid credentials')
        elif kind == 'trojan':
            settings = {'clients': [{'password': value}]}
        else:
            settings = {'method': 'aes-256-gcm', 'password': value, 'network': 'tcp'}
        for port, transport in ((port_ws, {'network': 'ws', 'wsSettings': {'path': ws}}),
                                (port_grpc, {'network': 'grpc', 'grpcSettings': {'serviceName': grpc}})):
            inbounds.append({'listen': '127.0.0.1', 'port': port, 'protocol': kind,
                             'settings': settings, 'streamSettings': transport})
    write(directory / 'xray.json', json.dumps({'log': {'loglevel': 'warning', 'access': 'none'},
          'inbounds': inbounds, 'outbounds': [{'protocol': 'freedom', 'tag': 'internet'},
                                             {'protocol': 'blackhole', 'tag': 'deny'}],
          'routing': {'domainStrategy': 'IPIfNonMatch', 'rules': [
              {'type': 'field', 'ip': ['0.0.0.0/8', '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16',
                                       '172.16.0.0/12', '192.168.0.0/16', '::/128', '::1/128', 'fc00::/7', 'fe80::/10'],
               'outboundTag': 'deny'}]}}, indent=2) + '\n')


NGINX_INGRESS = ('clear.sock', 'redirect.sock', 'secure.sock', 'h2.sock', 'alias.sock')


def render_nginx(directory, domain, aliases=(), socket_dir='/run/nathaya-nginx', ssh_port=18080, routes=ROUTES):
    # Both direct callers and the installer use this renderer. Never interpolate
    # unvalidated DNS labels into a config expression.
    names = (domain, *aliases)
    if any(not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
                            r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', name) for name in names):
        raise ValueError('invalid ingress hostname')
    host_map = ''.join(f'        {name}{port} {kind};\n'
                       for kind, hosts, ports in (('canonical', (domain,), ('', ':80', ':443', ':8080')),
                                                   ('alias', aliases, ('', ':80', ':443')))
                       for name in hosts for port in ports)
    temp = ''.join(f'    {kind}_temp_path tmp-{kind};\n' for kind in ('client_body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'))
    # $request retains the original authority. $request_uri is the raw path/query,
    # including for absolute-form. Compare authority to the actual Host field,
    # accepting only case folding and the scheme's default port equivalence.
    maps = r'''    map $request $nathaya_target {
        default invalid;
        "~^[A-Z][A-Z0-9_-]* +/[^ ]* +HTTP/[0-9.]+$" origin;
        "~*^[A-Z][A-Z0-9_-]* +http(s?)://([^/ ?#|]+)(?=/)[^ ]+ +HTTP/[0-9.]+$" "$1|$2";
    }
    map "$nathaya_target|$http_host" $nathaya_target_ok {
        default 0;
        "~^origin[|]" 1;
        "~*^s?[|]([^|]+)[|]\1$" 1;
        "~*^[|]([^:|]+)(?::80)?[|]\1(?::80)?$" 1;
        "~*^s[|]([^:|]+)(?::443)?[|]\1(?::443)?$" 1;
    }
    map $http_connection $nathaya_conn_ws {
        default 0;
        "~*(^|,)[[:space:]]*(upgrade|keep-alive)[[:space:]]*(,|$)" 1;
    }
    map "$server_protocol:$request_method:$http_upgrade:$nathaya_conn_ws:$http_content_length:$http_transfer_encoding" $nathaya_ws_ok {
        default 0;
        "~*^HTTP/1[.]1:GET:websocket:1:0*:$" 1;
    }
'''
    proxy_headers = '''            proxy_http_version 1.1;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Transfer-Encoding "";
            proxy_set_header Host $http_host;
            proxy_set_header Upgrade websocket;
            proxy_set_header Connection upgrade;
            proxy_set_header Proxy-Authorization "";
            proxy_set_header Proxy-Connection "";
            proxy_set_header Forwarded "";
            proxy_set_header X-Real-IP "";
            proxy_set_header X-Forwarded-For $proxy_protocol_addr;
            proxy_buffering off;
'''

    def ws_location(path, port, ssh=False, forbidden=False):
        path_check = '$request_uri != "/"' if ssh else f'$request_uri !~ "^{path}([?]|$)"'
        block = f'''        location = {path} {{
            if ({path_check}) {{ set $nathaya_reason "invalid_path"; return 404; }}
            if ($http_upgrade = "") {{ set $nathaya_reason "not_upgrade"; return 404; }}
            if ($nathaya_ws_ok = 0) {{ set $nathaya_reason "not_websocket"; return 400; }}
'''
        if forbidden:
            return block + '            set $nathaya_reason "forbidden"; return 403;\n        }\n'
        # The SSH gateway no longer reads the relay token; it trusts the local
        # proxy and picks a loopback backend via X-Real-Host (ID1-style). The
        # client-supplied header is forwarded verbatim and restricted to
        # loopback by ws_gateway. X-Nathaya-* are cleared so internal header
        # names never reach an upstream.
        if ssh:
            meta = ('            proxy_set_header X-Real-Host $http_x_real_host;\n'
                    '            proxy_set_header X-Nathaya-Relay-Auth "";\n'
                    '            proxy_set_header X-Nathaya-Source-IP "";\n')
        else:
            meta = ('            proxy_set_header X-Nathaya-Relay-Auth "";\n'
                    '            proxy_set_header X-Nathaya-Source-IP "";\n')
        # Include an explicit URI so an absolute-form request is emitted in
        # origin-form on the fixed upstream. The path was checked above.
        return block + proxy_headers + meta + f'            proxy_pass http://127.0.0.1:{port}{path};\n        }}\n'

    grpc = ''.join(f'''        location ^~ /{name}/ {{
            if ($request_uri !~ "^/{name}/") {{ set $nathaya_reason "invalid_path"; return 404; }}
            if ($http_upgrade != "") {{ set $nathaya_reason "grpc_upgrade_denied"; return 404; }}
            if ($request_method != POST) {{ set $nathaya_reason "grpc_method"; return 400; }}
            if ($content_type !~* "^application/grpc([+;]|$)") {{ set $nathaya_reason "grpc_content_type"; return 400; }}
            client_max_body_size 0;
            grpc_read_timeout 1h;
            grpc_send_timeout 1h;
            grpc_set_header Host $http_host;
            grpc_set_header Proxy-Authorization "";
            grpc_set_header Proxy-Connection "";
            grpc_set_header Forwarded "";
            grpc_set_header X-Real-IP "";
            grpc_set_header X-Forwarded-For $proxy_protocol_addr;
            grpc_set_header X-Nathaya-Relay-Auth "";
            grpc_set_header X-Nathaya-Source-IP "";
            grpc_pass grpc://127.0.0.1:{port};
        }}
''' for _, _, name, _, port in routes)

    def ingress(name, h2=False):
        clear, redirect, alias = name == 'clear', name == 'redirect', name == 'alias'
        block = f'''    server {{
        listen unix:{socket_dir}/{name}.sock proxy_protocol{' http2' if h2 else ''};
        set $nathaya_reason "accepted";
        if ($proxy_protocol_addr = "") {{ set $nathaya_reason "untrusted_proxy"; return 400; }}
        if ($request_method = CONNECT) {{ set $nathaya_reason "connect_disabled"; return 403; }}
        if ($nathaya_target_ok = 0) {{ set $nathaya_reason "authority_mismatch"; return 400; }}
        if ($request_uri ~ "^(//|[^/])|#") {{ set $nathaya_reason "invalid_request_uri"; return 400; }}
        if ($nathaya_host = invalid) {{ set $nathaya_reason "invalid_host"; return 400; }}
'''
        if alias:
            block += '        if ($nathaya_host != alias) { set $nathaya_reason "invalid_host"; return 400; }\n'
        if redirect or h2:
            block += '        if ($nathaya_host != canonical) { set $nathaya_reason "invalid_host"; return 400; }\n'
        elif not alias:
            block += '        if ($nathaya_bad_alias = 1) { set $nathaya_reason "bad_alias"; return 400; }\n'
        else:
            block += '        if ($nathaya_ws_ok = 0) { set $nathaya_reason "not_websocket"; return 400; }\n        if ($request_uri != "/") { set $nathaya_reason "invalid_path"; return 400; }\n'
        if redirect:
            block += '        if ($http_upgrade != "") { set $nathaya_reason "redirect_upgrade_denied"; return 404; }\n'
        if clear or redirect:
            block += f'        if ($http_upgrade = "") {{ set $nathaya_reason "redirect"; return 308 https://{domain}$request_uri; }}\n'
        if not redirect and not h2:
            block += '        proxy_read_timeout 15m;\n        proxy_send_timeout 15m;\n'
            block += ws_location('/', ssh_port, ssh=True)
            if not alias:
                block += ''.join(ws_location(path, port, forbidden=clear) for _, path, _, port, _ in routes)
        if (not clear and not redirect and not alias):
            block += grpc
        return block + '        location / { set $nathaya_reason "no_route"; return 404; }\n    }\n'

    blocks = ''.join(ingress(socket[:-5], h2=socket == 'h2.sock') for socket in NGINX_INGRESS)
    write(directory / 'nginx.conf', f'''worker_processes 1;
error_log stderr crit;
pid nginx.pid;
events {{ worker_connections 512; }}
http {{
    log_format nathaya_access escape=json '{{"method":"$request_method","version":"$server_protocol","status":"$status","upstream_status":"$upstream_status","reason":"$nathaya_reason","duration_s":"$request_time"}}';
    access_log syslog:server=unix:/run/systemd/journal/dev-log,tag=nathaya_nginx_access,severity=info,nohostname nathaya_access;
    ignore_invalid_headers on;
    client_header_timeout 10s;
    map $http_host $nathaya_host {{
        default invalid;
{host_map}    }}
{maps}    map "$nathaya_host:$nathaya_ws_ok:$request_uri" $nathaya_bad_alias {{
        default 0;
        "alias:1:/" 0;
        ~^alias: 1;
    }}
{temp}{blocks}}}
''', 0o644)


def render_vpn(directory, final_path, domain):
    for name, port, subnet, device in (('tcp', 1194, '10.79.94.0', 'nathovpnt'),
                                       ('udp', 2200, '10.79.22.0', 'nathovpnu')):
        protocol = 'tcp4-server' if name == 'tcp' else 'udp4'
        client_protocol = 'tcp4-client' if name == 'tcp' else 'udp4'
        write(directory / f'openvpn-{name}.conf', f'''port {port}
proto {protocol}
dev {device}
dev-type tun
topology subnet
server {subnet} 255.255.255.0
ca {final_path}/ca.crt
cert {final_path}/server.crt
key {final_path}/server.key
tls-crypt {final_path}/tls-crypt.key
dh none
tls-version-min 1.2
remote-cert-tls client
verify-client-cert require
data-ciphers AES-256-GCM:AES-128-GCM
keepalive 10 60
persist-key
persist-tun
user nobody
group nogroup
verb 3
''')
        profile = f'''client
dev tun
proto {client_protocol}
remote {domain} {port}
nobind
persist-key
persist-tun
tls-version-min 1.2
remote-cert-tls server
verify-x509-name nathaya-openvpn name
data-ciphers AES-256-GCM:AES-128-GCM
verb 3
'''
        for tag, filename in (('ca', 'ca.crt'), ('cert', 'client.crt'), ('key', 'client.key'), ('tls-crypt', 'tls-crypt.key')):
            profile += f'<{tag}>\n' + (directory / filename).read_text(encoding='ascii').strip() + f'\n</{tag}>\n'
        write(directory / f'client-{name}.ovpn', profile)


if __name__ == '__main__':
    render_xray(Path(sys.argv[1]))
    render_nginx(Path(sys.argv[1]), sys.argv[3], sys.argv[4:])
    render_vpn(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
