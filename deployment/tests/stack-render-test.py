#!/usr/bin/env python3
"""Render stack configs in a temporary directory. No services or live PKI."""
import importlib.util
import json
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('render_stack', ROOT / 'deployment/render-stack.py')
render = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(render)
EXPECTED = [('vless', '/vless', 'vless-grpc', 10001, 10005),
            ('vmess', '/vmess', 'vmess-grpc', 10002, 10006),
            ('trojan', '/trojan-ws', 'trojan-grpc', 10003, 10007),
            ('shadowsocks', '/ss-ws', 'ss-grpc', 10004, 10008)]
with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)
    for name in ('ca.crt', 'client.crt', 'client.key', 'tls-crypt.key'):
        (path / name).write_text('fixture\n')
    render.render_xray(path)
    saved = (path / 'xray-credentials.json').read_bytes()
    render.render_xray(path)
    assert saved == (path / 'xray-credentials.json').read_bytes()
    render.render_nginx(path, 'test.example', ('alias.example',))
    render.render_vpn(path, '/fixture', 'test.example')
    inbounds = {entry['port']: entry for entry in json.loads((path / 'xray.json').read_text())['inbounds']}
    nginx = (path / 'nginx.conf').read_text()
    proxy = (ROOT / 'deployment/nathaya-haproxy.cfg.in').read_text()
    assert 'mode http' not in proxy and 'nathaya_public' not in proxy
    for name in render.NGINX_INGRESS:
        assert f'listen unix:/run/nathaya-nginx/{name} proxy_protocol' in nginx
        assert f'unix@/run/nathaya-nginx/{name} send-proxy-v2' in proxy
    assert 'listen unix:/run/nathaya-nginx/h2.sock proxy_protocol http2' in nginx
    assert 'log_format nathaya_access escape=json' in nginx
    assert ('{"method":"$request_method","version":"$server_protocol","status":"$status",'
            '"upstream_status":"$upstream_status","reason":"$nathaya_reason","duration_s":"$request_time"}') in nginx
    assert 'syslog:server=unix:/run/systemd/journal/dev-log,tag=nathaya_nginx_access' in nginx
    assert 'map $http_connection $nathaya_conn_ws' in nginx
    assert '(upgrade|keep-alive)' in nginx
    assert '/dev/stdout' not in nginx
    assert 'map $http_host $nathaya_host' in nginx and 'alias.example alias;' in nginx
    assert 'include /run/nathaya-nginx/relay-token.conf;' not in nginx
    assert 'proxy_set_header X-Real-Host $http_x_real_host;' in nginx
    assert 'proxy_set_header X-Nathaya-Relay-Auth $nathaya_relay_token;' not in nginx
    assert 'proxy_set_header X-Nathaya-Source-IP $proxy_protocol_addr;' not in nginx
    assert 'client_max_body_size 0;' in nginx
    assert 'listen 127.0.0.1:' not in nginx
    assert 'location = / {' in nginx and 'proxy_pass http://127.0.0.1:18080/;' in nginx
    for protocol, ws, grpc, ws_port, grpc_port in EXPECTED:
        assert all(inbounds[port]['listen'] == '127.0.0.1' for port in (ws_port, grpc_port))
        assert inbounds[ws_port]['protocol'] == protocol == inbounds[grpc_port]['protocol']
        assert inbounds[ws_port]['streamSettings']['wsSettings']['path'] == ws
        assert inbounds[grpc_port]['streamSettings']['grpcSettings']['serviceName'] == grpc
        ws_block = nginx.rsplit(f'location = {ws} {{', 1)[1].split('\n        }', 1)[0]
        grpc_block = nginx.split(f'location ^~ /{grpc}/ {{', 1)[1].split('\n        }', 1)[0]
        assert f'proxy_pass http://127.0.0.1:{ws_port}{ws};' in ws_block
        assert f'grpc_pass grpc://127.0.0.1:{grpc_port};' in grpc_block
    for proto, port in (('tcp', 1194), ('udp', 2200)):
        profile = path / f'client-{proto}.ovpn'
        text = profile.read_text()
        assert f'remote test.example {port}' in text
        assert 'remote-cert-tls server' in text and 'verify-x509-name nathaya-openvpn name' in text
        assert profile.stat().st_mode & 0o777 == 0o600
print('OK: SSH root, delapan rute Xray, kredensial persisten, dan profil VPN (fixture).')
