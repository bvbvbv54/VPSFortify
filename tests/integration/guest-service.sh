#!/usr/bin/env bash
# Run only inside the disposable guest created by vm.sh.
set -Eeuo pipefail
[[ -f /var/tmp/vpsfortify-guest-ready ]] || exit 1
fail2ban-client set sshd banip 192.0.2.124 >/dev/null
nft list ruleset | grep 192.0.2.124 >/dev/null
fail2ban-client set sshd unbanip 192.0.2.124 >/dev/null
cat >/opt/vpsfortify-fixture.py <<'PY'
import http.server
from pathlib import Path
import sys
if sys.argv[2] == 'fail-nnp' and 'NoNewPrivs:\t1' in Path('/proc/self/status').read_text():
    raise SystemExit(7)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'fixture healthy')
    def log_message(self, *args):
        pass
http.server.HTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()
PY
for kind in good bad; do
    port=18080 mode=normal
    if [[ $kind == bad ]]; then
        port=18081
        mode=fail-nnp
    fi
    cat >"/etc/systemd/system/vpsfortify-fixture-$kind.service" <<EOF
[Unit]
Description=Synthetic VPSFortify integration fixture
[Service]
ExecStart=/usr/bin/python3 /opt/vpsfortify-fixture.py $port $mode
User=nobody
EOF
    cat >"/root/fixture-$kind.conf" <<EOF
SERVICE=vpsfortify-fixture-$kind.service
SERVICE_REVIEWED=yes
HEALTH_URL=http://127.0.0.1:$port/
EOF
done
systemctl daemon-reload
systemctl start vpsfortify-fixture-good.service vpsfortify-fixture-bad.service
sleep 1
vpsfortify harden --module sandboxing --config /root/fixture-good.conf --approve >/dev/null
curl --fail --silent --noproxy '*' http://127.0.0.1:18080/ >/dev/null
if vpsfortify harden --module sandboxing --config /root/fixture-bad.conf --approve >/dev/null; then
    printf 'FAIL: incompatible service was accepted\n' >&2
    exit 1
fi
curl --fail --silent --noproxy '*' http://127.0.0.1:18081/ >/dev/null
[[ ! -f /etc/systemd/system/vpsfortify-fixture-bad.service.d/90-vpsfortify.conf ]]
systemctl stop vpsfortify-fixture-good.service vpsfortify-fixture-bad.service
printf 'PASS: compatible application sandbox verified; failed health check restored original service and health\n'
