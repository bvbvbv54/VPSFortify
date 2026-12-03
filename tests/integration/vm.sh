#!/usr/bin/env bash
# Destructive integration work occurs exclusively inside the new disposable guest disk.
set -Eeuo pipefail
umask 077
[[ -e /dev/kvm ]] || {
    printf 'KVM unavailable\n'
    exit 1
}
VM_DIR=$(mktemp -d /tmp/vpsfortify-vm.XXXXXXXX)
QEMU_PID=''
cleanup() {
    local result=$?
    if [[ ${VM_KEEP:-0} == 1 ]]; then
        printf 'Keeping disposable VM work directory: %s\n' "$VM_DIR" >&2
        [[ -z $QEMU_PID ]] || kill "$QEMU_PID" 2>/dev/null || true
        return
    fi
    if ((result != 0)); then
        printf 'VM integration failed with exit %s; recent guest console:\n' "$result" >&2
        tail -15 "$VM_DIR/console.log" >&2 || true
    fi
    [[ -z $QEMU_PID ]] || kill "$QEMU_PID" 2>/dev/null || true
    rm -rf -- "$VM_DIR"
}
trap cleanup EXIT
CACHE_DIR=${VM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/vpsfortify}
mkdir -p "$CACHE_DIR"
IMAGE=$CACHE_DIR/noble-server-cloudimg-amd64.img
if [[ ! -s $IMAGE ]]; then
    if [[ ! -s $IMAGE.part ]]; then curl --fail --location --retry 2 --output "$IMAGE.part" https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img; fi
    curl --fail --location --output "$CACHE_DIR/SHA256SUMS" https://cloud-images.ubuntu.com/noble/current/SHA256SUMS
    (
        cd "$CACHE_DIR" || exit
        grep 'noble-server-cloudimg-amd64.img$' SHA256SUMS | sed 's/noble-server-cloudimg-amd64.img$/noble-server-cloudimg-amd64.img.part/' | sha256sum --check -
    )
    mv -- "$IMAGE.part" "$IMAGE"
fi
qemu-img create -q -f qcow2 -F qcow2 -b "$IMAGE" "$VM_DIR/guest.qcow2" 16G
ssh-keygen -q -t ed25519 -N '' -C synthetic-vm-integration -f "$VM_DIR/key"
cat >"$VM_DIR/user-data" <<EOF
#cloud-config
users:
  - name: vfadmin
    groups: [sudo]
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat "$VM_DIR/key.pub")
package_update: true
packages: [python3, nftables, fail2ban, unattended-upgrades, curl, git, xz-utils, make, shellcheck, shfmt, quota]
write_files:
  - path: /etc/fail2ban/jail.d/10-vpsfortify-fixture.local
    permissions: '0644'
    content: |
      [DEFAULT]
      ignoreip = 127.0.0.1/8 ::1 10.0.2.2
runcmd:
  - [systemctl, disable, --now, ssh.socket]
  - [systemctl, enable, --now, ssh.service]
  - [touch, /var/tmp/vpsfortify-guest-ready]
  - [echo, VPSFORTIFY_GUEST_READY]
EOF
printf 'instance-id: vpsfortify-disposable\nlocal-hostname: vpsfortify-test\n' >"$VM_DIR/meta-data"
cloud-localds "$VM_DIR/seed.img" "$VM_DIR/user-data" "$VM_DIR/meta-data"
VM_MEMORY=${VM_MEMORY:-1536}
VM_SSH_PORT=${VM_SSH_PORT:-2222}
[[ $VM_SSH_PORT =~ ^[0-9]{4,5}$ ]] && ((VM_SSH_PORT >= 1024 && VM_SSH_PORT <= 65535)) || exit 1
qemu-system-x86_64 -enable-kvm -cpu host -smp "${VM_CPUS:-1}" -m "$VM_MEMORY" -nographic \
    -drive "file=$VM_DIR/guest.qcow2,if=virtio" -drive "file=$VM_DIR/seed.img,if=virtio,format=raw" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$VM_SSH_PORT-:22" -device virtio-net-pci,netdev=net0 \
    >"$VM_DIR/console.log" 2>&1 &
QEMU_PID=$!
SSH=(ssh -F /dev/null -i "$VM_DIR/key" -p "$VM_SSH_PORT" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$VM_DIR/known_hosts" -o ConnectTimeout=3 -o ControlMaster=no -o ControlPath=none vfadmin@127.0.0.1)
ready=0
for ((attempt = 0; attempt < 150; attempt++)); do
    if ! grep -q VPSFORTIFY_GUEST_READY "$VM_DIR/console.log"; then
        kill -0 "$QEMU_PID" || {
            tail -60 "$VM_DIR/console.log"
            exit 1
        }
        sleep 2
        continue
    fi
    if [[ ! -s $VM_DIR/known_hosts ]]; then ssh-keyscan -p "$VM_SSH_PORT" 127.0.0.1 >"$VM_DIR/known_hosts" 2>/dev/null || true; fi
    if "${SSH[@]}" test -f /var/tmp/vpsfortify-guest-ready 2>/dev/null; then
        ready=1
        break
    fi
    kill -0 "$QEMU_PID" || {
        tail -60 "$VM_DIR/console.log"
        exit 1
    }
    sleep 2
done
[[ $ready == 1 ]] || {
    tail -80 "$VM_DIR/console.log"
    exit 1
}
printf 'PASS: disposable Ubuntu VM booted and cloud-init completed\n'
if [[ ${VM_PACKAGE_ONLY:-0} == 1 ]]; then
    [[ -f ${VM_DEB_PATH:-} ]] || {
        printf 'VM_DEB_PATH must identify the package built for this run\n' >&2
        exit 1
    }
    base64 -w0 "$VM_DEB_PATH" | "${SSH[@]}" 'base64 -d | sudo tee /var/tmp/vpsfortify.deb >/dev/null'
    tar -czf "$VM_DIR/package-tests.tgz" tests/integration/security_boundary.py tests/integration/quota_fixture.py examples/security-policy.json
    base64 -w0 "$VM_DIR/package-tests.tgz" | "${SSH[@]}" 'base64 -d | sudo tee /var/tmp/vpsfortify-package-tests.tgz >/dev/null'
    "${SSH[@]}" 'sudo bash -s' <<'GUEST'
set -Eeuo pipefail
sudo install -d /opt/tests/integration /opt/examples
sudo tar -xzf /var/tmp/vpsfortify-package-tests.tgz -C /opt
snapshot() {
    for path in /etc/ssh/sshd_config /etc/nftables.conf /etc/passwd /etc/group; do
        if [[ -f $path ]]; then sha256sum "$path"; else printf 'missing %s\n' "$path"; fi
    done
}
before=$(snapshot)
sudo apt-get install -y /var/tmp/vpsfortify.deb
[[ $before == "$(snapshot)" ]] || {
    printf 'Package installation changed protected host configuration or account files\n' >&2
    exit 1
}
for path in /etc/vpsfortify /var/lib/vpsfortify /var/lib/vpsfortify-workers; do
    [[ ! -e $path ]] || { printf 'Package installation created toolkit state: %s\n' "$path" >&2; exit 1; }
done
if systemctl list-unit-files --type=service --no-legend | grep -q '^vpsfortify'; then
    printf 'Package installation unexpectedly installed a service unit\n' >&2
    exit 1
fi
for account in vpsfortify vf-lynis-audit vf-lynis-scan vf-grype vf-aide vf-clamav vf-gitleaks vf-yara-x vf-osquery; do
    if getent passwd "$account" >/dev/null; then
        printf 'Package installation unexpectedly created account: %s\n' "$account" >&2
        exit 1
    fi
done
vpsfortify --version
vpsfortify --help >/dev/null
vpsfortify plan >/dev/null
vpsfortify scanner health >/dev/null
vpsfortify audit --module ssh,firewall --format json >/dev/null || status=$?
[[ ${status:-0} -le 3 ]] || exit "$status"
for path in /etc/vpsfortify /var/lib/vpsfortify /var/lib/vpsfortify-workers; do
    [[ ! -e $path ]] || { printf 'Read-only package command created toolkit state: %s\n' "$path" >&2; exit 1; }
done
sudo touch /vpsfortify-disposable
sudo python3 -I -S /opt/tests/integration/quota_fixture.py
sudo python3 -I -S /opt/tests/integration/security_boundary.py
run_id=20261203T000000Z-0123456789abcdef
install -d -m 0700 "/var/lib/vpsfortify/runs/$run_id"
printf '{"status":"pending"}\n' >"/var/lib/vpsfortify/runs/$run_id/manifest.json"
chmod 0600 "/var/lib/vpsfortify/runs/$run_id/manifest.json"
if DEBIAN_FRONTEND=noninteractive apt-get --reinstall install -y /var/tmp/vpsfortify.deb; then
    printf 'Package lifecycle unexpectedly proceeded with a pending transaction\n' >&2
    exit 1
fi
dpkg-query -s vpsfortify | grep -q '^Status: install ok installed$'
rm "/var/lib/vpsfortify/runs/$run_id/manifest.json"
rmdir "/var/lib/vpsfortify/runs/$run_id"
DEBIAN_FRONTEND=noninteractive apt-get purge -y vpsfortify
[[ ! -e /usr/bin/vpsfortify && ! -e /usr/share/vpsfortify ]]
[[ -d /var/lib/vpsfortify-workers && -f /etc/vpsfortify/autonomous.json ]]
printf 'PASS: Debian package install, read-only commands, scanner boundary and quota checks, pending-state refusal, purge and protected-state retention in disposable VM\n'
GUEST
    exit 0
fi
tar --exclude=__pycache__ -czf "$VM_DIR/source.tgz" bin core adapters modules profiles reporting tui scripts scanning security tests examples docs man completions Makefile VERSION
base64 -w0 "$VM_DIR/source.tgz" | "${SSH[@]}" 'base64 -d | sudo tar -xz -C /opt'
"${SSH[@]}" 'sudo mkdir -m 700 /root/vpsfortify-install-env && printf "open(\"/root/vpsfortify-install-env/executed\", \"w\").write(\"synthetic environment fixture\")\n" | sudo tee /root/vpsfortify-install-env/sitecustomize.py >/dev/null && sudo env PYTHONPATH=/root/vpsfortify-install-env bash /opt/scripts/install.sh && sudo test ! -e /root/vpsfortify-install-env/executed'
"${SSH[@]}" 'sudo bash /opt/scripts/install.sh && vpsfortify --version'
if [[ ${VM_SECURITY_ONLY:-0} == 1 ]]; then
    "${SSH[@]}" 'sudo touch /vpsfortify-disposable; sudo make -C /opt check'
    "${SSH[@]}" 'sudo python3 /opt/tests/integration/quota_fixture.py'
    "${SSH[@]}" 'sudo python3 /opt/tests/integration/security_boundary.py'
    "${SSH[@]}" 'sudo bash /usr/local/lib/vpsfortify/scripts/uninstall.sh && test ! -e /usr/local/bin/vpsfortify && test ! -e /usr/local/lib/vpsfortify && sudo test -d /var/lib/vpsfortify-workers && sudo test -f /etc/vpsfortify/autonomous.json'
    "${SSH[@]}" 'printf "PASS: fresh administrative SSH connection after explicit removal; code removed and protected data retained\n"'
    exit 0
fi
"${SSH[@]}" 'printf "ADMIN_USER=vfadmin\nROLLBACK_SECONDS=180\nFIREWALL_REVIEWED=yes\n" | sudo tee /root/reviewed.conf >/dev/null'
if [[ ${VM_SCANNER_ONLY:-0} == 1 ]]; then
    for engine in lynis grype yara-x aide osquery gitleaks clamav; do
        version=''
        case $engine in lynis) version=3.1.7 ;; grype) version=0.122.1 ;; yara-x) version=1.25.0 ;; osquery) version=5.24.1 ;; gitleaks) version=8.30.1 ;; esac
        if [[ -n $version ]]; then
            "${SSH[@]}" "sudo vpsfortify scanner install $engine --version $version --approve --allow-network"
        else
            "${SSH[@]}" "sudo vpsfortify scanner install $engine --approve --allow-network"
        fi
    done
    "${SSH[@]}" 'sudo vpsfortify scanner health'
    "${SSH[@]}" 'sudo vpsfortify scanner update grype-db --approve --allow-network'
    "${SSH[@]}" 'sudo vpsfortify scanner update clamav-db --approve --allow-network'
    # Validate the no-network scan path, report retention, scope isolation and real parser outputs.
    "${SSH[@]}" 'sudo mkdir -p /var/tmp/vf-fixture && sudo chmod 755 /var/tmp/vf-fixture && printf "benign synthetic fixture\n" | sudo tee /var/tmp/vf-fixture/fixture.txt >/dev/null && printf "ghp_abcdefghijklmnopqrstuvwxyz0123456789\n" | sudo tee /var/tmp/vf-fixture/synthetic-secret.txt >/dev/null'
    "${SSH[@]}" 'sudo vpsfortify scanner aide-baseline --scope /var/tmp/vf-fixture/fixture.txt --approve'
    cat >"$VM_DIR/benign.yar" <<'YARA'
rule VF_VM_Benign {
    strings:
        $x = "benign synthetic fixture"
    condition:
        $x
}
YARA
    base64 -w0 "$VM_DIR/benign.yar" | "${SSH[@]}" 'base64 -d | sudo tee /var/tmp/vf-test.yar >/dev/null'
    # shellcheck disable=SC2016
    "${SSH[@]}" 'h=$(sha256sum /var/tmp/vf-test.yar | cut -d" " -f1); sudo vpsfortify scanner rules-import /var/tmp/vf-test.yar --sha256 "$h" --version vm-test --license MIT --coverage synthetic-test-only --positive-control /var/tmp/vf-fixture/fixture.txt --approve'
    "${SSH[@]}" 'sudo vpsfortify scanner scan --profile custom --engines lynis,grype,yara-x,aide,osquery,gitleaks,clamav --scope /var/tmp/vf-fixture --secret-scope /var/tmp/vf-fixture --document-scope /var/tmp/vf-fixture --timeout 240 --memory-mb 2048 --format json' >"$VM_DIR/scanner-report.json"
    python3 - "$VM_DIR/scanner-report.json" <<'PY'
import json, sys
r=json.load(open(sys.argv[1]))
assert r['schema_version']==2 and r['engines']
assert all(e['status'] in ('completed-no-findings','completed-findings','partially-scanned','skipped','failed','unsupported') for e in r['engines'])
assert all(f['source_scanner'] and f['verification_status'] for f in r['findings'])
assert any(f['source_scanner']=='gitleaks' for f in r['findings']), 'synthetic secret should be found and redacted'
assert all(e['status'] in ('completed-no-findings','completed-findings','partially-scanned') for e in r['engines']), r['engines']
print('PASS: scanner report parsed with normalized evidence, provenance and explicit engine statuses')
PY
    "${SSH[@]}" 'sudo grep -R "ghp_abcdefghijklmnopqrstuvwxyz0123456789" /var/lib/vpsfortify/scanners/reports && exit 1 || true'
    "${SSH[@]}" 'sudo find /var/lib/vpsfortify/scanners/reports -name view -o -name gitleaks.json -o -name lynis.log | grep -q . && exit 1 || true'
    "${SSH[@]}" 'sudo rm -rf /var/tmp/vf-fixture /var/tmp/vf-test.yar'
    printf 'PASS: registry, pinned engine installs, explicit Grype DB update and isolated full scanner VM flow\n'
    exit 0
fi
if [[ ${VM_PROFILE_ONLY:-0} == 1 ]]; then
    "${SSH[@]}" 'sudo --preserve-env=SSH_CONNECTION vpsfortify harden --profile recommended --config /root/reviewed.conf --approve' >"$VM_DIR/recommended.txt"
    confirmation=$(grep '^sudo --preserve-env=SSH_CONNECTION .* confirm ' "$VM_DIR/recommended.txt")
    "${SSH[@]}" "$confirmation"
    printf 'PASS: complete recommended profile applied and independently committed\n'
    "${SSH[@]}" 'sudo reboot' || true
    sleep 3
    ready=0
    for ((attempt = 0; attempt < 90; attempt++)); do
        if "${SSH[@]}" 'sudo nft list table inet vpsfortify >/dev/null; sudo fail2ban-client status sshd >/dev/null; sudo /usr/sbin/sshd -T | grep -q "permitrootlogin no"' 2>/dev/null; then
            ready=1
            break
        fi
        sleep 2
    done
    [[ $ready == 1 ]]
    printf 'PASS: recommended profile firewall, jail, SSH policy and new access survived guest reboot\n'
    exit 0
fi
"${SSH[@]}" 'sudo --preserve-env=SSH_CONNECTION vpsfortify harden --module ssh --config /root/reviewed.conf --approve' >"$VM_DIR/ssh-apply.txt"
confirmation=$(grep '^sudo --preserve-env=SSH_CONNECTION .* confirm ' "$VM_DIR/ssh-apply.txt")
[[ -n $confirmation ]]
"${SSH[@]}" "$confirmation"
printf 'PASS: SSH policy applied and committed through a separate administrative connection\n'
"${SSH[@]}" 'sudo python3 -c "from pathlib import Path; import hashlib; print([(str(p),p.stat().st_mtime_ns,hashlib.sha256(p.read_bytes()).hexdigest()) for p in [Path(\"/etc/ssh/sshd_config\"),Path(\"/etc/ssh/vpsfortify.conf\")]])"; sudo systemctl show ssh.service -p ExecReload' >"$VM_DIR/idempotence-before"
"${SSH[@]}" 'sudo --preserve-env=SSH_CONNECTION vpsfortify harden --module ssh --config /root/reviewed.conf --approve' >"$VM_DIR/ssh-second.txt"
confirmation=$(grep '^sudo --preserve-env=SSH_CONNECTION .* confirm ' "$VM_DIR/ssh-second.txt")
"${SSH[@]}" "$confirmation"
"${SSH[@]}" 'sudo python3 -c "from pathlib import Path; import hashlib; print([(str(p),p.stat().st_mtime_ns,hashlib.sha256(p.read_bytes()).hexdigest()) for p in [Path(\"/etc/ssh/sshd_config\"),Path(\"/etc/ssh/vpsfortify.conf\")]])"; sudo systemctl show ssh.service -p ExecReload' >"$VM_DIR/idempotence-after"
cmp "$VM_DIR/idempotence-before" "$VM_DIR/idempotence-after"
"${SSH[@]}" 'sudo /usr/sbin/sshd -T | grep -q "permitrootlogin no"'
printf 'PASS: repeated SSH apply and fresh connection verification\n'
"${SSH[@]}" 'printf "ADMIN_USER=vfadmin\nROLLBACK_SECONDS=60\nSSH_DISABLE_FORWARDING=yes\n" | sudo tee /root/rollback-test.conf >/dev/null'
"${SSH[@]}" 'sudo --preserve-env=SSH_CONNECTION vpsfortify harden --module ssh --config /root/rollback-test.conf --approve' >"$VM_DIR/rollback.txt"
rollback_run_id=$(sed -n 's/^sudo .* --run-id \([^ ]*\) --token .*/\1/p' "$VM_DIR/rollback.txt")
[[ -n $rollback_run_id ]]
rolled_back=0
for ((attempt = 0; attempt < 45; attempt++)); do
    if "${SSH[@]}" "sudo python3 /usr/local/lib/vpsfortify/core/state.py get $rollback_run_id status" | grep -q '^rolled-back$'; then
        rolled_back=1
        break
    fi
    sleep 2
done
[[ $rolled_back == 1 ]]
"${SSH[@]}" 'sudo /usr/sbin/sshd -T | grep -q "disableforwarding no"'
printf 'PASS: unconfirmed SSH policy independently rolled back on deadline; new login remains usable\n'
"${SSH[@]}" 'sudo --preserve-env=SSH_CONNECTION vpsfortify harden --module firewall --config /root/reviewed.conf --approve' >"$VM_DIR/firewall.txt"
confirmation=$(grep '^sudo --preserve-env=SSH_CONNECTION .* confirm ' "$VM_DIR/firewall.txt")
"${SSH[@]}" "$confirmation"
printf 'PASS: firewall applied with preserved independent administrative SSH access\n'
"${SSH[@]}" 'sudo vpsfortify harden --module fail2ban --approve'
"${SSH[@]}" 'set -euo pipefail; sudo fail2ban-client set sshd banip 192.0.2.123 >/dev/null; sudo nft list ruleset | grep 192.0.2.123 >/dev/null; sudo fail2ban-client set sshd unbanip 192.0.2.123 >/dev/null'
"${SSH[@]}" 'sudo vpsfortify harden --module updates --approve'
printf 'PASS: Fail2ban jail, synthetic reserved-address ban integration and automatic update scheduling verified\n'
base64 -w0 tests/integration/guest-service.sh | "${SSH[@]}" 'base64 -d | sudo bash -s'
"${SSH[@]}" 'sudo reboot' || true
sleep 3
ready=0
for ((attempt = 0; attempt < 90; attempt++)); do
    if "${SSH[@]}" 'systemctl is-system-running --wait >/dev/null; sudo nft list table inet vpsfortify >/dev/null; sudo fail2ban-client status sshd >/dev/null' 2>/dev/null; then
        ready=1
        break
    fi
    sleep 2
done
[[ $ready == 1 ]] || {
    tail -80 "$VM_DIR/console.log"
    exit 1
}
printf 'PASS: guest reboot preserved SSH access, managed firewall table and Fail2ban jail\n'
