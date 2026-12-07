#!/usr/bin/env bash
# Destructive integration work occurs exclusively inside the new disposable guest disk.
set -Eeuo pipefail
umask 077
VM_DISTRO=${VM_DISTRO:-ubuntu-24.04}
VM_ARCH=${VM_ARCH:-amd64}
VM_DIR=$(mktemp -d /tmp/vpsfortify-vm.XXXXXXXX)
QEMU_PID=''
stop_qemu() {
    if [[ -n $QEMU_PID ]]; then
        kill -TERM "$QEMU_PID" 2>/dev/null || true
        for _ in {1..20}; do
            kill -0 "$QEMU_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
        QEMU_PID=''
    fi
}
cleanup() {
    local result=$?
    stop_qemu
    if [[ -n ${VM_CONSOLE_LOG:-} && -f $VM_DIR/console.log ]]; then
        install -D -m 0600 -- "$VM_DIR/console.log" "$VM_CONSOLE_LOG"
    fi
    if [[ ${VM_KEEP:-0} == 1 ]]; then
        printf 'Keeping disposable VM work directory: %s\n' "$VM_DIR" >&2
        return
    fi
    if ((result != 0)); then
        printf 'VM integration failed with exit %s; recent guest console:\n' "$result" >&2
        if [[ -f $VM_DIR/console.log ]]; then
            tail -15 "$VM_DIR/console.log" >&2 || true
        else
            printf 'QEMU console was not created.\n' >&2
        fi
    fi
    stop_qemu
    rm -rf -- "$VM_DIR"
}
trap cleanup EXIT
trap 'printf "GUEST_TEST_INTERRUPTED signal=INT\n" >&2; exit 130' INT
trap 'printf "GUEST_TEST_INTERRUPTED signal=TERM\n" >&2; exit 143' TERM
CACHE_DIR=${VM_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/vpsfortify}
mkdir -p "$CACHE_DIR"
case "$VM_DISTRO:$VM_ARCH" in
    ubuntu-24.04:amd64)
        IMAGE_NAME=noble-server-cloudimg-amd64.img
        IMAGE_URL=https://cloud-images.ubuntu.com/noble/current
        SUMS_NAME=SHA256SUMS
        SUMS_TOOL=sha256sum
        ;;
    debian-trixie:amd64)
        IMAGE_NAME=debian-13-generic-amd64.qcow2
        IMAGE_URL=https://cloud.debian.org/images/cloud/trixie/latest
        SUMS_NAME=SHA512SUMS
        SUMS_TOOL=sha512sum
        ;;
    debian-sid:amd64)
        IMAGE_NAME=debian-sid-generic-amd64-daily.qcow2
        IMAGE_URL=https://cloud.debian.org/images/cloud/sid/daily/latest
        SUMS_NAME=SHA512SUMS
        SUMS_TOOL=sha512sum
        ;;
    debian-sid:arm64)
        IMAGE_NAME=debian-sid-generic-arm64-daily.qcow2
        IMAGE_URL=https://cloud.debian.org/images/cloud/sid/daily/latest
        SUMS_NAME=SHA512SUMS
        SUMS_TOOL=sha512sum
        ;;
    *)
        printf 'Unsupported VM target: %s/%s\n' "$VM_DISTRO" "$VM_ARCH" >&2
        exit 2
        ;;
esac
if [[ ${VM_REQUIRE_KVM:-0} == 1 ]]; then
    VM_KVM_DEVICE=${VM_KVM_DEVICE:-/dev/kvm}
    if [[ ! -r $VM_KVM_DEVICE || ! -w $VM_KVM_DEVICE ]]; then
        printf 'GUEST_KVM_UNAVAILABLE device=%s; full-system test not started\n' "$VM_KVM_DEVICE" >&2
        exit 78
    fi
fi
IMAGE=$CACHE_DIR/$IMAGE_NAME
if [[ ! -s $IMAGE ]]; then
    curl --fail --location --retry 2 --connect-timeout 10 --max-time 180 --output "$IMAGE.part" "$IMAGE_URL/$IMAGE_NAME"
    mv -- "$IMAGE.part" "$IMAGE"
fi
curl --fail --location --retry 2 --connect-timeout 10 --max-time 180 --output "$CACHE_DIR/$SUMS_NAME" "$IMAGE_URL/$SUMS_NAME"
awk -v name="$IMAGE_NAME" '
    {
        file = $2
        sub(/^\*/, "", file)
        if (file == name) {
            print
            found = 1
        }
    }
    END { if (!found) exit 1 }
' \
    "$CACHE_DIR/$SUMS_NAME" >"$VM_DIR/image.checksum"
(cd "$CACHE_DIR" && "$SUMS_TOOL" --check "$VM_DIR/image.checksum")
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
packages: [python3, nftables, fail2ban, unattended-upgrades, curl, git, xz-utils, make, shellcheck, shfmt, quota, sudo, openssh-server, iproute2, procps, adequate, debsums, time, util-linux]
write_files:
  - path: /etc/fail2ban/jail.d/10-vpsfortify-fixture.local
    permissions: '0644'
    content: |
      [DEFAULT]
      ignoreip = 127.0.0.1/8 ::1 10.0.2.2
runcmd:
  - [sh, -c, 'systemctl disable --now ssh.socket || true']
  - [ssh-keygen, -A]
  - [systemctl, enable, --now, ssh.service]
  - [systemctl, is-active, --quiet, ssh.service]
  - [sh, -c, 'ss -H -ltn sport = :22 | grep -q .']
  - [touch, /var/tmp/vpsfortify-guest-ready]
  - [echo, VPSFORTIFY_GUEST_READY]
EOF
printf 'instance-id: vpsfortify-disposable\nlocal-hostname: vpsfortify-test\n' >"$VM_DIR/meta-data"
cloud-localds "$VM_DIR/seed.img" "$VM_DIR/user-data" "$VM_DIR/meta-data"
VM_MEMORY=${VM_MEMORY:-1536}
VM_SSH_PORT=${VM_SSH_PORT:-2222}
[[ $VM_SSH_PORT =~ ^[0-9]{4,5}$ ]] && ((VM_SSH_PORT >= 1024 && VM_SSH_PORT <= 65535)) || exit 1
if [[ $VM_ARCH == amd64 ]]; then
    [[ -e /dev/kvm ]] || {
        printf 'KVM unavailable for amd64 VM target\n' >&2
        exit 1
    }
    VM_VIRTUALIZATION=KVM
    qemu-system-x86_64 -enable-kvm -cpu host -smp "${VM_CPUS:-1}" -m "$VM_MEMORY" -nographic \
        -drive "file=$VM_DIR/guest.qcow2,if=virtio" -drive "file=$VM_DIR/seed.img,if=virtio,format=raw" \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$VM_SSH_PORT-:22" -device virtio-net-pci,netdev=net0 \
        >"$VM_DIR/console.log" 2>&1 &
else
    if [[ -e /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
        VM_ACCEL=kvm
        VM_CPU=host
        VM_VIRTUALIZATION=KVM
    else
        VM_ACCEL=tcg
        VM_CPU=max
        VM_VIRTUALIZATION=QEMU-TCG
    fi
    EFI_CODE=/usr/share/AAVMF/AAVMF_CODE.fd
    EFI_VARS=/usr/share/AAVMF/AAVMF_VARS.fd
    [[ -r $EFI_CODE && -r $EFI_VARS ]] || {
        printf 'ARM64 UEFI firmware is unavailable; install qemu-efi-aarch64\n' >&2
        exit 1
    }
    cp -- "$EFI_VARS" "$VM_DIR/vars.fd"
    qemu-system-aarch64 -machine "virt,accel=$VM_ACCEL" -cpu "$VM_CPU" -smp "${VM_CPUS:-1}" -m "$VM_MEMORY" -nographic \
        -drive "if=pflash,format=raw,readonly=on,file=$EFI_CODE" -drive "if=pflash,format=raw,file=$VM_DIR/vars.fd" \
        -drive "if=none,file=$VM_DIR/guest.qcow2,id=system,format=qcow2" -device virtio-blk-device,drive=system \
        -drive "if=none,file=$VM_DIR/seed.img,id=seed,format=raw" -device virtio-blk-device,drive=seed \
        -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$VM_SSH_PORT-:22" -device virtio-net-device,netdev=net0 \
        >"$VM_DIR/console.log" 2>&1 &
fi
QEMU_PID=$!
SSH=(ssh -F /dev/null -i "$VM_DIR/key" -p "$VM_SSH_PORT" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$VM_DIR/known_hosts" -o ConnectTimeout=3 -o ControlMaster=no -o ControlPath=none vfadmin@127.0.0.1)
ready=0
VM_READY_TIMEOUT_SECONDS=${VM_READY_TIMEOUT_SECONDS:-$((${VM_READY_ATTEMPTS:-150} * 2))}
if [[ ! $VM_READY_TIMEOUT_SECONDS =~ ^[1-9][0-9]*$ ]] || ((VM_READY_TIMEOUT_SECONDS > 1800)); then
    printf 'VM_READY_TIMEOUT_SECONDS must be between 1 and 1800\n' >&2
    exit 2
fi
printf 'guest_ready_timeout_seconds=%s virtualization=%s\n' "$VM_READY_TIMEOUT_SECONDS" "$VM_VIRTUALIZATION"
ready_deadline=$((SECONDS + VM_READY_TIMEOUT_SECONDS))
while ((SECONDS < ready_deadline)); do
    if ! grep -q VPSFORTIFY_GUEST_READY "$VM_DIR/console.log"; then
        if grep -Fq 'Dependency failed for boot-efi.mount' "$VM_DIR/console.log" &&
            grep -Fq 'Emergency Mode' "$VM_DIR/console.log"; then
            printf 'Guest entered emergency mode because the cloud image EFI UUID was unavailable.\n' >&2
            tail -30 "$VM_DIR/console.log" >&2 || true
            exit 1
        fi
        kill -0 "$QEMU_PID" || {
            tail -60 "$VM_DIR/console.log"
            exit 1
        }
        sleep 2
        continue
    fi
    if [[ ! -s $VM_DIR/known_hosts ]]; then timeout 5 ssh-keyscan -p "$VM_SSH_PORT" 127.0.0.1 >"$VM_DIR/known_hosts" 2>/dev/null || true; fi
    if timeout 5 "${SSH[@]}" test -f /var/tmp/vpsfortify-guest-ready 2>/dev/null; then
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
    if [[ $VM_ARCH == arm64 && $VM_VIRTUALIZATION == QEMU-TCG ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        printf 'GUEST_READINESS_TIMEOUT virtualization=QEMU-TCG timeout_seconds=%s qemu_alive=yes\n' \
            "$VM_READY_TIMEOUT_SECONDS" >&2
    else
        qemu_alive=no
        kill -0 "$QEMU_PID" 2>/dev/null && qemu_alive=yes
        printf 'GUEST_READINESS_FAILED virtualization=%s timeout_seconds=%s qemu_alive=%s\n' \
            "$VM_VIRTUALIZATION" "$VM_READY_TIMEOUT_SECONDS" "$qemu_alive" >&2
    fi
    tail -80 "$VM_DIR/console.log"
    exit 1
}
printf 'VM target=%s arch=%s virtualization=%s host_kernel=%s host_arch=%s\n' \
    "$VM_DISTRO" "$VM_ARCH" "$VM_VIRTUALIZATION" "$(uname -r)" "$(uname -m)"
printf 'host_distribution='
. /etc/os-release
printf '%s %s\n' "$ID" "$VERSION_ID"
printf 'host_pid1='
cat /proc/1/comm
printf 'host_virtualization='
systemd-detect-virt --vm || true
printf 'host_cgroup_controllers='
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || printf 'unavailable\n'
if [[ $VM_ARCH == amd64 ]]; then qemu-system-x86_64 --version | head -1; else qemu-system-aarch64 --version | head -1; fi
# shellcheck disable=SC2016
"${SSH[@]}" 'printf "guest_distribution="; . /etc/os-release; printf "%s %s\n" "$ID" "$VERSION_ID"; printf "guest_architecture="; dpkg --print-architecture; printf "guest_kernel="; uname -r; printf "guest_pid1="; cat /proc/1/comm; printf "guest_virtualization="; systemd-detect-virt --vm || true; printf "cgroup_controllers="; cat /sys/fs/cgroup/cgroup.controllers; printf "systemd_state="; systemctl is-system-running || true'
printf 'PASS: disposable %s %s VM booted and cloud-init completed\n' "$VM_DISTRO" "$VM_ARCH"
if [[ ${VM_PACKAGE_ONLY:-0} == 1 ]]; then
    [[ -f ${VM_DEB_PATH:-} ]] || {
        printf 'VM_DEB_PATH must identify the package built for this run\n' >&2
        exit 1
    }
    base64 -w0 "$VM_DEB_PATH" | "${SSH[@]}" 'base64 -d | sudo tee /var/tmp/vpsfortify.deb >/dev/null'
    tar -czf "$VM_DIR/package-tests.tgz" debian/ci/package_lifecycle.sh tests/integration/security_boundary.py tests/integration/quota_fixture.py examples/security-policy.json
    base64 -w0 "$VM_DIR/package-tests.tgz" | "${SSH[@]}" 'base64 -d | sudo tee /var/tmp/vpsfortify-package-tests.tgz >/dev/null'
    "${SSH[@]}" 'sudo bash -s' <<'GUEST'
set -Eeuo pipefail
sudo install -d /opt/tests/integration /opt/examples /opt/debian/ci
sudo tar -xzf /var/tmp/vpsfortify-package-tests.tgz -C /opt
snapshot() {
    for path in /etc/ssh/sshd_config /etc/nftables.conf /etc/passwd /etc/group; do
        if [[ -f $path ]]; then sha256sum "$path"; else printf 'missing %s\n' "$path"; fi
    done
    nft list ruleset
    # Runtime-activated helpers can stop during tests; compare persistent unit files.
    systemctl list-unit-files --no-legend | awk '$1 ~ /\.(service|timer|slice)$/ { print }'
}
before=$(snapshot)
package_version=$(dpkg-deb -f /var/tmp/vpsfortify.deb Version)
package_arch=$(dpkg-deb -f /var/tmp/vpsfortify.deb Architecture)
[[ $package_arch == "$(dpkg --print-architecture)" ]]
dpkg-deb -f /var/tmp/vpsfortify.deb Package Version Architecture Depends
sudo bash /opt/debian/ci/package_lifecycle.sh /var/tmp/vpsfortify.deb "$package_version" "$package_arch"
[[ $before == "$(snapshot)" ]] || {
    printf 'Package lifecycle changed protected host configuration, accounts, firewall rules, or running services\n' >&2
    exit 1
}
test -f /var/lib/vpsfortify/runs/20261205T000000Z-0123456789abcdef/manifest.json
# The synthetic pending record was verified and preserved by removal and purge.
# Remove only this disposable test fixture before the independent clean install.
rm -- /var/lib/vpsfortify/runs/20261205T000000Z-0123456789abcdef/manifest.json
rmdir /var/lib/vpsfortify/runs/20261205T000000Z-0123456789abcdef
rm -f -- /var/lib/vpsfortify/state/execution.lock
rmdir /var/lib/vpsfortify/runs /var/lib/vpsfortify/state /var/lib/vpsfortify
unshare --net -- bash -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y /var/tmp/vpsfortify.deb'
[[ $(dpkg-query -W -f='${Version}|${Status}' vpsfortify) == "$package_version|install ok installed" ]]
[[ -x /usr/bin/vpsfortify && -d /usr/share/vpsfortify && -d /usr/share/doc/vpsfortify ]]
[[ $(dpkg-query -W -f='${Architecture}' vpsfortify) == "$package_arch" ]]
after_install=$(snapshot)
[[ $before == "$after_install" ]] || {
    printf 'Installed package changed protected host configuration, accounts, firewall rules, or running services\n' >&2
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
/usr/bin/vpsfortify --version
/usr/bin/vpsfortify --help >/dev/null
/usr/bin/vpsfortify plan >/dev/null
/usr/bin/vpsfortify scanner health --format json >/var/tmp/vpsfortify-scanners.json
python3 -I -S -c 'import json; records=json.load(open("/var/tmp/vpsfortify-scanners.json")); assert any(x["name"]=="native" and x["status"]=="available" for x in records); optional=[x for x in records if x["name"]!="native"]; assert optional and all(x["status"]=="not-installed" for x in optional), optional; print("PASS: optional scanner integrations correctly reported not installed")'
printf '0\n' | TERM=dumb script -qec /usr/bin/vpsfortify /dev/null > /var/tmp/vpsfortify-tui.log
grep -F 'Experimental alpha' /var/tmp/vpsfortify-tui.log
printf 'resource_test_memory_bytes='; awk '/MemTotal:/ {print $2 * 1024}' /proc/meminfo
printf 'resource_test_installed_size_kib='; dpkg-query -W -f='${Installed-Size}\n' vpsfortify
printf 'resource_test_package_disk='; du -sb /usr/share/vpsfortify /usr/bin/vpsfortify
printf 'resource_test_temp_before='; df -B1 /tmp | tail -1
set +e
/usr/bin/time -v -o /var/tmp/vpsfortify-audit.time /usr/bin/vpsfortify audit --module ssh,firewall --format json >/var/tmp/vpsfortify-audit.json
audit_status=$?
set -e
printf 'resource_test_audit_exit=%s\n' "$audit_status"
cat /var/tmp/vpsfortify-audit.time
printf 'resource_test_temp_after='; df -B1 /tmp | tail -1
[[ $audit_status == 0 || $audit_status == 2 || $audit_status == 3 ]]
for path in /etc/vpsfortify /var/lib/vpsfortify /var/lib/vpsfortify-workers; do
    [[ ! -e $path ]] || { printf 'Read-only package command created toolkit state: %s\n' "$path" >&2; exit 1; }
done
after_audit=$(snapshot)
if [[ $before != "$after_audit" ]]; then
    printf '%s\n' "$before" > /var/tmp/vpsfortify-before-audit.txt
    printf '%s\n' "$after_audit" > /var/tmp/vpsfortify-after-audit.txt
    diff -u /var/tmp/vpsfortify-before-audit.txt /var/tmp/vpsfortify-after-audit.txt >&2 || true
    printf 'Installed read-only audit unexpectedly changed protected host controls\n' >&2
    exit 1
fi
sudo touch /vpsfortify-disposable
sudo python3 -I -S /opt/tests/integration/quota_fixture.py
sudo python3 -I -S /opt/tests/integration/security_boundary.py
after_security=$(snapshot)
before_without_polkit=$(printf '%s\n' "$before" | sed '/polkit\.service/d')
after_without_polkit=$(printf '%s\n' "$after_security" | sed '/polkit\.service/d')
if [[ $before_without_polkit != "$after_without_polkit" ]]; then
    printf '%s\n' "$before" > /var/tmp/vpsfortify-before-security.txt
    printf '%s\n' "$after_security" > /var/tmp/vpsfortify-after-security.txt
    diff -u /var/tmp/vpsfortify-before-security.txt /var/tmp/vpsfortify-after-security.txt >&2 || true
    printf 'Installed read-only/security validation unexpectedly changed protected host controls\n' >&2
    exit 1
fi
polkit_before=$(printf '%s\n' "$before" | grep -F 'polkit.service' || true)
polkit_after=$(printf '%s\n' "$after_security" | grep -F 'polkit.service' || true)
if [[ $polkit_before != "$polkit_after" ]]; then
    if [[ -z $polkit_before && -n $polkit_after ]]; then
        printf 'NOTE: systemd security test activated polkit.service; enabled_state='; systemctl is-enabled polkit.service || true
    else
        printf 'Systemd security test unexpectedly changed polkit.service state\n' >&2
        exit 1
    fi
fi
printf 'PASS: installed Debian package offline install, CLI/TUI, read-only assessment, optional scanner absence, kernel-backed worker/quota boundary checks, and host-state snapshots\n'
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
"${SSH[@]}" 'printf "ADMIN_USER=vfadmin\nROLLBACK_SECONDS=180\nFIREWALL_REVIEWED=yes\nSERVICE_REVIEWED=yes\n" | sudo tee /root/reviewed.conf >/dev/null'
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
"${SSH[@]}" 'sudo vpsfortify harden --module fail2ban --config /root/reviewed.conf --approve'
"${SSH[@]}" 'set -euo pipefail; sudo fail2ban-client set sshd banip 192.0.2.123 >/dev/null; sudo nft list ruleset | grep 192.0.2.123 >/dev/null; sudo fail2ban-client set sshd unbanip 192.0.2.123 >/dev/null'
"${SSH[@]}" 'sudo vpsfortify harden --module updates --config /root/reviewed.conf --approve'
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
