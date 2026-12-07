#!/bin/bash
set -Eeuo pipefail

DEB_FILE=${1:?path to candidate .deb is required}
DEB_VERSION=${2:?candidate Debian version is required}
BUILD_ARCH=${3:?binary architecture is required}

[[ -f $DEB_FILE ]]
[[ $(dpkg-deb -f "$DEB_FILE" Package) == vpsfortify ]]
[[ $(dpkg-deb -f "$DEB_FILE" Version) == "$DEB_VERSION" ]]
[[ $(dpkg-deb -f "$DEB_FILE" Architecture) == "$BUILD_ARCH" ]]

# These lifecycle checks must not depend on cloud-init having provisioned each
# validation helper through its package list.
DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y adequate debsums
command -v adequate >/dev/null
command -v debsums >/dev/null

work=$(mktemp -d)
lock_pid=''
cleanup() {
    if [[ -n $lock_pid ]]; then
        kill "$lock_pid" 2>/dev/null || true
        wait "$lock_pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
snapshot_controls() {
    for path in /etc/ssh/sshd_config /etc/nftables.conf /etc/passwd /etc/group; do
        if [[ -f $path ]]; then sha256sum "$path"; else printf 'missing %s\n' "$path"; fi
    done
    if command -v nft >/dev/null 2>&1; then nft list ruleset; fi
    if [[ -d /run/systemd/system ]]; then
        # Package transactions can start and stop transient helpers; compare
        # persistent unit configuration, not the momentary active-service set.
        systemctl list-unit-files --no-legend | awk '$1 ~ /\.(service|timer|slice)$/ { print }'
    fi
}
controls_before=$(snapshot_controls)

# Build a synthetic predecessor from the candidate payload and model the prior
# package's prerm guard. It exercises dpkg's failed-upgrade recovery path; it is
# a test fixture, not a published VPSFortify version.
fixture_version="${DEB_VERSION%-*}-0~ci1"
dpkg-deb --raw-extract "$DEB_FILE" "$work/fixture"
sed -i "s/^Version:.*/Version: $fixture_version/" "$work/fixture/DEBIAN/control"
rm -f "$work/fixture/DEBIAN/preinst" "$work/fixture/DEBIAN/postrm"
# Model the prior guard, which protected transaction manifests but did not yet
# inspect the in-flight execution lock. This keeps the preinst regression real.
python3 - "$work/fixture/usr/share/vpsfortify/scripts/package_guard.py" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
start = source.index("    operation_lock = Path(")
end = source.index("    units = Path(", start)
path.write_text(source[:start] + source[end:])
PY
cat >"$work/fixture/DEBIAN/prerm" <<'OLD_PRERM'
#!/bin/sh
set -eu
case "${1:-}" in
    remove|upgrade|deconfigure|failed-upgrade|disappear)
        python3 -I -S /usr/share/vpsfortify/scripts/package_guard.py
        ;;
esac
exit 0
OLD_PRERM
chmod 0755 "$work/fixture/DEBIAN/prerm"
dpkg-deb --build "$work/fixture" "$work/vpsfortify-synthetic-predecessor.deb"
[[ $(dpkg-deb -f "$work/vpsfortify-synthetic-predecessor.deb" Version) == "$fixture_version" ]]
dpkg --compare-versions "$fixture_version" lt "$DEB_VERSION"

# A Debian package must not shadow an existing standalone /usr/local install.
install -d -m 0755 /usr/local/lib/vpsfortify
printf '%s\n' 'synthetic standalone install' >/usr/local/lib/vpsfortify/fixture
ln -s /usr/local/lib/vpsfortify/bin/vpsfortify /usr/local/bin/vpsfortify
if apt-get install -y "$DEB_FILE" >"$work/conflict-install.log" 2>&1; then
    cat "$work/conflict-install.log" >&2
    echo 'package unexpectedly installed beside the standalone installation' >&2
    exit 1
fi
grep -F 'refusing to install beside a standalone /usr/local installation' "$work/conflict-install.log"
grep -F 'synthetic standalone install' /usr/local/lib/vpsfortify/fixture
rm -- /usr/local/bin/vpsfortify /usr/local/lib/vpsfortify/fixture
rmdir /usr/local/lib/vpsfortify
audit_output=$(dpkg --audit)
if [[ -n $audit_output ]]; then
    printf 'dpkg audit after the refused standalone-conflict install:\n%s\n' "$audit_output" >&2
    dpkg-query -W -f='candidate_status=${Status} candidate_version=${Version}\n' vpsfortify >&2 || true
    exit 1
fi
controls_after=$(snapshot_controls)
if [[ $controls_before != "$controls_after" ]]; then
    printf '%s\n' 'protected controls changed during the refused standalone-conflict install' >&2
    diff -u <(printf '%s\n' "$controls_before") <(printf '%s\n' "$controls_after") >&2 || true
    exit 1
fi

apt-get install -y "$work/vpsfortify-synthetic-predecessor.deb"
[[ $(dpkg-query -W -f='${Version}' vpsfortify) == "$fixture_version" ]]

# An in-flight privileged operation also blocks replacing the code it uses.
install -d -m 0700 /var/lib/vpsfortify/state
install -m 0600 /dev/null /var/lib/vpsfortify/state/execution.lock
python3 - /var/lib/vpsfortify/state/execution.lock "$work/lock-held" <<'PY' &
import fcntl
import os
from pathlib import Path
import sys
import time

fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
Path(sys.argv[2]).write_text(str(os.getpid()))
time.sleep(300)
PY
lock_pid=$!
for _ in {1..50}; do
    [[ -f $work/lock-held ]] && break
    kill -0 "$lock_pid" 2>/dev/null || {
        echo 'could not establish the synthetic active-operation lock' >&2
        exit 1
    }
    sleep 0.1
done
[[ -f $work/lock-held ]]
if apt-get install -y "$DEB_FILE" >"$work/active-upgrade.log" 2>&1; then
    cat "$work/active-upgrade.log" >&2
    echo 'upgrade unexpectedly proceeded during an active administrative operation' >&2
    exit 1
fi
grep -F 'an administrative operation is active' "$work/active-upgrade.log"
active_upgrade_status=$(dpkg-query -W -f='${Version}|${Status}' vpsfortify)
printf 'active_upgrade_package_status=%s\n' "$active_upgrade_status"
[[ $active_upgrade_status == "$fixture_version|install ok installed" ]] || {
    dpkg --audit >&2
    echo 'refused active-operation upgrade left the package in an unexpected state' >&2
    exit 1
}
printf 'PASS: active-operation upgrade refused with the predecessor still installed\n'
kill "$lock_pid"
wait "$lock_pid" 2>/dev/null || true
lock_pid=''
dpkg --configure -a || {
    dpkg --audit >&2
    echo 'dpkg recovery after refused active-operation upgrade failed' >&2
    exit 1
}
[[ -z $(dpkg --audit) ]]
printf 'PASS: dpkg remains consistent after the refused upgrade\n'
[[ $controls_before == "$(snapshot_controls)" ]]
printf 'PASS: protected host controls unchanged after active-operation refusal\n'

run_id=20261205T000000Z-0123456789abcdef
install -d -m 0700 "/var/lib/vpsfortify/runs/$run_id"
printf '{"status":"pending"}\n' >"/var/lib/vpsfortify/runs/$run_id/manifest.json"
chmod 0600 "/var/lib/vpsfortify/runs/$run_id/manifest.json"
manifest_hash=$(sha256sum "/var/lib/vpsfortify/runs/$run_id/manifest.json" | cut -d' ' -f1)

# The upgrade guard must reject the new files and leave the predecessor usable.
if apt-get install -y "$DEB_FILE" >"$work/pending-upgrade.log" 2>&1; then
    cat "$work/pending-upgrade.log" >&2
    echo 'upgrade unexpectedly proceeded with an unresolved transaction' >&2
    exit 1
fi
for expected in \
    'VPSFortify upgrade refused:' \
    'the installed version refused this upgrade'; do
    grep -F "$expected" "$work/pending-upgrade.log" || {
        cat "$work/pending-upgrade.log" >&2
        printf 'missing expected pending-transaction diagnostic: %s\n' "$expected" >&2
        exit 1
    }
done
[[ $(dpkg-query -W -f='${Version}|${Status}' vpsfortify) == "$fixture_version|install ok installed" ]]
[[ $(sha256sum "/var/lib/vpsfortify/runs/$run_id/manifest.json" | cut -d' ' -f1) == "$manifest_hash" ]]
dpkg --configure -a
[[ -z $(dpkg --audit) ]]
printf 'PASS: dpkg remains consistent after pending-transaction upgrade refusal\n'

# A verified transaction permits upgrade; ordinary removal then remains possible.
sed -i 's/"pending"/"committed"/' "/var/lib/vpsfortify/runs/$run_id/manifest.json"
chmod 0600 "/var/lib/vpsfortify/runs/$run_id/manifest.json"
apt-get install -y "$DEB_FILE"
[[ $(dpkg-query -W -f='${Version}|${Status}' vpsfortify) == "$DEB_VERSION|install ok installed" ]]
adequate vpsfortify
debsums --silent vpsfortify
vpsfortify --version
[[ -z $(dpkg --audit) ]]

sed -i 's/"committed"/"pending"/' "/var/lib/vpsfortify/runs/$run_id/manifest.json"
chmod 0600 "/var/lib/vpsfortify/runs/$run_id/manifest.json"
pending_hash=$(sha256sum "/var/lib/vpsfortify/runs/$run_id/manifest.json" | cut -d' ' -f1)
apt-get remove -y vpsfortify >"$work/remove.log" 2>&1
grep -F 'package code will be removed' "$work/remove.log"
[[ ! -e /usr/bin/vpsfortify && ! -e /usr/share/vpsfortify ]]
[[ -f "/var/lib/vpsfortify/runs/$run_id/manifest.json" ]]
[[ $(sha256sum "/var/lib/vpsfortify/runs/$run_id/manifest.json" | cut -d' ' -f1) == "$pending_hash" ]]
[[ -z $(dpkg --audit) ]]

# Reinstallation is available for recovery. Purge removes package files but
# reports and preserves administrator-owned transaction state.
apt-get install -y "$DEB_FILE"
[[ -f "/var/lib/vpsfortify/runs/$run_id/manifest.json" ]]
apt-get purge -y vpsfortify >"$work/purge.log" 2>&1
grep -F 'retained administrator data at /var/lib/vpsfortify' "$work/purge.log"
printf 'post_purge_package_status='
dpkg-query -W -f='${Status}|${Version}\n' vpsfortify 2>&1 || true
for path in /usr/bin/vpsfortify /usr/share/vpsfortify "/var/lib/vpsfortify/runs/$run_id/manifest.json"; do
    if [[ -e $path || -L $path ]]; then
        ls -ld -- "$path"
    else
        printf 'absent %s\n' "$path"
    fi
done
if audit_after_purge=$(dpkg --audit 2>&1); then
    audit_after_purge_status=0
else
    audit_after_purge_status=$?
fi
printf 'dpkg_audit_after_purge_exit=%s\n' "$audit_after_purge_status"
if [[ -n $audit_after_purge ]]; then
    printf 'dpkg audit after purge:\n%s\n' "$audit_after_purge" >&2
fi
[[ ! -e /usr/bin/vpsfortify && ! -e /usr/share/vpsfortify ]]
[[ -f "/var/lib/vpsfortify/runs/$run_id/manifest.json" ]]
[[ $audit_after_purge_status == 0 ]]
[[ -z $audit_after_purge ]]
controls_after=$(snapshot_controls)
if [[ $controls_before != "$controls_after" ]]; then
    printf '%s\n' 'package lifecycle changed protected host configuration, accounts, firewall rules, or persistent unit files' >&2
    diff -u <(printf '%s\n' "$controls_before") <(printf '%s\n' "$controls_after") >&2 || true
    exit 1
fi

printf 'PASS: synthetic predecessor upgrade refusal/recovery, standalone coexistence refusal, remove and purge with retained recovery state\n'
