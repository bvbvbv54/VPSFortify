#!/bin/bash
set -Eeuo pipefail

DEB_FILE=${1:?path to candidate .deb is required}
DEB_VERSION=${2:?candidate Debian version is required}
BUILD_ARCH=${3:?binary architecture is required}

[[ -f $DEB_FILE ]]
[[ $(dpkg-deb -f "$DEB_FILE" Package) == vpsfortify ]]
[[ $(dpkg-deb -f "$DEB_FILE" Version) == "$DEB_VERSION" ]]
[[ $(dpkg-deb -f "$DEB_FILE" Architecture) == "$BUILD_ARCH" ]]

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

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
[[ -z $(dpkg --audit) ]]

apt-get install -y "$work/vpsfortify-synthetic-predecessor.deb"
[[ $(dpkg-query -W -f='${Version}' vpsfortify) == "$fixture_version" ]]

# An in-flight privileged operation also blocks replacing the code it uses.
install -d -m 0700 /var/lib/vpsfortify/state
install -m 0600 /dev/null /var/lib/vpsfortify/state/execution.lock
exec 8>/var/lib/vpsfortify/state/execution.lock
flock -n 8
if apt-get install -y "$DEB_FILE" >"$work/active-upgrade.log" 2>&1; then
    cat "$work/active-upgrade.log" >&2
    echo 'upgrade unexpectedly proceeded during an active administrative operation' >&2
    exit 1
fi
grep -F 'an administrative operation is active' "$work/active-upgrade.log"
[[ $(dpkg-query -W -f='${Version}|${Status}' vpsfortify) == "$fixture_version|install ok installed" ]]
exec 8>&-
[[ -z $(dpkg --audit) ]]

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
grep -F 'upgrade refused because protected state needs review' "$work/pending-upgrade.log"
grep -F 'VPSFortify upgrade refused:' "$work/pending-upgrade.log"
grep -F 'the installed version refused this upgrade' "$work/pending-upgrade.log"
[[ $(dpkg-query -W -f='${Version}|${Status}' vpsfortify) == "$fixture_version|install ok installed" ]]
[[ $(sha256sum "/var/lib/vpsfortify/runs/$run_id/manifest.json" | cut -d' ' -f1) == "$manifest_hash" ]]
[[ -z $(dpkg --audit) ]]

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
[[ ! -e /usr/bin/vpsfortify && ! -e /usr/share/vpsfortify ]]
[[ -f "/var/lib/vpsfortify/runs/$run_id/manifest.json" ]]
[[ -z $(dpkg --audit) ]]

printf 'PASS: synthetic predecessor upgrade refusal/recovery, standalone coexistence refusal, remove and purge with retained recovery state\n'
