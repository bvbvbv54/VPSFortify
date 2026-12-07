#!/bin/bash
set -Eeuo pipefail

DEB_FILE=${1:?path to candidate .deb is required}
CLI_VERSION=${2:?expected upstream CLI version is required}
[[ -f $DEB_FILE ]]

snapshot() {
    for path in /etc/ssh/sshd_config /etc/nftables.conf /etc/passwd /etc/group; do
        if [[ -f $path ]]; then sha256sum "$path"; else printf 'missing %s\n' "$path"; fi
    done
}

before=$(snapshot)
dpkg --install "$DEB_FILE"
[[ "$before" == "$(snapshot)" ]]
[[ $(vpsfortify --version) == *"$CLI_VERSION"* ]]
vpsfortify --help >/dev/null
vpsfortify plan >/dev/null
vpsfortify scanner health --format json >/dev/null
set +e
vpsfortify audit --module ssh,firewall --format json >/dev/null
status=$?
set -e
(( status == 0 || status == 2 || status == 3 ))
if find /usr/share/vpsfortify -type d -name __pycache__ -print -quit | grep -q .; then
    printf 'runtime wrote Python bytecode into package-managed code' >&2
    exit 1
fi
for path in /etc/vpsfortify /var/lib/vpsfortify /var/lib/vpsfortify-workers; do
    [[ ! -e $path ]] || { printf 'offline package install or read-only CLI created toolkit state: %s\n' "$path" >&2; exit 1; }
done
printf 'PASS: package installation and native CLI smoke checks with the network disabled and declared dependencies preinstalled\n'
