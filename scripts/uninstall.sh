#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
((EUID == 0)) || exit 1
if [[ -f /etc/vpsfortify/units.json ]]; then
    printf 'Revoke autonomous services and explicitly remove dedicated accounts before uninstall; policy and data are retained.\n' >&2
    exit 1
fi
if systemctl list-timers --all --no-legend 'vpsfortify-rollback-*' | grep vpsfortify >/dev/null; then
    printf 'Refusing uninstall while rollback timers exist\n' >&2
    exit 1
fi
if [[ -d /var/lib/vpsfortify/runs ]]; then
    printf 'Review and roll back active controls before removing code. Backups retained.\n' >&2
    exit 1
fi
[[ $(readlink /usr/local/bin/vpsfortify) == /usr/local/lib/vpsfortify/bin/vpsfortify ]] || exit 1
rm -- /usr/local/bin/vpsfortify
[[ ! -L /usr/local/lib/vpsfortify && -d /usr/local/lib/vpsfortify ]] || exit 1
rm -rf -- /usr/local/lib/vpsfortify
