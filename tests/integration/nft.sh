#!/usr/bin/env bash
# Requires an isolated network namespace, e.g. docker run --network none --cap-add NET_ADMIN.
set -Eeuo pipefail
[[ -f /vpsfortify-disposable ]] || exit 1
nft -f tests/fixtures/firewall.nft
trap 'nft delete table inet vpsfortify' EXIT
python3 modules/firewall/verify.py 22
if python3 modules/firewall/verify.py 2222; then
    printf 'FAIL: incorrect SSH allowance accepted\n' >&2
    exit 1
fi
nft flush chain inet vpsfortify input
if python3 modules/firewall/verify.py 22; then
    printf 'FAIL: missing allow rules accepted\n' >&2
    exit 1
fi
printf 'PASS: runtime nftables verifier accepts correct policy and rejects wrong SSH port/missing rules\n'
