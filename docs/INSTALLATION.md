# Installation, upgrades and removal

Evaluation target: Ubuntu 24.04 x86-64, Bash, Python 3 and systemd. Start on a disposable
VM with provider-console recovery. See [compatibility](COMPATIBILITY.md).

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends git bash python3 openssh-client procps iproute2 ca-certificates
git clone https://github.com/bvbvbv54/VPSFortify.git
cd VPSFortify
git checkout v0.1.0-alpha.1
sudo bash scripts/install.sh
vpsfortify --version
vpsfortify audit --module ssh,firewall --no-color
vpsfortify plan --profile recommended
```

Installation copies root-owned trusted code to `/usr/local/lib/vpsfortify` and creates
`/usr/local/bin/vpsfortify`. It refuses source links/special files and unsafe destination
parents. Repeating an identical trusted install verifies it without rewriting it. A
changed, foreign, writable or unexpected installation is refused. Run from reviewed source;
never pipe a network response into a root shell.

For archives, obtain the source/install archive and SHA256SUMS from the same tagged GitHub
release. Check `sha256sum -c SHA256SUMS` for the downloaded assets, extract the archive,
review it and run `sudo bash scripts/install.sh` inside its top-level directory. The install
archive omits developer tests/workflows; the source archive includes them. Checksums provide
integrity, not an independently verified publisher signature. Do not bypass a mismatch.

## Optional autonomous jobs

Accounts and service policy are separate installation operations. Review
[INSTALLATION-SECURITY.md](assurance/INSTALLATION-SECURITY.md), [STORAGE.md](STORAGE.md), trusted scanner
executables and application exclusions first. Quotas are mandatory; the sample policy will
refuse activation until storage is prepared. No blanket sudo/polkit grants are installed.

```sh
sudo vpsfortify security accounts-install
vpsfortify security validate examples/security-policy.json
sudo install -o root -g root -m 600 examples/security-policy.json /root/reviewed-vpsfortify.json
sudo vpsfortify security apply /root/reviewed-vpsfortify.json --approve
sudo vpsfortify security run public-metadata
sudo vpsfortify security report public-metadata
```

## Reviewed upgrades

There is no unattended executable self-updater. Download/check a tagged source release in
a separate directory; compare its changelog, policy schema and privileges. Disable/revoke
jobs and finish or roll back native transactions. Preserve configuration, reports and backups.
The installer refuses an in-place code change. Remove only the old code with its uninstall
script, then install the reviewed release and reapprove policies. If native run state blocks
uninstall, stop and review it: do not delete state to force an upgrade. Automated state
migration is not implemented. Scanner dependency updates are separate administrative actions.

## Removal

```sh
sudo vpsfortify security disable
sudo vpsfortify security revoke
sudo vpsfortify security accounts-remove
sudo bash /usr/local/lib/vpsfortify/scripts/uninstall.sh
```

Use the security lifecycle only if accounts/jobs were installed. Running accounts are not
removed. Dedicated data/cache directories are retained and quarantined to root before UID
deletion; unrelated accounts are never adopted or deleted. Uninstall refuses active rollback
and native run state. Code removal does not undo hardening or uninstall distribution packages.
Archive retained data explicitly before reusing account workspace names. Filesystem quota
configuration is administrator-owned and is not automatically removed.
