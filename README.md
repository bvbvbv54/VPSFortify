# VPSFortify

VPSFortify is an open-source Linux VPS security assessment and hardening toolkit. It audits effective host settings, reports observed findings and limitations, and provides guarded, reversible workflows for selected security controls.

**Status: development release `0.1.0-dev`.** This project is not a production-ready security product. No Linux distribution is currently declared fully supported. Review the [implementation status](docs/STATUS.md), [testing requirements](docs/TESTING.md), and [security policy](SECURITY.md) before use.

## Features

- Read-only audits for SSH, users, firewall, Fail2ban, updates, exposure, TLS, secrets metadata, backups, integrity, monitoring, and recovery planning.
- Guarded SSH and standalone nftables hardening with backups, a bounded automatic rollback, and confirmation through a fresh administrative SSH connection.
- Terminal, JSON, Markdown, and HTML reports that keep unknown and unsupported checks visible.
- Optional security scanners with separate install, database update, rule import, and scan commands. Scans do not install tools, update databases, remediate findings, quarantine files, or upload reports.

Scanner execution now uses dedicated identities and administrator-approved autonomous jobs. See [security architecture](docs/SECURITY-ARCHITECTURE.md), [installation](docs/INSTALLATION-SECURITY.md), and the [acceptance report](docs/SECURITY-ASSURANCE.md). Grype and both restricted Lynis modes have measured Ubuntu VM results; remaining release gates are explicit.

## Requirements

- Linux, Bash 4.4 or newer, Python 3, and standard Linux utilities.
- systemd is required for automatic rollback and isolated execution of external scanners.
- External scanner installation currently supports APT packages and reviewed upstream release assets. Host package and service behavior varies by distribution.

VPSFortify recognizes several Debian and RHEL-family systems, but detection does not mean that a distribution or feature has passed the required compatibility tests.

## Install from source

Download a reviewed source archive and verify its SHA-256 checksum through a trusted channel. A checksum does not authenticate who published an archive; signed releases are not yet available.

```sh
sha256sum -c SHA256SUMS
tar -xzf vpsfortify-0.1.0-dev.tar.gz
cd vpsfortify-0.1.0-dev
sudo bash scripts/install.sh
vpsfortify --help
```

Review the source before installing it as root. The installer refuses to replace an existing installation. Do not update or remove installed code while a rollback timer is pending.

## Common commands

```sh
# Read-only assessment; no persistent toolkit state by default
vpsfortify audit
vpsfortify audit --format json
vpsfortify report --format html > report.html

# Review a proposed change without applying it
vpsfortify plan --profile recommended --config examples/config.conf
vpsfortify harden --dry-run --config examples/config.conf

# Scanner inventory and a quick native audit
vpsfortify scanner list
vpsfortify scanner health
sudo vpsfortify scanner scan --profile quick --format json
```

Audit configuration is strict `KEY=value` data. It is never evaluated as shell code. Read [examples/config.conf](examples/config.conf) and review all application ports before proposing firewall changes.

## Hardening safeguards

Hardening changes require explicit approval and run with backups and a bounded rollback. SSH and firewall changes preserve the current SSH port and refuse unsupported access topologies. The command prints a confirmation instruction that must be completed from a fresh, independent administrative SSH connection. Keep the original session open and ensure provider console access is available.

Existing UFW/firewalld policies, custom firewall tables, container or VPN networking, forwarding, socket-activated SSH, port migration, and external SSH key providers require manual review and are refused by automatic apply. Package upgrades and externally performed operations cannot be rolled back by VPSFortify.

## Security scanner examples

External scanners and parsers run under dedicated non-root identities. An administrator
approves fixed root-owned policy jobs once; systemd timers then run them unattended.
Elevated observation jobs use a separate audit identity and a read-only DAC capability,
which is cleared before output parsing. No scanner identity receives sudo authority.

```sh
vpsfortify security validate examples/security-policy.json
# Review and install a root-owned policy copy first; installation is explicit.
sudo vpsfortify security apply /root/reviewed-vpsfortify.json --approve
vpsfortify security show
sudo vpsfortify security run public-metadata
sudo vpsfortify security report public-metadata
sudo vpsfortify security disable
```

The sample policy runs only public metadata observations. Add individually reviewed
scanner jobs, trusted executables/rules, scopes, limits and schedules as documented in
[SCANNER-ISOLATION.md](docs/SCANNER-ISOLATION.md). Scanner installation remains a separate
administrator operation. Legacy external `scanner scan --profile full` and similar
root orchestration are refused during migration; no unrestricted-root fallback exists.
Legacy rule/baseline/update command parity is incomplete and is a release blocker.

Grype updates require 8 GiB free headroom and disk-backed private scratch. File/output
budgets do not provide a hard aggregate disk quota. AIDE baselines require independent
administrator trust. ClamAV scanning exceeds this build's small-server aggregate budget
and is refused. Protection remediation is not yet enabled.

Scanner matches are indicators, not proof of compromise or exploitability. A clean scan does not prove that a host is free of malware. Reports may contain sensitive system paths and security metadata; keep them private.

## Development

Run checks on Linux:

```sh
make check
make container-test
make release
```

Disposable VM tests are required for systemd, networking, reboot, package, SSH, and scanner guarantees. See [docs/TESTING.md](docs/TESTING.md) for current evidence and outstanding tests. Public bug reports should follow [SECURITY.md](SECURITY.md); see [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes.

## License

VPSFortify is distributed under the MIT License; see [LICENSE](LICENSE). Optional third-party scanner licenses are listed in [docs/SCANNERS.md](docs/SCANNERS.md). Scanner engines are installed separately and are not bundled in the VPSFortify source archive.
