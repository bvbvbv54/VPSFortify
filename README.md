# VPSFortify

<p align="center"><img src="docs/assets/vpsfortify.svg" width="112" alt="VPSFortify shield and recovery arrow"></p>

**Security-first Linux VPS hardening and host assessment.**
Transactional changes, independent SSH confirmation, timed rollback, and restricted scanner execution.

[![Validate](https://github.com/bvbvbv54/VPSFortify/actions/workflows/validate.yml/badge.svg)](https://github.com/bvbvbv54/VPSFortify/actions/workflows/validate.yml)
[![Release](https://img.shields.io/github/v/release/bvbvbv54/VPSFortify?include_prereleases)](https://github.com/bvbvbv54/VPSFortify/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Evaluation: Ubuntu 24.04](https://img.shields.io/badge/evaluation-Ubuntu%2024.04-orange.svg)](docs/COMPATIBILITY.md)

**v0.1.0-alpha.1 is an experimental evaluation release.** Use a disposable Ubuntu 24.04 VM first.
It is not production-ready. Autonomous remediation is disabled; several scanner policies remain experimental.
[Read the limitations](docs/LIMITATIONS.md) before installation.

## Why VPSFortify?

A server hardening change needs a recovery path. VPSFortify puts configuration backups,
health checks and independent access verification into the same transaction. An SSH or
firewall transaction stays uncommitted until a fresh administrative connection confirms it;
an independent timer restores the previous configuration when confirmation is missing.

For administrators managing small Linux servers, it brings host assessment and specialized
scanner results into a documented workflow. Scanner code runs in restricted operating-system
identities. A finding is evidence to review; it cannot authorize a privileged configuration change.

## Start with an audit

On a clean Ubuntu 24.04 system with systemd and administrative access:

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
vpsfortify
```

The installer copies trusted code. It does not create worker accounts, change SSH/firewall
configuration or enable autonomous jobs. An identical repeated installation is a verified no-op.
Audit and plan do not change host security configuration. An audit can return 2 for findings
or 3 for incomplete observations; those are meaningful results, not installation failures.
Some protected observations require a separately authorized administrative invocation.

**Configuration changes require explicit approval.** Review application ports, existing
firewall policy, the administrator identity and recovery access before hardening. Keep a
provider console available. Follow the [hardening guide](docs/HARDENING.md); do not copy
an approval command into an unattended production deployment.

## Terminal showcase

The captures below come from actual sessions in a disposable Ubuntu guest. Their text is
rendered with one terminal theme; no production output or invented findings are used.
See [capture provenance](docs/assets/README.md).

| Terminal interface | Read-only assessment |
|---|---|
| ![VPSFortify terminal menu](docs/assets/menu.png) | ![Actual host assessment](docs/assets/audit.png) |

| Plan preview | Scanner registry |
|---|---|
| ![Actual plan preview](docs/assets/plan.png) | ![Actual scanner registry](docs/assets/scanners.png) |

## Capabilities and evidence

| Capability | Behavior | Verification status |
|---|---|---|
| SSH protection | Managed configuration, syntax checks, fresh-connection confirmation | Ubuntu 24.04 disposable VM |
| Transactions | Protected write-ahead backups, validation and controlled writes | Unit and VM regressions |
| Timed rollback | Independent deadline restores unconfirmed changes | New SSH connection after rollback verified |
| Firewall | Guarded standalone nftables policy, preserved administrative access | Disposable VM and reboot |
| Fail2ban / updates | Existing package configuration and update scheduling | Synthetic ban and scheduling checks |
| Application health | Reviewed systemd drop-in and rollback on failed health check | Synthetic compatible/incompatible workloads |
| Privilege separation | Ten locked identities, fixed services, private state, no sudo grant | Effective denial/resource tests |
| Storage containment | Required per-UID byte/inode quotas; bounded temporary mounts | Fail-closed preflight and kernel denial fixture |
| Scanners | Specialized engines, normalized findings, private reports | Grype/Lynis evidence; other engines experimental |
| Reporting | Terminal, JSON, Markdown and escaped HTML | Parser/redaction and report-format tests |

Current commands, results and limits are recorded in [validation](docs/VALIDATION.md),
[integration inventory](docs/INTEGRATION-INVENTORY.md) and [scanner policies](docs/SCANNER-ISOLATION.md).

## Security architecture

```mermaid
flowchart TD
    A[Administrator] -->|ordinary use| UI[CLI / TUI]
    A -->|OS sudo authorization| H[Short-lived administrative helper]
    H -->|guarded native operations| T[Root-owned transactions and backups]
    H -->|approve fixed policy and timers| S[Root-owned systemd definitions]
    S --> C[Unprivileged coordinator]
    S --> W[Separate restricted scanner identities]
    S --> O[Separate observation identity / read-only capability]
    C --> R[Sanitized private reports]
    W --> R
    O -->|drop capability before parsing| R
    R -->|review only| UI
```

The coordinator and workers cannot edit trusted code, policy or service definitions.
Observation and modification are separate operations. Timers run approved jobs after
administrators disconnect. Ordinary workers have no capabilities; comprehensive Lynis
uses a separate non-root identity with a single read capability during collection.
No scanner receives unrestricted sudo, a root shell or a generic privileged launcher.

Persistent writable scanner storage must have enforced ext4 user quotas. Unsupported
isolation or missing quotas cause a refusal. See [storage requirements](docs/STORAGE.md).

## Transactions and recovery

```mermaid
flowchart LR
    A[Audit / plan] --> B[Validate prerequisites]
    B --> C[Administrator approval]
    C --> D[Write-ahead backup]
    D --> E[Arm independent rollback]
    E --> F[Apply controlled changes]
    F --> G[Verify configuration / health]
    G --> H[Fresh SSH connection for access-sensitive changes]
    H --> I[Confirm / commit]
    F -->|failure| R[Restore backup / verify recovery]
    G -->|failure| R
    H -->|deadline or missing confirmation| R
```

Package installation cannot be undone by configuration rollback. Pending rollback timers
are not boot-persistent: do not reboot an uncommitted transaction. A failed restoration is
reported as failed recovery. Read [backup and rollback](docs/ROLLBACK.md) before applying changes.

## Scanner ecosystem

VPSFortify integrates established tools instead of duplicating their detection engines.
Scanners are installed separately; their binaries are not bundled with this release.

| Upstream | Purpose | Identity / isolation | Modes and verification |
|---|---|---|---|
| [Lynis](https://github.com/CISOfy/lynis) | Host configuration audit | Dedicated identity; optional separate read-capability identity | Standard and comprehensive measured; comprehensive lost 18 root-reference IDs |
| [Grype](https://github.com/anchore/grype) | Package vulnerability inventory | Non-root, read-only selected inventory, private validated DB | Actual controlled-inventory scan; quota-enabled final scan retest remains experimental |
| [YARA-X](https://github.com/VirusTotal/yara-x) | Targeted file rules | Non-root, selected scopes, trusted rules | Policy and synthetic boundary fixture; real engine unverified |
| [AIDE](https://github.com/aide/aide) | File integrity | Separate standard/protected identities, trusted baseline | Experimental; protected baseline lifecycle incomplete |
| [osquery](https://github.com/osquery/osquery) | One-shot observations | Non-root, fixed SQL, no daemon or extensions | Experimental real-engine compatibility |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Selected content scanning | Non-root, separate updater network policy | Scan refused under current small-server memory budget |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Selected repository secrets | Non-root, redacted findings, no credential validation | Engine policy experimental; release sanitization uses Gitleaks separately |

Installation requires administrator approval and explicit network authorization. Executable
updates remain separate from database/rule updates. Grype checksum, schema and freshness
checks remain enabled. HTTPS release checksums are not represented as verified vendor signatures.
Legacy root multi-engine scan commands refuse external execution during migration; use
[approved policy jobs](docs/SCANNERS.md). Native quick assessment remains available.

## Compatibility and limits

Ubuntu 24.04 x86-64 with systemd is the evaluation platform. Debian and other detected
systems are unverified; RHEL/Fedora mutation adapters are incomplete. Recognition is not
support. Containers do not establish systemd, network, SSH or reboot guarantees.

The tool targets small servers with no permanent scanner daemon. Jobs share a 512 MiB,
25% CPU, 96-task ceiling; expensive scans can fail under that budget. Grype needs several
GiB of storage. Neither restricted Lynis mode is equivalent to unrestricted root coverage.

An attacker with unrestricted root access is outside the protection claim. Upstream bugs,
configuration mistakes, kernel vulnerabilities and forged worker-owned findings remain
risks. See the [threat model](docs/THREAT-MODEL.md) and [residual risks](docs/RESIDUAL-RISKS.md).

## Documentation

- [Installation, upgrades and removal](docs/INSTALLATION.md)
- [CLI, TUI, profiles and configuration](docs/USAGE.md)
- [Hardening and access safety](docs/HARDENING.md) · [Recovery](docs/ROLLBACK.md)
- [Scanner lifecycle](docs/SCANNERS.md) · [Isolation](docs/SCANNER-ISOLATION.md)
- [Privilege inventory](docs/PRIVILEGE-MODEL.md) · [Architecture](docs/SECURITY-ARCHITECTURE.md)
- [Storage quotas](docs/STORAGE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Compatibility](docs/COMPATIBILITY.md) · [Validation](docs/VALIDATION.md)
- [Maintainer release guide](docs/MAINTAINING.md)

## Contribute and report problems

Run `make check` on Linux. Use disposable VMs for hardening, networking and reboot tests.
CI runs lint, unit/security-policy tests, secret detection, local documentation links and
reproducible packaging. A separate VM workflow runs only inside new Ubuntu guests.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Report vulnerabilities through [private security reporting](https://github.com/bvbvbv54/VPSFortify/security/advisories/new).
Do not post credentials, infrastructure identifiers or production reports in issues.
See [SECURITY.md](SECURITY.md). Public bugs and feature requests have dedicated templates.

The roadmap prioritizes complete scanner lifecycle migration, measured engine compatibility,
predefined reversible remediation, upstream signatures and a dedicated real-VPS test matrix.
The [limitations](docs/LIMITATIONS.md) distinguish unsupported features from verified behavior.

---

MIT licensed. Third-party engines retain their own licenses and are credited in
[the scanner inventory](docs/SCANNERS.md) and [third-party notices](THIRD_PARTY_NOTICES.md). Built for inspectable changes and recoverable operations.
