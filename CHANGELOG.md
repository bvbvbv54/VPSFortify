# Changelog

## 0.1.0-alpha.1

- Integrated dedicated identities, fixed autonomous policy jobs and unprivileged parsers.
- Added fail-closed ext4 byte/inode quota checks and bounded temporary mounts.
- Isolated native Python from administrator site/import settings.
- Made identical installation a verified no-op; preserved existing upgrade/removal guards.
- Added alpha documentation, real terminal captures, pinned CI and reproducible archives/SBOM.
- Production readiness remains blocked; see docs/LIMITATIONS.md. — unreleased

- Added modular CLI/TUI, strict configuration data parser and structured reporting.
- Added root-only write-ahead configuration backups, guarded apply and timed rollback.
- Added SSH, identity, firewall, Fail2ban, package, exposure, filesystem, recovery and monitoring assessments.
- Added experimental SSH/nftables/Fail2ban/update-scheduling/service/monitoring mutation paths.
- Added container behavior tests, shell tooling, CI definition and deterministic packaging.
- Production readiness remains blocked on the explicit integration matrix and incomplete capabilities.
