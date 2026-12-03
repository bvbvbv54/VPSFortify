# Changelog

## Unreleased alpha improvements

- Organize terminal workflows around assessment, preview, hardening, scanners, schedules,
  reporting and recovery. Run menu operations in separate CLI processes.
- Add contextual help, offline manual and static Bash completion; reject unused arguments.
- Add compact result counts, terminal wrapping and safer Markdown/HTML/control rendering.
- Make dependency inventory metadata-only; add readable output and explicit unknown readiness.
- Require explicit approval for monitoring baseline creation and timer disable.
- Count skipped native checks as incomplete (exit 3). Preserve JSON fields; add summary counts.
- Replace terminal presentation and shorten README; organize user and historical assurance docs.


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
