# v0.1.0-alpha.1

An experimental engineering alpha for evaluation on disposable Ubuntu 24.04 systems.
This is not a production-ready release. Installation does not create accounts or jobs.

- Integrates native transactional hardening and restricted scanner execution.
- Adds workflow-oriented terminal navigation, contextual help, man page and Bash completion.
- Makes scanner inventory metadata-only and labels unknown job readiness.
- Improves finding summaries and escaped terminal/Markdown/HTML reports.
- Requires approval for monitor baseline/disable; skipped native checks return incomplete.
- Includes an indexed user manual and reproducible terminal capture sources.
- Preserves independent SSH confirmation, timed rollback and protected backups.
- Requires kernel-enforced UID byte/inode quotas before autonomous jobs can activate.
- Makes identical installation a verified no-op; changed installations require review.
- Includes reproducible source/install archives, checksums and a source/external-engine SBOM.

See [VALIDATION.md](https://github.com/bvbvbv54/VPSFortify/blob/v0.1.0-alpha.1/docs/VALIDATION.md) for final evidence and [LIMITATIONS.md](https://github.com/bvbvbv54/VPSFortify/blob/v0.1.0-alpha.1/docs/LIMITATIONS.md)
for experimental features, unsupported remediation, scanner coverage and platform limits.
Third-party scanners are optional and are not bundled. Existing unrestricted root access
is outside the protection claim. Evaluate in a disposable VM before any server use.
