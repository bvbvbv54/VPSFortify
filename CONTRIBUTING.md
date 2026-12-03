# Contributing

Use synthetic fixtures and documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32). Never include production hosts, keys, identities or logs.

Run `make container-test`. Add behavior tests for privileged boundaries, failure paths, idempotence
and rollback. Keep configuration data-only and module dispatch allowlisted. Add a verification method
that observes effective state for each control; configuration text alone is insufficient.

Test systemd, SSH connectivity, firewall traversal and reboot behavior in disposable VMs. Record exact
versions and limitations. Do not mark a distribution supported from container tests alone. Discuss
disruptive behavior and document required approvals. Never use a live production workload for destructive
or lockout-prone tests.

Use `make check` on Linux and `python3 scripts/check_release.py` for documentation,
policy, archive-mode and reproducibility checks. Run both disposable VM suites before
changing privileged behavior. The repository uses SHA-256 Git objects; preserve upstream
history and use a compatible Git client. The maintainer workflow is in docs/MAINTAINING.md.
Please follow CODE_OF_CONDUCT.md. Public issues must use synthetic reproductions.
