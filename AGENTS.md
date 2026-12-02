# VPSFortify engineering rules

- Never store real infrastructure identifiers, credentials, or incident evidence in this repository.
- Preserve administrative access. SSH/firewall changes require a bounded independent rollback and a fresh administrative connection before commit.
- Audit must not modify host configuration or create toolkit state by default.
- Configuration is data; never source it or use eval.
- Report measured effective state and limitations; do not equate configuration writes with verified protection.
- Run `make check` in Linux. Systemd, network and reboot guarantees require disposable VM tests.
- Keep local handoff state in ignored `codex/`; consult `codex/NEXT_GOAL.md` when continuing work.
