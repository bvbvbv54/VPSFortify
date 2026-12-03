# Residual risks and release blockers

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](VALIDATION.md),
> [STORAGE.md](STORAGE.md) and [LIMITATIONS.md](LIMITATIONS.md).

- No claim covers an unrestricted root attacker, compromised kernel/systemd/runtime,
  or hostile administrator. Elevated scanners retain protected-file read capability during collection despite
  filesystem/capability restrictions.
- Autonomous Protection remediation is refused. Existing independent SSH/firewall
  confirmation is preserved; an unattended job cannot supply that confirmation.
- Maintenance does not configure or prove success of distribution security updates.
  Existing OS policy is retained. Malware-rule refresh is still an administrative operation.
- Legacy rule compilation/database operations need full migration to the new workers.
  The compatibility wrapper drops privileges and may refuse access to old root-only state.
  Root external scan orchestration is intentionally refused during that migration.
- Whole-profile multi-scanner orchestration, container-archive parity, complete protected
  AIDE baseline provisioning, scanner-specific AppArmor profiles, and all-scanner positive
  compatibility tests are incomplete.
- Worker reports are worker-writable. There is no independently signed report custody,
  secure cross-worker publication, remote notification or compromise-resistant clean-scan
  conclusion. A failed startup can leave an older report: check service status/timestamps.
- Aggregate memory/CPU/tasks are bounded; disk has no hard aggregate quota. Database
  jobs can exceed small-server practical budgets and must fail without a clean result.
- Root-owned inventory is an administrative record, not upstream attestation. GitHub
  HTTPS release digests / tag commit matching are not verified release signatures. No
  automatic execution of unverified downloaded executables is permitted, but upstream
  compromise remains a trust assumption.
- Distribution compatibility is not proven by recognition. Unsupported systemd/kernel
  isolation fails rather than reverting to unconfined root. AppArmor compatibility is
  unverified.
- Pending rollback timers are transient across reboot. Never reboot or replace the code
  during a pending native transaction. Boot-persistent pending rollback and broader
  failure-injection matrices remain open.
- Production observational tests are not installation/deployment validation. No separate
  disposable real VPS has been supplied. Persistent real-VPS release acceptance remains open.
