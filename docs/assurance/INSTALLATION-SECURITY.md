# Explicit installation and removal

> Historical evidence. Current release behavior and acceptance gates are documented in
> [VALIDATION.md](../VALIDATION.md) and [LIMITATIONS.md](../LIMITATIONS.md).

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](../VALIDATION.md),
> [STORAGE.md](../STORAGE.md) and [LIMITATIONS.md](../LIMITATIONS.md).

Review the source/release and run the existing installer as an authorized administrator.
The installer copies root-owned application code into `/usr/local/lib/vpsfortify`; it
does not silently create users or install autonomous services. Account creation is a
separate operation. It refuses an existing installation; in-place upgrades remain a
reviewed administrative task, especially while rollback timers exist.

```sh
sudo bash scripts/install.sh
vpsfortify security validate examples/security-policy.json
# Review a root-owned copy, scopes, protected directories and trusted dependencies first.
sudo install -o root -g root -m 600 examples/security-policy.json /root/reviewed-vpsfortify.json
sudo vpsfortify security accounts-install
sudo vpsfortify security apply /root/reviewed-vpsfortify.json --approve
vpsfortify security show
sudo vpsfortify security run public-metadata
```

Maintenance is the sample default only after explicit policy approval. Observer requires
`security_updates: "disabled"` and refuses DB updates. Maintenance permits approved
database jobs in UTC maintenance windows and leaves the existing distribution
unattended-update policy unchanged. Protection currently refuses nonempty remediation
authorization: autonomous reversible remediation is still a release blocker. No profile
implicitly approves SSH/firewall changes, package installation, executable updates,
account deletion, application changes or reboot.

Use `security report JOB` for a bounded sanitized report when the caller has access to
that worker directory. The administrator viewer parses after dropping root, bounds resources, and flags stale
reports by matching service invocation IDs. Reports are private by default; the coordinator cannot read the
union of worker reports. A multi-worker sanitized publication channel is not implemented.
`security run JOB` reports a start request, not measured successful completion. Inspect
the service result and the report timestamp before interpreting results.

```sh
sudo vpsfortify security disable   # policy false, timers disabled, active jobs stopped
sudo vpsfortify security revoke    # also removes only manifest-owned units
sudo vpsfortify security accounts-remove
sudo bash /usr/local/lib/vpsfortify/scripts/uninstall.sh
```

Accounts with running processes are not removed. Dedicated private groups are removed
only if still exclusively owned. Reports/state are retained and quarantined to root
before UID deletion. No recursive home removal occurs. Reinstallation refuses retained
workspaces with incompatible ownership: archive them explicitly as administrator rather
than exposing old data to a reused UID. Transaction state/backups and active native
controls continue to block code removal under the existing uninstall safety rules.

Supported policy schedules are hourly/daily/weekly, with randomized delay and persistence.
Database daily/weekly schedules use an approved UTC hour and recheck the window when
executing. Revocation removes authority for subsequent jobs and stops existing ones;
it does not undo already completed database refreshes or native administrator changes.

Do not deploy accounts, services, packages or privileged helpers to a protected
production host merely to validate this build. Full deployment tests require a separately
authorized disposable Ubuntu VPS. Test transport references and private evidence belong
outside versioned repository content.
