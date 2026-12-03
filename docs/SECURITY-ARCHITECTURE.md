# Security architecture

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](VALIDATION.md),
> [STORAGE.md](STORAGE.md) and [LIMITATIONS.md](LIMITATIONS.md).

This integrated development build is **not production-ready**. See SECURITY-TESTING.md
for measured evidence and RESIDUAL-RISKS.md for gates that remain open.

The ordinary CLI/TUI runs as the invoking user. Native audit/plan remain read-only and
do not create persistent toolkit state. Administrator hardening continues through the
existing transaction engine, independent rollback timer, and fresh SSH confirmation.
Scanner findings never enter that mutation interface.

`vpsfortify security apply POLICY --approve` is an explicit root installation operation.
It validates a bounded JSON schema, trusted code/dependency paths, account ownership,
and generated systemd units. It provisions only its own accounts and creates a fixed
service/timer for each approved job. No sudoers or polkit grant is installed. A
coordinator or worker cannot modify its service executable, arguments, policy, schedule,
identity, capabilities or mount policy. systemd runs approved jobs without an interactive
administrator. There is no application root daemon or custom password mechanism.

Security domains:

| Domain | Identity and authority |
|---|---|
| CLI/TUI | Invoking user; display, audit, plan, validation and accessible reports |
| Native metadata coordinator | `vpsfortify`; fixed public metadata/hash observations |
| Ordinary scanners and parsers | A distinct `vf-ENGINE` identity for each scanner |
| Comprehensive Lynis / protected AIDE | Explicit root-policy jobs; separate audit UIDs, read-only DAC capability during collection, none during parsing |
| Administrative control | Effective root supplied by an independently authorized sudo/root session; policy/account/unit lifecycle only |
| Native hardening/recovery | Existing administrator CLI and root-owned transaction/rollback engine; no scanner authorization channel |

Ordinary workers receive an empty root-owned `RootDirectory` populated with read-only
runtime/code mounts, their explicit scopes and rules, public identity/OS metadata,
restricted procfs, and their own private writable workspace. The host root is not mounted.
RootDirectory replaced an initial tmpfs-at-root design after an effective-state canary
test showed an unrelated host path remained visible. Comprehensive Lynis deliberately
has a broader read-only host view under `vf-lynis-audit` with only `CAP_DAC_READ_SEARCH`;
specified sensitive files, homes, transaction storage, host runtime sockets, and administrator-protected application directories are hidden. Its coverage
is consequently different from a conventional root audit.

Ordinary workers have empty capabilities. Elevated observation identities receive only
`CAP_DAC_READ_SEARCH` during collection and irreversibly clear effective, permitted,
inheritable and ambient capabilities before parsing. All workers have private devices/network/IPC,
NoNewPrivileges, protected kernel/cgroups, syscall restrictions, task/memory/CPU limits,
a bounded oneshot startup deadline and cgroup-wide cancellation. Only database updaters
have network access. All jobs share a 512 MiB / 25% CPU / 96-task slice; per-job limits
can be tighter. The aggregate limit can cause scanner failure rather than guarantee
scanner completion on a busy 1 GiB server. Storage has no hard aggregate quota yet.

Version probes execute in the same worker sandbox as scans. The legacy administrative
installer uses a separate minimal DynamicUser namespace for probes. Legacy root external
scan orchestration is refused; use approved jobs. Native scans remain available. The
legacy database/rule lifecycle still needs full migration and is not a substitute for
the policy-controlled jobs.

Reports are bounded, parsed, redacted and rendered as data. Raw scanner stdout/stderr
are not retained. Workspaces are private. Small scratch space uses systemd RuntimeDirectory; large database
updates use disk-backed CacheDirectory with a same-identity, fixed-path cleanup hook.
Worker-written reports can be forged by that worker: they are not proof of host integrity
and never authorize privileged changes. An administrator viewing a private report drops
to the coordinator UID before JSON
parsing, clears supplementary groups/descriptors, sets NoNewPrivileges and bounds address
space/CPU. Stale invocation IDs and unsuccessful service state override old success reports.
Root-owned inventory records executable/rule hashes and their administrative upstream trust assumption.

Policy replacement stops owned timers/services and fails closed with `enabled=false`
if activation fails. It refuses collisions with foreign unit files. Revocation disables
the policy before stopping timers and active jobs. An error during provisioning may
leave explicitly recorded dedicated accounts; it never adopts or deletes unrelated users.
Removal quarantines retained worker directories to root before deleting accounts, preventing
future UID reuse from exposing reports. Old data must be archived by an administrator
before those workspace names can be reused.

AppArmor-specific profiles are not yet shipped or verified. Namespace/seccomp/cgroup
failures are service failures; no fallback to unrestricted root execution exists.
