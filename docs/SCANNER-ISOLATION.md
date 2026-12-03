# Scanner execution policies

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](VALIDATION.md),
> [STORAGE.md](STORAGE.md) and [LIMITATIONS.md](LIMITATIONS.md).

Every job uses a distinct root-approved ID. Ordinary scanner identities are separate
from the `vpsfortify` coordinator and from one another. Passwords are locked, shells are
`/usr/sbin/nologin`, homes are `/nonexistent`, and supplementary/admin groups and sudo
grants are rejected. Provisioning refuses unrelated pre-existing accounts/groups.

| Operation | Read view / writable resources | Network / privilege / coverage |
|---|---|---|
| Lynis standard | Minimal root, trusted full source and fixed no-plugin profile; own runtime/output | None, `vf-lynis`, empty capabilities; many host checks unavailable |
| Lynis comprehensive | Read-only host view; hides homes, shadow files, conventional host private keys, transaction state, runtime sockets and explicit protected directories | None, separately approved `vf-lynis-audit` with read-only DAC capability; parser clears capabilities; root-only tests can remain unavailable |
| Grype | Copied dpkg status + os-release and local validated DB; own runtime/output | None, `vf-grype`; installed package coverage only |
| YARA-X | Explicit scopes + root-owned rules, own runtime/output | None, `vf-yara-x`; no privileged default scanning |
| AIDE | Explicit scopes + trusted baseline; generated fixed config; own runtime/output | None, separate ordinary/protected audit identity and read capability; never initializes or accepts baselines during scan |
| osquery | Restricted procfs; one hardcoded SQL query; own runtime/output | None, no extensions/events/daemon; process visibility reduced |
| ClamAV | Explicit file scopes + worker DB; own runtime/output | None; recursive/content limits; signatures and memory can make job unavailable |
| Gitleaks | One explicit repository, fixed config/empty ignore file, own runtime/output | None; dir scan, full redaction, no validation of credentials |
| Grype DB / freshclam | Trusted executable, TLS trust files, own DB/runtime/output | Network enabled only for these jobs; no executable/rule/policy writes |

Every ordinary worker has an immutable mount root, private devices/IPC, restricted
procfs, no new privileges, operation-specific capabilities (empty for ordinary jobs), restricted namespaces
and syscalls, protected kernel/cgroups, no core dumps, bounded output, a oneshot deadline,
and cgroup-wide stop. Default CPU quota is 25%, task ceiling 32, and per-job memory is
128–768 MiB. An aggregate 512 MiB / 25% CPU / 96-task slice takes precedence. Disk usage
is measured, but a hard cumulative disk quota is not implemented.

Version probes use the scanner collection domain. Elevated observations clear all process
capabilities before parsing; ordinary parsers have no capabilities throughout. The administrative installer's
version probes use a minimal DynamicUser root directory; they never run scanner code
unconfined as root. Managed binary selection takes precedence over an incompatible
distribution binary. Lynis uses `--usecwd` to keep code, includes and database from the
same reviewed source tree. Only root-owned language aliases resolving within that tree
are accepted; executable/include links are refused.

Supported controls are verified by systemd before activation. Unknown/ignored settings
produce refusal rather than fallback. Service setup failure means no scan. Failure,
timeout, invalid/stale databases, unsupported versions and missing output never produce
a successful clean result. AppArmor profiles remain unimplemented.

Grype 0.122.1's status schema contains `valid: true`, `schemaVersion`, `built`, and an
optional `error`, rather than `status: "valid"`; the schema string can include its `v` prefix (observed `v6.1.10`). The adapter requires a successful
engine status check, boolean validation, schema 6, no engine error and a plausible fresh
timestamp. Checksum/schema/age validation stays enabled. See the pinned upstream
[ProviderStatus implementation](https://github.com/anchore/grype/blob/v0.122.1/grype/vulnerability/provider.go).
