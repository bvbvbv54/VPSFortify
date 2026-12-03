# Independent security assurance and release gate

> Historical evidence. Current release behavior and acceptance gates are documented in
> [VALIDATION.md](../VALIDATION.md) and [LIMITATIONS.md](../LIMITATIONS.md).

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](../VALIDATION.md),
> [STORAGE.md](../STORAGE.md) and [LIMITATIONS.md](../LIMITATIONS.md).

Date: 2026-12-03. **Release gate: BLOCKED. This is not production-ready.**

## Integration status

The original checkout had an unborn main branch and 66 untracked implementation files.
Their contents matched the isolated snapshot. Shared baseline `84a37bd` preserves those
files; the unified development branch is `integration/security-autonomy`. Native modules,
transaction/backup/rollback logic and existing regression tests were retained. No remote
publication or production deployment is implied by the local branch.

| Overlap | Resolution |
|---|---|
| Scanner execution | New per-engine policy jobs replace unsafe root external orchestration; legacy external profiles explicitly refuse execution |
| Version probes | Installer probes use DynamicUser/root-directory isolation; ordinary inspection never executes unconfined scanner code |
| Parsing | Existing normalized adapters retained; scanner parsing runs unprivileged; elevated observation capability is dropped before parsing |
| Privileged report viewing | Opens one authorized read-only descriptor, then launches a fresh unprivileged parser with clean environment and bounded CPU/memory |
| Installation/removal | Existing trusted code install retained; bytecode excluded; account/unit lifecycle separate and explicit; retained identity data quarantined against UID reuse |
| Package lifecycle | Explicit administrator installation retained; no package changes during scan; existing OS unattended-update policy left independent |
| Reporting | Sanitized worker reports carry invocation identity; stale or unsuccessful executions cannot be displayed as the latest successful job |
| Transactions | Existing locks, backups, rollback and independent SSH confirmation preserved; no scanner finding authorizes mutation |

## Implemented and verified

- Dedicated coordinator, per-scanner and separate elevated-observation identities,
  locked/non-interactive accounts, no installed sudo/polkit grant, root-owned code/policy,
  and actual unauthorized-operation denials across all ten identities.
- Fixed root-owned systemd job definitions and timers, no permanent application root
  daemon, read-only minimal ordinary-worker root directories, operation-specific network
  access, empty ordinary capabilities and restricted observation-only read capability.
- Real Grype update/validated database and controlled-inventory scan; real Lynis standard
  and restricted comprehensive audits; measured coverage loss and zero-capability parsers.
- Effective process/memory/cancellation boundaries, protected and cross-worker canaries,
  privileged-viewer identity/environment separation, policy revocation and account removal.
- Ubuntu lint/compilation/unit regression and native SSH/firewall/rollback/application
  health/reboot tests. Full commands, limits and actual results are in SECURITY-TESTING.md.
- Bounded synthetic tests on the protected real Ubuntu VPS, with selected before/after
  security hashes and system-service runtime unchanged. No application inspection or
  persistent deployment was performed.

## Implemented but not fully verified

- Positive real-engine execution of YARA-X, AIDE, osquery, Gitleaks and ClamAV updater
  policies. Harmless scanner/collector fixtures test the OS boundary, not each real engine.
- Protected AIDE baseline compatibility and complete baseline provisioning/migration.
- Wider distribution/kernel/architecture matrix and all systemd/LSM combinations.
- Complete upstream executable signature/attestation verification. HTTPS release digests
  and reviewed commit identities are recorded, not represented as vendor signatures.

## Partially supported

- Observer/Maintenance scheduling and private reporting work. Maintenance uses explicit
  DB jobs and existing distribution update policy; it does not configure or prove actual
  unattended package upgrades. Malware-rule refresh remains administrative.
- Comprehensive Lynis increases available observations while omitting 18 reference test
  IDs and adding one. It cannot be equated with unrestricted root coverage.
- Legacy scanner CLI/profile, private staging, rule/baseline and multi-engine publication
  parity is incomplete. Some legacy administrative child operations now refuse access
  after privilege reduction. Container archives have a scoped job path but no new runtime
  compatibility measurement.

## Unsupported / failed release gates

- Protection profile remediation is deliberately refused. No autonomous SSH/firewall
  change bypasses independent confirmation. A predefined transactional remediation path
  must be implemented and verified before Protection can be enabled.
- Hard aggregate disk quotas are absent. Per-file/output budgets, cleanup and free-space
  checks do not stop a compromised identity filling its writable filesystem. This is an
  important containment blocker, not a verified guarantee.
- ClamAV scanning exceeds the current 512 MiB aggregate budget and is refused during
  preflight. A measured larger-server resource tier is not implemented.
- Scanner-specific AppArmor profiles, signed independent report custody, remote
  notifications and boot-persistent rollback for a pending transaction are not complete.
- No separately authorized disposable real VPS was supplied. Full persistent real-VPS
  installation, maintenance, remediation and workload integration remain outstanding.

No remaining failure in the executed final denial suite is hidden or relabeled as a
clean scan. Earlier implementation/harness failures were corrected and rerun. Passing
these checks does not satisfy the unsupported gates above or establish immunity to
compromise. Elevated read access, upstream trust, administrator mistakes and worker-owned
report semantics remain material risks; see RESIDUAL-RISKS.md and THREAT-MODEL.md.

## Review order

Start with SECURITY-ARCHITECTURE.md, PRIVILEGE-MODEL.md, SCANNER-ISOLATION.md and the policy
schema in `security/policy.py`. Review the root controller/account code, generated units,
worker capability transition, clean report-parser launch and boundary tests together.
Before deployment, close the disk-containment and unfinished execution/lifecycle gates,
then repeat the complete acceptance matrix on a dedicated disposable Ubuntu VPS.
