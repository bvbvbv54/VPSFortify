# Feature and maintenance review

Reviewed against the alpha source, unit suites, native/scanner boundary runners and
[recorded validation](../VALIDATION.md), 2026-12-03. This inventory separates source
completeness from measured compatibility. Ubuntu 24.04 x86-64 is the evaluation target;
every other platform needs its own evidence. No assessment is a compromise detector.

## Native controls

| Component | Administrative value and implementation | Reliability, cost and remaining validation |
|---|---|---|
| SSH | Effective configuration and key-path observations; guarded Include-based hardening | VM access/rollback/reboot evidence; no port migration, socket activation or custom key providers; maintain OpenSSH precedence tests |
| Users | UID0, group and access metadata inventory | Assessment only; review identities manually; protected reads can be incomplete; bounded system metadata cost |
| Firewall | Discover managers and policy; apply reviewed standalone nftables rules | Existing competing managers, custom tables, forwarding and container/VPN topology refused; VM traversal/reboot evidence; no provider firewall assertion |
| Fail2ban | Inspect jail/runtime state; guarded settings for an existing package | Package prerequisite explicit; synthetic VM ban fixture; real logging/backend combinations need their own tests |
| Updates | Cached APT review, explicit refresh/upgrades and native scheduling configuration | Package operations irreversible; APT-only mutation; lock/refusal tests and VM scheduling evidence; preserve OS update policy |
| Exposure | Bounded listener/process/network metadata | No remote-target scan; no application dependency inference; protected ownership data may be unavailable |
| Service sandboxing | Review a selected systemd unit and apply a minimal approved drop-in | Requires selected compatible workload and health check; synthetic healthy/unhealthy VM rollback tests; no generic workload compatibility guarantee |
| Secrets metadata | Inspect selected permissions, SUID/capability and sensitive-file metadata | No application content search by default; cannot prove absence of leaked credentials; fixed probes and parser regressions |
| TLS | Explicit hostname/CA/expiry and redirect observations | Network access only for configured endpoint; incomplete without TLS_HOST; multi-address/renewal matrix incomplete |
| Integrity | Observe baseline/package-integrity readiness | Native metadata is not AIDE verification; trusted baseline remains administrative; AIDE lifecycle partial |
| Recovery | Read-only indicators, rebuild guidance and approved local evidence preservation | No deletion, automatic containment or trust restoration; evidence may be forged on a compromised host; bounded commands but private output needs capacity review |
| Backups | Protected transaction inventory and exact configuration restoration | Not a general backup product; no encrypted export or package undo; file/mode/owner/idempotence and VM restoration tests |
| Monitoring | Explicit local baseline and optional daily native audit timer | Root read-only service under systemd restrictions; no notifications; baseline requires independent host trust; disable/baseline approval now explicit |

The small native modules remain separate because their prerequisites and verification
methods differ. Shared transaction, report and configuration handling remains in core;
moving security checks into a generic plugin layer would increase the privileged surface.

## Shared workflows

| Feature | Review result | Maintenance and usability action |
|---|---|---|
| Configuration | Strict allowlist, no source/eval; explicit file | Document precedence and validate previews; preserve malicious-input/CRLF regressions |
| Transactions | Root-owned write-ahead backup, locks, controlled writes | Preserve path/hash/service-state tests; do not refactor alongside UI work |
| Access rollback | Independent bounded timer and fresh SSH confirmation | Keep refusal/negative VM tests; pending rollback is not boot-persistent |
| CLI | Existing native verbs retained; scanner/security have their own parsers | Add contextual help; reject unused positionals; document parser exit codes and aliases |
| TUI | Existing menu exposed stale labels and instruction-only choices | Group functional workflows; remove instruction-only choices; child CLI operations prevent shared approval/configuration state |
| Findings | Existing stable fields and risk/result separation retained | Count results; preserve evidence; label incomplete observations; do not inflate risk |
| Exports | JSON already structured and HTML escaped | Escape Markdown/terminal input, add HTML policy, wrap terminal width; test injection and empty scores |
| Scheduling | Native monitor and restricted engine policy are separate | Explain both, display actual policy/timer, do not show unsupported autonomous remediation |
| Dependency lifecycle | Explicit install/update/rules/baseline paths exist | Keep legacy parity experimental; metadata inventory must not launch probes or change state |
| Distribution | Deterministic archives; packaging initiative in separate branch | Include man/completion source and free-font renderer; do not overwrite unfinished Debian work |

## Optional engines

| Engine | Practical role | Completeness, resources and maintenance |
|---|---|---|
| Lynis | Broader configuration audit | Restricted standard/comprehensive measured; coverage differs from root; maintain executed/skipped IDs and upstream version range |
| Grype | Known advisories for local inventory/archive | Real validated DB/controlled inventory evidence precedes final quota prerequisite; final quota-enabled real-engine scan remains a gate; multi-GiB DB and freshness/checksum requirements |
| YARA-X | Narrow reviewed-rule file indicators | Experimental real-engine policy/lifecycle; no default rules; require license, integrity and positive-control evidence; scoped file budget |
| AIDE | Baseline comparison | Experimental protected baseline provisioning/migration; operator establishes baseline trust; no clean-host assertion |
| osquery | Fixed one-shot runtime observations | Real-engine compatibility unverified; no daemon/extensions/arbitrary SQL; maintain fixed query semantics |
| ClamAV | Selected document/archive scanning | Current 1536 MiB minimum exceeds 512 MiB aggregate tier; scan refused; larger resource tier and actual engine measurement required |
| Gitleaks | Selected repository indicators | Real-engine worker policy experimental; retain upstream redaction plus normalizer tests; no credential validation |

The registry carries purpose, architectures, accepted version range, modes, privilege
boundary, minimum memory, database type/freshness policy and installation metadata.
`scanner list/health` now reads metadata only. A present executable is
`installed-unverified`; recorded versions are labeled as receipts, not measurements.
Policy enablement, actual database freshness and last execution are `not-inspected`
in this ordinary inventory. Use approved policy inspection and the bounded private report
viewer for those facts. A unified authorized status snapshot is still incomplete; these
unknown fields are not shown as enabled, fresh or successful.

No new engine is justified solely by coverage marketing. Normalized findings retain
upstream evidence and verification status; worker reports are not independently signed
evidence custody. Keep the legacy fail-closed orchestration and quota requirements.

## Enhancement acceptance boundaries

| Enhancement | Purpose / prerequisites | Authorization / expected output | Required validation |
|---|---|---|---|
| Context help and completion (implemented) | Discover existing commands; Bash | Read-only static help/candidates | Every native help path, scanner/security help, completion smoke test |
| Workflow TUI (implemented) | Reach actual CLI operations; terminal stdin/stdout | Typed approval before apply; root checks remain in CLI | PTY arrows, numbered navigation, cancel/back, invalid config and isolated approvals |
| Report presentation (implemented) | Read findings without duplicate diagnostics | No new writes; escaped report on stdout | Injection, width, schema, result/exit and existing parser suites |
| Metadata inventory (implemented) | Inspect dependencies without running them | No elevated probe; explicit unknown readiness fields | JSON/terminal schema, no scanner execution and no state creation |
| Unified policy status (remaining) | Correlate disabled/enabled/current service and report | Authorized bounded reads; per-engine effective status | Missing/private/stale/cancelled report and policy revocation fixtures |
| Legacy lifecycle parity (remaining) | Rules, baselines and multi-engine publication in fixed jobs | Explicit root approval, restricted jobs and private staging | Real engines, malicious inputs, offline/failure paths, storage quotas and removal |
| Additional platform support (remaining) | Working distro adapters and prerequisites | Same explicit authorization and rollback | Fresh disposable distro install, access/reboot/recovery and package lifecycle matrix |
| Protection remediation (unsupported) | Predefined reversible action set and independent access checks | Must never derive approval from a finding | Separate design review and complete negative/rollback/fresh-SSH VM suite |

These remaining items are maintenance work, not exposed completed menu operations.
The [limitations](../LIMITATIONS.md) remain release-facing; this review does not upgrade
experimental features or certify Debian submission readiness.
