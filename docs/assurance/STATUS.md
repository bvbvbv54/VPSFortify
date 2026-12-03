# Implementation and validation status

> Historical evidence. Current release behavior and acceptance gates are documented in
> [VALIDATION.md](../VALIDATION.md) and [LIMITATIONS.md](../LIMITATIONS.md).

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](../VALIDATION.md),
> [STORAGE.md](../STORAGE.md) and [LIMITATIONS.md](../LIMITATIONS.md).

Current integrated security evidence and release blockers are recorded in
[SECURITY-ASSURANCE.md](SECURITY-ASSURANCE.md) and
[SECURITY-TESTING.md](SECURITY-TESTING.md). The inventory below retains the original
hardening scope; passing one Ubuntu guest does not establish the full platform matrix.

This is a development implementation, not a production-ready release. No distribution is labeled
fully supported before VM integration, independent-login and reboot tests pass. Recognition of an OS
is separate from tested support.

| Area | Implemented | Remaining / limits |
|---|---|---|
| Foundation | Modular Bash CLI, strict data parser, logging/statuses, OS/package/init/architecture/virtualization detection | More capability-specific adapters |
| TUI | Arrow navigation, optional whiptail, plain terminal fallback, module checklists, input, real per-module completion | Dedicated screen-reader/TTY integration and expandable log viewer |
| State | Root-only write-ahead JSON, byte/hash/mode/owner backups, atomic writes, flock, run list, run rollback | Module-only rollback, age-encrypted export, boot recovery, partial rollback failure injection |
| SSH audit | Effective policy, syntax, current context, key fingerprints/duplicates and path metadata | Exhaustive Match expansion, custom key providers/CA, complete cloud-init and listener correlation |
| SSH apply | Prepend managed Include, safe conventional-service reload, timed rollback, separate-connection commit | Port migration and socket activation explicitly refused; independent login/timed rollback passed on Ubuntu 24.04; broader SSH matrix pending |
| Identities | UID0/group/key inventory | Native scoped maintenance-account generator; separate restricted security identities and negative tests passed |
| Firewall | UFW/firewalld/nft discovery; guarded standalone dual-stack nft apply and boot unit | UFW/firewalld apply adapters, cloud policies, VM traffic and reboot tests |
| Fail2ban | Existing package configuration, jail syntax/runtime/action/ingestion inventory, detected conventional SSH port | Ban/IPv6/log-ingestion behavioral verification; package install is explicit |
| Updates | Cached APT assessment, dpkg audit, explicit refresh/security upgrade, automatic scheduling config | DNF apply, detailed security-origin inventory, lock/failure matrix and restart policy tests |
| Exposure | TCP/UDP/address/process inventory, established peers, container presence | Exact container publishing and dependency classification |
| Sandboxing | Selected-unit inspection; reviewed minimal drop-in, health checks and rollback | Workload templates, required write-path discovery, security-score comparison and compatibility suite |
| Filesystem | Scoped metadata-only system secret/SUID/capability audit | Administrator-scoped application secret scans, ACLs, full filesystem review |
| HTTPS | Proxy discovery; explicit TLS_HOST CA/hostname/expiry and root HTTP redirect checks | Renewal mechanism assessment, multi-address coverage and live fixture tests |
| Recovery | Bounded local evidence, hashes, trust warnings and rebuild plan; no automatic containment | Full persistence/package-integrity analysis and encrypted evidence export |
| Monitoring | Scoped snapshot/drift, optional daily read-only audit timer | Certificate/update/backup health notifications and remote integrations |
| Reports | Terminal, JSON, Markdown, standalone escaped HTML, weights, before/after comparison | Baseline finding coverage remains intentionally incomplete |
| Release | MIT, deterministic archive/checksums, CI definition | Signed release, verified CI run, supply-chain attestations |
| Integrated scanners | Registry, bounded manager, normalized adapters, scoped views, scanner CLI/TUI, sanitized reports; upstream installs/version probes and guarded APT installs measured in disposable Ubuntu 24.04 VM | Policy Grype refresh and controlled scan plus both Lynis modes measured; legacy root external orchestration refused pending migration; other real-engine positive coverage pending; no production deployment |

Lifecycle functions for mutation-capable modules are detect (where applicable), audit, plan, backup,
apply, verify and rollback. Backup is integrated into every write. Assessment-only modules expose audit;
the dispatcher refuses apply rather than providing placeholder successful mutation operations.

See TESTING.md for measured results. The production-oriented definition of done remains open until
the outstanding system-level tests and essential incomplete controls above are completed.
