# Integration inventory

> Historical evidence. Current release behavior and acceptance gates are documented in
> [VALIDATION.md](../VALIDATION.md) and [LIMITATIONS.md](../LIMITATIONS.md).

The engineering histories and upstream initialization are preserved in the release branch.
Native transaction code was retained; Python execution now ignores administrator import/site
settings. Root external legacy orchestration remains refused rather than bypassing isolation.

| Component | Implementation | Integration status | Test evidence | Remaining work |
|---|---|---|---|---|
| CLI/TUI | Bash, normalized data reporting | Integrated; TUI points to approved external jobs | CLI behavior, actual terminal captures | Broader accessibility/TTY matrix |
| Native modules | SSH/users/firewall/fail2ban/updates/exposure/sandboxing/secrets/tls/integrity/recovery/backups/monitoring | Preserved; assessment-only mutation refused | Native Ubuntu regression runner | Wider platform/workload matrix |
| Transaction/backup/rollback | Root-controlled native state, lock, write-ahead backup, independent timer | Integrated | Restoration, corruption, locking, new SSH and health rollback tests | Boot-persistent pending rollback |
| Scanner registry/adapters | Seven optional engines, bounded normalized findings | Retained | Parser/redaction/version tests | Full engine/lifecycle parity |
| Controller/policy | Strict root-owned JSON, fixed operation IDs, OS authorization | Integrated | Unknown/malformed/path/environment requests refused | Predefined Protection remediation |
| Accounts | Ten locked private identities, no sudo grant, explicit lifecycle | Integrated | Actual identity denials, repeated provisioning/removal/quarantine | Additional distro account tools |
| Sandbox | Per-operation roots/capabilities/network/resource policies | Integrated | Real namespace, tasks/OOM/cancellation/observation fixtures | Engine-specific AppArmor coverage |
| Storage | Kernel UID byte/inode quota checks and bounded tmpfs | Added release gate | Missing quota refusal; effective EDQUOT fixture | Other filesystems / measured larger-server tiers |
| Reports | Unprivileged parsing, redaction, invocation-bound status | Integrated | Stale report and clean parser identity/environment tests | Independent signed custody and cross-worker publication |
| Lynis | Standard + separate read-capability audit | Measured before quota update; restricted coverage explicit | 222/237 vs 254 root test IDs in sanitized evidence | Final real-engine quota-enabled comparison |
| Grype | Validated DB, controlled inventory, separate DB job | Measured before quota update; experimental final tier | 65 normalized advisory matches, DB schema v6.1.10 | Final quota-enabled DB/scan refresh |
| YARA-X/AIDE/osquery/Gitleaks | Separate policies and adapters | Experimental | Harmless boundary fixture / parser tests | Real-engine positive compatibility and trusted baseline/rule lifecycle |
| ClamAV | Optional policy and definitions updater | Scan refused at current memory tier | Resource preflight regression | Larger-server measurements |
| Dependency lifecycle | Explicit administrator install, network approval, reviewed upstream hashes | Retained, safe probes | Earlier real installs + current harmless version probe | Complete vendor signatures and lifecycle migration |
| Installer/removal | Trusted code, identical no-op, separate accounts/jobs | Integrated | Actual install/repeat/remove + fresh SSH | Automated reviewed upgrade/state migration |
| CI/release | Pinned actions, isolated VM workflow, Gitleaks, reproducible archives/SBOM | Release integration | GitHub run links recorded in delivery report | Stable-release gates in LIMITATIONS.md |

## Git history reconciliation

The upstream repository uses SHA-256 object IDs; the engineering checkouts used SHA-1.
Their two commits were imported with Git fast-export/fast-import into a SHA-256 release
checkout, preserving content, parent relationships and authorship. Object IDs necessarily
changed. The upstream initial MIT-license commit was merged without replacing it. Original
engineering checkouts remain intact. No force-push or history deletion was used.
