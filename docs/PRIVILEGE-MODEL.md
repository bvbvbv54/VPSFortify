# Privilege inventory and authorization

| Component | Identity / needed privilege | Inputs and accessible resources | Authorization / residual risk |
|---|---|---|---|
| CLI/TUI, reporting | Caller; none for ordinary use | Data configuration, sanitized findings, public host metadata | OS file access; incomplete checks remain unknown |
| Native modules | Caller or explicit root administrator | Fixed system probes; no scan-result execution | Root needed for protected observations and modifications |
| Coordinator observation | `vpsfortify`, no capabilities | Fixed public config metadata; own report workspace | Root-approved timer; can falsify own report |
| Lynis standard | `vf-lynis`, no capabilities | Runtime, reviewed source/profile, public mounted metadata | Fixed policy job; reduced host coverage |
| Grype | `vf-grype`, no capabilities | Staged dpkg inventory, worker-local DB | Fixed policy; no container socket or registry access |
| YARA-X | `vf-yara-x`, no capabilities | Explicit scopes and root-owned rules | Fixed policy; arbitrary assigned-file read access is intentional |
| AIDE standard | `vf-aide`, no capabilities | Explicit scopes and readable trusted baseline | Fixed policy; unreadable baseline or missing observations fails |
| osquery | `vf-osquery`, no capabilities | One fixed process query, restricted procfs | No daemon/extensions/arbitrary SQL; restricted process visibility |
| ClamAV | `vf-clamav`, no capabilities | Selected scopes and worker-local signatures | Optional; memory requirements exceed the small-server aggregate budget |
| Gitleaks | `vf-gitleaks`, no capabilities | One selected repository, fixed default rules | Redacted output, no credential validation or git hooks |
| Comprehensive Lynis | `vf-lynis-audit`, `CAP_DAC_READ_SEARCH` for collection only | Read-only host metadata excluding protected data/sockets | Root-owned policy only; broader read access remains sensitive; parser clears the capability |
| Protected AIDE | `vf-aide-audit`, `CAP_DAC_READ_SEARCH` for collection only | Explicit mounts and protected baseline; private output | Root-approved read-capability job under `vf-aide-audit`, minimal mount root; compatibility not yet measured |
| DB updaters | `vf-grype` / `vf-clamav`, network enabled | Only own DB/workspace; root-owned executable read-only | Policy profile/window; corrupted data can falsify results |
| Policy controller | Short-lived authorized root | Bounded root-owned JSON; owned accounts/unit paths | No setuid or account privilege grant; installation TCB |
| Dependency installer | Explicit administrator root | Upstream metadata/archives or authenticated APT packages | Existing installer; HTTPS digest verification does not imply a verified signature |
| Rule compiler / legacy updater | Explicit administrator wrapper; child DynamicUser | Root-owned input/state may be unreadable to child | Migration incomplete; fail rather than revert to root |
| Transaction/backup engine | Authorized root | Validated native config requests, root-only manifests/backups | Existing allowlists, lock, write-ahead backup and atomic replacement |
| Rollback/confirmation | Root / authorized administrative sudo connection | Stored native transaction and separate connection context | Independent deadline and new SSH connection; boot-persistent pending rollback remains open |

All native modules remain in the integrated build: ssh, users, firewall, fail2ban,
updates, exposure, sandboxing, secrets, tls, integrity, recovery, backups, monitoring.
Assessment-only modules still refuse mutation. No existing lockout guard is bypassed.

| Identity | Permitted | Denied |
|---|---|---|
| Ordinary user | Help, registry, plan, public audit, policy validation/show, accessible reports | Policy/account/unit installation, protected state writes, unauthorized hardening |
| Coordinator | Fixed metadata job and its data | Root operations, other worker data, trusted code/policy writes |
| Individual worker | Its job/scopes/workspace and public runtime | Other workers, host secrets outside mounts, policy/code/state writes, privileged service creation |
| Authorized sudo administrator | Explicit policy lifecycle, approved jobs, guarded native operations | Safety checks still reject malformed requests and unsupported operations |
| Root administrator | Installation, recovery and explicit native hardening | Root recovery is preserved; no claim restricts an unrestricted root adversary |
| Unauthorized request | None beyond ordinary caller access | Unknown IDs/operations, custom commands/environment, traversal and out-of-policy jobs |
