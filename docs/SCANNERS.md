# Integrated security scanners

The native audit remains read-only by default. External collection and parsing use
separate identities and root-owned, administrator-approved policy jobs. Scans never
install packages, refresh databases, remediate findings, quarantine files or upload data.

## Inventory

`scanner list` and `scanner health` default to JSON for compatibility. Add
`--format terminal` for a compact registry. Inventory does not execute scanner code.
An installed binary can be `installed-unverified`; versions come from release or installer
metadata, labeled by source. Missing access to a private receipt does not imply absence.
Purpose, modes, architecture/version range, privilege boundary and resource floors are
included. Policy status, database freshness and last run remain `not-inspected` here;
use `security show` and the authorized `security report JOB` path. These unknowns must
not be interpreted as enabled jobs or clean results.

## Supported execution interface

```sh
vpsfortify scanner list
vpsfortify scanner health
vpsfortify scanner scan --profile quick --format json
vpsfortify security validate examples/security-policy.json
sudo vpsfortify security apply /root/reviewed-vpsfortify.json --approve
sudo vpsfortify security run APPROVED_JOB_ID
sudo vpsfortify security report APPROVED_JOB_ID
```

Use [INSTALLATION-SECURITY.md](assurance/INSTALLATION-SECURITY.md) and
[SCANNER-ISOLATION.md](SCANNER-ISOLATION.md) for policy fields and execution boundaries.
The sample policy authorizes only public metadata. Root external legacy scan profiles
are refused. The legacy full/post-breach/private-view orchestration and rule/baseline
commands remain in source for migration but do not have complete secure-backend parity.
Do not interpret those CLI options as a verified execution path in this build.

Scanner installation is an explicit administrator operation, for example:

```sh
sudo vpsfortify scanner install grype --version 0.122.1 --approve --allow-network
```

Managed releases take precedence over an incompatible distribution binary. Version
probes execute in a minimal DynamicUser namespace, not as an unrestricted root scanner.
Executable downloads use official upstream HTTPS release metadata and authenticated
SHA-256 digests or reviewed tag/commit identities. These checks are not signature or
attestation verification. APT installation simulates the transaction and refuses
incidental upgrades/removals. Existing shared packages are retained on scanner removal.

## Engine coverage and limits

| Engine | License | Function | Data/network behavior |
| --- | --- | --- | --- |
| Native | MIT | Existing VPSFortify controls | Local; no database |
| Lynis | GPL-3.0 | Selected system configuration tests | Bundled tests; no plugins or repository refresh during scan |
| Grype | Apache-2.0 | CVE matches for dpkg metadata or explicit local container archive | Separate policy update; needs 8 GiB free, 4 GiB per-file ceiling, 5-day age limit; no aggregate quota |
| YARA-X | BSD-3-Clause | User-reviewed targeted malware rules | No rules ship by default; rule hash/license/coverage/positive control recorded |
| AIDE | GPL-2.0-or-later | Differences from an operator-designated trusted baseline | Explicit initialization only; baseline trust depends on operator and host |
| osquery | Apache-2.0 | One-shot deleted-executable process indicator | No daemon, extensions, event collection, arguments or environment collection |
| ClamAV (optional) | GPL-2.0 | Explicit document/archive signature scan | Optional package; explicit definition update; no clamd daemon |
| Gitleaks (optional) | MIT | Local secret-pattern scan | Explicit source scope; secret/match/line values discarded and redacted |

The compatibility ranges, architectures, download asset names, resource floors, and licenses are
machine-readable in `scanning/registry.json`. The CI suite tests normalization and redaction without
network access. Supported real-engine installation and execution must be measured in the disposable
Ubuntu VM documented in [TESTING.md](assurance/TESTING.md); presence in the registry is not a support claim.

## Findings and reports

Reports preserve scanner/database version, source list, severity, confidence, affected package/path,
advisory/rule evidence, verification status, run time, scope/coverage, sampled resource measurements,
and explicit limitations. Exact duplicate CVE/package and malware/path findings merge source names.
Configuration observations merge only when their control identifier is identical. Scanner matches
are indicators, not proof of compromise or exploitability. Unknown, stale, missing, or failed engines
remain visible as incomplete statuses. Use distribution package versions and vendor advisories when reviewing backported
fixes; AIDE cannot trust a baseline made after compromise; a clean result is not a
system-integrity guarantee. Policy job reports are private under `/var/lib/vpsfortify-workers/IDENTITY/` and are
worker-writable. Privileged viewing passes one authorized read-only descriptor to a
fresh unprivileged parser with a clean environment and bounded resources. Invocation
IDs and effective service results prevent an older successful report from representing
a failed or running job. Legacy report manifests are retained only for legacy/native
execution; local SHA-256 manifests do not establish compromise-resistant report custody.
