# Integrated security scanners

The scanner layer is additive to VPSFortify's native read-only control audit. It does not
remediate, quarantine, delete, upload findings, start scanner daemons, or update vulnerability
data as a scan side effect. External engines run one at a time through systemd with a private
network namespace, read-only host filesystem, bounded memory/CPU/time, and a private temporary
working directory. A scan refuses external engines if the host cannot provide those boundaries.

## Commands

```sh
vpsfortify scanner list
vpsfortify scanner health
vpsfortify scanner scan --profile quick --format json
vpsfortify scanner scan --profile full --scope /etc --exclude /etc/ssh/ssh_host_ed25519_key
vpsfortify scanner scan --profile post-breach --format html
vpsfortify scanner scan --profile custom --engines native,grype --container-archive /path/image.tar
```

`quick` runs only the native control audit. `full` adds Lynis, Grype, YARA-X, and AIDE. `post-breach`
adds a one-shot osquery query for deleted executable processes. File scanners require explicit,
separate scopes: `--scope` for YARA-X, `--document-scope` for ClamAV, and `--secret-scope` for
Gitleaks. These paths are copied into bounded mode-0600 private views, then removed after scanning.
Virtual filesystems and symlinks are refused; exclusions are literal paths. Container archives are
explicit local files. Grype's default host scan reads only dpkg status and `/etc/os-release`, so
application dependencies are outside its declared coverage.

Installations and database/rule updates are separate administrator actions:

```sh
vpsfortify scanner install grype --version 0.122.1 --approve --allow-network
vpsfortify scanner install yara-x --version 1.25.0 --approve --allow-network
vpsfortify scanner update grype-db --approve --allow-network
vpsfortify scanner rules-import rules.yar --sha256 HASH --version team-2026-01 \
  --license BSD-3-Clause --coverage 'reviewed rules for selected malware family' \
  --positive-control harmless-fixture.bin --approve
vpsfortify scanner aide-baseline --scope /etc/ssh/sshd_config --approve
```

The release manager fetches only named official upstream GitHub release assets or the official
Lynis source repository over HTTPS, checks the upstream release API's SHA-256 digest for release
assets (or checks the Lynis tag against its upstream commit API and Git object database), checks
the reviewed version and architecture range, and stages an immutable version before activation.
The GitHub API digest is not a claim of a vendor signature. APT package installation simulates
the transaction and refuses package upgrades/removals. Scanner removals apply only to VPSFortify
managed release trees; shared distribution dependencies are retained for administrator review.

## Engine coverage and limits

| Engine | License | Function | Data/network behavior |
| --- | --- | --- | --- |
| Native | MIT | Existing VPSFortify controls | Local; no database |
| Lynis | GPL-3.0 | Selected system configuration tests | Bundled tests; no plugins or repository refresh during scan |
| Grype | Apache-2.0 | CVE matches for dpkg metadata or explicit local container archive | Separate staged DB update; needs 8 GiB free, capped at 4 GiB, 5-day age limit |
| YARA-X | BSD-3-Clause | User-reviewed targeted malware rules | No rules ship by default; rule hash/license/coverage/positive control recorded |
| AIDE | GPL-2.0-or-later | Differences from an operator-designated trusted baseline | Explicit initialization only; baseline trust depends on operator and host |
| osquery | Apache-2.0 | One-shot deleted-executable process indicator | No daemon, extensions, event collection, arguments or environment collection |
| ClamAV (optional) | GPL-2.0 | Explicit document/archive signature scan | Optional package; explicit definition update; no clamd daemon |
| Gitleaks (optional) | MIT | Local secret-pattern scan | Explicit source scope; secret/match/line values discarded and redacted |

The compatibility ranges, architectures, download asset names, resource floors, and licenses are
machine-readable in `scanning/registry.json`. The CI suite tests normalization and redaction without
network access. Supported real-engine installation and execution must be measured in the disposable
Ubuntu VM documented in [TESTING.md](TESTING.md); presence in the registry is not a support claim.

## Findings and reports

Reports preserve scanner/database version, source list, severity, confidence, affected package/path,
advisory/rule evidence, verification status, run time, scope/coverage, sampled resource measurements,
and explicit limitations. Exact duplicate CVE/package and malware/path findings merge source names.
Configuration observations merge only when their control identifier is identical. Scanner matches
are indicators, not proof of compromise or exploitability. Unknown, stale, missing, or failed engines
remain visible as incomplete statuses. Grype findings do not account automatically for Ubuntu
backported fixes; AIDE cannot trust a baseline made after compromise; a clean result is not a
system-integrity guarantee. Reports and sanitized per-engine records are root-only under
`/var/lib/vpsfortify/scanners/reports/` and have SHA-256 manifests. They should be reviewed as
sensitive operational data.
