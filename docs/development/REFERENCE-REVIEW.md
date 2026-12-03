# Defensive security repository review

Reviewed 2026-12-03. Scope: repository trees and the source/documentation files linked
below. This is a source review, not a benchmark or an execution of the upstream suites.
The recommendations are independent design decisions for VPSFortify. No upstream
source, artwork or documentation is incorporated.

## Repositories inspected

### Lynis

Snapshot: `a9527dc768f447bce71205fa3f2b0f78492844c0`.
Read [README](https://github.com/CISOfy/lynis/blob/a9527dc768f447bce71205fa3f2b0f78492844c0/README.md),
[report implementation](https://github.com/CISOfy/lynis/blob/a9527dc768f447bce71205fa3f2b0f78492844c0/include/report),
[profile](https://github.com/CISOfy/lynis/blob/a9527dc768f447bce71205fa3f2b0f78492844c0/default.prf),
[completion](https://github.com/CISOfy/lynis/blob/a9527dc768f447bce71205fa3f2b0f78492844c0/extras/bash_completion.d/lynis)
and security policy; inspected the include and contributor tree.
The profile/report split is relevant to a shell-based host auditor: keep check selection
separate from execution and retain identifiers in reports. VPSFortify adopts concise
assessment headings and actionable results. Its existing SSH confirmation and transactional
mutation boundaries remain project-specific; a scanner recommendation does not authorize apply.

### OpenSCAP

Snapshot: `9e964d2e9fdeb9265ae504bd02396c18040ee381`.
Read [README](https://github.com/OpenSCAP/openscap/blob/9e964d2e9fdeb9265ae504bd02396c18040ee381/README.md),
[CLI dispatcher](https://github.com/OpenSCAP/openscap/blob/9e964d2e9fdeb9265ae504bd02396c18040ee381/utils/oscap-tool.c),
[testing guide](https://github.com/OpenSCAP/openscap/blob/9e964d2e9fdeb9265ae504bd02396c18040ee381/docs/contribute/testing.adoc),
completion and NEWS; inspected schemas, probes and distribution/build directories.
Command-specific usage and explicit evaluation outputs make complex operations discoverable.
VPSFortify adopts contextual help and separate assessment/application guidance. It does
not claim SCAP compliance or implement an XCCDF/OVAL engine. Native finding categories
remain a small project schema rather than a new compliance standard.

### osquery

Snapshot: `257740350592e9ff6943573410761c84e0027e70`.
Read [README](https://github.com/osquery/osquery/blob/257740350592e9ff6943573410761c84e0027e70/README.md),
[deployment configuration](https://github.com/osquery/osquery/blob/257740350592e9ff6943573410761c84e0027e70/docs/wiki/deployment/configuration.md),
[logger](https://github.com/osquery/osquery/blob/257740350592e9ff6943573410761c84e0027e70/osquery/logger/logger.cpp),
CONTRIBUTING and SECURITY; inspected table, plugin and build organization.
A short project introduction can lead readers to distinct deployment and development
manuals. Configuration, scheduled observations and result logging deserve separate
explanations. VPSFortify adopts that documentation separation; its osquery integration
continues to use fixed one-shot queries and does not expose arbitrary SQL or extensions.

### AIDE

Snapshot: `e4c5cfc80f443aab46bfa9d8f27fe1e0f7c1cb55`.
Read [README](https://github.com/aide/aide/blob/e4c5cfc80f443aab46bfa9d8f27fe1e0f7c1cb55/README),
[manual](https://github.com/aide/aide/blob/e4c5cfc80f443aab46bfa9d8f27fe1e0f7c1cb55/doc/aide.1),
[plain reporter](https://github.com/aide/aide/blob/e4c5cfc80f443aab46bfa9d8f27fe1e0f7c1cb55/src/report_plain.c),
SECURITY and Linux CI; inspected JSON/NDJSON reporters and autotools files.
Integrity checking depends on the baseline and selected attributes, not merely a clean
exit. AIDE's distinct reports and documented exit semantics reinforce VPSFortify's need
to show skipped/incomplete checks. VPSFortify adopts an offline man page and clearer
status summaries; it retains independent trust review for baseline creation.

### Fail2ban

Snapshot: `e1ae1b580c17645c8434acca8663e6c0bca95fa2`.
Read [README](https://github.com/fail2ban/fail2ban/blob/e1ae1b580c17645c8434acca8663e6c0bca95fa2/README.md),
[jail defaults](https://github.com/fail2ban/fail2ban/blob/e1ae1b580c17645c8434acca8663e6c0bca95fa2/config/jail.conf),
[client command line](https://github.com/fail2ban/fail2ban/blob/e1ae1b580c17645c8434acca8663e6c0bca95fa2/fail2ban/client/fail2bancmdline.py),
CONTRIBUTING and CI; inspected filter/action and test layout.
Documented local overrides and explicit operational limits are useful conventions.
VPSFortify documents its own deterministic configuration precedence without adopting
Fail2ban's configuration syntax or executing configuration. Native Fail2ban checks
continue to distinguish installed configuration from observed runtime behavior.

### Grype

Snapshot: `9719d6262700bdeef2825a73f64b21641eb82e6c`.
Read [README](https://github.com/anchore/grype/blob/9719d6262700bdeef2825a73f64b21641eb82e6c/README.md),
[root command](https://github.com/anchore/grype/blob/9719d6262700bdeef2825a73f64b21641eb82e6c/cmd/grype/cli/commands/root.go),
[database options](https://github.com/anchore/grype/blob/9719d6262700bdeef2825a73f64b21641eb82e6c/cmd/grype/cli/options/database.go),
completion and RELEASE; inspected command tests and release packaging.
Database age, checksum validation and report formatting are first-class operational
concerns. VPSFortify retains explicit update jobs and upstream validation, and separates
inventory metadata from actual run readiness. It adopts readable engine summaries and
shell completion without adding Docker discovery, network access or database updates to completion.

### Trivy

Snapshot: `4670659fafa2770aa1b3d27e06b10cd4b3f175e9`.
Read [README](https://github.com/aquasecurity/trivy/blob/4670659fafa2770aa1b3d27e06b10cd4b3f175e9/README.md),
[command construction](https://github.com/aquasecurity/trivy/blob/4670659fafa2770aa1b3d27e06b10cd4b3f175e9/pkg/commands/app.go),
[reporting](https://github.com/aquasecurity/trivy/blob/4670659fafa2770aa1b3d27e06b10cd4b3f175e9/docs/guide/configuration/reporting.md),
release flow and SECURITY; inspected generated CLI documentation and workflow tree.
Separating targets, scanners and summary/detail output makes coverage easier to interpret.
VPSFortify adopts result counts and clearer scope explanations. It does not add Trivy
as an integration merely because it was reviewed. JSON remains the automation interface;
an omitted or unperformed check is never displayed as zero vulnerabilities.

### ClamAV

Snapshot: `cad7b18a3e6505195fe08db1412449a18fc9f012`.
Read [README](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/README.md),
[scan manager](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/clamscan/manager.c),
[output implementation](https://github.com/Cisco-Talos/clamav/blob/cad7b18a3e6505195fe08db1412449a18fc9f012/common/output.c),
sample daemon configuration and SECURITY; inspected freshclam, unit tests and CMake organization.
Updater, scanner and daemon are distinct components with distinct resource and trust
requirements. VPSFortify keeps updater networking separate and exposes ClamAV's memory
floor. It continues to refuse scanning under the small-server budget rather than raising
privileges or silently increasing resources. Detection quality questions and vulnerabilities
in VPSFortify need different reporting paths.

### ComplianceAsCode

Snapshot: `b80b18b3ea6ee16aebee269643b1fe4439bb669f` (master when reviewed).
Read [README](https://github.com/ComplianceAsCode/content/blob/b80b18b3ea6ee16aebee269643b1fe4439bb669f/README.md),
[developer introduction](https://github.com/ComplianceAsCode/content/blob/b80b18b3ea6ee16aebee269643b1fe4439bb669f/docs/manual/developer/01_introduction.md),
[test framework](https://github.com/ComplianceAsCode/content/blob/b80b18b3ea6ee16aebee269643b1fe4439bb669f/tests/README.md),
CMakeLists and CONTRIBUTING; inspected product, rule, control and build organization.
Rules, profile selection and platform-specific tests are separate maintenance concerns.
VPSFortify adopts a capability inventory and a validation requirement for each proposed
enhancement. It keeps disposable VM tests for effective changes and does not claim
benchmark certification or import a policy corpus without a separate integration review.

## Decisions across the review

| Area | VPSFortify decision | Reason |
|---|---|---|
| README and identity | One purpose statement, short feature list, one menu capture | Fast orientation; detail belongs in the manual |
| Commands | Context help, stable existing verbs, explicit positional validation | Discoverability without unnecessary automation breakage |
| Terminal | Plain numbered/arrow navigation; bounded width; no optional rendering frontend | Consistent behavior on minimal Linux installations |
| Configuration | Document precedence; preserve strict allowlisted data | Predictable behavior without executing configuration |
| Findings | Preserve identifiers/evidence; count statuses; escape exports | Separate observations, failures and incomplete coverage |
| Logging | Progress on stderr, reports on stdout, per-check detail opt-in | Clean pipelines and readable interactive reports |
| Architecture | Keep native modules, transaction core and fixed worker jobs | Preserve validated boundaries; avoid a wholesale rewrite |
| Scanner lifecycle | Metadata-only inventory; explicit installation/update/policy | Inventory must not execute optional scanner code |
| Errors | Reject unused arguments; keep actionable refusal and existing exit meanings | Avoid apparent success for ignored input |
| Tests | PTY navigation, export safety, source docs checks plus existing VM suites | Validate actual behavior behind presentation |
| Distribution | Ship man/completion sources; preserve separate Debian work | Offline usability without new runtime dependencies |
| Releases | Exact-commit CI, immutable published artifacts, explicit alpha limits | Traceable source and no maturity inflation |
| Contribution/disclosure | Retain focused templates and private vulnerability channel | Usable reports without exposing infrastructure evidence |

The upstreams differ in age, language, scope and operational model. Large plugin systems,
compliance engines, continuous daemons and complex release automation are not appropriate
additions solely to make VPSFortify resemble them. Their branding and visual styles are not reused.
