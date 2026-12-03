# Final alpha validation

Date: 2026-12-03. Platform: disposable Ubuntu 24.04 x86-64 KVM, 1 vCPU,
1024 MiB RAM, systemd, conventional SSH. The production host was not used for this
release's installation, screenshots, hardening, resource or reboot tests.

## Final-source commands

```sh
make check
VM_MEMORY=1024 VM_CPUS=1 VM_SECURITY_ONLY=1 bash tests/integration/vm.sh
VM_MEMORY=1024 VM_CPUS=1 bash tests/integration/vm.sh
python3 scripts/check_release.py
gitleaks git . --redact
gitleaks dir . --redact
```

| Check | Result |
|---|---|
| Ubuntu make check | Alpha.2 `sudo make check`: 74 tests passed; ShellCheck/shfmt/compilation passed |
| Native Ubuntu runner | Alpha.2 hosted native VM passed fresh SSH confirmation, timed rollback, firewall, Fail2ban fixture, update scheduling, app health rollback and reboot; [run evidence](https://github.com/bvbvbv54/VPSFortify/actions/runs/47184451283) |
| Security boundary suite | Ten identities, minimal roots, protected observation/capability drop, process/memory/cancellation and stale reports passed with quota preflight |
| Quota setup | Minimal cloud kernel required quota_v2 from linux-modules-extra; initial setup failure corrected; final fresh guest reached kernel EDQUOT with bounded small files |
| Installation | Actual clean install and identical repeat passed; explicit accounts/cache quarantine and code removal passed, followed by fresh SSH |
| Scheduling | Current quota-checked approved worker ran after SSH disconnect; actual new invocation/report verified |
| Secret scan | Preserved history passed Gitleaks 8.30.1; final source/archive scan required before publication |
| Packaging | Deterministic source/install archives and CycloneDX inventory; final reproducibility check required |

A missing test is never counted as passing. GitHub quality and manual isolated-VM workflow results are checked separately.

## Earlier real-engine measurements

The sanitized [security evidence](evidence/security-assurance.json) records the same integrated
engines before the additional quota prerequisite: Grype 0.122.1 DB schema v6.1.10, checksum/schema/
age validation enabled, 65 matches against synthetic Ubuntu/OpenSSL inventory; Lynis 3.1.7
standard 222 executed IDs, comprehensive 237, conventional root 254. Comprehensive omitted
18 reference IDs and added one. These are coverage-selection measurements, not proof of
identical observations. Detailed timing/RSS limits are in [SECURITY-TESTING.md](assurance/SECURITY-TESTING.md).
They are not relabeled as final quota-enabled real-engine passes.

Earlier protected real-VPS observations ran 33 synthetic tests with selected hashes/runtime
unchanged. They did not install accounts, helpers or services, inspect client application
files/processes, or test persistent deployment. No separate non-production hosted VPS was
available. That deployment matrix remains outstanding.

The expanded rapid-failure fixture initially reached systemd's normal start burst limit
before its cancellation step. The harness now resets only the synthetic unit's failure
accounting after deliberate quota/OOM failures. Production start limits were not weakened.

The first hosted security VM run passed shell checks but exposed a missing executable
bit on the Git-recorded CLI entry point. Windows-backed local files had masked that
metadata defect. Entry-point/install/test script modes were corrected in Git; the full
hosted security VM then passed both quota fixtures, worker boundaries and removal. Hosted quality checks already passed in
[the PR quality run](https://github.com/bvbvbv54/VPSFortify/actions/runs/47134849630).

## Hosted release-candidate verification

The final candidate code passed [quality checks](https://github.com/bvbvbv54/VPSFortify/actions/runs/47139013997)
and [both isolated Ubuntu VM jobs](https://github.com/bvbvbv54/VPSFortify/actions/runs/47139013786).
The security job ran all 61 tests and actual byte/inode EDQUOT, quota-disappearance,
identity, filesystem, process/memory/cancellation and removal assertions. The native job
repeated independent SSH confirmation, timed rollback, firewall/application health and
reboot checks. These are disposable hosted CI guests, not a deployed real-VPS installation.

## Alpha.2 terminal and documentation revision

The professionalization revision passed `sudo make check` in the disposable Ubuntu
24.04 guest: 74 tests, no skips, including transaction state, contextual help, safe
documented examples, scanner metadata inspection, real PTY navigation and export safety.
The unprivileged pass skips the six root-only state fixtures. ShellCheck, shfmt and
Python compilation passed. Local links, version references, strict sample policy,
capture records and two identical artifact builds passed `scripts/check_release.py`.

Eight refreshed PTY sessions retain their actual exit statuses. The images use the free
DejaVu font and contain no added captions or status overlays. Raw output and exact inputs
are in [the capture manifest](assets/captures.json); the recovery view is a menu, not a
successful-restoration claim. The [source review](development/REFERENCE-REVIEW.md) and
[feature inventory](development/FEATURE-REVIEW.md) record scope and unresolved work.

Before alpha.2 was merged, hosted [quality checks](https://github.com/bvbvbv54/VPSFortify/actions/runs/47184451351)
and both isolated [Ubuntu VM jobs](https://github.com/bvbvbv54/VPSFortify/actions/runs/47184451283)
passed on the exact candidate commit. The alpha.2 tag and experimental GitHub prerelease are
published. Debian package tests are separate and are recorded in
[the Debian validation report](distribution/VALIDATION-REPORT.md).
