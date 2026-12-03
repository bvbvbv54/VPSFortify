# Debian and Ubuntu archive roadmap

Status reviewed 2026-12-03. VPSFortify is an experimental alpha; there is no Debian package in an official archive and no Ubuntu package.

## Milestones

| Milestone | Status | Evidence / next action |
|---|---|---|
| M1 Policy audit | PARTIAL | Initial matrix is in `POLICY-COMPLIANCE.md`; independent maintainer review and lifecycle/reproducibility gaps remain. |
| M2 Source package builds | PASS (local disposable Debian unstable) | Version `0.1.0~alpha.1-1` source and binary builds succeeded; final packaging edits must be rebuilt before sharing. |
| M3 Packaging/security tests | PARTIAL | sbuild build and upstream 61-test suite passed. Installed package lifecycle, piuparts, full autopkgtest and reproducibility gates remain. |
| M4 ITP ready | PARTIAL | Draft only. Recheck WNPP and obtain owner approval before filing. |
| M5 ITP registered | NOT STARTED | No bug number exists. |
| M6 Mentors source upload | BLOCKED | Requires owner Debian/Mentors account, valid OpenPGP key and signed upload; current build is unsigned. |
| M7 Sponsorship request | BLOCKED | Requires M5, uploaded reviewable package and owner approval to file. |
| M8 Sponsor obtained | NOT STARTED | External reviewer decision. |
| M9 NEW queue | NOT STARTED | Requires sponsored Debian upload. |
| M10 Debian archive | NOT STARTED | NEW review and acceptance have not occurred. |
| M11 Ubuntu Universe | NOT STARTED | Debian acceptance and Ubuntu synchronization process required. |
| M12 Official apt install | NOT STARTED | No official archive source currently publishes this package. |

## Gates before an ITP

1. Complete Debian-only package lifecycle testing on a fresh disposable unstable VM and build in a clean chroot.
2. Resolve or justify every Lintian warning; retain evidence for any necessary direct dpkg database reads.
3. Obtain independent review of the restrictive removal guard, scanner quotas, and current incomplete scanner support.
4. Finish reproducibility, package dependency, copyright, and release evidence; make all logs reproducible without private infrastructure.
5. Recheck package name, alternatives and WNPP immediately before filing.
6. Owner reviews and submits `ITP-DRAFT.md`; do not state that filing happened until BTS supplies a real bug number.

## Inclusion rationale and maturity

The proposed package combines read-only host assessment and explicit hardening plans with bounded configuration transactions, protected backups, health checks and timed rollback. Its contribution is orchestration and recovery behavior around existing host tools, not replacement of specialized scanners. It remains alpha and does not claim equivalent checks to Lynis, vulnerability scanners, integrity tools, or package-file verifiers. The current release disables automated remediation and reports unsupported or incomplete observations. This maturity is a material acceptance risk; archive inclusion does not remove the obligation to maintain fixes and compatibility.

Official requirements: [Debian Policy](https://www.debian.org/doc/debian-policy/), [Developer's Reference](https://www.debian.org/doc/manuals/developers-reference/), [WNPP](https://www.debian.org/devel/wnpp/), [Debian Mentors](https://mentors.debian.net/).
