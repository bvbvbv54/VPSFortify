# Debian packaging validation report

Checkpoint: 2026-12-03. Target: Debian unstable amd64. Test host: a disposable Ubuntu 24.04 x86-64 KVM guest, kernel 6.8.0-147-generic; package builds and package tests ran in signed Debian unstable chroots/root filesystems. The production VPS was not accessed. Version under review is `0.1.0~alpha.2-1`, built from upstream tag `v0.1.0-alpha.2`. Current artifacts are unsigned and not uploaded.

## Completed evidence

| Check | Result | Scope and limitation |
|---|---|---|
| Source package construction | PASS for the rebuilt checkpoint; PARTIAL for current tree | `dpkg-buildpackage -S -us -uc` produced `.dsc`, orig tarball, Debian tarball, source `.changes` and `.buildinfo` after the changelog and CI edits. Later wording corrections to the roadmap, policy matrix and validation report were exported locally but not rebuilt into a new `.dsc`. |
| Clean Debian unstable `sbuild` | PARTIAL | The previous alpha.2 package build used `sbuild --chroot=sid-amd64-sbuild --dist=sid --no-run-lintian -A ...dsc`; 74 tests passed, 6 root-state tests skipped because the clean chroot lacked the explicit test sentinel. Build duration was 103 seconds. The final source revision was not rebuilt in sbuild: the disposable test VM's localhost SSH forward stopped accepting connections and the WSL launcher reported missing passwd entries. |
| `make check` | PASS in sbuild | The build executed the package's `make check`: shell syntax, ShellCheck, shfmt, Python compilation and unit/security tests. Kali WSL lacked `make`, so it was not used as a second host environment. |
| Autopkgtest `smoke` | PASS | `autopkgtest --test-name=smoke ...dsc -- schroot sid-amd64-sbuild`; installed CLI, help/version, plan, read-only audit, scanner availability/refusal, ownership and protected state checks passed. |
| Package install/upgrade/removal | PASS | In a fresh debootstrap SID root with service starts blocked: apt installed alpha.1, smoke passed, dpkg upgraded to alpha.2, smoke passed again. Removal was correctly refused for a synthetic active-worker manifest and a synthetic symlinked runs directory; dpkg retained the installed package and no state was deleted. After fixtures were removed, remove and purge succeeded; no toolkit policy/state directories remained. |
| Piuparts | PASS | `piuparts --defaults debian --distribution sid --basetgz=<prepared signed SID base> --no-upgrade-test --warn-on-leftovers-after-purge <alpha.2.deb>` reported `PASS: Installation and purging test`, `PASS: All tests`, exit 0. Base was a disposable debootstrap root with declared runtime dependencies preinstalled; it was not a minimal empty base. |
| Adequate | PASS | `adequate vpsfortify` on the installed alpha.2 package in the disposable SID root exited 0 with no findings. |
| Package source extraction | PASS | `dpkg-source -x` unpacked the source and applied the generated DEP-3 `debian-changes` quilt patch. |
| GitHub upstream validation | PASS | Current alpha.2 default-branch quality workflow passed: https://github.com/bvbvbv54/VPSFortify/actions/runs/47185275616. This is upstream CI, not Debian package lifecycle evidence. |

## Findings and open checks

- Final binary build, Lintian, autopkgtest, piuparts and adequate runs are still needed for this exact source revision. Earlier alpha.2 results below are historical package evidence, not verification of the latest patch. Do not suppress Lintian tags. The ITP number does not exist; package-lock inspection protects update operations; the Grype worker stages installed-package metadata. Re-evaluate both dpkg interfaces with a sponsor.
- The first local `autopkgtest` attempts used `null` (no revert capability) and an in-chroot schroot (wrong chroot namespace); neither counted as a pass. A later run through the host's disposable SID schroot passed `smoke`.
- The machine-isolated `security-boundary` autopkgtest was not run through autopkgtest's VM backend. Separate upstream disposable Ubuntu VM boundary tests passed, but they are not a substitute for the packaged test.
- `reprotest` and a final independent second build plus `diffoscope` comparison remain outstanding.
- Upgrade/remove/purge checks passed manually in a disposable minimal SID root. Debian stable, Ubuntu package builds, reboot-persistent package installation, and official archive installation were not tested.
- No ITP, signed Mentors upload, sponsorship, NEW review, Debian publication or Ubuntu synchronization has occurred.

## Reproduction commands

```sh
dpkg-buildpackage -S -us -uc
sbuild --chroot=sid-amd64-sbuild --dist=sid --no-run-lintian -A ../vpsfortify_0.1.0~alpha.2-1.dsc
lintian --fail-on error ../vpsfortify_*_source.changes ../vpsfortify_*_amd64.changes
autopkgtest --test-name=smoke ../vpsfortify_0.1.0~alpha.2-1.dsc -- schroot sid-amd64-sbuild
piuparts --defaults debian --distribution sid --no-upgrade-test --warn-on-leftovers-after-purge ../vpsfortify_0.1.0~alpha.2-1_all.deb
adequate vpsfortify
reprotest --vary=build_path,build_environment ../vpsfortify_0.1.0~alpha.2-1.dsc -- sbuild --chroot=sid-amd64-sbuild --dist=sid
```

The commands after source construction still need to be run against artifacts from the exact current source revision; this list is not a claim that they passed. The root-only `security-boundary` test has `isolation-machine` restrictions and needs a disposable VM backend. Never use the ordinary shared runner host for it. The most recent attempt to access the disposable test VM failed because its local forwarded SSH port refused connections; the production VPS was not contacted.
