# Distribution packaging

VPSFortify is not in the official Debian or Ubuntu archives. The experimental upstream
release and the Debian packaging initiative have separate acceptance criteria.

The packaging work uses a separate `packaging/debian` branch and initially targets Debian
experimental because the upstream remains alpha and includes privileged recovery behavior.
That suite choice follows maintainer judgment and Developer's Reference guidance; it is not
a mandatory policy rule. A later move to unstable requires sponsor review and explicit
maintainer approval. Its candidate layout places
architecture-independent code in `/usr/share/vpsfortify`, the command in `/usr/bin`,
configuration under `/etc/vpsfortify` and private state under `/var/lib`. Installation
must not provision accounts, enable scanners or harden the host through maintainer scripts.
Distribution installs must prefer archive-managed dependencies and refuse upstream
executable downloads. Preserve the approved maintainer attribution and MIT source license;
artwork provenance is recorded in [RIGHTS.md](assets/RIGHTS.md).

The packaging candidate is not part of the upstream source-install lifecycle until its
changes are integrated and tested. Required evidence includes a clean source build,
binary build, Lintian, sbuild, autopkgtest, install/upgrade/removal and configuration
preservation, plus packaged-path security and recovery tests. Reproducibility checks
must use the frozen upstream archive, not an earlier working tree.

Unsigned local builds do not establish submission or acceptance. Maintainer signing,
submission drafts and sponsorship steps remain separate. No archive or sponsorship
submission is authorized by an upstream release. See the [maintainer guide](MAINTAINING.md)
and [validation record](VALIDATION.md).
