# Request for Sponsorship draft — not filed

Do not file until an ITP exists, source artifacts are rebuilt and signed, package tests are complete, and the owner has uploaded a reviewable package to Debian Mentors. Replace all bracketed values with verified links/results. This draft contains no fabricated ITP number or Mentors package URL.

**Intended target: experimental.** The sponsor should agree with this target or request a different suite after reviewing alpha maturity and privileged recovery behavior.

```text
To: submit@bugs.debian.org
Subject: RFS: vpsfortify/0.1.0~alpha.2+ds1-7 [ITP] -- Linux host auditing and recovery

Package: sponsorship-requests
Severity: wishlist

Dear mentors,

I am looking for a sponsor for my package "vpsfortify".

 * Package name    : vpsfortify
   Version         : 0.1.0~alpha.2+ds1-7
   Upstream author : Mohamed Habib ElKateb <elkateb.mohamedhabib@gmail.com>
 * URL             : https://github.com/bvbvbv54/VPSFortify
 * License         : MIT (optional scanners are not bundled)
 * Vcs             : https://github.com/bvbvbv54/VPSFortify.git (packaging branch)
   Section         : admin
   Distribution    : experimental

ITP: [insert verified Debian bug number and URL]
Mentors package: [insert uploaded package page]
Source package: [insert signed .dsc URL]

The package targets experimental because the upstream is an alpha and exposes
administrator-authorized operations that can affect host security. The
[Developer's Reference](https://www.debian.org/doc/manuals/developers-reference/resources.html)
suggests experimental for software that may cause grave damage to a system;
this is guidance, not a Policy requirement. A move to unstable should follow
sponsor review, recovery and lifecycle feedback, and a maintainer decision that
the operational risk is acceptable. The package is architecture-dependent
(`linux-any`). Debian unstable and Trixie AMD64 package builds and lifecycle
checks are part of the packaging CI. The native ARM64 package build and smoke
test pass. Full-system Debian Sid ARM64 validation is blocked on runners without
KVM. Candidate `-7` was also evaluated on a physical Raspberry Pi 5 running
Debian 12 Bookworm ARM64; this is not Sid validation. VPSFortify provides
read-only assessment and guarded, administrator-authorized recovery workflows,
and complements specialist scanners.

Build and validation: [insert exact commit-specific CI and artifact links after
owner signing and final source regeneration].

Known limitations: experimental alpha; some scanner integrations are partial
or unavailable; worker scans require administrator-prepared filesystem quotas;
full-system Debian Sid ARM64 validation remains blocked when KVM is unavailable.
The Raspberry Pi was an authorized lab device, not a production-host test. No
off-host restore guarantee is claimed.

I intend to maintain security fixes, Debian compatibility, dependency updates,
and upstream release coordination. Please review the package and advise on
changes needed for Debian Policy, copyright, and NEW review.

Regards,
Mohamed Habib ElKateb
```

The official process asks for a sponsorship request against the BTS `sponsorship-requests` pseudo-package after the source is available, and follow-up should stay on the bug: https://mentors.debian.net/sponsors/rfs-howto/.
