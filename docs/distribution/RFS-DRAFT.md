# Request for Sponsorship draft — not filed

Do not file until an ITP exists, source artifacts are rebuilt and signed, package tests are complete, and the owner has uploaded a reviewable package to Debian Mentors. Replace all bracketed values with verified links/results. This draft contains no fabricated ITP number or Mentors package URL.

```text
To: submit@bugs.debian.org
Subject: RFS: vpsfortify/0.1.0~alpha.2-1 [ITP] -- Linux server security auditing and hardening toolkit

Package: sponsorship-requests
Severity: wishlist

Dear mentors,

I am looking for a sponsor for my package "vpsfortify".

 * Package name    : vpsfortify
   Version         : 0.1.0~alpha.2-1
   Upstream author : Mohamed Habib ElKateb <elkateb.mohamedhabib@gmail.com>
 * URL             : https://github.com/bvbvbv54/VPSFortify
 * License         : MIT (optional scanners are not bundled)
 * Vcs             : https://github.com/bvbvbv54/VPSFortify.git (packaging branch)
   Section         : admin

ITP: [insert verified Debian bug number and URL]
Mentors package: [insert uploaded package page]
Source package: [insert signed .dsc URL]

The package is architecture-dependent (linux-any) because the runtime relies
on Linux and systemd. AMD64 has been validated; ARM64 remains unverified. The
alpha combines read-only host assessment with explicit hardening plans and
bounded configuration recovery. It complements Debian's specialist scanners
and does not automatically remediate findings. Installation does not apply
host hardening or start scans.

Build and validation:
 * [exact sbuild command, Debian suite and result]
 * [autopkgtest, piuparts, adequate, lintian and reproducibility results]
 * [security boundary evidence URL]

Known limitations: experimental alpha; some scanner integrations are partial
or unavailable; worker scans require administrator-prepared filesystem
quotas. Systemd and kernel-dependent behavior has been tested in disposable
VMs; no production-host tests have been performed.

I intend to maintain security fixes, Debian compatibility, dependency updates,
and upstream release coordination. Please review the package and advise on
changes needed for Debian Policy, copyright, and NEW review.

Regards,
Mohamed Habib ElKateb
```

The official process asks for a sponsorship request against the BTS `sponsorship-requests` pseudo-package after the source is available, and follow-up should stay on the bug: https://mentors.debian.net/sponsors/rfs-howto/.
