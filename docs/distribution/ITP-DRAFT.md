# ITP draft — owner review required

**Not submitted. No Debian bug number has been assigned.** On 7 December 2026, the all-suite Debian package-name search returned no result, the WNPP project search showed no matching entry, and the current WNPP BTS report query showed no matching VPSFortify report. Search indexes can lag; recheck the archive, WNPP and BTS immediately before filing.

```text
To: submit@bugs.debian.org
Subject: ITP: vpsfortify -- Linux server security auditing and hardening toolkit

Package: wnpp
Severity: wishlist
Owner: Mohamed Habib ElKateb <elkateb.mohamedhabib@gmail.com>

I intend to package vpsfortify for Debian.

Package name: vpsfortify
Upstream author: Mohamed Habib ElKateb
Upstream version: 0.1.0-alpha.2 (experimental alpha)
Upstream URL: https://github.com/bvbvbv54/VPSFortify
License: MIT (optional third-party tools are not bundled)
Languages: Python 3 and Bash
Section: admin

Description: Linux server security auditing and hardening toolkit
 VPSFortify provides read-only host assessment, hardening previews, and
 administrator-authorized configuration transactions with backups, health
 checks, and timed rollback. Optional third-party scanner integrations use
 separate restricted workers. It does not automatically apply hardening or
 remediate scanner findings. The current upstream release is experimental.

Rationale: Debian already provides specialist tools including Lynis,
debsecan, debsums, AIDE, and ClamAV. VPSFortify is intended to coordinate
selected observations and transactional recovery for administrators who need
to review proposed host changes, preserve access, and roll back failed
changes. It does not replace those specialist packages or claim equivalent
scanner coverage. The package remains alpha and requires review of its
maintenance capacity and supported operations.

I plan to maintain the package myself and work with a Debian sponsor. I will
monitor Debian bugs, rebuild for supported Python/systemd changes, track
security issues, and coordinate upstream releases. I have not yet obtained a
sponsor or Debian Maintainer status.
```

Before sending: owner verifies the contact address and maintenance commitment, searches current WNPP/BTS and archive, resolves all readiness gates, reviews wording, then sends using their own identity. Keep the returned real bug number in changelog only after registration. WNPP guidance: https://www.debian.org/devel/wnpp/.
