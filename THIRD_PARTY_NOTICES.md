# Third-party notices

VPSFortify's original source, configuration, tests, documentation and project material are
offered under the upstream MIT license to the extent licensable rights subsist. The original copyright notice is preserved in LICENSE. Upstream confirmed that
E. Habib and Mohamed Habib ElKateb are the same individual and confirmed ownership
of the original source code.
No third-party executable, library source, malware signature database or detection ruleset
is bundled in the source or Debian binary package. Python application code uses the
standard library. Pillow is used only to regenerate documentation images during a build.

Optional engines execute as separate programs and retain their upstream licenses:

| Engine | Upstream | Declared upstream license | Bundled |
|---|---|---|---|
| Lynis | https://github.com/CISOfy/lynis | GPL-3.0 | No |
| Grype | https://github.com/anchore/grype | Apache-2.0 | No |
| YARA-X | https://github.com/VirusTotal/yara-x | BSD-3-Clause | No |
| AIDE | https://github.com/aide/aide | GPL-2.0-or-later | No |
| osquery | https://github.com/osquery/osquery | Apache-2.0 | No |
| ClamAV | https://github.com/Cisco-Talos/clamav | GPL-2.0 | No |
| Gitleaks | https://github.com/gitleaks/gitleaks | MIT | No |

The security/gitleaks.toml file selects the engine's built-in rules without copying them.
The Lynis profile and synthetic YARA fixtures are project-authored configuration/test data.
Optional license declarations do not grant permission to redistribute scanner binaries.
Distribution-packaged scanners include their own copyright and licensing records.

Published terminal images contain actual synthetic guest output and do not embed a font
program. The initial upstream render used a locally available terminal font; the full
captured text is retained. docs/assets/render.py regenerates the images with the
DFSG-free DejaVu Sans Mono font from the distribution fonts-dejavu-core package. Debian
builds use that renderer and declared build dependencies; no proprietary font or executable
is required. No font program is redistributed in this repository.

CI actions and downloaded development tools are external services/tools, not vendored
components. Their respective licenses remain applicable when separately obtained.

The shield/recovery-arrow SVG was AI-generated during release preparation. No exclusive
copyright or copyright eligibility is claimed for that design. Captures contain factual
synthetic observations and text produced by the MIT-licensed program; no exclusive rights
are asserted in facts, third-party glyph designs or other third-party subject matter.
