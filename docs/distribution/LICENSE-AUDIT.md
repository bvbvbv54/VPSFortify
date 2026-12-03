# Copyright and licensing audit

Audit date: 2026-12-03. Copyright basis is maintainer-confirmed: Mohamed Habib ElKateb is the original author and copyright holder of the original VPSFortify source. The existing MIT notice names “E. Habib”; the owner confirms this is the same person and asks that the existing notice be preserved. Debian metadata uses the full approved name and 2026. The confirmation does not establish rights over third-party components or establish exclusive copyright in generated artwork.

## Project files

`debian/copyright` is the machine-readable DEP-5 declaration. The original source is under MIT to the extent that it contains copyrightable project expression owned by the author. Core Python/Bash code, policy, tests, project-authored text, profiles, and packaging are authored project material unless a file states otherwise. Build/test outputs and factual synthetic terminal transcripts are not treated as separately exclusive copyrighted expression. Review provenance when accepting contributions; do not assume all future material has the same holder/license.

The shield/recovery-arrow logo is AI-generated. VPSFortify makes no claim of exclusive rights or copyright eligibility for that design. Terminal captures are real synthetic output from a disposable VM; no production content is included. Their rasterization uses the distribution-provided DejaVu Sans Mono font at build time; no font binary or glyph is bundled or asserted as project-owned. See `docs/assets/RIGHTS.md`.

## Third parties and distribution

No optional scanner executable, proprietary binary, signatures, or detection database is copied into the upstream or package payload. Optional projects and upstream-stated licenses are listed in `THIRD_PARTY_NOTICES.md`; Debian must assess license texts and complete source availability for each dependency independently. Declaring an upstream license is not a substitute for checking a particular version's copyright files.

Pillow and DejaVu fonts are build-time Debian dependencies. The package does not copy their implementation or font files into the binary package. GitHub Actions and development tools are not vendored into runtime source.

## Evidence and remaining work

- Existing MIT `LICENSE` notice was preserved.
- `debian/copyright` uses DEP-5 format and includes MIT license text.
- `THIRD_PARTY_NOTICES.md` records optional tools and artwork/font scope.
- No credentials or private customer/production evidence are intended in the package; source/history scans remain a pre-upload gate.
- Before upload: regenerate source from the public release, enumerate every tar member, compare DEP-5 globs to the complete file inventory, and have a Debian sponsor independently review license eligibility and all third-party notices.

The Debian Free Software Guidelines and archive copyright review are authoritative; this upstream self-audit does not guarantee a NEW decision. References: [Debian Social Contract and DFSG](https://www.debian.org/social_contract), [Policy copyright chapter](https://www.debian.org/doc/debian-policy/ch-archive.html#copyright-considerations).
