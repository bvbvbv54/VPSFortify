# Proposed Debian maintenance policy

Maintainer: Mohamed Habib ElKateb <elkateb.mohamedhabib@gmail.com>. This is a proposed commitment that the owner must confirm before filing an ITP or RFS.

## Routine work

- Monitor Debian BTS, Debian security announcements relevant to runtime dependencies, and upstream vulnerability reports.
- Track Debian unstable builds and autopkgtests; investigate stable/Ubuntu regressions before claiming compatibility.
- Keep Debian changes in `debian/`, forward applicable fixes upstream, and document non-forwardable policy changes.
- Rebuild source from tagged upstream releases; publish source provenance, test commands and known limitations.
- Update scanner package recommendations when archive availability/licensing changes, without bundling downloaded scanner executables.
- Keep a Debian changelog entry for every packaging upload. Do not add bug-closing numbers before they exist.
- Coordinate security fixes through the project's private vulnerability-reporting channel and Debian security process as applicable; do not disclose embargoed details in public Git history.

## Capacity and support boundaries

This is currently a single-maintainer proposal, with no sponsor or packaging-team agreement. It does not promise a response SLA, backports, security support for unsupported distributions, or parity across Debian/Ubuntu releases. Before requesting sponsorship, the owner should confirm they can monitor package lifecycle and security bugs for the expected support period and arrange a co-maintainer if capacity is uncertain.

## Collaboration

GitHub remains the upstream. Salsa may be considered for Debian packaging collaboration after checking project/team policy and obtaining access; no Salsa repository/account or team acceptance is claimed. Use BTS for package bugs and public sponsor feedback. Coordinate releases with sponsors and document archive-specific patches.
