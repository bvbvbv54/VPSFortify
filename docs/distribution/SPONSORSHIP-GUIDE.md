# Debian sponsor and Mentors preparation

## Owner actions

1. Create/verify a Debian account and a Debian Developer's keyring-compatible OpenPGP identity. The signing key must be controlled by the maintainer; do not send a private key to an agent or commit it.
2. Follow the current [Mentors maintainer introduction](https://mentors.debian.net/intro-maintainers/) and [upload instructions](https://mentors.debian.net/). Configure `dput` for the current HTTPS Mentors target according to the live instructions; do not copy stale passwords or target settings from this document.
3. Obtain and validate the final signed `.dsc` and `.changes` with `debsign` using the owner's key, then upload the signed source artifacts. This workspace's artifacts are unsigned and are not suitable for upload.
4. File the ITP only after owner review, then upload the source to Mentors and file the RFS using the real ITP number and package URL.
5. Monitor BTS and Mentors, answer review comments, upload a new signed revision as requested, and update the changelog truthfully.

## Draft local dput target

Use the Mentors-documented target and account flow current at upload time. A local template may resemble:

```ini
[mentors]
fqdn = mentors.debian.net
method = https
incoming = /upload
allow_unsigned_uploads = 0
```

Verify the server's current configuration requirements before using this template; no credentials are stored here. `dput` must upload the source `.changes` only after every checksum, key fingerprint and artifact is reviewed by the owner.

## Sponsor expectations and collaboration

A sponsor reviews the actual source and may request changes before uploading. This does not grant acceptance; a new source package remains subject to NEW review. Review public Debian packaging teams only after reading their current participation and scope. The [Debian Security Team](https://wiki.debian.org/Teams/pkg-security) is a possible place to investigate, not an assumed sponsor or endorser. Do not mass-message maintainers. Use a properly filed RFS and relevant public team process; state that the package is alpha and disclose its test gaps.

`debian/salsa-ci.yml` points to the official Salsa CI Debian recipe. No Salsa project has been created or configured. If the owner later chooses Salsa for packaging collaboration, create the repository under the appropriate account/team and select `debian/salsa-ci.yml` in that project's CI/CD settings. The recipe itself and any upstream changes remain subject to Salsa's current CI policy.
