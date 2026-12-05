# Debian sponsor and Mentors preparation

## Owner actions

1. Confirm that the maintainer name and email in `debian/control` match the owner's Debian/Mentors identity.
2. Create or verify the maintainer's Debian and Mentors accounts. Create or use an OpenPGP signing key controlled by the maintainer, then register its public key and fingerprint with Mentors. Never share the private key or passphrase.
3. Build and inspect the final source package. Verify its checksums and use `debsign` locally to sign the `.dsc` and source `.changes` with the registered key. This workspace contains unsigned artifacts only.
4. Configure `dput` using Mentors' current HTTPS instructions, upload the signed source `.changes`, and confirm the package appears on the maintainer's Mentors page. Keep the review bundle and the upload receipt.
5. File the ITP from the owner's email after checking current WNPP/BTS state. Add the returned real bug number to a new changelog entry, rebuild and revalidate, then update Mentors with the signed revision.
6. File the RFS against `sponsorship-requests` with the real ITP number, Mentors page, exact version and commit-specific CI evidence. Monitor the bug and respond to sponsor feedback.

Debian's Developer's Reference says the first upload of a new source package must include binary packages for NEW review. A source-only artifact is useful for Mentors review, but the sponsor must ensure the eventual first archive upload includes the required binary package as well.

## HTTPS upload configuration

The current [Mentors maintainer instructions](https://mentors.debian.net/intro-maintainers/) document this HTTPS target in `~/.dput.cf`:

```ini
[mentors]
fqdn = mentors.debian.net
incoming = /upload
method = https
allow_unsigned_uploads = 0
progress_indicator = 2
allowed_distributions = .*
```

Verify the live instructions before use. Example owner-side commands, after downloading a final review bundle, are:

```sh
sha256sum -c SHA256SUMS
debsign -k <registered-key-fingerprint> vpsfortify_<version>_source.changes
gpg --verify vpsfortify_<version>.dsc
gpg --verify vpsfortify_<version>_source.changes
dput mentors vpsfortify_<version>_source.changes
```

The first command verifies the CI bundle; signing changes the `.dsc` and `.changes`, so verify those signatures after signing. Do not run these commands on unsigned or stale artifacts. `dput` must use the maintainer's own registered key. Keep signing material out of the repository and CI.

## Sponsor expectations and collaboration

A sponsor reviews the actual source and may request changes before uploading. This does not grant acceptance; a new source package remains subject to NEW review. Review public Debian packaging teams only after reading their current participation and scope. The [Debian Security Team](https://wiki.debian.org/Teams/pkg-security) is a possible place to investigate, not an assumed sponsor or endorser. Do not mass-message maintainers. Use a properly filed RFS and relevant public team process; state that the package is alpha and disclose its test gaps.

`debian/salsa-ci.yml` points to the official Salsa CI Debian recipe. No Salsa project has been created or configured. If the owner later chooses Salsa for packaging collaboration, create the repository under the appropriate account/team and select `debian/salsa-ci.yml` in that project's CI/CD settings. The recipe itself and any upstream changes remain subject to Salsa's current CI policy.
