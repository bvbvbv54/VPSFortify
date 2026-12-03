# Maintainer release procedure

1. Inspect local/remote history and preserve concurrent work. Build on a dedicated branch.
2. Update VERSION, CLI version, changelog, supported-command docs and compatibility evidence.
3. Run Linux make check, native and security VM runners and relevant real-engine fixtures.
   Use new disposable guests; never harden the runner host or a production server.
4. Run Gitleaks over reachable history and working files; review raw archives, text and assets
   for infrastructure identifiers and personal paths. Do not publish codex/, logs or transcripts.
5. Run python3 scripts/check_release.py. Review SBOM, modes, checksums and reproducibility.
6. Open a PR, inspect its complete diff and wait for required quality/VM workflows. A maintainer
   may merge a self-reviewed change, but must not describe it as independent human approval.
7. Merge without force-pushing. Tag the tested commit with the appropriate prerelease version.
8. Publish the verified archives, SBOM, SHA256SUMS and release notes as a GitHub prerelease.
   Verify the uploaded bytes and final URLs. Never declare stable support from an alpha pass.

Workflows use pinned action commits, read-only default permissions and no custom secrets for
pull requests. Dependency/source releases are not bundled third-party binaries. Signature and
attestation improvements remain open; do not claim signed artifacts without actual signatures.
The MIT project license is preserved; external engines keep their own registry-listed licenses.
