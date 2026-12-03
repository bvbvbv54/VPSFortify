# Debian NEW reviewer evidence checklist

The FTP team reviews new source/binary packages; none have been submitted. This checklist is not evidence of acceptance.

- [ ] Real ITP registered; package name checked against archive and WNPP.
- [ ] Final source `.dsc`, orig and Debian tarball downloadable and signed by owner.
- [ ] DEP-5 copyright covers every file and generated asset; preserved upstream MIT notice and third-party notices verified.
- [ ] No opaque binaries, bundled scanner rules/databases, private data, or undeclared build-time downloads.
- [ ] `dpkg-source -x` and clean sbuild reproducible using declared build dependencies.
- [ ] Lintian errors fixed; warnings investigated with evidence and no unjustified overrides.
- [ ] `autopkgtest` normal and isolated root security tests completed; unexecutable machine-only tests explicitly documented.
- [ ] Install, repeated install, upgrade, remove, purge and retained-state safeguards verified in disposable VM.
- [ ] piuparts, adequate, reproducibility and diffoscope outcomes recorded.
- [ ] Unit/service ownership, permissions, systemd units and package maintainer scripts reviewed.
- [ ] No package lifecycle operation changes SSH/firewall, creates accounts, configures quotas, scans, or enables services.
- [ ] Dependency alternatives and optional scanners explained; package works with optional tools absent.
- [ ] Threat model, privilege model, known limitations and upstream maintenance plan are public.
- [ ] Sponsor has reviewed source and RFS is linked to actual ITP and Mentors upload.

Respond to reviewer requests on the relevant public review channel. Preserve each requested change as a forwardable patch or upstream fix; rebuild and re-run checks before uploading a corrected source version. Never claim NEW acceptance until Debian archive metadata shows publication.
