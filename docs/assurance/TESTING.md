# Testing

> Historical evidence. Current release behavior and acceptance gates are documented in
> [VALIDATION.md](../VALIDATION.md) and [LIMITATIONS.md](../LIMITATIONS.md).

For the integrated privilege-separation build, use
[SECURITY-TESTING.md](SECURITY-TESTING.md) and the blocked
[security release gate](SECURITY-ASSURANCE.md). The earlier scanner progress below
is historical and is superseded by the measured Grype/Lynis results there.

Run on Linux:

```sh
make container-test
```

The scanner parser suite also runs offline in `make check`. The separate
`VM_SCANNER_ONLY=1` legacy guest flow requires migration to approved policy jobs;
its full profile now refuses root external orchestration. Use `VM_SECURITY_ONLY=1`
for the independent boundary/lifecycle suite and the documented policy scanner fixtures.
Optional ClamAV and reviewed YARA-X rule-import paths require additional fixtures and memory and
remain separately validated. No scanner is installed or run on the production VPS without separate
explicit authorization.

Measured scanner-VM progress: official asset/tag installation and version detection succeeded for
Lynis 3.1.7, Grype 0.122.1, YARA-X 1.25.0, osquery 5.24.1 and Gitleaks 8.30.1; Ubuntu 24.04 APT
installed AIDE 0.18.6 and ClamAV 1.5.4 with service starts blocked by the temporary `policy-rc.d`
guard. The first direct Grype DB refresh grew its staging data to about 2.9 GiB before the local
Docker Desktop VM stopped. That run did not validate a completed database or a scanner report.
The updater now requires 8 GiB free, stages and validates before activation, and caps the finished
DB at 4 GiB. A later staged-refresh attempt ended with a local WSL filesystem I/O error before it
produced a completed database or scan report. The scanner-only VM integration remains incomplete;
these engine installs are not a claim of full scanner support.

The Ubuntu 24.04 disposable image contains ShellCheck, shfmt and the standard-library unittest suite.
`make check` validates syntax, shell lint/formatting, Python compilation and behavior. Root filesystem
tests require the disposable-container sentinel and operate only in a temporary directory under /run.
They test exact backup restoration, mode preservation, idempotence, symlink/traversal refusals, unsafe
parent refusal and corruption detection. CLI tests cover data injection, malformed config, CRLF, invalid
ports, read-only dry-run/audit, exit codes, report escaping and fail-closed approval/access guards.

Real Ubuntu VPS smoke testing is restricted to read-only host assessment and temporary root-private
toolkit files. No application files, service definitions, package state, firewall state, accounts or SSH
configuration may be changed. Public results must contain only anonymized aggregate evidence.

Required before production support:

- Disposable VM matrix: Ubuntu 22.04/24.04/26.04 and Debian 12/13.
- Separate SSH connections for commit, denied/missing key, invalid syntax, Match and cloud-init conflicts.
- Conventional service and socket activation (apply currently refuses sockets), custom current ports.
- IPv4/IPv6 firewall behavior, unknown existing rules, routing, Docker/Podman/Kubernetes/VPN refusal.
- Timed rollback, failure/interruption injection, failed app health, package locks and low disk.
- Repeated hardening: no duplicate rules, configuration writes or unnecessary restarts.
- Controlled VM reboot and persistence verification.
- Audit configuration hashes and service runtime invariants unchanged.

Container success is not evidence of systemd, kernel firewall, boot persistence or external exposure.
The real VPS is not used for disruptive tests or to substitute for an isolated integration matrix.

## Measured development results

- Ubuntu 24.04 container: ShellCheck, shfmt, Python compilation and 26 behavior tests passed before Phase 2 integration.
- Real Ubuntu 24.04 VPS: 58 structured findings and valid JSON, HTML and Markdown reports; dry-run/plan
  and safety-refusal checks passed. 31 PASS, 18 WARN, 2 FAIL, 5 UNKNOWN and 2 SKIP observations were
  reported; audit failure findings are distinct from test failures. No remediation was performed.
- The real-VPS smoke compared SSH/UFW/Fail2ban/APT configuration hashes, normalized nftables rules,
  running service IDs/PIDs/start times/restart counts and toolkit-state presence before/after: unchanged.
  Temporary source and raw reports were removed. No application files or endpoints were inspected.
- Disposable KVM Ubuntu 24.04: installer, new administrative connection commit, repeat SSH apply
  without file timestamp/content changes or another reload, and independent timed rollback passed.
  Full recommended profile application and independent commit passed; guest reboot preserved access,
  SSH policy, the managed firewall and active Fail2ban jail. Synthetic reserved-address ban integration
  passed. Compatible service sandboxing passed; an incompatible synthetic service failed health and
  automatically restored its original configuration and health. Isolated nftables verifier tests also
  rejected missing rules and an incorrect SSH allowance. The broader distro/failure matrix remains open.

To run the destructive guest-only tests locally with KVM:

```sh
docker build -t vpsfortify-vm -f tests/integration/Dockerfile.vm .
docker run --rm --device /dev/kvm --mount type=bind,source="$PWD",target=/work,readonly \
  --mount type=volume,source=vpsfortify-vm-cache,target=/cache vpsfortify-vm
```

The runner downloads a Canonical Ubuntu cloud image over HTTPS, checks its published checksum, creates
an overlay disk and synthetic SSH identities, then destroys the overlay and private keys on exit.
The cached base image remains in the named Docker volume. No production credentials are used.
