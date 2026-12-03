# Testing

Run the static and unit checks on Linux:

```sh
make check
python3 scripts/check_release.py
```

`make check` runs Bash syntax, ShellCheck, shfmt, Python compilation, CLI regressions,
parser/export tests, transaction tests and real PTY navigation. Privileged state tests
run only as root in a marked disposable guest/container and use temporary fixture paths.
They are skipped during ordinary unprivileged development; report skips separately.

```sh
make container-test
VM_MEMORY=1024 VM_CPUS=1 bash tests/integration/vm.sh
VM_MEMORY=1024 VM_CPUS=1 VM_SECURITY_ONLY=1 bash tests/integration/vm.sh
```

The VM runner needs KVM, QEMU, cloud-image-utils, SSH tooling and sufficient disk space.
It verifies a Canonical cloud image checksum, boots a disposable overlay and cleans up
its synthetic keys and overlay on exit. These commands modify the guest, never the host
under test. Do not supply production infrastructure or credentials.

| Gate | Required evidence |
|---|---|
| Native controls | Fresh SSH confirmation, unconfirmed timed rollback, effective firewall traversal, package guards, synthetic workload health failure/recovery and reboot |
| Scanner boundary | Actual per-identity denials, fixed job policy, capability drop before parsing, resource/cancellation limits, enforced quotas and stale-report refusal |
| Lifecycle | Clean install, identical repeated install, active-job/transaction removal refusals, account quarantine/removal, preserved private state and fresh SSH |
| Documentation | Local links, version consistency, actual command help/preview/export examples, capture metadata and human visual review |
| Artifacts | Repeated archive checksum equality, file modes, no local handoff/cache data, SBOM and secret scan |
| Packaging | Separate Debian source/binary builds, Lintian, sbuild, autopkgtest, install/removal/configuration preservation and packaged-prefix recovery tests |

Gitleaks checks reachable history, source and release content. Review images and synthetic
fixtures for infrastructure identifiers as well; secret detectors do not establish anonymity.
Published capture commands and the renderer are in [the terminal gallery](assets/README.md).
Pillow and DejaVu are development-only dependencies.

Passing harmless boundary fixtures does not validate every real scanner. Real-engine
positive paths, rules/baseline lifecycle, larger resource tiers and wider distributions
remain separate gates. The legacy scanner-only runner is not a supported substitute for
approved policy jobs. See [validation](VALIDATION.md), [limitations](LIMITATIONS.md) and
[earlier engineering evidence](assurance/TESTING.md).
