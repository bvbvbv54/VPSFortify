# Security testing evidence

> Historical evidence. Current release behavior and acceptance gates are documented in
> [VALIDATION.md](../VALIDATION.md) and [LIMITATIONS.md](../LIMITATIONS.md).

> Historical engineering record from the pre-release integration. The final alpha adds
> mandatory disk-quota checks and bounded temporary mounts. Current behavior, evidence
> and production blockers are in [VALIDATION.md](../VALIDATION.md),
> [STORAGE.md](../STORAGE.md) and [LIMITATIONS.md](../LIMITATIONS.md).

Validation date: 2026-12-03, Africa/Casablanca. This records actual results, not a
production certification. Sanitized scanner measurements are in
[evidence/security-assurance.json](../evidence/security-assurance.json).

## Environments and scope

- Disposable Ubuntu 24.04 KVM guests, each configured with 1 vCPU and 1024 MiB RAM.
  These were real virtual machines with systemd, kernel cgroups, network namespaces,
  SSH and reboot. They were not containers or real hosted VPS installations.
- The existing protected Ubuntu 24.04 VPS: bounded source syntax/compilation and
  synthetic unit fixtures in a private temporary directory. No accounts, packages,
  persistent services or privileged helpers were installed. Application files,
  customer data, application processes/configuration and credentials were not inspected.
- Broken Ubuntu WSL was not repaired or restarted. Linux test tools were extracted
  into temporary tooling storage in another WSL environment without repairing its
  interrupted package transaction. Ubuntu guests supplied the authoritative results.

## Executed checks

| Check | Actual result |
|---|---|
| Ubuntu `make check` | Exit 0; ShellCheck, shfmt, Python compilation and 59 unit tests passed, including six disposable-root transaction tests |
| Clean guest installer / security suite | Installer and dedicated-account provisioning passed; explicit account removal, retained worker/cache data quarantine, code uninstall and a fresh SSH connection passed |
| Native VM regression runner | Exit 0: fresh SSH confirmation, repeat apply, timed rollback, firewall, Fail2ban fixture, update scheduling, compatible/incompatible synthetic application health and reboot persistence |
| Direct compromised-identity simulation | All ten dedicated identities denied protected writes, privileged job requests, sudo and unauthorized systemd starts; actual invocation state and protected hashes checked |
| Real scanner execution | Grype 0.122.1 and Lynis 3.1.7 standard/read-capability modes completed in assigned non-root identities |
| Installer environment | Synthetic PYTHONPATH/sitecustomize canary was not executed during the actual installation |
| Version isolation | Harmless probe verified non-root UID, zero effective capabilities, NoNewPrivileges, no administrator environment/privileged descriptors, and absent unrelated host data |
| Elevated observation boundary | Harmless collector read one approved root-owned 0600 fixture, could not write it, could not see another worker's state or excluded synthetic data, and parsed with zero effective capabilities |
| Process limit | Bounded creation of at most 40 harmless sleep processes in new sessions reached the actual TasksMax boundary |
| Memory limit | A bounded 300 MiB fixture in a 192 MiB job produced a kernel cgroup OOM result; SSH runtime unchanged; older success was rejected |
| Cancellation | Actual scanner cgroup emptied in 0.016–0.021 seconds in measured runs |
| Disconnected scheduling | Fixed transient test timer started an already approved service after administrative SSH disconnect; new invocation and successful report verified |
| Product timer reboot persistence | Generated daily timers remained enabled/active; policy/code hashes and all dedicated identity UIDs preserved after guest reboot |
| Protected real VPS | 33 synthetic tests passed in the final pass; selected host-security hashes, selected system-service runtime and toolkit-state presence unchanged. Full deployment is not claimed |

The schedule test accelerated one approved service through a fixed transient test timer.
It did not wait an entire daily/weekly calendar period or alter the generated calendar
definitions. Failed intermediate test assertions were investigated: the initial tmpfs
root exposed an unrelated canary; the final RootDirectory design denies it. Harness
cleanup was corrected for systemd's nested slice naming, expired transient timers and
leftover fixture mode files. No executed denial assertion is waived as an expected pass.

## Grype validation

The original adapter checked a nonexistent `status: "valid"` field. The actual engine
returned `valid: true` and `schemaVersion: "v6.1.10"`. Both boolean validation and the
schema prefix are now handled. A separate failed refresh was caused by using the small
`/run` tmpfs for a large download; updater scratch is now disk-backed and private.
Interrupted Grype download staging is cleaned within the worker's own cache. Validation
deadlines are bounded by the job budget and timeouts are not labeled checksum failures.

Actual measured database: schema v6.1.10, built 2026-12-02T06:27:14Z, engine `valid=true`.
Checksum/schema/age validation settings were retained; no integrity check was disabled.
An actual scan of synthetic Ubuntu 20.04 dpkg metadata for OpenSSL 1.1.1f-1ubuntu2 produced
65 normalized advisory matches, including CVE-2021-3711. No vulnerable binary was installed
and no exploit was attempted. This is a package-metadata test, not a production finding.

## Lynis coverage and performance

The same trusted Lynis 3.1.7 source/profile was used for a conventional authorized root
reference and the two restricted modes. Reported test identifiers are evidence of
execution selection, not proof of equivalent observations or successful protected access.

| Mode | Executed IDs | Skipped IDs | Findings | Wall seconds | Child CPU seconds | Maximum individual child RSS KiB |
|---|---:|---:|---:|---:|---:|---:|
| Conventional root reference, disposable guest only | 254 | 202 | Not used as a protection score | Not used for restricted performance comparison | — | — |
| Standard | 222 | 234 | 29 | 257.299 | 29.284 | 19,456 |
| Read-capability comprehensive | 237 | 219 | 35 | 291.427 | 40.416 | 70,528 |
| Grype controlled inventory | — | — | 65 | 74.145 | 18.472 | 199,124 |

Lynis modes ran concurrently under the shared 25% CPU ceiling. Standard missed 33
reference IDs and added one; comprehensive missed 18 and added one. Exact identifiers
are in the sanitized evidence. Lost areas include privileged authentication, boot,
cryptography, filesystem, firewall and package checks. Root-only UID gates, hidden
sensitive resources, private networking and unavailable privileged system interfaces
change coverage. Neither mode is represented as equivalent to unrestricted root.

RSS is Linux RUSAGE_CHILDREN's maximum individual child value, not simultaneous process-tree
RSS. Scratch bytes were 353,773 / 450,558 for the Lynis modes. Grype's persistent SQLite
database occupied about 3.69 GB, separate from scan scratch. An idle two-second sample
showed zero tasks and zero CPU increment; cgroup memory included about 128.5 MB of charged
file cache, not a resident application daemon. Kernel file-cache charge is not daemon RSS.

## Reproduction

Run only on disposable infrastructure. The VM runner verifies the Canonical cloud image
checksum and creates synthetic SSH credentials and a disposable overlay.

```sh
make check
VM_MEMORY=1024 VM_CPUS=1 VM_SECURITY_ONLY=1 bash tests/integration/vm.sh
VM_MEMORY=1024 VM_CPUS=1 bash tests/integration/vm.sh
```

For the disconnection/reboot checks inside a marked guest with the trusted installation:

```sh
sudo env VF_SECURITY_KEEP=1 python3 /opt/tests/integration/security_boundary.py
sudo python3 /opt/tests/integration/autonomy.py arm
# Disconnect, then establish a fresh administrative session after the timer has fired.
sudo python3 /opt/tests/integration/autonomy.py verify
sudo reboot
# Establish another fresh session.
sudo python3 /opt/tests/integration/autonomy.py reboot-check
```

`scanner_evidence.py` collects only metrics/IDs after the named real-scanner fixtures and
reference report exist. The legacy `VM_SCANNER_ONLY` path still requires migration to
policy jobs; it is not a passing full-engine integration claim. Real YARA-X, AIDE,
osquery, ClamAV and Gitleaks positive runtime compatibility remains outstanding.

A repeat installation attempt after account removal refused the retained root-owned
workspaces. This is intentional; archived data must be reviewed before reusing those
names. A fresh guest was used for the final complete lifecycle run.
