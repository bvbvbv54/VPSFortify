# Compatibility

| Platform | Status |
|---|---|
| Ubuntu 24.04 x86-64, systemd, conventional SSH service | Disposable VM evaluation target; experimental alpha |
| Ubuntu 24.04 protected hosted VPS | Bounded historical read-only/synthetic observations only; no installation claim |
| Ubuntu 22.04/26.04, Debian | Detected where implemented; integrated release unverified |
| RHEL, Fedora and DNF mutation paths | Incomplete / unsupported for modifying deployment |
| ARM64 | Registry/ABI paths exist; no integrated VM evidence |
| Containers / WSL | Useful unit tooling; insufficient for SSH, systemd and reboot guarantees |
| OpenRC / non-systemd scanner isolation | Autonomous jobs unsupported; no unrestricted fallback |

The Debian package declares Python 3.8 or newer. The upstream unit suite ran on Python 3.8;
six root-filesystem tests were skipped because these WSL runs were not disposable marked test
environments. This does not validate systemd, kernel isolation, quota or reboot behavior.

Optional binaries must meet the ranges and resource floors in scanning/registry.json.
ClamAV's current scan floor exceeds the 512 MiB aggregate tier and preflight refuses it.
Quotas require ext4 usrquota and quota kernel support. Socket-activated SSH and unsupported
port migration are explicitly refused. Cloud provider routing/firewalls are not configured.
