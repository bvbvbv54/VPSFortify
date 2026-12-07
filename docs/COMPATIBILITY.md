# Compatibility

| Platform | Status |
|---|---|
| Ubuntu 24.04 x86-64, systemd, conventional SSH service | Disposable VM evaluation target; experimental alpha |
| Raspberry Pi 5, Debian 12 Bookworm, ARM64 | Physical evaluation of Debian package `0.1.0~alpha.2+ds1-7`; not Debian Sid validation or general ARM64 support |
| Ubuntu 24.04 protected hosted VPS | Bounded historical read-only/synthetic observations only; no installation claim |
| Ubuntu 22.04/26.04, other Debian releases | Detected where implemented; integrated release unverified |
| RHEL, Fedora and DNF mutation paths | Incomplete / unsupported for modifying deployment |
| ARM64 outside the Raspberry Pi 5 evaluation | Integrated release support unverified; full-system Debian Sid ARM64 VM validation is blocked when the runner lacks KVM |
| Containers / WSL | Useful unit tooling; insufficient for SSH, systemd and reboot guarantees |
| OpenRC / non-systemd scanner isolation | Autonomous jobs unsupported; no unrestricted fallback |

Optional binaries must meet the ranges and resource floors in scanning/registry.json.
ClamAV's current scan floor exceeds the 512 MiB aggregate tier and preflight refuses it.
Quotas require ext4 usrquota and quota kernel support. Socket-activated SSH and unsupported
port migration are explicitly refused. Cloud provider routing/firewalls are not configured.
