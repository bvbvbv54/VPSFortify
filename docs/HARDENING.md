# Hardening and access safety

Begin with `vpsfortify audit`, then `vpsfortify plan`. Review each selected module and
configuration value before any root invocation. Review the supported systems in
[COMPATIBILITY.md](COMPATIBILITY.md) and the known limitations in [LIMITATIONS.md](LIMITATIONS.md).

Native modules: ssh, users, firewall, fail2ban, updates, exposure, sandboxing, secrets,
tls, integrity, recovery, backups and monitoring. Assessment-only modules refuse mutation.
Recommended/custom/strict profiles select reviewed controls; strict is not a universal safe default.

SSH changes preserve the current administrative port and require conventional ssh.service.
Socket activation and unsupported port migration are refused. A managed Include, syntax
validation, existing authentication/access checks, backup and independent rollback protect
configuration writes. They cannot prove that a provider's external routing is correct.

Standalone nftables changes require explicit review of application ports and existing rules.
Unknown/custom firewall, container/VPN/router interactions can cause refusal. UFW/firewalld
inspection does not imply complete mutation adapters. Cloud firewalls remain outside this tool.

After reviewing a copy of `examples/config.conf`, the modifying command is:

```sh
sudo vpsfortify harden --config /root/reviewed.conf --module ssh --approve
```

The tool prints a transaction ID and the actual confirmation instructions. Open a **new**
administrative SSH connection and run those instructions before the deadline. Reusing the
original connection is refused. Missing confirmation triggers independent rollback. Do not
reboot while confirmation or rollback is pending. Keep an independent provider console.

Fail2ban requires the existing package, an appropriate SSH backend, explicit review of its
service restart, and verification of runtime/log ingestion. Update scheduling requires
`SERVICE_REVIEWED=yes`; unattended package upgrades can restart services. The scheduler
does not change administrator-managed automatic-reboot policy and refuses to enable a new
schedule when that policy explicitly enables reboot. VPSFortify itself never reboots; a
reboot-required finding is left for the administrator to schedule. Explicit update
execution also refuses while the effective APT policy enables automatic reboot. APT dependency
installation/upgrades are explicitly approved and cannot be reversed by restoring
configuration. Service sandbox changes require a reviewed named service and health endpoint;
failed health restores the saved drop-in and original health.

Autonomous Protection remediation is not implemented and is refused. Scanner output never
selects arbitrary commands or triggers native hardening. Administrator-approved native
transactions are the supported remediation workflow in this alpha.
