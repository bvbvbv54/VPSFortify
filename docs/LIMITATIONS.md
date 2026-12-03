# Alpha limitations and stable-release gates

This release is for evaluation on disposable infrastructure. Production readiness is blocked.

- Native hardening is experimental and only one Ubuntu 24.04 VM configuration is measured.
  Broader routing, IPv6, cloud-init, custom authentication, application and failure matrices remain open.
- Independent timed rollback works while the guest is running. Pending rollback does not
  survive reboot; never reboot an uncommitted transaction. Package upgrades are not reversible.
- Autonomous jobs now require verified kernel byte/inode quotas. Filesystem preparation is
  administrative; unsupported storage is refused. Quotas bound growth, not storage latency
  or guaranteed scan completion. Kernel/filesystem vulnerabilities remain outside containment.
- Legacy root external profiles are disabled. Use fixed approved jobs; unified multi-engine
  publication and some rule/baseline lifecycle commands are incomplete. The CLI reports refusals.
- Real Grype and both Lynis modes have earlier same-engine Ubuntu measurements. Final
  quota-enabled engine validation is tracked separately; synthetic fixtures prove boundaries,
  not every scanner's compatibility or detection coverage.
- YARA-X, AIDE, osquery and Gitleaks execution policies are experimental. Protected AIDE baseline
  provisioning is incomplete. ClamAV scan memory exceeds the current tier and is refused.
- Autonomous Protection remediation is refused. Administrators can use guarded native
  transactions; scanners cannot authorize changes. Existing OS update policy is not proof
  that unattended package upgrades actually completed. Rule refresh remains explicit.
- Vendor executable signature/attestation coverage is incomplete. HTTPS checksums and reviewed
  commit identities preserve current trust assumptions but do not establish independent authenticity.
- No verified scanner-specific AppArmor matrix, signed external report custody, remote
  notification service or complete cross-worker sanitized dashboard is provided.
- No separately authorized real non-production VPS is available. Persistent hosted-VPS
  deployment and maintenance validation remain outstanding. Production credentials do not
  authorize replacing that environment with an intrusive test host.

A compromised worker can falsify its own findings. The host kernel, systemd, trusted native
code, package manager and administrative review remain part of the trusted computing base.
No claim protects against an attacker with unrestricted root access.
