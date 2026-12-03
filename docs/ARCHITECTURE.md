# Architecture and trust boundaries

Bash is the execution engine. Modules share detection, a strict data-only configuration parser,
structured findings, a controlled dispatcher and a transaction engine. Python 3 standard-library
helpers provide JSON/HTML escaping, write-ahead manifests, no-follow path checks, atomic configuration
replacement and SHA256 integrity. No cloud, telemetry, AI API, or paid service is used.

Every configuration mutation uses `write_config`, which records the original bytes, hash, mode,
ownership and destination before atomic replacement. Identical bytes do not cause a replacement.
Service state is recorded before changing a managed unit. Only a root-owned installation with no
symlinks or non-root-writable code is accepted for a scheduled privileged operation. Operations
serialize with flock. Configuration values never become shell code; module names are allowlisted.

Audit creates only a mode-0700 temporary directory for intermediate structured findings, deleted on
exit. It never initializes persistent toolkit state, refreshes packages, opens container control
sockets, modifies configuration, or restarts services. Some probes such as SSH syntax tests and
Fail2ban configuration validation need root read permissions. Findings become UNKNOWN when data is
unavailable. System executables may have their own normal logging behavior. Reports contain security
metadata and key fingerprints; keep them private. Secret values and process arguments are not collected.

Apply requires an explicit reviewed plan, `--approve`, a conventional active systemd manager and a
trusted installed code tree. SSH and firewall changes additionally require a non-root administrative
SSH account, valid conventional authorized keys, safe path permissions, passwordless administrative
sudo, current connection context, a bounded independent systemd rollback timer and a fresh connection
before commit. `--approve` cannot bypass these checks. No existing keys or accounts are removed.

The managed SSH Include precedes vendor/cloud-init includes to respect OpenSSH first-value semantics.
Syntax and effective current connection policy are checked before reloading. A separate SSH connection
must run `confirm` while the timer remains active; the connection tuple must differ and the sudo user
must match the selected administrator. Multiplexed existing connections are insufficient. Authentication
provenance (the key actually used) is not independently attested by the toolkit; disable connection
multiplexing for confirmation and verify the intended identity explicitly in the client.

Automatic firewall apply is deliberately restricted to a reviewed standalone nftables host with no
unmanaged tables, active competing firewall manager, container engine, detected VPN/bridge or routing.
It never flushes the global ruleset. Its dedicated inet table permits loopback, established/related,
ICMP/ICMPv6, current SSH and explicitly reviewed application ports, denies ingress/forwarding and permits
egress. Existing complex hosts are audit-only until an adapter is tested. Provider policy remains unknown.

Transient rollback timers are not reboot-persistent. Do not reboot or replace the installation during a
pending transaction. A persistent boot recovery path, full service state restoration edge cases, failure
injection and VM reboot tests remain release blockers. Package installations/upgrades and external
changes cannot be reliably rolled back. Restore does not currently detect later administrator edits
before overwriting a managed file; inspect manifests before manual rollback.

The local host, root, system tools and installed project tree are trusted to perform privileged actions.
A root-compromised host can falsify all local observations. Hardening and evidence hashing do not
restore trust: use trusted provider snapshots, external logs and a clean rebuild.
