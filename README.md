# VPSFortify

**Linux host auditing, hardening and recovery.**

<img src="docs/assets/vpsfortify.svg" width="80" alt="VPSFortify shield and recovery arrow">

[![Checks](https://github.com/bvbvbv54/VPSFortify/actions/workflows/validate.yml/badge.svg)](https://github.com/bvbvbv54/VPSFortify/actions/workflows/validate.yml)
[![VM tests](https://github.com/bvbvbv54/VPSFortify/actions/workflows/vm.yml/badge.svg)](https://github.com/bvbvbv54/VPSFortify/actions/workflows/vm.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

VPSFortify helps administrators assess Linux servers, review configuration weaknesses,
apply explicitly authorized changes and restore configuration when changes fail.
SSH and firewall transactions require a fresh administrative connection before commit;
an independent rollback timer restores unconfirmed changes.

**Experimental alpha (`0.1.0-alpha.2`).** Evaluate in a disposable VM first. Keep provider
console access available before applying hardening. Review the [limitations](docs/LIMITATIONS.md),
especially pending transactions, scanner coverage and platform compatibility.

## Features

![VPSFortify terminal menu](docs/assets/menu.png)

- Native assessment of SSH, identities, firewall, updates, exposure and other host controls.
- Configuration previews, protected backups and guarded hardening transactions.
- Terminal, JSON, Markdown and HTML findings with evidence and administrative actions.
- Optional restricted scanner jobs, explicit database updates and approved schedules.
- Recovery assessment, local evidence preservation and rebuilding guidance.

## Installation

On the Ubuntu 24.04 evaluation platform, install Bash 4.4+, Python 3 and the utilities
listed in the [installation guide](docs/INSTALLATION.md). systemd is required for
hardening rollback and restricted scanner jobs.

```sh
git clone https://github.com/bvbvbv54/VPSFortify.git
cd VPSFortify
git checkout v0.1.0-alpha.2
sudo bash scripts/install.sh
vpsfortify --version
```

Review the selected source before running the installer as root. Installation does not
apply hardening, create worker accounts or enable jobs. Upgrades and removal require
review of pending transactions and scheduled services.

VPSFortify is **not available in the official Debian or Ubuntu archives**. Debian
packaging and archive submission are tracked separately; see [distribution packaging](docs/DISTRIBUTION.md).

## Quick start

```sh
vpsfortify audit --module ssh,firewall
vpsfortify audit --format json > assessment.json
vpsfortify plan --profile recommended
vpsfortify scanner list --format terminal
vpsfortify --help
vpsfortify
```

Audit creates no persistent toolkit state by default. Exit 2 means failed checks;
exit 3 means incomplete observations. Reports can contain sensitive metadata.
Follow the [hardening guide](docs/HARDENING.md) before applying a configuration.

VPSFortify never reboots the host. It reports reboot-required markers for administrator
review and leaves reboot timing to the operator. Enabling unattended security updates
requires explicit review because package upgrades can restart services; VPSFortify does
not alter an existing unattended-upgrades reboot policy and refuses update operations
while that policy enables reboot. SSH reloads, Fail2ban restarts,
and selected service restarts are limited to reviewed transactions and may briefly affect
the named service. See the [hardening guide](docs/HARDENING.md) and `vpsfortify(1)`.

## Platforms

Ubuntu 24.04 x86-64 with systemd is the evaluation platform. Other detected Linux
systems are unverified. OS recognition does not establish feature support.
See the [compatibility matrix](docs/COMPATIBILITY.md).

## Documentation

Start with the [user documentation](docs/README.md) for configuration, assessment,
hardening, scanners, reporting and recovery. The [architecture](docs/ARCHITECTURE.md),
[security model](docs/PRIVILEGE-MODEL.md), compatibility notes and Debian packaging guide
cover implementation and maintenance details.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
Run `make check` on Linux. Changes to privileged behavior require disposable VM tests.

## Security reporting

Report vulnerabilities through [private security reporting](https://github.com/bvbvbv54/VPSFortify/security/advisories/new).
Keep credentials, infrastructure identifiers and production reports out of public issues.
See [SECURITY.md](SECURITY.md) for scope and disclosure guidance.

## License

[MIT](LICENSE). Optional scanner engines are installed separately and retain their own
licenses. See [third-party notices](THIRD_PARTY_NOTICES.md) and [artwork provenance](docs/assets/RIGHTS.md).
