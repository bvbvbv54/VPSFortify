# Ubuntu Universe synchronization path

No Ubuntu package exists today. Launchpad's official primary archive API returned zero published sources named `vpsfortify` on 2026-12-03. Do not use a PPA as a substitute for archive inclusion.

## Conditional process

1. First obtain Debian archive acceptance and maintain a Debian source package.
2. Confirm the current Ubuntu development series and archive package status in Launchpad.
3. Debian packages newly accepted in unstable may be automatically synced before Ubuntu's Debian Import Freeze (DIF). An experimental-only Debian upload does not enter that automatic path; VPSFortify must first be accepted in unstable. If the package misses DIF, consult current Ubuntu sync guidance and request a manual sync through Launchpad only if the release team permits it.
4. Ubuntu archive administrators review new package publication; target Universe initially. Ubuntu Main would require a separate Main Inclusion Review and is not implied by Universe.
5. Validate Ubuntu build dependencies, autopkgtests and package behavior on the actual target release before proposing synchronization. Do not promise retroactive inclusion in an existing LTS.

## Development release checked

Launchpad series API identified `27.04` as the current development series on the audit date. The exact 27.04 Debian Import Freeze date was not verified from a dated official schedule, so it is intentionally not stated here. Re-check the current [Ubuntu freeze calendar](https://ubuntu.com/project/docs/release-team/freezes/) and [new package process](https://ubuntu.com/project/docs/how-ubuntu-is-made/processes/new-packages/) when Debian acceptance is near. Dates and release-team exceptions change.

Current LTS compatibility is not established by the Debian build. Ubuntu 24.04 was used for upstream system-level integration tests, not a final Debian-package build matrix. 22.04 and 26.04 package builds/tests remain outstanding. Ubuntu Universe is community-maintained archive software and is not equivalent to Canonical commercial support or Main.
