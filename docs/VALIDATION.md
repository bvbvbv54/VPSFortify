# Validation

Run the upstream regression suite on Linux with:

```sh
make check
python3 scripts/check_release.py
```

Debian packaging checks run in the [Debian package workflow](../.github/workflows/debian-package.yml). It builds from the pinned upstream release, uses a clean Debian unstable build environment, and checks the package on Debian stable. The workflow also runs Lintian, autopkgtest, package lifecycle checks, reproducibility comparisons, and packaged behavior in disposable virtual machines.

Systemd, kernel quota, network, and reboot behavior require disposable virtual machines. Container results do not establish those properties. Do not use production hosts for these tests. Check the workflow run for the exact commit under review; results from an earlier revision do not validate later changes.
