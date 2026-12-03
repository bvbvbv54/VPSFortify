# Mandatory scanner storage containment

Alpha autonomous jobs refuse to activate without kernel-enforced ext4 user quotas on every
persistent writable filesystem. The controller queries actual limits for each assigned UID;
the worker repeats the query at every invocation. Missing kernel support, absent enforcement,
unlimited limits or unsupported filesystems fail closed. Audit/plan/native hardening do not
require scanner storage preparation.

Limits are aggregate per UID per filesystem, including multiple jobs for that scanner:
ordinary/coordinator/audit workers require a byte hard limit no greater than 128 MiB;
Grype may use no more than 8 GiB. Every identity requires an inode hard limit at most 8192.
An administrator may set tighter limits; an undersized quota causes an explicit job failure.
Two distinct writable filesystems have two independent limits: plan their combined capacity.
Temporary `/tmp` and `/var/tmp` mounts are each capped at 16 MiB and 2048 inodes, charged
to the service memory cgroup. Scratch and reports use quota-controlled worker storage.

Storage layout and quota enabling are explicit system-administration operations. VPSFortify
does not reformat, remount or repartition a server. Prepare dedicated storage for
`/var/lib/vpsfortify-workers` and updater caches under `/var/cache` using the distribution's
ext4 user-quota procedure. Budget capacity for all UIDs, other workloads and filesystem
metadata. Persist mount/quota configuration using the operating system's supported mechanism.
Do not experiment with a live root filesystem to satisfy this prerequisite.

Install the distribution quota utilities and any required kernel quota modules. The Ubuntu
cloud guest used in validation required `linux-modules-extra-$(uname -r)` for quota_v2.
After `security accounts-install`, set quotas on each relevant mounted filesystem. For an
already prepared synthetic mount `/mnt/scanner-storage`, the shape of the administrative
command is:

```sh
sudo setquota -u vf-yara-x 0 131072 0 8192 /mnt/scanner-storage
```

Units are KiB for byte limits; 131072 is 128 MiB. Apply equivalent limits to **all**
assigned identities including vpsfortify, vf-lynis-audit and vf-aide-audit. Grype's ceiling
is 8388608 KiB; it needs several GiB for its DB and bounded download staging. Merely setting
limits in an inactive quota file does not satisfy validation. Check effective enforcement
with a harmless bounded write on disposable infrastructure. Never fill production storage
as a test. See tests/integration/quota_fixture.py for a VM-only fixture; it is not an
installation script and refuses unmarked environments.

The design uses Linux quotactl_fd and ext4 usrquota enforcement. Other quota/filesystem
mechanisms are currently unsupported. See [the Linux quota ABI](https://www.kernel.org/doc/html/latest/filesystems/quota.html)
and [systemd filesystem isolation](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html).
