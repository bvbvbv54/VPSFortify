# Debian packaging validation report

Snapshot: 2026-12-03. Environment: disposable Ubuntu 24.04 x86-64 KVM, with signed Debian unstable debootstrap/chroot and a separate clean sbuild chroot. No production VPS was accessed. These results apply to the checkpoint before the latest copyright/docs and fixture guard edits; rerun after final source export before upload.

## Results

| Tool/check | Observed result | Limit |
|---|---|---|
| `dpkg-buildpackage -S -us -uc` | Passed; emitted `.dsc`, `.orig.tar.xz`, `.debian.tar.xz`, source `.changes` and `.buildinfo` | Unsigned local artifacts; regenerate from final public source |
| `sbuild --chroot=sid-amd64-sbuild --dist=sid --no-run-lintian -A ...dsc` | Passed; clean Debian unstable build, 61 upstream tests, 6 root-state tests skipped without sentinel | Must rebuild after final edits; does not prove all runtime operations |
| independent `dpkg-source -x` + network-disabled binary rebuild | Passed in a fresh extraction | `reprotest`/`diffoscope` comparisons not yet performed |
| Lintian on `vpsfortify_0.1.0~alpha.1-1_all.deb` | 0 errors, 3 warnings | Two direct dpkg database reads (`adapters/packages/apt.sh`, `security/worker.py`) need maintainer review; `initial-upload-closes-no-bugs` is expected until an ITP exists. No override added. |
| `autopkgtest` | Not yet run to completion | Root security test requires a full isolated machine, not a container/shared host |
| piuparts, adequate | Not yet run | Must use disposable clean package state |
| package install/upgrade/remove/purge | Not yet run against final .deb | Existing upstream VM tests are not Debian package lifecycle evidence |
| Debian stable / Ubuntu package matrix | Not run | Only unstable source/binary build is evidenced |
| official archive | Not published | No ITP, signed Mentors upload, sponsor, NEW decision or archive installation |

## Build commands

After exporting the source and creating a clean Debian unstable sbuild chroot, repeat:

```sh
dpkg-source -x vpsfortify_0.1.0~alpha.1-1.dsc source-check
sbuild --chroot=<clean-sid-chroot> --dist=sid --no-run-lintian -A vpsfortify_0.1.0~alpha.1-1.dsc
lintian vpsfortify_0.1.0~alpha.1-1_amd64.changes
autopkgtest vpsfortify_0.1.0~alpha.1-1_amd64.changes -- null
piuparts --distribution sid vpsfortify_0.1.0~alpha.1-1_all.deb
adequate vpsfortify
reprotest --vary=build_path,build_environment vpsfortify_0.1.0~alpha.1-1.dsc -- sbuild --chroot=<clean-sid-chroot> --dist=sid
```

Commands are a reproducibility recipe, not claimed completed checks. For the isolated autopkgtest use a disposable VM backend and confirm `Restrictions: isolation-machine` is honored. Capture unredacted tool logs locally, sanitize and review them before adding public evidence.
