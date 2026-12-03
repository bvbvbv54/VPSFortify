# Terminal capture provenance

These PNGs render actual UTF-8 PTY output captured in a disposable Ubuntu 24.04 x86-64
KVM guest. `script -q -e` supplied the terminal. The plain TERM=dumb fallback makes the
menu readable in a static capture. No production system was involved.

- `menu.png`: actual menu; input 0 exits.
- `audit.png`: unprivileged SSH/firewall assessment, exit 3 (incomplete observations).
- `plan.png`: actual recommended plan preview, exit 0.
- `scanners.png`: actual dependency health JSON, exit 0; no engines installed in this guest.
- `report.png`: actual Markdown assessment, exit 3; not a clean-scan claim.
- `rollback.png`: administrator backup-management menu in a guest without native runs.

[captures.json](captures.json) retains exact captured output, commands and exit codes.
Rendering removes ANSI controls, wraps at 100 columns and limits images to 32 lines;
truncation is explicitly labeled. The frame/title/footer are presentation, not tool output.
Text and statuses are not rewritten. Read-only failures/incomplete results are preserved.
These are rendered terminal captures, not photographs or native desktop pixel screenshots.

![Report capture](report.png)
![Backup-management capture](rollback.png)

Rendering source and the free-font/AI-artwork provenance are recorded in [RIGHTS.md](RIGHTS.md).
