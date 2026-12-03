# v0.1.0-alpha.2

Linux host auditing, hardening and recovery. This experimental alpha improves the
administrator interface and project documentation while retaining the existing
transaction and restricted execution boundaries. Evaluate in a disposable Ubuntu
24.04 VM; broader platform and real-engine lifecycle validation remains incomplete.

- Workflow-oriented TUI; each operation uses a separate CLI process.
- Contextual help, offline man page and static Bash completion.
- Metadata-only scanner inventory and explicit unknown readiness.
- Result counts, terminal wrapping and safer Markdown/HTML/control rendering.
- Indexed user guides, pinned-source comparative review and feature inventory.
- Eight reproducible synthetic terminal views, with raw output and free-font renderer.

Compatibility: native JSON fields remain; summary counts are additive. Unused positional
arguments are refused. Skipped native checks return incomplete (3). Monitor baseline
creation and timer disable require --approve. Scanner list/health retain JSON defaults;
installed metadata is not a measured scan or version probe.

See [validation](https://github.com/bvbvbv54/VPSFortify/blob/v0.1.0-alpha.2/docs/VALIDATION.md)
and [limitations](https://github.com/bvbvbv54/VPSFortify/blob/v0.1.0-alpha.2/docs/LIMITATIONS.md).
Optional engines are not bundled. No official Debian/Ubuntu archive availability is
claimed. The Debian packaging initiative remains independent.
