# Developer guide

The runtime is Bash and Python's standard library. Keep privileged mutation small and
explicit; add capability-specific modules rather than a generic command launcher.

| Directory | Responsibility |
|---|---|
| `bin/`, `core/` | Native command dispatch, strict configuration, transactions and state |
| `modules/`, `adapters/` | Bounded observations and guarded native controls |
| `reporting/` | Native structured findings and export rendering |
| `scanning/` | Engine metadata, normalization and dependency lifecycle |
| `security/` | Policy, identities, fixed systemd jobs, worker and report boundaries |
| `tui/` | Terminal workflow navigation; calls the same CLI operations |
| `tests/` | Unit, security-boundary and disposable VM regressions |
| `man/`, `completions/` | Offline command reference and Bash completion |

Run `make check` on Linux, then `python3 scripts/check_release.py`. Terminal regressions
exercise the executable under a PTY, not a reconstructed screenshot. For privileged
changes run both disposable VM suites and the relevant negative tests. See
[the test matrix](../TESTING.md) and [release procedures](../MAINTAINING.md).

Retain the data-only configuration parser, allowlisted dispatch, independent SSH
confirmation, bounded rollback, fail-closed scanner isolation and private parser
transition. Do not infer an effective guarantee from a configuration write.
Comments should explain these constraints or non-obvious behavior.

When changing public commands, update command help, man page, completion, examples,
regressions and compatibility notes together. Keep local work logs and handoff notes
in ignored `codex/`; publish only reusable maintainer guidance and sanitized evidence.
