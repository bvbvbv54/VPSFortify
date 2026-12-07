# CLI, TUI and configuration

`vpsfortify --help` and `vpsfortify scanner --help` are the command references shipped
with the executable. The default command opens the terminal menu; `--non-interactive`
avoids interactive workflow entry. The TUI uses arrow or numbered navigation with a plain-terminal fallback.
It groups assessment, profiles, preview, scanners, schedules, reports, recovery and diagnostics.
Only implemented operations are selectable. Apply is labeled experimental and requires
a typed confirmation before the CLI authorization and transaction checks.
Each operation runs in a child process; configuration and approval cannot leak between selections.

| Command | Purpose | Administrative authorization |
|---|---|---|
| `audit`, `verify`, `status` | Read-only assessment | Protected checks can remain incomplete without root |
| `plan` | Preview selected changes | None; no configuration writes |
| `harden --approve` | Apply reviewed controls | Root/sudo and all access guards |
| `confirm --run-id ID --token TOKEN` | Confirm access-sensitive transaction | Separate administrative SSH connection |
| `rollback --run-id ID` | Restore stored configuration | Root/sudo; restoration result must be reviewed |
| `backup list` | List local toolkit transactions | Access to protected state |
| `report --format FORMAT` | Current assessment | Same observation limitations as audit |
| `updates check`, `updates apply --approve` | Cached assessment / explicit upgrades | Refresh and apply are explicit privileged operations |
| `recover assess`, `recover preserve`, `recover plan` | Assess, preserve local evidence, plan rebuilding | Preservation writes protected evidence |
| `monitor status`, `baseline`, `enable`, `disable` | Drift/scheduling lifecycle | Persistent changes require root and approval |
| `scanner list`, `scanner health` | Dependency registry/inspection | Ordinary inspection executes no third-party probes |
| `scanner install ENGINE --approve --allow-network` | Install optional dependency | Explicit root/network approval |
| `security validate FILE`, `security show` | Inspect structured policy | No administrative grant |
| `security apply FILE --approve`, `run JOB` | Approve policy / request approved job | Root/sudo; fixed operation IDs only |
| `security report JOB` | Bounded sanitized report | Caller must be able to open that worker's private report |
| `security disable`, `revoke` | Stop authority / remove owned units | Root/sudo |

## Native configuration

See `examples/config.conf` and `profiles/*.conf`. Configuration is strict key=value data;
unknown keys, invalid values and command syntax are refused. It is never sourced or evaluated.
`--config FILE`, `--profile recommended|strict|custom|audit` and `--module NAME[,NAME]`
select behavior. Strict changes require additional explicit review. Example previews:

```sh
vpsfortify plan --profile recommended
vpsfortify plan --config examples/config.conf --module ssh
vpsfortify audit --module ssh,firewall --format json
vpsfortify report --module ssh --format html > assessment.html
```

Important fields include ADMIN_USER, SSH_PORT=keep, application TCP/UDP ports,
FIREWALL_REVIEWED, SERVICE_REVIEWED, ROLLBACK_SECONDS, SECURITY_UPDATES, selected SERVICE and HEALTH_URL.
Never use a sample administrator value without checking the actual server. Shell expansions
and executable configuration are unsupported. Profiles are reviewed starting points, not
evidence of effective protection.

## Reports and exit codes

Native output supports terminal, JSON, Markdown and escaped standalone HTML. Scanner findings
are normalized data with source, version, affected resource, verification and limitations.
Sensitive matches are redacted; reports still contain security metadata and should remain private.
A worker can forge its own findings; a report is never authorization to change the host.

0 = completed/pass, 1 = execution error/refusal, 2 = failed findings, 3 = incomplete assessment
for the native CLI. Security jobs report their own status plus actual service invocation/result.
A stale successful report cannot certify the latest failed or still-running invocation.

## Offline reference and completion

Source installs include `man/vpsfortify.1` and `completions/vpsfortify.bash` under
`/usr/local/lib/vpsfortify`. Read the manual with
`man /usr/local/lib/vpsfortify/man/vpsfortify.1`; enable completion for the current
shell with `source /usr/local/lib/vpsfortify/completions/vpsfortify.bash`.
Completion lists static commands and local filenames; it never scans or requests sudo.

## Compatibility notes

Existing native commands and JSON finding fields are retained. `verify` and `status`
remain assessment aliases, `report` generates a current assessment, and `scan` remains
an alias for scanner dispatch. `scanner list` and `scanner health` still default to
JSON; `--format terminal` adds a readable inventory. Inspection now reports metadata
without executing scanner code. Consumers must handle `installed-unverified`,
`not-inspected` and version-source fields; an installed binary does not establish readiness.

Unused positional arguments now fail with exit 1 rather than being silently ignored.
Native `SKIP` results now contribute to incomplete exit 3. `monitor baseline` and
`monitor disable` now require `--approve` as persistent operations. Add that flag only
after reviewing the intended state change. `--verbose` opts into per-check diagnostics;
default terminal reports no longer repeat every finding on stderr. Output is plain by
default, including when NO_COLOR is set. Global quiet/verbose/no-color/non-interactive
flags may precede a command or follow a native command; scanner/security options are
listed by their own contextual help. Their argparse usage errors retain exit 2 for compatibility.
