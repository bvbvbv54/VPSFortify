# CLI, TUI and configuration

`vpsfortify --help` and `vpsfortify scanner --help` are the command references shipped
with the executable. The default command opens the terminal menu; `--non-interactive`
avoids interactive workflow entry. The TUI supports arrow navigation, optional whiptail
and a numbered plain-terminal fallback. It displays plans before asking for approval.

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
FIREWALL_REVIEWED, ROLLBACK_SECONDS, SECURITY_UPDATES, selected SERVICE and HEALTH_URL.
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
