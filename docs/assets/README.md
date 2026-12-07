# Terminal captures

## Interface

![Main interface](menu.png)

## Host assessment

![SSH and firewall assessment](audit.png)

## Findings

![Backup readiness findings](findings.png)

## Hardening preview

![Recommended profile preview](plan.png)

## Scanner inventory

![Scanner registry](scanners.png)

## Configuration review

![Configuration preview](configuration.png)

## Reports

![Markdown report](report.png)

## Backup and recovery

![Backup and recovery navigation](rollback.png)

## Reproduce the captures

The sessions were recorded in a disposable Debian 13 Linux container through a 100-column,
32-row PTY. The application ran as an ordinary user with `TERM=dumb`, `NO_COLOR=1` and
terminal echo disabled. The environment details and each exact command, input, exit code,
and output are recorded in [captures.json](captures.json). The captures include incomplete
observations as produced. The recovery image shows navigation, not a successful rollback.

The PNGs render the captured terminal text with a distribution-managed DejaVu Sans Mono
font. The renderer adds no title, status, window chrome or other interface elements. It
wraps at 100 columns and does not alter findings.

In a disposable Linux environment marked by `/vpsfortify-disposable`, run as an ordinary
user from the source directory:

```sh
python3 scripts/capture_terminal.py --output /tmp/vpsfortify-captures
```

Copy that manifest to `docs/assets/captures.json`, then render with Pillow and the
distribution-managed free DejaVu Sans Mono font:

```sh
python3 docs/assets/render.py --output /tmp/vpsfortify-terminal-assets
```

The renderer draws recorded plain terminal text on a single background. It adds no title,
footer, status, window chrome or assertion of authenticity. It wraps at 100 columns and
does not truncate output. These are reproducible text renders of PTY sessions, not native
desktop pixel captures. [RIGHTS.md](RIGHTS.md) records artwork and font provenance.
