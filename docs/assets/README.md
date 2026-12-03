# Terminal gallery and capture provenance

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

The sessions were recorded under a 100-column, 32-row PTY in a disposable Ubuntu 24.04
x86-64 KVM guest. The application runs as an ordinary user, with TERM=dumb, NO_COLOR=1
and terminal echo disabled. These views intentionally retain incomplete observations;
audit, findings and report return 3. Preview and inventory return 0. The recovery image
shows navigation, not a successful rollback. No private production data is used.

[captures.json](captures.json) contains the original output, commands, input, exit codes,
UTC time, runtime source digest, terminal dimensions and redaction statement. The recovery
menu image selects the recorded submenu lines, with its viewport recorded in the manifest.
Other images show the complete output. No findings are rewritten or removed.

In an already prepared disposable guest marked by `/vpsfortify-disposable`, run as an
ordinary user from the source directory:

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
