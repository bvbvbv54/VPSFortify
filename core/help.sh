#!/usr/bin/env bash
help_text() {
    local command=${1:-} action=${2:-}
    printf 'VPSFortify 0.1.0-alpha.1 — Linux host auditing, hardening and recovery\n\n'
    case $command in
        audit | verify | status | report)
            printf 'Usage: vpsfortify %s [--module NAME[,NAME]] [--format FORMAT] [--config FILE]\n\n' "$command"
            printf 'Assess effective host settings. No persistent toolkit state is created.\n'
            printf 'Formats: terminal, json, markdown, html. Diagnostics go to stderr.\n'
            printf 'Protected or unavailable observations remain incomplete.\n'
            ;;
        plan | harden)
            printf 'Usage: vpsfortify %s [--profile PROFILE] [--config FILE] [--module NAME[,NAME]]' "$command"
            [[ $command != harden ]] || printf ' [--dry-run] [--approve]'
            printf '\n\nProfiles: recommended, strict, custom, audit.\n'
            printf 'Precedence: built-in defaults, profile, configuration file, --module override.\n'
            printf 'plan and harden --dry-run preview changes without applying them.\n'
            printf 'Apply requires root, --approve and successful safety checks. SSH/firewall\n'
            printf 'changes require independent timed rollback and a fresh administrative login.\n'
            ;;
        confirm)
            printf 'Usage: vpsfortify confirm --run-id ID --token TOKEN\n\n'
            printf 'Confirm a pending access-sensitive transaction through sudo from a fresh\n'
            printf 'administrative SSH connection. Keep the original session open.\n'
            ;;
        rollback)
            printf 'Usage: vpsfortify rollback --run-id ID\n\n'
            printf 'Restore a local configuration transaction as root. Packages cannot be undone.\n'
            ;;
        backup)
            printf 'Usage: vpsfortify backup list\n\nList local configuration transactions. Protected state requires root.\n'
            ;;
        updates)
            printf 'Usage: vpsfortify updates %s\n\n' "${action:-check|apply} [--refresh] [--approve]"
            printf 'check reads cached metadata; --refresh explicitly permits a metadata refresh.\n'
            printf 'apply requires root and --approve. Package upgrades cannot be rolled back.\n'
            ;;
        recover)
            printf 'Usage: vpsfortify recover %s\n\n' "${action:-assess|preserve|plan}"
            printf 'assess reads recovery indicators; plan prints rebuilding guidance.\n'
            printf 'preserve requires root and --approve and writes private local evidence.\n'
            ;;
        monitor)
            printf 'Usage: vpsfortify monitor %s\n\n' "${action:-status|baseline|enable|disable} [--approve]"
            printf 'status inspects the timer. baseline stores a private snapshot.\n'
            printf 'enable applies a guarded scheduled-audit transaction; disable stops its timer.\n'
            printf 'Persistent operations require root; baseline, enable and disable require --approve.\n'
            ;;
        menu)
            printf 'Usage: vpsfortify menu\n\nOpen the terminal menu when stdin and stdout are terminals.\n'
            ;;
        *)
            cat <<'EOF'
Usage: vpsfortify COMMAND [OPTIONS]

Assessment:
  audit, verify, status       Read-only host assessment
  report                     Current assessment in a selected format
  plan                       Preview selected hardening controls

Administration (experimental):
  harden                     Apply explicitly approved controls
  confirm                    Confirm through a fresh administrative SSH login
  backup list                List local configuration transactions
  rollback                   Restore a transaction selected with --run-id
  recover assess|preserve|plan
  updates check|apply
  monitor status|baseline|enable|disable

Scanners and scheduled jobs:
  scanner list|health        Inspect optional engines
  scanner scan               Native quick assessment
  scanner install|remove     Explicit dependency lifecycle
  security show|validate     Inspect scanner job policy
  security apply|run|report  Approve fixed jobs, request a run, read private results
  security disable|revoke    Stop jobs or remove their service definitions
  security accounts-install|accounts-remove

Options for native commands:
  --profile PROFILE          recommended (default), strict, custom, audit
  --config FILE              Strict KEY=value data
  --module NAME[,NAME]       Override module selection
  --format FORMAT            terminal (default), json, markdown, html
  --dry-run                  Preview hardening without applying it
  --approve                  Explicit approval; safety checks still apply
  --quiet                    Suppress progress diagnostics
  --verbose                  Show per-check diagnostics
  --no-color                 Plain output (also the default)
  --non-interactive          Do not open the menu
  --help, -h                 Command help
  --version                  Version information

Run 'vpsfortify COMMAND --help' for command options, including scanner/security.
With no command, open the terminal menu; with redirected input, print help.
EOF
            ;;
    esac
    printf '\nExit: 0 complete/pass; 1 error/refusal; 2 failed findings; 3 incomplete assessment.\n'
    printf 'Scanner/security argument parsing uses exit 2 for usage errors.\n'
    printf 'Experimental alpha. See docs/USAGE.md and docs/LIMITATIONS.md.\n'
}
