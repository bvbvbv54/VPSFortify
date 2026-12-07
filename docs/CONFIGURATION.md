# Configuration

Native commands use strict `KEY=value` data. Files are never executed. Unknown keys,
shell substitutions, malformed values and symlink configuration files are refused.
Use [the annotated example](../examples/config.conf) as a reference.

Values are applied in this order:

1. Built-in defaults.
2. The selected `--profile recommended|strict|audit` file; `custom` skips profile loading.
3. The explicit `--config FILE`, if supplied.
4. The command-line `--module` selection, if supplied.

No environment variable supplies configuration, and no file in the current directory
is loaded implicitly. `--format`, `--approve` and other execution flags are CLI options,
not configuration keys. The native parser accepts one value per key, without shell quoting.
CRLF files and blank/comment lines are accepted; leading whitespace on a key is refused.

```sh
vpsfortify plan --config examples/config.conf
vpsfortify plan --profile custom --config examples/config.conf --module ssh
```

`ADMIN_USER`, application ports and `FIREWALL_REVIEWED` express an administrator's
review; they do not establish actual connectivity. SSH/firewall preflight and a new
administrative connection are still required. Strict profiles also require
`STRICT_REVIEWED=yes`. See [hardening](HARDENING.md).

`SERVICE_REVIEWED=yes` is required before enabling unattended package upgrades or
restarting Fail2ban. It acknowledges that package upgrades may restart services and that
the Fail2ban change briefly restarts its service. It does not authorize a reboot.

Scanner jobs use a separate, versioned JSON policy. Inspect
[the policy example](../examples/security-policy.json) and validate it with
`vpsfortify security validate examples/security-policy.json`. Applying a policy requires
root, explicit approval, trusted paths and working isolation/storage prerequisites.
See [scanner integration](SCANNERS.md).
