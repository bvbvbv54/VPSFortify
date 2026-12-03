# Findings and reports

```sh
vpsfortify report --module ssh --format terminal
vpsfortify report --module ssh --format json > assessment.json
vpsfortify report --module ssh --format markdown > assessment.md
vpsfortify report --module ssh --format html > assessment.html
```

`report` performs a current native assessment; it does not reopen a previous run.
JSON on stdout is separate from progress and error diagnostics on stderr. `--quiet`
suppresses ordinary progress; `--verbose` adds per-check diagnostics. Terminal output
wraps to the terminal width, with a 32-column minimum and 120-column maximum.
Output is plain by default; `--no-color` and `NO_COLOR` need no special terminal support.

The native JSON schema remains version 1. Existing finding fields and score fields are
retained; `summary` adds result counts. Consumers should accept additional fields.
No finding severity or observed evidence is changed for presentation.
See [assessment status semantics](HOST-ASSESSMENT.md).

Terminal rendering escapes control and directional-format characters. Markdown escapes
embedded HTML and link syntax; HTML escapes all finding values, contains no scripts
or external resources, and declares a restrictive content security policy. JSON retains
structured evidence with Unicode escaping. Treat exported data as untrusted input in
downstream systems and escape it for its destination.

These exports are not anonymous: host paths, service metadata and selected endpoint
information can remain sensitive. Store them with restricted permissions and review
before sharing. The scanner adapters redact secret values; no blanket redaction
guarantee applies to arbitrary native metadata or third-party evidence.

Policy job reports are a separate private format. `sudo vpsfortify security report JOB`
opens an authorized report descriptor, then parses it in a fresh unprivileged process.
Service invocation identity and result distinguish a current result from a stale one.
A worker can forge its own findings; reports never authorize changes. See
[scanner isolation](SCANNER-ISOLATION.md).
