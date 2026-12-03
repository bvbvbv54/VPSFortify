# Host assessment

`vpsfortify audit` observes effective configuration and bounded host metadata.
It creates temporary reports, removes them at exit and creates no persistent toolkit
state by default. It does not install packages, refresh databases or apply hardening.

```sh
vpsfortify audit --module ssh,firewall
vpsfortify audit --module tls --format json
vpsfortify audit --quiet --format json > assessment.json
```

The TLS example remains incomplete until a reviewed configuration supplies `TLS_HOST`.
Protected files and unavailable services produce incomplete observations. Invoking an
audit through sudo can make more native observations available; this is separate from
approving scanner jobs or changes. A configured TLS endpoint check makes a connection
to that endpoint. Review scope before enabling it.

Modules cover SSH, identities, firewall, Fail2ban, cached updates, network exposure,
selected service sandboxing, secret-file metadata, TLS, integrity, recovery, backups
and optional monitoring. Assessment-only modules have no apply operation. Native
metadata checks do not scan application file contents for secrets.

Each finding carries a stable identifier, component category, risk, result, description,
expected and observed conditions, verification method, action and limitations.
Risk expresses the importance of a control; the result expresses what was observed.
A warning or informational observation is not a confirmed vulnerability.

| Result | Interpretation |
|---|---|
| PASS | The stated check observed its expected condition |
| FAIL | The stated check observed a failed condition |
| WARN | Administrative review is needed |
| UNKNOWN | The observation could not be established |
| SKIP | A check was not performed or is optional |
| UNSUPPORTED | The implementation cannot assess this condition |

Any failed check yields exit 2. Otherwise WARN, UNKNOWN, SKIP or UNSUPPORTED yields
exit 3. Only a completed set of passing checks yields exit 0. Control coverage is a
weighted summary of these checks, not a probability of safety. A clean assessment
cannot restore trust after suspected compromise. See [reporting](REPORTING.md),
[recovery](ROLLBACK.md) and [the feature inventory](development/FEATURE-REVIEW.md).
