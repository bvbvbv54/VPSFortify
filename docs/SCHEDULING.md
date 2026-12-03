# Scheduled assessments

Two existing scheduling paths serve different purposes:

| Path | Purpose | Results |
|---|---|---|
| `monitor` | Optional daily native read-only audit | systemd journal |
| `security` policy jobs | Fixed restricted engine and explicit update jobs | Private per-worker reports |

Inspect native scheduling with `vpsfortify monitor status`. On systemd hosts this returns
the actual timer status; a missing or inactive timer is not successful protection.
`monitor baseline --approve` explicitly stores a local snapshot after independent trust
review. `monitor enable --approve` applies a guarded monitoring transaction;
`monitor disable --approve` stops the timer. Persistent operations require root.
The native timer runs a read-only audit as root under systemd restrictions; it is separate
from the scanner identity model. The journal can contain private security metadata.

For scanner jobs, validate a reviewed JSON policy, provision accounts separately and
apply the policy only after all containment prerequisites pass. See [scanners](SCANNERS.md)
and [storage](STORAGE.md). `vpsfortify security show` displays the approved schedules.
Starting a job returns a request acknowledgement; inspect service state and its private
report to establish completion. Approved timers continue after the SSH session ends.

Scheduling never authorizes autonomous SSH/firewall remediation. Protection-mode
remediation is refused. Database jobs require explicit network policy; ordinary scans
do not refresh rules or databases. Revoke jobs before removing their code or identities.
