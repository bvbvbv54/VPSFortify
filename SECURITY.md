# Security policy

This development version is not a production assurance product. All versions prior to a tested stable
release should be evaluated in isolated systems first. Do not publish credentials, real infrastructure
identifiers, audit reports or incident evidence in issues.

For a suspected vulnerability, use the repository's private GitHub security reporting if enabled. If it
is unavailable, open a minimal issue asking for a private contact without exploit details or secrets.
Include the affected version, the violated security boundary and a minimal synthetic reproduction when
a private channel is established. No response SLA is currently promised.

Reports of command injection, unsafe privileged writes, access lockout, rollback failure, secret leakage
and audit mutations receive priority. Review all privileged code before installation. The project
cannot establish trust in a system controlled by a root attacker.
