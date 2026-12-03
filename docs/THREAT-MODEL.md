# Threat model

Assume arbitrary code execution under any ordinary scanner or coordinator identity.
The trusted computing base comprises the kernel, systemd/seccomp/cgroups, distribution
runtime and libraries, OS authorization, root-owned installer/control/policy code,
native transaction/rollback engine, and explicitly approved elevated audit code.
An unrestricted root attacker is outside the protection claim.

| Threat | Boundary / consequence / remaining risk |
|---|---|
| Scanner compromise | Dedicated UID, minimal mount root, no capabilities/new privilege acquisition; attacker can falsify its report and read its assigned scopes |
| Coordinator compromise | No sudo/polkit authorization or privileged request channel; attacker can falsify coordinator observations and disrupt its own work |
| Malicious scanned files | Read-only selected mounts and bounded parser process; parser/scanner compromise stays in that worker domain |
| Untrusted scanner output | Bounded pipes/files and normalization/redaction; never shell/eval or remediation input; semantic deception remains possible |
| Malformed configuration | Strict keys/types/IDs/paths/limits and duplicate-key rejection; no executable command, environment, SQL or unit fields |
| Untrusted environment | Isolated Python, fixed unit executable/argv/environment, private HOME/TMPDIR, no inherited administrator file descriptors |
| Compromised updates | Executable/rule updates remain administrator operations; worker DB updates cannot write executable code or policy; poisoned data can still corrupt findings |
| Unauthorized privileged requests | Effective-root authorization and root-owned fixed units; service accounts cannot approve policies or start arbitrary root work |
| Application code modification | Root-owned non-writable installation and ancestor checks; initial administrator source trust remains required |
| Production secrets | Minimal ordinary-worker root, private homes, protected scope intersections and explicit application exclusions; incorrectly approved scopes can expose their contents |
| Report tampering | Cross-worker directories inaccessible, privileged output root-private; a compromised worker can forge its own output; no signature/remote custody claim |
| Resource exhaustion | Per-job and aggregate cgroup limits, bounded output and time, lifecycle scratch cleanup; aggregate disk quota and direct identity use outside services remain limitations |
| Administrator error | No default account/service provisioning during ordinary audit; explicit policy approval; fail-closed unsupported operations and unit collisions; an administrator can still approve excessive data access |
| Elevated audit compromise | Read-only host view, protected files/IPC, no capabilities/network; root UID and broader metadata access remain materially more sensitive than ordinary workers |

Protected resources include production data/secrets, SSH/firewall policy, trusted code,
system unit definitions, autonomous policy, transaction manifests/backups, AIDE baselines,
and other workers' data. Scanner installation, privileged observation, and host mutation
are separate authorization boundaries. No scanner can turn a finding into a command.

The model does not prove resistance to kernel/runtime vulnerabilities, a hostile
administrator, all side channels, or all distribution-specific helper behavior. A
root-owned executable is a necessary trust condition, not an assurance of correctness.
