#!/usr/bin/python3
"""Write a CI artifact manifest tied to the exact packaging revision."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def run(*args: str) -> str:
    try:
        result = subprocess.run(args, check=True, text=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"
    return result.stdout.strip()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


root = Path(sys.argv[1]).resolve()
root.mkdir(parents=True, exist_ok=True)
logs = root / "logs"
version = run("dpkg-parsechangelog", "-SVersion")
deb_revision = version.rsplit("-", 1)[-1]
upstream_version = version[: -(len(deb_revision) + 1)]
source_sha = os.environ.get("GITHUB_SHA", "unknown")
ansi_escape = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
source_tag = (logs / "upstream-tag.txt").read_text().strip() if (logs / "upstream-tag.txt").exists() else "v0.1.0-alpha.2"
source_tag_sha = (logs / "upstream-commit.txt").read_text().strip() if (logs / "upstream-commit.txt").exists() else "unverified"
arch = run("dpkg", "--print-architecture")
stages = {}
for item in os.environ.get("VALIDATION_STAGES", "").split(";"):
    if not item:
        continue
    name, outcome = item.split("=", 1)
    status = {"success": "PASS", "failure": "FAIL", "blocked": "BLOCKED", "cancelled": "BLOCKED", "skipped": "NOT TESTED"}.get(outcome, "NOT TESTED")
    stages[name] = {"status": status, "workflow_outcome": outcome}

build_logs = sorted(root.rglob("*.build"))
tests = {"total": None, "skipped": None, "skip_reasons": []}
evidence_read_errors = []
for path in build_logs:
    if not path.is_file():
        continue
    try:
        content = path.read_text(errors="replace")
    except OSError as error:
        evidence_read_errors.append({"path": path.relative_to(root).as_posix(), "error": str(error)})
        continue
    match = re.search(r"Ran (\d+) tests? in", content)
    if match:
        tests["total"] = int(match.group(1))
    skipped = re.search(r"OK \(skipped=(\d+)\)", content)
    if skipped:
        tests["skipped"] = int(skipped.group(1))
        tests["skip_reasons"] = sorted(set(re.findall(r"skipped '([^']+)'", content)))
if tests["total"] is not None and tests["skipped"] is not None:
    tests["passed"] = tests["total"] - tests["skipped"]

lintian_version = logs / "lintian/lintian.version"
tool_versions = {
    "dpkg-buildpackage": run("dpkg-buildpackage", "--version").splitlines()[0],
    "dpkg-source": run("dpkg-source", "--version").splitlines()[0],
    "sbuild": run("sbuild", "--version").splitlines()[0],
    "autopkgtest": run("dpkg-query", "-W", "-f=${Version}", "autopkgtest"),
    "reprotest": run("dpkg-query", "-W", "-f=${Version}", "reprotest"),
    "diffoscope": run("diffoscope", "--version").splitlines()[0],
    "lintian": lintian_version.read_text().strip() if lintian_version.exists() else "not-run",
}
vm_logs = {
    "debian-sid-amd64": logs / "package-vm-sid-amd64.log",
    "debian-trixie-amd64": logs / "package-vm-trixie-amd64.log",
    "ubuntu-24.04-amd64": logs / "package-vm-ubuntu-amd64.log",
    "debian-sid-arm64": logs / "package-vm-sid-arm64.log",
}
vm_environments = {}
for name, path in vm_logs.items():
    if not path.exists():
        vm_environments[name] = {"status": "NOT TESTED", "evidence": None}
        continue
    try:
        content = path.read_text(errors="replace")
    except OSError as error:
        evidence_read_errors.append({"path": path.relative_to(root).as_posix(), "error": str(error)})
        vm_environments[name] = {
            "status": "NOT TESTED",
            "evidence": path.relative_to(root).as_posix(),
            "evidence_error": str(error),
        }
        continue
    passed = "PASS: installed Debian package offline install" in content
    plain_content = ansi_escape.sub("", content)
    blocked_for_efi = "Dependency failed for boot-efi.mount" in plain_content and "Emergency Mode" in plain_content
    blocked_for_tcg_timeout = "GUEST_READINESS_TIMEOUT virtualization=QEMU-TCG" in plain_content
    blocked_for_kvm = "GUEST_KVM_UNAVAILABLE" in plain_content
    blocked_for_cancel = "GUEST_TEST_CANCELLED" in plain_content
    metadata = {}
    for line in content.splitlines():
        if line.startswith(("VM target=", "host_distribution=", "runner_distribution=", "host_pid1=",
                            "host_virtualization=", "host_cgroup_controllers=",
                            "runner_cgroup_controllers=",
                            "guest_distribution=", "guest_architecture=", "guest_kernel=",
                            "guest_pid1=", "guest_virtualization=", "cgroup_controllers=",
                            "systemd_state=",
                            "resource_test_")):
            metadata.setdefault("observations", []).append(line)
    vm_environments[name] = {
        "status": "PASS" if passed else "BLOCKED" if blocked_for_efi or blocked_for_tcg_timeout or blocked_for_kvm or blocked_for_cancel else "FAIL",
        "evidence": path.relative_to(root).as_posix(),
        **({"block_reason": "ARM64 cloud guest did not finish readiness within the configured QEMU TCG timeout; native ARM64 build and autopkgtest remain separate evidence."} if blocked_for_tcg_timeout else {}),
        **({"block_reason": "ARM64 cloud guest reached emergency mode because its EFI partition UUID was unavailable."} if blocked_for_efi else {}),
        **({"block_reason": "ARM64 full-system validation requires KVM, which was unavailable; the guest was not started."} if blocked_for_kvm else {}),
        **({"block_reason": "ARM64 full-system validation was cancelled before a guest result was recorded."} if blocked_for_cancel else {}),
        **metadata,
    }

artifact_files = []
for path in sorted(root.rglob("*")):
    if path.is_file() and path.name not in {"validation-manifest.json", "SHA256SUMS"}:
        artifact_files.append({"path": path.relative_to(root).as_posix(), "size_bytes": path.stat().st_size, "sha256": sha256(path)})

manifest = {
    "schema_version": 1,
    "git_commit": source_sha,
    "upstream_release": {"tag": source_tag, "commit": source_tag_sha},
    "source_package": "vpsfortify",
    "debian_version": version,
    "distribution": "experimental",
    "build_architecture": arch,
    "suite": "sid (unstable build environment)",
    "tool_versions": tool_versions,
    "validation_stages": stages,
    "arm64_vm_step_outcome": os.environ.get("ARM64_VM_RAW_OUTCOME", "not-run"),
    "vm_environments": vm_environments,
    "unit_tests": tests,
    "process_exit_statuses": {
        "lintian": (logs / "lintian/lintian.exit-status").read_text().strip() if (logs / "lintian/lintian.exit-status").exists() else None,
        "lintian_container": (logs / "lintian/container.exit-status").read_text().strip() if (logs / "lintian/container.exit-status").exists() else None,
    },
    "reproducibility": {"status": stages.get("reprotest", {}).get("status", "NOT TESTED"), "variations": ["build_path", "environment"] if stages.get("reprotest", {}).get("status") == "PASS" else []},
    "artifacts": artifact_files,
    "evidence_read_errors": evidence_read_errors,
    "known_limitations": [
        "The candidate remains experimental alpha software.",
        "Container tests do not establish systemd or kernel enforcement guarantees; those require the separate disposable VM stage.",
        "No dedicated external VPS test is performed by these CI jobs; VM resource measurements are not VPS measurements.",
        "ARM64 guest mode is recorded as KVM or QEMU-TCG; QEMU-TCG is full-system emulation, not native ARM64 execution.",
        "ARM64 full-system validation is not counted as passed when KVM is unavailable or the guest step is cancelled.",
        "The package is unsigned until the maintainer signs the source upload.",
    ],
}
(root / "validation-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
sum_lines = []
for path in sorted(root.rglob("*")):
    if path.is_file() and path.name != "SHA256SUMS":
        sum_lines.append(f"{sha256(path)}  {path.relative_to(root).as_posix()}")
(root / "SHA256SUMS").write_text("\n".join(sum_lines) + "\n")
