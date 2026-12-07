import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "tests" / "integration" / "vm.sh"


class VmRunnerTests(unittest.TestCase):
    def test_guest_ready_marker_follows_ssh_service_and_listener_checks(self):
        runner = RUNNER.read_text()
        runcmd = runner.split("runcmd:\n", 1)[1].split("EOF", 1)[0]

        self.assertLess(runcmd.index("ssh-keygen, -A"), runcmd.index("VPSFORTIFY_GUEST_READY"))
        self.assertLess(runcmd.index("systemctl, is-active"), runcmd.index("VPSFORTIFY_GUEST_READY"))
        self.assertLess(runcmd.index("ss -H -ltn sport = :22"), runcmd.index("VPSFORTIFY_GUEST_READY"))

    def test_required_kvm_absence_blocks_before_image_download(self):
        with tempfile.TemporaryDirectory() as temporary:
            temp_path = Path(temporary)
            cache = temp_path / "cache"
            env = os.environ.copy()
            env.update(
                {
                    "HOME": temporary,
                    "VM_CACHE_DIR": str(cache),
                    "VM_DISTRO": "debian-sid",
                    "VM_ARCH": "arm64",
                    "VM_REQUIRE_KVM": "1",
                    "VM_KVM_DEVICE": str(temp_path / "missing-kvm"),
                }
            )
            result = subprocess.run(
                ["bash", str(RUNNER)],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )

            self.assertEqual(result.returncode, 78, result.stderr)
            self.assertIn("GUEST_KVM_UNAVAILABLE", result.stderr)
            self.assertEqual(list(cache.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
