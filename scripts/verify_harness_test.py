#!/usr/bin/env python3
"""
Self-tests for scripts/verify.py proving accurate failure propagation and
structured summary generation.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class VerifyHarnessTests(unittest.TestCase):
    def test_failure_propagation_writes_failed_summary_and_nonzero_exit(self) -> None:
        base_work = REPO_ROOT / "work"
        base_work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="harness-test-", dir=str(base_work)) as td:
            out_dir = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "verify.py"),
                    "--profile",
                    "quick",
                    "--out-dir",
                    str(out_dir),
                    "--inject-fail-command",
                    "import sys; print('boom'); sys.exit(7)",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "Harness must return non-zero when a step fails")
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertFalse(summary["passed"])
            self.assertEqual(summary["steps_passed"], 0)
            self.assertEqual(summary["steps_total"], 1)
            self.assertEqual(summary["steps"][0]["exit_code"], 7)
            self.assertEqual(len(summary["source_sha256"]), 64)

    def test_release_profile_requires_version(self) -> None:
        base_work = REPO_ROOT / "work"
        base_work.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="harness-test-", dir=str(base_work)) as td:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "verify.py"),
                    "--profile",
                    "release",
                    "--out-dir",
                    td,
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
