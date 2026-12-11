# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import inventory


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.tool = self.root / "tool with spaces"
        self.module = self.root / "module with spaces"
        self.tool.write_bytes(b"tool fixture")
        self.module.write_bytes(b"module fixture")

    def test_exact_read_only_commands_and_opaque_vendor_value(self):
        returned = [subprocess.CompletedProcess([], 0, b"Slot 17: test\n", b""),
                    subprocess.CompletedProcess([], 0, b"Unknown mechanism 80001234\n", b"info")]
        with patch("inventory.subprocess.run", side_effect=returned) as run:
            report = inventory.collect(self.tool, self.module, "17")
        self.assertTrue(report["complete"])
        self.assertEqual("unassessed", report["ozmst_support"])
        commands = [c.args[0] for c in run.call_args_list]
        self.assertEqual([[str(self.tool), "--module", str(self.module), "--list-slots"],
                          [str(self.tool), "--module", str(self.module), "--slot", "0x11",
                           "--list-mechanisms"]], commands)
        self.assertEqual("Unknown mechanism 80001234\n", report["commands"][1]["stdout"])
        for call in run.call_args_list:
            self.assertEqual(subprocess.DEVNULL, call.kwargs["stdin"])
            self.assertNotIn("shell", call.kwargs)
        with patch("inventory.subprocess.run", return_value=returned[0]) as run:
            self.assertTrue(inventory.collect(self.tool, self.module)["complete"])
        self.assertEqual(1, run.call_count)

    def test_failure_timeout_and_content_change_are_not_success(self):
        with patch("inventory.subprocess.run", return_value=subprocess.CompletedProcess([], 9, b"", b"failed")) as run:
            report = inventory.collect(self.tool, self.module, "0x11")
        self.assertFalse(report["complete"])
        self.assertEqual(1, run.call_count)
        self.assertEqual(9, report["commands"][0]["exit_code"])
        with patch("inventory.subprocess.run", side_effect=subprocess.TimeoutExpired([], 1, b"partial", b"wait")):
            report = inventory.collect(self.tool, self.module, timeout=1)
        self.assertFalse(report["complete"])
        self.assertTrue(report["commands"][0]["timed_out"])
        self.assertEqual("partial", report["commands"][0]["stdout"])
        def changed(*args, **kwargs):
            self.module.write_bytes(b"changed")
            return subprocess.CompletedProcess([], 0, b"", b"")
        with patch("inventory.subprocess.run", side_effect=changed):
            report = inventory.collect(self.tool, self.module)
        self.assertFalse(report["complete"])
        self.assertTrue(report["input_changed"])

    def test_no_slot_injection_or_destination_overwrite(self):
        for value in ("--login", "-1", "0x10000000000000000", "0x11 --sign", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                inventory.slot_id(value)
        output = self.root / "existing.json"
        output.write_text("old", encoding="utf-8")
        with patch("inventory.subprocess.run") as run, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(2, inventory.main(["--tool", str(self.tool), "--module", str(self.module),
                                                 "--output", str(output)]))
        run.assert_not_called()
        self.assertEqual("old", output.read_text(encoding="utf-8"))

    def test_cli_records_failed_run_and_returns_failure(self):
        output = self.root / "failed.json"
        with patch("inventory.subprocess.run", return_value=subprocess.CompletedProcess([], 7, b"", b"error")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(1, inventory.main(["--tool", str(self.tool), "--module", str(self.module),
                                                 "--output", str(output)]))
        self.assertFalse(json.loads(output.read_text(encoding="utf-8"))["complete"])


if __name__ == "__main__":
    unittest.main()
