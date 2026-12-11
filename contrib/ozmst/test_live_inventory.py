#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Exercise the collector through a real pkcs11-tool and the instrumented synthetic module."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    root = options.output.resolve()
    root.mkdir()
    collector = Path(__file__).resolve().with_name("inventory.py")
    results = []
    allowed = {"C_GetFunctionList", "C_Initialize", "C_Finalize", "C_GetInfo", "C_GetSlotList",
               "C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList", "C_GetMechanismInfo"}
    cases = [("slots", None, {}, True), ("mechanisms", "17", {}, True),
             ("missing-slot", "99", {}, False),
             ("empty-slot-list", None, {"OZMST_INVENTORY_NO_TOKEN": "1"}, True),
             ("empty-slot-mechanisms", "17", {"OZMST_INVENTORY_NO_TOKEN": "1"}, False),
             ("initialization-failure", "17", {"OZMST_INVENTORY_FAIL_INIT": "1"}, False)]
    for label, slot, changes, complete in cases:
        output, audit = root / (label + ".json"), root / (label + ".audit")
        env = os.environ.copy()
        env.pop("OZMST_INVENTORY_FAIL_INIT", None)
        env.pop("OZMST_INVENTORY_NO_TOKEN", None)
        env.update(changes)
        env["OZMST_INVENTORY_AUDIT"] = str(audit)
        command = [sys.executable, str(collector), "--tool", str(options.tool.resolve()),
                   "--module", str(options.fixture.resolve()), "--output", str(output)]
        if slot is not None:
            command += ["--slot", slot]
        result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=60)
        if result.returncode != (0 if complete else 1):
            raise AssertionError(label + " exit mismatch: " + result.stdout + result.stderr)
        report = json.loads(output.read_text(encoding="utf-8"))
        if report["complete"] != complete or report["ozmst_support"] != "unassessed":
            raise AssertionError(label + " incorrect capability assessment")
        calls = audit.read_text().splitlines()
        if not calls or not set(calls).issubset(allowed):
            raise AssertionError(label + " unexpected PKCS#11 operations: " + repr(calls))
        if label == "mechanisms":
            raw = report["commands"][1]["stdout"] + report["commands"][1]["stderr"]
            if "80001234" not in raw or "SHA256" not in raw:
                raise AssertionError("Expected standard and opaque vendor mechanism observations")
            if "C_GetMechanismInfo" not in calls or calls.count("C_Finalize") != 2:
                raise AssertionError("Mechanism metadata/finalization not observed")
        if label == "initialization-failure" and len(report["commands"]) != 1:
            raise AssertionError("Collector continued after initialization failed")
        results.append({"case": label, "complete": complete, "exit_code": result.returncode,
                        "pkcs11_calls": calls})
        print("Passed real-tool synthetic case: " + label)
    manifest = {"scope": "Real pkcs11-tool with synthetic metadata module; no hardware or Ozmst algorithm support",
                "tool_sha256": hashlib.sha256(options.tool.read_bytes()).hexdigest(),
                "fixture_sha256": hashlib.sha256(options.fixture.read_bytes()).hexdigest(),
                "cases": results}
    (root / "validation.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
