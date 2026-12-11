#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Collect explicit PKCS#11 slot/mechanism observations without requesting login or key operations."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def slot_id(value):
    try:
        number = int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        raise argparse.ArgumentTypeError("Slot must be a decimal or 0x-prefixed integer")
    if number < 0 or number >= 1 << 64:
        raise argparse.ArgumentTypeError("Slot outside unsigned 64-bit range")
    return hex(number)


def decoded(value):
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def collect(tool, module, slot=None, timeout=30):
    tool, module = Path(tool).resolve(strict=True), Path(module).resolve(strict=True)
    if not tool.is_file() or not module.is_file():
        raise ValueError("Tool and module must be regular files")
    if not 1 <= timeout <= 120:
        raise ValueError("Timeout must be in 1..120 seconds")
    if slot is not None:
        slot = slot_id(slot)
    before = {"tool": fingerprint(tool), "module": fingerprint(module)}
    commands = [[str(tool), "--module", str(module), "--list-slots"]]
    if slot is not None:
        commands.append([str(tool), "--module", str(module), "--slot", slot, "--list-mechanisms"])
    report = {
        "schema": "ozmst-pkcs11-capability-observations-v1",
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tool": str(tool), "module": str(module), "sha256_before": before,
        "selected_slot": slot, "commands": [], "complete": True,
        "ozmst_support": "unassessed",
        "assessment": "Raw metadata only; no mechanism, key type, parameter or PKI mapping inferred.",
    }
    for command in commands:
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=timeout, check=False)
            observation = {"argv": command, "exit_code": result.returncode,
                           "stdout": decoded(result.stdout), "stderr": decoded(result.stderr),
                           "timed_out": False}
        except subprocess.TimeoutExpired as error:
            observation = {"argv": command, "exit_code": 124, "stdout": decoded(error.stdout),
                           "stderr": decoded(error.stderr), "timed_out": True}
        report["commands"].append(observation)
        if observation["exit_code"] != 0:
            report["complete"] = False
            break
    report["sha256_after"] = {"tool": fingerprint(tool), "module": fingerprint(module)}
    if report["sha256_after"] != before:
        report["complete"] = False
        report["input_changed"] = True
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True, help="Explicit pkcs11-tool executable")
    parser.add_argument("--module", type=Path, required=True, help="Explicit PKCS#11 module")
    parser.add_argument("--slot", type=slot_id, help="Exact slot ID; omitted means list slots only")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True, help="New JSON observation file")
    options = parser.parse_args(argv)
    try:
        # Reserve the requested destination before running the module; never overwrite observations.
        with options.output.open("x", encoding="utf-8", newline="\n") as output:
            report = collect(options.tool, options.module, options.slot, options.timeout)
            json.dump(report, output, indent=2, ensure_ascii=False)
            output.write("\n")
        print(str(options.output.resolve()))
        return 0 if report["complete"] else 1
    except (OSError, ValueError, argparse.ArgumentTypeError) as error:
        print("Inventory failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
