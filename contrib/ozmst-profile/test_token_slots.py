"""Build and run synthetic OpenSC slot-selection cases on Windows."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include", required=True, type=Path, help="OpenSC src directory")
    parser.add_argument("--library", required=True, type=Path, help="Native ozmst286.dll")
    args = parser.parse_args()
    library = args.library.resolve(strict=True)
    env = dict(os.environ)
    env["PATH"] = str(library.parent) + os.pathsep + env["PATH"]
    gcc = ["gcc", "-std=c99", "-I" + str(args.include.resolve(strict=True))]
    cases = {
        "single": ([], None),
        "wrong-signer": (["WRONG_SIGNER"], None),
        "reinsertion": (["REMOVAL"], None),
        "replacement": (["REMOVAL", "REPLACEMENT"], None),
        "multiple": (["MULTI_SLOT"], None),
        "ambiguous": (["MULTI_SLOT", "AMBIGUOUS"], 0x07),
        "verify-only": (["MULTI_SLOT", "VERIFY_ONLY"], 0x70),
        "empty": (["MULTI_SLOT", "EMPTY_SLOTS"], 0xE0),
        "unstable": (["MULTI_SLOT", "UNSTABLE_SLOTS"], 0x150),
        "device-error": (["MULTI_SLOT", "DEVICE_FAILURE"], 0x30),
    }
    with tempfile.TemporaryDirectory() as scratch:
        client = Path(scratch) / "client.exe"
        subprocess.run(gcc + [HERE / "token_dynamic_client.c", library, "-o", client],
                       check=True, env=env)
        for name, (flags, expected) in cases.items():
            module = Path(scratch) / (name + ".dll")
            defines = ["-DOZMST_" + flag for flag in flags]
            subprocess.run(gcc + ["-shared", "-DOZMST_TOKEN_MODULE", *defines,
                                  HERE / "token_sign_fixture.c", library, "-o", module],
                           check=True, env=env)
            if expected is None:
                extra = ["--expect-removal"] if "REMOVAL" in flags else []
                if "REPLACEMENT" in flags:
                    extra.append("--expect-replacement")
                if "WRONG_SIGNER" in flags:
                    extra.append("--expect-wrong-signer")
                subprocess.run([sys.executable, "-B", HERE / "test_token_dynamic.py",
                                "--client", client, "--module", module, *extra],
                               env=env, check=True, timeout=30)
            else:
                run = subprocess.run([client, module, HERE / "multi-cases.vec"],
                                     env=env, text=True, capture_output=True, timeout=15)
                if run.returncode != 2 or run.stdout or run.stderr.strip() != f"Slot selection: {expected:x}":
                    raise RuntimeError(f"{name}: {run.returncode} {run.stdout} {run.stderr}")
            print(f"{name} passed")


if __name__ == "__main__":
    main()
