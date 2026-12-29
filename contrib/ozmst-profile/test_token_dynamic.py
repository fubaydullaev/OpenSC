"""Execute the dynamically loaded synthetic token and verify both signatures independently."""
import argparse
import subprocess
from pathlib import Path
from profile_evidence import point_mul
from test_tc26_signature_exchange import verify

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--expect-removal", action="store_true")
    parser.add_argument("--expect-replacement", action="store_true")
    parser.add_argument("--expect-wrong-signer", action="store_true")
    args = parser.parse_args()
    vectors = HERE / "multi-cases.vec"
    row = vectors.read_text().splitlines()[0].split("|")
    if row[:2] != ["0", "TC26-A"]:
        raise ValueError("Unexpected vector")
    p,a,b,q,h,gx,gy,_,_,_,digest = map(lambda v:int(v,16), row[2:])
    curve = (p,a,b,q,gx,gy,h)
    public = point_mul(3,(gx,gy),p,a)
    result = subprocess.run([str(args.client.resolve()),str(args.module.resolve()),str(vectors)],
                            check=True,capture_output=True,text=True)
    if args.expect_removal and result.stdout.splitlines().count(
            "Reinserted synthetic signer with fresh session and object") != 2:
        raise ValueError("Both removal cycles must run")
    if args.expect_removal and result.stdout.splitlines().count("Discarded interrupted discovery") != 2:
        raise ValueError("Both discovery interruptions must run")
    if args.expect_replacement and result.stdout.splitlines().count(
            "Rejected replacement with identical object ID") != 2:
        raise ValueError("Both replacement checks must run")
    if args.expect_wrong_signer and result.stdout.splitlines().count(
            "Discarded mismatched signature before output") != 2:
        raise ValueError("Both wrong-signer signatures must be discarded")
    signatures = [line.removeprefix("signature=") for line in result.stdout.splitlines()
                  if line.startswith("signature=")]
    if len(signatures)!=2 or any(len(s)!=128 or not verify(curve,public,digest,int(s[:64],16),int(s[64:],16))
                                for s in signatures):
        raise ValueError("Independent token signature validation failed")
    print("Two dynamic token signatures verified using independent EC arithmetic")


if __name__=="__main__":
    main()
