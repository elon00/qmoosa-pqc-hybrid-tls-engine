"""Require review when the implementation behind the abstract model changes."""
import hashlib
from pathlib import Path

root = Path(__file__).resolve().parents[1]
data = (root / "contracts/core/BaseDappContract.sol").read_bytes()
identity = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
if identity != "92bb58f426d25705bd79c047cd645b111cba58b3":
    raise SystemExit("Contract source changed: review model correspondence before verifying")
print("Contract source matches the manually reviewed model input")
