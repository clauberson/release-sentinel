"""Verify a local artifact against an explicitly trusted SHA-256 digest."""
import argparse
import hashlib
import hmac
import json
import re
from pathlib import Path

def verify(path, expected):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected exactly 64 hexadecimal characters")
    expected = expected.lower()
    with Path(path).open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    match = hmac.compare_digest(actual, expected)
    return {"schema_version": 1, "status": "match" if match else "mismatch",
            "expected_sha256": expected, "actual_sha256": actual}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        result = verify(args.artifact, args.sha256)
    except (OSError, ValueError):
        parser.exit(2, "error: unreadable artifact or invalid digest\n")
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "match" else 1

if __name__ == "__main__":
    raise SystemExit(main())
