"""Verify a local artifact against an explicitly trusted SHA-256 digest."""
import argparse
import hashlib
import hmac
import json
import re
from pathlib import Path

SCHEMA_VERSION = 1
# Only an explicit, supported status may exit 0. A missing, malformed or
# future result fails closed as "unknown" (exit 2) instead of passing.
EXIT_CODES = {"match": 0, "mismatch": 1}
UNKNOWN_EXIT = 2


def verify(path, expected):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected exactly 64 hexadecimal characters")
    expected = expected.lower()
    with Path(path).open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    match = hmac.compare_digest(actual, expected)
    return {"schema_version": SCHEMA_VERSION,
            "status": "match" if match else "mismatch",
            "expected_sha256": expected, "actual_sha256": actual}


def exit_code(result):
    """Map a result to an exit code; absent or unknown evidence cannot pass."""
    return EXIT_CODES.get(result.get("status"), UNKNOWN_EXIT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        result = verify(args.artifact, args.sha256)
    except OSError:
        parser.exit(UNKNOWN_EXIT, "error: unreadable artifact\n")
    except ValueError:
        parser.exit(UNKNOWN_EXIT, "error: invalid digest\n")
    print(json.dumps(result, sort_keys=True))
    return exit_code(result)


if __name__ == "__main__":
    raise SystemExit(main())
