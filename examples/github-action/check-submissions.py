"""Compare sigsum-monitor v1.0.0 output for one pinned submitter with an approved SDPP history."""
import argparse
import hashlib
from pathlib import Path
import re
import sys


def check(history, stream):
    # --raw-hash submits SHA256(line); Sigsum hashes that message again in its leaf.
    data = history.read_bytes()
    if not data.endswith(b"\n") or b"\r" in data or b"\n\n" in data or data.startswith(b"\n"):
        raise ValueError("Expected a verified, LF-terminated SDPP history")
    expected = {hashlib.sha256(hashlib.sha256(line).digest()).hexdigest()
                for line in data[:-1].split(b"\n")}
    for line in stream:
        if not line.lstrip().startswith("index "):
            continue
        leaf = re.fullmatch(r"index (\d+) keyhash ([0-9a-f]{64}) checksum ([0-9a-f]{64})", line.strip())
        if not leaf:
            raise ValueError("Unrecognized sigsum-monitor leaf")
        if leaf[3] not in expected:
            raise ValueError(f"Unexpected submission: index {leaf[1]}, submitter {leaf[2]}, checksum {leaf[3]}")
        print(f"Recognized submission at index {leaf[1]}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approved_history", type=Path)
    args = parser.parse_args()
    check(args.approved_history, sys.stdin)
    sys.exit("Monitor stopped; check the upstream process and restart monitoring.")
