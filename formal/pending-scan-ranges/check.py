#!/usr/bin/env python3
"""Finite binary range exclusion check, not Go/SQL or throughput verification."""
import argparse
import itertools
import json
from pathlib import Path


def prefix_end(prefix):
    out = bytearray(prefix)
    for i in range(len(out) - 1, -1, -1):
        if out[i] < 255:
            out[i] += 1
            return bytes(out[:i + 1])
    return None


def matches(key, prefix, start, reverse, exclusive):
    if not key.startswith(prefix):
        return False
    if start is None:
        return True
    if reverse:
        return key < start if exclusive else key <= start
    return key > start if exclusive else key >= start


def intersects(certificate, prefix, start, reverse, exclusive):
    if not certificate:
        return False
    lo, hi = min(certificate).hex(), max(certificate).hex()
    if prefix:
        if hi < prefix.hex():
            return False
        end = prefix_end(prefix)
        if end is not None and lo >= end.hex():
            return False
    if start is not None:
        if not reverse and (hi < start.hex() or exclusive and hi == start.hex()):
            return False
        if reverse and (lo > start.hex() or exclusive and lo == start.hex()):
            return False
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    keys = (b"", b"\x00", b"a", b"a\x00", b"aa", b"b", b"\xff", b"\xff\x00")
    for a, b in itertools.product(keys, repeat=2):
        assert (a < b) == (a.hex() < b.hex())
    options = list(itertools.product((b"", b"a", b"\xff"), (None,) + keys, (False, True), (False, True)))
    cases = 0
    # For every certificate/member pair, actual members are a subset. This
    # includes retained old bounds after arbitrary deletions and false positives.
    for assignment in itertools.product(range(3), repeat=len(keys)):
        certificate = [k for k, state in zip(keys, assignment) if state]
        actual = [k for k, state in zip(keys, assignment) if state == 2]
        for option in options:
            found = any(matches(k, *option) for k in actual)
            assert not found or intersects(certificate, *option), (assignment, option)
            cases += 1
    # Broken mutation protocol: an insertion outside certified bounds without
    # invalidation is a concrete missed-entry witness, not a performance failure.
    old, inserted, option = [b"aa"], b"zz", (b"z", None, False, False)
    assert matches(inserted, *option) and not intersects(old, *option)
    result = {"pass": True, "cases": cases, "binary_hex_order_cases": len(keys)**2,
              "missing_invalidation_witness": {"old_keys": [k.hex() for k in old],
                                               "inserted": inserted.hex(), "prefix": "7a"},
              "scope": "finite range/reference only; authenticated snapshot and mutation fences assumed; no Go/SQL or capacity proof"}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=False)
    (out / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
