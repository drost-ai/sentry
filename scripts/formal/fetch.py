#!/usr/bin/env python3
"""Fetch exact development tools from upstream or a retained artifact cache."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import sys
import tarfile
import tempfile
import urllib.request

from check import verify_package

ROOT = Path(__file__).resolve().parents[2]
MAX_TOOL_BYTES = 64 << 20


def read_pinned(stream, entry):
    raw = stream.read(MAX_TOOL_BYTES + 1)
    if len(raw) > MAX_TOOL_BYTES:
        raise ValueError("tool exceeds the bounded download size")
    if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError(f"{entry['component']} artifact differs from the pinned digest")
    return raw


def bootstrap(root, cache, entry):
    name = "tlc-1.7.4.jar" if entry["component"] == "tlc" else entry["url"].rsplit("/", 1)[1]
    dest = root / name
    if dest.exists():
        with dest.open("rb") as stream:
            read_pinned(stream, entry)
    else:
        if cache is not None:
            source = (cache / name).open("rb")
        else:
            request = urllib.request.Request(entry["url"], headers={
                "User-Agent": "Drost-Sentry-formal-development", **entry.get("request_headers", {}),
            })
            source = urllib.request.urlopen(request, timeout=60)
        with source:
            raw = read_pinned(source, entry)
        with dest.open("xb") as output:
            output.write(raw)
    if entry["component"] == "tlaps":
        extracted = root / "tlaps-native"
        if extracted.exists():
            verify_package(root, entry)
        else:
            with tempfile.TemporaryDirectory(dir=root, prefix="tlaps-extract-") as scratch:
                staged = Path(scratch) / "tlaps-native"
                staged.mkdir()
                with tarfile.open(dest) as archive:
                    archive.extractall(staged, filter="data")
                verify_package(root, entry, extracted=staged)
                staged.rename(extracted)
    print(entry["component"], entry["tag"], entry["sha256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--cache", type=Path, help="directory containing exact retained tool archives")
    parser.add_argument("--tlc-only", action="store_true")
    args = parser.parse_args()
    root = args.tools.resolve()
    root.mkdir(parents=True, exist_ok=True)
    lock = json.loads((ROOT / "formal/tools.lock.json").read_text())
    for entry in lock["tools"]:
        if entry["component"] == "tlaps":
            if args.tlc_only:
                continue
            if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
                parser.error("the pinned native proof bundle requires darwin/arm64; use --tlc-only for portable model checks")
        bootstrap(root, args.cache, entry)
    return 0


if __name__ == "__main__":
    sys.exit(main())
