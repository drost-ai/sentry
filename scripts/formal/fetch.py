#!/usr/bin/env python3
"""Fetch exact upstream development tools; never ship them in Sentry images."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import sys
import tarfile
import urllib.request

ROOT=Path(__file__).resolve().parents[2]

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("--tools",type=Path,required=True)
 ap.add_argument("--tlc-only",action="store_true")
 args=ap.parse_args()
 root=args.tools.resolve();root.mkdir(parents=True,exist_ok=True)
 lock=json.loads((ROOT/"formal/tools.lock.json").read_text())
 for tool in lock["tools"]:
  if tool["component"]=="tlaps" and args.tlc_only:continue
  if tool["component"]=="tlaps" and (platform.system(),platform.machine())!=("Darwin","arm64"):
   ap.error("the pinned native proof bundle is qualified for darwin/arm64; use --tlc-only for portable model checks")
  name="tlc-1.7.4.jar" if tool["component"]=="tlc" else tool["url"].rsplit("/",1)[1]
  dest=root/name
  if not dest.exists():
   req=urllib.request.Request(tool["url"],headers={"User-Agent":"Drost-Sentry-formal-development",**tool.get("request_headers",{})})
   with urllib.request.urlopen(req,timeout=60) as stream:
    raw=stream.read(64<<20)
    if stream.read(1):raise ValueError("tool exceeds the bounded download size")
   if hashlib.sha256(raw).hexdigest()!=tool["sha256"]:raise ValueError("upstream artifact differs from the pinned digest")
   with dest.open("xb") as f:f.write(raw)
  if hashlib.sha256(dest.read_bytes()).hexdigest()!=tool["sha256"]:
   raise ValueError("existing tool differs from the lock; it was not overwritten")
  if tool["component"]=="tlaps":
   extracted=root/"tlaps-native"
   if not extracted.exists():
    extracted.mkdir()
    with tarfile.open(dest) as tf:tf.extractall(extracted,filter="data")
  print(tool["component"],tool["tag"],tool["sha256"])
 return 0

if __name__=="__main__":sys.exit(main())
