#!/usr/bin/env python3
"""Measure linked Web WASM function bodies, retaining names only in a temporary build."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
from collections import Counter

root = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as tmp:
    env = dict(os.environ, SDK_RELEASE="0", SDK_WASM_SYMBOLS="1", SDK_WASM_OPT="0",
               WASM_PROFILE="wasm-release", SDK_DIST_DIR=tmp, SDK_BINDGEN_ONLY="0")
    subprocess.run(["./build.sh", "web"], cwd=root, env=env, check=True)
    wasm = Path(tmp) / "hacashsdk_bg.wasm"
    dump = subprocess.check_output(["wasm-objdump", "-x", wasm], text=True)

groups = Counter()
bodies = []
for line in dump.splitlines():
    match = re.match(r"\s*- func\[\d+\] size=(\d+)(?: <(.*)>)?$", line)
    if not match:
        continue
    size = int(match[1])
    name = re.sub(r"\[[0-9a-f]{8,16}\]", "", match[2] or "?")
    parts = name.lstrip("<&").split("::")
    if len(parts) == 1:
        group = "glue / other"
    elif parts[0] in {"hacash_sdk", "fitsh_view", "protocol", "vmwire"}:
        group = "::".join(parts[:2])
    else:
        group = parts[0]
    groups[group] += size
    bodies.append((size, name))
if not bodies or not any("hacash_sdk::" in name for _, name in bodies):
    raise SystemExit("No Rust function names. Check cargo strip flags and wasm-bindgen.")
print("Linked function bodies before Binaryen (bytes, including inlined callees)")
print(f"{sum(groups.values()):8}  total")
for group, size in groups.most_common(30):
    print(f"{size:8}  {group}")
print("Largest individual functions")
for size, name in sorted(bodies, reverse=True)[:20]:
    print(f"{size:8}  {name[:115]}")
