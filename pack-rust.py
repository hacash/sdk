#!/usr/bin/env python3
"""Package SDK and a source snapshot of only the necessary local Cargo dependencies."""
from pathlib import Path
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

sdk = Path(__file__).resolve().parent
root = sdk.parent
version = tomllib.loads((sdk / "Cargo.toml").read_text())["workspace"]["package"]["version"]
name = "hacash-sdk-rust-" + version
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("output", nargs="?", type=Path, default=sdk / "dist")
parser.add_argument("--edition", type=Path, help="subset a pinned development bundle instead of building a standalone archive")
args = parser.parse_args()
out = args.output
out.mkdir(parents=True, exist_ok=True)
if args.edition:
    # Select SDK files from the exact same manifests used for HVM and nodes.
    # Loading a bundle never executes the copy of the installer shipped inside it.
    import importlib.util
    sys.dont_write_bytecode = True
    path = root / "fullnode/release/devkit.py"
    spec = importlib.util.spec_from_file_location("devkit", path)
    devkit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(devkit)
    with tempfile.TemporaryDirectory() as work:
        devkit.subset(args.edition, Path(work) / "kit", ["sdk"])
        release = json.loads((Path(work) / "kit/edition.json").read_text())
        name = "hacash-sdk-dev-" + release["version"]
        print(shutil.make_archive(str(out / name), "gztar", work, "kit"))
    sys.exit(0)
with tempfile.TemporaryDirectory() as work:
    dest = Path(work) / name
    # Allowlist source trees so previous releases, local configs and staging
    # directories cannot be recursively bundled into the next release.
    def ignore(directory, names):
        folder = Path(directory)
        return [n for n in names if n.startswith(".") or n in {
            "fitsh_roundtrip.rs", "target", "release", "dist", "pkg", "node_modules", "__pycache__"
        } or (folder / n).is_symlink() or n.endswith((".bak", ".rs.bk", ".tmp", "~"))]

    snapshot = dest / "sdk"
    snapshot.mkdir(parents=True)
    for item in ("Cargo.toml", "Cargo.lock", "build.rs", ".gitignore",
                 "build.sh", "pack.sh", "pack.js", "test.sh", "pack-rust.py",
                 "check-wasm-graph.sh", "wasm-size.py", "release.sh"):
        shutil.copy2(sdk / item, snapshot / item)
    for directory in ("core", "wasm", "src", "tests", "examples", "js"):
        shutil.copytree(sdk / directory, snapshot / directory, ignore=ignore)
    if (sdk / "README.md").is_file():
        shutil.copy2(sdk / "README.md", snapshot)
    for directory in ("docs", "ffi"):
        if (sdk / directory).is_dir():
            shutil.copytree(sdk / directory, snapshot / directory, ignore=ignore)
    # The cross-project test suite uses the full parser. Keep the packaged
    # Rust dependency graph identical to the offline presentation surface.
    sdk_manifest = snapshot / "Cargo.toml"
    sdk_manifest.write_text(re.sub(
        r"(?m)^fitsh-compiler\s*=.*\n", "",
        sdk_manifest.read_text()))
    for repo, members in {
        "base": ["sys", "field", "field/field-derive"],
        "protocol": ["action-derive", "base", "field", "policy", "fixtures", "protocol", "sys"],
        "fitshc": ["view"],
        "hvm": ["address","wire"],
        "mainnet": ["mint-params", "params", "tx"],
    }.items():
        manifest = tomllib.loads((root / repo / "Cargo.toml").read_text())
        pkg = manifest["workspace"]["package"]
        (dest / repo).mkdir()
        (dest / repo / "Cargo.toml").write_text(
            '[workspace]\nresolver="2"\nmembers=' + str(members) +
            '\n[workspace.package]\nversion="' + pkg["version"] + '"\nedition="' + pkg["edition"] + '"\n')
        for member in members:
            path = Path(repo) / member
            src, dst = root / path, dest / path
            shutil.copytree(src / "src", dst / "src", ignore=ignore)
            for extra in ("README.md", "build.rs"):
                if (src / extra).is_file():
                    shutil.copyfile(src / extra, dst / extra)
            text = (src / "Cargo.toml").read_text()
            # Dependencies run their own tests only in the original workspace.
            text = re.sub(r"(?ms)^\[dev-dependencies\].*?(?=^\[|\Z)", "", text)
            (dst / "Cargo.toml").write_text(text)
    # Cargo prunes only unused dev dependencies from the copied lockfile.
    subprocess.run(["cargo", "tree", "--offline", "--workspace"], cwd=snapshot,
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cargo", "tree", "--locked", "--workspace"], cwd=snapshot,
                   check=True, stdout=subprocess.DEVNULL)
    print(shutil.make_archive(str(out / name), "gztar", work, name))
