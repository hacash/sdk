#!/usr/bin/env bash
# Produce local release archives only. Never publish or push.
set -euo pipefail
cd "$(dirname "$0")"
for tool in node npm cargo wasm-bindgen wasm-opt wasm-validate gzip python3 zip tar sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing release tool: $tool" >&2; exit 1; }
done
version=$(node -p 'require("./js/package.json").version')
python3 - "$version" <<'PY'
import sys, tomllib
with open("Cargo.toml", "rb") as manifest:
    version = tomllib.load(manifest)["workspace"]["package"]["version"]
if version != sys.argv[1]:
    sys.exit("Rust and npm versions differ")
PY
stage=$(mktemp -d "$PWD/.sdk-release.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
out="$stage/artifacts"
mkdir "$out"
./test.sh --release
npm pack ./dist --silent --ignore-scripts --pack-destination "$out"
./pack-rust.py "$out"
bash tests/standalone.sh "$out/hacash-sdk-rust-$version.tar.gz"
zip -q -X -r "$out/hacash_wasm_sdk.zip" dist
# Verify the actual contents that npm selected, independent of the source tree.
mkdir "$stage/dist"
tar xzf "$out/hacash-sdk-$version.tgz" --strip-components=1 -C "$stage/dist"
cp -R tests "$stage/"
node "$stage/tests/packaged.mjs"
python3 - "$out/hacash_wasm_sdk.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    corrupt = archive.testzip()
    if corrupt is not None:
        sys.exit(f"ZIP verification failed for {corrupt}")
PY
cp dist/page/hacash_sdk.js "$out/"
(
    for target in nodejs web; do
        file="dist/$target/hacashsdk_bg.wasm"
        printf '%s wasm=%s gzip=%s bytes\n' "$target" "$(wc -c < "$file")" "$(gzip -9nc "$file" | wc -c)"
    done > "$out/sizes.txt"
    cd "$out"
    sha256sum "hacash-sdk-$version.tgz" "hacash-sdk-rust-$version.tar.gz" \
        hacash_wasm_sdk.zip hacash_sdk.js sizes.txt > SHA256SUMS
    sha256sum --check SHA256SUMS
)
mkdir -p release
mv "$out"/* release/
echo "Local SDK $version release ready in release/"
