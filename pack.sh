#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in
    "") export SDK_RELEASE=0 ;;
    --local) export SDK_RELEASE=0; : "${2:?missing local SDK output directory}" ;;
    --release|-r) export SDK_RELEASE=1 ;;
    *) echo "usage: ./pack.sh [--release | --local OUTPUT]" >&2; exit 2 ;;
esac
if ((SDK_RELEASE)); then
    minifier=${SDK_MINIFIER:-esbuild}
    if [[ -z ${SDK_MINIFIER:-} && -x node_modules/.bin/esbuild ]]; then
        minifier=node_modules/.bin/esbuild
    fi
    if [[ -z ${SDK_MINIFIER:-} ]] && ! command -v "$minifier" >/dev/null && [[ -x ../desktop/ui/node_modules/.bin/esbuild ]]; then
        minifier=../desktop/ui/node_modules/.bin/esbuild
    fi
    command -v "$minifier" >/dev/null || {
        echo 'Install esbuild or set SDK_MINIFIER to its executable' >&2
        exit 1
    }
fi
if [[ ${1:-} != --local ]]; then ./check-wasm-graph.sh; fi
stage=$(mktemp -d "$PWD/.sdk-pack.XXXXXXXX")
cleanup() {
    if [[ -d $stage/previous && ! -e dist ]]; then mv "$stage/previous" dist; fi
    rm -rf "$stage"
}
trap cleanup EXIT
out=$stage/dist
mkdir -p "$out"/{js,docs}
cargo run --locked --quiet --example operations >"$out/js/operations.mjs"
SDK_DIST_DIR=$out ./build.sh all
if [[ -n ${SDK_NO_MODULES_DIR:-} ]]; then
    # Consumers embedding split assets need the original pair before page bundling.
    mkdir -p "$SDK_NO_MODULES_DIR"
    cp "$out/page/"{hacashsdk.js,hacashsdk_bg.wasm} "$SDK_NO_MODULES_DIR/"
fi
node pack.js "$out/page"
echo 'declare function hacash_sdk(): Promise<typeof wasm_bindgen>;' >>"$out/page/hacashsdk.d.ts"
# The page bundle already embeds its entire WASM module.
rm "$out/page/hacashsdk.js" "$out/page/hacashsdk_bg.wasm"
echo '{"type":"module"}' >"$out/web/package.json"
cp js/hacashsdk.{mjs,d.mts} "$out/js/"
cp js/package.json "$out/"
if [[ ${1:-} == --local ]]; then
    mkdir -p "$2"
    cp -R "$out"/{js,nodejs,page,web,package.json} "$2/"
    exit 0
fi
for doc in README.md docs/README.md; do
    if [[ -f $doc ]]; then cp "$doc" "$out/$doc"; fi
done
if ((SDK_RELEASE)); then
    for f in "$out"/js/*.mjs "$out"/{nodejs,web}/hacashsdk.js "$out/page/hacash_sdk.js"; do
        "$minifier" "$f" --minify --target=esnext --log-level=warning --outfile="$f.tmp"
        mv "$f.tmp" "$f"
    done
fi
cp -R tests "$stage/"
node "$stage/tests/check-sdk-compat.mjs" "$out/js/hacashsdk.mjs"
node "$stage/tests/packaged.mjs"
node "$stage/tests/compare-targets.mjs"
if [[ -e dist ]]; then mv dist "$stage/previous"; fi
mv "$out" dist
echo "SDK ready in dist/"
