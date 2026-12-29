#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
target=${1:-nodejs}
case "$target" in
    nodejs|web|no-modules) targets=("$target") ;;
    all) targets=(nodejs web no-modules) ;;
    *) echo "usage: ./build.sh [nodejs|web|no-modules|all]" >&2; exit 2 ;;
esac
rust_target=wasm32-unknown-unknown
profile=${WASM_PROFILE:-wasm-release}
dist=${SDK_DIST_DIR:-dist}
release=${SDK_RELEASE:-0}
optimize=${SDK_WASM_OPT:-1}
if ((release)) && [[ $profile != wasm-release || $optimize != 1 || ${SDK_BINDGEN_ONLY:-0} != 0 ]]; then
    echo 'Release requires a fresh wasm-release build with wasm-opt' >&2
    exit 1
fi
if [[ $(wasm-bindgen --version) != 'wasm-bindgen 0.2.100' ]]; then
    echo 'Install matching CLI with cargo install wasm-bindgen-cli --version 0.2.100 --locked' >&2
    exit 1
fi
if [[ $optimize == 1 ]] && ! (command -v wasm-opt && command -v wasm-validate) >/dev/null; then
    echo 'WASM optimization needs Binaryen and WABT (wasm-opt, wasm-validate)' >&2
    if ((release)); then exit 1; fi
    optimize=0
fi
# Keep stable Rust usable without installing another toolchain. Auto selects
# a locally installed nightly + rust-src only for releases.
mode=${SDK_WASM_MODE:-auto}
nightly=${SDK_NIGHTLY:-nightly}
if [[ $mode == auto ]]; then
    mode=stable
    if ((release)) && compiler=$(rustup which --toolchain "$nightly" rustc 2>/dev/null) &&
        [[ -f "$(dirname "$compiler")/../lib/rustlib/src/rust/library/std/Cargo.toml" ]]; then
        mode=compact
    fi
fi
case "$mode" in
    stable) max_raw=830000; max_gzip=308000 ;;
    compact) max_raw=765000; max_gzip=280000 ;;
    *) echo "SDK_WASM_MODE must be stable, compact or auto" >&2; exit 2 ;;
esac
symbols=${SDK_WASM_SYMBOLS:-0}
if ((release && symbols)); then echo "Analysis builds cannot be released" >&2; exit 1; fi
if [[ ${SDK_BINDGEN_ONLY:-0} != 1 ]]; then
    flags=${CARGO_ENCODED_RUSTFLAGS:-}
    if [[ -z $flags && -n ${RUSTFLAGS:-} ]]; then flags=${RUSTFLAGS// /$'\x1f'}; fi
    add_flag() { flags="${flags:+$flags$'\x1f'}$1"; }
    cargo_cmd=(cargo)
    extra=()
    case "${SDK_VM_VIEW:-1}" in
        0) extra+=(--no-default-features) ;;
        1) ;;
        *) echo "SDK_VM_VIEW must be 0 or 1" >&2; exit 2 ;;
    esac
    if [[ $mode == compact ]]; then
        # The release crate already aborts on panic. Build std with the same trap
        # behavior and no panic formatting. Do not disable Debug in SDK responses.
        cargo_cmd+=("+$nightly")
        extra+=(-Zbuild-std=std,panic_abort -Zbuild-std-features=optimize_for_size)
        add_flag -Zunstable-options
        add_flag -Cpanic=immediate-abort
        add_flag -Zlocation-detail=none
    elif ((release)); then
        for mapping in "$HOME=~" "${CARGO_HOME:-$HOME/.cargo}=cargo" "$(rustc --print sysroot)=rust" "$(dirname "$PWD")=next"; do
            add_flag "--remap-path-prefix=$mapping"
        done
    fi
    if ((symbols)); then export CARGO_PROFILE_WASM_RELEASE_STRIP=none; fi
    if [[ -n $flags ]]; then export CARGO_ENCODED_RUSTFLAGS=$flags; fi
    echo "[SDK wasm] mode=$mode $( "${cargo_cmd[@]}" --version )"
    "${cargo_cmd[@]}" build --locked "${extra[@]}" -p hacash-sdk-wasm --target "$rust_target" --profile "$profile" --lib
fi
build_dir=$(cargo metadata --locked --format-version 1 --no-deps |
    node -p 'JSON.parse(require("fs").readFileSync(0,"utf8")).target_directory')
dir=$profile
if [[ $dir == dev ]]; then dir=debug; fi
binary="$build_dir/$rust_target/$dir/hacash_sdk_wasm.wasm"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export BINARYEN_CORES=${BINARYEN_CORES:-3}
bindgen_flags=(--remove-producers-section)
if ((!symbols)); then bindgen_flags+=(--remove-name-section); fi
passes=(-Oz)
if ((release)); then passes+=(--converge); fi
for kind in "${targets[@]}"; do
    out=$dist
    if [[ $target == all ]]; then out="$dist/${kind/no-modules/page}"; fi
    mkdir -p "$out"
    wasm="$out/hacashsdk_bg.wasm"
    wasm-bindgen "$binary" --out-name hacashsdk --out-dir "$out" --target "$kind" \
        "${bindgen_flags[@]}"
    before=$(wc -c < "$wasm")
    if [[ $optimize == 1 ]]; then
        # Web and no-modules can emit identical binaries. Never assume imports match.
        if [[ -f $tmp/input ]] && cmp -s "$wasm" "$tmp/input"; then
            cp "$tmp/optimized" "$wasm"
        else
            cp "$wasm" "$tmp/input"
            # Only enable rustc's required features. Avoid unsafe floating-point transforms.
            wasm-opt "${passes[@]}" --enable-bulk-memory --enable-sign-ext \
                --enable-nontrapping-float-to-int --strip-debug --strip-dwarf \
                "$wasm" -o "$tmp/optimized"
            # A final control-flow pass after -Oz converges can reduce both
            # raw and compressed size. Keep the baseline if either grows.
            if ((release)); then
                wasm-opt --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
                    --flatten --rereloop --rse -Oz "$tmp/optimized" -o "$tmp/flow"
                if (( $(wc -c < "$tmp/flow") < $(wc -c < "$tmp/optimized") &&
                      $(gzip -9nc "$tmp/flow" | wc -c) < $(gzip -9nc "$tmp/optimized" | wc -c) )); then
                    mv "$tmp/flow" "$tmp/optimized"
                fi
            fi
            wasm-validate "$tmp/optimized"
            cp "$tmp/optimized" "$wasm"
        fi
    fi
    raw=$(wc -c < "$wasm")
    gzip=$(gzip -9nc "$wasm" | wc -c)
    echo "[SDK wasm] $kind bindgen=$before raw=$raw gzip=$gzip bytes"
    if ((release)); then
        if (( raw > ${SDK_MAX_WASM_BYTES:-$max_raw} || gzip > ${SDK_MAX_GZIP_BYTES:-$max_gzip} )); then
            echo "WASM size budget exceeded for $kind" >&2
            exit 1
        fi
    fi
done
