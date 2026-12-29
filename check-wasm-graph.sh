#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
# Inspect resolved features, including defaults activated by transitive edges.
tree=$(cargo tree --locked -p hacash-sdk-wasm --target wasm32-unknown-unknown \
    -e normal --prefix none --format '{p}|{f}|')
if ! sort -u <<< "$tree" | awk -F'\\|' '
    {
        split($1, pkg, " ")
        name = pkg[1]
        flags = "," $2 ","
        if (flags ~ /,(execute|secp-static-context),/ ||
            name == "fitsh-compiler" || name == "hvm-codegen" ||
            (name == "vmwire" && flags ~ /,hash-kernels,/) ||
            name ~ /^(blake2|tiny-keccak|hvm|rv64|mainnet-exec-params|mainnet|hacash-api|api-service|node-api|fullnode|fullnodenext|fullnode-api|chain|engine|node|devchain|fitshc|desktop|db|x16rs|x16rs-sys|tokio|serde_json|reqwest|num-bigint|num-integer|sled|rocksdb|ocl|fullnodetest|hyper|axum)$/) {
            print
            bad = 1
        }
    }
    END { exit bad }
' >&2; then
    echo "WASM graph must remain offline and codec-only" >&2
    exit 1
fi

lean=$(cargo tree --locked -p hacash-sdk-wasm --target wasm32-unknown-unknown \
    --no-default-features -e normal --prefix none)
if grep -Eq '^fitsh-(view|compiler) ' <<< "$lean"; then
    echo "WASM without vm-view must not depend on FitSH" >&2
    exit 1
fi
core=$(cargo tree --locked -p sdk --no-default-features -e normal --prefix none --format '{p}|{f}|')
if grep -E '^(mainnet-tx|hacash-params|vmwire|fitsh-view) |^protocol .*\|[^|]*mainnet' <<< "$core" >&2; then
    echo "Standalone action codecs must not enable mainnet or VM dependencies" >&2
    exit 1
fi
echo "SDK dependency checks passed"
