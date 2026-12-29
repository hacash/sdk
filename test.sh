#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
cargo test --locked --workspace
# The standalone SDK source archive contains only SDK-local tests.
if [[ -f ../fullnodetest/sdk-tests/Cargo.toml ]]; then
    cargo test --locked --manifest-path ../fullnodetest/Cargo.toml -p sdk-tests
fi
./pack.sh "$@"
