# Integration tests

This directory contains the SDK's own functional tests and release acceptance vectors. `fixtures/action-descriptions.json`
is used by both the JS packaging tests and the Rust tests in fullnodetest. The file is frozen at
`action-description@2` and SDK 0.2.4, where the historical key for kind 4 is `d`.
Use `mint` when passing values to the current node's HTTP build interface; the serialized output of
[`core/src/lib.rs`](../core/src/lib.rs) is authoritative for the corresponding object.

Transaction signing flow, action description, and protocol compatibility tests are kept together in
`fullnodetest/sdk-tests` in the sibling repository. When that repository exists, `./test.sh` runs these tests as well.
The standalone SDK source package can still run the local tests and JS packaging acceptance checks.

`sdk-compat-vectors.json` keeps the original vector sources and fixed bytes; the expected transaction fields use `id` and `hash` from ABI 3.0. `compare-targets.mjs` compares the complete Node and Web responses for each entry in the current operation table, including fee increases.
