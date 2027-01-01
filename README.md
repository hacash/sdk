# Hacash SDK 0.5.0

Rust, JavaScript, and TypeScript share a single set of offline transaction logic. It supports HAC, SAT, HACD, and Asset transfers, inscriptions, channels, TEX, transaction constraints, contract actions, and code viewing. The host supplies the chain height, chain parameters, and signatures. Queries, synchronization, transaction broadcasting, and confirmation tracking are handled by `next/desktop` or the application's existing client.

Transaction building, action encoding, and mainnet policy are provided by [mainnet-tx](../mainnet/tx/src/lib.rs). The SDK uses these capabilities through [sdk/core](core/src/lib.rs) and keeps the original Rust type names and key interfaces. In the standard configuration, the buildable transaction types come from [USER_TX_TYPES](../mainnet/tx/src/policy.rs), which is shared with the node wallet.

## Quick start

Node.js and ESM projects can install the local npm package. For direct browser deployment, keep the relative locations of `dist/js` and `dist/web`, and load `dist/js/hacashsdk.mjs` over HTTP. The example uses a fixed timestamp and sample addresses and is an offline demonstration only.

```sh
npm install ./hacash-sdk-0.5.0.tgz
```

```js
import create_hacash_sdk from "@hacash/sdk";

const sdk = await create_hacash_sdk({profile: "mainnet"});
const main = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9";
const spec = {
    tx_type: 2, main, fee: "1:244", timestamp: 1755223764,
    actions: [{ kind: 1, to: main, hacash: "12:244" }]
};
const { body } = sdk.tx.build({ spec });
const review = sdk.tx.inspect({
    body, signer_address: main,
    context: { current_height: 1000000, expected_chain_id: 0 }
});
console.log(review.actions, sdk.tx.estimate_fee({ body, height: 1000000 }));
console.log(sdk.sdk_invoke_json(2, { spec }).body.body === body);
```

After explicitly selecting a network, use `create_hacash_sdk`, `sdk_transport_version()`, `sdk_invoke_json(id, payload)`, and the original 31 operation IDs, plus the newly added operation 32, `tx.replace_fee`. The numeric entry point returns the raw result object. Named methods keep the original request fields, return the result's `body` on success, and throw an `SdkError` carrying `code` and `detail` on failure. Amounts are strings; pass large integers as decimal strings or `bigint`. Integers already outside JavaScript's safe range are rejected. See [API, error codes, and migration notes](docs/README.md).

## Rust

The source package includes source snapshots of the required neighboring repositories; keep the relative directory layout when extracting it. Applications use `hacash-sdk = { path = "../hacash-sdk-rust-0.5.0/sdk" }`. Within the Next development tree, depend on `next/sdk` directly. Run the example with `cargo run --locked --example offline`.

| Use case | Entry point |
| --- | --- |
| Rust offline review, signing requests, and protocol utilities | `hacash_sdk::{build_transaction, inspect, prepare_signature, attach_signature, verify_signatures}` |
| Desktop wallets, strongly typed actions, and local signing | `sdk = { path = "../../sdk/core" }`, or `hacash_sdk::core` |
| Rust JSON calls | `hacash_sdk::service::{invoke_json, invoke_json_with_profile}` |
| JS / TS | `@hacash/sdk` or `@hacash/sdk/offline` |
| Static pages without modules | Load `dist/page/hacash_sdk.js`, then call `await globalThis.hacash_sdk()` to obtain the raw WASM interface |

Before signing, a wallet must check the target chain, amounts, fee, all actions, authorizers, validity period, and policy results. Hand the signing request to the signer only after it has been confirmed on the user's device; the JSON interface does not accept private keys. Binding validation, signature completeness, and node acceptance of the transaction are separate checks. After signing, check the fee, `complete`, and `tx.verify().ok` again. A multisig transaction can be passed to the next signer while signatures are still missing.

## Build and test

Run these commands in the `sdk/` directory of the source tree. You need a recent Rust version with edition 2024 support, Node.js, and Bash. WASM builds use a pinned version of the wasm-bindgen CLI. Source packaging also requires Python 3.11 or later.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.100 --locked
./test.sh
./pack.sh --release
./release.sh
```

`./test.sh` runs the Rust tests, dependency checks, all three WASM packaging targets, and compatibility tests. If a sibling `fullnodetest` directory exists, it also runs the transaction flow, action description, and protocol compatibility tests in `sdk-tests`. `./pack.sh` compiles the WASM only once and updates `dist/` after the tests pass. During development, set `SDK_WASM_OPT=0` to skip optimization.

Releases require `wasm-opt` from Binaryen, `wasm-validate` from WABT, esbuild, gzip, npm, zip, and sha256sum. Use `SDK_MINIFIER` to specify the esbuild path. The scripts can also use esbuild from the local node_modules or the one already installed in the Next desktop project. Release builds minify the JS and WASM and report the raw and gzip sizes of each WASM file without enforcing a size limit.

`./release.sh` includes the full test suite and the release build, and writes its output to `release/`. This contains the npm package, the Rust source package, the Web and Node distribution packages, a standalone loadable `hacash_sdk.js`, a size report, and a SHA-256 checksum manifest. It only produces local artifacts. Use the following commands to compare the Node and Web interfaces and verify file integrity.

```sh
./release.sh
(cd release && sha256sum -c SHA256SUMS)
```

Publishers can pin the source version with `SDK_CODEC_REVISION`, which defaults to `next-0.5.0`. After upgrading the SDK or changing chain parameters, review transactions again and generate new signing requests.

`core/` keeps the Rust types and interfaces of the original `protocol/sdk`. `src/` implements the high-level Rust API and JSON dispatch, reusing Next's transaction and action types. Code display is provided by `fitsh-view`, and VM protocol types come directly from `vmwire`. `wasm/` contains the bindings, and `js/` handles loading, errors, and types. `examples/` contains Rust and TypeScript examples, and `tests/` contains legacy transaction, action, and packaging acceptance vectors. `ffi/` is reserved for native bindings.

### Multiple chains in one process

Rust consumers only need to add the path dependency above. After explicitly selecting `CodecProfile::mainnet()`, the account, contract, and script versions are 0, 1, and 5 respectively. Each instance can specify its own set of allowed versions, where bit i represents version i; versions 20 and above are reserved for list and pointer markers.

~~~rust
use hacash_sdk::{ChainPolicy, Signer, VmPolicy, CodecProfile, account::verify_address_with_profile};

let mainnet = CodecProfile::mainnet();
let signing = ChainPolicy::from_bits(896, Signer::Version(7)).unwrap();
let custom = CodecProfile::for_chain(42, 1, hacash_sdk::ProtocolParams::default(),
    VmPolicy::bind_versions(signing, 8, 9).unwrap());
let leaf = mainnet.clone().with_address_policy(signing);
let address = "bJASBXHo5SbNWJWbfACqZVNmi2j2hhCpe";
assert!(verify_address_with_profile(&mainnet, address).ok);
assert!(!verify_address_with_profile(&leaf, address).ok);
~~~

Rust code can build `Signer::Custom(Arc::new(signer))` from runtime configuration and call `VmPolicy::Custom(Arc::new(vm)).bind(chain)` as needed. Implementations should own their immutable configuration. Use `profile.clone().with_address_policy(next)` to switch snapshots; the old profile keeps using its original rules. When reading, pass `profile.address_policy()` or `profile.context()`. Each of the two implementations provides a stable 32-byte identifier, which must cover both the implementation and its configuration; update the identifier whenever the rules change. For an example, see [custom policies](tests/support/custom.rs).

Third-party chains pass the chain ID, parameter version, protocol parameters, and address policy together through `CodecProfile::for_chain`. Use the same profile for building, reviewing, and signing. The JSON service entry point is `service::invoke_json_with_profile`. Configurations with the same version set but different role assignments also produce different `profile_hash` values. After upgrading, regenerate the review results of transactions awaiting signature. The release process extracts the source package and runs `tests/standalone.sh` in a separate directory.

### Custom static action sets

`CodecProfile::for_chain` only adjusts the parameters of the existing action set. If your chain has custom actions, depend on `sdk = { path = "../sdk/core", default-features = false }`, use `profile: sdk` in `protocol::compose_actions!` to generate the action enum, and then pass the enum and address policy to `sdk::offline::OfflineCodec::<LocalSet>::new(policy)`. If you depend on `protocol` directly, disable its default features as well, so that Cargo feature unification does not enable the mainnet modules.

The [third-party chain example](core/tests/custom_chain.rs) demonstrates JSON, binary, and standard transaction round trips for custom actions. The codec handles only the wire format and address policy. Historical transactions can be decoded; whether a transaction can be built, signed, or included on chain is decided by the chain's own review and admission rules. Custom actions are not automatically added to the operation set of the mainnet SDK or WASM.

### Minimal builds

Dependencies on the high-level Rust SDK can set `default-features = false`. For WASM, run `SDK_VM_VIEW=0 ./pack.sh`. The `vm-view` feature, enabled by default, provides decompilation and disassembly. Disabling it removes the `fitsh-view` dependency, and operation 25 returns `unsupported_feature` (error code 2). All other operation IDs, contract action checks, review bindings, and signing policies remain unchanged. When the display layer needs decompilation, it should check `sdk.sdk_has_vm_view()` and clearly notify the user if the feature is missing.

## Derived-chain wallets

The mainnet package's CodecProfile keeps the existing entry points for transaction building, detailed review, and authorization. A derived chain defines its actions in its own separate library, providing execution bindings to the node, and a static action enum and `sdk::wallet::WalletProfile` to the wallet. See the [wallet sample](../fullnodetest/tools/derived/wallet/src/lib.rs) and the [WASM comparison test](../fullnodetest/tools/derived/wallet/verify.sh). Custom configurations usually depend directly on the sdk package in `sdk/core` with default-features disabled.

1. Assign an explicit revision to the action semantics, chain ID, address policy, and authorization scope. Update the revision whenever the configuration changes. Select only the actions that the wallet may submit.
2. Build with `build` or `build_json` on `Wallet(&profile)`, and parse with `decode`. `review` returns a complete report containing the original transaction, signers, action fields, descriptions, branches, and rejection reasons. `prepare` refuses to sign if action descriptions or complete transaction authorization rules are missing.
3. Have the user check and retain the original report, use `prepare` to re-verify it and generate the digest to sign, and then pass that to an external signer. `attach` checks the approval and the signature. Review the transaction again each time a signature is added. `verify` only checks transaction signatures; transaction admission is still decided by the node. To restrict a transaction to a specific network, the authorization rules must also check the chain constraints in the transaction.
4. Use `sdk::export_wallet!` to export the same configuration in your chain's WASM package. The sample uses wasm-bindgen and Node.js to compare the build, review, digest, and signature results of Rust and JS.

To use the original Rust package on its own, run `python3 sdk/pack-rust.py OUT`. To share types with the node, HVM, or FitSH, use a [combined development edition](../fullnode/doc/development-editions.md) and `python3 sdk/pack-rust.py --edition BUNDLE OUT`. The original standalone package and the combined package come from different paths and cannot be mixed in the same project.
