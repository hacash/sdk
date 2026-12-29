# API and migration

Transport 11, ABI 3.0. Transaction objects return the transaction identity and the fee-inclusive version through `id` and `hash` respectively. With raw WASM, call `profile.sdk_invoke_json(id, new TextEncoder().encode(JSON.stringify(payload)))` on an instance for the selected network; it returns a JSON string. The JS loader parses this into `{ok:1, body}` or `{ok:0, code, msg, detail}`. Signature verification results themselves also have an `ok` field. A successful call does not mean that the signature is valid.

## Wallet flow

1. Build a Type 2 or 3 transaction with `tx.build({spec})`. For deterministic input, provide an explicit timestamp in seconds; if omitted, the host time is used. When an address table is used, its first entry must equal main. The high-level interface only accepts current transaction types. The native `core::decode_transaction` can still read historical Type 1 transactions.
2. Use `tx.inspect({body, signer_address, context})` to obtain the review facts. The context must include `current_height` and `expected_chain_id`, and may include `consensus_flags`. When no chain context is available, use `inspect_report` to view offline information. Check `protocol_valid`, `wrong_chain`, `expired_height`, the signers, the code, and the fee. Do not rely on `signability` alone. Offline checks cannot determine balances, contract execution, or whether the transaction can be included on chain.
3. The wallet handles `deny` and `confirm` according to its own policy. As in the old interface, policy evaluation and review return facts; the SDK does not refuse to sign on the wallet's behalf. Request fields such as `"options.review"` are flat keys containing dots. Transactions from external sources should be reviewed again on a trusted device; binding values only verify content consistency.
4. The external signer signs `request.digest`. The main address and other signers may have different digests, so prepare a separate request for each signer. The proof contains `schema: "hacash.sdk/signature-proof@1"`, `request_id: request.id`, `request_binding`, `algorithm`, the 33-byte compressed public key `public_key`, and the 64-byte compact signature `signature`; the public key and signature are both hexadecimal without a prefix.
5. `attach_signature` checks the bindings and then inserts the signature; an incorrect signature may show up in `invalid_signers`. While signatures are still being collected, check `missing_signers`. Once finished, check `complete`, `tx.verify({body}).ok`, and the fee of the signed transaction. The low-level `attach_signature_unbound` does not verify the approval context.
6. The client receives the final signed transaction bytes. The SDK does not contact nodes or manage private keys. Rust's `Keypair::generate(u64)` is only for reproducible tests.

Before submitting to the signer, call `tx.inspect` with a local trusted chain context and pass the result as `"options.review"` to `tx.prepare_signature`. The SDK rebuilds the transaction facts and checks them against the review. Anyone can compute a binding digest, so it does not prove the identity of the approver. Wallets should independently verify the chain, origin, expiry, and user confirmation. A signing request becomes invalid starting at the second specified by `expires_at`.

`message.prepare_signature` keeps the old interface for raw 32-byte digests. For login messages, a trusted party should generate the digest according to the application's conventions, binding the application domain, purpose, random challenge, and expiry. Never pass an arbitrary externally supplied digest directly to the wallet for signing.

## Chain parameters and compatibility

For mainnet, explicitly use `CodecProfile::mainnet()` or `{profile:"mainnet"}`. In Rust, create instances with `CodecProfile::for_chain(chain_id, params_version, params, address_policy)` or `from_protocol_bytes`. In JS, use `create_hacash_sdk({profile:{chain_id, params_version, protocol, address_versions, signer_policy, vm_address_policy}})`, where address_versions is a nonzero 20-bit integer whose bit v indicates whether address version v is accepted. `signer_policy` requires `{version, reserve_low32}`, where the boolean determines whether addresses with a payload less than 4294967295 are reserved. `vm_address_policy` requires `{contract, script}` or an explicit `null`. Versions may be shared, but all of them must be admitted. protocol is the trusted canonical binary section of Next's `protocol.params`, as a Uint8Array. This configuration defines the parameters and review bindings; the action set is fixed at compile time. Selecting a network does not automatically write a constraint into the transaction. When a chain restriction is needed, explicitly add `{kind:1041,chains:[chain_id]}` and check it before signing. The conditions of TEX itself must also be reviewed separately.

If the target node enables `ProtocolRules::require_chain_id`, set `require_chain_id: true` in the JS profile, or call `profile.with_required_chain_id(true)` in Rust. It is off by default. When enabled, at least one top-level ChainAllow is required, and all top-level restrictions must allow the configured chain. A missing or mismatched restriction is written to `guard_violations`; nested conditions cannot replace top-level authorization. When authorization is mandatory, missing or mismatched top-level authorization is marked as mismatch even in offline reports. Contradictory restrictions are still marked as conflict.

Old action names are kept, and Next registered names are accepted. Diamond mint input accepts both `d` and `mint`; transport-layer output continues to use `d`. CALL_ONLY actions and unknown action fields are rejected. The decoded signature list may be extended or reduced; when re-encoding, keep the original actions, canonical JSON, and unsigned_body_hash. After upgrading, regenerate the review and request; old review bindings cannot be reused directly. Transaction signature digests are still computed according to the protocol. `tx.encode` validates the transaction digest and the original action content, and rejects duplicate public keys. The signature set of a Type 3 transaction must match the protocol requirements.

TEX authorization uses `{schema:"hacash.tex/authorization@1",address,cells}`. The times value for repeated execution is specified by the recipient and is not part of the original authorization digest. A valid signature does not guarantee that execution is possible. `repeatable` is false for named diamond cells. `tex.repeat` validates the original authorization signature, and transaction review checks the expansion limit and gas, as well as the disabled window when a height is provided. Use string input for large integers in authorization cells. Amounts, fees, and most outer numeric values are returned as decimal strings; TEX internals keep the protocol JSON.

## Operations

| ID | Operation | Request fields | Response schema |
|---|---|---|---|
| 1 | `system.sdk_version` | — | `sdk-version@1`: `schema`, `package_version`, `abi{major,minor}` |
| 2 | `tx.build` | `spec` (TransactionSpec JSON: `tx_type` 2/3, `main`, `fee`, `timestamp?`, `gas_max?`, `actions[{kind, ...schema fields}]`) | `built-transaction@2`: `schema`, `tx_type`, `timestamp`, `main`, `fee`, `id`, `hash`, `unsigned_body_hash`, `body` (hex) |
| 3 | `tx.inspect_report` | `body` (hex), `signer_address?`, `describe?` | `review@9` (protocol facts; includes decoded gas budget, fee-based maximum HAC charge, estimate height, billing size, purity floor, and actual VM address table) |
| 4 | `tx.inspect` | `body`, `signer_address?`, `context{current_height, expected_chain_id, consensus_flags?}`, `describe?` | `review@9` with `expired_height`/`wrong_chain` facts bound in |
| 5 | `tx.prepare_signature` | `body`, `signer_address`, `options.review?`, `options.policy?`, `options.origin?`, `options.expires_at?` | `signing-request@1`: `id`, `purpose`, `algorithm`, `signer_address`, `digest`, `body_hash`, `review_binding?`, `policy_decision?`, `origin?`, `expires_at?`, `request_binding` |
| 6 | `tx.attach_signature` | `body`, `proof`, `review`, `request` | `attach-result@2`: `body`, `complete`, `present_signers`, `valid_signers`, `missing_signers`, `invalid_signers`, `signature_errors` |
| 7 | `tx.attach_signature_unbound` | `body`, `proof` | `attach-result@2` (no approval-chain checks) |
| 8 | `tx.verify` | `body` | `verify-result@1`: `ok`, `errors` |
| 9 | `tx.signature_report` | `body` | `signature-report@1`: `required`, `present`, `valid`, `missing`, `invalid` |
| 10 | `tx.decode` | `body`, `describe?` | `transaction-json@3`: `tx_type`, `timestamp`, primary `main`, optional wire-preserving `addrlist` (address string for Single, array for List), `fee`, `gas_max`, `id`, `hash`, `unsigned_body_hash`, `actions[]` (`action-desc@6`), `signatures[{public_key, signature}]` |
| 11 | `tx.encode` | `transaction` (a `tx.decode` output), `review?` | `built-transaction@2`; rebuilt `id`, `hash` and `unsigned_body_hash` must match (else `transaction_json_mismatch`) |
| 12 | `account.verify_address` | `address` | `{ok, error?, address?}` (canonical readable form) |
| 13 | `account.address_from_public_key` | `public_key` (33-byte compressed hex) | `{address, version}` |
| 14 | `amount.parse` | `value` | `{value, unit, is_negative}` |
| 15 | `amount.format` | `value`, `unit` (u8) | `{value}` (exact decimal string) |
| 16 | `message.prepare_signature` | `params{digest, signer_address, origin?, expires_at?}` | `signing-request@1` with `purpose: "authentication"` |
| 17 | `message.verify` | `request`, `proof` | `{ok, address?, error?}` |
| 18 | `policy.evaluate` | `review`, `policy?` | `policy-decision@1`: `policy_id`, `policy_hash`, `review_binding`, `decision` (`allow`/`confirm`/`deny`), `findings`, `policy_binding` |
| 19 | `system.params` | — | `params@2`: `params_version`, `chain_id`, `ast_tree_depth_max`, `max_type3_signers`, `fee_purity_unit`, `fee_purity_floor`, `fee_purity_reductions`, `max_tx_size`, `tx_actions_max`, `registered_tx_types`, `diamond_form_flag` — all purity/floor figures are priced in `fee_purity_unit` (232) |
| 20 | `tx.estimate_fee` | `body`, `height?` (defaults to the initial floor) | `fee-estimate@2`: `tx_type`, `height`, `fee_purity_unit`, `fee_purity_floor`, `billing_size`, `minimum_fee?` (type-3 only), `fee`, `fee_purity`, `fee_enough` — purity/floor are u232-priced; `minimum_fee` is `floor × billing_size` ceiled to the u238 settlement unit |
| 21 | `account.verify_signature` | `public_key` (33-byte hex), `digest` (32-byte hex), `signature` (64-byte hex) | `{ok, address?, error?}` (raw primitive; exchange API-signature checks) |
| 22 | `diamond.lookup` | exactly one of `name` / `serial` | `diamond-lookup@1`: `valid`, `name?`, `serial?`, `error?` |
| 23 | `vm.decode_call` | `action` (raw wire hex of a `contract_main_call`, e.g. `tx.decode`'s `actions[].raw`) | `vm-call@1`: `kind`, `name`, `scope`, `marks`, `marks_valid`, `codeconf`, `code_type`, `code_type_name`, `codes_len`, `codes_hash`, `codes_preview` |
| 24 | `action.describe` | `action` (raw wire hex of any action), `describe?` | `action-desc@6`: single-action description with independently switchable `description` / `json` / `code` facets |
| 25 | `vm.code` | `codes` (hex), `code_type` (0=bytecode, 1=irnode, 2=rv64im raw), `format?` (`assembly`/`raw` for bytecode; `fitsh`/`fitsh_review`/`tree`/`assembly`/`raw` for ir), `sourcemap?`, `limit?` (default 8000 bytes), `offset?` | `vm-code@2`: `code_type`, `code_type_name`, `codes_len`, `codes_hash`, `format`, `lines`, `text`, `truncated`, `limit`, `offset`, `total_bytes`, `next_offset?`, `sourcemap_status`, `warnings`, `sourcemap_labels` |
| 26 | `tex.build` | `authorization` | `bundle@1`: digest, cells, and review |
| 27 | `tex.inspect` | `authorization`, `context?` | `inspection@1`: payments and receipts, chain and height conditions |
| 28 | `tex.prepare_signature` | `authorization`, `signer_address`, `origin?`, `expires_at?` | `signing-request@1` |
| 29 | `tex.attach_signature` | `authorization`, `request`, `proof` | `signed-bundle@1`: the kind 22 action |
| 30 | `tex.verify` | `action` | `verify-result@1`: supports kinds 22 and 23 |
| 31 | `tex.repeat` | `action`, `times` | `repeat@1`: generates kind 23 from a signed kind 22 |
| 32 | `tx.replace_fee` | `body`, `fee` | `fee-replacement@2`: raises the fee and keeps signatures that are still valid |

## Error codes

    1 unknown_operation          11 unsupported_tx_type
    2 unsupported_feature        12 invalid_address
    3 unsupported_schema          13 invalid_public_key
    4 unknown_field              14 bad_signature
    5 unknown_action             15 review_binding_mismatch
    6 trailing_bytes             16 transaction_json_mismatch
    7 parse_failed               17 request_expired
    8 wrong_chain_id             18 invalid_signing_request
    9 expired_height             19 policy_binding_mismatch
    10 missing_inspect_context   20 codec_profile_mismatch

## Compatibility verification

Run `./test.sh` in the source directory to check Rust, the fixed signature vectors, and each JS distribution entry point. `./pack.sh` automatically runs `node tests/compare-targets.mjs`, which compares the complete Node and Web responses, including transaction identifiers, action descriptions, reviews, and signing requests.

A transaction object's `id` excludes the fee, while `hash` includes it. `tx.encode` recomputes both from the transaction content and checks them. The original transaction body can be passed when exchanging transactions; review snapshots, policies, and signing requests should be generated and used within the same SDK version.

### Signer payments and receipts in repeated TEX

In the `action-desc@6` of kind 23, `tex.times` is the repeat count specified by the transaction. If every repetition of the action succeeds, `tex.totals.paid` and `tex.totals.received` are the cumulative amounts paid and received by the TEX cell signer. Each entry contains a decimal integer string `amount` and a `unit` (`zhu`, `sat`, `hacd`, or `asset`). Asset atomic units also carry a string `serial`. Within each direction, escrowed and directed amounts are merged in order of first appearance; the two directions are independent, and a side with no payments or receipts is an empty array. Conditions such as balance checks, transaction fees, and gas are not included. This result does not guarantee execution or receipt of funds. Transaction review also compares the number of HACD received by a single top-level repeated action with the network's `tex_diamond_get_max_per_tx`, and writes any excess to `limits_violations`. Escrow balances, branches, and cumulative consumption across actions are still validated by the execution environment.

`tx.inspect`, `tx.decode`, and `action.describe` always provide this structured data, even when description, JSON, and code display are disabled. Kind 22 and older descriptions do not have this field. Clients format it as needed and should not multiply by the repeat count again.

## Transaction review in 0.5

- `action-desc@6.references[]` describes address references. Field paths are `from`, `to`, `addr`, `signers.i`, or `cells.i.to/from`, with indexes starting at 0. Each entry contains `field` and `kind` (address, implicit_main, pointer), keeps `index` when there is a pointer, and includes `address` when resolution succeeds. Standalone descriptions do not guess the transaction's main address. Deployment actions provide `deployed_address` within a transaction. The JSON and code switches do not change these facts or the standard text.
- `review@9.height_status` is one of unrestricted, unchecked, not_yet_valid, valid, expired, conflict. `chain_status` is one of unrestricted, unchecked, matched, mismatch, conflict. Only top-level constraints are aggregated. The old `expired_height` is kept; it is true both before the valid range starts and after it expires. Clients still decide whether to require explicit chain authorization.
- `findings` is an array of category codes containing the applicable items from signature_error, invalid_signatures, limits, topology, guard, schedule, height_not_yet_valid, height_expired, height_unchecked, wrong_chain, chain_unchecked, fee_below_floor. For details, still consult the individual error arrays. Missing signatures can be part of multisig collaboration. An empty array does not guarantee that the transaction can be executed. After upgrading, regenerate reviews and signing requests.
- Passing `context` to `tex.inspect` adds `condition_status`, which returns `height`, `chain`, and optional `minimum` and `maximum`. Only explicit chain and height conditions are checked. This context does not become part of the TEX authorization content, and the original response is unchanged when no context is given.

### Raising the fee

```js
const change = sdk.tx.replace_fee({body, fee: "0.002"})
const review = sdk.tx.inspect({body: change.body, signer_address, context})
```

The new fee for a Type 2/3 transaction must be positive and higher than the original. The original actions, address table, time, and trailing fields are preserved. An error is returned if the original transaction has duplicate or invalid signatures. The response contains `body`, `previous_fee`, `new_fee`, `id`, `hash`, `unsigned_body_hash`, `preserved_signers`, `invalidated_signers`, `required_signers`, and `missing_signers`. The transaction ID does not change, and the fee payer must sign again. Recheck the context, fee, and new signature status before submitting. The SDK does not query the transaction pool or broadcast replacements.
