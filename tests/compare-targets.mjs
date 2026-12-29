import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import create from "../dist/js/hacashsdk.mjs";
import { operations } from "../dist/js/operations.mjs";

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const current = await create({profile: "mainnet", target: "node"});
const web = await create({profile: "mainnet", target: "web", wasm: readFileSync(new URL("../dist/web/hacashsdk_bg.wasm", import.meta.url))});
const vectors = load("./sdk-compat-vectors.json");
const fixtures = load("./fixtures/action-descriptions.json");
let checks = 0;
const checkedOps = new Set();
// Every operation must expose the same complete contract on both targets.
function checkAction(action) {
    assert.equal(action.schema, "hacash.sdk/action-desc@6");
    if (action.references) {
        assert.ok(action.references.length);
        for (const ref of action.references) {
            assert.ok(ref.field);
            assert.ok(["address", "pointer", "implicit_main"].includes(ref.kind));
            if (ref.kind === "pointer") assert.match(ref.index, /^\d+$/);
            if (ref.kind === "address") assert.ok(ref.address);
        }
    }
    if (Number(action.kind) === 23) {
        assert.deepEqual(action.tex.totals, {paid: [
            {unit:"zhu", amount:"100000000"}, {unit:"asset", serial:"7", amount:"7000"}
        ], received: []});
    }
    action.children?.forEach(checkAction);
}
function compare(id, payload, label) {
    const [nodeBody, webBody] = [current, web].map(sdk => {
        const result = sdk.sdk_invoke_json(id, typeof payload === "function" ? payload(sdk) : payload);
        if (id === 25 && process.env.SDK_VM_VIEW === "0") {
            assert.equal(result.ok, 0);
            assert.equal(result.code, 2);
            return result;
        }
        assert.equal(result.ok, 1, label + " " + JSON.stringify(result.msg));
        return result.body;
    });
    assert.deepEqual(webBody, nodeBody, label + " operation " + id);
    if (id === 3 || id === 4) {
        assert.equal(nodeBody.schema, "hacash.sdk/review@9");
        assert.equal(nodeBody.height_status, label === "height_scope" ?
            (id === 3 ? "unchecked" : "valid") : "unrestricted");
        assert.equal(nodeBody.chain_status, label === "chain_allow" ?
            (id === 3 ? "unchecked" : "mismatch") : "unrestricted");
        const codes = [];
        if (nodeBody.topology_violations.length) codes.push("topology");
        if (nodeBody.height_status === "unchecked") codes.push("height_unchecked");
        if (nodeBody.chain_status === "unchecked") codes.push("chain_unchecked");
        if (nodeBody.wrong_chain) codes.push("wrong_chain");
        if (Number(nodeBody.tx_type) === 3 && nodeBody.fee_purity_ok === false) codes.push("fee_below_floor");
        assert.deepEqual(nodeBody.findings, codes, label);
        if (label === "raw_balance_floor") assert.deepEqual(nodeBody.asset_serials, ["7"]);
    }
    if (id === 24) checkAction(nodeBody);
    if ([3, 4, 10].includes(id)) nodeBody.actions.forEach(checkAction);
    checks++;
    checkedOps.add(id);
}
for (const {name, expected, spec} of vectors.build_vectors) {
    compare(2, {spec}, name);
    const { body } = expected.built;
    for (const id of [3, 9, 10, 20]) compare(id, {body}, name);
    compare(4, {body, context:{expected_chain_id:0,current_height:1000000}}, name);
}
for (const item of fixtures.cases.filter(v => v.sdk_profile)) {
    compare(24, {action:item.raw}, item.fixture_id);
}

// Replay fixed proofs supplied by the interop fixture. Each target issues its
// own review and request.
const {signed_body: body, tex_action: action} = load("./fixtures/interop.json");
const transaction = current.tx.decode({body});
const {main: signer_address, signatures: [signature]} = transaction;
const {digest} = current.tx.prepare_signature({body, signer_address});
const {authorization} = current.tex.verify({action});
const {sign} = JSON.parse(current.action.describe({action}).json);
const proofFor = (req, sig) => ({
    schema: "hacash.sdk/signature-proof@1", request_id: req.id,
    request_binding: req.request_binding, algorithm: req.algorithm, ...sig
});
const params = {signer_address, digest};
const request = current.message.prepare_signature({params});
const tex = {authorization, signer_address: authorization.address};
const texRequest = current.tex.prepare_signature(tex);
const texProof = proofFor(texRequest, {
    public_key: sign.publickey.slice(2), signature: sign.signature.slice(2)
});
for (const [id, payload] of [
    [1, {}], [5, {body, signer_address}], [8, {body}], [9, {body}], [10, {body}],
    [11, {transaction}], [12, {address: signer_address}], [13, {public_key: signature.public_key}],
    [14, {value: "1:244"}], [15, {value: "1:244", unit: 244}], [16, {params}],
    [17, {request, proof: proofFor(request, signature)}], [19, {}], [21, {...signature, digest}],
    [22, {serial: "1"}], [23, {action: fixtures.cases.find(v => v.kind === 44).raw}],
    [25, {codes: "2525b0ef", code_type: "0"}], [26, {authorization}], [27, {authorization}],
    [28, tex], [29, {authorization, request: texRequest, proof: texProof}],
    [30, {action}], [31, {action, times: 2}], [32, {body, fee: "1"}]
]) compare(id, payload, "interop");

for (const id of [6, 7, 18]) {
    compare(id, sdk => {
        const review = sdk.sdk_invoke_json(3, {body, signer_address}).body;
        if (id === 18) return {review, policy: {deny_kinds: [1]}};
        const req = sdk.sdk_invoke_json(5, {body, signer_address, "options.review": review}).body;
        const proof = proofFor(req, signature);
        return id === 6 ? {body, proof, review, request: req} : {body, proof};
    }, "approval");
}
assert.deepEqual(checkedOps, new Set(operations.map(([id]) => id)));
console.log(checks, "Node/Web comparisons across", checkedOps.size, "operations OK");
