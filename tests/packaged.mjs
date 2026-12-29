import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import create, { createHacashSdk, SdkError } from "../dist/js/hacashsdk.mjs";
import { operations } from "../dist/js/operations.mjs";

const read = file => readFileSync(new URL(file, import.meta.url));
const { signed_body, tex_action, protocol_params } = JSON.parse(read("fixtures/interop.json"));
const { cases } = JSON.parse(read("fixtures/action-descriptions.json"));
const profile = { address_versions: 35, signer_policy:{version:0,reserve_low32:true}, vm_address_policy:{contract:1,script:5}, chain_id: 19, params_version: 7, protocol: Buffer.from(protocol_params,"hex") };
const proofFor = (request, signature) => ({
    schema:"hacash.sdk/signature-proof@1", request_id:request.id,
    request_binding:request.request_binding, algorithm:request.algorithm, ...signature
});
assert.equal(create,createHacashSdk);
for (const target of ["node", "web"]) {
    const sdk = await create({profile: "mainnet", target,wasm:read("../dist/web/hacashsdk_bg.wasm")});
    await assert.rejects(create({target}), /profile/);
    for (const address_versions of [undefined, 0, -1, 1.5, 1 << 20]) {
        await assert.rejects(create({target,profile:{...profile,address_versions}}), /address_versions/);
    }
    for (const signer_policy of [undefined, {}, {version:0}, {version:2,reserve_low32:false}]) {
        await assert.rejects(create({target,profile:{...profile,signer_policy}}), /signer_policy/);
    }
    for (const vm_address_policy of [undefined, {}, {script:5}, {contract:2,script:5}]) {
        await assert.rejects(create({target,profile:{...profile,vm_address_policy}}), /vm_address_policy/);
    }
    const custom = await create({target,profile});
    const alt = (account,contract) => create({target,profile:{...profile,address_versions:896,signer_policy:{version:account,reserve_low32:false},vm_address_policy:{contract,script:9}}});
    const a = await alt(7,8), b = await alt(8,7), shared = await alt(7,7);
    const key = {public_key:"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"};
    for (const [chain,version] of [[a,7],[b,8],[shared,7],[a,7]]) {
        assert.equal(Number(chain.account.address_from_public_key(key).version),version);
    }
    const leaf = await create({target,profile:{...profile,address_versions:1,vm_address_policy:null}});
    const input = {address:"bJASBXHo5SbNWJWbfACqZVNmi2j2hhCpe"};
    assert(sdk.account.verify_address(input).ok);
    assert(!leaf.account.verify_address(input).ok);
    assert(custom.account.verify_address(input).ok);
    assert.equal(custom.system.params().chain_id,"19");
    assert.equal(sdk.system.params().chain_id,"0");
    assert.equal(sdk.sdk_host_version(),4);
    assert.equal(sdk.sdk_has_vm_view(),process.env.SDK_VM_VIEW !== "0");
    assert.equal(sdk.sdk_transport_version(),11);
    assert.equal(operations.length,32);
    const frozen = JSON.parse(read("sdk-compat-vectors.json"));
    assert.deepEqual(operations.slice(0, frozen.operations.length), frozen.operations.map(({id, name}) => [id, name]));
    for (const [,path] of operations) {
        const [group,op] = path.split(".");
        assert.equal(typeof sdk[group][op],"function",path);
    }
    const decoded=sdk.tx.decode({body:signed_body});
    assert.deepEqual(operations.at(-1),[32,"tx.replace_fee"]);
    const raised=sdk.tx.replace_fee({body:signed_body,fee:"1"});
    assert.equal(raised.id,decoded.id);
    assert.notEqual(raised.hash,decoded.hash);
    assert.deepEqual(raised.invalidated_signers,[decoded.main]);
    assert.equal(sdk.tx.decode({body:raised.body}).actions[0].raw,decoded.actions[0].raw);
    const [sig]=decoded.signatures;
    const strict = await create({target, profile:{...profile,require_chain_id:true}});
    assert(strict.tx.inspect_report({body:signed_body}).guard_violations.some(v=>v.includes("ChainAllow")));
    assert.equal(strict.tx.inspect_report({body:signed_body}).chain_status, "mismatch");
    const strictContext = {current_height: 1000000, expected_chain_id: 19};
    const missing = strict.tx.inspect({body:signed_body, context:strictContext});
    assert.equal(missing.wrong_chain, true);
    assert(missing.findings.includes("wrong_chain"));
    const guarded = chain => strict.tx.build({spec:{tx_type:2, main:decoded.main, fee:decoded.fee,
        timestamp:decoded.timestamp, actions:[{kind:1041,chains:[chain]}, {kind:1,to:decoded.main,hacash:"1:244"}]}});
    assert.deepEqual(strict.tx.inspect_report({body:guarded(19).body}).guard_violations, []);
    assert.equal(strict.tx.inspect_report({body:guarded(20).body}).chain_status, "mismatch");
    assert.equal(strict.tx.inspect({body:guarded(19).body, context:strictContext}).chain_status, "matched");
    assert(strict.tx.inspect_report({body:guarded(20).body}).guard_violations.length>0);
    assert.throws(()=>sdk.tx.encode({transaction:{...decoded,signatures:[sig,sig]}}), SdkError);
    assert.throws(()=>sdk.tx.encode({transaction:{...decoded,id:"00".repeat(32)}}), SdkError);
    assert.throws(()=>sdk.tx.encode({transaction:{...decoded,hash:"00".repeat(32)}}), SdkError);
    assert.throws(()=>sdk.tx.estimate_fee({body:signed_body,height:NaN}), RangeError);
    const invalid='invalid"\n';
    assert.throws(()=>sdk.message.prepare_signature({params:{signer_address:decoded.main,digest:invalid}}),
        e=>e instanceof SdkError && JSON.parse(e.detail).actual===invalid);
    const signer_address=decoded.main;
    assert(sdk.tx.verify({body:signed_body}).ok);
    const {body}=sdk.tx.encode({transaction:{...decoded,signatures:[]}});
    const ctx={body,signer_address,context:{expected_chain_id:0,current_height:1000000n}};
    const review=sdk.tx.inspect(ctx);
    assert.equal(decoded.gas_max,undefined);
    assert.equal(review.gas_budget,undefined);
    const request=sdk.tx.prepare_signature({body,signer_address,"options.review":review});
    const proof=proofFor(request,sig);
    const signed=sdk.tx.attach_signature({body,review,request,proof});
    assert(signed.complete);
    assert.equal(signed.body,signed_body);
    assert.equal(sdk.tx.attach_signature_unbound({body,proof}).body,signed_body);
    assert(sdk.account.verify_signature({...sig,digest:request.digest}).ok);
    assert.equal(sdk.account.address_from_public_key({public_key:sig.public_key}).address,signer_address);
    assert(sdk.account.verify_address({address:signer_address}).ok);
    assert.equal(sdk.policy.evaluate({review,policy:{deny_kinds:[1]}}).decision,"deny");
    const msg=sdk.message.prepare_signature({params:{digest:request.digest,signer_address}});
    assert(sdk.message.verify({request:msg,proof:proofFor(msg,sig)}).ok);
    assert.equal(custom.tx.estimate_fee({body,height:20}).fee_purity_floor,"123");
    assert.notEqual(sdk.tx.estimate_fee({body,height:20}).fee_purity_floor,"123");
    assert.throws(()=>custom.tx.prepare_signature({body,signer_address,"options.review":review}),
        e=>e instanceof SdkError && e.code===20);
    assert.throws(()=>sdk.tx.estimate_fee({body,height:2**53}),RangeError);
    const bad=sdk.tx.attach_signature({body,review,request,proof:{...proof,signature:"00".repeat(64)}});
    assert.equal(bad.complete,false);
    assert(!sdk.tx.verify({body:bad.body}).ok);
    assert.deepEqual(bad.invalid_signers,[signer_address]);
    const {authorization}=sdk.tex.verify({action:tex_action});
    const auth={authorization};
    const tex=sdk.tex.prepare_signature({...auth,signer_address:authorization.address});
    assert.equal(sdk.tex.build(auth).digest,tex.digest);
    assert.equal(sdk.tex.inspect(auth).execution_guaranteed,false);
    assert.equal(sdk.tex.inspect(auth).condition_status,undefined);
    const guardedTex={authorization:{...authorization,cells:[
        {cellid:25,chainid:1},{cellid:24,height:50},{cellid:23,height:90},{cellid:23,height:70}
    ]}};
    const at = (current_height,expected_chain_id=1)=>sdk.tex.inspect({...guardedTex,context:{current_height,expected_chain_id}}).condition_status;
    assert.deepEqual(at(50),{minimum:"50",maximum:"70",height:"valid",chain:"matched"});
    assert.equal(at(49).height,"not_yet_valid");
    assert.equal(at(71).height,"expired");
    assert.equal(at(70,0).chain,"mismatch");
    const {sign}=JSON.parse(sdk.action.describe({action:tex_action}).json);
    const signedTex=sdk.tex.attach_signature({...auth,request:tex,proof:proofFor(tex,{public_key:sign.publickey.slice(2),signature:sign.signature.slice(2)})});
    assert.equal(signedTex.action,"0x"+tex_action);
    const repeat=sdk.tex.repeat({action:tex_action,times:2});
    assert(sdk.tex.verify({action:repeat.action}).ok);
    const repeatDesc=sdk.action.describe({action:cases.find(v=>v.kind===23).raw,
        describe:{json:false,description:false,code:false}});
    assert.equal(repeatDesc.schema,"hacash.sdk/action-desc@6");
    assert.equal(repeatDesc.json,undefined);
    assert.deepEqual(repeatDesc.tex.totals,{paid:[
        {unit:"zhu",amount:"100000000"},{unit:"asset",serial:"7",amount:"7000"}
    ],received:[]});
    assert.equal(sdk.action.describe({action:tex_action}).tex.totals,undefined);
    const call=cases.find(v=>v.kind===44);
    assert.equal(sdk.vm.decode_call({action:call.raw}).code_type,"0");
    if (!sdk.sdk_has_vm_view()) {
        assert.throws(() => sdk.vm.code({codes:"2525b0ef",code_type:"0"}), {code:2});
    } else {
        assert(sdk.vm.code({codes:"2525b0ef",code_type:"0"}).text);
        // These views must remain available when the source compiler is disabled.
        const ir={codes:"7f017c0025eeb08026",code_type:"1"};
        const views={
            fitsh: "var $0 = 1\nreturn $0 + 2",
            fitsh_review: "{\n  local_alloc(1)\n  var $0 = 1\n  return $0 + 2\n}",
            assembly: "ir_block {\n  local_alloc 1\n  local_put 0 { push_1 }\n  return { add { local_0 } { push_2 } }\n}",
            raw: "ALLOC 1 PUT 0 P1 RET ADD GET0 P2",
            tree: "IRBLOCK 3:\nALLOC 1\nPUT 0 P1\nRET ADD GET0 P2",
        };
        for(const [format,text] of Object.entries(views)){
            assert.equal(sdk.vm.code({...ir,format}).text,text);
        }
        assert.equal(sdk.vm.code({...ir,format:"fitsh",limit:10}).text,views.fitsh.slice(0,10));
    }
    assert(sdk.diamond.lookup({serial:"1"}).valid);
    assert.equal(sdk.amount.format({value:sdk.amount.parse({value:"1:244"}).value,unit:244}).value,"1");
    assert.equal(sdk.tx.inspect_report({body}).id,review.id);
    assert.deepEqual(sdk.tx.signature_report({body}).missing,[signer_address]);
    assert.equal(sdk.tx.build({spec:{tx_type:2,main:signer_address,fee:decoded.fee,
        timestamp:decoded.timestamp,actions:decoded.actions.map(a=>JSON.parse(a.json))}}).body,body);
    for(const v of cases.filter(v=>v.sdk_profile)){
        const desc=sdk.action.describe({action:v.raw});
        assert.equal(desc.description,v.sdk_description,v.fixture_id);
        assert.equal(JSON.parse(desc.json).kind,v.kind);
    }
    console.log(target,"signed transaction, TEX, profile isolation and action fixtures OK");
}
const page={window:{atob},TextEncoder,TextDecoder,WebAssembly,Uint8Array};
runInNewContext(read("../dist/page/hacash_sdk.js").toString(),page);
const [raw,second]=await Promise.all([page.hacash_sdk(),page.hacash_sdk()]);
assert.equal(raw,second);
assert.equal(raw.sdk_host_version(),4);
assert.equal(raw.sdk_has_vm_view(),process.env.SDK_VM_VIEW !== "0");
assert.equal(raw.sdk_transport_version(),11);
assert(JSON.parse(raw.SdkProfile.mainnet().sdk_invoke_json(8,new TextEncoder().encode(JSON.stringify({body:signed_body})))).body.ok);
console.log("single-file page OK");
