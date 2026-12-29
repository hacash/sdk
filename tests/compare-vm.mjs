// Optional comparison against another Next SDK distribution of the same ABI.
// node tests/compare-vm.mjs /path/to/previous/dist [./dist]
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const roots = [process.argv[2], process.argv[3] || "dist"].map(p => resolve(p));
assert.notEqual(roots[0], roots[1], "Provide independent SDK distributions");
const sdks = await Promise.all(roots.map(async root => {
    const module = await import(pathToFileURL(root + "/js/hacashsdk.mjs"));
    return [
        await module.default({profile: "mainnet", target: "node"}),
        await module.default({profile: "mainnet", target: "web", wasm: readFileSync(root + "/web/hacashsdk_bg.wasm")}),
    ];
}));
let total = 0, successes = 0;
function compare(codes, format, code_type = "0", extra = {}) {
    const request = {codes, format, code_type, ...extra};
    const [before, after] = sdks.map(pair => pair.map(sdk => sdk.sdk_invoke_json(25, request)));
    assert.deepEqual(after, before, JSON.stringify(request));
    assert.deepEqual(after[0], after[1], JSON.stringify(request));
    total++;
    if (after[0].ok === 1) successes++;
}

for (let byte = 0; byte < 256; byte++) {
    const hex = byte.toString(16).padStart(2, "0");
    for (const format of ["assembly", "raw"]) {
        compare(hex, format);
        compare(hex + "00".repeat(12), format);
        // NTENV, NTCTL and NTFUNC families.
        for (const prefix of ["08", "09", "0a"]) compare(prefix + hex, format);
    }
}
for (const format of ["fitsh", "fitsh_review", "raw", "assembly", "tree"]) {
    for (const opts of [{}, {offset: 1, limit: 10}, {sourcemap: {slots: ["result"]}}, {sourcemap: []}]) {
        compare("7f017c0025eeb08026", format, "1", opts);
    }
}
assert(successes > 0 && successes < total);
for (const target of ["nodejs", "web"]) {
    const modules = roots.map(p => new WebAssembly.Module(readFileSync(p + "/" + target + "/hacashsdk_bg.wasm")));
    for (const key of ["imports", "exports"]) {
        const [before, after] = modules.map(m => WebAssembly.Module[key](m));
        assert.deepEqual(after, before, target + " " + key);
    }
}
console.log(total, "identical VM results per target,", successes, "successes,", total - successes, "errors. WASM imports and exports OK");
