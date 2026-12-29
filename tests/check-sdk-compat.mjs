// 在 Node.js 中校验兼容版 JS/WASM。只读取本地文件，不连接节点，不需要密钥。
// node check-sdk-compat.mjs /path/to/dist/js/hacashsdk.mjs
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const filename = process.argv[2];
if (!filename) {
  console.error("用法  node check-sdk-compat.mjs /path/to/dist/js/hacashsdk.mjs");
  process.exit(2);
}
const vectors = JSON.parse(await readFile(new URL("./sdk-compat-vectors.json", import.meta.url), "utf8"));
const moduleApi = await import(pathToFileURL(resolve(filename)).href);
const create = moduleApi.create_hacash_sdk ?? moduleApi.default;
const sdk = await create({ profile: "mainnet", target: "node" });
function invoke(id, payload) {
  const result = sdk.sdk_invoke_json(id, payload);
  if (result.ok !== 1) throw Error(`op ${id} [${result.code}] ${result.msg}`);
  return result.body;
}

let failed = 0;
let checked = 0;
function check(label, fn) {
  checked++;
  try {
    fn();
  } catch (error) {
    failed++;
    console.error(`[FAIL] ${label}\n${error.message}`);
  }
}
check("transport and transaction ABI", () => {
  assert.equal(sdk.sdk_transport_version(), vectors.source.transport);
  const { package_version, abi } = invoke(1, {});
  console.log(`SDK ${package_version} / ABI ${abi.major}.${abi.minor}`);
  assert.deepEqual(abi, {major: "3", minor: "0"});
});
for (const { name, spec, expected } of vectors.build_vectors) {
  check(name, () => {
    const built = invoke(2, { spec });
    assert.deepEqual(built, expected.built, "tx.build");
    const { body } = built;
    const decoded = invoke(10, { body });
    assert.equal(decoded.id, built.id, "tx.decode id");
    assert.equal(decoded.hash, built.hash, "tx.decode hash");
    assert.equal(decoded.actions[0].name, expected.action_name, "tx.decode action name");
    const report = invoke(9, { body });
    assert.deepEqual(report.required, expected.required, "tx.signature_report order");
    for (const { signer_address, digest } of expected.digests) {
      const request = invoke(5, { body, signer_address });
      assert.equal(request.digest, digest, `signer ${signer_address}`);
    }
  });
}
for (const [index, { id, payload, expected }] of vectors.negative_vectors.entries()) {
  check(`legacy error ${index + 1} (op ${id})`, () => {
    const { ok, code } = sdk.sdk_invoke_json(id, payload);
    assert.deepEqual({ ok, code }, expected);
  });
}
console.log(`${checked - failed}/${checked} checks passed`);
if (failed) process.exitCode = 1;
