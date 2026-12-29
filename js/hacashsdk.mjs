import { operations } from "./operations.mjs";

const encoder = new TextEncoder();

export class SdkError extends Error {
    constructor({ code, msg, detail }) {
        super(msg);
        this.name = "SdkError";
        this.code = code;
        this.detail = detail;
    }
}

function exactInteger(key, value) {
    if (typeof value === "bigint") return value.toString();
    if (typeof value === "number" && !Number.isFinite(value)) throw new RangeError("Non-finite number at " + key);
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
        throw new RangeError("Unsafe integer at " + key + ", pass a decimal string or bigint");
    }
    return value;
}

function createApi(backend, profile) {
    if (backend.sdk_host_version?.() !== 4 || backend.sdk_transport_version?.() !== 11 ||
        typeof backend.sdk_has_vm_view !== "function" || typeof backend.SdkProfile?.mainnet !== "function") {
        throw new Error("Expected WASM host v4 and transport 11");
    }
    let instance;
    if (profile === "mainnet") {
        instance = backend.SdkProfile.mainnet();
    } else {
        if (!profile || typeof profile !== "object") throw new TypeError("Expected a profile or mainnet");
        const { chain_id, params_version, protocol, address_versions, require_chain_id = false } = profile;
        for (const id of [chain_id, params_version]) {
            if (!Number.isInteger(id) || id < 0 || id > 0xffffffff)
                throw new RangeError("chain_id and params_version must be u32");
        }
        if (!(protocol instanceof Uint8Array)) throw new TypeError("Expected protocol.params bytes");
        if (typeof require_chain_id !== "boolean") throw new TypeError("require_chain_id must be a boolean");
        if (!Number.isInteger(address_versions) || address_versions < 1 || address_versions >= 2 ** 20)
            throw new RangeError("address_versions must be a nonzero 20-bit mask");
        const { signer_policy, vm_address_policy } = profile;
        const admitted = v => Number.isInteger(v) && v >= 0 && v < 20 && (address_versions & (1 << v));
        if (!admitted(signer_policy?.version) || typeof signer_policy.reserve_low32 !== "boolean")
            throw new RangeError("signer_policy requires an admitted version and reserve_low32");
        if (vm_address_policy !== null &&
            (!admitted(vm_address_policy?.contract) || !admitted(vm_address_policy?.script)))
            throw new RangeError("vm_address_policy requires admitted contract and script versions or null");
        const vm = vm_address_policy === null ? [] : [vm_address_policy.contract, vm_address_policy.script];
        instance = new backend.SdkProfile(chain_id, params_version, protocol, require_chain_id,
            address_versions, signer_policy.version, signer_policy.reserve_low32, new Uint8Array(vm));
    }
    function sdk_invoke_json(id, payload = {}) {
        if (!Number.isInteger(id) || id < 0 || id > 65535) throw new RangeError("Expected u16 operation id");
        const bytes = encoder.encode(JSON.stringify(payload ?? {}, exactInteger));
        return JSON.parse(instance.sdk_invoke_json(id, bytes));
    }
    const api = {
        sdk_invoke_json,
        sdk_host_version: () => backend.sdk_host_version(),
        sdk_has_vm_view: () => backend.sdk_has_vm_view(),
        sdk_transport_version: () => backend.sdk_transport_version(),
    };
    for (const [id, path] of operations) {
        const [group, name] = path.split(".");
        api[group] ??= {};
        api[group][name] = (payload) => {
            const result = sdk_invoke_json(id, payload);
            if (result.ok !== 1) throw new SdkError(result);
            return result.body;
        };
    }
    return api;
}

export async function create_hacash_sdk({ target = "auto", wasm, profile } = {}) {
    const node = target === "node" || (target === "auto" &&
        typeof process !== "undefined" && process.versions?.node != null);
    if (node) {
        const backend = await import(new URL("../nodejs/hacashsdk.js", import.meta.url).href);
        return createApi(backend.default ?? backend, profile);
    }
    const web = await import(new URL("../web/hacashsdk.js", import.meta.url).href);
    await web.default(wasm === undefined || wasm?.module_or_path !== undefined ? wasm : { module_or_path: wasm });
    return createApi(web, profile);
}

export { create_hacash_sdk as createHacashSdk };
export default create_hacash_sdk;
