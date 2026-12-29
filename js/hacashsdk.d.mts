export type Integer = number | bigint | string;
export type Hex = string;
export interface Options {
    target?: "auto" | "web" | "node";
    wasm?: unknown;
    profile: "mainnet" | { address_versions: number; signer_policy: { version: number; reserve_low32: boolean }; vm_address_policy: { contract: number; script: number } | null; chain_id: number; params_version: number; protocol: Uint8Array; require_chain_id?: boolean };
}
export class SdkError extends Error { code: number; detail: string }
export type Envelope<T> = {ok: 1; body: T} | {ok: 0; code: number; msg: string; detail: string};
export interface Action { kind: number | string; [field: string]: unknown }
export interface TransactionSpec {
    tx_type: 2 | 3 | "2" | "3"; main: string; fee: string; actions: Action[];
    timestamp?: Integer; gas_max?: Integer; addrlist?: string | string[]; schema?: string;
}
export interface BuiltTransaction {
    schema: string; body: Hex; tx_type: string; main: string; fee: string; timestamp: string;
    id: Hex; hash: Hex; unsigned_body_hash: Hex;
}
export interface Describe { description?: boolean; json?: boolean; code?: boolean }
export type TexAmount =
    | { unit: "zhu" | "sat" | "hacd"; amount: string }
    | { unit: "asset"; serial: string; amount: string };
export interface TexCellDesc {
    diamond_names: string; asset_serials: string[]; times?: string;
    totals?: { paid: TexAmount[]; received: TexAmount[] };
}
export type AddressRef = { field: string; address?: string } & (
    | { kind: "pointer"; index: string }
    | { kind: "address" | "implicit_main" }
);
export interface FeeReplacement {
    schema: string; body: Hex; previous_fee: string; new_fee: string;
    id: Hex; hash: Hex; unsigned_body_hash: Hex;
    preserved_signers: string[]; invalidated_signers: string[];
    required_signers: string[]; missing_signers: string[];
}
export interface ActionDesc {
    references?: AddressRef[]; deployed_address?: string;
    schema: string;
    index: string; kind: string; path: string; name?: string; raw: Hex; scope: string;
    json?: string; description?: string; protocol_valid: boolean; auditability: string;
    audit_notes: string[]; blob: boolean; children?: ActionDesc[];
    transfer?: {from?: string; to?: string; payload: Record<string,unknown>};
    code?: Record<string,unknown>; tex?: TexCellDesc;
}
export interface TransactionJson {
    schema: string; tx_type: string; main: string; timestamp: string; fee: string;
    gas_max?: string; addrlist?: string | string[]; id: Hex; hash: Hex;
    unsigned_body_hash: Hex; actions: ActionDesc[]; signatures: Signature[];
}
export interface InspectContext { current_height: Integer; expected_chain_id: Integer; consensus_flags?: Integer }
interface Body { body: Hex }
interface Inspect extends Body { signer_address?: string; describe?: Describe }
interface SignerFacts {
    present_signers: string[]; valid_signers: string[]; missing_signers: string[];
    invalid_signers: string[]; signature_errors: string[];
}
export interface Review extends SignerFacts {
    schema: string; codec_profile_hash: Hex; review_binding: Hex; unsigned_body_hash: Hex;
    tx_type: string; main: string; fee: string; timestamp: string; id: Hex; hash: Hex;
    signer_address?: string; inspect_context?: InspectContext; actions: ActionDesc[];
    expired_height?: boolean; wrong_chain?: boolean; protocol_valid: boolean;
    valid_height_range?: {start:string; end:string};
    height_status: "conflict" | "unrestricted" | "unchecked" | "valid" | "not_yet_valid" | "expired";
    chain_status: "conflict" | "unrestricted" | "unchecked" | "matched" | "mismatch";
    findings: string[];
    signability: string; auditability: string; requires_user_confirmation: boolean;
    limits_violations: string[]; topology_violations: string[]; guard_violations: string[];
    schedule_violations: string[]; required_signers: string[]; address_table: string[];
    chain_ids_allowed?: string[]; asset_serials: string[]; gas_max?: string; gas_budget?: string;
    gas_max_charge?: string; fee_purity_floor?: string; billing_size?: string; fee_purity_ok?: boolean;
}
export interface Policy {
    deny_kinds?: Integer[]; deny_blob?: boolean; max_diamond_names?: Integer;
    max_repeat_times?: Integer; confirm_auditability?: string[]; schema?: string;
}
export interface PolicyDecision {
    policy_id: string; policy_hash: Hex; policy_binding: Hex; review_binding: Hex;
    decision: "allow" | "confirm" | "deny"; findings: string[];
}
export interface SigningRequest {
    schema: string; id: string; purpose: string; algorithm: string; signer_address: string; digest: Hex;
    request_binding: Hex; body_hash?: Hex; review_binding?: Hex; origin?: string;
    expires_at?: string; policy_decision?: PolicyDecision;
}
export interface Signature { public_key: Hex; signature: Hex }
export interface SignatureProof extends Signature {
    schema: string; request_id: string; request_binding: Hex; algorithm: string;
}
interface Proof { request: SigningRequest; proof: SignatureProof }
interface Signer { signer_address: string; origin?: string; expires_at?: Integer }
export interface AttachResult extends Body, SignerFacts { complete: boolean }
export interface SignatureReport { required: string[]; present: string[]; valid: string[]; missing: string[]; invalid: string[] }
export interface FeeEstimate {
    height: string; tx_type: string; fee_purity_unit: string; fee_purity_floor: string;
    billing_size: string; minimum_fee: string | null; fee: string; fee_purity: string; fee_enough: boolean;
}
export interface Params {
    chain_id: string; params_version: string; max_tx_size: string; tx_actions_max: string;
    max_type3_signers: string; registered_tx_types: string[]; fee_purity_unit: string;
    fee_purity_floor: string; fee_purity_reductions: string[]; ast_tree_depth_max: string; diamond_form_flag: string;
}
interface Check { ok: boolean; address?: string; error?: string }
export interface TexAuthorization { schema: string; address: string; cells: Array<{cellid: Integer; [k:string]: unknown}> }
interface Authorization { authorization: TexAuthorization }
export interface TexInspection extends Authorization {
    condition_status?: { minimum?: string; maximum?: string;
        height: Exclude<Review["height_status"],"unchecked">;
        chain: "matched" | "mismatch" | "unrestricted" };
    address: string; payments: unknown[]; receipts: unknown[]; repeatable: boolean; execution_guaranteed: false;
    chain_id_condition: Array<{operator:string; value:string}>; height_conditions: Array<{operator:string; value:string}>;
}
interface Code { codes_hash: Hex; codes_len: string; code_type: string; code_type_name: string }
export interface HacashSdk {
    sdk_host_version(): number;
    sdk_has_vm_view(): boolean;
    sdk_transport_version(): number;
    sdk_invoke_json<T = unknown>(operationId: number, payload?: object): Envelope<T>;
    system: {
        sdk_version(): {package_version: string; abi: {major: string; minor: string}};
        params(): Params;
    };
    tx: {
        build(p: {spec: TransactionSpec}): BuiltTransaction;
        inspect_report(p: Inspect): Review;
        inspect(p: Inspect & {context: InspectContext}): Review;
        prepare_signature(p: Body & {signer_address: string; "options.review"?: Review; "options.policy"?: Policy;
            "options.origin"?: string; "options.expires_at"?: Integer}): SigningRequest;
        attach_signature(p: Body & Proof & {review: Review}): AttachResult;
        attach_signature_unbound(p: Body & {proof: SignatureProof}): AttachResult;
        verify(p: Body): {ok: boolean; errors: string[]};
        signature_report(p: Body): SignatureReport;
        decode(p: Body & {describe?: Describe}): TransactionJson;
        encode(p: {transaction: TransactionJson; review?: Review}): BuiltTransaction;
        replace_fee(p: Body & {fee: string}): FeeReplacement;
        estimate_fee(p: Body & {height?: Integer}): FeeEstimate;
    };
    account: {
        verify_address(p: {address: string}): Check;
        address_from_public_key(p: {public_key: Hex}): {address: string; version: string};
        verify_signature(p: Signature & {digest: Hex}): Check;
    };
    amount: { parse(p: {value: string}): {value: string; unit: string; is_negative: boolean};
              format(p: {value: string; unit: Integer}): {value: string} };
    message: { prepare_signature(p: {params: Signer & {digest: Hex}}): SigningRequest; verify(p: Proof): Check };
    policy: { evaluate(p: {review: Review; policy?: Policy}): PolicyDecision };
    diamond: { lookup(p: {name: string} | {serial: string}): {valid: boolean; name?: string; serial?: string; error?: string} };
    action: { describe(p: {action: Hex; describe?: Describe}): ActionDesc };
    vm: {
        decode_call(p: {action: Hex}): Code & {kind: string; marks_valid: boolean; codes_preview: Hex};
        code(p: {codes: Hex; code_type: string; format?: string; sourcemap?: object; limit?: Integer; offset?: Integer}):
            Code & {text: string; format: string; truncated: boolean; next_offset?: string | null; warnings: string[]};
    };
    tex: {
        build(p: Authorization): Authorization & {digest: Hex; inspection: TexInspection; repeatable: boolean; execution_guaranteed: false};
        inspect(p: Authorization & {context?:InspectContext}): TexInspection;
        prepare_signature(p: Authorization & Signer): SigningRequest;
        attach_signature(p: Authorization & Proof): Authorization & {digest: Hex; action: Hex};
        verify(p: {action: Hex}): Authorization & {ok: boolean; address: string; digest: Hex};
        repeat(p: {action: Hex; times: Integer}): {times: number; action: Hex};
    };
}
export function create_hacash_sdk(options: Options): Promise<HacashSdk>;
export { create_hacash_sdk as createHacashSdk };
export default create_hacash_sdk;
