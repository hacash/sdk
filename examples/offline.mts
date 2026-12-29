import create, { type Signature, type SigningRequest, type TransactionSpec, type Review } from "@hacash/sdk";

const sdk = await create({ profile: "mainnet" });

// The host displays the transaction and asks its signer to sign request.digest.
export async function signSingle(
    spec: TransactionSpec, height: bigint, signer_address: string,
    approveAndSign: (review: Review, request: SigningRequest) => Promise<Signature>
) {
    const { body } = sdk.tx.build({ spec });
    const context = { expected_chain_id: sdk.system.params().chain_id, current_height: height };
    const review = sdk.tx.inspect({ body, signer_address, context });
    if (!review.protocol_valid || review.wrong_chain || review.expired_height ||
        !review.required_signers.includes(signer_address) || review.required_signers.length !== 1 ||
        !sdk.tx.estimate_fee({ body, height }).fee_enough) {
        throw new Error("Review or fee check failed");
    }
    const request = sdk.tx.prepare_signature({
        body, signer_address, "options.review": review, "options.policy": { deny_blob: true }
    });
    if (request.policy_decision?.decision === "deny") throw new Error("Denied by wallet");
    const signature = await approveAndSign(review, request);
    const proof = {
        ...signature, schema: "hacash.sdk/signature-proof@1", algorithm: request.algorithm,
        request_id: request.id, request_binding: request.request_binding
    };
    const signed = sdk.tx.attach_signature({ body, review, request, proof });
    if (!signed.complete || !sdk.tx.verify({body: signed.body}).ok ||
        !sdk.tx.estimate_fee({ body: signed.body, height }).fee_enough) {
        throw new Error("Signed transaction failed verification or fee check");
    }
    return signed.body;
}
