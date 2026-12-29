//! Message signing requests (Hacash SDK, doc 14 §5, audit decision).
//! Frozen convention: the 32-byte digest is signed as-is (no domain prefix); the SDK only prepares and verifies.

use field::Address;

use crate::attach::{SignatureProof, SigningRequest};
use crate::error::{SdkError, SdkErrorCode};
use crate::schema::SCHEMA_SIGNING_REQUEST;

#[derive(Debug, Clone, PartialEq)]
pub struct MessagePrepareParams {
    pub digest: String,
    pub signer_address: String,
    pub origin: Option<String>,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MessageVerifyResult {
    pub ok: bool,
    pub address: Option<String>,
    pub error: Option<String>,
}

/// `message.prepare_signature`: build an authentication `SigningRequest` over
/// the given 32-byte digest; the digest convention is frozen (raw hash, no prefix).
pub use self::prepare_message_signature_with_profile as prepare_message_signature;
pub fn prepare_message_signature_with_profile(
    profile: &crate::CodecProfile,
    params: &MessagePrepareParams,
) -> Result<SigningRequest, SdkError> {
    let digest: [u8; 32] = crate::inspect::decode_hex_fixed(
        &params.digest,
        SdkErrorCode::ParseFailed,
        "message digest must be 32-byte hex",
    )
    .map_err(|mut error| {
        error.detail = Some(format!("{{\"actual\":{}}}", crate::json::q(&params.digest)));
        error
    })?;
    let signer = Address::from_readable(&params.signer_address, profile.context())
        .map_err(SdkError::from)?;
    let mut request = SigningRequest {
        schema: SCHEMA_SIGNING_REQUEST.to_owned(),
        id: String::new(),
        purpose: "authentication".to_owned(),
        algorithm: "secp256k1-rfc6979-sha256".to_owned(),
        signer_address: signer.to_readable(),
        digest: hex::encode(digest),
        body_hash: None,
        review_binding: None,
        policy_decision: None,
        origin: params.origin.clone(),
        expires_at: params.expires_at,
        request_binding: String::new(),
    };
    let binding = crate::attach::request_binding_of(&request);
    request.request_binding = binding.clone();
    request.id = binding;
    Ok(request)
}

/// `message.verify`: verify a proof over the digest and return the signer address; the request
/// must be self-consistent, unexpired, purpose "authentication", and the proof must bind to it.
pub use self::verify_message_signature_with_profile as verify_message_signature;
pub fn verify_message_signature_with_profile(
    profile: &crate::CodecProfile,
    request: &SigningRequest,
    proof: &SignatureProof,
) -> Result<MessageVerifyResult, SdkError> {
    if request.purpose != "authentication" {
        return Err(SdkError::new(
            SdkErrorCode::UnsupportedFeature,
            "message.verify requires an authentication request",
        ));
    }
    crate::attach::verify_request_integrity(request)?;
    let (sign, address) = crate::attach::parse_proof(proof, profile.address_policy())?;
    field::Decode::validate(&address, profile.context())?;
    let expected_binding = crate::attach::request_binding_of(request);
    if proof.request_binding != expected_binding || proof.request_id != request.id {
        return Err(SdkError::new(
            SdkErrorCode::ReviewBindingMismatch,
            "proof does not match the signing request",
        ));
    }
    let digest: [u8; 32] = crate::inspect::decode_hex_fixed(
        &request.digest,
        SdkErrorCode::ParseFailed,
        "request digest invalid",
    )?;
    if address.to_readable() != request.signer_address {
        return Err(SdkError::with_detail(
            SdkErrorCode::BadSignature,
            "public key does not match the request signer address",
            crate::json::obj(vec![crate::json::kv(
                "actual",
                crate::json::q(&address.to_readable()),
            )]),
        ));
    }
    let ok = sys::Account::verify_signature(&digest, &sign.publickey, &sign.signature);
    Ok(MessageVerifyResult {
        ok,
        address: if ok {
            Some(address.to_readable())
        } else {
            None
        },
        error: if ok {
            None
        } else {
            Some("signature verification failed".to_owned())
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_digest_preserves_hex_prefixes_and_error_detail() {
        let account = sys::Account::create_by("123456").unwrap();
        let mut params = MessagePrepareParams {
            digest: String::new(),
            signer_address: account.readable().to_owned(),
            origin: None,
            expires_at: None,
        };
        for prefix in ["", "0x", "0X"] {
            params.digest = format!("{prefix}{}", "Ab".repeat(32));
            let request =
                prepare_message_signature(&crate::CodecProfile::mainnet(), &params).unwrap();
            assert_eq!(request.digest, "ab".repeat(32));
        }
        params.digest = "0xz".to_owned();
        let error =
            prepare_message_signature(&crate::CodecProfile::mainnet(), &params).unwrap_err();
        assert_eq!(error.code, "parse_failed");
        assert_eq!(error.message, "message digest must be 32-byte hex");
        assert_eq!(error.detail.as_deref(), Some(r#"{"actual":"0xz"}"#));
    }

    #[test]
    fn prepares_and_verifies_message_signature() {
        let account = sys::Account::create_by("123456").unwrap();
        let digest = hex::encode(sys::calculate_hash(b"challenge"));
        let request = prepare_message_signature(
            &crate::CodecProfile::mainnet(),
            &MessagePrepareParams {
                digest: digest.clone(),
                signer_address: account.readable().to_owned(),
                origin: None,
                expires_at: None,
            },
        )
        .unwrap();
        let signature: [u8; 64] = account.do_sign(&sys::calculate_hash(b"challenge"));
        let proof = SignatureProof {
            schema: crate::schema::SCHEMA_SIGNATURE_PROOF.to_owned(),
            request_id: request.id.clone(),
            request_binding: request.request_binding.clone(),
            public_key: hex::encode(account.public_key().serialize_compressed()),
            signature: hex::encode(signature),
            algorithm: "secp256k1-rfc6979-sha256".to_owned(),
        };
        let result =
            verify_message_signature(&crate::CodecProfile::mainnet(), &request, &proof).unwrap();
        assert!(result.ok);
        assert_eq!(result.address.unwrap(), account.readable());
        let _ = digest;
    }

    #[test]
    fn rejects_tampered_proof_binding() {
        let account = sys::Account::create_by("123456").unwrap();
        let request = prepare_message_signature(
            &crate::CodecProfile::mainnet(),
            &MessagePrepareParams {
                digest: hex::encode(sys::calculate_hash(b"challenge")),
                signer_address: account.readable().to_owned(),
                origin: None,
                expires_at: None,
            },
        )
        .unwrap();
        let proof = SignatureProof {
            schema: crate::schema::SCHEMA_SIGNATURE_PROOF.to_owned(),
            request_id: request.id.clone(),
            request_binding: "tampered".to_owned(),
            public_key: hex::encode(account.public_key().serialize_compressed()),
            signature: "00".repeat(64),
            algorithm: "secp256k1-rfc6979-sha256".to_owned(),
        };
        let error = verify_message_signature(&crate::CodecProfile::mainnet(), &request, &proof)
            .unwrap_err();
        assert_eq!(error.code, "review_binding_mismatch");
    }

    #[test]
    fn rejects_wrong_proof_schema_and_algorithm() {
        let account = sys::Account::create_by("123456").unwrap();
        let request = prepare_message_signature(
            &crate::CodecProfile::mainnet(),
            &MessagePrepareParams {
                digest: hex::encode(sys::calculate_hash(b"challenge")),
                signer_address: account.readable().to_owned(),
                origin: None,
                expires_at: None,
            },
        )
        .unwrap();
        let signature: [u8; 64] = account.do_sign(&sys::calculate_hash(b"challenge"));
        let proof = SignatureProof {
            schema: "hacash.sdk/wrong@1".to_owned(),
            request_id: request.id.clone(),
            request_binding: request.request_binding.clone(),
            public_key: hex::encode(account.public_key().serialize_compressed()),
            signature: hex::encode(signature),
            algorithm: "not-a-real-algorithm".to_owned(),
        };
        let error = verify_message_signature(&crate::CodecProfile::mainnet(), &request, &proof)
            .unwrap_err();
        assert_eq!(error.code, "unsupported_schema");

        let mut fixed = proof;
        fixed.schema = crate::schema::SCHEMA_SIGNATURE_PROOF.to_owned();
        let error = verify_message_signature(&crate::CodecProfile::mainnet(), &request, &fixed)
            .unwrap_err();
        assert_eq!(error.code, "unsupported_feature");
    }

    #[test]
    fn rejects_expired_request() {
        let account = sys::Account::create_by("123456").unwrap();
        let request = prepare_message_signature(
            &crate::CodecProfile::mainnet(),
            &MessagePrepareParams {
                digest: hex::encode(sys::calculate_hash(b"challenge")),
                signer_address: account.readable().to_owned(),
                origin: None,
                expires_at: Some(1), // long past
            },
        )
        .unwrap();
        let signature: [u8; 64] = account.do_sign(&sys::calculate_hash(b"challenge"));
        let proof = SignatureProof {
            schema: crate::schema::SCHEMA_SIGNATURE_PROOF.to_owned(),
            request_id: request.id.clone(),
            request_binding: request.request_binding.clone(),
            public_key: hex::encode(account.public_key().serialize_compressed()),
            signature: hex::encode(signature),
            algorithm: "secp256k1-rfc6979-sha256".to_owned(),
        };
        let error = verify_message_signature(&crate::CodecProfile::mainnet(), &request, &proof)
            .unwrap_err();
        assert_eq!(error.code, "request_expired");
    }
}
