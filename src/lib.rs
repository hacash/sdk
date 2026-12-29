//! Hacash SDK (doc 14). Raw WASM transport `sdk_invoke_json`/`sdk_transport_version`; the
//! boundary is JSON strings via the hand-written engine (serde_json test-oracle only). Private keys never cross the boundary.

#![cfg_attr(all(target_arch = "wasm32", not(test)), no_main)]

use sdk_core::codec;
mod description;
mod guard;
mod json;
mod jsonparse;
mod selection;
mod spec_codec;

pub mod account;
pub mod amount;
pub mod attach;
pub mod audit;
pub mod build;
pub mod diamond;
pub mod error;
pub mod fee;
pub mod inspect;
pub mod message;
pub mod policy;
pub mod profile;
pub mod schema;
pub mod service;
pub mod tex;
pub mod vm;
pub mod wallet;

pub use account::{address_from_public_key, verify_address, verify_signature};
pub use amount::{format, parse};
pub use attach::{
    SignatureProof, SigningRequest, attach_signature, prepare_signature, signature_report,
    verify_signatures,
};
pub use audit::{ActionCodeDesc, ActionDesc, DescribeOptions, TransferDesc, describe_single};
pub use build::{ActionSpec, TransactionSpec, build_transaction, build_transaction_with_profile};
pub use chain_policy::{Address, AddressPolicy, ChainPolicy, DecodeContext, Signer, SignerPolicy};
pub use diamond::lookup;
pub use error::{SdkError, SdkErrorCode};
pub use fee::{FeeReplacement, estimate_fee, replace_fee};
pub use hvm_address::{VmAddressPolicy, VmPolicy, VmPolicyExt};
pub use inspect::{InspectContext, Review, inspect, inspect_report};
pub use policy::{Policy, PolicyDecision, evaluate_policy};
pub use profile::{CodecProfile, SDK_VERSION};
pub use spec_codec::{decode_transaction_spec_json, decode_transaction_spec_json_with_profile};
pub use vm::{code, decode_call};

/// Current UNIX time in seconds (`sys::curtimes` natively; `Date.now` on wasm32, where
/// `SystemTime::now()` is unavailable). Fallback for raw `sdk_invoke` callers and expiry checks.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = Date)]
    fn now() -> f64;
}

pub(crate) fn now_secs() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        (now() / 1000.0) as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

pub use sdk_core as core;

pub use protocol::ProtocolParams;
/// Decode an action using transport-11 names and Next protocol wire types.
pub use selection::{
    decode_json as action_from_json, decode_json_with_profile as action_from_json_with_profile,
};
