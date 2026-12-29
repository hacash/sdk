#![forbid(unsafe_code)]

//! Compatibility surface for existing SDK and wallet consumers.

pub use chain_policy::{Address, AddressPolicy, ChainPolicy, DecodeContext, Signer, SignerPolicy};
pub mod account;
pub mod offline;
pub mod wallet;
pub use account::{
    address_from_public_key, verify_digest_signature, verify_sign, Keypair, SignatureDomain,
    SIGN_DOMAIN_TX,
};

#[cfg(feature = "mainnet")]
pub use mainnet_tx::*;
#[cfg(feature = "mainnet")]
pub use mainnet_tx::{
    check_user_transaction as check_sdk_transaction, check_user_tx_type as check_sdk_tx_type,
    decode_user_transaction as decode_sdk_transaction, is_user_tx_type as is_sdk_tx_type,
    UserAction as SdkAction, UserBinding as SdkBinding, UserTransaction as SdkTransaction,
};

#[cfg(feature = "mainnet")]
pub mod bindings {
    pub use mainnet_tx::bindings::*;
    pub use mainnet_tx::UserBinding as SdkBinding;
}

#[cfg(feature = "mainnet")]
pub mod policy {
    pub use mainnet_tx::policy::*;
    pub use mainnet_tx::policy::{
        check_user_transaction as check_sdk_transaction, check_user_tx_type as check_sdk_tx_type,
        is_user_tx_type as is_sdk_tx_type,
        standard_tx_is_user_supported as standard_tx_is_sdk_supported,
    };
}

#[cfg(test)]
pub(crate) fn test_address_policy() -> chain_policy::ChainPolicy {
    chain_policy::ChainPolicy::from_bits(35, chain_policy::Signer::ReservedLow32(0)).unwrap()
}
