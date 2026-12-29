//! Offline wire codec for a chain's statically composed SDK action enum.
//! This layer checks encoding and the supplied address policy only. Transaction
//! admission, review, and signing policy belong to the chain.

use base::{
    types::{StandardTx, TX_TYPE_1, TX_TYPE_2, TX_TYPE_3},
    ActionDescribe,
};
use chain_policy::ChainPolicy;
use field::Json;
use std::marker::PhantomData;
use sys::{errf, Ret};

/// Bind one action set and one trusted address policy for all inputs.
pub struct OfflineCodec<A> {
    policy: chain_policy::ChainPolicy,
    action: PhantomData<A>,
}

impl<A: ActionDescribe> OfflineCodec<A> {
    pub fn new(policy: ChainPolicy) -> Self {
        Self {
            policy,
            action: PhantomData,
        }
    }

    pub fn action_from_json(&self, json: &str) -> Ret<A> {
        A::from_json(json, 0, self.policy.context())
    }

    pub fn action_json(&self, action: &A) -> String {
        let mut json = Json::new();
        action.to_json(&mut json);
        json.into_string()
    }

    pub fn decode_action(&self, bytes: &[u8]) -> Ret<A> {
        field::decode_exact(bytes, self.policy.context(), |_, _| {
            errf!("trailing bytes after action")
        })
    }

    /// Standard wire types 1–3. Historical readability does not confer signability.
    pub fn decode_standard(&self, bytes: &[u8]) -> Ret<StandardTx<A>> {
        // StandardTx decodes the body layout. Its envelope normally checks the tag.
        if !matches!(
            bytes.first().copied(),
            Some(TX_TYPE_1 | TX_TYPE_2 | TX_TYPE_3)
        ) {
            return Err(errf!("expected a standard transaction"));
        }
        field::decode_exact(bytes, self.policy.context(), |_, _| {
            errf!("trailing bytes after transaction")
        })
    }
}
