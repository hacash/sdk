//! The mainnet preset retains its historical JSON vocabulary and construction
//! checks. Derived releases use sdk-core directly with their own action enum.
use base::{
    ActionConf,
    types::{StandardTx, TxProtocol},
};
use field::Address;
pub use sdk_core::export_wallet;
pub use sdk_core::wallet::{Draft, Wallet, WalletProfile};
use sdk_core::{SdkAction, SdkTransaction};
use sys::{Ret, errf};

impl WalletProfile for crate::CodecProfile {
    type Action = SdkAction;
    fn policy(&self) -> &chain_policy::ChainPolicy {
        self.address_policy()
    }
    fn revision(&self) -> &str {
        &self.profile_hash
    }
    fn chain_id(&self) -> u32 {
        self.chain_id
    }

    fn parse_action(&self, json: &str) -> Ret<SdkAction> {
        crate::selection::decode_json_with_profile(self, json)
    }

    fn encode(&self, draft: Draft<SdkAction>) -> Ret<Vec<u8>> {
        let spec = sdk_core::TxSpec::new(
            draft.ty,
            draft.main,
            draft.fee,
            draft.timestamp,
            draft.gas_max,
            draft.actions,
        );
        crate::codec::build(spec, draft.addresses, Vec::new(), self.context())
    }

    fn explain(&self, action: &SdkAction) -> Option<String> {
        crate::selection::action_schema(action.kind()).map(|s| s.name.to_owned())
    }

    // Compact wallet approvals are intentionally limited to fully described
    // actions. The existing detailed inspect/policy workflow handles richer
    // audit classes and preserves the original transport contract.
    fn authorize(&self, tx: &StandardTx<SdkAction>, _: &Address) -> Ret<()> {
        if self.require_chain_id
            && !tx
                .actions()
                .iter()
                .any(|a| a.chain_id_guard(self.chain_id).is_some())
        {
            return Err(errf!("required chain guard missing"));
        }
        let mut actions: Vec<_> = tx.actions().iter().collect();
        while let Some(a) = actions.pop() {
            if let Some(children) = a.nested() {
                actions.extend(children.flatten());
            }
            if !self.registered_kinds.contains(&a.kind())
                || !matches!(
                    crate::selection::action_schema(a.kind()).map(|s| s.audit_class),
                    Some(field::AuditClass::Full)
                )
            {
                return Err(errf!("action {} requires detailed review", a.kind()));
            }
        }
        sdk_core::check_sdk_transaction(&SdkTransaction::Standard(tx.clone()), self.context())
    }
}
