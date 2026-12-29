//! Static wallet assembly. Only the chain defines which actions it can
//! explain and which transactions it will let an external signer authorize.
use crate::{offline::OfflineCodec, ChainPolicy};
use base::{
    types::{sign_address, sign_hash_for, StandardTx, Transaction, TxBuilder, TxProtocol, TxSign},
    ActionConf, ActionDescribe,
};
use field::{json_escape, AddrOrList, Address, Amount, Encode, Hash, Sign};
use sys::{errf, Ret, ToHex};

pub struct Draft<A> {
    pub ty: u8,
    pub main: Address,
    pub fee: Amount,
    pub timestamp: u64,
    pub gas_max: u8,
    pub addresses: Option<AddrOrList>,
    pub actions: Vec<A>,
}

/// The profile is compiled into the wallet, never supplied by a transaction.
/// Return a new revision for each change to the action registry or permissions.
pub trait WalletProfile {
    type Action: ActionDescribe;
    fn revision(&self) -> &str;
    fn chain_id(&self) -> u32;
    fn policy(&self) -> &ChainPolicy;

    fn parse_action(&self, json: &str) -> Ret<Self::Action> {
        Self::Action::from_json(json, 0, self.policy().context())
    }

    /// A missing explanation is always a signing denial, even for a valid action.
    fn explain(&self, _action: &Self::Action) -> Option<String> {
        None
    }

    /// This policy receives the complete, freshly decoded transaction, including
    /// other actions, fee and address list. A description alone grants nothing.
    fn authorize(&self, _tx: &StandardTx<Self::Action>, _signer: &Address) -> Ret<()> {
        Err(errf!("no authorization policy for this wallet"))
    }

    fn encode(&self, draft: Draft<Self::Action>) -> Ret<Vec<u8>> {
        if !matches!(draft.ty, 2 | 3) || draft.timestamp >= 1 << 40 {
            return Err(errf!("invalid wallet transaction type or timestamp"));
        }
        let mut builder = TxBuilder::<Self::Action, protocol::DefaultPreludeTx>::standard_by(
            draft.ty,
            draft.main,
            draft.fee,
            draft.timestamp,
        )?;
        if let Some(addresses) = draft.addresses {
            if addresses.to_list().first() != Some(&draft.main) {
                return Err(errf!("main must equal addrlist primary address"));
            }
            builder.set_addrlist(addresses)?;
        }
        builder.set_gas_max(draft.gas_max)?;
        for action in draft.actions {
            builder.push_action(action)?;
        }
        Ok(builder.build().encode())
    }
}

pub struct Wallet<'a, P: WalletProfile>(pub &'a P);

impl<P: WalletProfile> Wallet<'_, P> {
    fn codec(&self) -> OfflineCodec<P::Action> {
        OfflineCodec::new(self.0.policy().clone())
    }

    pub fn decode(&self, body: &[u8]) -> Ret<StandardTx<P::Action>> {
        self.codec().decode_standard(body)
    }

    pub fn build(&self, draft: Draft<P::Action>) -> Ret<Vec<u8>> {
        let body = self.0.encode(draft)?;
        let tx = self.decode(&body)?;
        if tx.encode() != body {
            return Err(errf!("wallet transaction did not round-trip"));
        }
        tx.req_sign(self.0.policy())?;
        Ok(body)
    }

    pub fn build_json(
        &self,
        ty: u8,
        main: &str,
        fee: &str,
        timestamp: u64,
        gas: u8,
        actions: &[String],
    ) -> Ret<Vec<u8>> {
        self.build(Draft {
            ty,
            main: Address::from_readable(main, self.0.policy().context())?,
            fee: Amount::from(fee)?,
            timestamp,
            gas_max: gas,
            addresses: None,
            actions: actions
                .iter()
                .map(|json| self.0.parse_action(json))
                .collect::<Ret<_>>()?,
        })
    }

    fn check(&self, tx: &StandardTx<P::Action>, signer: &Address) -> Ret<()> {
        if self.0.revision().trim().is_empty()
            || !matches!(tx.ty(), 2 | 3)
            || tx.actions().is_empty()
            || !self.0.policy().is_signer(signer)
            || !tx.req_sign(self.0.policy())?.contains(signer)
        {
            return Err(errf!("invalid wallet revision, transaction or signer"));
        }
        let mut actions: Vec<_> = tx.actions().iter().rev().collect();
        while let Some(action) = actions.pop() {
            if let Some(children) = action.nested() {
                actions.extend(children.flatten().into_iter().rev());
            }
            if action.scope() == base::ActScope::CALL_ONLY
                || action.min_tx_type() > tx.ty()
                || self
                    .0
                    .explain(action)
                    .is_none_or(|text| text.trim().is_empty())
            {
                return Err(errf!(
                    "missing or inapplicable wallet explanation for action {}",
                    action.kind()
                ));
            }
            if let Some(result) = action.chain_id_guard(self.0.chain_id()) {
                result?;
            }
        }
        self.0.authorize(tx, signer)
    }

    fn describe(&self, action: &P::Action) -> String {
        let text = self
            .0
            .explain(action)
            .map_or_else(|| "null".to_owned(), |s| json_escape(&s));
        let children = action
            .nested()
            .map(|children| {
                children
                    .branches
                    .into_iter()
                    .map(|branch| {
                        let rows = branch
                            .into_iter()
                            .map(|a| self.describe(a))
                            .collect::<Vec<_>>();
                        format!("[{}]", rows.join(","))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        format!(
            r#"{{"kind":{},"meaning":{},"fields":{},"branches":[{}]}}"#,
            action.kind(),
            text,
            self.codec().action_json(action),
            children
        )
    }

    /// The complete canonical report is the approval input. It binds the signer
    /// and the exact bytes, even for transaction types whose signing digest omits fees.
    pub fn review(&self, body: &[u8], signer: &Address) -> Ret<String> {
        let tx = self.decode(body)?;
        let rows = tx
            .actions()
            .iter()
            .map(|a| self.describe(a))
            .collect::<Vec<_>>();
        let addresses = tx
            .address_slice()
            .iter()
            .map(|a| json_escape(&a.to_readable()))
            .collect::<Vec<_>>();
        let denial = self
            .check(&tx, signer)
            .err()
            .map_or_else(|| "null".to_owned(), |e| json_escape(&e.to_string()));
        Ok(format!(
            r#"{{"chain":{},"revision":{},"signer":"{}","type":{},"timestamp":{},"addresses":[{}],"fee":"{}","gas":{},"actions":[{}],"denial":{},"body":"{}"}}"#,
            self.0.chain_id(),
            json_escape(self.0.revision()),
            signer.to_readable(),
            tx.ty(),
            tx.timestamp().value(),
            addresses.join(","),
            tx.fee().to_fin_string(),
            tx.gas_max_byte().unwrap_or(0),
            rows.join(","),
            denial,
            body.to_hex()
        ))
    }

    pub fn prepare(&self, body: &[u8], signer: &Address, approved: &str) -> Ret<Hash> {
        let tx = self.decode(body)?;
        self.check(&tx, signer)?;
        if self.review(body, signer)? != approved {
            return Err(errf!(
                "approval does not match this wallet, signer or transaction"
            ));
        }
        Ok(sign_hash_for(&tx, signer))
    }

    /// Attach only a verified response from the approved signer. No private key
    /// crosses this API. Repeat review for each additional signature.
    pub fn attach(&self, body: &[u8], approved: &str, proof: Sign) -> Ret<Vec<u8>> {
        let policy = self.0.policy();
        let signer = sign_address(&proof, policy)?;
        self.prepare(body, &signer, approved)?;
        let tx = self.decode(body)?;
        let mut builder =
            TxBuilder::<_, protocol::DefaultPreludeTx>::from_transaction(Transaction::Standard(tx));
        builder.push_sign_checked(proof, policy)?;
        Ok(builder.build().encode())
    }

    pub fn verify(&self, body: &[u8]) -> Ret<()> {
        self.decode(body)?.verify_signature(self.0.policy())
    }

    pub fn address(&self, text: &str) -> Ret<Address> {
        Address::from_readable(text, self.0.policy().context())
    }

    pub fn attach_bytes(&self, body: &[u8], approved: &str, proof: &[u8]) -> Ret<Vec<u8>> {
        let sign = field::decode_exact(proof, self.0.policy().context(), |_, _| {
            errf!("trailing signature data")
        })?;
        self.attach(body, approved, sign)
    }
}

/// Generate the same wallet as a wasm-bindgen class. The caller supplies
/// wasm-bindgen and a constructor expression for its statically selected profile.
#[macro_export]
macro_rules! export_wallet {
    ($class:ident, $profile:ty, $constructor:expr) => {
        #[wasm_bindgen::prelude::wasm_bindgen]
        pub struct $class($profile);
        #[wasm_bindgen::prelude::wasm_bindgen]
        impl $class {
            #[wasm_bindgen(constructor)]
            pub fn new() -> Self {
                Self($constructor)
            }
            pub fn build(
                &self,
                ty: u8,
                main: &str,
                fee: &str,
                timestamp: u64,
                gas: u8,
                actions: Vec<String>,
            ) -> Result<Vec<u8>, String> {
                $crate::wallet::Wallet(&self.0)
                    .build_json(ty, main, fee, timestamp, gas, &actions)
                    .map_err(|e| e.to_string())
            }
            pub fn review(&self, body: &[u8], address: &str) -> Result<String, String> {
                let wallet = $crate::wallet::Wallet(&self.0);
                wallet
                    .address(address)
                    .and_then(|signer| wallet.review(body, &signer))
                    .map_err(|e| e.to_string())
            }
            pub fn prepare(
                &self,
                body: &[u8],
                address: &str,
                approved: &str,
            ) -> Result<Vec<u8>, String> {
                let wallet = $crate::wallet::Wallet(&self.0);
                wallet
                    .address(address)
                    .and_then(|signer| wallet.prepare(body, &signer, approved))
                    .map(|hash| hash.0.to_vec())
                    .map_err(|e| e.to_string())
            }
            pub fn attach(
                &self,
                body: &[u8],
                approved: &str,
                proof: &[u8],
            ) -> Result<Vec<u8>, String> {
                $crate::wallet::Wallet(&self.0)
                    .attach_bytes(body, approved, proof)
                    .map_err(|e| e.to_string())
            }
            pub fn verify(&self, body: &[u8]) -> Result<(), String> {
                $crate::wallet::Wallet(&self.0)
                    .verify(body)
                    .map_err(|e| e.to_string())
            }
        }
    };
}
