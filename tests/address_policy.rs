use field::{Address, Encode};
use hacash_sdk::{
    CodecProfile, build_transaction_with_profile, decode_transaction_spec_json_with_profile,
    inspect::decode_tx_with_profile,
};

const MAIN: &str = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9";

#[test]
fn profiles_are_isolated_across_threads_and_nested_actions() {
    let mainnet = CodecProfile::mainnet();
    let leaf = mainnet.clone().with_address_policy(
        chain_policy::ChainPolicy::from_bits(1, chain_policy::Signer::Version(0)).unwrap(),
    );
    let custom = mainnet.clone().with_address_policy(
        chain_policy::ChainPolicy::from_bits(9, chain_policy::Signer::Version(0)).unwrap(),
    );
    assert_ne!(mainnet.profile_hash, leaf.profile_hash);
    assert_ne!(leaf.profile_hash, custom.profile_hash);
    for version in [0, 1, 3, 5] {
        let mut raw = [9; 21];
        raw[0] = version;
        let to = Address::from(raw).to_readable();
        let nested = format!(
            r#"{{"kind":25,"exe_min":1,"exe_max":1,"actions":[{{"kind":1,"to":"{to}","hacash":"12:244"}}]}}"#
        );
        let spec = format!(
            r#"{{"tx_type":2,"main":"{MAIN}","fee":"1:244","timestamp":1755223764,"actions":[{nested}]}}"#
        );
        let source = if version == 3 { &custom } else { &mainnet };
        let typed = decode_transaction_spec_json_with_profile(source, &spec).unwrap();
        let wire =
            hex::decode(build_transaction_with_profile(source, &typed).unwrap().body).unwrap();
        std::thread::scope(|scope| {
            for profile in [&mainnet, &leaf, &custom] {
                let (to, typed, wire) = (&to, &typed, &wire);
                scope.spawn(move || {
                    let expected = profile.address_policy().accepts(version);
                    assert_eq!(
                        hacash_sdk::account::verify_address_with_profile(profile, to).ok,
                        expected
                    );
                    assert_eq!(
                        build_transaction_with_profile(profile, typed).is_ok(),
                        expected
                    );
                    let decoded = decode_tx_with_profile(profile, wire);
                    assert_eq!(decoded.is_ok(), expected);
                    if let Ok(tx) = decoded {
                        assert_eq!(tx.encode(), *wire);
                    }
                });
            }
        });
    }
}

#[test]
fn service_preserves_custom_address_lists_and_rejects_cross_profile_reuse() {
    let operation = |name: &str| {
        hacash_sdk::profile::operations()
            .find(|(_, key)| *key == name)
            .unwrap()
            .0
    };
    use serde_json::{Value, json};
    let mainnet = CodecProfile::mainnet();
    let custom = mainnet.clone().with_address_policy(
        chain_policy::ChainPolicy::from_bits(9, chain_policy::Signer::Version(0)).unwrap(),
    );
    let invoke = |profile: &CodecProfile, op, request: &Value| -> Value {
        let response = hacash_sdk::service::invoke_json_with_profile(
            op,
            request.to_string().as_bytes(),
            profile,
        );
        serde_json::from_str(&response).unwrap()
    };
    let mut bytes = [9; 21];
    bytes[0] = 3;
    let address = Address::from(bytes);
    let spec = json!({"spec":{"tx_type":2,"main":MAIN,"fee":"1:244","timestamp":1755223764,
        "addrlist":[MAIN,address.to_readable()],
        "actions":[{"kind":1,"to":1,"hacash":"12:244"}]}});
    assert_eq!(invoke(&mainnet, operation("tx.build"), &spec)["ok"], 0);
    let built = invoke(&custom, operation("tx.build"), &spec);
    assert_eq!(built["ok"], 1, "{built}");
    let input = json!({"body":built["body"]["body"]});
    assert_eq!(invoke(&mainnet, operation("tx.decode"), &input)["ok"], 0);
    let decoded = invoke(&custom, operation("tx.decode"), &input);
    assert_eq!(decoded["ok"], 1, "{decoded}");
    let encode = json!({"transaction":decoded["body"]});
    assert_eq!(invoke(&mainnet, operation("tx.encode"), &encode)["ok"], 0);
    let encoded = invoke(&custom, operation("tx.encode"), &encode);
    assert_eq!(encoded["ok"], 1, "{encoded}");
    assert_eq!(encoded["body"]["body"], input["body"]);
}

#[test]
fn account_derivation_and_signing_are_bound_to_roles() {
    use hacash_sdk::account::address_from_public_key;
    let keys = sys::Account::create_by("role-fixture").unwrap();
    let key = hex::encode(keys.public_key().serialize_compressed());
    let profile = |a, c| {
        CodecProfile::for_chain(
            42,
            1,
            hacash_sdk::ProtocolParams::default(),
            hvm_address::VmPolicy::bind_versions(
                chain_policy::ChainPolicy::from_bits(0x380, chain_policy::Signer::ReservedLow32(a))
                    .unwrap(),
                c,
                9,
            )
            .unwrap(),
        )
    };
    let a = profile(7, 8);
    let b = profile(8, 7);
    assert_ne!(a.profile_hash, b.profile_hash);
    let payer = address_from_public_key(&a, &key).unwrap();
    assert_eq!(payer.version, 7);
    assert_eq!(address_from_public_key(&b, &key).unwrap().version, 8);
    let to = Address::from([8; 21]).to_readable();
    let raw = format!(
        r#"{{"tx_type":2,"main":"{}","fee":"1:244","timestamp":1755223764,"actions":[{{"kind":1,"to":"{to}","hacash":"12:244"}}]}}"#,
        payer.address
    );
    let spec = decode_transaction_spec_json_with_profile(&a, &raw).unwrap();
    let body = hex::decode(build_transaction_with_profile(&a, &spec).unwrap().body).unwrap();
    let tx = decode_tx_with_profile(&a, &body).unwrap();
    let signed = sdk_core::sign_transaction(&tx, &[&keys], a.context()).unwrap();
    use base::types::TxSign;
    signed.verify_signature(a.address_policy()).unwrap();
    assert!(signed.verify_signature(b.address_policy()).is_err());
}

#[path = "support/custom.rs"]
mod custom;
#[test]
fn independently_injected_policies_bind_the_sdk_profile() {
    custom::exercise();
}

#[test]
fn a_custom_signer_can_sign_without_vm_bindings() {
    use base::types::TxSign;
    use hacash_sdk::{ChainPolicy, Signer, account::address_from_public_key};
    let profile = |s| {
        CodecProfile::for_chain(
            7,
            1,
            hacash_sdk::ProtocolParams::default(),
            ChainPolicy::from_bits(1 << 12, Signer::Custom(std::sync::Arc::new(s))).unwrap(),
        )
    };
    let p = profile(custom::TaggedSigner(11));
    let other = profile(custom::TaggedSigner(13));
    let keys = sys::Account::create_by("payload-policy-test").unwrap();
    let key = hex::encode(keys.public_key().serialize_compressed());
    let payer = address_from_public_key(&p, &key).unwrap();
    let to = Address::from([12; 21]).to_readable();
    let raw = format!(
        r#"{{"tx_type":2,"main":"{}","fee":"1:244","timestamp":1755223764,"actions":[{{"kind":1,"to":"{to}","hacash":"12:244"}}]}}"#,
        payer.address
    );
    let spec = decode_transaction_spec_json_with_profile(&p, &raw).unwrap();
    let body = hex::decode(build_transaction_with_profile(&p, &spec).unwrap().body).unwrap();
    let tx = decode_tx_with_profile(&p, &body).unwrap();
    let signed = sdk_core::sign_transaction(&tx, &[&keys], p.context()).unwrap();
    signed.verify_signature(p.address_policy()).unwrap();
    assert!(signed.verify_signature(other.address_policy()).is_err());
}
