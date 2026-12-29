use field::Encode;
use hacash_sdk::{CodecProfile, service::invoke_json_with_profile};
use serde_json::{Value, json};

#[test]
fn runtime_chain_params_are_scoped_to_one_wallet() {
    let default = CodecProfile::mainnet();
    let mut params = hacash_params::protocol_params();
    params.initial_fee_purity_floor = 789;
    params.fee_purity_reductions = vec![(20, 123)];
    let mut bytes = params.encode();
    let alt =
        CodecProfile::from_protocol_bytes(19, 7, &bytes, hacash_params::address_policy()).unwrap();
    bytes.push(0);
    let trailing =
        CodecProfile::from_protocol_bytes(19, 7, &bytes, hacash_params::address_policy())
            .unwrap_err();
    assert_eq!(trailing.code, "trailing_bytes");
    assert_eq!(trailing.message, "trailing bytes after protocol.params");
    let truncated =
        CodecProfile::from_protocol_bytes(19, 7, &[], hacash_params::address_policy()).unwrap_err();
    assert_eq!(truncated.code, "parse_failed");
    assert_ne!(alt.profile_hash, default.profile_hash);
    assert_ne!(
        alt.profile_hash,
        CodecProfile::for_chain(20, 7, params, hacash_params::address_policy()).profile_hash
    );
    let invoke = |id, p: Value, profile: &CodecProfile| -> Value {
        serde_json::from_str(&invoke_json_with_profile(
            id,
            p.to_string().as_bytes(),
            profile,
        ))
        .unwrap()
    };
    let vectors: Value = serde_json::from_str(include_str!("sdk-compat-vectors.json")).unwrap();
    let built = &vectors["build_vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["expected"]["built"]["tx_type"] == "3")
        .unwrap()["expected"]["built"];
    let body = &built["body"];
    let signer = &built["main"];
    let fee = json!({"body":body,"height":20});
    assert_eq!(invoke(19, json!({}), &alt)["body"]["chain_id"], "19");
    assert_eq!(
        invoke(20, fee.clone(), &alt)["body"]["fee_purity_floor"],
        "123"
    );
    assert_ne!(invoke(20, fee, &default)["body"]["fee_purity_floor"], "123");
    let review = invoke(
        4,
        json!({"body":body,"signer_address":signer,"context":{"expected_chain_id":19,"current_height":19}}),
        &alt,
    );
    assert_eq!(review["body"]["fee_purity_floor"], "789");
    let sign = json!({"body":body,"signer_address":signer,"options.review":review["body"]});
    assert_eq!(invoke(5, sign.clone(), &alt)["ok"], 1);
    assert_eq!(invoke(5, sign, &default)["code"], 20);
}
