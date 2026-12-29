use hacash_sdk::{
    ActionSpec, CodecProfile, DescribeOptions, Policy, TransactionSpec, build_transaction,
    describe_single, inspect,
    inspect::{InspectContext, decode_tx, review_binding_of},
    inspect_report, prepare_signature, tex,
};
use serde_json::{Value, json};

fn fixture(name: &str) -> String {
    let data: Value = serde_json::from_str(include_str!("fixtures/interop.json")).unwrap();
    data[name].as_str().unwrap().into()
}

#[test]
fn recomputing_a_public_binding_cannot_hide_denied_actions() {
    let p = CodecProfile::mainnet();
    let body = fixture("signed_body");
    let tx = decode_tx(
        &hacash_sdk::CodecProfile::mainnet(),
        &hex::decode(&body).unwrap(),
    )
    .unwrap();
    let signer = sys::Account::create_by("123456").unwrap();
    let mut review = inspect_report(
        &body,
        Some(signer.readable()),
        &p,
        &DescribeOptions::default(),
    )
    .unwrap();
    let policy = Policy {
        deny_kinds: Some(vec![1]),
        ..Default::default()
    };
    let prepare = |r: &hacash_sdk::Review| {
        prepare_signature(
            &body,
            signer.readable(),
            Some(r),
            Some(&policy),
            None,
            None,
            &p,
        )
    };
    assert_eq!(
        prepare(&review).unwrap().policy_decision.unwrap().decision,
        "deny"
    );
    review.actions.clear();
    review.review_binding = review_binding_of(&review, &review.unsigned_body_hash, &tx, &p);
    assert!(
        prepare(&review)
            .unwrap_err()
            .message
            .contains("review facts")
    );
}

#[test]
fn tex_checks_cell_shape_count_and_original_signature() {
    let auth = |cells: Value| {
        tex::decode_authorization_json(
            &hacash_sdk::CodecProfile::mainnet(),
            &json!({
                "schema":tex::SCHEMA_TEX_AUTHORIZATION,
                "address":sys::Account::create_by("123456").unwrap().readable(),
                "cells":cells
            })
            .to_string(),
        )
    };
    let named = auth(json!([{"cellid":5,"diamonds":["WTYUIA"]}])).unwrap();
    let bundle: Value =
        serde_json::from_str(&tex::build(&hacash_sdk::CodecProfile::mainnet(), &named).unwrap())
            .unwrap();
    assert_eq!(bundle["repeatable"], false);
    assert_eq!(bundle["inspection"]["repeatable"], false);
    assert!(auth(json!([{"cellid":1,"haczhu":10,"satnum":2}])).is_err());
    let cell = json!({"cellid":1,"haczhu":10});
    assert!(auth(Value::Array(vec![cell.clone(); 255])).is_ok());
    assert!(auth(Value::Array(vec![cell; 256])).is_err());
    let mut action = hex::decode(fixture("tex_action")).unwrap();
    *action.last_mut().unwrap() ^= 1;
    assert!(
        tex::repeat_of(
            &hacash_sdk::CodecProfile::mainnet(),
            &hex::encode(action),
            2
        )
        .is_err()
    );
}

#[test]
fn repeat_limits_and_height_window_match_node_admission() {
    let repeat = tex::repeat_of(
        &hacash_sdk::CodecProfile::mainnet(),
        &fixture("tex_action"),
        2,
    )
    .unwrap();
    let opts = DescribeOptions::default();
    let action = describe_single(&hacash_sdk::CodecProfile::mainnet(), &repeat, &opts)
        .unwrap()
        .json
        .unwrap();
    let main = sys::Account::create_by("123456")
        .unwrap()
        .readable()
        .to_owned();
    let spec = TransactionSpec {
        schema: None,
        tx_type: 3,
        main,
        fee: "1:244".into(),
        timestamp: Some(100),
        gas_max: Some(50),
        addrlist: None,
        actions: vec![ActionSpec::new(action).unwrap()],
    };
    let body = build_transaction(&hacash_sdk::CodecProfile::mainnet(), &spec)
        .unwrap()
        .body;
    let mut params = hacash_params::protocol_params();
    params.tex_repeat_disabled_from_height = 100;
    params.tex_repeat_disabled_until_height = 200;
    params.tex_repeat_cells_max_per_tx = 3;
    let p = CodecProfile::for_chain(19, 7, params, hacash_params::address_policy());
    let strict = p.clone().with_required_chain_id(true);
    assert_ne!(p.profile_hash, strict.profile_hash);
    let report = inspect_report(&body, None, &strict, &opts).unwrap();
    assert!(!report.protocol_valid);
    assert!(
        report
            .guard_violations
            .iter()
            .any(|s| s.contains("ChainAllow"))
    );
    assert!(
        report
            .limits_violations
            .iter()
            .any(|s| s.contains("repeat cells exceed")),
        "{:?}",
        report.limits_violations
    );
    for (height, blocked) in [(99, false), (100, true), (199, true), (200, false)] {
        let ctx = InspectContext {
            current_height: height,
            expected_chain_id: 19,
            consensus_flags: None,
        };
        let r = inspect(&body, None, &ctx, &p, &opts).unwrap();
        assert_eq!(
            r.schedule_violations
                .iter()
                .any(|s| s.contains("TexCellRepeat")),
            blocked
        );
    }
}
