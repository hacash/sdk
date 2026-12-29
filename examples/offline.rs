use hacash_sdk::{
    ActionSpec, CodecProfile, DescribeOptions, TransactionSpec, build_transaction, inspect,
    inspect::InspectContext, prepare_signature,
};

fn main() -> Result<(), hacash_sdk::SdkError> {
    // Fixed inputs for an offline example. The wallet supplies live height and time.
    let main = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9";
    let transfer = ActionSpec::new(
        r#"{"kind":1,"to":"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9","hacash":"12:244"}"#,
    )?;
    let profile = CodecProfile::mainnet();
    let built = build_transaction(
        &profile,
        &TransactionSpec {
            schema: None,
            tx_type: 2,
            main: main.into(),
            fee: "1:244".into(),
            timestamp: Some(1755223764),
            gas_max: None,
            addrlist: None,
            actions: vec![transfer],
        },
    )?;
    let context = InspectContext {
        current_height: 1_000_000,
        expected_chain_id: profile.chain_id,
        consensus_flags: None,
    };
    let review = inspect(
        &built.body,
        Some(main),
        &context,
        &profile,
        &DescribeOptions::default(),
    )?;
    let request = prepare_signature(&built.body, main, Some(&review), None, None, None, &profile)?;
    println!("{} {}", request.signer_address, request.digest);
    Ok(())
}
