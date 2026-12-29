//! A downstream SDK profile with its own kind, no execution handlers or mainnet registry.
use base::types::{TxBuilder, TxProtocol};
use field::{Address, Amount, Encode};
use sdk::offline::OfflineCodec;

#[action_derive::action(kind = 0x0A01, tx_min = 1, scope = TOP)]
pub struct LocalAction {
    pub marker: field::Uint1,
}

protocol::compose_actions! {
    groups: [protocol::action_sets::Guards],
    enum: LocalSet,
    profile: sdk,
    items: { action LocalAction },
}

#[test]
fn chain_specific_action_and_transaction_roundtrip() {
    let policy = sdk::ChainPolicy::from_bits(1 << 17, sdk::Signer::Version(17)).unwrap();
    let codec = OfflineCodec::<LocalSet>::new(policy.clone());
    let action = codec
        .action_from_json(r#"{"kind":2561,"marker":7}"#)
        .unwrap();
    let wire = action.encode();
    assert_eq!(wire, [10, 1, 7]);
    let decoded = codec.decode_action(&wire).unwrap();
    assert_eq!(
        codec
            .action_from_json(&codec.action_json(&decoded))
            .unwrap()
            .encode(),
        wire
    );
    assert!(codec.decode_action(&[10, 1, 7, 0]).is_err());
    assert!(codec.decode_action(&[10, 2, 7]).is_err());

    let mut builder = TxBuilder::<LocalSet, protocol::DefaultPreludeTx>::standard_by(
        2,
        Address::from([17u8; 21]),
        Amount::mei(1),
        123,
    )
    .unwrap();
    builder.push_action(action).unwrap();
    let mut bytes = builder.build().encode();
    let tx = codec.decode_standard(&bytes).unwrap();
    assert_eq!(tx.actions()[0].encode(), wire);
    assert_eq!(tx.encode(), bytes);
    #[cfg(feature = "mainnet")]
    assert!(sdk::decode_sdk_transaction(&bytes, policy.context()).is_err());
    for ty in [0, 4] {
        bytes[0] = ty;
        assert!(codec.decode_standard(&bytes).is_err());
    }
    bytes[0] = 2;
    bytes.push(0);
    assert!(codec.decode_standard(&bytes).is_err());
}
