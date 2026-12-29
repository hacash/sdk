//! `tx.estimate_fee`: offline fee guidance (Hacash SDK, doc 14 §4.7).
//! The chain's gas model bills type-3 txs `max(fee_got, floor * billing_size)`
//! in the chain pricing unit (u232 = 10⁻¹⁶ HAC per byte), then ceils the HAC
//! amount to the gas settlement unit (u238); type-2 txs carry no purity floor
//! (a positive fee within the size rule suffices). This operation computes the
//! floor at a height, the tx's billing size, the type-3 minimum fee, and whether
//! the declared fee clears its type's bar. The SDK never executes or consults a
//! node.

use crate::error::{SdkError, SdkErrorCode};
use crate::json::SdkJsonTo;
use crate::schema::SCHEMA_FEE_ESTIMATE;
use base::types::TxProtocol;

/// `tx.estimate_fee` response (`hacash.sdk/fee-estimate@2`: purity/floor are
/// priced in the chain pricing unit `fee_purity_unit` = 232; `minimum_fee` is
/// that product ceiled to the gas settlement unit).
#[derive(Debug, Clone, PartialEq)]
pub struct FeeEstimate {
    pub schema: String,
    pub tx_type: u8,
    /// The height the floor was evaluated at (`0` when the caller omits it:
    /// the initial floor, the highest one, so a wallet never underbids).
    pub height: u64,
    /// Sub-unit the purity/floor figures are priced in (232 = 10⁻¹⁶ HAC).
    pub fee_purity_unit: u8,
    pub fee_purity_floor: u64,
    pub billing_size: usize,
    /// `floor * billing_size` ceiled to the gas settlement unit (u238), formatted
    /// as a fin string; `None` for tx types without a purity floor (type-2).
    pub minimum_fee: Option<String>,
    pub fee: String,
    pub fee_purity: u64,
    /// Type-3: `fee_purity >= floor`. Type-2: the fee is positive (the chain
    /// has no purity bar for it).
    pub fee_enough: bool,
}

/// `tx.estimate_fee`: decode one tx body and evaluate its fee against the
/// purity floor at `height`.
pub use self::estimate_fee_with_profile as estimate_fee;

pub fn estimate_fee_with_profile(
    profile: &crate::CodecProfile,
    body_hex: &str,
    height: Option<u64>,
) -> Result<FeeEstimate, SdkError> {
    let body = crate::inspect::decode_body_hex(body_hex)?;
    let tx = crate::inspect::decode_tx_with_profile(profile, &body)?;
    let height = height.unwrap_or(0);

    let floor = profile.protocol_params.fee_purity_floor_at(height);
    let billing_size = tx
        .billing_size(profile.address_policy())
        .map_err(SdkError::from)?;
    let tx_type = tx.ty();
    let minimum_fee = if tx_type == base::types::TX_TYPE_3 {
        let floor_fee = (floor as u128)
            .checked_mul(billing_size as u128)
            .ok_or_else(|| {
                SdkError::new(
                    SdkErrorCode::ParseFailed,
                    "fee floor * billing size overflow",
                )
            })?;
        Some(crate::codec::settlement_amount(floor_fee).to_fin_string())
    } else {
        None
    };
    let fee = tx.fee().to_fin_string();
    let fee_purity = tx.fee_purity(profile.address_policy());
    let fee_enough = if tx_type == base::types::TX_TYPE_3 {
        fee_purity >= floor
    } else {
        tx.fee().is_positive()
    };
    Ok(FeeEstimate {
        schema: SCHEMA_FEE_ESTIMATE.to_owned(),
        tx_type,
        height,
        fee_purity_unit: protocol::FEE_PRICING_UNIT,
        fee_purity_floor: floor,
        billing_size,
        minimum_fee,
        fee,
        fee_purity,
        fee_enough,
    })
}

impl SdkJsonTo for FeeEstimate {
    fn to_json_string(&self) -> String {
        use crate::json::{kv, obj, q, qnum};
        obj(vec![
            kv("schema", q(&self.schema)),
            kv("tx_type", qnum(self.tx_type as u64)),
            kv("height", qnum(self.height)),
            kv("fee_purity_unit", qnum(self.fee_purity_unit as u64)),
            kv("fee_purity_floor", qnum(self.fee_purity_floor)),
            kv("billing_size", qnum(self.billing_size as u64)),
            kv(
                "minimum_fee",
                self.minimum_fee
                    .as_deref()
                    .map(q)
                    .unwrap_or_else(|| "null".to_owned()),
            ),
            kv("fee", q(&self.fee)),
            // `qnum` already carries the value as a quoted decimal string (the
            // SDK boundary convention), so no precision is lost above 2^53.
            kv("fee_purity", qnum(self.fee_purity)),
            kv(
                "fee_enough",
                if self.fee_enough {
                    "true".to_owned()
                } else {
                    "false".to_owned()
                },
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::{ActionSpec, TransactionSpec, build_transaction};

    const MAIN: &str = "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9";

    fn sample(tx_type: u8) -> TransactionSpec {
        TransactionSpec {
            schema: None,
            tx_type,
            main: MAIN.to_owned(),
            fee: "1:244".to_owned(),
            timestamp: Some(1_755_223_764),
            gas_max: None,
            addrlist: None,
            actions: vec![
                ActionSpec::new(format!(r#"{{"kind":1,"to":"{MAIN}","hacash":"12:244"}}"#))
                    .expect("test action spec"),
            ],
        }
    }

    #[test]
    fn type2_has_no_purity_floor() {
        let built = build_transaction(&crate::CodecProfile::mainnet(), &sample(2)).unwrap();
        let estimate = estimate_fee(&crate::CodecProfile::mainnet(), &built.body, None).unwrap();
        assert_eq!(estimate.tx_type, 2);
        assert_eq!(estimate.height, 0);
        assert_eq!(
            estimate.fee_purity_floor,
            crate::CodecProfile::mainnet()
                .protocol_params
                .fee_purity_floor_at(0)
        );
        assert!(estimate.billing_size > 0);
        assert_eq!(estimate.minimum_fee, None);
        assert_eq!(estimate.fee, "1:244");
        assert!(estimate.fee_enough); // type-2: any non-zero fee
    }

    #[test]
    fn type3_minimum_fee_and_floor_check() {
        let built = build_transaction(&crate::CodecProfile::mainnet(), &sample(3)).unwrap();
        let estimate = estimate_fee(&crate::CodecProfile::mainnet(), &built.body, Some(9)).unwrap();
        assert_eq!(estimate.tx_type, 3);
        // Mainnet's floor is 5×10¹⁰ u232/byte with no height reductions (the
        // 100-floor schedule in base's registry tests is a fixture, not mainnet).
        assert_eq!(estimate.fee_purity_unit, 232);
        assert_eq!(estimate.fee_purity_floor, 50_000_000_000);
        let minimum = estimate.minimum_fee.as_deref().unwrap();
        assert!(!minimum.is_empty());
        assert!(!estimate.fee_enough); // 1:244 purity is far below the floor
    }

    #[test]
    fn a_sufficient_type3_fee_is_reported_enough() {
        let mut spec = sample(3);
        // The pricing-unit fee value must clear floor * billing_size: huge fee.
        spec.fee = "1000000:244".to_owned();
        let built = build_transaction(&crate::CodecProfile::mainnet(), &spec).unwrap();
        let estimate = estimate_fee(&crate::CodecProfile::mainnet(), &built.body, Some(9)).unwrap();
        assert_eq!(estimate.fee_purity_unit, 232);
        assert_eq!(estimate.fee_purity_floor, 50_000_000_000);
        assert!(estimate.fee_enough);
    }

    #[test]
    fn rejects_a_bad_body() {
        let error = estimate_fee(&crate::CodecProfile::mainnet(), "aabb", None).unwrap_err();
        assert_eq!(error.code, "parse_failed");
    }
}

/// Result of replacing the fee. Re-inspect body before signing. The transaction
/// id excludes the fee, but the fee payer's digest and review binding change.
#[derive(Debug, Clone, PartialEq)]
pub struct FeeReplacement {
    pub schema: String,
    pub body: String,
    pub previous_fee: String,
    pub new_fee: String,
    pub id: String,
    pub hash: String,
    pub unsigned_body_hash: String,
    pub preserved_signers: Vec<String>,
    pub invalidated_signers: Vec<String>,
    pub required_signers: Vec<String>,
    pub missing_signers: Vec<String>,
}

pub use self::replace_fee_with_profile as replace_fee;

pub fn replace_fee_with_profile(
    profile: &crate::CodecProfile,
    body: &str,
    fee: &str,
) -> Result<FeeReplacement, SdkError> {
    use base::types::{TxBuilder, TxSign, sign_address, sign_hash_for, verify_one_sign};
    use field::{Amount, Encode};
    let original =
        crate::inspect::decode_tx_with_profile(profile, &crate::inspect::decode_body_hex(body)?)?;
    let old = original.as_ref();
    sdk_core::check_user_transaction(old, profile.context())?;
    let fee = Amount::from(fee)?;
    if !fee.is_positive() || &fee <= old.fee() {
        return Err(crate::jsonparse::parse_failed(
            "replacement fee must be positive and higher than the previous fee",
        ));
    }
    if let Some(reason) = protocol::facts::fee_cap_finding(&profile.params, &fee) {
        return Err(crate::jsonparse::parse_failed(&reason));
    }
    // Preserve wire order, Single/List address representation, actions (including
    // embedded TEX signatures), gas and both tail bytes. No ActionSpec conversion.
    let unsigned = crate::codec::encode_without_signs(old)?;
    let mut builder =
        TxBuilder::from_transaction(*crate::inspect::decode_tx_with_profile(profile, &unsigned)?);
    builder.set_fee(fee)?;
    let updated = builder.build();
    if old.id() != updated.id() {
        return Err(SdkError::new(
            SdkErrorCode::TransactionJsonMismatch,
            "fee replacement changed the transaction id",
        ));
    }
    let mut preserved_signers = Vec::new();
    let mut invalidated_signers = Vec::new();
    let mut keep = Vec::new();
    let mut signers: Vec<_> = old
        .signs()
        .iter()
        .map(|s| sign_address(s, profile.address_policy()))
        .collect::<sys::Ret<_>>()?;
    signers.sort_unstable();
    if signers.windows(2).any(|w| w[0] == w[1]) {
        return Err(SdkError::new(
            SdkErrorCode::BadSignature,
            "duplicate original signer",
        ));
    }
    for sign in old.signs() {
        let addr = sign_address(sign, profile.address_policy())?;
        let digest = sign_hash_for(old, &addr);
        if !verify_one_sign(
            &digest,
            &addr,
            std::slice::from_ref(sign),
            profile.address_policy(),
        )? {
            return Err(SdkError::new(
                SdkErrorCode::BadSignature,
                "invalid original signature",
            ));
        }
        if digest == sign_hash_for(&updated, &addr) {
            keep.push(sign);
            preserved_signers.push(addr.to_readable());
        } else {
            invalidated_signers.push(addr.to_readable());
        }
    }
    let mut builder = TxBuilder::from_transaction(updated);
    for sign in keep {
        builder.push_sign(sign.clone(), profile.address_policy())?;
    }
    let tx = builder.build();
    let report = crate::codec::signature_report(&tx, profile.address_policy())?;
    if !report.invalid.is_empty() {
        return Err(SdkError::new(
            SdkErrorCode::BadSignature,
            "invalid replacement signer set",
        ));
    }
    Ok(FeeReplacement {
        schema: "hacash.sdk/fee-replacement@2".into(),
        body: hex::encode(tx.encode()),
        previous_fee: old.fee().to_fin_string(),
        new_fee: tx.fee().to_fin_string(),
        id: hex::encode(tx.id().0),
        hash: hex::encode(tx.hash().0),
        unsigned_body_hash: crate::audit::unsigned_tx_hash(&tx)?,
        preserved_signers,
        invalidated_signers,
        required_signers: report.required.iter().map(|a| a.to_readable()).collect(),
        missing_signers: report.missing.iter().map(|a| a.to_readable()).collect(),
    })
}
