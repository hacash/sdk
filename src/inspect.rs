//! Transaction inspection: decode → protocol facts → Review (Hacash SDK, doc 14 §5/§6.1).
//! The SDK never executes or consults a node; the chain context is caller input, and guard/topology findings are facts, never denials.

use base::{
    ActionConf,
    types::{TxProtocol, TxSign},
};
use field::Encode;
use field::{AddrOrList, Address};
use sdk_core::SdkTransaction;

use crate::audit::{self, Auditability};

use crate::error::{SdkError, SdkErrorCode};
use crate::json::SdkJsonTo;
use crate::profile::CodecProfile;
use crate::schema::{SCHEMA_REVIEW, SCHEMA_TRANSACTION_JSON};

/// Chain context for strict inspection (doc 14 §5 `tx.inspect`).
#[derive(Debug, Clone, PartialEq)]
pub struct InspectContext {
    pub current_height: u64,
    pub expected_chain_id: u32,
    /// Consensus activation flags at the caller's claimed height. `None` means
    /// activation is not judged (neither treated as on nor off).
    pub consensus_flags: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeightRangeDesc {
    pub start: u64,
    pub end: u64,
}

/// The review object (doc 14 §6.1). Contains protocol facts and audit
/// material only; no policy decision, no bridge fields.
#[derive(Debug, Clone, PartialEq)]
pub struct Review {
    pub schema: String,
    pub codec_profile_hash: String,
    pub tx_type: u8,
    pub timestamp: u64,
    pub main: String,
    pub fee: String,
    pub gas_max: Option<u8>,
    /// Decoded maximum gas budget from the protocol's gas_max lookup table.
    pub gas_budget: Option<u32>,
    /// Estimated maximum HAC gas charge at the transaction's fee purity and
    /// inspection height. Actual charge depends on executed gas and refunds.
    pub gas_max_charge: Option<String>,
    pub gas_estimate_height: Option<u64>,
    /// Protocol fee-purity floor used by the gas estimate, in u232 per byte.
    pub fee_purity_floor: Option<u64>,
    /// Transaction billing size used to derive fee purity, in bytes.
    pub billing_size: Option<u64>,
    pub id: String,
    pub hash: String,
    pub unsigned_body_hash: String,
    pub review_binding: String,
    /// The signer this review's binding was computed for, if any; stored so
    /// `review_binding` is recomputable by anyone holding the review.
    pub signer_address: Option<String>,
    /// The strict-inspect context the binding was computed with; `None` for
    /// report mode. Stored for the same recomputability reason.
    pub inspect_context: Option<InspectContext>,
    /// Strict-mode facts (context provided): height outside the effective
    /// HeightScope range / chain outside the ChainAllow set. Facts, never denials.
    pub expired_height: Option<bool>,
    pub wrong_chain: Option<bool>,
    pub height_status: String,
    pub chain_status: String,
    /// Stable categories; detailed reasons remain in the individual buckets.
    pub findings: Vec<String>,
    /// Derived: every fact bucket below is empty. Never used to refuse inspect.
    pub protocol_valid: bool,
    pub signability: String,
    pub auditability: String,
    /// Alias of `auditability != "full"`. Product policy belongs in
    /// `policy.evaluate`; this field is kept as a derived convenience.
    pub requires_user_confirmation: bool,
    /// Consensus-level limit violations of the *decoded* transaction (body
    /// size, type-3 signer count). Facts, never decode denials.
    pub limits_violations: Vec<String>,
    /// Protocol action-tree topology findings (scope, min tx type, AST depth,
    /// top-rule). Facts, never inspect denials.
    pub topology_violations: Vec<String>,
    /// Guard-action protocol violations from `guard_facts`.
    pub guard_violations: Vec<String>,
    /// Height / address / gas_max / activation findings from `schedule_facts`.
    pub schedule_violations: Vec<String>,
    pub required_signers: Vec<String>,
    pub present_signers: Vec<String>,
    pub valid_signers: Vec<String>,
    pub missing_signers: Vec<String>,
    pub invalid_signers: Vec<String>,
    /// `signature_report` computation errors. Never an inspect denial.
    pub signature_errors: Vec<String>,
    pub chain_ids_allowed: Option<Vec<u32>>,
    pub valid_height_range: Option<HeightRangeDesc>,
    /// Sub-unit the fee purity figure is priced in (232 = 10⁻¹⁶ HAC per billing
    /// byte). Explicit in the payload so a client never re-derives it from the
    /// profile hash or a schema guess.
    pub fee_purity_unit: u8,
    /// Fee purity in the chain pricing unit (u232 per billing byte); JSON carries
    /// it as a decimal string (SDK boundary convention, no 2^53 precision loss).
    pub fee_purity: Option<u64>,
    /// `fee_purity >= floor_at(ctx.current_height)` — same pricing unit on both sides.
    pub fee_purity_ok: Option<bool>,
    pub actions: Vec<crate::audit::ActionDesc>,
    /// Transaction's actual external address table, indexed by VM `ext(idx)`.
    pub address_table: Vec<String>,
    pub asset_serials: Vec<u64>,
}

/// Decode a transaction body with the SDK codec registry and fail-closed rules (unknown type,
/// malformed wire, trailing bytes via `decode_transaction_exact`). Consensus-level rules are reported as review facts, never decode denials.
pub use self::decode_tx_with_profile as decode_tx;
pub fn decode_tx_with_profile(
    profile: &crate::CodecProfile,
    body: &[u8],
) -> Result<Box<SdkTransaction>, SdkError> {
    let tx = sdk_core::decode_user_transaction(body, profile.context())?;
    if tx.ty() == 1 {
        return Err(crate::jsonparse::parse_failed(
            "transaction type 1 not registered",
        ));
    }
    Ok(Box::new(tx))
}

/// Re-encode the transaction with its signature set cleared, preserving
/// Type-2/3 wire order; used for the stable `unsigned_body_hash`.
pub fn encode_without_signs(tx: &SdkTransaction) -> Result<Vec<u8>, SdkError> {
    crate::codec::encode_without_signs(tx).map_err(SdkError::from)
}

fn parse_signer_address(
    profile: &CodecProfile,
    signer_address: Option<&str>,
) -> Result<Option<Address>, SdkError> {
    match signer_address {
        None | Some("") => Ok(None),
        Some(raw) => Address::from_readable(raw, profile.context())
            .map(Some)
            .map_err(SdkError::from),
    }
}

fn readable_signers(addrs: &[Address]) -> Vec<String> {
    addrs.iter().map(|addr| addr.to_readable()).collect()
}

/// Common review construction shared by report and strict modes.
fn build_review(
    tx: &SdkTransaction,
    signer_address: Option<&str>,
    context: Option<&InspectContext>,
    profile: &CodecProfile,
    options: &crate::audit::DescribeOptions,
) -> Result<Review, SdkError> {
    let signer = parse_signer_address(profile, signer_address)?;
    let unsigned_body_hash = crate::audit::unsigned_tx_hash(tx)?;

    let (sign_report, signature_errors) =
        match crate::codec::signature_report(tx, profile.address_policy()) {
            Ok(report) => (report, Vec::new()),
            Err(error) => (
                crate::codec::TxSignatureReport {
                    required: vec![],
                    present: vec![],
                    valid: vec![],
                    missing: vec![],
                    invalid: vec![],
                },
                vec![error.to_string()],
            ),
        };
    let guard_facts = crate::guard::guard_facts(tx, profile.address_policy());

    // Strict-mode guard evaluation via `GuardFacts::against_context`, surfaced
    // as facts (never denials); `None` without a context.
    // An enforced profile can reject a missing or mismatched top-level guard
    // even for an offline report with no runtime chain context.
    let authorization_error = if profile.require_chain_id {
        protocol::facts::check_chain_authorization(tx.actions(), profile.chain_id).err()
    } else {
        None
    };
    let unauthorized = authorization_error.is_some();
    let (expired_height, wrong_chain) = match context {
        Some(ctx) => {
            let (expired, wrong) =
                guard_facts.against_context(ctx.current_height, ctx.expected_chain_id);
            (
                Some(expired),
                Some(
                    wrong
                        || unauthorized
                        || (profile.require_chain_id && ctx.expected_chain_id != profile.chain_id),
                ),
            )
        }
        None => (None, None),
    };

    let mut actions = Vec::with_capacity(tx.actions().len());
    let addresses = tx.addrs();
    let mut desc_ctx = audit::DescriptionContext {
        addresses: &addresses,
        policy: profile.address_policy().clone(),
        asset_serials: vec![],
    };
    let mut auditability = Auditability::Full;
    for (index, action) in tx.actions().iter().enumerate() {
        let mut desc = audit::describe_in_context(
            action,
            index,
            &index.to_string(),
            0,
            options,
            &mut desc_ctx,
        )?;
        // Guard notes are protocol violations (`guard_facts`); the per-action
        // `protocol_valid` fact reflects them.
        if let Some((_, note)) = guard_facts
            .action_notes
            .iter()
            .find(|(idx, _)| *idx == index)
        {
            desc.audit_notes.push(note.clone());
            desc.protocol_valid = false;
        }
        auditability = Auditability::worse(auditability, classify(&desc.auditability));
        actions.push(desc);
    }

    let mut limits_violations = Vec::new();
    let size = field::Encode::size(tx);
    if profile.limits.max_tx_size != 0 && size > profile.limits.max_tx_size {
        limits_violations.push(format!(
            "tx body {size} bytes exceeds consensus maximum {}",
            profile.limits.max_tx_size
        ));
    }
    if tx.ty() == 3
        && let SdkTransaction::Standard(std) = tx
        && let Err(e) = std.validate_signer_limit(
            profile.protocol_params.max_type3_signers,
            profile.address_policy(),
        )
    {
        limits_violations.push(e.to_string());
    }
    if tx.actions().is_empty() || tx.actions().len() > profile.limits.tx_actions_max {
        limits_violations.push(format!("invalid action count {}", tx.actions().len()));
    }
    if let Err(e) = sdk_core::check_user_transaction(tx, profile.context()) {
        limits_violations.push(e.to_string());
    }
    let shapes: Vec<_> = tx.actions().iter().map(ActionConf::repeat_expand).collect();
    let repeat_present = shapes.iter().any(Option::is_some);
    if repeat_present {
        // Mirror the executor's per-repeat DiaGet precheck using the exact
        // total already computed for that action. Branch execution and the
        // cumulative escrow balance remain runtime facts.
        for action in &actions {
            if let Some(totals) = action.tex.as_ref().and_then(|t| t.totals.as_ref()) {
                for item in &totals.received {
                    if item.unit == "hacd"
                        && item.amount.parse::<u64>().unwrap_or(u64::MAX)
                            > u64::from(profile.params.tex_diamond_get_max_per_tx)
                    {
                        limits_violations.push("TexCellRepeat DiaGet exceeds per-tx cap".into());
                    }
                }
            }
        }
        if let Err(e) = protocol::facts::check_tex_repeat_caps(&profile.params, &shapes) {
            limits_violations.push(e.msg);
        }
        if let Err(e) =
            protocol::facts::check_tex_repeat_gas(tx.gas_max_byte(), &profile.params, tx.ty(), true)
        {
            limits_violations.push(e.msg);
        }
    }

    let flags = context.and_then(|ctx| ctx.consensus_flags);
    let topology = protocol::level::topology_facts(
        tx.ty(),
        tx.actions(),
        flags,
        profile.protocol_params.ast_tree_depth_max,
        profile.limits.tx_actions_max,
    );
    for (index, note) in &topology.action_notes {
        if let Some(desc) = actions.get_mut(*index) {
            desc.audit_notes.push(note.clone());
            desc.protocol_valid = false;
        }
    }
    let topology_violations = topology.findings;

    let height = context.map(|ctx| ctx.current_height);
    let mut schedule_violations = protocol::facts::schedule_facts(
        &profile.params,
        tx,
        height,
        flags,
        profile.address_policy(),
    );
    if let Some(height) = height
        && let Err(e) =
            protocol::facts::check_tex_repeat_window(height, &profile.params, repeat_present)
    {
        schedule_violations.push(e.msg);
    }
    let mut guard_violations = guard_facts.protocol_violations.clone();
    if let Some(e) = authorization_error {
        guard_violations.push(e.msg);
    }

    let requires_user_confirmation = auditability != Auditability::Full;
    let signability = "signable".to_owned();
    let protocol_valid = signature_errors.is_empty()
        && guard_violations.is_empty()
        && topology_violations.is_empty()
        && limits_violations.is_empty()
        && schedule_violations.is_empty();

    let fee_purity = Some(tx.fee_purity(profile.address_policy()));
    let fee_purity_ok = context.map(|ctx| {
        tx.fee_purity(profile.address_policy())
            >= profile
                .protocol_params
                .fee_purity_floor_at(ctx.current_height)
    });
    let gas_estimate_height = context.map(|ctx| ctx.current_height).unwrap_or(0);
    let (gas_budget, gas_max_charge, fee_purity_floor, billing_size) =
        estimate_gas_max(tx, profile, gas_estimate_height);

    let height_status = guard_facts.height_status(context.map(|c| c.current_height));
    let chain_status = guard_facts.chain_status(if unauthorized {
        Some(true)
    } else {
        wrong_chain
    });
    let mut findings = Vec::new();
    for (present, code) in [
        (!signature_errors.is_empty(), "signature_error"),
        (!sign_report.invalid.is_empty(), "invalid_signatures"),
        (!limits_violations.is_empty(), "limits"),
        (!topology_violations.is_empty(), "topology"),
        (!guard_violations.is_empty(), "guard"),
        (!schedule_violations.is_empty(), "schedule"),
        (height_status == "not_yet_valid", "height_not_yet_valid"),
        (height_status == "expired", "height_expired"),
        (height_status == "unchecked", "height_unchecked"),
        (chain_status == "mismatch", "wrong_chain"),
        (chain_status == "unchecked", "chain_unchecked"),
        (
            tx.ty() == base::types::TX_TYPE_3 && fee_purity_ok == Some(false),
            "fee_below_floor",
        ),
    ] {
        if present {
            findings.push(code.to_owned());
        }
    }
    let mut review = Review {
        schema: SCHEMA_REVIEW.to_owned(),
        codec_profile_hash: profile.profile_hash.clone(),
        tx_type: tx.ty(),
        timestamp: tx.timestamp().value(),
        main: tx.main().to_readable(),
        fee: tx.fee().to_fin_string(),
        gas_max: transport_gas_byte(tx),
        gas_budget,
        gas_max_charge,
        gas_estimate_height: transport_gas_byte(tx).map(|_| gas_estimate_height),
        fee_purity_floor,
        billing_size,
        id: hex::encode(tx.id().0),
        hash: hex::encode(tx.hash().0),
        unsigned_body_hash: unsigned_body_hash.clone(),
        review_binding: String::new(),
        signer_address: signer.as_ref().map(|addr| addr.to_readable()),
        inspect_context: context.cloned(),
        expired_height,
        wrong_chain,
        height_status: height_status.into(),
        chain_status: chain_status.into(),
        findings,
        protocol_valid,
        signability,
        auditability: auditability.as_str().to_owned(),
        requires_user_confirmation,
        limits_violations,
        topology_violations,
        guard_violations,
        schedule_violations,
        required_signers: readable_signers(&sign_report.required),
        present_signers: readable_signers(&sign_report.present),
        valid_signers: readable_signers(&sign_report.valid),
        missing_signers: readable_signers(&sign_report.missing),
        invalid_signers: readable_signers(&sign_report.invalid),
        signature_errors,
        chain_ids_allowed: guard_facts.chains,
        valid_height_range: guard_facts.height_range.map(|range| HeightRangeDesc {
            start: range.0,
            end: range.1,
        }),
        fee_purity_unit: protocol::FEE_PRICING_UNIT,
        fee_purity,
        fee_purity_ok,
        actions,
        address_table: addresses
            .iter()
            .map(|address| address.to_readable())
            .collect(),
        asset_serials: desc_ctx.asset_serials,
    };

    // Bind the review with the shared single-source computation, so the same
    // recomputation in prepare/attach/encode verifies it.
    review.review_binding = review_binding_of(&review, &unsigned_body_hash, tx, profile);
    Ok(review)
}

// Next exposes the raw byte on every envelope. Transport 11 omits
// Type-2 gas fields. Keep nonzero bytes visible for lossless diagnostics.
fn transport_gas_byte(tx: &SdkTransaction) -> Option<u8> {
    tx.gas_max_byte()
        .filter(|b| tx.ty() == base::types::TX_TYPE_3 || *b != 0)
}

fn estimate_gas_max(
    tx: &SdkTransaction,
    profile: &CodecProfile,
    height: u64,
) -> (Option<u32>, Option<String>, Option<u64>, Option<u64>) {
    let Some(gas_max_byte) = transport_gas_byte(tx) else {
        return (None, None, None, None);
    };
    let params = &profile.params;
    let budget = params.effective_tx_gas_budget(gas_max_byte);
    let floor = profile.protocol_params.fee_purity_floor_at(height);
    if budget <= 0 {
        return (
            Some(0),
            Some(crate::codec::settlement_amount(0).to_fin_string()),
            Some(floor),
            tx.billing_size(profile.address_policy())
                .ok()
                .map(|size| size as u64),
        );
    }
    let Ok(billing_size) = tx.billing_size(profile.address_policy()) else {
        return (Some(budget as u32), None, Some(floor), None);
    };
    let charge = tx
        .fee_got()
        .to_unit_u128(protocol::FEE_PRICING_UNIT)
        .ok()
        .and_then(|fee| i128::try_from(fee.max(u128::from(floor) * billing_size as u128)).ok())
        .and_then(|price| protocol::calc_burn_amount_238(budget, price, billing_size as i128).ok())
        .map(|amount| amount.to_fin_string());
    (
        Some(budget as u32),
        charge,
        Some(floor),
        Some(billing_size as u64),
    )
}

pub(crate) fn verify_review_facts(
    tx: &SdkTransaction,
    review: &Review,
    profile: &CodecProfile,
) -> Result<(), SdkError> {
    fn facets(actions: &[audit::ActionDesc], opts: &mut audit::DescribeOptions) {
        for a in actions {
            opts.with_code |= a.code.is_some();
            opts.with_json |= a.json.is_some();
            opts.with_description |= a.description.is_some();
            if let Some(children) = &a.children {
                facets(children, opts);
            }
        }
    }
    let mut opts = audit::DescribeOptions {
        with_code: false,
        with_json: false,
        with_description: false,
    };
    facets(&review.actions, &mut opts);
    let expected = build_review(
        tx,
        review.signer_address.as_deref(),
        review.inspect_context.as_ref(),
        profile,
        &opts,
    )?;
    if expected != *review {
        return Err(SdkError::new(
            SdkErrorCode::ReviewBindingMismatch,
            "review facts differ from transaction, refresh review before signing",
        ));
    }
    Ok(())
}

/// Canonical review binding — the single computation shared by build/prepare/attach/encode:
/// sha3-256 over domain + unsigned_body_hash + signer + sign_hash + codec profile hash + inspect context + canonical review digest (excludes `review_binding`); recomputable by anyone holding the review.
pub fn review_binding_of(
    review: &Review,
    unsigned_body_hash: &str,
    tx: &SdkTransaction,
    profile: &CodecProfile,
) -> String {
    let sign_hash = review
        .signer_address
        .as_deref()
        .and_then(|raw| Address::from_readable(raw, profile.context()).ok())
        .map(|signer| hex::encode(base::types::sign_hash_for(tx, &signer).0));
    let context = match &review.inspect_context {
        Some(context) => context.to_json_string().into_bytes(),
        None => Vec::new(),
    };
    let review_digest = audit::canonical_review_digest(review);
    audit::compute_review_binding(
        unsigned_body_hash,
        review.signer_address.as_deref(),
        sign_hash.as_deref(),
        &profile.profile_hash,
        &context,
        &review_digest,
    )
}

fn classify(grade: &str) -> Auditability {
    match grade {
        "structured" => Auditability::Structured,
        "branching" => Auditability::Branching,
        "opaque" => Auditability::Opaque,
        _ => Auditability::Full,
    }
}

/// `tx.inspect_report`: complete report without chain context; never fails on
/// expired heights or wrong chains.
pub fn inspect_report(
    body_hex: &str,
    signer_address: Option<&str>,
    profile: &CodecProfile,
    options: &crate::audit::DescribeOptions,
) -> Result<Review, SdkError> {
    let body = decode_body_hex(body_hex)?;
    let tx = decode_tx_with_profile(profile, &body)?;
    build_review(&tx, signer_address, None, profile, options)
}

/// `tx.inspect`: strict mode — the caller-provided chain context is bound into the review
/// binding and evaluated into facts (`expired_height`/`wrong_chain`), never review denials.
pub fn inspect(
    body_hex: &str,
    signer_address: Option<&str>,
    context: &InspectContext,
    profile: &CodecProfile,
    options: &crate::audit::DescribeOptions,
) -> Result<Review, SdkError> {
    let body = decode_body_hex(body_hex)?;
    let tx = decode_tx_with_profile(profile, &body)?;
    build_review(&tx, signer_address, Some(context), profile, options)
}

pub(crate) fn decode_body_hex(body_hex: &str) -> Result<Vec<u8>, SdkError> {
    hex::decode(body_hex.trim_start_matches("0x").trim_start_matches("0X"))
        .map_err(|_| SdkError::new(SdkErrorCode::ParseFailed, "body hex invalid"))
}

/// Strict hex decode into a fixed-size byte array (optional `0x` prefix);
/// the single helper for public keys/signatures/digests.
pub(crate) fn decode_hex_fixed<const N: usize>(
    raw: &str,
    code: SdkErrorCode,
    message: &'static str,
) -> Result<[u8; N], SdkError> {
    let digits = raw.trim_start_matches("0x").trim_start_matches("0X");
    sys::fixed_from_hex(digits.as_bytes()).map_err(|_| SdkError::new(code, message))
}

/// Signature entries for `tx.decode` (doc 14 §6.4). The low-level encode path
/// accepts appended entries and re-validates everything.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureEntry {
    pub public_key: String,
    pub signature: String,
}

/// `tx.decode`: strict structured codec output.
#[derive(Debug, Clone, PartialEq)]
pub struct TransactionJson {
    pub schema: String,
    pub tx_type: u8,
    pub timestamp: u64,
    pub main: String,
    /// Optional for callers constructing legacy-shaped values; decoded values
    /// always preserve the wire Single/List form.
    pub addrlist: Option<AddrOrList>,
    pub fee: String,
    pub gas_max: Option<u8>,
    pub id: String,
    pub hash: String,
    pub unsigned_body_hash: String,
    pub actions: Vec<crate::audit::ActionDesc>,
    pub signatures: Vec<SignatureEntry>,
}

pub use self::decode_transaction_json_with_profile as decode_transaction_json;
pub fn decode_transaction_json_with_profile(
    profile: &crate::CodecProfile,
    body_hex: &str,
    options: &crate::audit::DescribeOptions,
) -> Result<TransactionJson, SdkError> {
    let body = decode_body_hex(body_hex)?;
    let tx = decode_tx_with_profile(profile, &body)?;
    let mut actions = Vec::with_capacity(tx.actions().len());
    let addresses = tx.addrs();
    let mut desc_ctx = audit::DescriptionContext {
        addresses: &addresses,
        policy: profile.address_policy().clone(),
        asset_serials: vec![],
    };
    for (index, action) in tx.actions().iter().enumerate() {
        actions.push(audit::describe_in_context(
            action,
            index,
            &index.to_string(),
            0,
            options,
            &mut desc_ctx,
        )?);
    }
    let signatures = tx
        .signs()
        .iter()
        .map(|sign| SignatureEntry {
            public_key: hex::encode(sign.publickey),
            signature: hex::encode(sign.signature),
        })
        .collect();
    Ok(TransactionJson {
        schema: SCHEMA_TRANSACTION_JSON.to_owned(),
        tx_type: tx.ty(),
        timestamp: tx.timestamp().value(),
        main: tx.main().to_readable(),
        addrlist: tx.addrlist(),
        fee: tx.fee().to_fin_string(),
        gas_max: transport_gas_byte(&tx),
        id: hex::encode(tx.id().0),
        hash: hex::encode(tx.hash().0),
        unsigned_body_hash: crate::audit::unsigned_tx_hash(&tx)?,
        actions,
        signatures,
    })
}

/// `tx.encode`: rebuild a body from `tx.decode` output (doc 14 §6.4), re-validating action
/// json/signatures. The rebuilt body must reproduce the declared `id`, `hash` and `unsigned_body_hash` (fails with `transaction_json_mismatch`), and a provided review must cover it.
pub fn encode_transaction_json(
    transaction: &TransactionJson,
    review: Option<&Review>,
    profile: &CodecProfile,
) -> Result<crate::build::BuiltTransaction, SdkError> {
    use field::Sign;

    if transaction.schema != SCHEMA_TRANSACTION_JSON {
        return Err(SdkError::new(
            SdkErrorCode::UnsupportedSchema,
            format!(
                "unsupported transaction json schema {:?}",
                transaction.schema
            ),
        ));
    }

    let main =
        Address::from_readable(&transaction.main, profile.context()).map_err(SdkError::from)?;
    let fee = field::Amount::from(&transaction.fee).map_err(SdkError::from)?;
    let fee_fin = fee.to_fin_string();
    let mut actions = Vec::with_capacity(transaction.actions.len());
    for desc in &transaction.actions {
        // `TransactionJson` carries actions as wire hex (`raw`); action JSON
        // views come from `ToJSON`.
        let wire = hex::decode(&desc.raw)
            .map_err(|_| SdkError::new(SdkErrorCode::ParseFailed, "action raw must be wire hex"))?;
        let action = crate::codec::decode_action_exact(&wire, profile.context())
            .map_err(SdkError::from)
            .map_err(|e| {
                SdkError::with_detail(
                    SdkErrorCode::UnsupportedSchema,
                    format!("action kind {} failed to re-encode from wire", desc.kind),
                    crate::json::obj(vec![
                        crate::json::kv("action_index", desc.index.to_string()),
                        crate::json::kv("action_kind", desc.kind.to_string()),
                        crate::json::kv("error", crate::json::q(&e.message)),
                    ]),
                )
            })?;
        if desc.kind != action.kind()
            || desc
                .json
                .as_ref()
                .is_some_and(|json| *json != crate::selection::legacy_json(&action))
        {
            return Err(SdkError::new(
                SdkErrorCode::TransactionJsonMismatch,
                "action kind or JSON differs from wire bytes",
            ));
        }
        actions.push(action);
    }
    let mut signs = Vec::with_capacity(transaction.signatures.len());
    for entry in &transaction.signatures {
        let publickey: [u8; 33] = decode_hex_fixed(
            &entry.public_key,
            SdkErrorCode::InvalidPublicKey,
            "signature public key must be 33-byte hex",
        )?;
        let signature: [u8; 64] = decode_hex_fixed(
            &entry.signature,
            SdkErrorCode::BadSignature,
            "signature must be 64-byte hex",
        )?;
        // codec::build checks the complete key list before inserting any signature.
        signs.push(Sign {
            publickey: publickey.into(),
            signature: signature.into(),
        });
    }

    // Build via the protocol's standard-tx constructor (signatures inserted
    // mechanically), then re-decode for the round-trip invariant.
    let spec = sdk_core::TxSpec::new(
        transaction.tx_type,
        main,
        fee,
        transaction.timestamp,
        transaction.gas_max.unwrap_or(0),
        actions,
    );
    let encoded =
        crate::codec::build(spec, transaction.addrlist.clone(), signs, profile.context())?;
    let decoded = decode_tx_with_profile(profile, &encoded)?;
    let body_hex = hex::encode(&encoded);
    // Round-trip invariant: rebuilding a decode output must reproduce it.
    if decoded.encode() != encoded {
        return Err(SdkError::new(
            SdkErrorCode::ParseFailed,
            "encoded body failed the round-trip invariant",
        ));
    }
    let unsigned_body_hash = crate::audit::unsigned_tx_hash(&decoded)?;
    // Integrity gate: the rebuilt body must reproduce the declared id and hash,
    // or action-json tampering would silently emit a different transaction.
    if hex::encode(decoded.id().0) != transaction.id
        || hex::encode(decoded.hash().0) != transaction.hash
    {
        return Err(SdkError::new(
            SdkErrorCode::TransactionJsonMismatch,
            "transaction id or hash does not match the encoded body",
        ));
    }
    if unsigned_body_hash != transaction.unsigned_body_hash {
        return Err(SdkError::with_detail(
            SdkErrorCode::TransactionJsonMismatch,
            "rebuilt body does not match the declared unsigned_body_hash",
            crate::json::obj(vec![
                crate::json::kv("expected", crate::json::q(&transaction.unsigned_body_hash)),
                crate::json::kv("actual", crate::json::q(&unsigned_body_hash)),
            ]),
        ));
    }
    // When a review is supplied, its binding must cover the rebuilt body
    // (same chain as attach_signature); no signer is bound on this path.
    if let Some(review) = review {
        crate::attach::verify_review(review, &unsigned_body_hash, None, decoded.as_ref(), profile)?;
    }
    Ok(crate::build::BuiltTransaction {
        schema: crate::schema::SCHEMA_BUILT_TRANSACTION.to_owned(),
        tx_type: transaction.tx_type,
        timestamp: transaction.timestamp,
        main: main.to_readable(),
        fee: fee_fin,
        id: hex::encode(decoded.id().0),
        hash: hex::encode(decoded.hash().0),
        unsigned_body_hash,
        body: body_hex,
    })
}
