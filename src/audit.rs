//! Action descriptors and review bindings (Hacash SDK, doc 14 §5/§6).
//! Transport-11 audit grades are associated with the Next wire kinds in selection.rs.

use base::action::ActionConf;
use field::Encode;
use sdk_core::SdkAction;

use crate::error::{SdkError, SdkErrorCode};
use crate::json::SdkJsonTo;

pub use crate::schema::{
    DOMAIN_REVIEW_BINDING, DOMAIN_UNSIGNED_BODY, SCHEMA_ACTION_DESC, SCHEMA_TRANSFER_DESC,
};

/// Tagged asset payload (doc 14 §4.7): HAC/SAT/HACD keep their distinct wire
/// shapes; only protocol Asset collapses to serial + atoms.
#[derive(Debug, Clone, PartialEq)]
pub enum PayloadDesc {
    Hac { amount: String },
    Satoshi { atoms: String },
    Hacd { count: u32, names: Vec<String> },
    Asset { serial: String, atoms: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct TransferDesc {
    pub schema: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub payload: PayloadDesc,
}

/// Auditability grades (plan 13 §1, doc 14 §4.8). `branching`/`opaque` are
/// audit facts, never decode failures and never automatic signing denials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auditability {
    Full,
    Structured,
    Branching,
    Opaque,
}

/// Graded action facts (by schema — the stable wire identity); classes and the blob flag are
/// schema-declared, and `classify_auditability` fails closed for any unregistered name.
fn schema_of(name: &str) -> Option<&'static crate::selection::LegacyAction> {
    crate::selection::action_schema_named(name)
}

/// Classify an action kind by its schema-declared class; unregistered kinds
/// default to opaque with a note (fail-closed).
pub fn classify_auditability(name: &str) -> (Auditability, Option<&'static str>) {
    match schema_of(name).map(|schema| schema.audit_class) {
        Some(field::AuditClass::Full) => (Auditability::Full, None),
        Some(field::AuditClass::Structured) => (Auditability::Structured, None),
        Some(field::AuditClass::Branching) => (Auditability::Branching, None),
        Some(field::AuditClass::Opaque) => (Auditability::Opaque, None),
        _ => (
            Auditability::Opaque,
            Some("action kind is not graded by the SDK audit table; treat as opaque"),
        ),
    }
}

impl Auditability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Auditability::Full => "full",
            Auditability::Structured => "structured",
            Auditability::Branching => "branching",
            Auditability::Opaque => "opaque",
        }
    }

    /// Worst of two grades (used to lift the top-level review grade).
    pub fn worse(a: Auditability, b: Auditability) -> Auditability {
        use Auditability::*;
        match (a, b) {
            (Opaque, _) | (_, Opaque) => Opaque,
            (Branching, _) | (_, Branching) => Branching,
            (Structured, _) | (_, Structured) => Structured,
            _ => Full,
        }
    }
}

pub fn scope_name(scope: base::ActScope) -> &'static str {
    use base::ActScope;
    if scope.is_guard() {
        "guard"
    } else if scope == ActScope::CALL || scope == ActScope::CALL_ONLY {
        "call"
    } else if scope == ActScope::AST {
        "ast"
    } else {
        "top"
    }
}

fn addr_or_ptr_desc(ptr: Option<&field::AddrOrPtr>) -> Option<String> {
    match ptr {
        Some(field::AddrOrPtr::Addr(addr)) => Some(addr.to_readable()),
        // Address-table pointers resolve against the tx addrlist; a
        // pointer without the list is left unresolved in M1.
        Some(field::AddrOrPtr::Ptr(_)) => None,
        None => None,
    }
}

fn payload_desc(asset: &base::action::TransferAsset) -> PayloadDesc {
    match asset {
        base::action::TransferAsset::Hac(amount) => PayloadDesc::Hac {
            amount: amount.to_fin_string(),
        },
        base::action::TransferAsset::Sat(satoshi) => PayloadDesc::Satoshi {
            atoms: satoshi.uint().to_string(),
        },
        base::action::TransferAsset::Diamond(list) => PayloadDesc::Hacd {
            count: list.length() as u32,
            names: list
                .as_list()
                .iter()
                .map(|name| name.to_readable())
                .collect(),
        },
        base::action::TransferAsset::Asset(asset) => PayloadDesc::Asset {
            serial: asset.serial.uint().to_string(),
            atoms: asset.amount.uint().to_string(),
        },
    }
}

/// Per-action describe knobs (Hacash SDK §6.5). Each switch independently
/// controls one output facet so callers can trim payload and decompile load:
/// `description` is the schema-declared one-line text, `json` the canonical
/// field-level JSON (can be large for contract deploy/update), `code` the VM
/// code metadata of code-carrying actions (`contract_main_call`, `p2sh`).
/// All default on; `tx.inspect` / `tx.decode` / `action.describe` accept a
/// `describe` object with any subset of these keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescribeOptions {
    pub with_description: bool,
    pub with_json: bool,
    pub with_code: bool,
}

impl Default for DescribeOptions {
    fn default() -> Self {
        Self {
            with_description: true,
            with_json: true,
            with_code: true,
        }
    }
}

impl DescribeOptions {
    pub(crate) fn from_json_pairs(pairs: &[(&str, &str)]) -> Result<Self, SdkError> {
        let mut opts = Self::default();
        for (key, value) in pairs {
            let parsed = match value.trim() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(crate::jsonparse::parse_failed(format!(
                        "describe field {key} must be a boolean"
                    )));
                }
            };
            match *key {
                "description" => opts.with_description = parsed,
                "json" => opts.with_json = parsed,
                "code" => opts.with_code = parsed,
                _ => {
                    return Err(SdkError::new(
                        SdkErrorCode::UnknownField,
                        format!("describe field {key} is unknown"),
                    ));
                }
            }
        }
        Ok(opts)
    }
}

/// Diamond and asset facts of a TEX bundle action (kind 22 `TexCellExecute`
/// and its kind-23 `TexCellRepeat` wrapper): the bundle's cells move diamonds
/// and assets for the authorizer and -- through directed gets -- also from the
/// transaction signers, so policy caps and asset-serial reviews must see them.
/// `None` on every other action kind.
#[derive(Debug, Clone, PartialEq)]
pub struct TexCellDesc {
    /// Total named diamonds across `DiaPay`/`DirectedDiaPay`/`DirectedDiaGet`
    /// cells (`DiaGet` is count-only and carries no names). Counted for one
    /// copy of the cells and never multiplied by `times` — named-diamond
    /// cells cannot repeat.
    pub diamond_names: u32,
    /// Distinct asset serials across asset cells (pay/get/directed/condition).
    pub asset_serials: Vec<String>,
    /// Execution count the taker chose: `None` on kind 22 (always one), the
    /// repeat's `times` on kind 23 (always ≥ 2 — decode refuses lower). Bound
    /// by the envelope signature, not the maker's — wallets must surface this
    /// as "may replay up to N times".
    pub times: Option<u32>,
    /// Gross signer flows if every repetition succeeds. Absent for kind 22.
    pub totals: Option<TexTotals>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TexTotals {
    pub paid: Vec<TexAmount>,
    pub received: Vec<TexAmount>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TexAmount {
    /// zhu, sat, hacd or asset (atoms of the specified serial).
    pub unit: String,
    pub serial: Option<String>,
    pub amount: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Unit {
    Zhu,
    Sat,
    Hacd,
    Asset(u64),
}

impl Unit {
    fn amount(self, value: u128) -> TexAmount {
        let (unit, serial) = match self {
            Self::Zhu => ("zhu", None),
            Self::Sat => ("sat", None),
            Self::Hacd => ("hacd", None),
            Self::Asset(n) => ("asset", Some(n.to_string())),
        };
        TexAmount {
            unit: unit.into(),
            serial,
            amount: value.to_string(),
        }
    }
}

fn repeat_totals(cells: &[protocol::tex::TexCell], times: u32) -> TexTotals {
    use protocol::tex::TexCell::*;
    // A u8 cell count * u64 atoms * u16 repetitions fits in u128.
    // Keep first-seen order on each side, including opposing flows of one asset.
    let mut paid: Vec<(Unit, u128)> = Vec::new();
    let mut received = Vec::new();
    for cell in cells {
        let (side, unit, value) = match cell {
            ZhuPay { haczhu } | DirectedZhuPay { haczhu, .. } => {
                (&mut paid, Unit::Zhu, haczhu.uint())
            }
            ZhuGet { haczhu } | DirectedZhuGet { haczhu, .. } => {
                (&mut received, Unit::Zhu, haczhu.uint())
            }
            SatPay { satnum } | DirectedSatPay { satnum, .. } => {
                (&mut paid, Unit::Sat, satnum.uint())
            }
            SatGet { satnum } | DirectedSatGet { satnum, .. } => {
                (&mut received, Unit::Sat, satnum.uint())
            }
            DiaGet { dianum } => (&mut received, Unit::Hacd, u64::from(*dianum)),
            AssetPay { asset } | DirectedAssetPay { asset, .. } => (
                &mut paid,
                Unit::Asset(asset.serial.uint()),
                asset.amount.uint(),
            ),
            AssetGet { asset } | DirectedAssetGet { asset, .. } => (
                &mut received,
                Unit::Asset(asset.serial.uint()),
                asset.amount.uint(),
            ),
            // Conditions do not move funds. Named diamonds cannot repeat.
            _ => continue,
        };
        let delta = u128::from(value) * u128::from(times);
        if let Some((_, total)) = side.iter_mut().find(|(key, _)| *key == unit) {
            *total += delta;
        } else {
            side.push((unit, delta));
        }
    }
    let amounts = |side: Vec<(Unit, u128)>| side.into_iter().map(|(u, n)| u.amount(n)).collect();
    TexTotals {
        paid: amounts(paid),
        received: amounts(received),
    }
}

/// Extract the review facts of a kind-22 bundle or its kind-23 repeat wrapper.
pub fn tex_review_facts(action: &SdkAction) -> Option<TexCellDesc> {
    let (cells, times) = match action {
        SdkAction::TexCellExecute(tex) => (tex.cells(), None),
        SdkAction::TexCellRepeat(rep) => (
            rep.cells.as_list().as_slice(),
            Some(rep.times_count() as u32),
        ),
        _ => return None,
    };
    let mut diamond_names = 0u32;
    let mut asset_serials: Vec<String> = Vec::new();
    for cell in cells {
        match cell {
            protocol::tex::TexCell::DiaPay { diamonds }
            | protocol::tex::TexCell::DirectedDiaPay { diamonds, .. }
            | protocol::tex::TexCell::DirectedDiaGet { diamonds, .. } => {
                diamond_names = diamond_names.saturating_add(diamonds.length() as u32);
            }
            protocol::tex::TexCell::AssetPay { asset }
            | protocol::tex::TexCell::AssetGet { asset }
            | protocol::tex::TexCell::DirectedAssetPay { asset, .. }
            | protocol::tex::TexCell::DirectedAssetGet { asset, .. }
            | protocol::tex::TexCell::CondAssetAtMost { asset }
            | protocol::tex::TexCell::CondAssetAtLeast { asset }
            | protocol::tex::TexCell::CondAssetEq { asset } => {
                let serial = asset.serial.uint().to_string();
                if !asset_serials.contains(&serial) {
                    asset_serials.push(serial);
                }
            }
            _ => {}
        }
    }
    Some(TexCellDesc {
        diamond_names,
        asset_serials,
        times,
        totals: times.map(|n| repeat_totals(cells, n)),
    })
}

/// A reference retains its wire identity even if no transaction table is supplied.
#[derive(Debug, Clone, PartialEq)]
pub struct AddressRef {
    pub field: String,
    pub kind: String,
    pub index: Option<u8>,
    pub address: Option<String>,
}

pub(crate) struct DescriptionContext<'a> {
    pub policy: chain_policy::ChainPolicy,
    pub addresses: &'a [field::Address],
    pub asset_serials: Vec<u64>,
}

impl DescriptionContext<'_> {
    fn reference(&self, field: String, raw: Option<&field::AddrOrPtr>) -> AddressRef {
        use field::AddrOrPtr::*;
        let (kind, index, address) = match raw {
            Some(Addr(a)) => ("address", None, Some(a)),
            Some(Ptr(i)) => ("pointer", Some(*i), self.addresses.get(*i as usize)),
            None => ("implicit_main", None, self.addresses.first()),
        };
        AddressRef {
            field,
            kind: kind.into(),
            index,
            address: address.map(|a| a.to_readable()),
        }
    }

    fn record_asset(&mut self, serial: u64) {
        if !self.asset_serials.contains(&serial) {
            self.asset_serials.push(serial);
        }
    }
}

fn directed_refs(
    ctx: &DescriptionContext,
    cells: &[protocol::tex::TexCell],
    refs: &mut Vec<AddressRef>,
) {
    use protocol::tex::TexCell::*;
    for (i, cell) in cells.iter().enumerate() {
        let (key, target) = match cell {
            DirectedZhuPay { to, .. }
            | DirectedSatPay { to, .. }
            | DirectedDiaPay { to, .. }
            | DirectedAssetPay { to, .. } => ("to", to),
            DirectedZhuGet { from, .. }
            | DirectedSatGet { from, .. }
            | DirectedDiaGet { from, .. }
            | DirectedAssetGet { from, .. } => ("from", from),
            _ => continue,
        };
        refs.push(ctx.reference(format!("cells.{i}.{key}"), Some(target)));
    }
}

/// One action in the review tree. `path` is the nested index path ("0", "1/2").
/// AST control-flow children are collected into `children` when present.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionDesc {
    pub schema: String,
    pub index: usize,
    pub path: String,
    pub kind: u16,
    pub name: Option<String>,
    pub scope: String,
    pub raw: String,
    pub protocol_valid: bool,
    pub auditability: String,
    pub audit_notes: Vec<String>,
    /// Schema-declared one-line description (`base::Action::description`),
    /// e.g. "Run main code (bytecode, 3 bytes)". Omitted when `with_description=false`.
    pub description: Option<String>,
    /// Canonical field-level JSON (registry `to_json` view), e.g. the full
    /// contract structure for deploy/update. Omitted when `with_json=false`.
    pub json: Option<String>,
    /// VM code metadata for code-carrying actions (single-code payloads such
    /// as `contract_main_call` / `p2sh`); multi-code payloads (deploy/update)
    /// expose their per-function code through `json`. Omitted when
    /// `with_code=false` or the action carries no single code payload.
    pub code: Option<ActionCodeDesc>,
    pub transfer: Option<TransferDesc>,
    pub children: Option<Vec<ActionDesc>>,
    /// Schema-declared blob fact (opaque byte-carrier action such as
    /// `tx_message`/`tx_blob`); `policy.deny_blob` reads it directly.
    pub blob: bool,
    /// TEX bundle facts (diamond names / asset serials / repeat times) for
    /// kind-22/23 actions; `policy.max_diamond_names` reads the count,
    /// `tx.inspect` the serials.
    pub tex: Option<TexCellDesc>,
    pub references: Option<Vec<AddressRef>>,
    pub deployed_address: Option<String>,
}

/// VM code metadata of a code-carrying action (schema `hacash.sdk/action-desc@3`
/// `code` field). `codeconf` is a full code configuration (0 = bytecode,
/// 1 = irnode); reserved bits must be zero. `codes_preview` is the first
/// up-to-64 bytes hex (identity without echoing a large payload).
#[derive(Debug, Clone, PartialEq)]
pub struct ActionCodeDesc {
    pub codeconf: u8,
    pub code_type: u8,
    pub code_type_name: String,
    pub codes_len: usize,
    pub codes_hash: String,
    pub codes_preview: String,
}

/// `code_type` names for a full `codeconf` byte. `CodeConf::parse` is the only
/// type check: reserved bits and unknown types are errors, never masked.
pub fn code_type_name(raw: u8) -> Result<(&'static str, u8), SdkError> {
    let conf = vmwire::rt::CodeConf::parse(raw).map_err(|e| {
        SdkError::new(
            SdkErrorCode::ParseFailed,
            format!("invalid codeconf {raw}: {e}"),
        )
    })?;
    Ok(match conf.code_type() {
        vmwire::rt::CodeType::Bytecode => ("bytecode", 0),
        vmwire::rt::CodeType::IRNode => ("irnode", 1),
        vmwire::rt::CodeType::RV64IM => ("rv64im", 2),
    })
}

/// Build the code metadata of a decoded action, or `None` when the action
/// carries no single code payload (multi-code contract deploy/update expose
/// their structure through the canonical `json` view instead).
fn action_code(action: &SdkAction) -> Option<(u8, &[u8])> {
    match action {
        SdkAction::ContractMainCall(c) => Some((c.codeconf.uint(), c.codes.as_vec())),
        SdkAction::P2SHScriptProve(c) => Some((c.codeconf.uint(), c.lockbox.as_vec())),
        _ => None,
    }
}
fn action_code_desc(action: &SdkAction) -> Result<Option<ActionCodeDesc>, SdkError> {
    let Some((codeconf, codes)) = action_code(action) else {
        return Ok(None);
    };
    let (type_name, type_id) = code_type_name(codeconf)?;
    let preview_len = codes.len().min(64);
    Ok(Some(ActionCodeDesc {
        codeconf,
        code_type: type_id,
        code_type_name: type_name.to_owned(),
        codes_len: codes.len(),
        codes_hash: hex::encode(sys::calculate_hash(&codes)),
        codes_preview: hex::encode(&codes[..preview_len]),
    }))
}

pub fn describe_action(
    action: &SdkAction,
    index: usize,
    path: &str,
    depth: usize,
    options: &DescribeOptions,
    policy: &chain_policy::ChainPolicy,
) -> Result<ActionDesc, SdkError> {
    describe_in_context(
        action,
        index,
        path,
        depth,
        options,
        &mut DescriptionContext {
            policy: policy.clone(),
            addresses: &[],
            asset_serials: vec![],
        },
    )
}

pub(crate) fn describe_in_context(
    action: &SdkAction,
    index: usize,
    path: &str,
    depth: usize,
    options: &DescribeOptions,
    ctx: &mut DescriptionContext,
) -> Result<ActionDesc, SdkError> {
    if let Some((raw, _)) = action_code(action) {
        code_type_name(raw)?;
    }
    let kind = action.kind();
    let mut notes = Vec::new();
    let children = collect_children(action, path, depth, options, &mut notes, ctx)?;
    let mut refs = Vec::new();
    let mut deployed_address = None;
    let tex = tex_review_facts(action);
    if let Some(tex) = &tex {
        for serial in &tex.asset_serials {
            if let Ok(n) = serial.parse() {
                ctx.record_asset(n);
            }
        }
    }
    match action {
        SdkAction::BalanceFloor(floor) => {
            refs.push(ctx.reference("addr".into(), Some(&floor.addr)));
            for asset in floor.assets.as_list() {
                ctx.record_asset(asset.serial.uint());
            }
        }
        SdkAction::RequiredSigners(list) => {
            for (i, signer) in list.signers.as_list().iter().enumerate() {
                refs.push(ctx.reference(format!("signers.{i}"), Some(signer)));
            }
        }
        SdkAction::TexCellExecute(bundle) => directed_refs(ctx, bundle.cells(), &mut refs),
        SdkAction::TexCellRepeat(bundle) => directed_refs(ctx, bundle.cells.as_list(), &mut refs),
        SdkAction::ContractDeploy(deploy) => {
            deployed_address = ctx
                .addresses
                .first()
                .map(|main| -> sys::Ret<_> {
                    Ok(
                        vmwire::rt::ContractAddress::calculate(main, &deploy.nonce, &ctx.policy)?
                            .to_addr()
                            .to_readable(),
                    )
                })
                .transpose()?;
        }
        _ => {}
    }
    let name = crate::selection::action_schema(kind).map(|schema| schema.name);
    let (auditability, grade_note) = classify_auditability(name.unwrap_or(""));
    if let Some(note) = grade_note {
        notes.push(note.to_owned());
    }
    let transfer = action.declared_intent().map(|intent| {
        refs.push(ctx.reference("from".into(), intent.from.as_ref()));
        refs.push(ctx.reference("to".into(), intent.to.as_ref()));
        if let base::action::TransferAsset::Asset(asset) = &intent.asset {
            ctx.record_asset(asset.serial.uint());
        }
        TransferDesc {
            schema: SCHEMA_TRANSFER_DESC.to_owned(),
            from: addr_or_ptr_desc(intent.from.as_ref()),
            to: addr_or_ptr_desc(intent.to.as_ref()),
            payload: payload_desc(&intent.asset),
        }
    });
    let code = if options.with_code {
        let carries_code = crate::selection::action_schema(kind)
            .map(|schema| schema.has_code)
            .unwrap_or(false);
        if carries_code {
            action_code_desc(action)?
        } else {
            None
        }
    } else {
        None
    };
    // Preserve transport-11 wording independently of the JSON and code options.
    let description = if options.with_description {
        Some(crate::description::render(action))
    } else {
        None
    };
    let json = if options.with_json {
        Some(crate::selection::legacy_json(action))
    } else {
        None
    };
    Ok(ActionDesc {
        schema: SCHEMA_ACTION_DESC.to_owned(),
        index,
        path: path.to_owned(),
        kind,
        name: name.map(str::to_owned),
        scope: scope_name(action.scope()).to_owned(),
        raw: hex::encode(action.encode()),
        protocol_valid: true,
        auditability: auditability.as_str().to_owned(),
        audit_notes: notes,
        description,
        json,
        code,
        transfer,
        children,
        blob: crate::selection::action_schema(kind)
            .map(|schema| schema.blob)
            .unwrap_or(false),
        tex,
        deployed_address,
        references: (!refs.is_empty()).then_some(refs),
    })
}

/// `action.describe`: describe a single raw action wire independently of any
/// transaction body — the on-demand detail entry for signature pages and
/// long-code viewers. Same `DescribeOptions` knobs as `tx.inspect`/`tx.decode`.
pub use self::describe_single_with_profile as describe_single;
pub fn describe_single_with_profile(
    profile: &crate::CodecProfile,
    action_hex: &str,
    options: &DescribeOptions,
) -> Result<ActionDesc, SdkError> {
    let wire = crate::inspect::decode_body_hex(action_hex)?;
    let action = crate::codec::decode_action_exact(&wire, profile.context())?;
    describe_action(&action, 0, "0", 0, options, profile.address_policy())
}

/// Collect nested control-flow children via `Action::nested_actions`; depth overflow or a
/// schema-declared `branching` action without a walker is an audit note (fail-closed), never a decode failure.
fn collect_children(
    action: &SdkAction,
    parent_path: &str,
    depth: usize,
    options: &DescribeOptions,
    notes: &mut Vec<String>,
    ctx: &mut DescriptionContext,
) -> Result<Option<Vec<ActionDesc>>, SdkError> {
    match action.nested() {
        Some(nested) => {
            let next_depth = match depth.checked_add(nested.depth_inc) {
                Some(d) => d,
                None => {
                    notes.push("ast tree depth overflow".to_owned());
                    return Ok(None);
                }
            };
            // The chain-specific depth limit is evaluated by topology_facts.
            // Never silently skip a subtree when reporting facts to signing policy.
            if next_depth > 64 {
                return Err(SdkError::new(
                    SdkErrorCode::ParseFailed,
                    "AST review depth exceeds 64",
                ));
            }
            let multi = nested.branches.len() > 1;
            let mut list = Vec::new();
            for (branch_idx, branch) in nested.branches.iter().enumerate() {
                for (idx, child) in branch.iter().enumerate() {
                    let local_path = if multi {
                        format!("{branch_idx}/{idx}")
                    } else {
                        idx.to_string()
                    };
                    let path = format!("{parent_path}/{local_path}");
                    list.push(describe_in_context(
                        *child, idx, &path, next_depth, options, ctx,
                    )?);
                }
            }
            Ok(Some(list))
        }
        None => {
            if crate::selection::action_schema(action.kind()).map(|s| s.audit_class)
                == Some(field::AuditClass::Branching)
            {
                notes.push(format!(
                    "branching action kind {} has no nested_actions walker",
                    action.kind()
                ));
            }
            Ok(None)
        }
    }
}

/// sha3-256 digest of the canonical unsigned body (signature set removed).
/// Domain-frozen at ABI major 2 (doc 14 §6.2); the single computation every path funnels through.
pub use self::unsigned_body_hash_bytes_with_profile as unsigned_body_hash_bytes;
pub fn unsigned_body_hash_bytes_with_profile(
    profile: &crate::CodecProfile,
    body: &[u8],
) -> Result<String, SdkError> {
    let tx = crate::inspect::decode_tx_with_profile(profile, body)?;
    unsigned_tx_hash(&tx)
}

pub(crate) fn unsigned_tx_hash(tx: &sdk_core::SdkTransaction) -> Result<String, SdkError> {
    let unsigned = crate::inspect::encode_without_signs(tx)?;
    let mut data = Vec::with_capacity(DOMAIN_UNSIGNED_BODY.len() + unsigned.len());
    data.extend_from_slice(DOMAIN_UNSIGNED_BODY);
    data.extend_from_slice(&unsigned);
    Ok(hex::encode(sys::calculate_hash(data)))
}

/// sha3-256 digest of the canonical unsigned body (hex body input; the `0x`
/// prefix is tolerated like `decode_body_hex`).
pub use self::unsigned_body_hash_with_profile as unsigned_body_hash;
pub fn unsigned_body_hash_with_profile(
    profile: &crate::CodecProfile,
    body_hex: &str,
) -> Result<String, SdkError> {
    let body = hex::decode(body_hex.trim_start_matches("0x").trim_start_matches("0X"))
        .map_err(|_| SdkError::new(SdkErrorCode::ParseFailed, "body hex invalid"))?;
    unsigned_body_hash_bytes_with_profile(profile, &body)
}

/// sha3-256 over domain + unsigned_body_hash + signer + sign_hash + codec_profile_hash +
/// inspect context + canonical review digest (excludes `review_binding` and non-deterministic display text).
pub fn compute_review_binding(
    unsigned_body_hash: &str,
    signer: Option<&str>,
    sign_hash: Option<&str>,
    codec_profile_hash: &str,
    context: &[u8],
    review_digest: &str,
) -> String {
    let mut data = Vec::new();
    data.extend_from_slice(DOMAIN_REVIEW_BINDING);
    data.extend_from_slice(unsigned_body_hash.as_bytes());
    data.push(0);
    data.extend_from_slice(signer.unwrap_or("").as_bytes());
    data.push(0);
    data.extend_from_slice(sign_hash.unwrap_or("").as_bytes());
    data.push(0);
    data.extend_from_slice(codec_profile_hash.as_bytes());
    data.push(0);
    data.extend_from_slice(context);
    data.push(0);
    data.extend_from_slice(review_digest.as_bytes());
    hex::encode(sys::calculate_hash(data))
}

/// Canonical digest of a review payload: the review JSON with `review_binding`
/// removed; hand-written serialization (field order + skip None), no serde_json.
pub fn canonical_review_digest(review: &crate::inspect::Review) -> String {
    let mut copy = review.clone();
    copy.review_binding.clear();
    let canonical = copy.to_json_string();
    hex::encode(sys::calculate_hash(canonical.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every registered action kind must grade through its schema-declared
    /// class, so none falls back to the ungraded note.
    #[test]
    fn every_registered_kind_has_a_schema_declared_audit_class() {
        let names: Vec<&str> = crate::selection::ACTIONS.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), 36, "SDK capability profile changed");
        for name in &names {
            let (_, note) = classify_auditability(name);
            assert!(
                note.is_none(),
                "action {name} has no schema-declared audit class"
            );
        }
    }

    /// The schema-declared blob flag must be exactly the two opaque
    /// byte-carrier actions; anything else fails here.
    #[test]
    fn blob_class_is_exactly_message_and_blob() {
        let schemas = crate::selection::ACTIONS;
        let blobs: Vec<&str> = schemas.iter().filter(|s| s.blob).map(|s| s.name).collect();
        assert_eq!(blobs, vec!["message", "blob"]);
    }

    #[test]
    fn known_grades_are_stable() {
        assert_eq!(
            classify_auditability("transfer_hac_to"),
            (Auditability::Full, None)
        );
        assert_eq!(
            classify_auditability("ast_select"),
            (Auditability::Branching, None)
        );
        assert_eq!(
            classify_auditability("contract_deploy"),
            (Auditability::Structured, None)
        );
        assert_eq!(
            classify_auditability("contract_main_call"),
            (Auditability::Opaque, None)
        );
        assert!(classify_auditability("brand_new_kind").0 == Auditability::Opaque);
    }

    #[test]
    fn maincall_description_names_code_type_and_length() {
        let action = SdkAction::ContractMainCall(vmwire::contract::ContractMainCall {
            codes: field::BytesW2::from(vec![1, 2, 3]).unwrap(),
            marks: Default::default(),
            codeconf: Default::default(),
        });
        let desc = describe_action(
            &action,
            0,
            "0",
            0,
            &DescribeOptions::default(),
            &hacash_params::address_policy(),
        )
        .unwrap();
        assert_eq!(
            desc.description.as_deref(),
            Some("Run main code (bytecode, 3 bytes)")
        );
    }

    #[test]
    fn invalid_codeconf_is_not_masked_and_describe_fails() {
        let mut action = vmwire::contract::ContractMainCall::new(
            Default::default(),
            Default::default(),
            Default::default(),
        );
        action.codeconf = field::Uint1::from(4);
        let action = SdkAction::ContractMainCall(action);
        assert_eq!(
            crate::description::render(&action),
            "Run main code (invalid codeconf 4, 0 bytes)"
        );
        let err = describe_action(
            &action,
            0,
            "0",
            0,
            &DescribeOptions::default(),
            &hacash_params::address_policy(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid codeconf 4"), "{err}");
        assert!(code_type_name(1).unwrap().0 == "irnode");
        assert!(code_type_name(2).unwrap().0 == "rv64im");
        assert!(code_type_name(3).is_err());
    }

    /// The AST control-flow walkers must stay complete over the registered branching actions
    /// (`ast_select`/`ast_if`); a missing walker is a fail-closed note, not a silent child drop.
    #[test]
    fn ast_control_flow_kinds_collect_children() {
        use sdk_core::{AstIf, AstSelect};
        let transfer = SdkAction::TransferHacTo(protocol::TransferHacTo::new(
            field::AddrOrPtr::Addr(field::Address::from(
                *sys::Account::create_by("123456").unwrap().address(),
            )),
            field::Amount::from("1:244").unwrap(),
        ));
        let select = AstSelect::new(1, 1, vec![transfer.clone()]).unwrap();
        let select = SdkAction::AstSelect(select);
        let desc = describe_action(
            &select,
            0,
            "0",
            0,
            &DescribeOptions::default(),
            &hacash_params::address_policy(),
        )
        .unwrap();
        let children = desc.children.expect("ast_select collects children");
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].path, "0/0");
        assert_eq!(children[0].name.as_deref(), Some("transfer_hac_to"));

        let ast_if = AstIf::new(
            AstSelect::new(1, 1, vec![transfer.clone()]).unwrap(),
            AstSelect::new(1, 1, vec![transfer.clone()]).unwrap(),
            AstSelect::new(1, 1, vec![transfer.clone()]).unwrap(),
        );
        let ast_if = SdkAction::AstIf(ast_if);
        let desc = describe_action(
            &ast_if,
            0,
            "0",
            0,
            &DescribeOptions::default(),
            &hacash_params::address_policy(),
        )
        .unwrap();
        let children = desc.children.expect("ast_if collects children");
        assert_eq!(children.len(), 3);
        assert_eq!(children[0].path, "0/0/0");
        assert_eq!(children[2].path, "0/2/0");
    }

    /// `ActScope::AST` is shared by non-control-flow actions; the fail-closed
    /// note must key off the `branching` class, never the scope constant.
    #[test]
    fn non_branching_ast_scope_actions_have_no_missing_walker_note() {
        let maincall = SdkAction::ContractMainCall(vmwire::contract::ContractMainCall::new(
            Default::default(),
            Default::default(),
            Default::default(),
        ));
        let desc = describe_action(
            &maincall,
            0,
            "0",
            0,
            &DescribeOptions::default(),
            &hacash_params::address_policy(),
        )
        .unwrap();
        assert!(desc.children.is_none());
        assert!(
            desc.audit_notes
                .iter()
                .all(|n| !n.contains("nested_actions") && !n.contains("children collection")),
            "spurious walker note on a non-branching action: {:?}",
            desc.audit_notes
        );
    }
}

// ================================ describe options / action.describe tests ================================

#[cfg(test)]
fn maincall_body() -> String {
    // Minimal bytecode: push 1, return (END). The codec-only SDK build has no
    // fitsh compiler; the code payload just needs to be wire-legal.
    let codes = vec![0x25u8, 0xef];
    let built = crate::build::build_transaction(
        &crate::CodecProfile::mainnet(),
        &crate::build::TransactionSpec {
            schema: None,
            tx_type: 3,
            main: "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9".to_owned(),
            fee: "1:244".to_owned(),
            timestamp: Some(1_755_223_764),
            gas_max: None,
            addrlist: None,
            actions: vec![
                crate::build::ActionSpec::new(format!(
                    r#"{{"kind":44,"marks":"0x000000","codeconf":0,"codes":"0x{}"}}"#,
                    hex::encode(&codes)
                ))
                .expect("test action spec"),
            ],
        },
    )
    .unwrap();
    let decoded = crate::inspect::decode_transaction_json(
        &crate::CodecProfile::mainnet(),
        &built.body,
        &DescribeOptions::default(),
    )
    .unwrap();
    decoded.actions[0].raw.clone()
}

#[test]
fn describe_single_carries_description_json_and_code() {
    let raw = maincall_body();
    let desc = describe_single(
        &crate::CodecProfile::mainnet(),
        &raw,
        &DescribeOptions::default(),
    )
    .unwrap();
    assert_eq!(desc.name.as_deref(), Some("contract_main_call"));
    assert!(!desc.scope.is_empty());
    // description: schema-declared one-liner.
    let text = desc.description.as_deref().unwrap();
    assert!(text.contains("Run main code"), "description: {text}");
    // json: canonical field-level view.
    let json = desc.json.as_deref().unwrap();
    assert!(
        json.contains("\"kind\"") && json.contains("\"codes\""),
        "json: {json}"
    );
    // code: single-code payload metadata (bytecode type 0).
    let code = desc.code.as_ref().expect("maincall has code metadata");
    assert_eq!(code.code_type_name, "bytecode");
    assert!(code.codes_len > 0);
    assert_eq!(code.codes_hash.len(), 64);
}

#[test]
fn describe_options_independently_trim_facets() {
    let raw = maincall_body();
    let full = describe_single(
        &crate::CodecProfile::mainnet(),
        &raw,
        &DescribeOptions::default(),
    )
    .unwrap();
    let bare = describe_single(
        &crate::CodecProfile::mainnet(),
        &raw,
        &DescribeOptions {
            with_description: false,
            with_json: false,
            with_code: false,
        },
    )
    .unwrap();
    assert!(bare.description.is_none());
    assert!(bare.json.is_none());
    assert!(bare.code.is_none());

    let code_only = describe_single(
        &crate::CodecProfile::mainnet(),
        &raw,
        &DescribeOptions {
            with_description: false,
            with_json: false,
            with_code: true,
        },
    )
    .unwrap();
    assert!(code_only.code.is_some());
    assert!(code_only.json.is_none());

    // Toggling `code`/`json` off must not change the description text: the
    // wording is owned by the action definition, not the facet combination.
    let no_code = describe_single(
        &crate::CodecProfile::mainnet(),
        &raw,
        &DescribeOptions {
            with_description: true,
            with_json: false,
            with_code: false,
        },
    )
    .unwrap();
    assert!(no_code.code.is_none());
    assert_eq!(no_code.description, full.description);
}

#[test]
fn describe_options_reject_unknown_and_non_boolean() {
    let ok = DescribeOptions::from_json_pairs(&[("code", "false")]).unwrap();
    assert!(!ok.with_code);
    assert!(ok.with_description);
    let err = DescribeOptions::from_json_pairs(&[("bogus", "true")]).unwrap_err();
    assert_eq!(err.code, "unknown_field");
    let err = DescribeOptions::from_json_pairs(&[("json", "maybe")]).unwrap_err();
    assert_eq!(err.code, "parse_failed");
}

#[test]
fn tex_review_facts_count_bundle_diamonds_and_asset_serials() {
    let maker = sys::Account::create_by_password("audit tex facts").unwrap();
    let payee = field::Address::from([7u8; 21]);
    let action = protocol::tex::TexCellExecute::create_signed(
        field::Address::from(*maker.address()),
        vec![
            protocol::tex::TexCell::DiaPay {
                diamonds: field::DiamondNameListMax200::from_readable("WTYUIA,WTYUIB").unwrap(),
            },
            protocol::tex::TexCell::DirectedDiaGet {
                from: field::AddrOrPtr::Ptr(0),
                diamonds: field::DiamondNameListMax200::from_readable("XVMEKB").unwrap(),
            },
            protocol::tex::TexCell::DirectedZhuPay {
                to: field::AddrOrPtr::Ptr(0),
                haczhu: field::Fold64::from(1).unwrap(),
            },
            protocol::tex::TexCell::DirectedAssetPay {
                to: field::AddrOrPtr::Addr(payee),
                asset: field::AssetAmt {
                    serial: field::Fold64::from(1028).unwrap(),
                    amount: field::Fold64::from(1).unwrap(),
                },
            },
            protocol::tex::TexCell::CondAssetEq {
                asset: field::AssetAmt {
                    serial: field::Fold64::from(1028).unwrap(),
                    amount: field::Fold64::from(1).unwrap(),
                },
            },
        ],
        &maker,
    )
    .unwrap();
    let facts = crate::audit::tex_review_facts(&SdkAction::TexCellExecute(action)).unwrap();
    assert_eq!(facts.diamond_names, 3);
    assert_eq!(facts.asset_serials, vec!["1028".to_owned()]);
    // Non-TEX actions carry no bundle facts.
    let transfer = SdkAction::TransferHacTo(protocol::TransferHacTo::new(
        field::AddrOrPtr::Ptr(0),
        field::Amount::zero(),
    ));
    assert!(crate::audit::tex_review_facts(&transfer).is_none());
}

#[test]
fn repeat_gross_totals_are_exact_and_exclude_conditions() {
    use protocol::tex::TexCell::*;
    let n = |v| field::Fold64::from(v).unwrap();
    let asset = |serial, amount| field::AssetAmt {
        serial: n(serial),
        amount: n(amount),
    };
    let ptr = || field::AddrOrPtr::Ptr(0);
    let big = 9007199254740993;
    let cells = [
        ZhuPay { haczhu: n(1) },
        DirectedZhuPay {
            to: ptr(),
            haczhu: n(2),
        },
        ZhuGet { haczhu: n(3) },
        DirectedZhuGet {
            from: ptr(),
            haczhu: n(1),
        },
        SatPay { satnum: n(1) },
        DirectedSatPay {
            to: ptr(),
            satnum: n(7),
        },
        SatGet { satnum: n(2) },
        DirectedSatGet {
            from: ptr(),
            satnum: n(4),
        },
        DiaGet { dianum: 2 },
        AssetPay { asset: asset(7, 2) },
        DirectedAssetPay {
            to: ptr(),
            asset: asset(7, 3),
        },
        DirectedAssetGet {
            from: ptr(),
            asset: asset(7, 9),
        },
        AssetGet {
            asset: asset(big, big),
        },
        CondAssetEq {
            asset: asset(7, 999),
        },
        CondZhuAtMost { haczhu: n(999) },
        CondDiaProjectedEq { diamond: n(999) },
    ];
    let totals = repeat_totals(&cells, 100);
    assert_eq!(
        totals.paid,
        vec![
            Unit::Zhu.amount(300),
            Unit::Sat.amount(800),
            Unit::Asset(7).amount(500)
        ]
    );
    assert_eq!(
        totals.received,
        vec![
            Unit::Zhu.amount(400),
            Unit::Sat.amount(600),
            Unit::Hacd.amount(200),
            Unit::Asset(7).amount(900),
            Unit::Asset(big).amount(900719925474099300)
        ]
    );
    assert_eq!(
        repeat_totals(&cells[12..], 65535).received[0].amount,
        (u128::from(big) * 65535).to_string()
    );
    assert_eq!(repeat_totals(&cells[13..], 100), TexTotals::default());
}

#[test]
fn action_desc_json_roundtrips_through_tx_encode() {
    // The tx.encode path parses ActionDesc@2 strictly; the new facets must
    // survive (optional fields default to None on the from side).
    let raw = maincall_body();
    let desc = describe_single(
        &crate::CodecProfile::mainnet(),
        &raw,
        &DescribeOptions::default(),
    )
    .unwrap();
    let encoded = crate::json::SdkJsonTo::to_json_string(&desc);
    let back = <ActionDesc as crate::json::SdkJsonFrom>::from_json(
        &encoded,
        hacash_params::address_policy().context(),
    )
    .unwrap();
    assert_eq!(back.kind, desc.kind);
    assert_eq!(back.description, desc.description);
    assert_eq!(back.json, desc.json);
    assert_eq!(back.code, desc.code);
}
