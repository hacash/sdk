//! Transport-11 names and audit grades frozen from the original SDK.
//! Only the macro-generated Next enum owns wire decoding and membership.
use field::AuditClass;
use sdk_core::SdkAction;
use sys::{Ret, errf};

#[derive(Debug)]
pub struct LegacyAction {
    pub kind: u16,
    pub name: &'static str,
    pub audit_class: AuditClass,
    pub blob: bool,
    pub has_code: bool,
    pub(crate) fields: &'static str,
}
macro_rules! legacy {
    ($kind:literal,$name:literal,$grade:ident,$fields:literal) => {
        LegacyAction {
            kind: $kind,
            name: $name,
            audit_class: AuditClass::$grade,
            blob: matches!($kind, 1025 | 1026),
            has_code: matches!($kind, 40 | 41 | 44 | 46),
            fields: $fields,
        }
    };
}
pub const ACTIONS: &[LegacyAction] = &[
    legacy!(1, "transfer_hac_to", Full, "kind,to,hacash"),
    legacy!(
        2,
        "channel_open",
        Full,
        "kind,channel_id,left_bill,right_bill"
    ),
    legacy!(3, "channel_close", Full, "kind,channel_id"),
    legacy!(4, "hacd_mint", Full, "kind,mint"),
    legacy!(5, "transfer_hacd_single_to", Full, "kind,to,diamond"),
    legacy!(6, "transfer_hacd_from_to", Full, "kind,from,to,diamonds"),
    legacy!(7, "transfer_hacd_to", Full, "kind,to,diamonds"),
    legacy!(8, "transfer_hacd_from", Full, "kind,from,diamonds"),
    legacy!(10, "transfer_sat_to", Full, "kind,to,satoshi"),
    legacy!(11, "transfer_sat_from", Full, "kind,from,satoshi"),
    legacy!(12, "transfer_sat_from_to", Full, "kind,from,to,satoshi"),
    legacy!(13, "transfer_hac_from", Full, "kind,from,hacash"),
    legacy!(14, "transfer_hac_from_to", Full, "kind,from,to,hacash"),
    legacy!(16, "asset_create", Full, "kind,protocol_cost,metadata"),
    legacy!(17, "transfer_asset_to", Full, "kind,to,asset"),
    legacy!(18, "transfer_asset_from", Full, "kind,from,asset"),
    legacy!(19, "transfer_asset_from_to", Full, "kind,from,to,asset"),
    legacy!(22, "tex_cell_execute", Full, "kind,addr,cells,sign"),
    legacy!(23, "tex_cell_repeat", Full, "kind,times,addr,cells,sign"),
    legacy!(25, "ast_select", Branching, "kind,exe_min,exe_max,actions"),
    legacy!(26, "ast_if", Branching, "kind,cond,br_if,br_else"),
    legacy!(
        32,
        "hacd_insc_push",
        Full,
        "kind,diamonds,engraved_content,engraved_type,protocol_cost"
    ),
    legacy!(33, "hacd_insc_clean", Full, "kind,diamonds,protocol_cost"),
    legacy!(
        34,
        "hacd_insc_edit",
        Full,
        "kind,diamond,index,engraved_content,protocol_cost,engraved_type"
    ),
    legacy!(
        35,
        "hacd_insc_move",
        Full,
        "kind,from_diamond,to_diamond,index,protocol_cost"
    ),
    legacy!(
        36,
        "hacd_insc_drop",
        Full,
        "kind,diamond,index,protocol_cost"
    ),
    legacy!(
        40,
        "contract_deploy",
        Structured,
        "kind,protocol_cost,nonce,construct_argv,marks,contract"
    ),
    legacy!(
        41,
        "contract_update",
        Structured,
        "kind,protocol_cost,address,marks,edit"
    ),
    legacy!(
        44,
        "contract_main_call",
        Opaque,
        "kind,marks,codeconf,codes"
    ),
    legacy!(
        46,
        "p2sh_script_prove",
        Structured,
        "kind,argvkey,adrlibs,codeconf,lockbox,merkels,marks"
    ),
    legacy!(1025, "message", Full, "kind,data"),
    legacy!(1026, "blob", Full, "kind,data"),
    legacy!(1041, "chain_allow", Full, "kind,chains"),
    legacy!(1042, "height_scope", Full, "kind,start,end"),
    legacy!(
        1043,
        "balance_floor",
        Full,
        "kind,addr,hacash,satoshi,diamond,assets"
    ),
    legacy!(1044, "required_signers", Full, "kind,signers"),
];
pub fn action_schema(kind: u16) -> Option<&'static LegacyAction> {
    ACTIONS.iter().find(|a| a.kind == kind)
}
pub fn action_schema_named(name: &str) -> Option<&'static LegacyAction> {
    ACTIONS.iter().find(|a| a.name == name).or_else(|| {
        sdk_core::ACTION_BINDINGS
            .iter()
            .find(|a| a.name == name)
            .and_then(|a| action_schema(a.kind))
    })
}

pub fn legacy_json(action: &SdkAction) -> String {
    let json = crate::codec::action_json(action);
    // The codec emits compact JSON with escaped strings. The unique mint
    // member can also occur inside a nested action.
    json.replace(r#""mint":{"#, r#""d":{"#)
}

fn normalize(json: &str, depth: u8) -> Ret<String> {
    if depth >= 64 {
        return Err(errf!("AST nesting limit exceeded"));
    }
    let fields = field::json_object_entries(json)?;
    let kind = crate::build::parse_action_kind(json).map_err(|e| errf!("{}", e.message))?;
    let schema = action_schema(kind).ok_or_else(|| errf!("action kind {} not registered", kind))?;
    let mut out = field::Json::new();
    let mut mint = false;
    for (k, v) in fields {
        let k = if kind == 4 && k == "d" { "mint" } else { k };
        if k == "mint" && std::mem::replace(&mut mint, true) {
            return Err(errf!("duplicate mint field"));
        }
        if !schema.fields.split(',').any(|field| field == k) {
            return Err(errf!("JSON field {} is unknown", k));
        }
        match (kind, k) {
            (_, "kind") => {
                out.raw_field(k, &kind.to_string());
            }
            (25, "actions") => {
                let children = field::json_split_array(v)?
                    .into_iter()
                    .map(|child| normalize(child, depth + 1))
                    .collect::<Ret<Vec<_>>>()?;
                out.raw_field(k, &format!("[{}]", children.join(",")));
            }
            (26, "cond" | "br_if" | "br_else") => {
                out.raw_field(k, &normalize(v, depth + 1)?);
            }
            _ => {
                out.raw_field(k, v);
            }
        }
    }
    Ok(out.into_string())
}
pub use self::decode_json_with_profile as decode_json;
pub fn decode_json_with_profile(profile: &crate::CodecProfile, json: &str) -> Ret<SdkAction> {
    sdk_core::action_from_json(&normalize(json, 0)?, profile.context())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_sdk_kind_has_legacy_metadata() {
        assert_eq!(
            sdk_core::action_bindings()
                .iter()
                .map(|x| x.kind)
                .collect::<Vec<_>>(),
            ACTIONS.iter().map(|a| a.kind).collect::<Vec<_>>()
        );
    }
}
