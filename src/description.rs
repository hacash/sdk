//! Legacy wallet wording for actions whose Next wire types use structural descriptions.
use base::action::{ActionConf, ActionDescribe, TransferAsset};
use field::{
    AddrOrPtr, Amount, AssetAmtW1,
    descfmt::{
        PAYLOAD_PREVIEW_MAX_BYTES, addr_or_ptr_text as addr_or_ptr_readable, hex_preview, user_text,
    },
};
use sdk_core::SdkAction;

fn endpoint(ptr: Option<&AddrOrPtr>) -> String {
    ptr.map(addr_or_ptr_readable)
        .unwrap_or_else(|| "the transaction main address".to_owned())
}
fn bundle(addr: &field::Address, cells: &[protocol::tex::TexCell], times: Option<u16>) -> String {
    let times = times.map(|n| format!(" {n} times")).unwrap_or_default();
    let items = cells
        .iter()
        .map(|c| c.describe())
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "Execute TEX cells signed by {}{times}: {items}",
        addr.to_readable()
    )
}
pub fn render(action: &SdkAction) -> String {
    use SdkAction::*;
    if let Some(t) = action.declared_intent() {
        let asset = match t.asset {
            TransferAsset::Hac(v) => format!("{} HAC", v.to_hac_string()),
            TransferAsset::Sat(v) => format!("{} SAT", v.uint()),
            TransferAsset::Diamond(v) => format!("{} HACD ({})", v.length(), v.splitstr()),
            TransferAsset::Asset(v) => {
                format!("{} atoms of Asset #{}", v.amount.uint(), v.serial.uint())
            }
        };
        return format!(
            "Transfer {asset} from {} to {}",
            endpoint(t.from.as_ref()),
            endpoint(t.to.as_ref())
        );
    }
    match action {
        ContractMainCall(c) => {
            let conf = c.codeconf.uint();
            let kind = crate::audit::code_type_name(conf)
                .map(|x| x.0.to_owned())
                .unwrap_or_else(|_| format!("invalid codeconf {conf}"));
            let mut desc = format!("Run main code ({kind}, {} bytes)", c.codes.as_vec().len());
            if !c.marks.is_zero() {
                desc.push_str(&format!("; marks 0x{}", hex::encode(c.marks.as_bytes())));
            }
            desc
        }
        TexCellExecute(c) => bundle(&c.addr, c.cells(), None),
        TexCellRepeat(c) => bundle(&c.addr, c.cells.as_list(), Some(c.times_count())),
        Message(c) => format!(
            "Attach message ({} bytes): {}",
            c.data.as_ref().len(),
            user_text(c.data.as_ref())
        ),
        Blob(c) => format!(
            "Attach blob ({} bytes): {}",
            c.data.as_ref().len(),
            hex_preview(c.data.as_ref(), PAYLOAD_PREVIEW_MAX_BYTES)
        ),
        ChainAllow(c) => format!(
            "Allow transaction on chains {}",
            c.chains
                .as_list()
                .iter()
                .map(|id| id.uint().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        HeightScope(c) if c.end.uint() == 0 => {
            format!("Limit valid heights to {} or later", c.start.uint())
        }
        HeightScope(c) => format!(
            "Limit valid heights to {} through {}",
            c.start.uint(),
            c.end.uint()
        ),
        BalanceFloor(c) => balance_floor_description(
            &c.addr,
            &c.hacash,
            c.satoshi.uint(),
            c.diamond.uint(),
            &c.assets,
        ),
        RequiredSigners(c) => format!(
            "Require extra signatures from {}",
            c.signers
                .as_list()
                .iter()
                .map(addr_or_ptr_readable)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ChannelOpen(c) => format!(
            "Open channel {}: {} locks {} HAC, {} locks {} HAC",
            hex::encode(c.channel_id.as_bytes()),
            c.left_bill.address.to_readable(),
            c.left_bill.amount.to_hac_string(),
            c.right_bill.address.to_readable(),
            c.right_bill.amount.to_hac_string()
        ),
        ChannelClose(c) => format!("Close channel {}", hex::encode(c.channel_id.as_bytes())),
        ContractDeploy(this) => {
            let c = &this.contract;
            let fns = c.abstcalls.length() + c.userfuncs.length() + c.calcfuncs.length();
            let addresses = |list: &vmwire::rt::ContractAddrListW1| {
                let values = list
                    .as_list()
                    .iter()
                    .map(|addr| addr.to_readable())
                    .collect::<Vec<_>>();
                if values.is_empty() {
                    "none".to_owned()
                } else {
                    values.join(", ")
                }
            };
            let selectors = c
                .abstcalls
                .as_list()
                .iter()
                .map(|f| format!("abst:0x{}", hex::encode(f.sign.as_bytes())))
                .chain(
                    c.userfuncs
                        .as_list()
                        .iter()
                        .map(|f| format!("user:0x{}", hex::encode(f.sign.as_bytes()))),
                )
                .chain(
                    c.calcfuncs
                        .as_list()
                        .iter()
                        .map(|f| format!("calc:0x{}", hex::encode(f.sign.as_bytes()))),
                )
                .collect::<Vec<_>>();
            let mut desc = format!(
                "Deploy smart contract: nonce {}, {} functions [{}], libraries [{}], inherits [{}], construct input {} bytes",
                this.nonce.uint(),
                fns,
                if selectors.is_empty() {
                    "none".to_owned()
                } else {
                    selectors.join(", ")
                },
                addresses(&c.library),
                addresses(&c.inherit),
                this.construct_argv.as_ref().len()
            );
            if !this.marks.is_zero() {
                desc.push_str(&format!("; marks 0x{}", hex::encode(this.marks.as_bytes())));
            }
            if this.protocol_cost.is_positive() {
                desc.push_str(&format!(
                    "; pay {} HAC protocol fee",
                    this.protocol_cost.to_hac_string()
                ));
            }
            desc
        }
        ContractUpdate(this) => {
            let e = &this.edit;
            let selectors = e
                .abstcalls
                .as_list()
                .iter()
                .map(|f| format!("abst:0x{}", hex::encode(f.sign.as_bytes())))
                .chain(
                    e.userfuncs
                        .as_list()
                        .iter()
                        .map(|f| format!("user:0x{}", hex::encode(f.sign.as_bytes()))),
                )
                .chain(
                    e.calcfuncs
                        .as_list()
                        .iter()
                        .map(|f| format!("calc:0x{}", hex::encode(f.sign.as_bytes()))),
                )
                .collect::<Vec<_>>();
            let replacements = |list: &vmwire::rt::ContractAddrReplaceAtList| {
                let entries = list.as_list();
                if entries.is_empty() {
                    "none".to_owned()
                } else {
                    entries
                        .iter()
                        .map(|r| format!("{}->{}", r.idx.uint(), r.addr.to_readable()))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            };
            let added = |list: &vmwire::rt::ContractAddrListW1| {
                let entries = list.as_list();
                if entries.is_empty() {
                    "none".to_owned()
                } else {
                    entries
                        .iter()
                        .map(|addr| addr.to_readable())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            };
            let mut desc = format!(
                "Update smart contract at {}: revision {}, add libraries [{}], replace library entries [{}], add inherits [{}], replace inherit entries [{}], function selectors [{}]",
                this.address.to_readable(),
                e.new_revision.uint(),
                added(&e.library_add),
                replacements(&e.library_replace_at),
                added(&e.inherit_add),
                replacements(&e.inherit_replace_at),
                if selectors.is_empty() {
                    "none".to_owned()
                } else {
                    selectors.join(", ")
                }
            );
            if !this.marks.is_zero() {
                desc.push_str(&format!("; marks 0x{}", hex::encode(this.marks.as_bytes())));
            }
            if this.protocol_cost.is_positive() {
                desc.push_str(&format!(
                    "; pay {} HAC protocol fee",
                    this.protocol_cost.to_hac_string()
                ));
            }
            desc
        }
        P2SHScriptProve(this) => {
            let raw = this.codeconf.uint();
            let type_name = match crate::audit::code_type_name(raw).map(|v| v.0) {
                Ok(name) => name.to_owned(),
                Err(_) => format!("invalid codeconf {raw}"),
            };
            let libraries = this
                .adrlibs
                .as_list()
                .iter()
                .map(|addr| addr.to_readable())
                .collect::<Vec<_>>()
                .join(", ");
            let mut desc = format!(
                "Prove P2SH script ({}, {} bytes): {} libraries [{}], {} merkle proof steps, witness {} bytes",
                type_name,
                this.lockbox.as_ref().len(),
                this.adrlibs.length(),
                if libraries.is_empty() {
                    "none"
                } else {
                    &libraries
                },
                this.merkels.length(),
                this.argvkey.as_ref().len()
            );
            if !this.marks.is_zero() {
                desc.push_str(&format!("; marks 0x{}", hex::encode(this.marks.as_bytes())));
            }
            desc
        }
        _ => action.description(),
    }
}
fn balance_floor_description(
    addr: &AddrOrPtr,
    hacash: &Amount,
    satoshi: u64,
    diamond: u32,
    assets: &AssetAmtW1,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !hacash.is_zero() {
        parts.push(format!("{} HAC", hacash.to_hac_string()));
    }
    if satoshi > 0 {
        parts.push(format!("{satoshi} SAT"));
    }
    if diamond > 0 {
        parts.push(format!("{diamond} HACD"));
    }
    for asset in assets.as_list() {
        parts.push(format!(
            "{} atoms of Asset #{}",
            asset.amount.uint(),
            asset.serial.uint()
        ));
    }
    let joined = if parts.is_empty() {
        "nothing (empty floor)".to_owned()
    } else {
        parts.join(", ")
    };
    format!(
        "Require balance of {} to be at least {}",
        addr_or_ptr_readable(addr),
        joined
    )
}
