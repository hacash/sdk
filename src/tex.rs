//! TEX authorization parsing and review facts. TEX bundles are independent
//! signed authorizations; this module never accesses an account or private key.

#[cfg(test)]
use field::Decode;
use field::{Encode, FromJSON, ToJSON};

use crate::{
    error::{SdkError, SdkErrorCode},
    json::SdkJsonTo,
    jsonparse,
};

pub const SCHEMA_TEX_AUTHORIZATION: &str = "hacash.tex/authorization@1";

#[derive(Debug, Clone, PartialEq)]
pub struct Authorization {
    pub schema: String,
    pub address: String,
    pub cells: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CellReview {
    pub index: usize,
    pub cellid: u8,
    pub cell: String,
    pub category: &'static str,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Inspection {
    pub authorization: Authorization,
    pub cells: Vec<CellReview>,
    pub chain_id_condition: Vec<GuardCondition>,
    pub height_conditions: Vec<GuardCondition>,
    /// Optional local evaluation. Never included in authorization signing material.
    pub condition_status: Option<ConditionStatus>,
    pub payments: Vec<CellReview>,
    pub receipts: Vec<CellReview>,
    pub unknown_conditions: Vec<usize>,
    pub repeatable: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GuardCondition {
    pub operator: &'static str,
    pub value: String,
}

impl Authorization {
    pub fn to_json_string(&self) -> String {
        format!(
            "{{\"schema\":{},\"address\":{},\"cells\":[{}]}}",
            field::json_escape(&self.schema),
            field::json_escape(&self.address),
            self.cells.join(",")
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConditionStatus {
    pub minimum: Option<u64>,
    pub maximum: Option<u64>,
    pub height: String,
    pub chain: String,
}

impl Inspection {
    pub fn to_json_string(&self) -> String {
        let cells = self
            .cells
            .iter()
            .map(|c| {
                format!(
                    "{{\"index\":{},\"cellid\":{},\"cell\":{},\"category\":{},\"description\":{}}}",
                    c.index,
                    c.cellid,
                    c.cell,
                    field::json_escape(c.category),
                    field::json_escape(&c.description)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let conditions = |values: &[GuardCondition]| {
            values
                .iter()
                .map(|c| {
                    format!(
                        "{{\"operator\":{},\"value\":{}}}",
                        field::json_escape(c.operator),
                        field::json_escape(&c.value)
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let facts = |values: &[CellReview]| {
            values
                .iter()
                .map(|c| {
                    format!(
                        "{{\"index\":{},\"cellid\":{},\"cell\":{}}}",
                        c.index, c.cellid, c.cell
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let unknown = self
            .unknown_conditions
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let status = self
            .condition_status
            .as_ref()
            .map(|s| format!(",\"condition_status\":{}", s.to_json_string()))
            .unwrap_or_default();
        format!(
            "{{\"schema\":\"hacash.tex/inspection@1\",\"authorization\":{},\"address\":{},\"cells\":[{}],\"payments\":[{}],\"receipts\":[{}],\"chain_id_condition\":[{}],\"height_conditions\":[{}],\"repeatable\":{},\"unknown_conditions\":[{}],\"execution_guaranteed\":false{status}}}",
            self.authorization.to_json_string(),
            field::json_escape(&self.authorization.address),
            cells,
            facts(&self.payments),
            facts(&self.receipts),
            conditions(&self.chain_id_condition),
            conditions(&self.height_conditions),
            self.repeatable,
            unknown
        )
    }
}

/// Build the exact protocol value without interpolating untrusted JSON fragments.
fn typed_authorization(
    profile: &crate::CodecProfile,
    auth: &Authorization,
) -> Result<protocol::tex::TexCellExecute, SdkError> {
    if auth.schema != SCHEMA_TEX_AUTHORIZATION {
        return Err(SdkError::new(
            SdkErrorCode::UnsupportedSchema,
            "unsupported TEX authorization",
        ));
    }
    check_cell_count(auth.cells.len())?;
    let addr = field::Address::from_readable(&auth.address, profile.context())?;
    let cells = auth
        .cells
        .iter()
        .map(|s| field::json_decode_value::<protocol::tex::TexCell, _>(s, profile.context()))
        .collect::<sys::Ret<Vec<_>>>()?;
    Ok(protocol::tex::TexCellExecute {
        addr,
        cells: field::ListW1::from(cells)?,
        sign: field::Sign::default(),
    })
}

fn check_cell_count(len: usize) -> Result<(), SdkError> {
    if !(1..=255).contains(&len) {
        return Err(jsonparse::parse_failed(
            "TEX authorization needs 1 to 255 cells",
        ));
    }
    Ok(())
}

pub use self::authorization_digest_with_profile as authorization_digest;
pub fn authorization_digest_with_profile(
    profile: &crate::CodecProfile,
    auth: &Authorization,
) -> Result<String, SdkError> {
    Ok(hex::encode(
        typed_authorization(profile, auth)?.sign_hash().0,
    ))
}

const DOMAIN_TEX_BODY: &[u8] = b"hacash.sdk/tex-authorization@1";
const DOMAIN_TEX_REVIEW: &[u8] = b"hacash.sdk/tex-review@1";

fn authorization_body_hash(auth: &Authorization) -> String {
    let body = auth.to_json_string();
    let mut bytes = DOMAIN_TEX_BODY.to_vec();
    bytes.extend_from_slice(body.as_bytes());
    hex::encode(sys::calculate_hash(bytes))
}

fn review_binding(
    auth: &Authorization,
    signer: &str,
    typed: &protocol::tex::TexCellExecute,
) -> Result<String, SdkError> {
    let inspected = inspect_typed(auth, typed)?.to_json_string();
    let material = format!(
        "{{\"authorization\":{},\"signer_address\":{},\"review\":{inspected}}}",
        auth.to_json_string(),
        field::json_escape(signer)
    );
    let mut bytes = DOMAIN_TEX_REVIEW.to_vec();
    bytes.extend_from_slice(material.as_bytes());
    Ok(hex::encode(sys::calculate_hash(bytes)))
}

pub use self::build_with_profile as build;
pub fn build_with_profile(
    profile: &crate::CodecProfile,
    auth: &Authorization,
) -> Result<String, SdkError> {
    let typed = typed_authorization(profile, auth)?;
    let digest = hex::encode(typed.sign_hash().0);
    let inspection = inspect_typed(auth, &typed)?;
    Ok(format!(
        "{{\"schema\":\"hacash.tex/bundle@1\",\"authorization\":{},\"address\":{},\"cells\":[{}],\"digest\":{},\"inspection\":{},\"repeatable\":{},\"execution_guaranteed\":false}}",
        auth.to_json_string(),
        field::json_escape(&auth.address),
        auth.cells.join(","),
        field::json_escape(&digest),
        inspection.to_json_string(),
        inspection.repeatable
    ))
}

pub use self::prepare_signature_with_profile as prepare_signature;
pub fn prepare_signature_with_profile(
    profile: &crate::CodecProfile,
    auth: &Authorization,
    signer_address: &str,
    origin: Option<&str>,
    expires_at: Option<u64>,
) -> Result<String, SdkError> {
    let signer =
        field::Address::from_readable(signer_address, profile.context()).map_err(SdkError::from)?;
    if signer.to_readable() != auth.address {
        return Err(SdkError::new(
            SdkErrorCode::ReviewBindingMismatch,
            "TEX authorization address must match signer_address",
        ));
    }
    let typed = typed_authorization(profile, auth)?;
    let mut request = crate::attach::SigningRequest {
        schema: crate::schema::SCHEMA_SIGNING_REQUEST.to_owned(),
        id: String::new(),
        purpose: "tex_authorization".to_owned(),
        algorithm: "secp256k1-rfc6979-sha256".to_owned(),
        signer_address: signer.to_readable(),
        digest: hex::encode(typed.sign_hash().0),
        body_hash: Some(authorization_body_hash(auth)),
        review_binding: Some(review_binding(auth, &auth.address, &typed)?),
        policy_decision: None,
        origin: origin.map(str::to_owned),
        expires_at,
        request_binding: String::new(),
    };
    let binding = crate::attach::request_binding_of(&request);
    request.id = binding.clone();
    request.request_binding = binding;
    Ok(request.to_json_string())
}

fn verify_tex_proof(
    typed: &protocol::tex::TexCellExecute,
    auth: &Authorization,
    proof: &crate::attach::SignatureProof,
    request: &crate::attach::SigningRequest,
    policy: &chain_policy::ChainPolicy,
) -> Result<field::Sign, SdkError> {
    crate::attach::verify_request_integrity(request)?;
    let digest = typed.sign_hash().0;
    if request.purpose != "tex_authorization"
        || request.signer_address != auth.address
        || request.digest != hex::encode(digest)
        || request.body_hash.as_deref() != Some(authorization_body_hash(auth).as_str())
        || request.review_binding.as_deref()
            != Some(review_binding(auth, &request.signer_address, typed)?.as_str())
        || proof.request_id != request.id
        || proof.request_binding != request.request_binding
    {
        return Err(SdkError::new(
            SdkErrorCode::InvalidSigningRequest,
            "TEX signature request does not bind this authorization",
        ));
    }
    let (sign, signer) = crate::attach::parse_proof(proof, policy)?;
    if signer != typed.addr
        || !sys::Account::verify_signature(&digest, &sign.publickey, &sign.signature)
    {
        return Err(SdkError::new(
            SdkErrorCode::BadSignature,
            "TEX authorization signature is invalid",
        ));
    }
    Ok(sign)
}

pub use self::attach_signature_with_profile as attach_signature;
pub fn attach_signature_with_profile(
    profile: &crate::CodecProfile,
    auth: &Authorization,
    proof: &crate::attach::SignatureProof,
    request: &crate::attach::SigningRequest,
) -> Result<String, SdkError> {
    let mut action = typed_authorization(profile, auth)?;
    action.sign = verify_tex_proof(&action, auth, proof, request, profile.address_policy())?;
    Ok(format!(
        "{{\"schema\":\"hacash.tex/signed-bundle@1\",\"authorization\":{},\"digest\":{},\"action\":\"0x{}\"}}",
        auth.to_json_string(),
        field::json_escape(&request.digest),
        hex::encode(action.encode())
    ))
}

fn signed_action(
    profile: &crate::CodecProfile,
    action_hex: &str,
) -> Result<sdk_core::SdkAction, SdkError> {
    let wire = crate::inspect::decode_body_hex(action_hex)?;
    let action = crate::codec::decode_action_exact(&wire, profile.context())?;
    if action.encode() != wire {
        return Err(jsonparse::parse_failed("non-canonical TEX action"));
    }
    let (addr, cells, sign, digest) = tex_parts(&action)?;
    check_cell_count(cells.len())?;
    check_tex_signature(addr, sign, digest, profile.address_policy())?;
    Ok(action)
}

type TexParts<'a> = (
    &'a field::Address,
    &'a [protocol::tex::TexCell],
    &'a field::Sign,
    [u8; 32],
);
fn tex_parts(action: &sdk_core::SdkAction) -> Result<TexParts<'_>, SdkError> {
    match action {
        sdk_core::SdkAction::TexCellExecute(a) => {
            Ok((&a.addr, a.cells(), &a.sign, a.sign_hash().0))
        }
        sdk_core::SdkAction::TexCellRepeat(a) => {
            Ok((&a.addr, a.cells.as_list(), &a.sign, a.sign_hash().0))
        }
        _ => Err(jsonparse::parse_failed("expected TEX kind 22 or 23")),
    }
}

fn check_tex_signature(
    addr: &field::Address,
    sign: &field::Sign,
    digest: [u8; 32],
    policy: &chain_policy::ChainPolicy,
) -> Result<(), SdkError> {
    let derived = policy.account_address(sys::Account::get_address_by_public_key(
        sign.publickey.into_array(),
    ));
    if !policy.is_signer(addr)
        || derived != *addr
        || !sys::Account::verify_signature(&digest, &sign.publickey, &sign.signature)
    {
        return Err(SdkError::new(
            SdkErrorCode::BadSignature,
            "TEX signature does not match authorization",
        ));
    }
    Ok(())
}

pub use self::verify_action_with_profile as verify_action;
pub fn verify_action_with_profile(
    profile: &crate::CodecProfile,
    action_hex: &str,
) -> Result<String, SdkError> {
    let action = signed_action(profile, action_hex)?;
    let (addr, cells, _, digest) = tex_parts(&action)?;
    let auth = Authorization {
        schema: SCHEMA_TEX_AUTHORIZATION.into(),
        address: addr.to_readable(),
        cells: cells.iter().map(canonical_cell_json).collect(),
    };
    Ok(format!(
        "{{\"schema\":\"hacash.tex/verify-result@1\",\"ok\":true,\"address\":{},\"digest\":{},\"authorization\":{}}}",
        field::json_escape(&auth.address),
        field::json_escape(&hex::encode(digest)),
        auth.to_json_string()
    ))
}

/// Wrap an already-signed kind-22 action hex into a kind-23 `TexCellRepeat`
/// hex. The maker's `addr/cells/sign` are copied verbatim — the signature
/// covers `hash(addr || cells)` only, so it stays valid without re-signing;
/// `times` is the taker's amplification choice: the parameter-free decode
/// floor (≥ 2; one-shot execution is kind 22 itself) and the MAINNET
/// ceilings (`from_signed` default) are re-checked here. Returns plain hex,
/// no `0x` prefix.
pub use self::repeat_of_with_profile as repeat_of;

pub fn repeat_of_with_profile(
    profile: &crate::CodecProfile,
    signed_action_hex: &str,
    times: u16,
) -> Result<String, SdkError> {
    let sdk_core::SdkAction::TexCellExecute(action) = signed_action(profile, signed_action_hex)?
    else {
        return Err(jsonparse::parse_failed(
            "tex.repeat needs a signed kind-22 action",
        ));
    };
    let repeat =
        protocol::tex::TexCellRepeat::from_signed_with_params(&action, times, &profile.params)
            .map_err(SdkError::from)?;
    Ok(hex::encode(repeat.encode()))
}

/// Service-layer wrapper around [`repeat_of`]: returns the structured
/// `hacash.tex/repeat@1` envelope with the repeat hex (no `0x` prefix inside
/// `action` is kept as a `0x`-prefixed string here, mirroring `bundle@1`).
pub use self::repeat_with_profile as repeat;

pub fn repeat_with_profile(
    profile: &crate::CodecProfile,
    action_hex: &str,
    times: u16,
) -> Result<String, SdkError> {
    let repeat_hex = repeat_of_with_profile(profile, action_hex, times)?;
    Ok(format!(
        "{{\"schema\":\"hacash.tex/repeat@1\",\"times\":{},\"action\":\"0x{}\"}}",
        times, repeat_hex
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::SdkJsonFrom;
    use field::{Address, Fold64, ToJSON};

    #[test]
    fn protocol_digest_and_external_signature_roundtrip() {
        let account = sys::Account::create_by_password("sdk tex fixture").unwrap();
        let addr = Address::from(*account.address());
        let cell = protocol::tex::TexCell::ZhuPay {
            haczhu: Fold64::from(123456).unwrap(),
        };
        let chain = protocol::tex::TexCell::CondChainIdEq {
            chainid: field::Uint4::from(0),
        };
        let action = protocol::tex::TexCellExecute::create_signed(
            addr,
            vec![cell.clone(), chain.clone()],
            &account,
        )
        .unwrap();
        let raw = format!(
            "{{\"schema\":{},\"address\":{},\"cells\":[{},{}]}}",
            field::json_escape(SCHEMA_TEX_AUTHORIZATION),
            addr.to_json(),
            cell.to_json(),
            chain.to_json()
        );
        let auth = decode_authorization_json(&crate::CodecProfile::mainnet(), &raw).unwrap();
        assert_eq!(
            authorization_digest(&crate::CodecProfile::mainnet(), &auth).unwrap(),
            hex::encode(action.sign_hash().0)
        );

        let request: crate::attach::SigningRequest = crate::attach::SigningRequest::from_json(
            &prepare_signature(
                &crate::CodecProfile::mainnet(),
                &auth,
                &addr.to_readable(),
                None,
                None,
            )
            .unwrap(),
            hacash_params::address_policy().context(),
        )
        .unwrap();
        let signature = account.do_sign(&action.sign_hash().0);
        let proof = crate::attach::SignatureProof {
            schema: crate::schema::SCHEMA_SIGNATURE_PROOF.to_owned(),
            request_id: request.id.clone(),
            request_binding: request.request_binding.clone(),
            public_key: hex::encode(account.public_key().serialize_compressed()),
            signature: hex::encode(signature),
            algorithm: request.algorithm.clone(),
        };
        let signed =
            attach_signature(&crate::CodecProfile::mainnet(), &auth, &proof, &request).unwrap();
        let signed_json = jsonparse::object_pairs(&signed, "signed bundle").unwrap();
        let action_hex = jsonparse::string_value(
            jsonparse::required(&signed_json, "action", "signed bundle").unwrap(),
            "action",
            "signed bundle",
        )
        .unwrap();
        assert_eq!(
            hex::decode(action_hex.trim_start_matches("0x")).unwrap(),
            action.encode()
        );
        assert!(
            verify_action(&crate::CodecProfile::mainnet(), &action_hex)
                .unwrap()
                .contains("\"ok\":true")
        );
        let mut wrong_kind = action.encode();
        wrong_kind[1] = 21;
        assert!(verify_action(&crate::CodecProfile::mainnet(), &hex::encode(wrong_kind)).is_err());
        assert!(
            verify_action(
                &crate::CodecProfile::mainnet(),
                &action_hex[0..action_hex.len() - 2]
            )
            .is_err()
        );
        assert!(
            verify_action(&crate::CodecProfile::mainnet(), &format!("{action_hex}00")).is_err()
        );

        let mut changed_auth = auth.clone();
        changed_auth.cells[0] = changed_auth.cells[0].replace("123456", "123457");
        assert!(
            attach_signature(
                &crate::CodecProfile::mainnet(),
                &changed_auth,
                &proof,
                &request
            )
            .is_err()
        );

        let mut changed_request = request.clone();
        changed_request.origin = Some("changed origin".to_owned());
        assert!(
            attach_signature(
                &crate::CodecProfile::mainnet(),
                &auth,
                &proof,
                &changed_request
            )
            .is_err()
        );

        let mut bad_proof = proof.clone();
        bad_proof.signature.replace_range(
            0..2,
            if &bad_proof.signature[0..2] == "00" {
                "01"
            } else {
                "00"
            },
        );
        assert!(
            attach_signature(&crate::CodecProfile::mainnet(), &auth, &bad_proof, &request).is_err()
        );

        let other = sys::Account::create_by_password("wrong tex signer").unwrap();
        let mut wrong_signer = proof.clone();
        wrong_signer.public_key = hex::encode(other.public_key().serialize_compressed());
        wrong_signer.signature = hex::encode(other.do_sign(&action.sign_hash().0));
        assert!(
            attach_signature(
                &crate::CodecProfile::mainnet(),
                &auth,
                &wrong_signer,
                &request
            )
            .is_err()
        );

        let expired: crate::attach::SigningRequest = crate::attach::SigningRequest::from_json(
            &prepare_signature(
                &crate::CodecProfile::mainnet(),
                &auth,
                &addr.to_readable(),
                None,
                Some(1),
            )
            .unwrap(),
            hacash_params::address_policy().context(),
        )
        .unwrap();
        let expired_proof = crate::attach::SignatureProof {
            request_id: expired.id.clone(),
            request_binding: expired.request_binding.clone(),
            ..proof.clone()
        };
        assert!(
            attach_signature(
                &crate::CodecProfile::mainnet(),
                &auth,
                &expired_proof,
                &expired
            )
            .is_err()
        );
        // The on-chain bundle remains verifiable after the wallet request expires.
        assert!(
            verify_action(&crate::CodecProfile::mainnet(), &action_hex)
                .unwrap()
                .contains("\"ok\":true")
        );
    }

    #[test]
    fn authorization_rejects_unknown_structure_and_preserves_large_values() {
        let address = Address::default().to_readable();
        let raw = format!(
            r#"{{"schema":"{SCHEMA_TEX_AUTHORIZATION}","address":"{address}","cells":[{{"cellid":24,"height":"1099511627775"}},{{"cellid":25,"chainid":4294967295}}]}}"#
        );
        let auth = decode_authorization_json(&crate::CodecProfile::mainnet(), &raw).unwrap();
        assert!(auth.cells[0].contains("1099511627775"));
        let review = inspect(&crate::CodecProfile::mainnet(), &auth).unwrap();
        assert_eq!(review.cells.len(), 2);
        assert_eq!(
            review.height_conditions,
            vec![GuardCondition {
                operator: "at_least",
                value: "1099511627775".to_owned()
            }]
        );
        assert_eq!(
            review.chain_id_condition,
            vec![GuardCondition {
                operator: "eq",
                value: "4294967295".to_owned()
            }]
        );
        let unknown = raw.replace("\"cells\":", "\"surprise\":1,\"cells\":");
        assert!(decode_authorization_json(&crate::CodecProfile::mainnet(), &unknown).is_err());
        let unknown_cell = format!(
            r#"{{"schema":"{SCHEMA_TEX_AUTHORIZATION}","address":"{address}","cells":[{{"cellid":99,"value":1}}]}}"#
        );
        assert!(decode_authorization_json(&crate::CodecProfile::mainnet(), &unknown_cell).is_err());
    }

    #[test]
    fn large_asset_integers_are_strings_in_every_review_and_roundtrip_digest() {
        let address = Address::default().to_readable();
        let n = "9007199254740993";
        let raw = format!(
            r#"{{"schema":"{SCHEMA_TEX_AUTHORIZATION}","address":"{address}","cells":[{{"cellid":7,"asset":{{"serial":"{n}","amount":"{n}"}}}}]}}"#
        );
        let auth = decode_authorization_json(&crate::CodecProfile::mainnet(), &raw).unwrap();
        assert!(
            auth.cells[0].contains(&format!("\"serial\":\"{n}\"")),
            "{}",
            auth.cells[0]
        );
        assert!(
            auth.cells[0].contains(&format!("\"amount\":\"{n}\"")),
            "{}",
            auth.cells[0]
        );
        let inspection = inspect(&crate::CodecProfile::mainnet(), &auth)
            .unwrap()
            .to_json_string();
        assert!(
            inspection.contains(&format!("\"serial\":\"{n}\"")),
            "{inspection}"
        );
        assert!(
            inspection.contains(&format!("\"amount\":\"{n}\"")),
            "{inspection}"
        );
        let digest = authorization_digest(&crate::CodecProfile::mainnet(), &auth).unwrap();
        let roundtripped =
            decode_authorization_json(&crate::CodecProfile::mainnet(), &auth.to_json_string())
                .unwrap();
        assert_eq!(
            authorization_digest(&crate::CodecProfile::mainnet(), &roundtripped).unwrap(),
            digest
        );
    }

    #[test]
    fn directed_cells_inspect_as_payments_and_receipts_naming_the_counterparty() {
        let address = Address::default().to_readable();
        let target = Address::from([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ])
        .to_readable();
        let raw = format!(
            r#"{{"schema":"{SCHEMA_TEX_AUTHORIZATION}","address":"{address}","cells":[
                {{"cellid":29,"to":"{target}","haczhu":1000}},
                {{"cellid":30,"from":0,"haczhu":2000}},
                {{"cellid":31,"to":"{target}","satnum":7}},
                {{"cellid":32,"from":0,"satnum":9}},
                {{"cellid":33,"to":"{target}","diamonds":["WTYUIA"]}},
                {{"cellid":34,"from":0,"diamonds":["HYXYHY"]}},
                {{"cellid":35,"to":"{target}","asset":{{"serial":11,"amount":5}}}},
                {{"cellid":36,"from":0,"asset":{{"serial":11,"amount":5}}}}
            ]}}"#
        );
        let auth = decode_authorization_json(&crate::CodecProfile::mainnet(), &raw).unwrap();
        let review = inspect(&crate::CodecProfile::mainnet(), &auth).unwrap();
        assert_eq!(
            review.payments.iter().map(|c| c.cellid).collect::<Vec<_>>(),
            vec![29, 31, 33, 35]
        );
        assert_eq!(
            review.receipts.iter().map(|c| c.cellid).collect::<Vec<_>>(),
            vec![30, 32, 34, 36]
        );
        // Payments name the target; nothing may hide the counterparty.
        for pay in &review.payments {
            assert!(pay.description.contains(&target), "{}", pay.description);
            assert!(
                pay.description.contains("directly to"),
                "{}",
                pay.description
            );
        }
        // Receipts must warn that the source is a transaction signer and
        // render pointer sources as ptr:N.
        for get in &review.receipts {
            assert!(
                get.description.contains("transaction signer"),
                "{}",
                get.description
            );
            assert!(
                get.description.contains("(you, when executing)"),
                "{}",
                get.description
            );
        }
        assert_eq!(
            review.cells[0].description,
            format!("Pay 0.00001 HAC (1000 zhu) directly to {target}")
        );
        assert_eq!(
            review.cells[1].description,
            "Take 0.00002 HAC (2000 zhu) directly from transaction signer ptr:0 (you, when executing)"
        );
        assert_eq!(
            review.cells[4].description,
            format!("Pay HACD WTYUIA directly to {target}")
        );
        // Canonical cells and the digest survive the authorization roundtrip.
        let digest = authorization_digest(&crate::CodecProfile::mainnet(), &auth).unwrap();
        let roundtrip =
            decode_authorization_json(&crate::CodecProfile::mainnet(), &auth.to_json_string())
                .unwrap();
        assert_eq!(
            authorization_digest(&crate::CodecProfile::mainnet(), &roundtrip).unwrap(),
            digest
        );
    }

    #[test]
    fn dia_actual_and_projected_conditions_inspect_as_conditions_with_distinct_wording() {
        let address = Address::default().to_readable();
        let raw = format!(
            r#"{{"schema":"{SCHEMA_TEX_AUTHORIZATION}","address":"{address}","cells":[
                {{"cellid":17,"diamond":3}},{{"cellid":18,"diamond":4}},{{"cellid":19,"diamond":5}},
                {{"cellid":26,"diamond":6}},{{"cellid":27,"diamond":7}},{{"cellid":28,"diamond":8}}
            ]}}"#
        );
        let auth = decode_authorization_json(&crate::CodecProfile::mainnet(), &raw).unwrap();
        let review = inspect(&crate::CodecProfile::mainnet(), &auth).unwrap();
        assert_eq!(review.cells.len(), 6);
        assert!(review.cells.iter().all(|c| c.category == "condition"));
        assert!(review.payments.is_empty());
        assert!(review.receipts.is_empty());
        assert!(review.unknown_conditions.is_empty());
        assert_eq!(
            review
                .cells
                .iter()
                .map(|c| c.description.as_str())
                .collect::<Vec<_>>(),
            vec![
                "Require actual HACD count at most 3",
                "Require actual HACD count at least 4",
                "Require actual HACD count equal to 5",
                "Require projected HACD count at most 6",
                "Require projected HACD count at least 7",
                "Require projected HACD count equal to 8",
            ]
        );
        // Legacy actual-count cells keep 17-19; the projected variants are the
        // new condition ids 26-28.
        for (cell, id) in auth.cells.iter().zip([17u8, 18, 19, 26, 27, 28]) {
            assert!(cell.starts_with(&format!("{{\"cellid\":{id},")), "{cell}");
        }
        let roundtrip =
            decode_authorization_json(&crate::CodecProfile::mainnet(), &auth.to_json_string())
                .unwrap();
        assert_eq!(
            authorization_digest(&crate::CodecProfile::mainnet(), &auth).unwrap(),
            authorization_digest(&crate::CodecProfile::mainnet(), &roundtrip).unwrap()
        );
    }

    #[test]
    fn every_tex_cell_serializes_precision_sensitive_values_as_strings() {
        let address = Address::default().to_readable();
        let huge = "9007199254740993";
        let raw = format!(
            r#"{{"schema":"{SCHEMA_TEX_AUTHORIZATION}","address":"{address}","cells":[
                {{"cellid":1,"haczhu":{huge}}},{{"cellid":2,"haczhu":{huge}}},
                {{"cellid":3,"satnum":{huge}}},{{"cellid":4,"satnum":{huge}}},
                {{"cellid":5,"diamonds":["WTYUIA"]}},{{"cellid":6,"dianum":16777215}},
                {{"cellid":7,"asset":{{"serial":{huge},"amount":{huge}}}}},
                {{"cellid":8,"asset":{{"serial":{huge},"amount":{huge}}}}},
                {{"cellid":11,"haczhu":{huge}}},{{"cellid":12,"haczhu":{huge}}},{{"cellid":13,"haczhu":{huge}}},
                {{"cellid":14,"satoshi":{huge}}},{{"cellid":15,"satoshi":{huge}}},{{"cellid":16,"satoshi":{huge}}},
                {{"cellid":17,"diamond":{huge}}},{{"cellid":18,"diamond":{huge}}},{{"cellid":19,"diamond":{huge}}},
                {{"cellid":20,"asset":{{"serial":{huge},"amount":{huge}}}}},
                {{"cellid":21,"asset":{{"serial":{huge},"amount":{huge}}}}},
                {{"cellid":22,"asset":{{"serial":{huge},"amount":{huge}}}}},
                {{"cellid":23,"height":1099511627775}},{{"cellid":24,"height":1099511627775}},
                {{"cellid":25,"chainid":4294967295}},
                {{"cellid":26,"diamond":{huge}}},{{"cellid":27,"diamond":{huge}}},{{"cellid":28,"diamond":{huge}}}
            ]}}"#
        );
        let auth = decode_authorization_json(&crate::CodecProfile::mainnet(), &raw).unwrap();
        assert_eq!(auth.cells.len(), 26);
        for cell in &auth.cells {
            let pairs = jsonparse::object_pairs(cell, "cell").unwrap();
            assert!(pairs.iter().any(|(key, _)| *key == "cellid"));
            assert!(!cell.contains(":9007199254740993"), "{cell}");
            assert!(!cell.contains(":1099511627775"), "{cell}");
            assert!(!cell.contains(":4294967295"), "{cell}");
        }
        assert!(auth.cells[0].contains("\"haczhu\":\"9007199254740993\""));
        assert!(auth.cells[4].contains("WTYUIA"), "{}", auth.cells[4]);
        assert!(auth.cells[5].contains("\"dianum\":\"16777215\""));
        assert!(auth.cells[6].contains("\"serial\":\"9007199254740993\""));
        assert!(auth.cells[20].contains("\"height\":\"1099511627775\""));
        assert!(auth.cells[22].contains("\"chainid\":\"4294967295\""));
        let roundtrip =
            decode_authorization_json(&crate::CodecProfile::mainnet(), &auth.to_json_string())
                .unwrap();
        assert_eq!(
            authorization_digest(&crate::CodecProfile::mainnet(), &auth).unwrap(),
            authorization_digest(&crate::CodecProfile::mainnet(), &roundtrip).unwrap()
        );
    }
}

pub use self::decode_authorization_json_with_profile as decode_authorization_json;
pub fn decode_authorization_json_with_profile(
    profile: &crate::CodecProfile,
    raw: &str,
) -> Result<Authorization, SdkError> {
    let pairs = jsonparse::object_pairs(raw, "TEX authorization")?;
    jsonparse::reject_unknown(&pairs, &["schema", "address", "cells"], "TEX authorization")?;
    let schema = jsonparse::required_string(&pairs, "schema", "TEX authorization")?;
    if schema != SCHEMA_TEX_AUTHORIZATION {
        return Err(SdkError::new(
            SdkErrorCode::UnsupportedSchema,
            format!("unsupported TEX authorization schema {schema:?}"),
        ));
    }
    let address = jsonparse::required_string(&pairs, "address", "TEX authorization")?;
    field::Address::from_readable(&address, profile.context()).map_err(SdkError::from)?;
    let raw_cells = jsonparse::required(&pairs, "cells", "TEX authorization")?;
    let cells = field::json_split_array(raw_cells)?;
    check_cell_count(cells.len())?;
    let mut canonical = Vec::with_capacity(cells.len());
    for (i, raw_cell) in cells.into_iter().enumerate() {
        let mut cell = protocol::tex::TexCell::default();
        cell.from_json(raw_cell, profile.context())
            .map_err(|e| SdkError::new(SdkErrorCode::ParseFailed, format!("cells[{i}]: {e}")))?;
        canonical.push(canonical_cell_json(&cell));
    }
    Ok(Authorization {
        schema,
        address,
        cells: canonical,
    })
}

/// Serialize each known cell from its typed value so precision-sensitive
/// integers cross the JSON/JavaScript boundary as decimal strings. Cell IDs
/// remain numbers, matching the protocol JSON schema.
fn canonical_cell_json(cell: &protocol::tex::TexCell) -> String {
    use protocol::tex::TexCell as C;
    let integer = |value: u64| field::json_escape(&value.to_string());
    let scalar =
        |id: u8, key: &str, value: u64| format!("{{\"cellid\":{id},\"{key}\":{}}}", integer(value));
    let asset = |id: u8, value: &field::AssetAmt| {
        format!(
            "{{\"cellid\":{id},\"asset\":{{\"serial\":{},\"amount\":{}}}}}",
            integer(value.serial.uint()),
            integer(value.amount.uint())
        )
    };
    let directed =
        |id: u8, endpoint_key: &str, endpoint: &field::AddrOrPtr, value_key: &str, value: u64| {
            format!(
                "{{\"cellid\":{id},\"{endpoint_key}\":{},\"{value_key}\":{}}}",
                endpoint.to_json(),
                integer(value)
            )
        };
    let directed_dia = |id: u8,
                        endpoint_key: &str,
                        endpoint: &field::AddrOrPtr,
                        diamonds: &field::DiamondNameListMax200| {
        format!(
            "{{\"cellid\":{id},\"{endpoint_key}\":{},\"diamonds\":{}}}",
            endpoint.to_json(),
            diamonds.to_json()
        )
    };
    let directed_asset = |id: u8,
                          endpoint_key: &str,
                          endpoint: &field::AddrOrPtr,
                          value: &field::AssetAmt| {
        format!(
            "{{\"cellid\":{id},\"{endpoint_key}\":{},\"asset\":{{\"serial\":{},\"amount\":{}}}}}",
            endpoint.to_json(),
            integer(value.serial.uint()),
            integer(value.amount.uint())
        )
    };
    match cell {
        C::ZhuPay { haczhu } => scalar(1, "haczhu", haczhu.uint()),
        C::ZhuGet { haczhu } => scalar(2, "haczhu", haczhu.uint()),
        C::SatPay { satnum } => scalar(3, "satnum", satnum.uint()),
        C::SatGet { satnum } => scalar(4, "satnum", satnum.uint()),
        C::DiaPay { diamonds } => format!("{{\"cellid\":5,\"diamonds\":{}}}", diamonds.to_json()),
        C::DiaGet { dianum } => scalar(6, "dianum", u64::from(*dianum)),
        C::AssetPay { asset: value } => asset(7, value),
        C::AssetGet { asset: value } => asset(8, value),
        C::CondZhuAtMost { haczhu } => scalar(11, "haczhu", haczhu.uint()),
        C::CondZhuAtLeast { haczhu } => scalar(12, "haczhu", haczhu.uint()),
        C::CondZhuEq { haczhu } => scalar(13, "haczhu", haczhu.uint()),
        C::CondSatAtMost { satoshi } => scalar(14, "satoshi", satoshi.uint()),
        C::CondSatAtLeast { satoshi } => scalar(15, "satoshi", satoshi.uint()),
        C::CondSatEq { satoshi } => scalar(16, "satoshi", satoshi.uint()),
        C::CondDiaActualAtMost { diamond } => scalar(17, "diamond", diamond.uint()),
        C::CondDiaActualAtLeast { diamond } => scalar(18, "diamond", diamond.uint()),
        C::CondDiaActualEq { diamond } => scalar(19, "diamond", diamond.uint()),
        C::CondAssetAtMost { asset: value } => asset(20, value),
        C::CondAssetAtLeast { asset: value } => asset(21, value),
        C::CondAssetEq { asset: value } => asset(22, value),
        C::CondHeightAtMost { height } => scalar(23, "height", height.uint()),
        C::CondHeightAtLeast { height } => scalar(24, "height", height.uint()),
        C::CondChainIdEq { chainid } => scalar(25, "chainid", chainid.uint() as u64),
        C::CondDiaProjectedAtMost { diamond } => scalar(26, "diamond", diamond.uint()),
        C::CondDiaProjectedAtLeast { diamond } => scalar(27, "diamond", diamond.uint()),
        C::CondDiaProjectedEq { diamond } => scalar(28, "diamond", diamond.uint()),
        C::DirectedZhuPay { to, haczhu } => directed(29, "to", to, "haczhu", haczhu.uint()),
        C::DirectedZhuGet { from, haczhu } => directed(30, "from", from, "haczhu", haczhu.uint()),
        C::DirectedSatPay { to, satnum } => directed(31, "to", to, "satnum", satnum.uint()),
        C::DirectedSatGet { from, satnum } => directed(32, "from", from, "satnum", satnum.uint()),
        C::DirectedDiaPay { to, diamonds } => directed_dia(33, "to", to, diamonds),
        C::DirectedDiaGet { from, diamonds } => directed_dia(34, "from", from, diamonds),
        C::DirectedAssetPay { to, asset } => directed_asset(35, "to", to, asset),
        C::DirectedAssetGet { from, asset } => directed_asset(36, "from", from, asset),
    }
}

/// Human rendering of a directed cell's counterparty in the canonical cell
/// JSON: a quoted readable address stays as-is, a bare number is a transaction
/// address-list pointer (`ptr:0` = the transaction main / executor).
fn directed_counterparty_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        trimmed.trim_matches('"').to_owned()
    } else {
        format!("ptr:{}", trimmed)
    }
}

pub use self::inspect_with_profile as inspect;
pub fn inspect_with_profile(
    profile: &crate::CodecProfile,
    authorization: &Authorization,
) -> Result<Inspection, SdkError> {
    inspect_typed(authorization, &typed_authorization(profile, authorization)?)
}

/// Evaluate only chain and height conditions. TEX maximum 0 means height 0,
/// unlike HeightScope's unlimited sentinel. No account or network access.
pub use self::inspect_with_profile_and_context as inspect_with_context;
pub fn inspect_with_profile_and_context(
    profile: &crate::CodecProfile,
    auth: &Authorization,
    ctx: &crate::InspectContext,
) -> Result<Inspection, SdkError> {
    use protocol::tex::TexCell::*;
    let typed = typed_authorization(profile, auth)?;
    let mut result = inspect_typed(auth, &typed)?;
    let mut minimum: Option<u64> = None;
    let mut maximum: Option<u64> = None;
    let mut chain = "unrestricted";
    for cell in typed.cells() {
        match cell {
            CondHeightAtMost { height } => {
                maximum = Some(maximum.unwrap_or(u64::MAX).min(height.uint()))
            }
            CondHeightAtLeast { height } => minimum = Some(minimum.unwrap_or(0).max(height.uint())),
            CondChainIdEq { chainid } => {
                if chainid.uint() != ctx.expected_chain_id {
                    chain = "mismatch";
                } else if chain == "unrestricted" {
                    chain = "matched";
                }
            }
            _ => {}
        }
    }
    let height = match (minimum, maximum) {
        (None, None) => "unrestricted",
        (Some(a), Some(b)) if a > b => "conflict",
        (Some(a), _) if ctx.current_height < a => "not_yet_valid",
        (_, Some(b)) if ctx.current_height > b => "expired",
        _ => "valid",
    };
    result.condition_status = Some(ConditionStatus {
        minimum,
        maximum,
        height: height.into(),
        chain: chain.into(),
    });
    Ok(result)
}

fn inspect_typed(
    authorization: &Authorization,
    typed: &protocol::tex::TexCellExecute,
) -> Result<Inspection, SdkError> {
    let repeatable = !typed
        .cells()
        .iter()
        .any(protocol::tex::TexCell::is_named_diamond);
    let mut cells = Vec::with_capacity(authorization.cells.len());
    let mut chain_id_condition = Vec::new();
    let mut height_conditions = Vec::new();
    let mut payments = Vec::new();
    let mut receipts = Vec::new();
    let mut unknown_conditions = Vec::new();
    for (index, cell) in typed.cells().iter().enumerate() {
        let raw = canonical_cell_json(cell);
        let pairs = jsonparse::object_pairs(&raw, "canonical TEX cell")?;
        let cellid = cell.cell_id();
        let category = match cellid {
            1 | 3 | 5 | 7 | 29 | 31 | 33 | 35 => "pay",
            2 | 4 | 6 | 8 | 30 | 32 | 34 | 36 => "get",
            11..=28 => "condition",
            _ => "unknown",
        };
        let value = pairs
            .iter()
            .find(|(k, _)| *k != "cellid")
            .map(|(_, v)| *v)
            .unwrap_or("");
        let display_value = value.trim_matches('"');
        let hac_value = display_value
            .parse::<u64>()
            .map(|zhu| field::Amount::zhu(zhu).to_hac_string())
            .unwrap_or_else(|_| display_value.to_owned());
        let description = match cellid {
            1 => format!(
                "Pay {} HAC ({} zhu) into TEX escrow",
                hac_value, display_value
            ),
            2 => format!(
                "Get {} HAC ({} zhu) from TEX escrow",
                hac_value, display_value
            ),
            3 => format!("Pay {} SAT into TEX escrow", value),
            4 => format!("Get {} SAT from TEX escrow", value),
            5 => format!("Pay HACD {} into TEX escrow", value),
            6 => format!("Get {} HACD from TEX escrow", value),
            7 => format!("Pay asset {} into TEX escrow", value),
            8 => format!("Get asset {} from TEX escrow", value),
            23 => format!("Require block height at most {}", value),
            24 => format!("Require block height at least {}", value),
            25 => format!("Require chain ID equal to {}", value),
            11 => format!(
                "Require HAC balance at most {} HAC ({} zhu)",
                hac_value, display_value
            ),
            12 => format!(
                "Require HAC balance at least {} HAC ({} zhu)",
                hac_value, display_value
            ),
            13 => format!(
                "Require HAC balance equal to {} HAC ({} zhu)",
                hac_value, display_value
            ),
            14 => format!("Require SAT balance at most {}", display_value),
            15 => format!("Require SAT balance at least {}", display_value),
            16 => format!("Require SAT balance equal to {}", display_value),
            17 => format!("Require actual HACD count at most {}", display_value),
            18 => format!("Require actual HACD count at least {}", display_value),
            19 => format!("Require actual HACD count equal to {}", display_value),
            20 => format!("Require asset balance at most {}", value),
            21 => format!("Require asset balance at least {}", value),
            22 => format!("Require asset balance equal to {}", value),
            26 => format!("Require projected HACD count at most {}", display_value),
            27 => format!("Require projected HACD count at least {}", display_value),
            28 => format!("Require projected HACD count equal to {}", display_value),
            29..=36 => {
                let endpoint = pairs
                    .iter()
                    .find(|(k, _)| *k == "to" || *k == "from")
                    .map(|(_, v)| *v)
                    .unwrap_or("");
                let counterparty = directed_counterparty_text(endpoint);
                let field_value = |key: &str| {
                    pairs
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.trim_matches('"'))
                        .unwrap_or("")
                };
                let hac_text = |raw: &str| {
                    raw.parse::<u64>()
                        .map(|zhu| field::Amount::zhu(zhu).to_hac_string())
                        .unwrap_or_else(|_| raw.to_owned())
                };
                match cellid {
                    29 => format!(
                        "Pay {} HAC ({} zhu) directly to {}",
                        hac_text(field_value("haczhu")),
                        field_value("haczhu"),
                        counterparty
                    ),
                    30 => format!(
                        "Take {} HAC ({} zhu) directly from transaction signer {} (you, when executing)",
                        hac_text(field_value("haczhu")),
                        field_value("haczhu"),
                        counterparty
                    ),
                    31 => format!(
                        "Pay {} SAT directly to {}",
                        field_value("satnum"),
                        counterparty
                    ),
                    32 => format!(
                        "Take {} SAT directly from transaction signer {} (you, when executing)",
                        field_value("satnum"),
                        counterparty
                    ),
                    33 => format!(
                        "Pay HACD {} directly to {}",
                        field_value("diamonds"),
                        counterparty
                    ),
                    34 => format!(
                        "Take HACD {} directly from transaction signer {} (you, when executing)",
                        field_value("diamonds"),
                        counterparty
                    ),
                    35 => format!(
                        "Pay asset {} directly to {}",
                        field_value("asset"),
                        counterparty
                    ),
                    36 => format!(
                        "Take asset {} directly from transaction signer {} (you, when executing)",
                        field_value("asset"),
                        counterparty
                    ),
                    _ => unreachable!("29..=36 outer arm covers every directed cellid"),
                }
            }
            _ => {
                unknown_conditions.push(index);
                format!("Unknown TEX cell {}", cellid)
            }
        };
        if cellid == 25 {
            chain_id_condition.push(GuardCondition {
                operator: "eq",
                value: display_value.to_owned(),
            });
        }
        if cellid == 23 || cellid == 24 {
            height_conditions.push(GuardCondition {
                operator: if cellid == 23 { "at_most" } else { "at_least" },
                value: display_value.to_owned(),
            });
        }
        let fact = CellReview {
            index,
            cellid,
            cell: raw,
            category,
            description,
        };
        if category == "pay" {
            payments.push(fact.clone());
        }
        if category == "get" {
            receipts.push(fact.clone());
        }
        cells.push(fact);
    }
    Ok(Inspection {
        authorization: authorization.clone(),
        repeatable,
        cells,
        chain_id_condition,
        height_conditions,
        condition_status: None,
        payments,
        receipts,
        unknown_conditions,
    })
}

#[cfg(test)]
mod tex_repeat_tests {
    use super::*;
    use field::{Address, Fold64};

    /// Kind 23: `repeat_of` wraps a signed bundle without re-signing, and
    /// `verify_action` accepts both the bundle and its wrapper with the same
    /// digest and authorization.
    #[test]
    fn repeat_of_wraps_signed_bundle_and_verify_action_accepts_both_kinds() {
        let account = sys::Account::create_by_password("sdk repeat verify").unwrap();
        let addr = Address::from(*account.address());
        let action = protocol::tex::TexCellExecute::create_signed(
            addr,
            vec![protocol::tex::TexCell::ZhuPay {
                haczhu: Fold64::from(1).unwrap(),
            }],
            &account,
        )
        .unwrap();
        let bundle_hex = hex::encode(action.encode());
        let repeat_hex = repeat_of(&crate::CodecProfile::mainnet(), &bundle_hex, 100).unwrap();
        let (rep, used) = protocol::tex::TexCellRepeat::decode(
            &hex::decode(&repeat_hex).unwrap(),
            hacash_params::address_policy().context(),
        )
        .unwrap();
        assert_eq!(used, repeat_hex.len() / 2);
        assert_eq!(rep.times_count(), 100);
        assert_eq!(rep.sign_hash(), action.sign_hash());

        let from_bundle = verify_action(&crate::CodecProfile::mainnet(), &bundle_hex).unwrap();
        let from_repeat =
            verify_action(&crate::CodecProfile::mainnet(), &format!("0x{repeat_hex}")).unwrap();
        assert_eq!(from_bundle, from_repeat);

        // Decode caps bind at construction too: below 2 and over the cap.
        assert!(repeat_of(&crate::CodecProfile::mainnet(), &bundle_hex, 201).is_err());
        assert!(repeat_of(&crate::CodecProfile::mainnet(), &bundle_hex, 1).is_err());
        assert!(repeat_of(&crate::CodecProfile::mainnet(), &bundle_hex, 0).is_err());
        // Non-TEX wire is refused.
        assert!(verify_action(&crate::CodecProfile::mainnet(), "abcd").is_err());
    }
}
