/// WASM binding v4 uses SdkProfile.mainnet()/new() and instance methods.
/// Independent of the transaction ABI and the JSON transport version.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn sdk_host_version() -> u32 {
    4
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn sdk_has_vm_view() -> bool {
    cfg!(feature = "vm-view")
}

/// Transport version (§5): bumped when the envelope/payload semantics change.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn sdk_transport_version() -> u32 {
    hacash_sdk::service::TRANSPORT_VERSION
}

/// Explicit network binding for one wallet.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub struct SdkProfile(hacash_sdk::CodecProfile);

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl SdkProfile {
    pub fn mainnet() -> Self {
        Self(hacash_sdk::CodecProfile::mainnet())
    }
    #[wasm_bindgen(constructor)]
    pub fn new(
        chain_id: u32,
        params_version: u32,
        protocol: &[u8],
        require_chain_id: bool,
        address_versions: u32,
        signer_version: u32,
        reserve_low32: bool,
        vm_versions: &[u8],
    ) -> Result<SdkProfile, wasm_bindgen::JsError> {
        use hacash_sdk::{ChainPolicy, Signer, VmPolicy};
        let invalid = || wasm_bindgen::JsError::new("invalid address policy");
        let version = u8::try_from(signer_version).map_err(|_| invalid())?;
        let signer = if reserve_low32 {
            Signer::ReservedLow32(version)
        } else {
            Signer::Version(version)
        };
        let chain = ChainPolicy::from_bits(address_versions, signer).ok_or_else(invalid)?;
        let policy = match vm_versions {
            [] => chain,
            &[contract, script] => {
                VmPolicy::bind_versions(chain, contract, script).ok_or_else(invalid)?
            }
            _ => return Err(invalid()),
        };
        hacash_sdk::CodecProfile::from_protocol_bytes(chain_id, params_version, protocol, policy)
            .map(|p| Self(p.with_required_chain_id(require_chain_id)))
            .map_err(|err| wasm_bindgen::JsError::new(&err.to_string()))
    }

    pub fn sdk_invoke_json(&self, operation_id: u16, payload: &[u8]) -> String {
        hacash_sdk::service::invoke_json_with_profile(operation_id, payload, &self.0)
    }
}
