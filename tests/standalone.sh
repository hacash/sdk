#!/usr/bin/env bash
# Exercise the distributed archive from a consumer outside all source workspaces.
set -euo pipefail
archive="$(realpath "$1")"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p package consumer/src
tar -xzf "$archive" -C package --strip-components=1
cd consumer
cat >Cargo.toml <<'TOML'
[workspace]
[package]
name = "sdk-consumer"
version = "0.1.0"
edition = "2024"

[dependencies]
hacash-sdk = { path = "../package/sdk" }
TOML
cp ../package/sdk/tests/support/custom.rs src/custom.rs
cat >src/main.rs <<'RS'
mod custom;
use hacash_sdk::{CodecProfile, account::verify_address_with_profile};
fn main() {
    custom::exercise();
    let main = CodecProfile::mainnet();
    let leaf = CodecProfile::for_chain(42, 1, hacash_sdk::ProtocolParams::default(), hacash_sdk::ChainPolicy::from_bits(1,hacash_sdk::Signer::Version(0)).unwrap());
    assert_eq!(main.address_policy().bits(),35);
    let script = "bJASBXHo5SbNWJWbfACqZVNmi2j2hhCpe";
    assert!(verify_address_with_profile(&main,script).ok);
    assert!(!verify_address_with_profile(&leaf,script).ok);
    assert!(hacash_sdk::verify_address(&main,script).ok);
    assert_ne!(main.profile_hash,leaf.profile_hash);
    use hacash_sdk::{account::address_from_public_key};
    let profile = |a,c| main.clone().with_address_policy(
        hacash_sdk::VmPolicy::bind_versions(hacash_sdk::ChainPolicy::from_bits(0x380,hacash_sdk::Signer::ReservedLow32(a)).unwrap(),c,9).unwrap());
    let (first,second) = (profile(7,8),profile(8,7));
    assert_ne!(first.profile_hash,second.profile_hash);
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    for (p,version) in [(&first,7),(&second,8),(&first,7)] {
        assert_eq!(address_from_public_key(p,key).unwrap().version,version);
    }
}
RS
cargo run --offline --quiet
echo "Runtime profiles, concurrent snapshots and release checks passed"
# External misuse must fail with the intended diagnostics.
cat >src/main.rs <<'RS'
use hacash_sdk::{AddressPolicy,CodecProfile,ProtocolParams};
fn main() {
    let admission=AddressPolicy::new(1).unwrap();
    let _=CodecProfile::for_chain(42,1,ProtocolParams::default(),admission);
}
RS
if cargo check --offline --quiet 2>error.log; then exit 1; fi
grep -q 'E0308' error.log
grep -q 'expected .*ChainPolicy' error.log

# These are deliberately separate from the admission-only failure above.
# Confirm the public API rejects the old borrowed constructors and downcast,
# copying a snapshot, and letting a context outlive its owner.
cat >src/main.rs <<'RS'
use hacash_sdk::{ChainPolicy, CodecProfile, DecodeContext, Signer, SignerPolicy, VmAddressPolicy, VmPolicy};
fn borrowed(s: &dyn SignerPolicy, v: &dyn VmAddressPolicy) {
    let _ = Signer::Custom(s);
    let _ = VmPolicy::Custom(v);
}
fn take_copy<T: Copy>() {}
fn recover(p: &ChainPolicy) { let _ = p.extension::<u8>(); }
fn dangling<'a>() -> DecodeContext<'a> {
    let profile = CodecProfile::mainnet();
    profile.context()
}
fn main() { take_copy::<ChainPolicy>(); }
RS
if cargo check --offline --quiet 2>error.log; then exit 1; fi
test "$(grep -c 'error\[E0308\]' error.log)" -eq 2
for code in E0599 E0277 E0515; do grep -Fq "error[$code]" error.log; done
echo "Six invalid SDK uses rejected with expected diagnostics"

# A second crate must compile and sign with neither VM nor mainnet features.
mkdir -p ../leaf/src
cd ../leaf
cat >Cargo.toml <<'TOML'
[workspace]
[package]
name = "leaf-consumer"
version = "0.1.0"
edition = "2024"

[dependencies]
sdk = { path = "../package/sdk/core", default-features = false }
TOML
cat >src/main.rs <<'RS'
use sdk::{Address, ChainPolicy, Signer, SignerPolicy, Keypair, SignatureDomain, SIGN_DOMAIN_TX};
struct Leaf;
impl SignerPolicy for Leaf {
    fn identity(&self) -> [u8;32] { [93;32] }
    fn is_signer(&self, a:&Address) -> bool { matches!(a.version(), 11 | 12) }
    fn is_unknown(&self, _: &Address) -> bool { false }
    fn derive(&self, body:[u8;20]) -> Address {
        let mut raw = [11 + (body[0] & 1);21];
        raw[1..].copy_from_slice(&body);
        Address::from(raw)
    }
}
fn main() {
    let p = ChainPolicy::from_bits((1<<11)|(1<<12), Signer::Custom(std::sync::Arc::new(Leaf))).unwrap();
    let k = Keypair::generate(42);
    let domain = SignatureDomain(SIGN_DOMAIN_TX);
    let sig = k.sign(b"standalone", domain);
    assert!(k.verify(b"standalone", domain, &sig, &p));
    let a = sdk::address_from_public_key(&k.public_key(), &p).unwrap();
    assert!(p.is_signer(&a));
    let wrong = ChainPolicy::from_bits(p.bits(), Signer::Version(23-a.version())).unwrap();
    assert!(!sdk::verify_sign(&k.public_key(), &a, b"standalone", domain, &sig, &wrong));
}
RS
cargo tree --offline -e normal,build --prefix none >tree.txt
if grep -E '^(hvm(-[^ ]+)?|vmwire|mainnet(-[^ ]+)?|hacash-params) ' tree.txt; then exit 1; fi
cargo run --offline --quiet
echo "Independent signer-only consumer passed without HVM or mainnet"
