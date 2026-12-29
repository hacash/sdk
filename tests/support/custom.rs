// Exercise only the public surface available in the standalone archive.
use hacash_sdk::{
    Address, AddressPolicy, ChainPolicy, CodecProfile, Signer, SignerPolicy, VmAddressPolicy,
    VmPolicy, VmPolicyExt, account::address_from_public_key,
};

pub struct TaggedSigner(pub u8);
impl SignerPolicy for TaggedSigner {
    fn identity(&self) -> [u8; 32] {
        [self.0; 32]
    }
    fn is_signer(&self, a: &Address) -> bool {
        a.version() == 12 && a.as_array()[1] == self.0
    }
    fn is_unknown(&self, _: &Address) -> bool {
        false
    }
    fn derive(&self, body: [u8; 20]) -> Address {
        tag(self.0, body)
    }
}

fn tag(prefix: u8, body: [u8; 20]) -> Address {
    let mut raw = [12; 21];
    raw[1..].copy_from_slice(&body);
    raw[1] = prefix;
    Address::from(raw)
}
struct TaggedVm(u8);
impl VmAddressPolicy for TaggedVm {
    fn identity(&self) -> [u8; 32] {
        [self.0; 32]
    }
    fn is_contract(&self, a: &Address) -> bool {
        a.as_array()[1] == self.0
    }
    fn is_scriptmh(&self, a: &Address) -> bool {
        a.as_array()[1] == self.0 + 1
    }
    fn derive_contract(&self, b: [u8; 20]) -> Address {
        tag(self.0, b)
    }
    fn derive_script(&self, b: [u8; 20]) -> Address {
        tag(self.0 + 1, b)
    }
}

use std::sync::{Arc, Weak};

fn runtime_profile(input: &str) -> (CodecProfile, Weak<TaggedSigner>, Weak<TaggedVm>) {
    let (signer, vm) = input.split_once(',').unwrap();
    let signer = Arc::new(TaggedSigner(signer.parse().unwrap()));
    let vm = Arc::new(TaggedVm(vm.parse().unwrap()));
    let admission = AddressPolicy::new(1 << 12).unwrap();
    let base = ChainPolicy::new(admission, Signer::Custom(signer.clone())).unwrap();
    let chain = VmPolicy::Custom(vm.clone()).bind(base).unwrap();
    let profile = CodecProfile::for_chain(77, 1, hacash_sdk::ProtocolParams::default(), chain);
    (profile, Arc::downgrade(&signer), Arc::downgrade(&vm))
}

pub fn exercise() {
    let mut config = String::from("11,2");
    let (a, old_signer, old_vm) = runtime_profile(&config);
    let same = runtime_profile(&config).0;
    assert_eq!(same.profile_hash, a.profile_hash);
    assert_eq!(same.address_policy(), a.address_policy());
    config.replace_range(3.., "4");
    let b = a
        .clone()
        .with_address_policy(runtime_profile(&config).0.address_policy().clone());
    let c = runtime_profile("13,2").0;
    drop(config);
    let base = ChainPolicy::new(
        a.address_policy().admission(),
        a.address_policy().signer().clone(),
    )
    .unwrap();
    let leaf = a.clone().with_address_policy(base.clone());
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let payer = |p: &CodecProfile| address_from_public_key(p, key).unwrap().address;
    assert_ne!(a.profile_hash, b.profile_hash);
    assert_ne!(a.profile_hash, c.profile_hash);
    assert_ne!(a.profile_hash, leaf.profile_hash);
    assert_eq!(payer(&a), payer(&b));
    assert_eq!(payer(&a), payer(&leaf));
    assert_ne!(payer(&a), payer(&c));
    assert!(base.vm().is_err());
    let addr = a.address_policy().derive_contract([42; 20]).unwrap();
    assert!(c.address_policy().is_contract(&addr));
    assert!(!b.address_policy().is_contract(&addr));
    assert!(!base.is_signer(&addr));
    assert!(Address::from_readable(&addr.to_readable(), leaf.context()).is_ok());

    let snapshot = a.address_policy().clone();
    drop((a, base, leaf));
    assert!(old_signer.upgrade().is_some() && old_vm.upgrade().is_some());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(snapshot.derive_contract([42; 20]).unwrap(), addr);
            assert!(snapshot.is_signer(&tag(11, [1; 20])));
        });
        scope.spawn(|| {
            assert!(!b.address_policy().is_contract(&addr));
            assert!(!c.address_policy().is_signer(&tag(11, [1; 20])));
        });
    });
    drop(snapshot);
    assert!(old_signer.upgrade().is_none() && old_vm.upgrade().is_none());
}
