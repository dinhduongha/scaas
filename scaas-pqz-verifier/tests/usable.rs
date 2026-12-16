// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! verifier-pq-sign Task 4 (Q11, controller call 3): the verifier is usable before it serves. At start the service reads
//! its own UA's record at the pinned registry on every node: not registered, a record of another kind under this id, a
//! record holding another key, or (where the kind's verifier has no precompile) no complete cached expanded key, each
//! stops the start with a named refusal printing the UA id and the kind. On a chain whose verifier uses a precompile no
//! cache is asked. A `secp256k1` control reads nothing. Here on a chain stub, which may answer what a chain cannot (a
//! lying node, F2); the "not registered" case and a registered key also run on anvil (tests/anvil.rs). UNAUDITED.

use std::sync::Mutex;

use alloy::primitives::{Address, Bytes, B256};
use alloy::sol_types::SolCall;
use async_trait::async_trait;

use scaas_pqz_verifier::abi::{IUARegistry, IUAVerifyOnlyVerifier};
use scaas_pqz_verifier::chain::{Block, Chain, ChainError};
use scaas_pqz_verifier::{
    check_verifier_ua, PqVerdictKey, VerdictKey, VerdictSigner, MLDSA44, MLDSA65,
};

const REGISTRY: Address = Address::repeat_byte(0x5c);
const VERIFIER: Address = Address::repeat_byte(0x77);

/// What the registry and the kind's verifier answer.
struct Stub {
    kind_of: u16,
    key: Vec<u8>,
    precompile: Address,
    parts: [Address; 3],
    /// every read, by its function's name
    asked: Mutex<Vec<&'static str>>,
}

impl Stub {
    /// The honest answers for a registered `key`: its kind, its key, no precompile, every part cached.
    fn registered(key: &dyn VerdictSigner) -> Self {
        Self {
            kind_of: key.kind(),
            key: key.key_data(),
            precompile: Address::ZERO,
            parts: [
                Address::repeat_byte(1),
                Address::repeat_byte(2),
                Address::ZERO,
            ],
            asked: Mutex::new(vec![]),
        }
    }
}

#[async_trait]
impl Chain for Stub {
    fn nodes(&self) -> usize {
        1
    }
    async fn head(&self, _: usize) -> Result<u64, ChainError> {
        Ok(100)
    }
    async fn header(&self, _: usize, n: u64) -> Result<B256, ChainError> {
        Ok(B256::with_last_byte(n as u8))
    }
    async fn code(&self, _: usize, _: Block, _: Address) -> Result<Bytes, ChainError> {
        Ok(Bytes::new())
    }
    async fn call(
        &self,
        _: usize,
        _: Block,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, ChainError> {
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        let mut asked = self.asked.lock().unwrap();
        let out = if to == REGISTRY && sel == IUARegistry::kindOfCall::SELECTOR {
            asked.push("kindOf");
            IUARegistry::kindOfCall::abi_encode_returns(&self.kind_of)
        } else if to == REGISTRY && sel == IUARegistry::keyOfCall::SELECTOR {
            asked.push("keyOf");
            IUARegistry::keyOfCall::abi_encode_returns(&Bytes::from(self.key.clone()))
        } else if to == REGISTRY && sel == IUARegistry::verifierOfCall::SELECTOR {
            asked.push("verifierOf");
            IUARegistry::verifierOfCall::abi_encode_returns(&VERIFIER)
        } else if to == REGISTRY && sel == IUARegistry::expandedKeyOfCall::SELECTOR {
            asked.push("expandedKeyOf");
            IUARegistry::expandedKeyOfCall::abi_encode_returns(&self.parts)
        } else if to == VERIFIER && sel == IUAVerifyOnlyVerifier::PRECOMPILECall::SELECTOR {
            asked.push("PRECOMPILE");
            IUAVerifyOnlyVerifier::PRECOMPILECall::abi_encode_returns(&self.precompile)
        } else {
            return Err(ChainError::Revert(Bytes::new()));
        };
        Ok(out.into())
    }
}

fn key(kind: u16) -> PqVerdictKey {
    PqVerdictKey::from_secret(kind, zeroize::Zeroizing::new(vec![0x5d; 32])).unwrap()
}

/// The refusal of `stub` for `key`: it names `want`, the UA id and the kind.
async fn refused(stub: &Stub, key: &dyn VerdictSigner, want: &str) {
    let e = check_verifier_ua(stub, key, REGISTRY)
        .await
        .err()
        .unwrap_or_else(|| panic!("{want}: not refused"));
    let t = format!("{e:#}");
    assert!(t.contains(want), "want `{want}`, got: {t}");
    assert!(t.contains(&key.ua().to_string()), "the UA id in: {t}");
    assert!(
        t.contains(&format!("{:#06x}", key.kind())),
        "the kind in: {t}"
    );
}

#[tokio::test]
async fn usable_before_it_serves() {
    let k = key(MLDSA65);
    // the positive control: registered, its kind, its key, every part cached, no precompile
    let s = Stub::registered(&k);
    check_verifier_ua(&s, &k, REGISTRY).await.unwrap();
    assert_eq!(
        *s.asked.lock().unwrap(),
        [
            "kindOf",
            "keyOf",
            "verifierOf",
            "PRECOMPILE",
            "expandedKeyOf"
        ]
    );
    // not registered
    refused(
        &Stub {
            kind_of: 0,
            ..Stub::registered(&k)
        },
        &k,
        "not registered",
    )
    .await;
    // a record of another kind under this id (a lying node)
    refused(
        &Stub {
            kind_of: MLDSA44,
            ..Stub::registered(&k)
        },
        &k,
        "a record of kind 0x0130",
    )
    .await;
    // another key (a lying node)
    let mut other = k.key_data();
    other[0] ^= 1;
    refused(
        &Stub {
            key: other,
            ..Stub::registered(&k)
        },
        &k,
        "another key",
    )
    .await;
    // no cached key without a precompile: one part missing, then the other
    for i in 0..2 {
        let mut parts = Stub::registered(&k).parts;
        parts[i] = Address::ZERO;
        refused(
            &Stub {
                parts,
                ..Stub::registered(&k)
            },
            &k,
            "no cached expanded key",
        )
        .await;
    }
    // mldsa44 has one part: its second slot unset is complete
    let k44 = key(MLDSA44);
    let s = Stub {
        parts: [Address::repeat_byte(1), Address::ZERO, Address::ZERO],
        ..Stub::registered(&k44)
    };
    check_verifier_ua(&s, &k44, REGISTRY).await.unwrap();
}

/// A verifier with a precompile: no cache is asked and the start goes on, parts or not.
#[tokio::test]
async fn precompile_asks_no_cache() {
    let k = key(MLDSA65);
    let s = Stub {
        precompile: Address::repeat_byte(0x0a),
        parts: [Address::ZERO; 3],
        ..Stub::registered(&k)
    };
    check_verifier_ua(&s, &k, REGISTRY).await.unwrap();
    assert!(!s.asked.lock().unwrap().contains(&"expandedKeyOf"));
}

/// The `secp256k1` control reads no record.
#[tokio::test]
async fn native_control_reads_nothing() {
    let k = VerdictKey::from_secret(zeroize::Zeroizing::new(vec![0x11; 32])).unwrap();
    let s = Stub {
        kind_of: 0,
        ..Stub::registered(&key(MLDSA65))
    };
    check_verifier_ua(&s, &k, REGISTRY).await.unwrap();
    assert!(s.asked.lock().unwrap().is_empty());
}
