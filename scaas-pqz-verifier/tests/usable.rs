// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! verifier-pq-sign Task 4 (Q11, controller call 3): the verifier is usable before it serves. At start the service reads
//! its own UA's record at the pinned registry by `rpc_policy` (review CX-4): not registered, a record of another kind under
//! this id, a record holding another key, or (where the verifier the registry checks it with reads the cache: no
//! precompile, or a verify-only verifier of key form 1) no complete cached expanded key at the generation holding the
//! record, each stops the start with a named refusal printing the UA id and the kind. Otherwise no cache is asked. A `secp256k1` control reads nothing. Here on a chain stub, which may answer what a chain cannot (a
//! lying node, F2); the "not registered" case and a registered key also run on anvil (tests/anvil.rs). UNAUDITED.

use std::sync::Mutex;

use alloy::primitives::{Address, Bytes, B256};
use alloy::sol_types::SolCall;
use async_trait::async_trait;

use scaas_pqz_verifier::abi::{IUARegistry, IUAVerifyOnlyVerifier};
use scaas_pqz_verifier::chain::{Block, Chain, ChainError};
use scaas_pqz_verifier::{
    check_verifier_ua, PqVerdictKey, RpcPolicy, VerdictKey, VerdictSigner, MLDSA44, MLDSA65,
};

const REGISTRY: Address = Address::repeat_byte(0x5c);
const VERIFIER: Address = Address::repeat_byte(0x77);
/// review CX-3: an older generation holding the record, and its verifier of the kind
const HOLDER: Address = Address::repeat_byte(0x4b);
const HOLDER_VERIFIER: Address = Address::repeat_byte(0x78);
/// spec 2026-12-21-pq-kind-path KP-15: `REGISTRY`'s `mldsa44` verifier where the view names one apart
const VERIFIER44: Address = Address::repeat_byte(0x79);

/// What one node's registry and the kind's verifiers answer.
#[derive(Clone)]
struct View {
    kind_of: u16,
    key: Vec<u8>,
    precompile: Address,
    parts: [Address; 3],
    /// the generation `holderOf` names (`REGISTRY`: held here), whether the kind is verify-only at `REGISTRY`, the
    /// holder's verifier's `PRECOMPILE()`, the holder's own cache (`expandedKeyOf` at `HOLDER`), and the `KEY_FORM()` of
    /// `REGISTRY`'s verifier (re-review FR1-1, FR1-2)
    holder: Address,
    verify_only: bool,
    holder_precompile: Address,
    holder_parts: [Address; 3],
    key_form: u8,
    /// the node does not answer at all, or not `PRECOMPILE()`
    dead: bool,
    precompile_dead: bool,
    /// KP-15: `REGISTRY`'s `mldsa44` verifier apart (`VERIFIER44`) and its `PRECOMPILE()`; `None`: one verifier for every
    /// kind (`VERIFIER`)
    precompile44: Option<Address>,
}

/// The chain's nodes, one view each.
struct Stub {
    views: Vec<View>,
    /// every read, by its function's name
    asked: Mutex<Vec<&'static str>>,
}

impl View {
    /// The honest answers for a registered `key`: its kind, its key, no precompile, every part cached, held here.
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
            holder: REGISTRY,
            verify_only: false,
            holder_precompile: Address::ZERO,
            holder_parts: [Address::ZERO; 3],
            key_form: 0,
            dead: false,
            precompile_dead: false,
            precompile44: None,
        }
    }
}

impl Stub {
    fn of(views: Vec<View>) -> Self {
        Self {
            views,
            asked: Mutex::new(vec![]),
        }
    }
}

impl From<View> for Stub {
    fn from(v: View) -> Self {
        Self::of(vec![v])
    }
}

fn down() -> ChainError {
    ChainError::Rpc("down".into())
}

#[async_trait]
impl Chain for Stub {
    fn nodes(&self) -> usize {
        self.views.len()
    }
    async fn head(&self, n: usize) -> Result<u64, ChainError> {
        if self.views[n].dead {
            return Err(down());
        }
        Ok(100)
    }
    async fn header(&self, n: usize, b: u64) -> Result<B256, ChainError> {
        if self.views[n].dead {
            return Err(down());
        }
        Ok(B256::with_last_byte(b as u8))
    }
    async fn finalized(&self, n: usize) -> Result<u64, ChainError> {
        self.head(n).await
    }
    async fn time(&self, _: usize, _: Block) -> Result<u64, ChainError> {
        Ok(0)
    }
    async fn code(&self, _: usize, _: Block, _: Address) -> Result<Bytes, ChainError> {
        Ok(Bytes::new())
    }
    async fn storage(&self, _: usize, _: Block, _: Address, _: B256) -> Result<B256, ChainError> {
        Ok(B256::ZERO)
    }
    async fn call(
        &self,
        n: usize,
        _: Block,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, ChainError> {
        let v = &self.views[n];
        if v.dead {
            return Err(down());
        }
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        let mut asked = self.asked.lock().unwrap();
        let out = if to == REGISTRY && sel == IUARegistry::kindOfCall::SELECTOR {
            asked.push("kindOf");
            IUARegistry::kindOfCall::abi_encode_returns(&v.kind_of)
        } else if to == REGISTRY && sel == IUARegistry::keyOfCall::SELECTOR {
            asked.push("keyOf");
            IUARegistry::keyOfCall::abi_encode_returns(&Bytes::from(v.key.clone()))
        } else if to == REGISTRY && sel == IUARegistry::holderOfCall::SELECTOR {
            asked.push("holderOf");
            IUARegistry::holderOfCall::abi_encode_returns(&IUARegistry::holderOfReturn {
                holder: v.holder,
                kind: v.kind_of,
                pqzHome: Address::ZERO,
            })
        } else if to == REGISTRY && sel == IUARegistry::verifyOnlyCall::SELECTOR {
            asked.push("verifyOnly");
            IUARegistry::verifyOnlyCall::abi_encode_returns(&v.verify_only)
        } else if to == REGISTRY && sel == IUARegistry::verifierOfCall::SELECTOR {
            asked.push("verifierOf");
            let kind = IUARegistry::verifierOfCall::abi_decode(&data).unwrap().kind;
            let v = match v.precompile44 {
                Some(_) if kind == MLDSA44 => VERIFIER44,
                _ => VERIFIER,
            };
            IUARegistry::verifierOfCall::abi_encode_returns(&v)
        } else if to == HOLDER && sel == IUARegistry::verifierOfCall::SELECTOR {
            asked.push("holder verifierOf");
            IUARegistry::verifierOfCall::abi_encode_returns(&HOLDER_VERIFIER)
        } else if to == REGISTRY && sel == IUARegistry::expandedKeyOfCall::SELECTOR {
            asked.push("expandedKeyOf");
            IUARegistry::expandedKeyOfCall::abi_encode_returns(&v.parts)
        } else if to == HOLDER && sel == IUARegistry::expandedKeyOfCall::SELECTOR {
            asked.push("holder expandedKeyOf");
            IUARegistry::expandedKeyOfCall::abi_encode_returns(&v.holder_parts)
        } else if to == VERIFIER && sel == IUAVerifyOnlyVerifier::KEY_FORMCall::SELECTOR {
            asked.push("KEY_FORM");
            IUAVerifyOnlyVerifier::KEY_FORMCall::abi_encode_returns(&v.key_form)
        } else if sel == IUAVerifyOnlyVerifier::PRECOMPILECall::SELECTOR
            && to == VERIFIER44
            && v.precompile44.is_some()
        {
            asked.push("PRECOMPILE");
            IUAVerifyOnlyVerifier::PRECOMPILECall::abi_encode_returns(&v.precompile44.unwrap())
        } else if sel == IUAVerifyOnlyVerifier::PRECOMPILECall::SELECTOR
            && (to == VERIFIER || to == HOLDER_VERIFIER)
        {
            asked.push("PRECOMPILE");
            if v.precompile_dead {
                return Err(down());
            }
            let pc = if to == VERIFIER {
                v.precompile
            } else {
                v.holder_precompile
            };
            IUAVerifyOnlyVerifier::PRECOMPILECall::abi_encode_returns(&pc)
        } else {
            return Err(ChainError::Revert(Bytes::new()));
        };
        Ok(out.into())
    }
}

/// The start check by `policy`.
async fn check(stub: &Stub, key: &dyn VerdictSigner, policy: RpcPolicy) -> anyhow::Result<()> {
    check_verifier_ua(stub, key, REGISTRY, policy).await
}

fn key(kind: u16) -> PqVerdictKey {
    PqVerdictKey::from_secret(kind, zeroize::Zeroizing::new(vec![0x5d; 32])).unwrap()
}

/// The refusal of `stub` for `key`: it names `want`, the UA id and the kind.
async fn refused(stub: &Stub, key: &dyn VerdictSigner, want: &str) {
    let e = check(stub, key, RpcPolicy::Failover)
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
    let s = Stub::from(View::registered(&k));
    check(&s, &k, RpcPolicy::Failover).await.unwrap();
    assert_eq!(
        *s.asked.lock().unwrap(),
        [
            "kindOf",
            "keyOf",
            "holderOf",
            "verifierOf",
            "PRECOMPILE",
            "expandedKeyOf"
        ]
    );
    // not registered
    refused(
        &Stub::from(View {
            kind_of: 0,
            ..View::registered(&k)
        }),
        &k,
        "not registered",
    )
    .await;
    // a record of another kind under this id (a lying node)
    refused(
        &Stub::from(View {
            kind_of: MLDSA44,
            ..View::registered(&k)
        }),
        &k,
        "a record of kind 0x0130",
    )
    .await;
    // another key (a lying node)
    let mut other = k.key_data();
    other[0] ^= 1;
    refused(
        &Stub::from(View {
            key: other,
            ..View::registered(&k)
        }),
        &k,
        "another key",
    )
    .await;
    // no cached key without a precompile: one part missing, then the other
    for i in 0..2 {
        let mut parts = View::registered(&k).parts;
        parts[i] = Address::ZERO;
        refused(
            &Stub::from(View {
                parts,
                ..View::registered(&k)
            }),
            &k,
            "no cached expanded key",
        )
        .await;
    }
    // mldsa44 has one part: its second slot unset is complete
    let k44 = key(MLDSA44);
    let s = Stub::from(View {
        parts: [Address::repeat_byte(1), Address::ZERO, Address::ZERO],
        ..View::registered(&k44)
    });
    check(&s, &k44, RpcPolicy::Failover).await.unwrap();
}

/// A verifier with a precompile: no cache is asked and the start goes on, parts or not.
#[tokio::test]
async fn precompile_asks_no_cache() {
    let k = key(MLDSA65);
    let s = Stub::from(View {
        precompile: Address::repeat_byte(0x0a),
        parts: [Address::ZERO; 3],
        ..View::registered(&k)
    });
    check(&s, &k, RpcPolicy::Failover).await.unwrap();
    assert!(!s.asked.lock().unwrap().contains(&"expandedKeyOf"));
}

/// Spec 2026-12-21-pq-kind-path KP-15 (a check of built behaviour): the cached expanded key is asked exactly where the
/// registry's verifier of the key's own kind names no precompile, whatever the other ML-DSA kind's path. Stand-in A
/// (`mldsa65` cached, `mldsa44` on a precompile) with an `mldsa65` key: asked; stand-in B (the reverse) with an `mldsa65`
/// key: not asked; B with an `mldsa44` key: asked. No part is cached, so an ask is also a refusal.
#[tokio::test]
async fn the_cache_follows_the_key_s_own_kind() {
    let on = Address::repeat_byte(0x0a);
    let stand_in = |k: &PqVerdictKey, p65: Address, p44: Address| {
        Stub::from(View {
            precompile: p65,
            precompile44: Some(p44),
            parts: [Address::ZERO; 3],
            ..View::registered(k)
        })
    };
    let asked = |s: &Stub| s.asked.lock().unwrap().contains(&"expandedKeyOf");
    let (k65, k44) = (key(MLDSA65), key(MLDSA44));
    let a = stand_in(&k65, Address::ZERO, on);
    assert!(check(&a, &k65, RpcPolicy::Failover).await.is_err());
    assert!(asked(&a), "A, mldsa65: the cache asked");
    let b = stand_in(&k65, on, Address::ZERO);
    check(&b, &k65, RpcPolicy::Failover).await.unwrap();
    assert!(!asked(&b), "B, mldsa65: no cache asked");
    let b44 = stand_in(&k44, on, Address::ZERO);
    assert!(check(&b44, &k44, RpcPolicy::Failover).await.is_err());
    assert!(asked(&b44), "B, mldsa44: the cache asked");
    // control: A with an mldsa44 key, on its precompile: no cache asked
    let a44 = stand_in(&k44, Address::ZERO, on);
    check(&a44, &k44, RpcPolicy::Failover).await.unwrap();
    assert!(!asked(&a44), "A, mldsa44: no cache asked");
}

/// The `secp256k1` control reads no record.
#[tokio::test]
async fn native_control_reads_nothing() {
    let k = VerdictKey::from_secret(zeroize::Zeroizing::new(vec![0x11; 32])).unwrap();
    let s = Stub::from(View {
        kind_of: 0,
        ..View::registered(&key(MLDSA65))
    });
    check(&s, &k, RpcPolicy::Failover).await.unwrap();
    assert!(s.asked.lock().unwrap().is_empty());
}

/// Review CX-3 (= B-2, F-4): a node that does not answer `PRECOMPILE()` is that node's failure, never a skipped cache check:
/// alone, the start is refused; beside an answering node (failover), that node decides. A revert is the registry's own
/// "has a precompile" (its control: no cache asked).
#[tokio::test]
async fn an_unanswered_precompile_probe_is_no_answer() {
    let k = key(MLDSA65);
    let no_cache = View {
        parts: [Address::ZERO; 3],
        ..View::registered(&k)
    };
    let mute = View {
        precompile_dead: true,
        ..no_cache.clone()
    };
    let e = check(&Stub::from(mute.clone()), &k, RpcPolicy::Failover)
        .await
        .expect_err("a mute PRECOMPILE() refused");
    assert!(format!("{e:#}").contains("PRECOMPILE()"), "{e:#}");
    // the next node answers: its view decides (no cached key)
    let e = check(&Stub::of(vec![mute, no_cache]), &k, RpcPolicy::Failover)
        .await
        .expect_err("the answering node's refusal");
    assert!(format!("{e:#}").contains("no cached expanded key"), "{e:#}");
}

/// Review CX-3: a record another generation holds is checked by that generation's verifier (`requireAuthorized`), unless
/// the kind is verify-only at the pinned registry: the probe asks that verifier. The cache read is the holder's own
/// (re-review FR1-2, as `UAStore.cacheAt(h, …)`). Verify-only (re-review FR1-1, CTR-UA-0060): no `PRECOMPILE()` asked (the
/// registry requires that verifier to have one); the holder's complete cache required iff its `KEY_FORM()` is 1.
#[tokio::test]
async fn the_holding_generation_s_verifier_is_probed() {
    let k = key(MLDSA65);
    let cached = View::registered(&k).parts;
    // the pinned registry's verifier has a precompile, the holder's has none, no part cached
    let held = View {
        precompile: Address::repeat_byte(0x0a),
        parts: [Address::ZERO; 3],
        holder: HOLDER,
        ..View::registered(&k)
    };
    refused(&Stub::from(held.clone()), &k, "no cached expanded key").await;
    // the holder's cache is read, not the pinned registry's answer
    check(
        &Stub::from(View {
            holder_parts: cached,
            ..held.clone()
        }),
        &k,
        RpcPolicy::Failover,
    )
    .await
    .expect("the holder's cache complete: starts");
    refused(
        &Stub::from(View {
            parts: cached,
            ..held.clone()
        }),
        &k,
        "no cached expanded key",
    )
    .await;
    // verify-only here, key form 0: the pinned registry's verifier, no cache and no PRECOMPILE() asked
    let vo = View {
        verify_only: true,
        ..held
    };
    let s = Stub::from(vo.clone());
    check(&s, &k, RpcPolicy::Failover).await.unwrap();
    let asked = s.asked.lock().unwrap().clone();
    assert!(!asked.contains(&"holder verifierOf"), "{asked:?}");
    assert!(!asked.contains(&"PRECOMPILE"), "{asked:?}");
    assert!(asked.contains(&"KEY_FORM"), "{asked:?}");
    // verify-only, key form 1: the holder's complete cache required
    let vo1 = View { key_form: 1, ..vo };
    refused(&Stub::from(vo1.clone()), &k, "no cached expanded key").await;
    check(
        &Stub::from(View {
            holder_parts: cached,
            ..vo1
        }),
        &k,
        RpcPolicy::Failover,
    )
    .await
    .expect("verify-only, key form 1, the holder's cache complete: starts");
}

/// Re-review RR1-B-2: `strict_majority` over one node is a named refusal of `check_verifier_ua` (a caller with no
/// `Config::parse`), never a panic.
#[tokio::test]
async fn strict_majority_over_one_node_is_refused() {
    let k = key(MLDSA65);
    let e = check(
        &Stub::from(View::registered(&k)),
        &k,
        RpcPolicy::StrictMajority,
    )
    .await
    .expect_err("one node, strict_majority");
    assert!(
        format!("{e:#}").contains("strict_majority: two rpc_urls or more"),
        "{e:#}"
    );
}

/// Review CX-4 (B-3): the start check reads by the configured policy (ARCH-POS-0015). Failover: a node that does not answer
/// is passed over. Strict majority: one stale node of three does not veto the start; two stale nodes are the majority.
#[tokio::test]
async fn the_start_check_follows_the_rpc_policy() {
    let k = key(MLDSA65);
    let good = View::registered(&k);
    let dead = View {
        dead: true,
        ..good.clone()
    };
    let stale = View {
        kind_of: 0,
        ..good.clone()
    };
    check(
        &Stub::of(vec![dead.clone(), good.clone()]),
        &k,
        RpcPolicy::Failover,
    )
    .await
    .expect("failover past a node that does not answer");
    check(
        &Stub::of(vec![good.clone(), good.clone(), stale.clone()]),
        &k,
        RpcPolicy::StrictMajority,
    )
    .await
    .expect("one stale node of three");
    let e = check(
        &Stub::of(vec![good.clone(), stale.clone(), stale]),
        &k,
        RpcPolicy::StrictMajority,
    )
    .await
    .expect_err("two stale nodes of three");
    assert!(format!("{e:#}").contains("not registered"), "{e:#}");
    let e = check(
        &Stub::of(vec![dead.clone(), dead, good]),
        &k,
        RpcPolicy::StrictMajority,
    )
    .await
    .expect_err("one node answering of three");
    assert!(format!("{e:#}").contains("RPC_NO_MAJORITY"), "{e:#}");
}
