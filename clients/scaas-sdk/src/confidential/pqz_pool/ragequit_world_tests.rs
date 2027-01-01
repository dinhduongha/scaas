// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 32 over the scripted pool of the scan's tests: the depositor's own ragequit, and the cooperative exit of
//! two wallets that share no state, each over one real proof; every refusal beside it. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::ask::tests::{path_to, told, verifier};
use super::super::handoff::tests::VERIFIER;
use super::super::ops::Ends;
use super::super::scan::PqzAnonAmount;
use super::super::world::*;
use super::*;
use crate::op::tests::committed::{configure, Shelf};
use crate::op::SubmitPath;
use crate::vault::MemoryStore;
use scaas_rpc::Policy;
use std::sync::atomic::Ordering::SeqCst;

const KIND: u16 = 0x0131;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
fn proofs(s: &Sdk) -> u32 {
    s.proofs.load(SeqCst)
}

/// PQP-0114's ragequit row: what public data ties to the exit beside its own fields.
fn reveals_the_line(p: &Prepared) {
    let of = p.review().into_iter().find(|f| f.name == "reveals");
    let of = of.unwrap().value;
    for t in [
        "the withdraw that made a change note",
        "earlier steps may be inferred",
    ] {
        assert!(of.contains(t), "{of}");
    }
}

/// PQP-0030, PQP-0116: the whole live value goes back to its depositor; a passed note is its depositor's alone to take back.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_ragequit_is_proved_and_waits_for_its_key() {
    let (mut w, key) = World::signing(false, KIND).await;
    w.sim.public(400);
    w.land();
    let note = one(&w.scan().await).id;
    // a hidden payout is sealed to the wallet's own current key
    w.keyed(1);
    let own = own_account(&w.sdk, &w.r.seed);
    let ask = |hidden: bool| PqzAnonRagequit {
        scan: w.r.clone(),
        key: key.clone(),
        note,
        value: "400".into(),
        hidden,
        valid_blocks: 100,
        own_account: own.0.clone(),
        own_link: own.1.clone(),
    };
    let c = w.sdk.confidential();
    for (what, edit, e) in [
        (
            "no last block",
            (|r| r.valid_blocks = 0) as fn(&mut PqzAnonRagequit),
            "Argument",
        ),
        (
            "no such note",
            |r| r.note = PqzAnonNoteId::Deposit { deposit_no: 77 },
            "Argument",
        ),
        ("another UA's scan", |r| r.scan.ua = hex(&OTHER), "Argument"),
        // PQP-0114: the value the person confirmed is the note's, or nothing is proved
        ("another value", |r| r.value = "401".into(), "Argument"),
        ("no value", |r| r.value = String::new(), "Argument"),
        // no table prices a hidden one here: it is refused, and the public one is not started for it
        ("unpriced", |r| r.hidden = true, "GasUnquoted"),
    ] {
        let mut r = ask(false);
        edit(&mut r);
        assert_eq!(code(c.pqz_anon_ragequit(r).await), e, "{what}");
        assert_eq!(proofs(&w.sdk), 0, "{what}");
    }
    crate::op::state::fill(&w.sdk, &w.mem, Some(10_000)).await;
    assert_eq!(code(c.pqz_anon_ragequit(ask(false)).await), "StateFull");
    assert_eq!(proofs(&w.sdk), 0, "no room for its row");
    crate::op::state::fill(&w.sdk, &w.mem, None).await;
    let p = c.pqz_anon_ragequit(ask(false)).await.unwrap();
    assert_eq!((p.entry(), proofs(&w.sdk)), ("mtxPoolRagequit".into(), 1));
    let row = p.t.pqz_pool.get().unwrap();
    assert_eq!(row.class, Class::Ragequit);
    assert!(matches!(row.ends, Ends::Ragequit { .. }), "{:?}", row.ends);
    let op = &p.t.message["op"];
    assert_eq!(op["depositor"], hex(&w.depositors.0));
    assert_eq!(
        units(&op["amount"].to_string().replace('"', "")).unwrap(),
        400
    );
    let (call, _) = p.t.signs.get().unwrap();
    assert_eq!(*call, "poolSignRagequit", "signed at submit, not here");
    reveals_the_line(&p);
}

/// A depositor with its key, the owner of a note it deposited, on the owner's chain, and what the owner proves of it.
async fn between() -> (World, KeyRef, World, PqzAnonRagequitProve) {
    let (depositor, key) = World::signing(false, KIND).await;
    let mut owner = World::payee(false).await;
    owner.depositors.0 = depositor.depositors.0;
    owner.sim.paid(400, false, (1, 5));
    owner.land();
    let note = one(&owner.scan().await).id;
    let prove = PqzAnonRagequitProve {
        scan: owner.r.clone(),
        note,
        confirmed: PqzAnonRagequitTerms {
            depositor: hex(&depositor.depositors.0),
            value: "400".into(),
        },
        valid_blocks: 100,
    };
    (depositor, key, owner, prove)
}

/// The signing of `handoff` in the wallet of the depositor `ua` over `sdk`: its own words and store.
async fn signing(
    sdk: &Arc<Sdk>,
    ua: W,
    key: &KeyRef,
    handoff: PqzAnonRagequitHandoff,
) -> PqzAnonRagequitSign {
    let own = words_in(sdk, OWNER).await;
    let mut key = key.clone();
    let KeyRef::Ua { seed, .. } = &mut key else {
        panic!("a UA's key")
    };
    *seed = own.clone();
    let to = own_account(sdk, &own);
    PqzAnonRagequitSign {
        scan: request(&own, ua),
        key,
        handoff,
        value: "400".into(),
        own_account: to.0,
        own_link: to.1,
    }
}

/// PQP-0116: the owner proves, the depositor's wallet checks by its own reads and signs; they share the handoff alone.
#[tokio::test(flavor = "multi_thread")]
async fn cooperative_exit_between_two_wallets_sharing_no_state() {
    let (depositor, key, owner, prove) = between().await;
    let c = owner.sdk.confidential();
    let mut other = prove.clone();
    other.confirmed.value = "399".into();
    assert_eq!(code(c.pqz_anon_ragequit_prove(other).await), "Argument");
    let mut other = prove.clone();
    other.confirmed.depositor = hex(&OTHER);
    assert_eq!(code(c.pqz_anon_ragequit_prove(other).await), "Argument");
    assert_eq!(proofs(&owner.sdk), 0, "terms not shown: nothing proved");
    // the owner is no depositor: its own ragequit is not this one
    let h = c.pqz_anon_ragequit_prove(prove).await.unwrap();
    assert_eq!((h.payout, &h.amount[..], proofs(&owner.sdk)), (1, "400", 1));

    // the depositor's wallet: its own words, store and SDK over the same chain
    let sdk = sdk_on(MemoryStore::new(), &[&owner.node.url]).await;
    let sign = signing(&sdk, depositor.depositors.0, &key, h).await;
    let c = sdk.confidential();
    let p = c.pqz_anon_ragequit_sign(sign.clone()).await.unwrap();
    assert_eq!(p.entry(), "mtxPoolRagequit");
    let (call, _) = p.t.signs.get().unwrap();
    assert_eq!(*call, "poolSignRagequitHandoff");
    let garble = |s: &str| {
        let mut b = crate::text::unhex(s).unwrap();
        let at = b.len() / 2;
        b[at] ^= 1;
        hex(&b)
    };
    type Edit = fn(&mut PqzAnonRagequitSign);
    let edits: [(&str, Edit); 9] = [
        ("chainUid", |r| r.handoff.chain_uid = hex(&[8; 32])),
        ("token", |r| r.handoff.token = hex(&[8; 20])),
        ("depositor", |r| r.handoff.depositor = hex(&OTHER)),
        ("deposit", |r| r.handoff.deposit_no += 1),
        ("leaf", |r| r.handoff.leaf_index += 1),
        ("payout", |r| r.handoff.payout = 2),
        ("amount", |r| r.handoff.amount = "399".into()),
        ("block", |r| r.handoff.valid_until_block = 1),
        ("value shown", |r| r.value = "399".into()),
    ];
    for (what, edit) in edits {
        let mut r = sign.clone();
        edit(&mut r);
        let got = code(c.pqz_anon_ragequit_sign(r).await);
        assert_eq!(got, "HandoffMismatch", "{what}");
    }
    // what only the proof tells
    let mut r = sign.clone();
    r.handoff.proof = garble(&r.handoff.proof);
    assert_eq!(
        code(c.pqz_anon_ragequit_sign(r).await),
        "HandoffMismatch",
        "proof"
    );
    let mut r = sign.clone();
    r.handoff.salt = garble(&r.handoff.salt);
    assert_eq!(
        code(c.pqz_anon_ragequit_sign(r).await),
        "HandoffMismatch",
        "salt"
    );
}

/// PQP-0097, PQP-0098, PQP-0030: the depositor's wallet that is handed an exit is told by name that no verdict of it can be asked, before
/// it looks at what it was handed and before its key signs; with a path it goes on to the verdict.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_exit_without_a_path_is_refused_by_name() {
    let both = ("SignerPathUnconfigured", "NoFittingPath");
    let (depositor, key, owner, prove) = between().await;
    let c = owner.sdk.confidential();
    let h = c.pqz_anon_ragequit_prove(prove).await.unwrap();
    let sdk = sdk_on(MemoryStore::new(), &[&owner.node.url]).await;
    let good = signing(&sdk, depositor.depositors.0, &key, h).await;
    let mut bad = good.clone();
    bad.handoff.amount = "399".into();
    let c = sdk.confidential();
    for (what, r) in [("a good handoff", good), ("a bad handoff", bad)] {
        told((&owner, &sdk), what, both, async || {
            c.pqz_anon_ragequit_sign(r.clone()).await
        })
        .await;
    }
}

/// PQP-0098: an exit that fits but for the dearest verdict of the token's verifier is `NoFittingPath`, nothing proved or signed: the own one
/// with each payout, and a handed one. Between the two figures the hidden one alone is refused and the public one goes on.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_no_list_of_signers_fits_is_refused_by_name() {
    let by = verifier(0x44);
    let named = [scaas_rpc::Class::Named];
    let (mut w, own) = World::signing(false, KIND).await;
    w.sim.public(400);
    w.land();
    w.keyed(1);
    let (depositor, key, owner, prove) = between().await;
    let c = owner.sdk.confidential();
    let h = c.pqz_anon_ragequit_prove(prove).await.unwrap();
    for x in [&w, &owner] {
        // room for the state: the cap on regular gas alone decides
        x.node.c.lock().unwrap().block_gas_limit = 1 << 27;
        x.verified(Some(by));
    }
    let (no, on) = ("NoFittingPath", "ok");
    for (verdict, hidden, public, handed) in [
        (12_000_000, no, no, no),
        (7_000_000, no, on, on),
        (100_000, on, on, on),
    ] {
        let over = |url: &str| {
            let url = url.to_owned();
            let g = priced(KIND, 100_000, Some(verdict));
            async move { sdk_priced(MemoryStore::new(), &[&url], &named, Policy::Failover, g).await }
        };
        let sdk = over(&w.node.url).await;
        path_to(&sdk, by);
        let seed = words_in(&sdk, OWNER).await;
        let scan = request(&seed, w.depositors.0);
        let c = sdk.confidential();
        let note = one(&c.pqz_anon_scan(scan.clone()).await.unwrap()).id;
        for (payout, want) in [(true, hidden), (false, public)] {
            let mut key = own.clone();
            if let KeyRef::Ua { seed: s, .. } = &mut key {
                *s = seed.clone();
            }
            let before = proofs(&sdk);
            let to = own_account(&sdk, &seed);
            let r = PqzAnonRagequit {
                scan: scan.clone(),
                key,
                note,
                value: "400".into(),
                hidden: payout,
                valid_blocks: 100,
                own_account: to.0,
                own_link: to.1,
            };
            let got = code(c.pqz_anon_ragequit(r).await);
            assert_eq!(got, want, "own, hidden {payout}, {verdict}");
            assert_eq!(proofs(&sdk) - before, u32::from(want == on), "{verdict}");
        }
        let sdk = over(&owner.node.url).await;
        path_to(&sdk, by);
        let r = signing(&sdk, depositor.depositors.0, &key, h.clone()).await;
        let got = code(sdk.confidential().pqz_anon_ragequit_sign(r).await);
        assert_eq!(got, handed, "handed, {verdict}");
    }
}

/// PQP-0053, PQP-0116: a hidden exit that does not fit its key is refused before anything is proved, by a name that
/// leaves the public one to the holder: its own call, its own fit, proof and key. The same chain, the key's check priced lower
/// alone, takes the hidden one.
#[tokio::test(flavor = "multi_thread")]
async fn unfit_exit_refused_before_any_proof_then_the_public_one_is_its_own_call() {
    let (mut w, _) = World::signing(false, KIND).await;
    w.sim.public(400);
    w.land();
    w.keyed(1);
    // room for its state: the key's check alone decides, by the cap on regular gas
    w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
    for (check, fits) in [(5_950_000, false), (100_000, true)] {
        let mem = MemoryStore::new();
        let named = [scaas_rpc::Class::Named];
        let sdk = sdk_priced(
            mem,
            &[&w.node.url],
            &named,
            Policy::Failover,
            priced(KIND, check, None),
        )
        .await;
        let seed = words_in(&sdk, OWNER).await;
        let scan = request(&seed, w.depositors.0);
        let c = sdk.confidential();
        let note = one(&c.pqz_anon_scan(scan.clone()).await.unwrap()).id;
        let own = own_account(&sdk, &seed);
        let ask = |hidden: bool| PqzAnonRagequit {
            scan: scan.clone(),
            key: KeyRef::Ua {
                seed: seed.clone(),
                kind: KIND,
                account: 0,
                index: 0,
            },
            note,
            value: "400".into(),
            hidden,
            valid_blocks: 100,
            own_account: own.0.clone(),
            own_link: own.1.clone(),
        };
        if fits {
            // a credit's signed operation states no amount: another value than the note's is refused before the proof
            let mut other = ask(true);
            other.value = "401".into();
            assert_eq!(code(c.pqz_anon_ragequit(other).await), "Argument");
            assert_eq!(proofs(&sdk), 0);
        }
        let _ = traced(&w.node);
        w.node.s.lock().unwrap().moving = true;
        let got = c.pqz_anon_ragequit(ask(true)).await;
        w.node.s.lock().unwrap().moving = false;
        if fits {
            let p = got.unwrap();
            // its key is the registry's at the head the exit is proved on, whatever block came between two reads
            let space = super::super::keys::KeySpace {
                registry: REG,
                scope: None,
                opening: false,
            };
            let own = hex(&space.call(w.depositors.0));
            let until = p.t.message["op"]["validUntilBlock"].to_string();
            let proved = units(&until.replace('"', "")).unwrap() - 100;
            let of_key = |c: &&Value| c[1][0]["input"] == own || c[1][0]["data"] == own;
            let number = |c: &Value| c[1][1]["blockHash"].as_str().map(str::to_owned);
            let all = traced(&w.node);
            let calls = all.iter().flat_map(|r| r.as_array().unwrap());
            let at = calls.filter(of_key).filter_map(number);
            let at: Vec<_> = at.map(|h| fake_chain::number_of_hash(&h)).collect();
            assert!(!at.is_empty());
            let same = at.iter().all(|n| *n == Some(proved));
            assert!(same, "{at:?}, {proved}");
            assert_eq!(
                (p.entry(), proofs(&sdk)),
                ("mtxPoolRagequit".into(), 1),
                "{check}"
            );
            assert_eq!(
                p.t.message["op"]["payout"].to_string().replace('"', ""),
                "2"
            );
            reveals_the_line(&p);
            continue;
        }
        assert_eq!(code(got), "GasAboveTxCap");
        assert_eq!(
            proofs(&sdk),
            0,
            "nothing proved, the public one not started"
        );
        let p = c.pqz_anon_ragequit(ask(false)).await.unwrap();
        assert_eq!((p.entry(), proofs(&sdk)), ("mtxPoolRagequit".into(), 1));
    }
}

/// OPL-0007, BCF-0001: which gateways list a fee-0 entry is read before anything of the wallet's is opened, none of them too: the quote of
/// a step 2 or of an exit, own or handed over, asks no gateway, so none learns that the preview opened. Where none lists the entry and no
/// own account is named, the prepare itself says so, before anything is opened or proved.
// the fake gateway is the Zether pool tests'
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn the_quote_of_a_decrypting_preview_asks_no_gateway() {
    use super::super::handoff::tests::{world, UNTIL};
    use crate::confidential::pool_read::tests::fake_chain::{fake, serve, CHAIN_ID};
    use crate::confidential::pool_read::tests::{forget, gateway_asked};
    use crate::confidential::PqzAnonStepTwo;
    use crate::op::SubmitPath;
    for listed in [true, false] {
        let g = fake();
        let url = serve(g.clone()).await;
        let e: &[&str] = match listed {
            true => &["mtxPoolRagequit", "mtxPoolDepositComplete"],
            false => &[],
        };
        let pool = json!({"token": low(TOKEN), "design": "pqz", "relayers": [], "fee_min": {},
            "release_margin_blocks": 0, "fee0_entries": e});
        g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
            "chain_uid": hex(&token().chain_uid), "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
        let quoted = async |sdk: &Arc<Sdk>, p: Result<Arc<Prepared>, SdkError>, what: &str| {
            // its prepare reads the announce, and that alone, before anything is opened
            let (all, announces) = (gateway_asked(&g), g.lock().unwrap().gateway_gets);
            assert!(announces > 0, "{what}: read by its prepare");
            assert_eq!(all, announces, "{what}: the announce alone");
            assert!(g.lock().unwrap().bodies.is_empty(), "{what}");
            forget(&g);
            match listed {
                true => {
                    let q = sdk.op().quote(p.unwrap(), SubmitPath::Gateway).await;
                    assert_eq!(q.unwrap().gateways, [0], "{what}");
                }
                false => {
                    assert_eq!(code(p), "SubmitPathNone", "{what}");
                    assert_eq!(proofs(sdk), 0, "{what}: nothing opened or proved");
                }
            }
            assert_eq!(gateway_asked(&g), 0, "{what}, listed {listed}");
        };
        let urls = [url.clone()];

        let mut w = world().await;
        w.over(&urls).await;
        w.scan().await;
        forget(&g);
        let c = w.sdk.confidential();
        let r = c
            .pqz_anon_deposit_complete(w.r.clone(), 0, UNTIL, None, None)
            .await;
        let r = r.map(|r| match r {
            PqzAnonStepTwo::Ready { prepared } => prepared,
            _ => panic!("ready"),
        });
        quoted(&w.sdk, r, "step 2").await;

        let (mut w, key) = World::signing(false, KIND).await;
        w.sim.public(400);
        w.land();
        w.over(&urls).await;
        let note = one(&w.scan().await).id;
        forget(&g);
        let r = PqzAnonRagequit {
            scan: w.r.clone(),
            key,
            note,
            value: "400".into(),
            hidden: false,
            valid_blocks: 100,
            own_account: None,
            own_link: None,
        };
        let p = w.sdk.confidential().pqz_anon_ragequit(r).await;
        quoted(&w.sdk, p, "its own exit").await;

        let (depositor, key, owner, prove) = between().await;
        let c = owner.sdk.confidential();
        let h = c.pqz_anon_ragequit_prove(prove);
        let h = h.await.unwrap();
        let named = [scaas_rpc::Class::Named];
        let (mem, node) = (MemoryStore::new(), [&owner.node.url[..]]);
        let policy = Policy::Failover;
        let by = vec![at(&url, scaas_rpc::Class::Named)];
        let sdk = sdk_over(mem, &node, &named, policy, Default::default(), by).await;
        let mut sign = signing(&sdk, depositor.depositors.0, &key, h).await;
        (sign.own_account, sign.own_link) = (None, None);
        forget(&g);
        let p = sdk.confidential().pqz_anon_ragequit_sign(sign).await;
        quoted(&sdk, p, "an exit handed over").await;
    }
}

/// CLI-SDK-0009, KP-13: an exit is priced by the path its depositor's own kind has on the chain: with the precompile the registry names
/// for it, the reference table's row of it; without one, its row of the registry's cached path (ARCH-POS-0018), so a cap between the two
/// (2^24 is one: a check of 5.8 M beside the longest proof) refuses that one alone; with no row of the kind, no figure. Nothing refused is proved.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_exit_is_priced_by_its_depositors_own_path() {
    const CAP: u64 = 1 << 24;
    for (on, listed, cap, want) in [
        (true, true, CAP, ("ok", 1)),
        (false, true, 2 * CAP, ("ok", 1)),
        (false, true, CAP, ("GasAboveTxCap", 0)),
        (false, false, CAP, ("GasUnquoted", 0)),
    ] {
        let (mut w, _) = World::signing(false, KIND).await;
        w.sim.public(400);
        w.land();
        w.keyed(1);
        {
            let mut c = w.node.c.lock().unwrap();
            c.block_gas_limit = 1 << 27;
            let mut says = |to: String, call: &str, a: u8| {
                let sel = hex(&scaas_ua::keccak256(call.as_bytes())[..4]);
                let a = [&[0; 12][..], &[a; 20]].concat();
                c.answers.push((to, sel, hex(&a)));
            };
            if on {
                says(low(REG), "verifierOf(uint16)", 0x5e);
                says(hex(&[0x5e; 20]), "PRECOMPILE()", 0x12);
            }
        }
        let mut gas = priced(KIND, 0, None);
        // no row of the chain's own for the kind: the reference table's
        gas.verify.clear();
        let named = [scaas_rpc::Class::Named];
        let (mem, urls) = (MemoryStore::new(), [&w.node.url[..]]);
        let policy = Policy::Failover;
        let sdk = sdk_edited(mem, (&urls, &named), policy, gas, vec![], |p| {
            p.tx_gas_cap = Some(cap);
            if listed {
                p.gas_opt_in = vec![crate::op::gas::REFERENCE.into()];
            }
        })
        .await;
        let seed = words_in(&sdk, OWNER).await;
        let scan = request(&seed, w.depositors.0);
        let c = sdk.confidential();
        let note = one(&c.pqz_anon_scan(scan.clone()).await.unwrap()).id;
        let own = own_account(&sdk, &seed);
        let ask = PqzAnonRagequit {
            scan,
            key: KeyRef::Ua {
                seed,
                kind: KIND,
                account: 0,
                index: 0,
            },
            note,
            value: "400".into(),
            hidden: true,
            valid_blocks: 100,
            own_account: own.0.clone(),
            own_link: own.1.clone(),
        };
        let got = code(c.pqz_anon_ragequit(ask).await);
        let what = format!("a precompile: {on}, listed: {listed}, cap {cap}");
        assert_eq!((got, proofs(&sdk)), want, "{what}");
    }
}

/// PPX-0050: an exit of what a hidden withdraw left names that withdraw's deposit, whichever payout it takes; one of a deposit's own
/// note, or of what a public withdraw left, says nothing of it.
#[tokio::test(flavor = "multi_thread")]
async fn pool_tax_ragequit_change_warns() {
    for (how, hidden, warns) in [
        (Some(How::StepA), false, true),
        (Some(How::StepA), true, true),
        (Some(How::Public), false, false),
        (None, false, false),
    ] {
        let (mut w, key) = World::signing(false, KIND).await;
        let a = w.sim.public(400);
        if let Some(h) = how {
            // a wallet's drop revokes its keys
            let owner = wallet(OWNER);
            let of = owner.pqz_pool_spend(w.depositors.0).unwrap();
            w.sim.spend(&of, &a, 300, h, Change::Kept);
        }
        w.land();
        w.keyed(1);
        w.node.c.lock().unwrap().block_gas_limit = 1 << 27;
        w.over_at(&[], priced(KIND, 100_000, None)).await;
        let left = w.scan().await;
        let PqzAnonAmount::Value { amount } = one(&left).live_value.clone() else {
            panic!("{left:?}")
        };
        // of 400: 300 paid out, and the fees of the script's withdraw
        assert_eq!(amount == "400", how.is_none(), "{amount}");
        let own = own_account(&w.sdk, &w.r.seed);
        let r = PqzAnonRagequit {
            scan: w.r.clone(),
            key,
            note: named(one(&left)).0,
            value: amount,
            hidden,
            valid_blocks: 100,
            own_account: own.0,
            own_link: own.1,
        };
        let p = w.sdk.confidential().pqz_anon_ragequit(r).await.unwrap();
        let said = p.review().iter().any(|f| f.name == "warning.change");
        assert_eq!(said, warns, "hidden payout: {hidden}");
    }
}

/// CLI-SDK-0042 in this pool: an exit above the cap is refused before the pages, whichever its payout; under it, though above it with the
/// margin, it is proved.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_above_the_cap_is_refused_before_the_pages() {
    let (mut w, key) = World::signing(false, KIND).await;
    w.sim.public(400);
    w.land();
    w.keyed(1);
    let note = one(&w.scan().await).id;
    let (scan, own) = (w.r.clone(), own_account(&w.sdk, &w.r.seed));
    let ask = |hidden: bool| PqzAnonRagequit {
        scan: scan.clone(),
        key: key.clone(),
        note,
        value: "400".into(),
        hidden,
        valid_blocks: 100,
        own_account: own.0.clone(),
        own_link: own.1.clone(),
    };
    for (cap, dear, want) in [
        (LOW, &[][..], ("GasAboveTxCap", 0)),
        // the depositor's own kind, no other's
        (1 << 24, &[KIND][..], ("GasAboveTxCap", 0)),
        (1 << 24, &[][..], ("ok", 1)),
    ] {
        for hidden in [true, false] {
            // a page this wallet has not read, for the scan of an exit that is built
            w.sim.public(7);
            w.land();
            w.capped(&[], cap, dear).await;
            w.asked();
            let got = code(w.sdk.confidential().pqz_anon_ragequit(ask(hidden)).await);
            assert_eq!((got, proofs(&w.sdk)), want, "hidden {hidden}, {cap}");
            assert_eq!(
                w.paged().is_empty(),
                want.1 == 0,
                "hidden {hidden}, {cap}: the pages"
            );
        }
    }
}

/// CLI-SDK-0042: the owner's half is refused before the pages only where no kind of key a depositor may have sends the exit; the
/// depositor's half is then held to its own kind, before the pages too.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_exit_above_the_cap_is_refused_before_the_pages() {
    use super::super::public::By;
    let (depositor, key, mut owner, prove) = between().await;
    let holders = By::any_holder();
    let all = holders.kinds();
    // a page the owner has not read, for the scan of an exit that is proved
    owner.sim.public(7);
    owner.land();
    for (cap, dear) in [(LOW, &[][..]), (1 << 24, all)] {
        owner.capped(&[], cap, dear).await;
        owner.asked();
        let c = owner.sdk.confidential();
        let got = code(c.pqz_anon_ragequit_prove(prove.clone()).await);
        assert_eq!((got, proofs(&owner.sdk)), ("GasAboveTxCap", 0), "{cap}");
        assert_eq!(owner.paged(), [""; 0], "{cap}: no page");
    }
    let others: Vec<u16> = all.iter().copied().filter(|k| *k != KIND).collect();
    let mut handed = vec![];
    for dear in [&[KIND][..], &others] {
        owner.capped(&[], 1 << 24, dear).await;
        let c = owner.sdk.confidential();
        owner.asked();
        handed.push(c.pqz_anon_ragequit_prove(prove.clone()).await.unwrap());
        assert_eq!(proofs(&owner.sdk), 1, "one kind sends it");
        if handed.len() == 1 {
            assert!(!owner.paged().is_empty(), "the pages of one that is proved");
        }
    }
    let h = handed.remove(0);
    for (dear, want) in [(&[KIND][..], "GasAboveTxCap"), (&others, "ok")] {
        let named = [scaas_rpc::Class::Named];
        let (mem, urls) = (MemoryStore::new(), [&owner.node.url[..]]);
        let (policy, rows) = (Policy::Failover, every_shape(dear));
        let cap = |p: &mut crate::ChainProfile| p.tx_gas_cap = Some(1 << 24);
        let sdk = sdk_edited(mem, (&urls, &named), policy, rows, vec![], cap).await;
        let r = signing(&sdk, depositor.depositors.0, &key, h.clone()).await;
        owner.asked();
        let got = code(sdk.confidential().pqz_anon_ragequit_sign(r).await);
        assert_eq!(got, want);
        assert_eq!(owner.paged().is_empty(), want != "ok", "{want}: the pages");
    }
}

/// `p`, sent by the depositor's own native account: asked by the exit's own signature once it is submitted, sent with that verdict alone.
async fn lands(sdk: &Arc<Sdk>, node: &World, p: Arc<Prepared>, shelf: &Arc<Shelf>, what: &str) {
    let (op, ua) = (sdk.op(), p.t.message["op"]["depositor"].clone());
    let KeyRef::Ua { seed, .. } = p.signer() else {
        panic!("a UA's key")
    };
    let payer = native(&seed, 0);
    let sent = || node.node.c.lock().unwrap().sent.len();
    let asks = p.review().iter().any(|f| f.name == "commitment");
    assert!(asks, "{what}: it asks no verdict");
    super::super::learns::said(&p, "depositor", "args.r.depositNo", "hidden-payout-value");
    let made = proofs(sdk);
    let q = op.quote(p.clone(), SubmitPath::SelfRelay { payer }).await;
    let id = op.submit(p.clone(), q.unwrap()).await.unwrap();
    let put = shelf.put.lock().unwrap().clone();
    assert_eq!(put.len(), 1, "{what}: asked at the submit");
    let r = &put[0].0["request"];
    pqz_made::made("lean", r);
    assert_eq!(
        (&r["subject"], &r["op"]["entry"]),
        (&ua, &json!("mtxPoolRagequit")),
        "{what}"
    );
    assert!(
        r["poolAuth"]["signature"].as_str().unwrap().len() > 2,
        "{what}"
    );
    assert!(
        r.get("requestSig").is_none(),
        "{what}: its own signature alone"
    );
    assert_eq!(sent(), 0, "{what}: sent without a verdict");
    shelf.answers.store(true, SeqCst);
    assert_eq!(op.resume().await.unwrap(), 1, "{what}");
    for _ in 0..200 {
        if sent() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(sent(), 1, "{what}: {:?}", op.refusal(id.clone()).await);
    let row = crate::op::state::row(sdk, &id).await.unwrap();
    pqz_made::posted(&row.op_json, Some(&row.calldata));
    pqz_made::carried(&row.op_json, what == "own");
    let args = &row.op_json["args"];
    assert_eq!(
        (&args["poolAuth"], &args["proof"]),
        (&r["poolAuth"], &r["proof"]),
        "{what}"
    );
    let until = &args["pqzVerdict"]["pqzVerdict"]["validUntil"];
    assert_eq!(until, &r["verdictValidUntil"], "{what}");
    assert_eq!(proofs(sdk), made, "{what}: proved once");
}

/// VS-0003, PQP-0143 point 1: the exit of an `OFFCHAIN` token, the depositor's own and the handed one, is written at its verifier request,
/// which its own `poolAuth` authenticates over the statement this device made or rebuilt.
#[tokio::test(flavor = "multi_thread")]
async fn an_offchain_exit_is_asked_by_its_own_signature() {
    let named = [scaas_rpc::Class::Named];
    let g = || priced(KIND, 100_000, Some(100_000));
    let (mut w, key) = World::signing(false, KIND).await;
    w.sim.public(400);
    w.land();
    w.offchain(VERIFIER);
    w.hash_carry(true);
    let (urls, mem) = ([&w.node.url[..]], MemoryStore::new());
    let sdk = sdk_priced(mem.clone(), &urls, &named, Policy::Failover, g()).await;
    let shelf = Shelf::over(mem, Some(token().pool_psid));
    configure(&sdk, &shelf);
    let seed = words_in(&sdk, OWNER).await;
    let scan = request(&seed, w.depositors.0);
    let c = sdk.confidential();
    let note = one(&c.pqz_anon_scan(scan.clone()).await.unwrap()).id;
    let mut own = key;
    if let KeyRef::Ua { seed: s, .. } = &mut own {
        *s = seed.clone();
    }
    let to = own_account(&sdk, &seed);
    let r = PqzAnonRagequit {
        scan,
        key: own,
        note,
        value: "400".into(),
        hidden: false,
        valid_blocks: 100,
        own_account: to.0,
        own_link: to.1,
    };
    let p = c.pqz_anon_ragequit(r).await.unwrap();
    lands(&sdk, &w, p, &shelf, "own").await;

    let (depositor, key, owner, prove) = between().await;
    owner.offchain(VERIFIER);
    let (urls, mem) = ([&owner.node.url[..]], MemoryStore::new());
    let sdk = sdk_priced(mem.clone(), &urls, &named, Policy::Failover, g()).await;
    let shelf = Shelf::over(mem, Some(token().pool_psid));
    configure(&sdk, &shelf);
    path_to(&owner.sdk, VERIFIER);
    let h = owner
        .sdk
        .confidential()
        .pqz_anon_ragequit_prove(prove)
        .await
        .unwrap();
    let r = signing(&sdk, depositor.depositors.0, &key, h).await;
    let p = sdk.confidential().pqz_anon_ragequit_sign(r).await.unwrap();
    lands(&sdk, &owner, p, &shelf, "handed").await;
}
