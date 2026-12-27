// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 24: the ragequit of an own note and the cooperative exit across two SDK instances, over the fake
//! chain with `state.json`'s histories. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool::open_set;
use crate::confidential::pool_deposit::tests::{hidden, with_field, zether_account, D};
use crate::confidential::pool_notes::{scan, ZetherAnonNote};
use crate::confidential::pool_read::tests::{
    chain_derived, forget, gateway_asked, get, keyed, log, pin_row, pin_slot, put as put_word,
    token_slots, trace,
};
use crate::confidential::pool_read::zslot;
use crate::confidential::pool_receive::tests::code;
use crate::confidential::pool_srs::load_for_tests;
use crate::confidential::ZETHER_KIND;
use crate::op::{OpState, SubmitPath};
use zether_prover::pool::DepositSource;

const FAR: u64 = 1 << 40;

impl D {
    /// `p`'s ragequit written as the contract writes it.
    fn land_exit(&self, p: &Arc<Prepared>) {
        let (c, t) = (&self.r.c, self.r.token.to_ascii_lowercase());
        let Ends::Ragequit { nf } = p.t.pool.get().unwrap().ends.clone() else {
            panic!()
        };
        let nf = word(&nf).unwrap();
        let counters = get(c, &t, &pin_slot("nextIndex"));
        let (at, counters) = super::super::pool_deposit::tests::counted(counters, "spendCount");
        put_word(c, &t, &keyed("spends[U]", &be(at)), &nf);
        let mut record = [0u8; 32];
        record[31] = 2;
        put_word(c, &t, &keyed("nullifiers[V]", &nf), &record);
        put_word(c, &t, &pin_slot("nextIndex"), &counters);
        self.later();
    }

    fn exit(&self, scan: ZetherAnonScanRequest, kind: u16, root: u64) -> ZetherAnonRagequit {
        ZetherAnonRagequit {
            key: KeyRef::Ua {
                seed: scan.seed.clone(),
                kind,
                account: 0,
                index: 0,
            },
            scan,
            note: ZetherAnonNoteRef::Root { root },
            valid_until_block: FAR,
        }
    }
}

fn line(p: &Arc<Prepared>, n: &str) -> String {
    let f = p.review().into_iter().find(|f| f.name == n);
    f.unwrap().value
}

fn statement<'a>(p: &'a Arc<Prepared>, k: &str) -> &'a Value {
    &p.t.message["statement"][k]
}

async fn note_at(s: &Arc<Sdk>, r: &ZetherAnonScanRequest, root: u64) -> ZetherAnonNote {
    let n = scan(s, r).await.unwrap().notes;
    n.into_iter().find(|n| n.root == root).unwrap()
}

/// R2-2: a hidden deposit's change note exits at its own position with its remaining value, never the deposit record's, signed
/// by the Zether account's key and paid as a credit; landed by its nullifier's record. RR-3: what the prepare asks is the
/// same whatever note is named, one that is not there included, and neither the label nor the nullifier is in it; the
/// quote asks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn change_note_exits_at_its_own_position() {
    load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    let r = d.zether_scan();
    let n = note_at(&d.r.s, &r, 0).await;
    assert_eq!(n.position, Some(2), "a change note");
    let mut traces = vec![];
    let mut p = None;
    for root in [0, 4, 77] {
        forget(&d.r.c);
        forget(&d.g);
        let q = d.exit(r.clone(), ZETHER_KIND, root);
        let got = d.r.api().zether_anon_ragequit(q).await;
        assert_eq!(got.is_ok(), root != 77);
        p = p.or(got.ok());
        let asked = serde_json::to_string(&log(&d.r.c)).unwrap();
        assert!(!asked.contains(&n.label[2..]), "a read keyed by the label");
        traces.push((
            token_slots(&d.r.c, &d.r.token.to_ascii_lowercase()),
            log(&d.r.c).len(),
            gateway_asked(&d.g),
        ));
    }
    assert!(
        traces.iter().all(|t| *t == traces[0]),
        "the note named shows"
    );
    let p = p.unwrap();
    assert_eq!(*statement(&p, "leafIndex"), json!(2));
    assert_eq!(*statement(&p, "amount"), json!("500"));
    assert_eq!(line(&p, "value"), "500");
    assert!(line(&p, "payout").contains("Zether"));
    forget(&d.r.c);
    forget(&d.g);
    let q = d.r.s.op().quote(p.clone(), SubmitPath::Gateway).await;
    assert_eq!(q.unwrap().gateways, [0]);
    assert_eq!((log(&d.r.c).len(), gateway_asked(&d.g)), (0, 0));
    let op = d.send(&p).await;
    assert_eq!(d.posts(), 1);
    assert!(matches!(d.state(&op).await, OpState::InFlight { .. }));
    d.land_exit(&p);
    assert!(matches!(d.state(&op).await, OpState::Landed { .. }));
    let again = d.exit(r, ZETHER_KIND, 0);
    let again = d.r.api().zether_anon_ragequit(again).await;
    assert_eq!(code(again), "Argument", "ended");
}

/// A public deposit's note, named by its label and signed by the UA's key: paid in public units.
#[tokio::test(flavor = "multi_thread")]
async fn public_deposit_exits_by_its_label() {
    load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    let p = d.r.api().zether_anon_deposit_public(d.public(1000)).await;
    let at = d.land(&p.unwrap(), None);
    let r = d.scan_of(&d.r.ua);
    let n = note_at(&d.r.s, &r, at).await;
    let mut q = d.exit(r, 0x0101, at);
    q.note = ZetherAnonNoteRef::Label { label: n.label };
    crate::op::state::fill(&d.r.s, &d.r.store, Some(10_000)).await;
    let full = d.r.api().zether_anon_ragequit(q.clone()).await;
    assert_eq!(code(full), "StateFull", "no room for its row");
    crate::op::state::fill(&d.r.s, &d.r.store, None).await;
    let p = d.r.api().zether_anon_ragequit(q.clone()).await.unwrap();
    assert_eq!(*statement(&p, "leafIndex"), json!(at));
    assert!(line(&p, "payout").contains("public units"));
    // another key than the UA's
    q.key = KeyRef::Ua {
        seed: d.r.seed.clone(),
        kind: 0x0101,
        account: 1,
        index: 0,
    };
    let r = d.r.api().zether_anon_ragequit(q).await;
    assert_eq!(code(r), "Argument");
}

/// Under `CREATOR` the depositor alone takes back a note it deposited for another owner, opened from what it kept at the
/// deposit's submit (ZAP-0074's ragequit row).
#[tokio::test(flavor = "multi_thread")]
async fn creator_revokes_an_outgoing_note() {
    load_for_tests();
    let d = D::new("creator_bundle", "final").await;
    let (_, h) = d.payee();
    let q = d.paying(42, d.request(&h, 3)).await;
    let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
    d.send(&p).await;
    let at = d.land(&p, None);
    let r = d.scan_of(&d.r.ua);
    let p = d.r.api().zether_anon_ragequit(d.exit(r, 0x0101, at)).await;
    let p = p.unwrap();
    assert_eq!(*statement(&p, "amount"), json!("42"));
}

/// ZAP-0022's cooperative exit over two SDK instances with separate stores: the owner proves over the terms it confirmed, the
/// depositor signs from the handoff alone. Every field that is not the chain's or not the confirmed one is `HandoffMismatch`
/// before a signature, zero sends; the matching handoff beside them goes.
#[tokio::test(flavor = "multi_thread")]
async fn cooperative_exit_across_two_wallets() {
    load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    let (ua, h) = d.payee();
    let q = d.paying(42, d.request(&h, 3)).await;
    let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
    let at = d.land(&p, None);
    let (owner, seed) = d.r.peer(|_| {}).await;
    let theirs = ZetherAnonScanRequest {
        seed,
        ..d.scan_of(&ua)
    };
    let prove = |value: &str| ZetherAnonRagequitProve {
        scan: theirs.clone(),
        note: ZetherAnonNoteRef::Root { root: at },
        confirmed: ZetherAnonRagequitTerms {
            depositor: hex(&d.r.ua),
            value: value.into(),
        },
        valid_until_block: FAR,
    };
    // the owner's own entry is not its to make, and other terms than the note's prove nothing
    let own = d.exit(theirs.clone(), 0x0101, at);
    let own = ZetherAnonRagequit {
        key: KeyRef::Ua {
            seed: theirs.seed.clone(),
            kind: 0x0101,
            account: 1,
            index: 0,
        },
        ..own
    };
    let api = owner.confidential();
    assert_eq!(code(api.zether_anon_ragequit(own).await), "Argument");
    // BCF-0003: the same requests for a proof made, terms the note refuses and a note that is not there
    let (mut made, mut asked) = (vec![], vec![]);
    for (value, root) in [("41", at), ("41", at), ("42", at), ("42", 77)] {
        forget(&d.r.c);
        let q = ZetherAnonRagequitProve {
            note: ZetherAnonNoteRef::Root { root },
            ..prove(value)
        };
        let r = api.zether_anon_ragequit_prove(q).await;
        assert_eq!(r.is_ok(), (value, root) == ("42", at));
        made.extend(r.ok());
        asked.push(trace(&d.r.c));
    }
    // the first one also meets the chain
    assert!(!asked[1].is_empty() && asked[1..].iter().all(|a| *a == asked[1]));
    let f = made.remove(0);

    let sign = |handoff: ZetherAnonRagequitHandoff, value: &str| ZetherAnonRagequitSign {
        scan: d.scan_of(&d.r.ua),
        key: d.public(1).key,
        handoff,
        value: value.into(),
    };
    let signs = || d.r.s.signs.load(std::sync::atomic::Ordering::SeqCst);
    let before = signs();
    let nf = hex(&get_nf(&d));
    let with = |f: &dyn Fn(&mut ZetherAnonRagequitHandoff), h: &ZetherAnonRagequitHandoff| {
        let mut h = h.clone();
        f(&mut h);
        h
    };
    let other = note_at(&d.r.s, &d.zether_scan(), 0).await.label;
    let last = f.proof.len();
    let (head, fin) = {
        let c = d.r.c.lock().unwrap();
        (c.head, c.finalized)
    };
    assert!(head > fin);
    let flip = |s: &str, i: usize| {
        let c = if s.as_bytes()[i] == b'0' { "1" } else { "0" };
        format!("{}{c}{}", &s[..i], &s[i + 1..])
    };
    let cases = [
        ("another's label", with(&|h| h.label = other.clone(), &f)),
        ("no such label", with(&|h| h.label = hex(&[7; 32]), &f)),
        (
            "a leaf the tree lacks",
            with(&|h| h.leaf_index = at + 1, &f),
        ),
        ("another leaf", with(&|h| h.leaf_index = at - 1, &f)),
        ("a spent nullifier", with(&|h| h.nullifier = nf.clone(), &f)),
        (
            "a nullifier past r",
            with(&|h| h.nullifier = hex(&[0xff; 32]), &f),
        ),
        ("another amount", with(&|h| h.amount = 41, &f)),
        ("a passed bound", with(&|h| h.valid_until_block = 28, &f)),
        (
            "another bound",
            with(&|h| h.valid_until_block = FAR + 1, &f),
        ),
        ("a short proof", with(&|h| h.proof.truncate(last - 2), &f)),
        (
            "a changed proof",
            with(&|h| h.proof = flip(&h.proof, last - 1), &f),
        ),
    ];
    for (what, h) in cases {
        let r = d.r.api().zether_anon_ragequit_sign(sign(h, "42")).await;
        assert_eq!(code(r), "HandoffMismatch", "{what}");
    }
    let api = d.r.api();
    let r = api.zether_anon_ragequit_sign(sign(f.clone(), "41")).await;
    assert_eq!(code(r), "HandoffMismatch", "a value not confirmed");
    // the owner's own proof for a bound above the scan's final block and passed at the head; the next block is the control
    for (until, want) in [(head, "HandoffMismatch"), (head + 1, "Ok")] {
        let q = ZetherAnonRagequitProve {
            valid_until_block: until,
            ..prove("42")
        };
        let h = owner.confidential().zether_anon_ragequit_prove(q).await;
        let r = api.zether_anon_ragequit_sign(sign(h.unwrap(), "42")).await;
        assert_eq!(code(r), want, "bound {until}, head {head}");
    }
    assert_eq!((signs(), d.posts()), (before, 0));
    let p = d.r.api().zether_anon_ragequit_sign(sign(f, "42")).await;
    let p = p.unwrap();
    assert_eq!(signs(), before, "nothing signed before the submit");
    let op = d.send(&p).await;
    assert_eq!(signs(), before + 1);
    assert_eq!(d.posts(), 1);
    d.land_exit(&p);
    assert!(matches!(d.state(&op).await, OpState::Landed { .. }));
    let n = scan(&owner, &theirs).await.unwrap().notes;
    assert!(n.iter().all(|n| n.root != at), "the owner's note is gone");
}

/// The nullifier of the history's first spend.
fn get_nf(d: &D) -> W {
    let t = d.r.token.to_ascii_lowercase();
    get(&d.r.c, &t, &keyed("spends[U]", &be(0)))
}

/// OPL-0007: on a chain with an L1 fee the review's quote of an own relay is computed from what was read before the note was
/// opened: the oracle is asked with no byte of the operation, and the quote asks nobody.
#[tokio::test(flavor = "multi_thread")]
async fn l1_fee_of_a_ragequit_is_quoted_locally() {
    load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    let oracle = "0x420000000000000000000000000000000000000f";
    let sel = hex(&scaas_ua::keccak256(b"getL1Fee(bytes)")[..4]);
    let answer = hex(&be(12_345));
    let row = (oracle.into(), sel, answer);
    d.r.c.lock().unwrap().answers.push(row);
    let (s, seed) = d.r.peer(|p| p.l1_fee = Some(crate::L1Fee::OpStack)).await;
    let r = ZetherAnonScanRequest {
        seed: seed.clone(),
        ..d.zether_scan()
    };
    forget(&d.r.c);
    let api = s.confidential();
    let p = api.zether_anon_ragequit(d.exit(r, ZETHER_KIND, 0));
    let p = p.await.unwrap();
    let asked = serde_json::to_string(&log(&d.r.c)).unwrap();
    assert!(asked.contains(oracle), "control: the oracle is read");
    let proof = p.t.extra["proof"].as_str().unwrap();
    for part in [&proof[2..66], &p.id()[2..]] {
        assert!(!asked.contains(part), "bytes of the preview");
    }
    forget(&d.r.c);
    forget(&d.g);
    let payer = KeyRef::Native {
        seed,
        network: "evm".into(),
        index: 0,
    };
    let q = s.op().quote(p, SubmitPath::SelfRelay { payer }).await;
    let q = q.unwrap();
    assert_eq!((log(&d.r.c).len(), gateway_asked(&d.g)), (0, 0));
    let l2 = u128::from(q.gas_limit) * q.max_fee_per_gas.parse::<u128>().unwrap();
    assert_eq!(q.max_cost.parse::<u128>().unwrap(), l2 + 12_345);
}

/// ZAP-0078's events over a payment under `CREATOR` read by its payee: received once, at the scan that finds it; its label's
/// exclusion once; the depositor's revocation once. The depositor's own scans of the same records tell none.
#[tokio::test(flavor = "multi_thread")]
async fn received_note_events() {
    use crate::events::ZetherAnonNoteChange as C;
    load_for_tests();
    let d = D::new("creator_bundle", "final").await;
    let (ua, h) = d.payee();
    let (own, theirs) = (d.scan_of(&d.r.ua), d.scan_of(&ua));
    let s = &d.r.s;
    let mut rx = s.events.subscribe();
    let mut told = |who: &W| {
        let mut out = vec![];
        while let Ok(e) = rx.try_recv() {
            if let crate::Event::ZetherAnonNoteChanged {
                account,
                chain,
                token,
                root,
                change,
            } = e
            {
                let pool = (hex(who), "local".into(), d.r.token.to_ascii_lowercase());
                assert_eq!((account, chain, token), pool);
                out.push((root, change));
            }
        }
        out
    };
    scan(s, &theirs).await.unwrap();
    assert_eq!(told(&ua), [], "nothing of others' records");

    let q = d.paying(42, d.request(&h, 3)).await;
    let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
    d.send(&p).await;
    let at = d.land(&p, None);
    // twice each: a change is told at the scan that finds it alone
    let twice = |want: Vec<(u64, C)>| [want, vec![]];
    for want in twice(vec![(at, C::Received)]) {
        scan(s, &theirs).await.unwrap();
        assert_eq!(told(&ua), want);
        d.later();
    }
    let label = note_at(s, &own, at).await.label;
    let t = d.r.token.to_ascii_lowercase();
    let slot = keyed("deposits[V].excluded", &word(&label).unwrap());
    let mut x = get(&d.r.c, &t, &slot);
    x[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put_word(&d.r.c, &t, &slot, &x);
    chain_derived(&d.r.c, &t, 1);
    for want in twice(vec![(at, C::Excluded)]) {
        scan(s, &theirs).await.unwrap();
        assert_eq!(told(&ua), want);
        d.later();
    }
    let api = d.r.api();
    let p = api.zether_anon_ragequit(d.exit(own.clone(), 0x0101, at));
    let p = p.await.unwrap();
    d.land_exit(&p);
    for want in twice(vec![(at, C::Revoked)]) {
        scan(s, &theirs).await.unwrap();
        assert_eq!(told(&ua), want);
        d.later();
    }
    scan(s, &own).await.unwrap();
    assert_eq!(told(&d.r.ua), []);
    // ZAP-0077 "a restore never issues a paid `k` again": this store and one restored from the words know the `k` 3 it used
    let (fresh, seed) = d.r.peer(|_| {}).await;
    let again = ZetherAnonScanRequest { seed, ..theirs };
    scan(&fresh, &again).await.unwrap();
    for (sdk, seed) in [(s, &d.r.seed), (&fresh, &again.seed)] {
        let set = open_set(sdk, seed).unwrap();
        let shelf = At::of(sdk, "local", &d.r.token).unwrap();
        let shelf = shelf.shelf(seed, &set, ua).unwrap();
        let k = crate::confidential::pool_notes::scanned_k(&h, &shelf, 8, 1);
        assert_eq!(k.await.unwrap(), 3);
    }
}

/// The transfer of a hidden deposit as the token keeps it on `BUNDLE`: `entries[entryRef] = salt ‖ Y_t ‖ C_out ‖ D_out ‖ C_aud ‖
/// D_aud`, the deposit's `ref` that `entryRef`, the entry's auditor epoch the token's.
fn land_entry(d: &D, p: &Arc<Prepared>, uid: &W) {
    let t = &p.t.message["statement"]["transfer"];
    let point = |v: &Value| -> Vec<u8> {
        let limb = |k: &str| unhex(v[k].as_str().unwrap()).unwrap();
        ["x0", "x1", "y0", "y1"]
            .into_iter()
            .flat_map(limb)
            .collect()
    };
    let leg = &t["legs"][0];
    let salt = unhex(t["salt"].as_str().unwrap()).unwrap();
    let points = [
        &leg["yTo"],
        &leg["cOut"],
        &t["dOut"],
        &leg["cAud"],
        &leg["dAud"],
    ];
    let record = [salt, points.into_iter().flat_map(point).collect()].concat();
    let from = d.zether_scan().ua;
    let from = word(&from).unwrap();
    let counter = dec(&t["sendCounter"]).unwrap().to::<u64>();
    let token = p.t.contract;
    let entry = zether_prover::schnorr::entry_ref(31337, uid, &token, &from, counter);
    let slot = zslot("entries[V]", Some(&entry)).unwrap();
    let at = d.r.token.to_ascii_lowercase();
    let label = zether_prover::pool::label(uid, &token, &from, DepositSource::Hidden, counter);
    put_word(&d.r.c, &at, &keyed("deposits[V].ref", &label), &entry);
    // `auditorEpoch`: 4 bytes at 22 from the low end of the modes' word
    let modes = get(&d.r.c, &at, &zslot("auditorEpoch", None).unwrap());
    let mut epoch = [0; 32];
    epoch[28..].copy_from_slice(&modes[6..10]);
    // `shared` beside it where the token has an auditor list
    epoch[31 - 5] = modes[31 - 26];
    let of = zslot("entryAuditorEpoch[V]", Some(&entry)).unwrap();
    put_word(&d.r.c, &at, &of, &epoch);
    put_word(&d.r.c, &at, &slot, &be(2 * record.len() as u64 + 1));
    let data = scaas_ua::keccak256(&slot);
    for (i, x) in record.chunks(32).enumerate() {
        let mut w = [0; 32];
        w[..x.len()].copy_from_slice(x);
        put_word(
            &d.r.c,
            &at,
            &crate::confidential::words::add(&data, i as u64),
            &w,
        );
    }
}

/// ZAP-0010, ZAP-0056: an account past 2^20 sends finds its next hidden deposit, whose record says its counter, and signs its
/// exit; a record whose label another counter made is the node's fault, as a `poolNonce` above the pool's deposits.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_deposit_past_2_20_sends_is_found() {
    load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    zether_account(&d, 1000, 1);
    let (c, t) = (&d.r.c, d.r.token.to_ascii_lowercase());
    let r = d.zether_scan();
    let at_word = |h: &str| word(h).unwrap();
    let sends = 1u64 << 21;
    let row = |l: &str| {
        *(zether_prover::state::LAYOUT
            .iter()
            .find(|r| r.0 == l)
            .unwrap())
    };
    let f = row("acct[U].sendCounter");
    let at = zslot("acct[U].sendCounter", Some(&at_word(&r.ua))).unwrap();
    let mut x = get(c, &t, &at);
    x[32 - f.3 - f.4..32 - f.3].copy_from_slice(&sends.to_be_bytes()[8 - f.4..]);
    put_word(c, &t, &at, &x);
    let (api, q) = (d.r.api(), hidden(&d, 100).await);
    let p = api.zether_anon_deposit_hidden(q).await.unwrap();
    let root = d.land(&p, None);
    land_entry(&d, &p, &at_word(&d.r.uid));
    let got = scan(&d.r.s, &r).await.unwrap().notes;
    let n = got.iter().find(|n| n.root == root).expect("its deposit");
    let q = d.exit(r.clone(), ZETHER_KIND, root);
    d.r.api().zether_anon_ragequit(q).await.unwrap();
    // read again by a wallet with nothing kept
    let label = at_word(&n.label);
    let slot = keyed("deposits[V].leafIndex", &label);
    let honest = get(c, &t, &slot);
    let (s, seed) = d.r.peer(|_| {}).await;
    let r = ZetherAnonScanRequest { seed, ..r };
    let bad = with_field(honest, "deposits[V].sendCounter", sends - 1);
    put_word(c, &t, &slot, &bad);
    let fault = super::super::pool_read::node_fault().code();
    assert_eq!(code(scan(&s, &r).await), fault, "another counter's label");
    put_word(c, &t, &slot, &honest);
    let nonce = keyed("poolNonce[U]", &at_word(&r.ua));
    let was = get(c, &t, &nonce);
    let many = with_field([0; 32], "poolNonce[U]", 1 << 21);
    put_word(c, &t, &nonce, &many);
    assert_eq!(code(scan(&s, &r).await), fault, "above the deposits");
    put_word(c, &t, &nonce, &was);
    assert_eq!(code(scan(&s, &r).await), "Ok");
}
