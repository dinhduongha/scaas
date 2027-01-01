// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Tasks 30 and 31, the continuations, over the scripted pool of the scan's tests: a step B proved from a committed
//! scan alone, again after its recipient rotated, and every answer before a proof. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::VERIFIER;
use super::super::scan::PqzAnonNotes;
use super::super::world::*;
use super::super::written;
use super::*;
use crate::confidential::words::add;
use crate::op::pool_door::ConfirmPayerLink;
use crate::op::tests::committed::{configure, Shelf};
use crate::op::SubmitPath;
use alloy::primitives::U256;
use std::sync::atomic::Ordering::SeqCst;

const LANE: [u8; 20] = [0xaa; 20];

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

/// Whom the fee of 3 that the simulated step A fixes for its step B pays.
const TO: [u8; 32] = [0x7e; 32];

fn own(linked: bool) -> PqzAnonOwedBy {
    PqzAnonOwedBy::Own {
        account: hex(&LANE),
        linked,
        fee_recipient: Some(hex(&TO)),
    }
}

/// A received note of 1,000 with a step A of 300 landed, its obligation in the last scan; the spend's nullifier.
async fn stepped(keyed: Option<u64>) -> (World, String) {
    let mut w = World::payee(false).await;
    if let Some(v) = keyed {
        w.keyed(v);
    }
    let nf = one(&pays_out(&mut w).await).spends[0].nullifier.clone();
    (w, nf)
}

/// The payee of a note of 1,000 pays 300 of it by a step A: what the wallet of `w` scans.
async fn pays_out(w: &mut World) -> PqzAnonNotes {
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    w.land();
    w.scan().await
}

impl World {
    /// The record of the spend `nf` as the chain has it from the block `from` on.
    fn record_from(&self, nf: &str, from: u64) {
        use super::super::pages::{spend_slot, step_a_slot};
        let key = nullifier_key(&unhex(nf).unwrap());
        let of = [step_a_slot(&key), spend_slot(&key)];
        let of: Vec<_> = of.iter().flat_map(|s| (0..6).map(|i| add(s, i))).collect();
        let mut c = self.node.c.lock().unwrap();
        let served = c.on_rpc.take().unwrap();
        c.on_rpc = Some(Arc::new(move |c, r| {
            let p = &r["params"];
            let slot = || {
                unhex(&format!(
                    "0x{:0>64}",
                    p[1].as_str()?.trim_start_matches("0x")
                ))
                .ok()
            };
            let ours = r["method"] == "eth_getStorageAt"
                && of.iter().any(|s| slot().as_deref() == Some(&s[..]));
            let at = p[2]["blockHash"]
                .as_str()
                .and_then(fake_chain::number_of_hash);
            match ours && at.is_some_and(|n| n < from) {
                true => Some(json!({"result": hex(&[0u8; 32])})),
                false => served(c, r),
            }
        }));
    }
    async fn owed(&self, nf: &str, by: PqzAnonOwedBy) -> Result<PqzAnonOwed, SdkError> {
        let c = self.sdk.confidential();
        c.pqz_anon_withdraw_owed(self.r.clone(), nf.into(), by, 100)
            .await
    }
    fn owed_proofs(&self) -> u32 {
        self.sdk.proofs.load(SeqCst)
    }
}

fn ready(o: PqzAnonOwed) -> Arc<Prepared> {
    match o {
        PqzAnonOwed::Ready { prepared } => prepared,
        o => panic!("{o:?}"),
    }
}

/// PKR-0004: a wallet with nothing but its scan proves the step B, to the key the scan holds, and to the new one after a rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_b_is_proved_from_the_scan_and_again_after_a_rotation() {
    let (w, nf) = stepped(Some(1)).await;
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    for (version, proofs) in [(1, 1), (2, 2)] {
        if version == 2 {
            w.keyed(2);
            w.later();
            w.scan().await;
        }
        let p = ready(w.owed(&nf, own(true)).await.unwrap());
        assert_eq!(
            (p.entry(), w.owed_proofs()),
            ("mtxPoolWithdrawStepB".into(), proofs)
        );
        let m = &p.t.message;
        assert_eq!(text(&m["recipientKeyVersion"]), version.to_string());
        assert_eq!(text(&m["relayer"]), hex(&LANE));
        assert_eq!(text(&m["feeRecipient"]), hex(&TO));
        let row = p.t.pqz_pool.get().unwrap();
        let key = nullifier_key(&unhex(&nf).unwrap());
        assert_eq!(row.ends, Ends::Continuation { key, event: 5 });
        assert_eq!((row.class, row.relayer), (Class::Continuation, Some(LANE)));
        assert_eq!(row.door, None);
        let names: Vec<_> = p.review().into_iter().map(|f| f.name).collect();
        for n in ["own-account", "own-account.link", "own-account.stands"] {
            assert!(names.iter().any(|x| x == n), "{n}: {names:?}");
        }
    }
}

/// PQP-0092, PQP-0093, PKR-0003: each answered before any proof; none asks a node for more than another does.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_owed_is_told_before_a_proof() {
    let (mut w, nf) = stepped(None).await;
    // the recipient's word states no key: it waits for the next scan, never for a read of its own
    w.asked();
    let waits = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(waits, PqzAnonOwed::Waits), "{waits:?}");
    let of_mine = w.asked();
    let other = format!(
        "{}{}",
        &nf[..nf.len() - 1],
        if nf.ends_with('0') { 1 } else { 0 }
    );
    assert_eq!(code(w.owed(&other, own(true)).await), "Argument");
    assert_eq!(of_mine, w.asked(), "the same requests whose spend it is");
    assert_eq!(code(w.owed(&nf, own(false)).await), "ConfirmationMissing");
    let anyone = PqzAnonOwedBy::Anyone {
        linked: false,
        fee_recipient: Some(hex(&TO)),
    };
    assert_eq!(code(w.owed(&nf, anyone).await), "ConfirmationMissing");
    assert_eq!(
        code(w.owed(&nf, PqzAnonOwedBy::Relayer).await),
        "SubmitPathNone"
    );
    w.step_b();
    w.land();
    w.scan().await;
    let landed = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(landed, PqzAnonOwed::Landed), "{landed:?}");
    assert_eq!(w.owed_proofs(), 0);
}

/// PQP-0093: the fee the first spend fixed is paid to the recipient the person confirms, which the proof binds, whoever sends it; the
/// contract takes no such proof without one, so none is made.
#[tokio::test(flavor = "multi_thread")]
async fn a_fixed_fee_is_paid_to_the_confirmed_recipient() {
    let (w, nf) = stepped(Some(1)).await;
    let ways = |to: Option<String>| {
        let own = PqzAnonOwedBy::Own {
            account: hex(&LANE),
            linked: true,
            fee_recipient: to.clone(),
        };
        let anyone = PqzAnonOwedBy::Anyone {
            linked: true,
            fee_recipient: to,
        };
        [own, anyone]
    };
    for to in [None, Some(hex(&[0; 32]))] {
        for by in ways(to) {
            assert_eq!(code(w.owed(&nf, by.clone()).await), "Argument", "{by:?}");
        }
    }
    assert_eq!(w.owed_proofs(), 0);
    let [_, anyone] = ways(Some(hex(&TO)));
    let p = ready(w.owed(&nf, anyone).await.unwrap());
    let text = |k: &str| p.t.message[k].to_string().replace('"', "");
    assert_eq!(
        (text("feeRecipient"), text("relayer")),
        (hex(&TO), hex(&[0; 20]))
    );
    let shown = p.review().into_iter().find(|f| f.name == "feeRecipient");
    assert_eq!(shown.unwrap().value, hex(&TO));
    // PQP-0093 "The own account": built for an own account, never quoted on a gateway's path
    let q = w.sdk.op().quote(p, SubmitPath::Gateway).await;
    assert_eq!(code(q), "Argument");
}

/// A pool that was never scanned here gives nothing to build from.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_built_before_a_scan() {
    let w = World::payee(false).await;
    let nf = hex(&[1; 64]);
    let o = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(o, PqzAnonOwed::Waits), "{o:?}");
}

/// The record's own values, and what is owed first: the link, then the step B; a landed one owes nothing. Each proof is under the
/// epoch its own record holds: the nullifier's is still 0 while either is owed.
#[test]
fn a_record_says_what_it_owes() {
    let d = |n: u64| super::super::pages::Digest {
        w0: U256::from(n),
        w1: U256::from(n + 1),
    };
    let first = written::First {
        key: [4; 32],
        ..Default::default()
    };
    let owed = written::Owed {
        cw: d(7),
        to: [3; 32],
        fee_b: 9,
        epoch: 1,
        ..Default::default()
    };
    let link = written::Linked {
        commit: d(20),
        fee: 4,
        epoch: 1,
        ..Default::default()
    };
    let of = |s: &Spend| Parent::of(s, "0x", &[[1; 32], [2; 32]]);
    let auditor = Some([2; 32]);
    let mut s = written::step_a(first, &owed, Some(&link));
    let p = of(&s);
    // contract spec §10, "Admission counts what the known state allows": a word only for a fee there is and an auditor list
    let slots = |p: &Parent, tx, fee, copies| fresh_slots(p.later(tx, fee, copies).1);
    assert_eq!(p.fee, 0);
    let (free, paid) = (slots(&p, Tx::Link, 0, false), slots(&p, Tx::Link, 4, false));
    let mut p = p;
    p.fee = 11;
    assert_eq!((free, paid, slots(&p, Tx::Link, 4, false)), (1, 3, 4));
    let step_b = |copies| slots(&p, Tx::StepB, 0, copies);
    assert_eq!((step_b(false), step_b(true)), (2, 3));
    let (cw, _, to, fee) = p.pays.unwrap();
    assert_eq!((cw, to, fee), (super::digest(el(&d(7))), [3; 32], 9));
    assert_eq!(p.link, Some((super::digest(el(&d(20))), 4)));
    assert_eq!((p.auditor, p.until), (auditor, None));
    let landed = super::super::pages::abi::PqzPoolLinkRecord {
        blob: Address::repeat_byte(1),
        keyVersion: 3,
        ..Default::default()
    };
    written::link(&mut s, &landed);
    assert!(of(&s).link.is_none() && of(&s).pays.is_some());
    assert_eq!(of(&s).auditor, auditor, "step B's");
    written::step_b(&mut s, 5, Address::repeat_byte(2));
    assert!(of(&s).link.is_none() && of(&s).pays.is_none());
    // a public withdraw's record: the link alone
    let s = written::withdraw(first, 30, [3; 32], Some(&link));
    assert!(of(&s).link.is_some() && of(&s).pays.is_none());
    assert_eq!(of(&s).auditor, auditor, "the link's");
}

/// PQP-0028: the token's auditor changed before the step A: its step B is proved to the auditor of the step A's epoch, whose UA the
/// nullifier's own record names only once the payout is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_step_b_goes_to_the_auditor_of_its_step_a() {
    let mut w = World::payee(false).await;
    w.keyed(1);
    let (before, now) = ([0xa0; 32], [0xa1; 32]);
    w.audited(before, None);
    w.audited_next(now);
    let ptr = Address::repeat_byte(0x4c);
    let pk = wallet(OWNER).pqz_key_version(0, 0, 1).unwrap().pk();
    let code = hex(&[&[0u8][..], &pk].concat());
    w.node.c.lock().unwrap().code.insert(low(ptr), code);
    w.node.s.lock().unwrap().keyed_apart = vec![(now, ptr)];
    let a = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&a, 300);
    let link = super::super::pages::abi::PqzPoolLinkRecord {
        linkCommit: super::super::world::digest(&[1; 8]),
        blob: Address::repeat_byte(0x1b),
        feeL: 0,
        auditorEpoch: 1,
        linked: true,
        keyVersion: 1,
        ..Default::default()
    };
    w.linked(w.sim.spends.last().unwrap().key, link);
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    let p = ready(w.owed(&nf, own(true)).await.unwrap());
    assert_eq!(p.entry(), "mtxPoolWithdrawStepB");
}

/// PQP-0116: the fee recipient the person names is a payee in public units, checked before the pages are matched and whatever the fee;
/// a native one is looked up nowhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_fee_recipient_is_checked_before_the_proof() {
    use fake_chain::{holder_reads, holds};
    let (w, nf) = stepped(Some(1)).await;
    let (c, reg) = (&w.node.c, low(REG));
    let anyone = || PqzAnonOwedBy::Anyone {
        linked: true,
        fee_recipient: Some(hex(&TO)),
    };
    // of a spend that is another's the answer is the same: it is told before the pages are matched
    let another = hex(&[1; 64]);
    for (kind, want) in [
        (None, "ReceiverUnregistered"),
        (Some(0x0142), "ReceiverKindNotAccepted"),
    ] {
        holds(c, &reg, &hex(&TO), kind);
        for by in [own(true), anyone()] {
            for nf in [&nf, &another] {
                assert_eq!(code(w.owed(nf, by.clone()).await), want, "{by:?}");
            }
        }
    }
    // a UA of a generation after the token's own is one it does not know (CTR-UA-0073)
    let line = ["0x5ca00000000000000000000000000000000000d3", reg.as_str()];
    fake_chain::serves(c, &line, (&low(TOKEN), 1), (&hex(&TO), 2, 0x0101));
    let late = w.owed(&nf, anyone()).await;
    assert_eq!(code(late), "ReceiverUnregistered");
    fake_chain::serves(c, &line, (&low(TOKEN), 2), (&hex(&TO), 2, 0x0101));
    assert_eq!(w.owed_proofs(), 0);
    let native = hex(&[&[0; 12][..], &LANE].concat());
    let by = PqzAnonOwedBy::Anyone {
        linked: true,
        fee_recipient: Some(native.clone()),
    };
    c.lock().unwrap().requests.clear();
    ready(w.owed(&nf, by).await.unwrap());
    assert_eq!((holder_reads(c, &native), w.owed_proofs()), (0, 1));
}

/// CLI-SDK-0042 in this pool: a step B and a link above the cap are refused by the public record alone, before a note is read, and stay
/// owed: the same call answers them once the chain takes them. One that landed owes nothing, whatever its row.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_owed_above_the_cap_is_refused_and_stays_owed() {
    let (mut w, nf) = stepped(Some(1)).await;
    let (mut linked, of) = super::super::trace::owing_a_link().await;
    for (w, nf, entry) in [
        (&mut w, &nf, "mtxPoolWithdrawStepB"),
        (&mut linked, &of, "mtxPoolLink"),
    ] {
        w.capped(&[], LOW, &[]).await;
        for _ in 0..2 {
            assert_eq!(code(w.owed(nf, own(true)).await), "GasAboveTxCap");
        }
        assert_eq!(w.owed_proofs(), 0, "{entry}");
        w.capped(&[], 1 << 24, &[]).await;
        let p = ready(w.owed(nf, own(true)).await.unwrap());
        assert_eq!((&p.entry()[..], w.owed_proofs()), (entry, 1));
    }
    // to the depositor's wallet over the same pages the spend is another's, which its notes alone say
    let mut other = World::owner(false).await;
    other.keyed(1);
    pays_out(&mut other).await;
    for (cap, want) in [(1 << 24, "Argument"), (LOW, "GasAboveTxCap")] {
        other.capped(&[], cap, &[]).await;
        assert_eq!(code(other.owed(&nf, own(true)).await), want, "{cap}");
    }
    w.step_b();
    w.land();
    w.scan().await;
    w.capped(&[], LOW, &[]).await;
    let landed = w.owed(&nf, own(true)).await.unwrap();
    assert!(matches!(landed, PqzAnonOwed::Landed), "{landed:?}");
}

/// PQP-0114, VS-0062: of a link that the recipient on the spend's record sends from its own account the review says what the request links,
/// though the link's struct names no recipient. The control: another account, the next test.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_its_recipient_sends_is_the_recipients_request() {
    let (mut w, nf) = super::super::trace::owing_a_link_to(true).await;
    w.offchain(VERIFIER);
    w.over_at(&[], every_shape(&[])).await;
    configure(
        &w.sdk,
        &Shelf::over(w.store.clone(), Some(token().pool_psid)),
    );
    let payer = own_account(&w.sdk, &w.r.seed).0.unwrap();
    w.later();
    w.scan().await;
    let by = PqzAnonOwedBy::Own {
        account: payer,
        linked: true,
        fee_recipient: Some(hex(&TO)),
    };
    let p = ready(w.owed(&nf, by).await.unwrap());
    let hides = "auditor-ciphertext-content";
    super::super::learns::said(&p, "recipient", "args.l.linkHash", hides);
}

/// VS-0003, PQP-0143 point 4: a step B and a link on an `OFFCHAIN` token are asked by the account bound as their relayer, else by the
/// recipient on the record, never by the spender as such; nothing is sent before the verdict, and the one made for these bytes lands them.
#[tokio::test(flavor = "multi_thread")]
async fn an_owed_step_is_asked_by_whom_the_verifier_admits() {
    for (entry, own) in [
        ("mtxPoolWithdrawStepB", true),
        ("mtxPoolWithdrawStepB", false),
        ("mtxPoolLink", true),
        ("mtxPoolLink", false),
    ] {
        let what = format!("{entry}, own {own}");
        let (mut w, nf) = match entry {
            "mtxPoolLink" => super::super::trace::owing_a_link().await,
            _ => stepped(Some(1)).await,
        };
        w.offchain(VERIFIER);
        w.hash_carry(own);
        w.over_at(&[], every_shape(&[])).await;
        let shelf = Shelf::over(w.store.clone(), Some(token().pool_psid));
        configure(&w.sdk, &shelf);
        w.later();
        w.scan().await;
        let payer = own_account(&w.sdk, &w.r.seed).0.unwrap();
        let (linked, fee_recipient) = (true, Some(hex(&TO)));
        let by = match own {
            true => PqzAnonOwedBy::Own {
                account: payer.clone(),
                linked,
                fee_recipient,
            },
            false => PqzAnonOwedBy::Anyone {
                linked,
                fee_recipient,
            },
        };
        let p = ready(
            w.owed(&nf, by)
                .await
                .unwrap_or_else(|e| panic!("{what}: {}", e.code())),
        );
        assert_eq!(p.entry(), entry);
        let asks = if own { "relayer" } else { "recipient" };
        let (field, hides) = match entry {
            "mtxPoolLink" => ("args.l.linkHash", "auditor-ciphertext-content"),
            _ => ("args.b.nullifier", "amount"),
        };
        super::super::learns::said(&p, asks, field, hides);
        // the record before it came in the block `head`, above the final one
        let head = w.node.c.lock().unwrap().head;
        w.record_from(&nf, head);
        let op = w.sdk.op();
        let path = SubmitPath::SelfRelay {
            payer: native(&w.r.seed, 0),
        };
        let q = op.quote(p.clone(), path).await.unwrap();
        let link = ConfirmPayerLink {
            payer: payer.clone(),
        };
        let id = op.submit_linked(p.clone(), q, link).await.unwrap();
        let sent = || w.node.c.lock().unwrap().sent.len();
        // PQP-0100: until a final block has it no request exists, and nobody is asked for a signature of one
        let why = op.refusal(id.clone()).await.unwrap().unwrap();
        let last = w.node.c.lock().unwrap().finalized;
        let said = format!(
            "it is in block {head}, the final block read is {last}: no verifier was asked yet"
        );
        assert!(why.ends_with(&said), "{what}: {why}");
        assert!(shelf.put.lock().unwrap().is_empty(), "{what}");
        let row = state::row(&w.sdk, &id).await.unwrap();
        assert_eq!(row.verdict.unwrap()["asked"]["lives"], json!([]), "{what}");
        let c = w.sdk.confidential();
        let h = code(c.pqz_anon_payout_handoff(id.clone()).await);
        let none = if own {
            "Argument"
        } else {
            "RecipientUnverified"
        };
        assert_eq!(h, none, "{what}");
        {
            let mut c = w.node.c.lock().unwrap();
            c.finalized = head;
            c.head = head + 2;
        }
        assert_eq!(op.resume().await.unwrap(), 0, "{what}");
        let put = shelf.put.lock().unwrap().clone();
        assert_eq!(sent(), 0, "{what}: sent without a verdict");
        if !own {
            // the recipient is elsewhere: the operation waits for its signature, and says what to hand it
            assert!(put.is_empty(), "{what}");
            let why = op.refusal(id.clone()).await.unwrap();
            assert_eq!(why.as_deref(), Some("RequestAuthDue"), "{what}");
            let h = w
                .sdk
                .confidential()
                .pqz_anon_payout_handoff(id)
                .await
                .unwrap();
            assert_eq!(h.entry, entry, "{what}");
            let row = state::rows(&w.sdk).await.unwrap().remove(0);
            let v = serde_json::to_value(row.verdict.unwrap()).unwrap();
            assert_eq!(v["request"]["subject"], json!(hex(&OTHER)), "{what}");
            continue;
        }
        let why = op.refusal(id.clone()).await.unwrap();
        assert_eq!(put.len(), 1, "{what}: asked at the submit: {why:?}");
        let r = &put[0].0["request"];
        pqz_made::made("lean", r);
        let subject = format!("0x{:0>64}", payer[2..].to_ascii_lowercase());
        assert_eq!(
            (&r["subject"], &r["op"]["entry"]),
            (&json!(subject), &json!(entry)),
            "{what}"
        );
        shelf.answers.store(true, SeqCst);
        assert_eq!(op.resume().await.unwrap(), 1, "{what}");
        for _ in 0..200 {
            if sent() > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(sent(), 1, "{what}");
        let row = state::row(&w.sdk, &id).await.unwrap();
        pqz_made::posted(&row.op_json, Some(&row.calldata));
        pqz_made::carried(&row.op_json, own);
        let args = &row.op_json["args"];
        assert_eq!(args["proof"], r["proof"], "{what}");
        let of = &args["pqzVerdict"]["pqzVerdict"]["proofHash"];
        let proof = unhex(r["proof"].as_str().unwrap()).unwrap();
        assert_eq!(of, &json!(hex(&scaas_ua::keccak256(&proof))), "{what}");
        assert_eq!(w.owed_proofs(), 1, "{what}");
    }
}
