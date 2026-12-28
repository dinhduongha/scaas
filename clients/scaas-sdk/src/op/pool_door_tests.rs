// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 18 (ZAP-0059, ZAP-0077, ZAP-0089 to ZAP-0091): the wallet's door against several fake gateways,
//! each its own server with its own announce and counters. The pool's calls are later tasks': an entry here is built by
//! `scaas-ua`'s builders from the vectors' fields and carries a stand-in signature (no gateway here checks one). UNAUDITED.
use super::*;
use crate::confidential::pool::{free, rows_tests};
use crate::op::pool_door::{self, Door, Priced};
use crate::op::row;
use scaas_rpc::node::IntentStatus;
use scaas_ua::facade::zether_pool::typed::{self, PoolDomain};

const RECIPIENT: &str = "0x1111111111111111111111111111111111111111";

/// The native id of `a`: the address left-padded with zeros (ZAP-0089).
fn native(a: &str) -> String {
    format!("0x{}{}", "00".repeat(12), a.trim_start_matches("0x"))
}

/// A Zether object of `pool_tokens` for [`TOKEN`].
fn listing(relayer: &str, fee_min: Value, fee0: &[&str]) -> Value {
    json!({"token": TOKEN, "design": "zether", "relayer": native(relayer), "fee_min": fee_min, "fee0_entries": fee0})
}

/// A seed on a chain with one gateway per object of `pools`, each a fake of its own.
async fn door_setup(pools: &[Value]) -> (T, Vec<Fake>) {
    let (mut fakes, mut urls) = (vec![], vec![]);
    for o in pools {
        let f = fake();
        announce(&f, o);
        urls.push(endpoint(&serve(f.clone()).await));
        fakes.push(f);
    }
    (setup(0, |p, _| p.gateways = urls).await, fakes)
}

fn announce(f: &Fake, pool: &Value) {
    f.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
        "chain_uid": uid(), "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
}

/// How many bodies each gateway got.
fn posts(g: &[Fake]) -> Vec<usize> {
    g.iter().map(|f| f.lock().unwrap().bodies.len()).collect()
}

fn token() -> [u8; 20] {
    addr20(TOKEN).unwrap()
}

/// The vectors' fields of row `name`, its signed message on the fake chain's token, and what its entry takes unsigned.
fn vector_entry(name: &str, edit: impl FnOnce(&mut Value)) -> (Value, Value) {
    let (_, mut f) = rows_tests::typed_input(name).unwrap();
    edit(&mut f);
    let d = PoolDomain {
        contract: token(),
        chain_id: CHAIN_ID,
        chain_uid: unhex(&uid()).unwrap().try_into().unwrap(),
    };
    let t = match name.split('/').next().unwrap() {
        "depositHidden" => typed::deposit_hidden(&d, &f),
        "depositPublic" => typed::deposit_public(&d, &f),
        "ragequit" => typed::ragequit(&d, &f),
        _ => typed::asp_root(&d, &f),
    }
    .unwrap();
    let m = t.signed.unwrap().to_value()["message"].clone();
    let extra: serde_json::Map<String, Value> = f
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| {
            [
                "transferProof",
                "sigma",
                "depositProof",
                "delivery",
                "proof",
            ]
            .contains(&k.as_str())
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    (m, Value::Object(extra))
}

/// The signed entry `name` prepared with a stand-in signature, built for `door`.
async fn entry_of(
    t: &T,
    struct_: &'static str,
    (message, extra): (Value, Value),
    door: Option<Door>,
) -> Arc<Prepared> {
    let signer = KeyRef::Signed { signer: ua() };
    let d = Draft {
        name: struct_,
        kind: "zether",
        message,
        extra,
        signer: signer.clone(),
        ..cancel(t, "zether", TOKEN, "5", "0")
    };
    let mut r = Op::reads(&t.sdk, "local", "zether", &signer, None)
        .await
        .unwrap();
    let paid = door.as_ref().map(|d| (hex(&d.relayer), d.fee));
    if let Some(d) = door {
        r = r.with_door(d);
    }
    let sig = json!({"keyData": "0x01", "signature": "0x02", "members": []});
    let p = Op::build(&t.sdk, d, Some((sig, 0x0101)), r, None).unwrap();
    let kept = row::PoolRow {
        paid,
        ends: row::Ends::Ragequit { nf: native(ZERO) },
        from: (0, 0),
        until: u64::MAX,
        attempt: None,
        signer: None,
        variants: vec![],
    };
    p.t.pool.set(kept).unwrap();
    p
}

async fn ragequit(t: &T) -> Arc<Prepared> {
    entry_of(
        t,
        "ZetherPoolRagequit",
        vector_entry("ragequit", |_| ()),
        None,
    )
    .await
}

/// A hidden deposit whose transfer pays `beneficiary`, built for `door`.
async fn hidden(t: &T, beneficiary: &str, door: Option<Door>) -> Arc<Prepared> {
    let v = vector_entry("depositHidden/delivery", |f| {
        f["transfer"]["beneficiaryUA"] = json!(beneficiary);
    });
    entry_of(t, "ZetherPoolDepositHidden", v, door).await
}

/// Submits `p` on the gateway path: its row once sent.
async fn sent(t: &T, p: &Arc<Prepared>) -> state::Row {
    let q = gateway_quote(t, p).await;
    let op = t.sdk.op().submit(p.clone(), q).await.unwrap();
    row_state(&t.sdk, &op, "sent").await
}

/// `submit` of `p` refused with `want`: nothing written, nothing posted, nothing broadcast.
async fn refused(t: &T, g: &[Fake], p: Arc<Prepared>, q: SubmitQuote, want: &str) {
    let before = (posts(g), state::rows(&t.sdk).await.unwrap().len());
    assert_eq!(code(t.sdk.op().submit(p, q).await), want);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let after = (posts(g), state::rows(&t.sdk).await.unwrap().len());
    assert_eq!(after, before, "{want}: zero posts and no row");
    assert!(t.chain.lock().unwrap().sent.is_empty(), "zero sends");
}

/// Controller call 302 (B-21): each withdraw pays its own entry's minimum, in both orders of the list; a gateway without the
/// entry's key is passed over.
#[tokio::test(flavor = "multi_thread")]
async fn fee_minimum_selected_by_entry() {
    let a = listing(
        RECIPIENT,
        json!({"withdraw": "2", "withdraw_hidden": "5"}),
        &[],
    );
    let b = listing(
        RECIPIENT,
        json!({"withdraw": "5", "withdraw_hidden": "2"}),
        &[],
    );
    let c = listing(RECIPIENT, json!({"withdraw": "1"}), &[]);
    for (list, public, hidden) in [
        ([&a, &b, &c], vec![(0, 2), (1, 5), (2, 1)], [(0, 5), (1, 2)]),
        ([&b, &a, &c], vec![(0, 5), (1, 2), (2, 1)], [(0, 2), (1, 5)]),
    ] {
        let (t, _) = door_setup(&list.map(Clone::clone)).await;
        let fees = |e| {
            let sdk = t.sdk.clone();
            async move {
                pool_door::relayers(&sdk, "local", &token(), e)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|d| (d.gateway, d.fee))
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(fees(Priced::Withdraw).await, public, "the public withdraw");
        assert_eq!(
            fees(Priced::WithdrawHidden).await,
            hidden,
            "the hidden withdraw"
        );
    }
}

/// ZAP-0077's hidden-deposit row, CTR-ZTH-0005: with `confidentialFee() = 5` a gateway without the minimum and one asking 6
/// are passed over, one asking 5 is taken at 5; with no fee recipient the inner fee is 0, so a minimum of 1 is passed over
/// and 0 taken. The payee is the recipient's native id.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_deposit_gateway_by_its_effective_fee() {
    let hid = |r: &str, m: &str| listing(r, json!({"deposit_hidden": m}), &[]);
    let malformed = json!({"token": TOKEN, "design": "zether"});
    let (t, _) = door_setup(&[
        listing(RECIPIENT, json!({"withdraw": "0"}), &[]),
        hid(RECIPIENT, "6"),
        hid(RECIPIENT, "5"),
        hid(ZERO, "1"),
        hid(ZERO, "0"),
        malformed,
    ])
    .await;
    let e = Priced::DepositHidden {
        confidential_fee: 5,
    };
    let got = pool_door::relayers(&t.sdk, "local", &token(), e)
        .await
        .unwrap();
    let mut payee = [0u8; 32];
    payee[12..].fill(0x11);
    let seen: Vec<_> = got.iter().map(|d| (d.gateway, d.relayer, d.fee)).collect();
    assert_eq!(
        seen,
        [(2, payee, 5), (4, [0; 32], 0)],
        "the effective inner fee"
    );
    // a withdraw with no recipient there: only a zero minimum
    let w = |r: &str, m: &str| listing(r, json!({"withdraw": m}), &[]);
    let (t, _) = door_setup(&[w(ZERO, "1"), w(ZERO, "0")]).await;
    let got = pool_door::relayers(&t.sdk, "local", &token(), Priced::Withdraw)
        .await
        .unwrap();
    assert_eq!(got.iter().map(|d| d.gateway).collect::<Vec<_>>(), [1]);
    let h = |r: &str, m: &str| listing(r, json!({"withdraw_hidden": m}), &[]);
    let (t, _) = door_setup(&[h(ZERO, "1"), h(ZERO, "0")]).await;
    let got = pool_door::relayers(&t.sdk, "local", &token(), Priced::WithdrawHidden)
        .await
        .unwrap();
    let hidden: Vec<_> = got.iter().map(|d| d.gateway).collect();
    assert_eq!(hidden, [1], "a hidden-amount withdraw with no recipient");
    // none left
    let (t, _) = door_setup(&[hid(RECIPIENT, "6"), hid(ZERO, "1")]).await;
    let r = pool_door::relayers(&t.sdk, "local", &token(), e).await;
    assert_eq!(code(r), "SubmitPathNone");
}

/// ZAP-0059: a relayer-bound entry is posted to the gateway it was built for and to no other, though another announces the
/// same payee at the same zero fee: at the first send, at a `resend`, after a restart, while its own is down and once it
/// left the list. Both withdraws' rows go by the same rule.
#[tokio::test(flavor = "multi_thread")]
async fn relayer_bound_entry_posted_to_its_gateway_alone() {
    let free0 = listing(
        ZERO,
        json!({"deposit_hidden": "0", "withdraw": "0", "withdraw_hidden": "0"}),
        &[],
    );
    let (t, g) = door_setup(&[free0.clone(), free0]).await;
    let e = Priced::DepositHidden {
        confidential_fee: 5,
    };
    let doors = pool_door::relayers(&t.sdk, "local", &token(), e)
        .await
        .unwrap();
    assert_eq!(doors.len(), 2, "both eligible");
    let p = hidden(&t, &native(ZERO), Some(doors[1].clone())).await;
    let row = sent(&t, &p).await;
    assert_eq!(posts(&g), [0, 1], "one post, to its own gateway");
    assert_eq!(row.detail, "Queued");
    assert!(
        !serde_json::to_string(&row).unwrap().contains("127.0.0.1"),
        "the row shows no URL"
    );
    // its own gateway down: the same bytes go nowhere else
    g[1].lock().unwrap().gw = Gw::Down;
    let q = gateway_quote(&t, &hidden(&t, &native(ZERO), Some(doors[1].clone())).await).await;
    t.sdk.op().resend(row.op.clone(), q.clone()).await.unwrap();
    assert_eq!(posts(&g), [0, 2], "the resend");
    // a restart, then the withdraws' rows
    g[1].lock().unwrap().gw = Gw::Queue;
    let again = open(t.store.clone(), t.chain_profile.clone(), Limits::default()).await;
    again.op().resend(row.op.clone(), q.clone()).await.unwrap();
    assert_eq!(posts(&g), [0, 3], "after a restart");
    for (i, entry) in ["mtxPoolWithdraw", "mtxPoolWithdrawHidden"]
        .into_iter()
        .enumerate()
    {
        let w = state::Row {
            pqz_pool: None,
            op: format!("w{i}"),
            entry: entry.into(),
            state: "signed".into(),
            op_json: json!({"args": {"w": {"relayer": native(ZERO), "fee": "0"}}}),
            ..row.clone()
        };
        state::put(&again, &w).await.unwrap();
        crate::op::submit::send(&again, w).await;
        assert_eq!(posts(&g), [0, 4 + i], "{entry}");
    }
    // its gateway gone from the list: no post at all, the row kept
    let mut only = t.chain_profile.clone();
    only.gateways.pop();
    let moved = open(t.store.clone(), only, Limits::default()).await;
    let r = moved.op().resend(row.op.clone(), q).await;
    assert_eq!(code(r), "SubmitPathNone", "the person is told");
    assert_eq!(posts(&g), [0, 5], "never to the other");
    assert_eq!(state::row(&moved, &row.op).await.unwrap().state, "sent");
}

/// A relayer-bound entry built for no gateway, or whose signed payee is not the gateway's, is refused before it is written;
/// the same entry built for its own is sent.
#[tokio::test(flavor = "multi_thread")]
async fn relayer_bound_entry_names_its_gateway() {
    let (t, g) = door_setup(&[listing(RECIPIENT, json!({"deposit_hidden": "5"}), &[])]).await;
    let e = Priced::DepositHidden {
        confidential_fee: 5,
    };
    let door = pool_door::relayers(&t.sdk, "local", &token(), e)
        .await
        .unwrap()
        .remove(0);
    let q = gateway_quote(
        &t,
        &hidden(&t, &native(RECIPIENT), Some(door.clone())).await,
    )
    .await;
    let p = hidden(&t, &native(RECIPIENT), None).await;
    refused(&t, &g, p, q.clone(), "Argument").await;
    let p = hidden(&t, &native(OTHER), Some(door.clone())).await;
    refused(&t, &g, p, q.clone(), "Argument").await;
    // its gateway left the list between the preparation and the submit
    let gone = Door {
        source: "00".repeat(32),
        ..door.clone()
    };
    let p = hidden(&t, &native(RECIPIENT), Some(gone)).await;
    refused(&t, &g, p, q, "SubmitPathNone").await;
    sent(&t, &hidden(&t, &native(RECIPIENT), Some(door)).await).await;
    assert_eq!(posts(&g), [1], "control");
}

/// ZAP-0059 for the withdraws, whose own call is Task 22's: the payee is read from the statement's `w.relayer`, both forms
/// alike; another payee, and no gateway, are refused.
#[test]
fn withdraw_path_by_its_statement() {
    let id = |b: u8| {
        let mut x = [0u8; 32];
        x[12..].fill(b);
        x
    };
    let door = |b| Door {
        gateway: 0,
        source: "s".into(),
        relayer: id(b),
        fee: 2,
    };
    let d = PoolDomain {
        contract: token(),
        chain_id: CHAIN_ID,
        chain_uid: unhex(&uid()).unwrap().try_into().unwrap(),
    };
    for (row, entry) in [
        ("withdraw/public/link", "mtxPoolWithdraw"),
        ("withdrawHidden/link", "mtxPoolWithdrawHidden"),
    ] {
        let (_, mut f) = rows_tests::typed_input(row).unwrap();
        f["w"]["relayer"] = json!(hex(&id(0x11)));
        let t = match entry {
            "mtxPoolWithdraw" => typed::withdraw(&d, &f),
            _ => typed::withdraw_hidden(&d, &f),
        };
        let m = t.unwrap().statement.unwrap().to_value()["message"].clone();
        let e = pool_door::pool_entry("zether", entry).unwrap();
        let fee = m["w"]["fee"].as_str().unwrap().parse().unwrap();
        let door = |b| Door { fee, ..door(b) };
        let at =
            |door: Option<&Door>| pool_door::path_of(e, &m, door).map(|d| d.map(|d| d.relayer));
        assert_eq!(at(Some(&door(0x11))).ok(), Some(Some(id(0x11))), "{entry}");
        assert_eq!(code(at(Some(&door(0x22)))), "Argument", "{entry}");
        for fee in [fee - 1, fee + 1] {
            let other = Door { fee, ..door(0x11) };
            assert_eq!(code(at(Some(&other))), "Argument", "{entry}: {fee}");
        }
        assert_eq!(code(at(None)), "Argument", "{entry}");
    }
}

/// ZAP-0077, ZAP-0089: a fee-0 entry goes, the same bytes, to every gateway that lists it for the token and to no other; the
/// body carries the id computed here, whatever id a gateway answers.
#[tokio::test(flavor = "multi_thread")]
async fn fee0_entry_fans_out_to_the_gateways_that_list_it() {
    let with = |l: &[&str]| listing(RECIPIENT, json!({}), l);
    let (t, g) = door_setup(&[
        with(&["mtxPoolDepositPublic", "mtxPoolRagequit"]),
        with(&["mtxPoolRagequit"]),
        with(&["mtxPoolDepositPublic"]),
    ])
    .await;
    let v = vector_entry("depositPublic", |_| ());
    let p = entry_of(&t, "ZetherPoolDepositPublic", v, None).await;
    let row = sent(&t, &p).await;
    assert_eq!(posts(&g), [1, 0, 1], "the gateways that list it");
    let body = |i: usize| g[i].lock().unwrap().bodies[0].clone();
    assert_eq!(body(0), body(2), "the same bytes");
    let b: Value = serde_json::from_str(&body(0)).unwrap();
    assert_eq!(b["intent_id"], json!(p.id()));
    assert_eq!(b["op"]["entry"], "mtxPoolDepositPublic");
    assert_eq!(
        (row.digest, row.door),
        (p.id(), None),
        "not the answered id `i1`"
    );
}

/// ZPX §6.1: the status of a row is asked of the gateways it was posted to, and of no other: not of one that lists the entry
/// since, and of none before the first post.
#[tokio::test(flavor = "multi_thread")]
async fn status_asks_the_gateways_that_got_the_job() {
    let lists = listing(RECIPIENT, json!({}), &["mtxPoolRagequit"]);
    let not = listing(RECIPIENT, json!({}), &[]);
    let (t, g) = door_setup(&[lists.clone(), not.clone()]).await;
    let row = sent(&t, &ragequit(&t).await).await;
    assert_eq!(posts(&g), [1, 0]);
    announce(&g[0], &not);
    announce(&g[1], &lists);
    let asked = |g: &[Fake]| -> Vec<usize> {
        let of = |f: &Fake| f.lock().unwrap().intent_gets.len();
        g.iter().map(of).collect()
    };
    let got = pool_door::status(&t.sdk, &row).await.unwrap();
    assert_eq!(got, [(0, pool_door::Job::Unknown)]);
    assert_eq!(asked(&g), [1, 0], "the one that got it");
    let mut unsent = row;
    unsent.posted.clear();
    let got = pool_door::status(&t.sdk, &unsent).await.unwrap();
    assert_eq!((got, asked(&g)), (vec![], vec![1, 0]), "never posted");
    // a copy read before the post does not forget it
    state::put(&t.sdk, &unsent).await.unwrap();
    let kept = state::row(&t.sdk, &unsent.op).await.unwrap();
    assert_eq!(kept.posted.len(), 1, "a stale copy");
}

/// ZAP-0077 (Z2-5): a ragequit no gateway of the wallet lists is `SubmitPathNone`, zero sends; one that lists it gets it.
/// One prepared for a gateway has no other path at `submit`; the row it left goes to the own account by the linked `resend` alone, asked
/// (ZAP-0059 "The own account").
#[tokio::test(flavor = "multi_thread")]
async fn ragequit_with_no_listing_gateway() {
    let without = listing(RECIPIENT, json!({}), &["mtxPoolDepositPublic"]);
    let with = listing(RECIPIENT, json!({}), &["mtxPoolRagequit"]);
    let (t, g) = door_setup(&[with.clone(), without.clone()]).await;
    let p = ragequit(&t).await;
    let q = gateway_quote(&t, &p).await;
    announce(&g[0], &without);
    let payer_of = Some(payer(&t));
    let r = t
        .sdk
        .op()
        .quote(p.clone(), SubmitPath::Auto { payer: payer_of })
        .await;
    assert_eq!(code(r), "SubmitPathNone", "`Auto` takes no payer's path");
    refused(&t, &g, p, q.clone(), "SubmitPathNone").await;
    let own = SubmitQuote {
        path: SubmitPath::SelfRelay { payer: payer(&t) },
        gas_limit: 100_000,
        max_fee_per_gas: "7".into(),
        ..q.clone()
    };
    let p = ragequit(&t).await;
    let r = t.sdk.op().quote(p.clone(), own.path.clone()).await;
    assert_eq!(code(r), "Argument", "refused at the quote too");
    refused(&t, &g, p, own.clone(), "Argument").await;
    announce(&g[1], &with);
    let row = sent(&t, &ragequit(&t).await).await;
    assert_eq!(posts(&g), [0, 1], "control");
    let r = t.sdk.op().resend(row.op.clone(), own.clone()).await;
    assert_eq!(code(r), "ConfirmationMissing");
    assert!(t.chain.lock().unwrap().sent.is_empty(), "zero sends");
    let from = crate::op::quote::payer_address(&t.sdk, &payer(&t)).unwrap();
    let link = pool_door::ConfirmPayerLink {
        payer: from.to_string(),
    };
    let r = t.sdk.op().resend_linked(row.op, own, link, None).await;
    assert_eq!(code(r), "Ok", "asked");
    sent_txs(&t, 1).await;
}

/// ZAP-0090: the id of each of the six entries is its digest in the pool vectors: the signed struct's, a withdraw's whole
/// context digest and not the reduced `ctx`.
#[test]
fn pool_intent_id_is_the_vectors_digest() {
    let v = rows_tests::load("zether-pool/typed.json");
    let d = &v["domain"];
    let domain =
        json!({"contract": d["verifyingContract"], "chainId": d["chainId"], "chainUid": d["salt"]});
    let (mut signed, mut proved, mut reduced) = (0, 0, 0);
    for r in v["rows"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let (cmd, fields) = rows_tests::typed_input(name).unwrap();
        let out = free(cmd, &json!({"domain": domain, "fields": fields})).unwrap();
        let id = pool_door::intent_id(&out).unwrap();
        if name.starts_with("withdraw") {
            assert_eq!(json!(id), r["statementDigest"], "{name}");
            proved += 1;
            reduced += usize::from(json!(id) != out["ctx"]);
        } else {
            assert_eq!(json!(id), r["signedDigest"], "{name}");
            signed += 1;
        }
    }
    assert_eq!((signed, proved), (5, 4));
    assert!(reduced > 0, "a withdraw whose digest is not its ctx");
}

/// ZAP-0091, OPL-0008: what a gateway reports is a hint: a job read `dead` with `POOL_REPROVE` is asked by the id computed
/// here and leaves the row as it was, live.
#[tokio::test(flavor = "multi_thread")]
async fn job_status_ends_no_row() {
    let free0 = listing(ZERO, json!({"deposit_hidden": "0"}), &[]);
    let (t, g) = door_setup(&[free0]).await;
    let e = Priced::DepositHidden {
        confidential_fee: 0,
    };
    let door = pool_door::relayers(&t.sdk, "local", &token(), e)
        .await
        .unwrap()
        .remove(0);
    let p = hidden(&t, &native(ZERO), Some(door)).await;
    let row = sent(&t, &p).await;
    assert_eq!(
        pool_door::status(&t.sdk, &row).await.unwrap(),
        [(0, pool_door::Job::Unknown)]
    );
    for (state, reason) in [
        ("queued", Some("POOL_ROOT_STALE")),
        ("dead", Some("POOL_REPROVE")),
        ("mined", None),
    ] {
        let mut a = json!({"intent_id": p.id(), "state": state});
        if let Some(r) = reason {
            a["reason"] = json!(r);
        }
        g[0].lock().unwrap().intent = Some((200, a));
        let want = IntentStatus {
            state: state.into(),
            reason: reason.map(String::from),
        };
        assert_eq!(
            pool_door::status(&t.sdk, &row).await.unwrap(),
            [(0, pool_door::Job::Is(want))]
        );
        assert_eq!(
            state::row(&t.sdk, &row.op).await.unwrap(),
            row,
            "{state}: the row is untouched"
        );
    }
    // its announce unread: no answer, not a failure, and nothing asked of it
    g[0].lock().unwrap().gw_info = json!({"api": 1, "chains": []});
    let unread = pool_door::status(&t.sdk, &row).await.unwrap();
    assert_eq!(unread, [(0, pool_door::Job::Unasked)], "an unread announce");
    let path = format!("/v1/intents/{}", p.id());
    let asked = g[0].lock().unwrap().intent_gets.clone();
    assert_eq!(asked, vec![path; 4], "by the id computed here");
}

/// ZAP-0077 (B-22, controller call 304; NODE-GW-0003): the standalone registry writes take no gateway route: without a payer
/// `SubmitPathNone`, though every route is announced, nothing read, sent or posted; with one, each is self-relayed to the
/// generation that holds the UA.
#[tokio::test(flavor = "multi_thread")]
async fn standalone_registry_write_has_no_gateway_route() {
    const REGISTRY: &str = "0x5ca00000000000000000000000000000000000d2";
    const HOLDER: &str = "0x5ca00000000000000000000000000000000000d1";
    let g = fake();
    g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_uid": uid(), "family": "evm",
        "routes": ["ops", "op", "ua/register", "ua-metatx"], "pool_tokens": []}]});
    let url = endpoint(&serve(g.clone()).await);
    let t = setup(0, |p, _| {
        p.gateways = vec![url];
        p.registry = Some(REGISTRY.into());
    })
    .await;
    {
        let sel = |s: &str| fake_chain::keccak_hex(s.as_bytes())[..10].to_string();
        let word = |a: &str| format!("0x{:0>64}", a.trim_start_matches("0x"));
        let mut c = t.chain.lock().unwrap();
        for (to, view, out) in [
            (REGISTRY, "generation()", word("2")),
            (REGISTRY, "predecessor()", word(HOLDER)),
            (HOLDER, "generation()", word("1")),
            (HOLDER, "predecessor()", word("0")),
            (
                REGISTRY,
                "holderOf(bytes32)",
                format!("{}{:0>64}{:0>64}", word(HOLDER), "0101", ""),
            ),
        ] {
            c.answers.push((to.into(), sel(view), out));
        }
    }
    let sig = json!({"keyData": "0x", "signature": "0x01", "members": []});
    let hash = format!("0x{}", "22".repeat(32));
    let writes = [
        (
            "setPaymentKemKey",
            json!({"ua": ua(), "family": 1, "version": "1", "kem": {"scheme": 3, "mlkemEk": "0x01", "x25519": hash}, "sig": sig}),
        ),
        (
            "setPaymentRequest",
            json!({"ua": ua(), "family": 1, "chainUid": uid(), "token": TOKEN, "seq": 0, "kemVersion": 1,
                "kemPkHash": hash, "k": 1, "aK": "0x01", "sig": sig}),
        ),
    ];
    let id: [u8; 32] = unhex(&ua()).unwrap().try_into().unwrap();
    for (n, (entry, args)) in writes.iter().enumerate() {
        let landed = crate::account::Landed::PaymentKem(1, 1);
        let before = reads(&t);
        let r = pool_door::standalone_write(&t.sdk, "local", entry, id, args, None, landed).await;
        assert_eq!(code(r), "SubmitPathNone", "{entry} without a payer");
        tokio::time::sleep(Duration::from_millis(100)).await;
        {
            let c = g.lock().unwrap();
            let seen = (c.bodies.len(), c.gateway_gets, c.requests.len());
            assert_eq!(seen, (0, 0, 0), "{entry}: zero posts");
        }
        assert_eq!(reads(&t), before, "{entry}: nothing read");
        assert_eq!(t.chain.lock().unwrap().sent.len(), n, "{entry}: zero sends");
        let p = payer(&t);
        let w = pool_door::standalone_write(&t.sdk, "local", entry, id, args, Some(&p), landed)
            .await
            .unwrap();
        let acc = t.sdk.account();
        let q = acc.quote_registry_write(w.clone()).await.unwrap().unwrap();
        let op = acc.submit_registry_write(w, q).await.unwrap();
        sent_txs(&t, n + 1).await;
        let row = state::row(&t.sdk, &op).await.unwrap();
        assert_eq!(
            (row.contract.as_str(), row.path.as_str()),
            (HOLDER, "self"),
            "{entry}: to the holder"
        );
        assert_eq!(posts(std::slice::from_ref(&g)), [0], "{entry}: no post");
    }
}

/// The plan's quote rule of 2026-12-22: a pool entry's quote names where its post goes and no other: the one gateway a bound
/// entry was built for, of two eligible, with no request; a ragequit's listing gateway; an operation outside the pool keeps
/// the whole list.
#[tokio::test(flavor = "multi_thread")]
async fn pool_quote_names_its_gateways() {
    let min = json!({"deposit_hidden": "0"});
    let (t, g) = door_setup(&[
        listing(ZERO, min.clone(), &[]),
        listing(ZERO, min, &["mtxPoolRagequit"]),
    ])
    .await;
    let e = Priced::DepositHidden {
        confidential_fee: 0,
    };
    let doors = pool_door::relayers(&t.sdk, "local", &token(), e)
        .await
        .unwrap();
    let asked = |g: &[Fake]| -> usize { g.iter().map(|f| f.lock().unwrap().gateway_gets).sum() };
    for (i, d) in doors.into_iter().enumerate() {
        let p = hidden(&t, &native(ZERO), Some(d)).await;
        let before = asked(&g);
        assert_eq!(gateway_quote(&t, &p).await.gateways, [i as u32]);
        assert_eq!(asked(&g), before, "no announce read for the quote");
    }
    let p = ragequit(&t).await;
    assert_eq!(gateway_quote(&t, &p).await.gateways, [1]);
    let p = Op::prepare(&t.sdk, cancel(&t, "token", TOKEN, "5", "0"))
        .await
        .unwrap();
    assert_eq!(gateway_quote(&t, &p).await.gateways, [0, 1], "control");
}

/// A fee-0 entry no gateway lists is refused at the quote, before any review; listed, it is quoted.
#[tokio::test(flavor = "multi_thread")]
async fn unlisted_ragequit_refused_at_the_quote() {
    let (t, g) = door_setup(&[listing(RECIPIENT, json!({}), &["mtxPoolDepositPublic"])]).await;
    let p = ragequit(&t).await;
    let q = t.sdk.op().quote(p.clone(), SubmitPath::Gateway).await;
    assert_eq!(code(q), "SubmitPathNone");
    assert_eq!(posts(&g), [0]);
    announce(&g[0], &listing(RECIPIENT, json!({}), &["mtxPoolRagequit"]));
    assert_eq!(gateway_quote(&t, &p).await.gateways, [0], "control");
}

/// The announces are read side by side: two gateways that answer nothing until both were asked delay no post to a third;
/// read in turn, the first would hold the quote for its whole bound. Every gateway silent: refused.
#[tokio::test(flavor = "multi_thread")]
async fn hanging_gateway_delays_no_post() {
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let mut urls = vec![];
    for _ in 0..2 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(endpoint(&format!("http://{}", l.local_addr().unwrap())));
        let both = both.clone();
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                let both = both.clone();
                tokio::spawn(async move {
                    both.wait().await;
                    drop(c);
                });
            }
        });
    }
    let g = fake();
    announce(&g, &listing(RECIPIENT, json!({}), &["mtxPoolRagequit"]));
    let mut list = urls.clone();
    list.push(endpoint(&serve(g.clone()).await));
    let bound = Duration::from_secs(20);
    let t = setup(0, |p, _| p.gateways = list).await;
    let p = ragequit(&t).await;
    let row = tokio::time::timeout(bound, sent(&t, &p)).await.unwrap();
    assert_eq!(row.detail, "Queued");
    assert_eq!(posts(&[g]), [1]);
    let t = setup(0, |p, _| p.gateways = urls).await;
    let p = ragequit(&t).await;
    let op = t.sdk.op();
    let q = tokio::time::timeout(bound, op.quote(p, SubmitPath::Gateway)).await;
    assert_ne!(code(q.unwrap()), "Ok", "every gateway silent");
}

/// The three relayer-bound entries posted once each to a gateway that pays `RECIPIENT` for 5 at a minimum of 2, their rows
/// in the store.
async fn posted_at_five() -> (T, Vec<Fake>, Vec<state::Row>, SubmitQuote) {
    let (t, g) = door_setup(&[asks(RECIPIENT, "2")]).await;
    let e = Priced::DepositHidden {
        confidential_fee: 5,
    };
    let door = pool_door::relayers(&t.sdk, "local", &token(), e).await;
    let p = hidden(&t, &native(RECIPIENT), Some(door.unwrap().remove(0))).await;
    let q = gateway_quote(&t, &p).await;
    let row = sent(&t, &p).await;
    let mut rows = vec![row.clone()];
    for entry in ["mtxPoolWithdraw", "mtxPoolWithdrawHidden"] {
        let w = state::Row {
            pqz_pool: None,
            op: entry.into(),
            entry: entry.into(),
            state: "signed".into(),
            op_json: json!({"args": {"w": {"relayer": native(RECIPIENT), "fee": "5"}}}),
            ..row.clone()
        };
        state::put(&t.sdk, &w).await.unwrap();
        crate::op::submit::send(&t.sdk, w).await;
        rows.push(state::row(&t.sdk, entry).await.unwrap());
    }
    assert_eq!(posts(&g), [3]);
    (t, g, rows, q)
}

fn asks(relayer: &str, m: &str) -> Value {
    let of = json!({"deposit_hidden": m, "withdraw": m, "withdraw_hidden": m});
    listing(relayer, of, &[])
}

/// `#door-fee-and-relayer` (2), (3): a minimum at or below the committed fee, lowered or raised since, posts the same bytes; one
/// above it, or another payee, posts nothing, keeps the row and says why. (4): neither ends a posted operation.
#[tokio::test(flavor = "multi_thread")]
async fn announce_since_the_confirmation() {
    let (t, g, rows, q) = posted_at_five().await;
    for (relayer, min, goes) in [
        (RECIPIENT, "5", true),
        (RECIPIENT, "0", true),
        (RECIPIENT, "6", false),
        (OTHER, "2", false),
    ] {
        announce(&g[0], &asks(relayer, min));
        for row in &rows {
            let before = posts(&g)[0];
            let r = t.sdk.op().resend(row.op.clone(), q.clone()).await;
            let want = if goes { "Ok" } else { "SubmitPathNone" };
            assert_eq!(code(r), want, "{} at {relayer} {min}", row.entry);
            for _ in 0..600 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if !goes || posts(&g)[0] > before {
                    break;
                }
            }
            assert_eq!(posts(&g)[0], before + usize::from(goes), "{}", row.entry);
            let kept = state::row(&t.sdk, &row.op).await.unwrap();
            assert_eq!(kept.op_json, row.op_json, "the same bytes");
            // announce_changed_after_the_post_ends_nothing
            let s = t.sdk.op().state(row.op.clone()).await.unwrap();
            assert!(
                matches!(s, OpState::InFlight { .. }),
                "{}: {s:?}",
                row.entry
            );
        }
    }
}

/// `#door-fee-and-relayer` (2): what is posted is compared with the confirmed payee and fee, never the inputs kept beside it:
/// a job that names another posts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn entry_fee_and_relayer_compared_at_the_post() {
    let (t, g, rows, q) = posted_at_five().await;
    let at = posts(&g);
    for row in &rows {
        let of = match row.entry.as_str() {
            "mtxPoolDepositHidden" => vec![(
                "/args/statement/transfer/beneficiaryUA",
                json!(native(OTHER)),
            )],
            _ => vec![
                ("/args/w/relayer", json!(native(OTHER))),
                ("/args/w/fee", json!("4")),
                ("/args/w/fee", json!("6")),
            ],
        };
        for (path, v) in of {
            let mut bad = state::row(&t.sdk, &row.op).await.unwrap();
            *bad.op_json.pointer_mut(path).unwrap() = v;
            state::put(&t.sdk, &bad).await.unwrap();
            let r = t.sdk.op().resend(row.op.clone(), q.clone()).await;
            assert_eq!(code(r), "Argument", "{} {path}", row.entry);
        }
    }
    assert_eq!(posts(&g), at, "zero posts");
}

/// Every entry of the PQZ pool that a wallet builds has its rule here, or stands on this list: a hidden deposit goes as the debit it is
/// signed as, a taxed payment from a note is built by no call yet (OPL-0010).
#[cfg(feature = "pqz")]
#[test]
fn every_pqz_pool_entry_has_its_rule() {
    use scaas_ua::wallet::entries::{entry_rows, unsigned_rows};
    const NONE: [&str; 2] = ["mtxPoolDepositHidden", "mtxPoolPayWithTax"];
    let signed = entry_rows().into_iter();
    let signed = signed.filter(|r| r.kinds.contains(&"pqz")).map(|r| r.entry);
    let bare = unsigned_rows().into_iter().filter(|r| r.kind == "pqz");
    let all = signed.chain(bare.map(|r| r.entry));
    let all: std::collections::BTreeSet<_> = all.filter(|e| e.starts_with("mtxPool")).collect();
    assert!(
        all.len() >= 11 && NONE.iter().all(|e| all.contains(e)),
        "{all:?}"
    );
    for e in all {
        let has = pool_door::pool_entry("pqz", e).is_some();
        assert_eq!(has, !NONE.contains(&e), "{e}");
    }
}
