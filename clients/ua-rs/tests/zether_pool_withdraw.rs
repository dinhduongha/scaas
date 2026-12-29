// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 17 (1/2): the withdraws' proving path (ZAP-0074 "Proving", ZAP-0020, ZAP-0062, ZAP-0068),
//! under `vectors`: each row of the six L2 withdraw files reproduced byte for byte from its fixture through the
//! facade's one path (its statement, its raw witness at the generator's seed), each file's count asserted, a forged row
//! refused by the reference verifier as the row records; a product proof per variant bit accepted; two hidden
//! withdraws of one note at different amounts give different masks (R-1); two proofs of one statement share no nonce of
//! the credit's or the auditor link's Σ in any coordinate (the pool crate's draw log).
//!
//! Task 17 (2/2), the spend handle's own call `ZetherPoolSpend::withdraw`: an own deposit withdrawn with its change from
//! the derived `ρ′`; a received note withdrawn from its delivery record and from its kept entry; a change note asked
//! without its head entry refused; the auditor link exactly when the token has one; the hidden withdraw's copy following
//! `auditorCopy` under `OPTIONAL`; ZAP-0075's in-pool payee (Z-1) for both withdraws: a replaced `kemPk`, a replaced `k`
//! and another amount refused, the confirmed request proved again (the control). UNAUDITED.

use scaas_ua::facade::zether_pool::keys::PoolKeys;
use scaas_ua::facade::zether_pool::tree::TreeState;
use scaas_ua::facade::zether_pool::typed::{PayeeTerms, PoolDomain};
use scaas_ua::facade::zether_pool::wire::{request_check, PaymentRequest};
use scaas_ua::wallet::{
    vectors_withdraw_row, DepositShown, Error, NoteOpening, PublicDepositArgs, RowProver,
    TransferShown, Wallet, WithdrawArgs, WithdrawAuditor, WithdrawBytes, WithdrawPayout,
    WithdrawRow, Withdrawal, ZetherPoolSpend, POOL_MARK_HEAD, POOL_MARK_HEAD_UNKNOWN,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use zether_pool::plonk::VerifyingKey;
use zether_pool::poseidon::tag;
use zether_pool::sigma::{verify_withdraw_bytes, SigmaError};
use zether_pool::tree::words::hash2_word;

/// Review F-5: the word `w + r` (BLS12-381's scalar order), the same scalar mod `r` and not canonical (ZAP-0036).
fn plus_r(w: &[u8]) -> [u8; 32] {
    let r =
        hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001").unwrap();
    let (mut out, mut carry) = ([0u8; 32], 0u16);
    for i in (0..32).rev() {
        let s = u16::from(w[i]) + u16::from(r[i]) + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0, "w + r fits 32 bytes");
    out
}

fn read(name: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/zether-pool/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}

fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn keys() -> &'static PoolKeys {
    static K: OnceLock<PoolKeys> = OnceLock::new();
    K.get_or_init(PoolKeys::vectors_test_string)
}

/// The test string's verifying key of `id` (the generator's).
fn vk(id: u8) -> VerifyingKey {
    let p = zether_pool::setup::Powers::test_insecure(16_384 + 3, 2, zether_pool::kat::SRS_SEED);
    zether_pool::keys::preprocess_id(&p.srs().unwrap(), id)
        .unwrap()
        .1
}

/// The six files and their row counts on `dev` (a loop over an empty list is a failure).
const FILES: [(&str, usize); 6] = [
    ("withdraw", 8),
    ("link", 3),
    ("hidden", 8),
    ("asp", 1),
    ("exclude", 2),
    ("integrated", 2),
];

/// Every honest fixture row by circuit, the first of each.
fn honest_by_circuit() -> BTreeMap<u8, Value> {
    let mut by = BTreeMap::new();
    for (f, _) in FILES {
        for r in read(&format!("{f}-fixture.json"))["rows"]
            .as_array()
            .unwrap()
        {
            if r.get("forge").is_none() && r["name"] != "foreign_chainuid" {
                by.entry(r["circuitId"].as_u64().unwrap() as u8)
                    .or_insert_with(|| r.clone());
            }
        }
    }
    by
}

/// The entry row's fields the call made, in the generator's form.
fn as_entry(row: &WithdrawRow, fix: &Value) -> Value {
    let o: &WithdrawBytes = &row.out;
    let st = &row.statement;
    let hidden = row.circuit_id & 8 != 0;
    let mut w = serde_json::json!({"chainUid": hw(&st.domain.chain_uid), "root": hw(&o.root),
        "aspRoot": hw(&o.asp_root), "nullifier": hw(&o.nf), "changeLeaf": hw(&o.change_leaf),
        "recipient": hw(&st.recipient), "relayer": hw(&st.relayer), "fee": st.fee,
        "validUntilBlock": st.valid_until});
    if hidden {
        w["wMemo"] = hw(&o.wmemo).into();
    } else {
        w["leg"] = st.leg.into();
        w["amount"] = fix["amount"].clone();
    }
    let mut e = serde_json::json!({"w": w, "deliveryHash": hw(&st.delivery_hash), "digest": hw(&o.digest),
        "ctx": hw(&o.ctx), "proof": hw(&o.proof)});
    if o.link.is_some() || o.credit.is_some() {
        e["keyEpoch"] = st.key_epoch.into();
    }
    if let Some(l) = &o.link {
        e["link"] = serde_json::json!({"cA": hw(&l.c_a), "dA": hw(&l.d_a), "cCp": hw(&l.ccp), "a1": hw(&l.a1),
            "a2": hw(&l.a2), "a3": hw(&l.a3), "zL": hw(&l.z_l), "zT": hw(&l.z_t), "zR0": hw(&l.z_r0),
            "zR1": hw(&l.z_r1), "pok": hw(&l.pok)});
    }
    if let Some(c) = &o.credit {
        e["credit"] = serde_json::json!({"cW": hw(&c.c_w), "dW": hw(&c.d_w), "cWa": hw(&c.c_wa),
            "dWa": hw(&c.d_wa), "cCpW": hw(&c.ccp_w)});
        e["sigma"] = serde_json::json!({"a1": hw(&c.a[0]), "a2": hw(&c.a[1]), "a3": hw(&c.a[2]),
            "a4": hw(&c.a[3]), "a5": hw(&c.a[4]), "zW": hw(&c.z_w), "zS": hw(&c.z_s), "zT": hw(&c.z_t),
            "zR0": hw(&c.z_r0), "zR1": hw(&c.z_r1), "pok": hw(&c.pok)});
    }
    e
}

/// The committed entry row in the same form (the PoKs by their bytes).
fn committed(e: &Value) -> Value {
    let mut c = serde_json::json!({"w": e["w"], "deliveryHash": e["deliveryHash"], "digest": e["digest"],
        "ctx": e["ctx"], "proof": e["proof"]});
    for k in ["link", "sigma"] {
        if let Some(x) = e.get(k) {
            let mut x = x.clone();
            x["pok"] = x["pok"]["bytes"].clone();
            c[k] = x;
        }
    }
    for k in ["credit", "keyEpoch"] {
        if let Some(x) = e.get(k) {
            c[k] = x.clone();
        }
    }
    c
}

/// Each row of the six files reproduced byte for byte; an honest row verified, a forged one refused as recorded.
#[test]
fn rows_reproduced() {
    let mut vks = BTreeMap::new();
    for (f, count) in FILES {
        let fix = read(&format!("{f}-fixture.json"));
        let ent = read(&format!("{f}-entries.json"));
        let (fr, er) = (
            fix["rows"].as_array().unwrap(),
            ent["rows"].as_array().unwrap(),
        );
        assert_eq!((fr.len(), er.len()), (count, count), "{f}: the row count");
        for (r, e) in fr.iter().zip(er) {
            let name = format!("{f}/{}", r["name"].as_str().unwrap());
            assert_eq!(r["name"], e["name"], "{name}: order");
            let seed = [r["seed"].as_u64().unwrap() as u8; 32];
            let row = vectors_withdraw_row(keys(), r, RowProver::Seeded(seed))
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(as_entry(&row, r), committed(e), "{name}: the row's bytes");
            let vk = vks
                .entry(row.circuit_id)
                .or_insert_with(|| vk(row.circuit_id));
            let verdict = verify_withdraw_bytes(vk, row.circuit_id, &row.statement, &row.out);
            match e.get("refusedBy") {
                None => {
                    assert_eq!(verdict, Ok(()), "{name}: verified");
                    // review F-5: an evaluation word + r (the same scalar mod r) is refused at the decoding
                    let mut out = row.out.clone();
                    let at = 13 * 128;
                    let w = plus_r(&out.proof[at..at + 32]);
                    out.proof[at..at + 32].copy_from_slice(&w);
                    assert_eq!(
                        verify_withdraw_bytes(vk, row.circuit_id, &row.statement, &out),
                        Err(SigmaError::Input("proof: a scalar")),
                        "{name}: a non-canonical evaluation word"
                    );
                }
                Some(by) => assert_eq!(
                    Some(format!("{:?}", verdict.expect_err(&name))),
                    by.as_str().map(String::from),
                    "{name}: the recorded refusal"
                ),
            }
        }
    }
}

/// A product proof (its seed from the OS) of each circuit the files cover, so each variant bit on and off, accepted by
/// the pool crate's verifier.
#[test]
fn product_proof_per_variant_bit() {
    let by = honest_by_circuit();
    let ids: Vec<u8> = by.keys().copied().collect();
    for bit in [1u8, 2, 4, 8] {
        assert!(
            ids.iter().any(|i| i & bit != 0) && ids.iter().any(|i| i & bit == 0),
            "bit {bit}"
        );
    }
    for (id, r) in &by {
        let row = vectors_withdraw_row(keys(), r, RowProver::Product).unwrap();
        assert_eq!(row.circuit_id, *id);
        assert_eq!(
            verify_withdraw_bytes(&vk(*id), *id, &row.statement, &row.out),
            Ok(()),
            "circuit {id}: the product proof"
        );
    }
}

/// `x + 1` of a big-endian word (no carry out of the top byte in these rows).
fn plus_one(mut x: [u8; 32]) -> [u8; 32] {
    for b in x.iter_mut().rev() {
        let (s, c) = b.overflowing_add(1);
        *b = s;
        if !c {
            break;
        }
    }
    x
}

/// R-1: two hidden withdraws of one note at amounts `w` and `w + 1` give different masks: `wMemo′ ≠ wMemo + 1`.
#[test]
fn hidden_masks_differ_by_amount() {
    let hidden = read("hidden-fixture.json");
    let r = &hidden["rows"][0];
    let mut r2 = r.clone();
    r2["amount"] = (r["amount"].as_u64().unwrap() + 1).into();
    let a = vectors_withdraw_row(keys(), r, RowProver::Seeded([1; 32])).unwrap();
    let b = vectors_withdraw_row(keys(), &r2, RowProver::Seeded([1; 32])).unwrap();
    assert_ne!(a.out.change_leaf, b.out.change_leaf);
    assert_ne!(
        b.out.wmemo,
        plus_one(a.out.wmemo),
        "the hidden withdraw's mask is keyed to the attempt"
    );
    // the equal-change retry (ZAP-0064; re-review 5, Z-18): `w + 3` at a fee 3 lower leaves the same change, so the same leaf
    // and mask, and the two memos differ by the public fee difference alone
    let mut r3 = r.clone();
    r3["amount"] = (r["amount"].as_u64().unwrap() + 3).into();
    r3["fee"] = (r["fee"].as_u64().unwrap() - 3).into();
    let c = vectors_withdraw_row(keys(), &r3, RowProver::Seeded([1; 32])).unwrap();
    assert_eq!(a.out.change_leaf, c.out.change_leaf, "the change is equal");
    assert_eq!(
        c.out.wmemo,
        plus_one(plus_one(plus_one(a.out.wmemo))),
        "the memos differ by the fee difference"
    );
}

/// ZAP-0068 (plan review U-23): two fresh proofs of one statement with a credit (its copy on) and the auditor link share
/// no nonce of the credit's or the link's Σ in any coordinate, by the pool crate's draw log.
#[test]
fn sigma_nonces_fresh_per_proof() {
    let integrated = read("integrated-fixture.json");
    let r = &integrated["rows"][0];
    let a = vectors_withdraw_row(keys(), r, RowProver::Traced).unwrap();
    let b = vectors_withdraw_row(keys(), r, RowProver::Traced).unwrap();
    let nonces = |row: &WithdrawRow| -> Vec<(&'static str, &'static str, [u8; 32])> {
        row.draws
            .iter()
            .filter(|d| d.link == "credit Σ" || d.link == "auditor Σ")
            .map(|d| (d.link, d.coord, d.value))
            .collect()
    };
    let (na, nb) = (nonces(&a), nonces(&b));
    for link in ["credit Σ", "auditor Σ"] {
        assert!(na.iter().any(|n| n.0 == link), "{link}: no nonce logged");
    }
    assert_eq!(na.len(), nb.len());
    for (l, c, v) in &na {
        assert!(
            nb.iter().all(|n| n.2 != *v),
            "{l} {c}: a nonce coordinate shared by two proofs"
        );
    }
}

// ---- Task 17 (2/2): the spend handle's call ----

type Word = [u8; 32];

const WORDS: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const CHAIN_UID: Word = [0x22; 32];
const TOKEN: [u8; 20] = [0x33; 20];
const V: u64 = 1_000;
const AMOUNT: u64 = 600;
const FEE: u64 = 5;
const CHANGE: u64 = V - AMOUNT - FEE;

fn wallet() -> Wallet {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(WORDS, "").unwrap()
}
fn domain() -> PoolDomain {
    PoolDomain {
        contract: TOKEN,
        chain_id: 22779,
        chain_uid: CHAIN_UID,
    }
}
fn ua(w: &Wallet, account: u32) -> Word {
    let k = w.ua_key(0x0108, account, 0).unwrap();
    scaas_ua::derive_ua(k.kind(), &k.key_data(), false).unwrap()
}
fn spend(w: &Wallet, account: u32) -> ZetherPoolSpend {
    w.zether_pool_spend(ua(w, account), CHAIN_UID, TOKEN)
        .unwrap()
}
/// The `kemPkHash` the payer kept with request `r` (review E-9).
fn kept(r: &Value) -> [u8; 32] {
    word(&r["kemPkHash"]).try_into().unwrap()
}
fn word(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn small(x: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}
fn h2(t: u64, x: &Word, y: &Word) -> Word {
    hash2_word(t, x, y).unwrap()
}

/// The verifying key of `id` (built once per circuit).
fn verified(x: &Withdrawal) {
    static VK: OnceLock<Mutex<BTreeMap<u8, VerifyingKey>>> = OnceLock::new();
    let mut m = VK.get_or_init(Default::default).lock().unwrap();
    let vk = m.entry(x.circuit_id).or_insert_with(|| vk(x.circuit_id));
    assert_eq!(
        verify_withdraw_bytes(vk, x.circuit_id, &x.statement, &x.out),
        Ok(()),
        "circuit {}",
        x.circuit_id
    );
    as_named_entry(x);
}

/// The entry's named arguments are what the proof is bound to: the statement rebuilt from them has the proof's own digest and
/// `ctx`, and the unsigned entry takes them, unchanged in its job (L4 Tasks 22, 23).
fn as_named_entry(x: &Withdrawal) {
    use scaas_ua::facade::zether_pool::typed::{withdraw, withdraw_hidden};
    use scaas_ua::wallet::entries::unsigned_entry;
    let hidden = x.out.credit.is_some();
    let a = x.entry_args();
    let mut f = a.as_object().unwrap().clone();
    f.remove("proof");
    f.remove("sigma");
    f["w"].as_object_mut().unwrap().remove("chainUid");
    f.insert("linkOn".into(), x.out.link.is_some().into());
    let (d, f) = (domain(), Value::Object(f));
    let t = if hidden {
        withdraw_hidden(&d, &f)
    } else {
        withdraw(&d, &f)
    };
    let t = t.unwrap();
    assert_eq!(t.statement.unwrap().digest().unwrap(), x.out.digest);
    assert_eq!(t.ctx, Some(x.out.ctx));
    let name = ["ZetherPoolWithdrawCtx", "ZetherPoolWithdrawHiddenCtx"][usize::from(hidden)];
    let b = unsigned_entry(name, &d.contract, &a).unwrap();
    let op = b.op.unwrap();
    assert_eq!(op["args"]["w"], a["w"]);
    assert_eq!(op["args"]["proof"], a["proof"]);
    assert!(op.get("struct").is_none() && op.get("signature").is_none());
    let mut short = a.clone();
    short.as_object_mut().unwrap().remove("link");
    assert_eq!(
        unsigned_entry(name, &d.contract, &short).err(),
        Some(Error::Argument)
    );
}

/// The payee (account 1)'s request of version 1 at `k`, as ZAP-0076's named fields.
fn payee_json(w: &Wallet, k: u32) -> Value {
    let registered = w.payment_kem_key(ua(w, 1), 1, 1).unwrap().kem_pk_hash();
    spend(w, 1).issue_request(1, k, &registered).unwrap()
}
fn checked(f: &Value) -> PaymentRequest {
    request_check(f, &CHAIN_UID, &TOKEN).unwrap()
}
fn terms(r: &PaymentRequest) -> PayeeTerms {
    PayeeTerms {
        recipient: r.recipient(),
        kem_version: r.kem_version(),
        kem_pk_hash: r.kem_pk_hash(),
        k: r.k(),
        a_k: r.a_k(),
    }
}

/// A public deposit of `V` by `h` (unsigned: the withdraw needs only what lands), to `payee` or "self".
struct Landed {
    leaf: Word,
    label: Word,
    salt: [u8; 16],
    nonce: u64,
    fields: Value,
}
fn deposit(
    h: &ZetherPoolSpend,
    payee: Option<&PaymentRequest>,
    nonce: u64,
    creator: bool,
) -> Landed {
    let d = domain();
    let shown = DepositShown {
        amount: V,
        fee: 0,
        auditor: false,
        payee: payee.map(terms),
        group_terms: false,
        attesting: None,
    };
    let p = h
        .deposit_public(
            &PublicDepositArgs {
                domain: &d,
                denomination: V,
                payee,
                nonce,
                valid_until_block: 1,
                creator,
                dummy: false,
            },
            &shown,
            None,
        )
        .unwrap();
    Landed {
        leaf: p.leaf,
        label: p.label,
        salt: word(&p.fields["salt"]).try_into().unwrap(),
        nonce,
        fields: p.fields,
    }
}
fn own(l: &Landed) -> NoteOpening<'static> {
    NoteOpening::Deposit {
        v: V,
        label: l.label,
        source: 2,
        nonce: l.nonce,
        salt: l.salt,
    }
}

/// A public withdraw of `AMOUNT` at fee `FEE` of the note at `index` of `pages`, no auditor, no association.
fn args<'a>(
    d: &'a PoolDomain,
    from: &'a TreeState,
    pages: &'a [&'a [u8]],
    index: u32,
    opening: NoteOpening<'a>,
    creator: bool,
) -> WithdrawArgs<'a> {
    WithdrawArgs {
        domain: d,
        creator,
        auditor_link: false,
        auditor: None,
        index,
        from,
        pages,
        path: None,
        opening,
        association: None,
        payout: WithdrawPayout::Public { leg: 0 },
        recipient: small(0x4e1b),
        amount: AMOUNT,
        relayer: small(0x4e1a),
        fee: FEE,
        valid_until_block: 1_000_000,
        payee: None,
    }
}

/// A hidden fixture row's recipient key `Y_rcpt`, its UA and the auditor key `Y_a`.
fn hidden_keys() -> ([u8; 128], Word, [u8; 128]) {
    let r = &read("hidden-fixture.json")["rows"][0];
    (
        word(&r["yRcpt"]).try_into().unwrap(),
        word(&r["recipient"]).try_into().unwrap(),
        word(&r["yA"]).try_into().unwrap(),
    )
}

/// An own deposit withdrawn: proved and verified, its change leaf `leaf(change, label, hash2(PAIR, a_0, ρ′))` with `ρ′`
/// the handle's change row of the nullifier (`LINEAGE`, never the note's `ρ`); the change note then asked with no head
/// entry (its deposit's fields, the received note's entry): refused, no proof.
#[test]
fn own_deposit_withdrawn_change_from_the_derived_rho() {
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, 7, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let x = h
        .withdraw(keys(), &args(&d, &from, &pages, 0, own(&l), false), None)
        .unwrap();
    verified(&x);
    assert_eq!(format!("{x:?}"), "Withdrawal { .. }", "its name alone");
    assert_eq!(x.circuit_id, 0);
    let rho2 = h.vectors_rho_change(&x.out.nf, None).unwrap();
    let a0 = h.address(0, 0).unwrap();
    let want = h2(
        tag::LEAF,
        &h2(tag::PAIR, &small(CHANGE), &l.label),
        &h2(tag::PAIR, &a0, &rho2),
    );
    assert_eq!(
        x.out.change_leaf, want,
        "the change's ρ′ is the derived one"
    );
    let page2 = [l.leaf, x.out.change_leaf].concat();
    let pages2 = [&page2[..]];
    assert_eq!(
        h.withdraw(keys(), &args(&d, &from, &pages2, 1, own(&l), false), None)
            .err(),
        Some(Error::Argument),
        "a change note without its head entry"
    );
}

/// The generator that fails under the withdraw's prover is `Rng`, no fault of the withdraw.
#[test]
fn failed_generator_is_no_argument() {
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, 7, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    zether_pool::sigma::fail_os_seed(true);
    let got = h.withdraw(keys(), &args(&d, &from, &pages, 0, own(&l), false), None);
    zether_pool::sigma::fail_os_seed(false);
    assert_eq!(got.err(), Some(Error::Rng));
}

/// The note's path as the caller rebuilt it over leaves the handed page does not hold (L4 Task 22): proved against that
/// tree's root; the page alone gives another root.
#[test]
fn own_deposit_withdrawn_by_a_path_past_its_page() {
    use scaas_ua::facade::zether_pool::tree::{note_tree, PathFollow};
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, 7, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let tree = [l.leaf, small(5), small(6)].concat();
    let run = note_tree(&from, &[&tree[..]], Some(&PathFollow::new(0))).unwrap();
    let path = run.path().unwrap();
    let mut a = args(&d, &from, &pages, 0, own(&l), false);
    a.path = Some(&path);
    let x = h.withdraw(keys(), &a, None).unwrap();
    verified(&x);
    assert_eq!(x.out.root, run.root);
    a.path = None;
    let y = h.withdraw(keys(), &a, None).unwrap();
    assert_ne!(y.out.root, run.root);
}

/// Task 22's rows on this call (R3-2, R4-4): the change note spent from its head entry (the form a `poolRecover` run
/// leaves, `Pocket::keep`): proved; the same opening sealed as a head of unknown value: `Argument`, no proof (its mark is
/// read before the leaf, which these fields would rebuild; a run's own unknown-value entry holds no value at all).
#[test]
fn change_spent_from_its_head_never_from_an_unknown_value_head() {
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, 7, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let x = h
        .withdraw(keys(), &args(&d, &from, &pages, 0, own(&l), false), None)
        .unwrap();
    let rho2 = h.vectors_rho_change(&x.out.nf, None).unwrap();
    let a0 = h.address(0, 0).unwrap();
    let page2 = [l.leaf, x.out.change_leaf].concat();
    let pages2 = [&page2[..]];
    for (mark, proved) in [(POOL_MARK_HEAD, true), (POOL_MARK_HEAD_UNKNOWN, false)] {
        let (e, _) = h
            .vectors_keep(mark, 1, CHANGE, &l.label, &rho2, false, 0, &a0)
            .unwrap();
        let mut a = args(
            &d,
            &from,
            &pages2,
            1,
            NoteOpening::Kept {
                version: 0,
                entry: &e,
            },
            false,
        );
        a.amount = 100;
        let r = h.withdraw(keys(), &a, None);
        if proved {
            verified(&r.unwrap());
        } else {
            assert_eq!(r.err(), Some(Error::Argument), "a head of unknown value");
        }
    }
}

/// A received note whose `ρ` is in no entry withdrawn from its delivery record; then from the kept entry its open gave;
/// that entry named at another position refused.
#[test]
fn received_note_withdrawn_from_its_delivery_or_its_entry() {
    let w = wallet();
    let (payer, payee) = (spend(&w, 0), spend(&w, 1));
    let req = checked(&payee_json(&w, 1));
    let l = deposit(&payer, Some(&req), 8, false);
    let dl = &l.fields["delivery"];
    let (kem_ct, sealed) = (word(&dl["kemCt"]), word(&dl["sealedNote"]));
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let by_delivery = NoteOpening::Delivery {
        version: 1,
        kem_ct: &kem_ct,
        sealed_note: &sealed,
    };
    verified(
        &payee
            .withdraw(
                keys(),
                &args(&d, &from, &pages, 0, by_delivery, false),
                None,
            )
            .unwrap(),
    );
    let entry = payee
        .open_delivery(1, 0, &l.leaf, &kem_ct, &sealed)
        .unwrap()
        .entry;
    let kept = NoteOpening::Kept {
        version: 1,
        entry: &entry,
    };
    verified(
        &payee
            .withdraw(keys(), &args(&d, &from, &pages, 0, kept, false), None)
            .unwrap(),
    );
    let page2 = [l.leaf, l.leaf].concat();
    let pages2 = [&page2[..]];
    assert_eq!(
        payee
            .withdraw(keys(), &args(&d, &from, &pages2, 1, kept, false), None)
            .err(),
        Some(Error::Argument)
    );
}

/// The auditor link is built exactly when the token has one (`auditorLink`), an audited token without it gives none,
/// and a link without an auditor key is refused.
#[test]
fn auditor_link_exactly_when_the_token_has_one() {
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, 9, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let (_, _, y_a) = hidden_keys();
    let auditor = Some(WithdrawAuditor {
        key: &y_a,
        epoch: 0,
        full: false,
    });
    for link in [true, false] {
        let mut a = args(&d, &from, &pages, 0, own(&l), false);
        a.auditor = auditor;
        a.auditor_link = link;
        let x = h.withdraw(keys(), &a, None).unwrap();
        verified(&x);
        assert_eq!(
            (x.circuit_id & 1 == 1, x.out.link.is_some()),
            (link, link),
            "link {link}"
        );
    }
    let mut a = args(&d, &from, &pages, 0, own(&l), false);
    a.auditor_link = true;
    assert_eq!(h.withdraw(keys(), &a, None).err(), Some(Error::Argument));
}

/// The hidden withdraw's auditor copy: always under `FULL`, under `OPTIONAL` as the caller's `auditorCopy` says. The statement
/// names the token's auditor epoch with the copy and without it, as the contract absorbs it.
#[test]
fn hidden_copy_follows_auditor_copy() {
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, 10, false);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let (y_rcpt, recipient, y_a) = hidden_keys();
    for (full, asked, copy) in [
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        let mut a = args(&d, &from, &pages, 0, own(&l), false);
        a.payout = WithdrawPayout::Hidden {
            y_rcpt: &y_rcpt,
            auditor_copy: asked,
        };
        a.recipient = recipient;
        a.auditor = Some(WithdrawAuditor {
            key: &y_a,
            epoch: 1,
            full,
        });
        let x = h.withdraw(keys(), &a, None).unwrap();
        verified(&x);
        let c = x.out.credit.unwrap();
        assert_eq!(c.c_wa != [0; 128], copy, "full {full}, auditorCopy {asked}");
        assert_eq!(x.statement.credit_copy, copy);
        assert_eq!(x.statement.key_epoch, 1, "full {full}, auditorCopy {asked}");
    }
}

/// Z-1's fixture: an own `CREATOR` deposit, the payee's request at `k` 1, the public or the hidden form; `f` takes the
/// handle, the args and the request's named fields.
fn creator_case(hidden: bool, f: impl FnOnce(&Wallet, &ZetherPoolSpend, WithdrawArgs<'_>, &Value)) {
    let w = wallet();
    let h = spend(&w, 0);
    let l = deposit(&h, None, if hidden { 12 } else { 11 }, true);
    let (d, from) = (domain(), TreeState::empty());
    let page = l.leaf.to_vec();
    let pages = [&page[..]];
    let (y_rcpt, recipient, _) = hidden_keys();
    let mut a = args(&d, &from, &pages, 0, own(&l), true);
    if hidden {
        a.payout = WithdrawPayout::Hidden {
            y_rcpt: &y_rcpt,
            auditor_copy: false,
        };
        a.recipient = recipient;
    }
    f(&w, &h, a, &payee_json(&w, 1));
}

fn refused_on(hidden: bool, change: impl Fn(&Wallet, &mut Value)) {
    creator_case(hidden, |w, h, a, f| {
        let given = TransferShown {
            payee: terms(&checked(f)),
            amount: CHANGE,
        };
        let mut g = f.clone();
        change(w, &mut g);
        let replaced = checked(&g);
        let a = WithdrawArgs {
            payee: Some(&replaced),
            ..a
        };
        assert_eq!(
            h.withdraw(keys(), &a, Some(&given)).err(),
            Some(Error::Argument),
            "hidden {hidden}"
        );
    });
}

/// ZAP-0075 (Z-1): the request's `kemPk` and matching `kemPkHash` replaced, the confirmed terms unchanged: no proof,
/// nothing sealed; for both withdraws.
#[test]
fn withdraw_refused_on_replaced_kem_key() {
    for hidden in [false, true] {
        refused_on(hidden, |w, g| {
            let v2 = w.payment_kem_key(ua(w, 1), 1, 2).unwrap();
            g["kemPk"] = format!("0x{}", hex::encode(v2.kem_pk())).into();
            g["kemPkHash"] = format!("0x{}", hex::encode(v2.kem_pk_hash())).into();
        });
    }
}

/// Z-1: the request's `k` alone replaced: no proof; for both withdraws.
#[test]
fn withdraw_refused_on_replaced_k() {
    for hidden in [false, true] {
        refused_on(hidden, |_, g| g["k"] = "0x00000002".into());
    }
}

/// Z-1: a shown amount other than the change this build leaves: no proof; for both withdraws.
#[test]
fn withdraw_refused_on_another_payee_amount() {
    for hidden in [false, true] {
        creator_case(hidden, |_, h, a, f| {
            let req = checked(f);
            let a = WithdrawArgs {
                payee: Some(&req),
                ..a
            };
            let shown = TransferShown {
                payee: terms(&req),
                amount: CHANGE + 1,
            };
            assert_eq!(
                h.withdraw(keys(), &a, Some(&shown)).err(),
                Some(Error::Argument)
            );
        });
    }
}

/// Z-1's control: the confirmed request proved, then proved again; each verifies, its change sealed to the payee, who
/// opens it at the change's leaf with the change's value, passed on.
#[test]
fn withdraw_proved_again_with_the_confirmed_request() {
    for hidden in [false, true] {
        creator_case(hidden, |w, h, a, f| {
            let req = checked(f);
            let a = WithdrawArgs {
                payee: Some(&req),
                ..a
            };
            let shown = TransferShown {
                payee: terms(&req),
                amount: CHANGE,
            };
            for _ in 0..2 {
                let x = h.withdraw(keys(), &a, Some(&shown)).unwrap();
                verified(&x);
                assert_eq!(x.circuit_id, 4 + 8 * u8::from(hidden));
                let dl = x.delivery.unwrap();
                let o = spend(w, 1)
                    .open_delivery(1, 1, &x.out.change_leaf, &dl.kem_ct, &dl.sealed_note)
                    .unwrap();
                assert_eq!((o.v, o.passed, o.k), (CHANGE, true, 1));
            }
        });
    }
}

/// Task 21 (spec fix B-26, C-3): the payer's resend of an in-pool transfer's change under `CREATOR`, made with no entry
/// by a handle derived again from the seed (`v′` by the landed record's fee, `ρ′_free` over the spent note's nullifier
/// and the request's `a_k`), imported by the payee; for the public-amount and the hidden-amount withdraw. Then the
/// losing attempt (fee 2 beside the landed fee 5; the plan's `resend_of_a_losing_attempt_refused`): its `v′` does not rebuild
/// the landed change leaf, `Argument`, nothing sealed.
#[test]
fn resend_of_an_in_pool_change_imports() {
    use scaas_ua::wallet::{DeliveryRecord, PoolPages, ResendFrom};
    for hidden in [false, true] {
        creator_case(hidden, |w, h, a, f| {
            let req = checked(f);
            let a = WithdrawArgs {
                payee: Some(&req),
                ..a
            };
            let shown = TransferShown {
                payee: terms(&req),
                amount: CHANGE,
            };
            let x = h.withdraw(keys(), &a, Some(&shown)).unwrap();
            let p0 = match a.opening {
                NoteOpening::Deposit { label, .. } => label,
                _ => unreachable!(),
            };
            let leaves = [a.pages[0][..32].try_into().unwrap(), x.out.change_leaf];
            let pages = PoolPages {
                start: 0,
                leaves: &leaves,
                next_index: 2,
                deliveries: &[] as &[DeliveryRecord<'_>],
            };
            let again = spend(w, 0);
            let change = |v| ResendFrom::Change {
                v,
                label: p0,
                nf: x.out.nf,
            };
            let r = again
                .pool_resend(f, &kept(f), &change(CHANGE), 1, &pages, true)
                .unwrap();
            let got = spend(w, 1)
                .pool_import(&r.resend, true, &pages, &[])
                .unwrap();
            assert_eq!(
                (got.note.position, got.note.v, got.note.passed, got.note.k),
                (1, CHANGE, true, 1),
                "hidden {hidden}"
            );
            assert_eq!(
                again
                    .pool_resend(f, &kept(f), &change(V - AMOUNT - 2), 1, &pages, true)
                    .err(),
                Some(Error::Argument),
                "hidden {hidden}: the losing attempt's opening"
            );
        });
    }
}

/// Task 21 (re-review 5, Z-18): two attempts of one in-pool transfer that trade the payout against the fee, the second landed.
/// Their change is one, so their openings are one: the landed leaf takes the resend made from either, and the payee imports
/// it. Which one landed is told by its own record, never by the leaf: the fee, the public amount or the hidden form's memo and
/// credit, and the delivery differ.
#[test]
fn resend_after_an_equal_change_retry() {
    use scaas_ua::wallet::{DeliveryRecord, PoolPages, ResendFrom};
    for hidden in [false, true] {
        creator_case(hidden, |w, h, a, f| {
            let req = checked(f);
            let shown = TransferShown {
                payee: terms(&req),
                amount: CHANGE,
            };
            let first = WithdrawArgs {
                payee: Some(&req),
                ..a
            };
            let x = h.withdraw(keys(), &first, Some(&shown)).unwrap();
            let retry = WithdrawArgs {
                amount: AMOUNT + 3,
                fee: FEE - 3,
                ..first
            };
            let y = h.withdraw(keys(), &retry, Some(&shown)).unwrap();
            verified(&y);
            assert_eq!(x.out.nf, y.out.nf);
            assert_eq!(x.out.change_leaf, y.out.change_leaf, "hidden {hidden}");
            let (dx, dy) = (x.delivery.unwrap(), y.delivery.unwrap());
            assert_ne!(dx.kem_ct, dy.kem_ct, "hidden {hidden}: a delivery reused");
            assert_ne!(dx.sealed_note, dy.sealed_note);
            if hidden {
                let mut memo = x.out.wmemo;
                for _ in 0..3 {
                    memo = plus_one(memo);
                }
                assert_eq!(y.out.wmemo, memo, "the memos differ by the fee difference");
            }
            let NoteOpening::Deposit { label, .. } = retry.opening else {
                unreachable!()
            };
            // the second landed
            let leaves = [retry.pages[0][..32].try_into().unwrap(), y.out.change_leaf];
            let pages = PoolPages {
                start: 0,
                leaves: &leaves,
                next_index: 2,
                deliveries: &[] as &[DeliveryRecord<'_>],
            };
            for nf in [x.out.nf, y.out.nf] {
                let from = ResendFrom::Change {
                    v: CHANGE,
                    label,
                    nf,
                };
                let r = spend(w, 0)
                    .pool_resend(f, &kept(f), &from, 1, &pages, true)
                    .unwrap();
                let got = spend(w, 1)
                    .pool_import(&r.resend, true, &pages, &[])
                    .unwrap();
                assert_eq!((got.note.position, got.note.v), (1, CHANGE));
            }
        });
    }
}
