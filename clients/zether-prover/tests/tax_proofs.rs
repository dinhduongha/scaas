// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX_TAX` in the prover and the reference verifier (spec 2026-12-22-zether-taxed-payment, ZTX-0010, ZTX-0012 to
//! ZTX-0016, ZTX-0030): every form and every row of the mode table proves and verifies; what the builder refuses it
//! refuses before a random byte is drawn.

mod tax_common;

use ark_ff::Zero;
use rand_core::{CryptoRng, RngCore};
use tax_common::{acc_of, amounts, block, key, least, load, payment, rng, C};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{
    encode_scalar, generator, point_len, proof_system_id, proof_system_id_multi, ua_of, Fr, G,
};
use zether_prover::elgamal::encrypt;
use zether_prover::envelope::NamedAuditor;
use zether_prover::tax::{proof_system_id_tax, Amounts, Block, TaxStatement, PPM, W64};
use zether_prover::tax_proof::{prove_tax, verify_tax, TaxPayment, TaxProof};
use zether_prover::transcript::Op;
use zether_prover::zether::{
    derive_s, prove_transfer, prove_transfer_multi, Binding, MultiTransferProof,
    MultiTransferStatement, TransferMode, TransferStatement,
};
use zether_prover::ZError;

/// A random source that must not be asked.
struct NoRng;
impl RngCore for NoRng {
    fn next_u32(&mut self) -> u32 {
        panic!("a random byte drawn")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("a random byte drawn")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("a random byte drawn")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        panic!("a random byte drawn")
    }
}
impl CryptoRng for NoRng {}

fn refused(p: &TaxPayment<C>) -> ZError {
    match prove_tax(&Gens::wide(), &key(0), p, &mut NoRng) {
        Err(e) => e,
        Ok(_) => panic!("built"),
    }
}

fn prove(g: &Gens<C>, p: &TaxPayment<C>, seed: u64) -> (Vec<u8>, Vec<u8>) {
    let b = prove_tax(g, &key(0), p, &mut rng(seed)).unwrap_or_else(|e| panic!("{e}"));
    (b.statement.encode(), b.proof.encode())
}

/// The settings of `tax_ranges.json` that a ledger can hold, with the least amounts of each.
fn settings() -> Vec<(String, Block, Amounts)> {
    let v = load("zether/tax_ranges.json");
    let rows = v["rows"].as_array().unwrap();
    let all: Vec<_> = rows
        .iter()
        .map(|r| (r["id"].as_str().unwrap().to_string(), block(&r["words"])))
        .map(|(id, b)| (id, least(&b), b))
        .map(|(id, a, b)| (id, b, a))
        .collect();
    let n = all.len();
    let on_ledger: Vec<_> = all
        .into_iter()
        .filter(|(_, _, a)| a.ledger_reachable())
        .collect();
    assert_eq!(on_ledger.len(), n - 1, "all but `every word at its top`");
    on_ledger
}

/// ZTX-0012, ZTX-0013: every setting proves and verifies, the auditor on and off by turns and the four forms at one tax
/// mode; the proof is `8,992 + 2,944·F + 2,208·n64 + 2,464·n128` bytes with the list's bound proofs, and its prefix to
/// `BP64(b′)` is a multi-recipient proof.
#[test]
fn tax_proof_len() {
    let g = Gens::<C>::wide();
    for (i, (id, b, a)) in settings().into_iter().enumerate() {
        let (st, pr) = prove(&g, &payment(&b, a, i % 2 == 0, 9), i as u64);
        verify_tax(&g, &st, &pr).unwrap_or_else(|e| panic!("{id}: {e}"));
        let ranges = b.ranges().unwrap();
        let bounds = |w| ranges.iter().filter(|r| r.row > 4 && r.width == w).count();
        let m = 2 + usize::from(b.fee_leg());
        let prefix = if m == 2 { 8_992 } else { 11_936 };
        assert_eq!(
            pr.len(),
            prefix + 2_208 * bounds(64) + 2_464 * bounds(128),
            "{id}"
        );
        assert_eq!(MultiTransferProof::<C>::wire_len(m), prefix);
        let p = TaxProof::<C>::decode(&pr, &ranges).unwrap();
        assert!(MultiTransferProof::decode(&pr[..prefix], m).unwrap() == p.multi);
        assert_eq!(p.encode(), pr);
        for cut in [0, 1, prefix - 1, pr.len() - 1] {
            assert!(
                verify_tax(&g, &st, &pr[..cut]).is_err(),
                "{id}: {cut} bytes"
            );
        }
        let long = [&pr[..], &[0]].concat();
        assert!(verify_tax(&g, &st, &long).is_err(), "{id}: a byte too long");
    }
}

/// The four forms `(F, A)`, a tax of 0, a public fee beside the hidden one, the least and the greatest tax of an interval,
/// an empty balance after the payment; a narrow list needs the built generators only.
#[test]
fn tax_roundtrip() {
    let g = Gens::<C>::wide();
    let t2 = |fee: bool| Block {
        tax_rate_lo: 80_000,
        tax_rate_hi: 100_000,
        fee_payee: [u8::from(fee); 32],
        fee_rate_lo: if fee { 10_000 } else { 0 },
        min_amt: 500,
        ..Block::default()
    };
    let a = |n, t, f, fee| Amounts { n, t, f, fee };
    for (seed, (b, a, auditor)) in [
        (t2(false), a(1_000, 80, 0, 0), false),
        (t2(false), a(1_000, 100, 0, 3), true),
        (t2(true), a(1_000, 90, 10, 0), false),
        (t2(true), a(1_000, 90, 11, 3), true),
        (t2(false), a(1 << 53, (1 << 53) / 10, 0, 0), true),
    ]
    .into_iter()
    .enumerate()
    {
        let (st, pr) = prove(&g, &payment(&b, a, auditor, 0), seed as u64);
        verify_tax(&g, &st, &pr).unwrap();
        let st = TaxStatement::<C>::decode(&st).unwrap();
        assert_eq!(
            (st.legs.len() == 3, st.auditor_on()),
            (b.fee_leg(), auditor)
        );
        assert!(
            matches!(
                verify_tax(&Gens::<C>::new(), &st.encode(), &pr),
                Err(ZError::Generators(_))
            ),
            "128 bits over the built generators: the caller's fault, no verdict"
        );
    }
    // T = 0: an exact 10 % of 9, and a rate of 0; 64-bit proofs alone, over the built generators
    for (rate, n) in [(100_000, 9), (0, 1_000)] {
        let b = Block {
            tax_rate_lo: rate,
            tax_rate_hi: rate,
            ..Block::default()
        };
        let p = payment(&b, a(n, 0, 0, 0), true, 1);
        let (st, pr) = prove(&Gens::new(), &p, 50);
        verify_tax(&Gens::<C>::new(), &st, &pr).unwrap();
        verify_tax(&g, &st, &pr).unwrap();
    }
}

/// ZTX-0014: the whole statement first, then the commitments, `c`, and the range proofs in the list's order right after it;
/// nothing else is absorbed, the formed commitments neither.
#[test]
fn tax_transcript_order() {
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(9); // T2 within bounds, fee (d): every row
    let (st, pr) = prove(&g, &payment(&b, a, true, 1), 1);
    let tr = verify_tax(&g, &st, &pr).unwrap();
    let ranges = b.ranges().unwrap();
    assert_eq!(ranges.len(), 7);
    let mut want: Vec<(&str, Option<Vec<u8>>)> = vec![
        ("statement", Some(st.clone())),
        ("sigma.commit", Some(pr[..(6 + 5 * 3) * 128].to_vec())),
        ("sigma.c", None),
    ];
    let mut at = (6 + 5 * 3) * 128 + (4 + 3 * 3) * 32;
    for r in ranges.iter() {
        let k = if r.width == 64 { 6 } else { 7 };
        let pts = |i: usize, n: usize| pr[at + 128 * i..at + 128 * (i + n)].to_vec();
        let width = (r.width as u32).to_be_bytes().to_vec();
        want.push(("bp.AS", Some([width, pts(0, 2)].concat())));
        want.extend([("bp.y", None), ("bp.z", None)]);
        want.extend([("bp.T", Some(pts(2, 2))), ("bp.x", None)]);
        let sc = at + 128 * (4 + 2 * k);
        want.extend([("bp.t", Some(pr[sc..sc + 96].to_vec())), ("bp.w", None)]);
        for j in 0..k {
            want.extend([("ipa.LR", Some(pts(4 + 2 * j, 2))), ("ipa.u", None)]);
        }
        at = sc + 160;
    }
    assert_eq!(at, pr.len());
    let got: Vec<(&str, Option<Vec<u8>>)> = tr
        .ops
        .iter()
        .map(|o| match o {
            Op::Absorb { label, data } => (label.as_str(), Some(data.clone())),
            Op::Challenge { label } => (label.as_str(), None),
        })
        .collect();
    assert!(got == want, "the transcript's operations");
}

/// ZTX-0011, ZTX-0014: every word and point of the statement and every point and scalar of the proof changed alone is
/// refused; two equations broken by opposite terms do not cancel, since each has its own power of `ρ`.
#[test]
fn tax_every_part_bound() {
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(9);
    let (st, pr) = prove(&g, &payment(&b, a, true, 1), 2);
    let ok = |st: &[u8], pr: &[u8]| verify_tax(&g, st, pr).is_ok();
    assert!(ok(&st, &pr));
    for w in 0..29 {
        let mut s = st.clone();
        s[32 * w + 31] ^= 1;
        assert!(!ok(&s, &pr), "statement word {w}");
    }
    let one = generator::<C>();
    let moved = |b: &[u8], at: usize| {
        let p = zether_prover::curve::decode_point::<C>(&b[at..at + 128]).unwrap();
        let mut b = b.to_vec();
        b[at..at + 128].copy_from_slice(&zether_prover::curve::encode_point::<C>(&(p + one)));
        b
    };
    let bumped = |b: &[u8], at: usize, by: Fr<C>| {
        let s = zether_prover::curve::decode_scalar::<C>(&b[at..at + 32]).unwrap();
        let mut b = b.to_vec();
        b[at..at + 32].copy_from_slice(&encode_scalar::<C>(&(s + by)));
        b
    };
    for i in 0..18 {
        assert!(!ok(&moved(&st, 928 + 128 * i), &pr), "statement point {i}");
    }
    let one = Fr::<C>::from(1u64);
    let (sigma, zs) = (21 * 128, 13 * 32);
    let mut parts: Vec<(usize, bool)> = (0..21).map(|i| (128 * i, true)).collect();
    parts.extend((0..13).map(|i| (sigma + 32 * i, false)));
    let mut at = sigma + zs;
    for r in b.ranges().unwrap().iter() {
        let n = if r.width == 64 { 16 } else { 18 };
        parts.extend((0..n).map(|i| (at + 128 * i, true)));
        parts.extend((0..5).map(|i| (at + 128 * n + 32 * i, false)));
        at += 128 * n + 160;
    }
    assert_eq!(at, pr.len());
    for (at, point) in parts {
        let bad = if point {
            moved(&pr, at)
        } else {
            bumped(&pr, at, one)
        };
        assert!(!ok(&st, &bad), "proof byte {at}");
    }
    // z_gv0 + 1 breaks E7_0 and z_gb − 1 breaks E8 by opposite terms on Hb: neither is in the running transcript
    let bad = bumped(&bumped(&pr, sigma + 32 * 5, one), sigma + 32 * 3, -one);
    assert!(!ok(&st, &bad), "opposite errors cancelled");
}

/// ZTX-0010: a multi-recipient pair under the tax id or tag, and a taxed pair under another id or tag, each beside its
/// passing control.
#[test]
fn tax_id_serves_only_tax() {
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(0);
    let p = payment(&b, a, false, 1);
    let (st, pr) = prove(&g, &p, 3);
    verify_tax(&g, &st, &pr).unwrap();
    let (mst, mpr, _) = prove_transfer_multi(
        &g,
        &key(0),
        p.header.clone(),
        0,
        TransferMode::Hash,
        &[(p.payee.0, a.n as u64), (p.tax.0, a.t as u64)],
        G::<C>::zero(),
        p.acc,
        p.balance,
        &mut rng(3),
    )
    .unwrap();
    zether_prover::zether::verify_transfer_multi(&g, &mst, &mpr).unwrap();
    let (mst, mpr) = (mst.encode(), mpr.encode());
    let set = |b: &[u8], w: usize, v: [u8; 32]| {
        let mut b = b.to_vec();
        b[32 * w..32 * w + 32].copy_from_slice(&v);
        b
    };
    let (tag, id) = (zether_prover::tax::op_tag_tax(), proof_system_id_tax::<C>());
    for s in [
        mst.clone(),
        set(&mst, 0, tag),
        set(&mst, 1, id),
        set(&set(&mst, 0, tag), 1, id),
    ] {
        assert!(verify_tax(&g, &s, &mpr).is_err());
    }
    // the built decoders on a statement of their own length: the tax id or tag alone is refused beside the passing control
    MultiTransferStatement::<C>::decode(&mst).unwrap();
    for (s, name) in [
        (set(&mst, 0, tag), "opTag"),
        (set(&mst, 1, id), "proofSystemId"),
    ] {
        let r = MultiTransferStatement::<C>::decode(&s);
        assert_eq!(r.err(), Some(ZError::BadStatement(name)), "multi");
    }
    let (sst, _, _) = prove_transfer(
        &g,
        &key(0),
        p.header.clone(),
        p.payee.0,
        G::<C>::zero(),
        p.acc,
        p.balance,
        a.n as u64,
        &mut rng(3),
    )
    .unwrap();
    let sst = sst.encode();
    TransferStatement::<C>::decode(&sst).unwrap();
    for (s, name) in [
        (set(&sst, 0, tag), "opTag"),
        (set(&sst, 1, id), "proofSystemId"),
    ] {
        let r = TransferStatement::<C>::decode(&s);
        assert_eq!(r.err(), Some(ZError::BadStatement(name)), "single");
    }
    let multi_tag = TransferMode::Hash.op_tag();
    let other = [
        set(&st, 0, multi_tag),
        set(&st, 1, proof_system_id_multi::<C>()),
        set(&st, 1, proof_system_id::<C>()),
    ];
    for s in &other {
        assert!(verify_tax(&g, s, &pr).is_err());
    }
    for s in other.iter().chain([&st]) {
        assert!(MultiTransferStatement::<C>::decode(s).is_err());
        assert!(MultiTransferStatement::<C>::decode_pool(s).is_err());
    }
}

/// ZTX-0016: any two of the sender's, the legs' and the auditor's keys equal: the builder's `EQUAL_KEYS` before a random
/// byte, whether or not the copies are present; the verifier refuses each of the six pairs without the auditor by itself,
/// before it reads a proof.
#[test]
fn tax_equal_keys() {
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(4);
    assert!(b.fee_leg());
    let p = payment(&b, a, true, 1);
    let (st, pr) = prove(&g, &p, 4);
    verify_tax(&g, &st, &pr).unwrap();
    // the key of party i := the key of party j; 0 the sender, 1 to 3 the legs, 4 the auditor
    let keys = [key(0).y, p.payee.0, p.tax.0, p.relay_fee.unwrap().0];
    let pairs = [(1, 0), (2, 0), (3, 0), (2, 1), (3, 1), (3, 2)];
    let st = TaxStatement::<C>::decode(&st).unwrap();
    st.token_rules(&p.token_auditor).unwrap();
    for (i, j) in pairs {
        let mut q = p.clone();
        let mut s = st.clone();
        let (y, ua) = (keys[j], ua_of::<C>(&keys[j]));
        s.legs[i - 1].y_t = y;
        match i {
            1 => (q.payee.0, q.block.payee, s.block.payee) = (y, ua, ua),
            2 => (q.tax.0, q.block.tax_account, s.block.tax_account) = (y, ua, ua),
            _ => {
                q.relay_fee = Some((y, a.f));
                (q.block.fee_payee, s.block.fee_payee) = (ua, ua);
            }
        }
        assert_eq!(refused(&q), ZError::Tax("EQUAL_KEYS"), "{i} = {j}");
        let two = ZError::BadStatement("tax: two equal keys");
        let r = verify_tax(&g, &s.encode(), &pr);
        assert_eq!(r.err(), Some(two), "{i} = {j}");
    }
    for (j, y) in keys.into_iter().enumerate() {
        for auditor in [true, false] {
            let mut q = p.clone();
            (q.token_auditor, q.auditor) = (y, auditor);
            assert_eq!(refused(&q), ZError::Tax("EQUAL_KEYS"), "the auditor = {j}");
        }
        // the token's rule: with the copies by the statement's key, without them by the token's own
        let mut s = st.clone();
        assert!(s.token_rules(&y).is_err(), "the auditor = {j}");
        s.y_a = y;
        assert!(s.token_rules(&G::<C>::zero()).is_err(), "the auditor = {j}");
    }
}

/// The rules the token keeps itself, apart from the verifier's (ruled 2026-12-23): each broken alone is refused by
/// `token_rules`, and none is a refusal of `verify_tax` ([`tax_negative.rs`]'s `tax_token_rules_are_not_the_verifiers`).
#[test]
fn tax_token_rules() {
    let (_, b, a) = settings().remove(4);
    let (st, _) = prove(&Gens::wide(), &payment(&b, a, true, 1), 4);
    let st = TaxStatement::<C>::decode(&st).unwrap();
    let o = st.y_a; // the token's auditor key
    st.token_rules(&o).unwrap();
    type Edit = (&'static str, fn(&mut TaxStatement<C>));
    let edits: [Edit; 9] = [
        ("tax: an auditor key that is not the token's", |s| {
            s.y_a = key(8).y
        }),
        ("tax: a party word is not its key's UA", |s| {
            s.block.payee = [1; 32]
        }),
        ("tax: a party word is not its key's UA", |s| {
            s.block.tax_account = [1; 32]
        }),
        ("tax: a party word is not its key's UA", |s| {
            s.block.fee_payee = [1; 32]
        }),
        ("tax: a direct call whose word is not its auditor's", |s| {
            s.header.binding = Binding::Unwrap([1; 32])
        }),
        ("a memo hash exactly on commit-reveal", |s| {
            s.header.memo_hash = [0; 32]
        }),
        ("fee without beneficiary", |s| s.header.fee = 1),
        ("transfer with amount/recipient", |s| s.header.amount = 1),
        ("transfer with amount/recipient", |s| {
            s.header.recipient = [1; 32]
        }),
    ];
    for (name, f) in edits {
        let mut s = st.clone();
        f(&mut s);
        assert_eq!(s.token_rules(&o), Err(ZError::BadStatement(name)));
    }
    // ABS-0011: a direct word is the named auditor's, by its key and one of the three flags, and only with the copies
    let direct = |y: &G<C>, check: u8, copies: bool| {
        let mut p = payment(&b, a, copies, 1);
        p.token_auditor = o;
        let ua = ua_of::<C>(y);
        p.header.binding = Binding::Unwrap(NamedAuditor { ua, check }.binding());
        p
    };
    for check in 0..3 {
        let (st, _) = prove(&Gens::wide(), &direct(&o, check, true), 5);
        TaxStatement::<C>::decode(&st)
            .unwrap()
            .token_rules(&o)
            .unwrap();
    }
    // with the copies the token writes the auditor's word: none is no payment of its
    let mut s = st.clone();
    s.header.binding = Binding::Direct;
    let name = "tax: a direct call whose word is not its auditor's";
    assert_eq!(s.token_rules(&o), Err(ZError::BadStatement(name)));
    for (y, check, copies) in [(o, 3, true), (key(8).y, 0, true), (o, 0, false)] {
        assert_eq!(
            refused(&direct(&y, check, copies)),
            ZError::BadStatement("tax: another operation's header")
        );
        let mut s = st.clone();
        s.header.binding = direct(&y, check, copies).header.binding;
        if !copies {
            s.y_a = G::<C>::zero();
        }
        assert_eq!(s.token_rules(&o), Err(ZError::BadStatement(name)));
    }
}

/// Every refusal names itself before a random byte is drawn: the rule's rows, the balance one short, a key that is not its
/// party word's, and the malformed payments.
#[test]
fn tax_refused_before_the_salt() {
    let v = load("tax/rule.json");
    let mut n = 0;
    for r in v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .chain(v["width"].as_array().unwrap())
    {
        let (b, a) = (block(&r["words"]), amounts(r));
        if r["answer"] == "accept" || a.fee >= W64 {
            continue;
        }
        let mut p = payment(
            &b,
            Amounts {
                n: 0,
                t: 0,
                f: 0,
                ..a
            },
            false,
            0,
        );
        (p.payee.1, p.tax.1, p.balance) = (a.n, a.t, u64::MAX);
        p.acc = acc_of(u64::MAX); // its own encryption, so the rule alone refuses
        let mut name = r["answer"].as_str().unwrap();
        if let Some(l) = p.relay_fee.as_mut() {
            l.1 = a.f;
        } else if a.f != 0 {
            // a payment cannot say an F without a fee payee: its leg is refused first (`tax_rule_rows` has the row's name)
            p.relay_fee = Some((key(3).y, a.f));
            name = "bad statement: tax: a fee leg exactly with a fee payee";
        }
        assert_eq!(refused(&p).to_string(), name, "{}", r["id"]);
        n += 1;
    }
    assert!(n >= 25);
    let (_, b, a) = settings().remove(4);
    let ok = payment(&b, a, true, 0);
    prove(&Gens::wide(), &ok, 5);
    let mut p = ok.clone();
    p.balance -= 1;
    // a stale balance beside an account that can pay is an error of its own, never the name that asks for a rollover
    let stale = ZError::BadStatement("balance does not decrypt from acc");
    assert_eq!(refused(&p), stale);
    p.acc = acc_of(p.balance);
    assert_eq!(refused(&p), ZError::Tax("BALANCE_BELOW_TOTAL"));
    type Edit = fn(&mut TaxPayment<C>);
    let edits: [Edit; 3] = [
        |p| p.payee.0 = key(4).y,
        |p| p.tax.0 = key(4).y,
        |p| p.relay_fee = p.relay_fee.map(|l| (key(4).y, l.1)),
    ];
    for f in edits {
        let mut p = ok.clone();
        f(&mut p);
        assert_eq!(refused(&p), ZError::Tax("RECIPIENT_KEY_MISMATCH"));
    }
    let edits: [Edit; 11] = [
        |p| p.header.binding = Binding::Direct,
        |p| p.relay_fee = None,
        |p| p.block.fee_payee = [0; 32],
        |p| p.tax_class = 0,
        |p| p.tax_class = 17,
        |p| p.block.tax_rate_lo = PPM + 1,
        |p| p.token_auditor = G::<C>::zero(),
        |p| p.header.fee = 1,
        |p| p.header.binding = Binding::Unwrap([1; 32]),
        |p| p.payee.0 = G::<C>::zero(),
        |p| p.balance += 1,
    ];
    for (i, f) in edits.into_iter().enumerate() {
        let mut p = ok.clone();
        f(&mut p);
        let e = refused(&p);
        assert!(
            matches!(e, ZError::BadStatement(_) | ZError::BadPoint(_)),
            "{i}: {e}"
        );
    }
}

/// PTX-0002's (R), at proof level (ZTX-0013's test of `tax_complete_on_rule`): the top row with a public fee of 1 holds the
/// four lines and is `AMOUNT_RANGE`; every accepting row a ledger can hold proves and verifies, and an arithmetic-only row
/// is evaluated and never proven.
#[test]
fn tax_rule_rows_prove() {
    let g = Gens::<C>::wide();
    let v = load("tax/rule.json");
    let (mut proven, mut arithmetic) = (0, 0);
    for (i, r) in v["rows"].as_array().unwrap().iter().enumerate() {
        let (b, a) = (block(&r["words"]), amounts(r));
        if r["id"] == "T1 10 %, top, with a fee of 1" {
            let rows = [
                a.t * PPM + PPM > b.tax_rate_lo * a.n,
                a.t * PPM <= b.tax_rate_hi * a.n,
            ];
            assert!(rows.iter().all(|x| *x) && a.total() == W64);
            assert_eq!(b.refusal(&a, None).unwrap(), Some("AMOUNT_RANGE"));
        }
        if r["answer"] != "accept" {
            continue;
        }
        if !a.ledger_reachable() {
            arithmetic += 1;
            continue;
        }
        let (st, pr) = prove(&g, &payment(&b, a, i % 2 == 0, 0), i as u64);
        verify_tax(&g, &st, &pr).unwrap_or_else(|e| panic!("{}: {e}", r["id"]));
        proven += 1;
    }
    assert!(proven >= 15 && arithmetic >= 5, "{proven} {arithmetic}");
}

/// The value of `[v]G` for `v` below `max`.
fn small_log(p: G<C>, max: u64) -> Option<u64> {
    let mut q = G::<C>::zero();
    for v in 0..max {
        if q == p {
            return Some(v);
        }
        q += generator::<C>();
    }
    None
}

/// ZTX-0016: the tax account's secret opens its own leg alone.
#[test]
fn tax_leg_isolation() {
    let (_, b, a) = settings().remove(4);
    let (st, _) = prove(&Gens::wide(), &payment(&b, a, true, 1), 6);
    let st = TaxStatement::<C>::decode(&st).unwrap();
    let max = a.n as u64 + 100;
    let open = |x: u32, j: usize| small_log(st.legs[j].c_out - st.d_out * key(x).x, max);
    assert_eq!(open(2, 1), Some(a.t as u64), "T from its own leg");
    assert_eq!(open(1, 0), Some(a.n as u64));
    assert_eq!(
        (open(2, 0), open(2, 2)),
        (None, None),
        "N or F from the tax key"
    );
    assert_eq!(
        (open(3, 0), open(3, 1)),
        (None, None),
        "N or T from the fee key"
    );
}

/// ZTX-0016's stated limit: two keys of one custodian with `Y_1 = [3]Y_0` pass every check, and `3·N − T` is read from
/// public points. Red if the combination stops working or a refusal appears.
#[test]
fn tax_related_keys_limit() {
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(0);
    let mut p = payment(&b, a, false, 1);
    let y = p.payee.0 * Fr::<C>::from(3u64);
    (p.tax.0, p.block.tax_account) = (y, ua_of::<C>(&y));
    let (st, pr) = prove(&g, &p, 7);
    verify_tax(&g, &st, &pr).unwrap();
    let st = TaxStatement::<C>::decode(&st).unwrap();
    let d = st.legs[0].c_out * Fr::<C>::from(3u64) - st.legs[1].c_out;
    assert_eq!(small_log(d, 10_000), Some((3 * a.n - a.t) as u64));
}

/// ZTX-0030: no gas table on a taxed build, its dearest form relayed with the auditor; the transfers keep theirs.
#[test]
fn tax_build_ignores_gas_table() {
    let g = Gens::<C>::wide();
    let (id, b, a) = settings().remove(9);
    assert_eq!(id, "T2 within bounds, fee (d)");
    let p = payment(&b, a, true, 1);
    assert!(matches!(p.header.binding, Binding::Relayed(_)));
    let (st, pr) = prove(&g, &p, 8);
    verify_tax(&g, &st, &pr).unwrap();
    let to: Vec<_> = (1..=16).map(|i| (key(20 + i).y, 1)).collect();
    let r = prove_transfer_multi(
        &g,
        &key(0),
        p.header.clone(),
        0,
        TransferMode::Hash,
        &to,
        G::<C>::zero(),
        encrypt(&key(0).y, 100, &Fr::<C>::from(5u64)).unwrap(),
        100,
        &mut rng(8),
    );
    assert!(matches!(r, Err(ZError::GasCap { .. })));
    assert_eq!(point_len::<C>(), 128);
}

/// ZTX-0014: `ρ` is `challenge(absorb(st_c, "fold.proof", proof), "fold.rho")`, a fork of the state after `c` over the whole
/// proof, recomputed here from the transcript's steps.
#[cfg(feature = "test-hooks")]
#[test]
fn tax_fold_rho() {
    use zether_prover::transcript::Transcript;
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(0);
    let (st, pr) = prove(&g, &payment(&b, a, true, 1), 9);
    let tr = verify_tax(&g, &st, &pr).unwrap();
    let mut fork = Transcript::from_state(tr.states[2]); // statement, sigma.commit, sigma.c
    fork.absorb("fold.proof", &pr);
    let rho = fork.challenge::<C>("fold.rho");
    let got = zether_prover::tax_proof::hooks::fold_rho(&g, &st, &pr).unwrap();
    assert!(got == rho);
}

/// Codex U2-3: a witness whose vectors are not the statement's legs is an error before a nonce, never a panic or a dropped
/// range proof.
#[test]
fn witness_lengths_checked() {
    use zether_prover::zether::{prove_transfer_multi_core, verify_transfer_multi};
    let g = Gens::<C>::new();
    let p = payment(&settings()[0].1, settings()[0].2, true, 1);
    let to = [(p.payee.0, 5), (p.tax.0, 6)];
    let (st, _, w) = prove_transfer_multi(
        &g,
        &key(0),
        zether_prover::zether::Header {
            binding: Binding::Direct,
            ..p.header.clone()
        },
        0,
        TransferMode::Hash,
        &to,
        p.token_auditor,
        p.acc,
        p.balance,
        &mut rng(1),
    )
    .unwrap();
    let pr = prove_transfer_multi_core(&g, &st, &w, &mut rng(2)).unwrap();
    verify_transfer_multi(&g, &st, &pr).unwrap();
    type W = zether_prover::zether::MultiTransferWitness<C>;
    let edits: [fn(&mut W); 6] = [
        |w| w.v.truncate(1),
        |w| w.gamma_v.truncate(1),
        |w| w.t.truncate(1),
        |w| w.v.push(Fr::<C>::from(1u64)),
        |w| w.gamma_v.push(Fr::<C>::from(1u64)),
        |w| w.t.push(Fr::<C>::from(1u64)),
    ];
    for (i, f) in edits.into_iter().enumerate() {
        let mut w = w.clone();
        f(&mut w);
        let r = prove_transfer_multi_core(&g, &st, &w, &mut NoRng);
        assert!(matches!(r, Err(ZError::BadStatement(_))), "edit {i}");
    }
}

/// The built statement is the payment's (review OK-1, OW-4): the header but for the builder's salt and memo hash, the block,
/// the class, `s` re-derived from the key and the salt, the memo and its hash, the record as the multi-recipient transfer
/// stores it. On an `OPTIONAL` token without the copies every auditor point is `O` although the token has a key (OA-4).
#[test]
fn tax_built_statement() {
    use zether_prover::curve::keccak256;
    let g = Gens::<C>::wide();
    let (_, b, a) = settings().remove(9);
    for auditor in [true, false] {
        let mut p = payment(&b, Amounts { fee: 3, ..a }, auditor, 1);
        p.token_auditor = key(9).y;
        p.block.pay_id = [0x71; 32];
        // the caller's envHash is never taken: the token writes keccak of the envelopes, 32 zero bytes without one
        p.block.env_hash = [0x5e; 32];
        let t = prove_tax(&g, &key(0), &p, &mut rng(10)).unwrap_or_else(|e| panic!("{e}"));
        let (st, w) = (&t.statement, &t.witness);
        verify_tax(&g, &st.encode(), &t.proof.encode()).unwrap();
        let mut h = st.header.clone();
        (h.salt, h.memo_hash) = (p.header.salt, p.header.memo_hash);
        assert_eq!(st.block.env_hash, [0; 32], "no envelope: 32 zero bytes");
        let mut block = p.block.clone();
        block.env_hash = [0; 32];
        assert_eq!(
            (&h, &st.block, st.tax_class),
            (&p.header, &block, p.tax_class)
        );
        assert_ne!(st.header.salt, [0; 16]);
        assert_eq!(
            st.header.memo_hash,
            keccak256(&w.memo),
            "memoHash over salt and sealedMemo"
        );
        assert_eq!(w.memo[..16], st.header.salt);
        let s = derive_s::<C>(&key(0).x, &st.header, &key(0).ua(), &st.header.salt);
        assert!(
            st.d_out == generator::<C>() * s,
            "s from the key and chain data"
        );
        let o = G::<C>::zero();
        let copies = st.legs.iter().flat_map(|l| [l.c_aud, l.d_aud]);
        if auditor {
            assert!(st.y_a == key(9).y && copies.into_iter().all(|p| p != o));
        } else {
            assert!(
                st.y_a == o && copies.into_iter().all(|p| p == o),
                "the auditor left out"
            );
        }
        let multi = MultiTransferStatement {
            header: st.header.clone(),
            mode: TransferMode::Hash,
            pool: false,
            y_f: st.y_f,
            y_a: st.y_a,
            acc: st.acc,
            d_out: st.d_out,
            c_deb: st.c_deb,
            legs: st.legs.clone(),
        };
        assert_eq!(st.record(), multi.bundles(), "R");
        #[cfg(feature = "hazmat")]
        {
            let x = &key(0).x;
            let (salt, aud, legs) =
                zether_prover::zether::open_memo::<C>(x, &st.header, &key(0).ua(), &w.memo)
                    .unwrap();
            assert_eq!((salt, aud), (st.header.salt, auditor));
            let got: Vec<_> = legs.iter().map(|l| (l.amount as u128, l.to_ua)).collect();
            let want = [
                (a.n, p.block.payee),
                (a.t, p.block.tax_account),
                (a.f, p.block.fee_payee),
            ];
            assert_eq!(got, want, "the memo opens to the payment");
        }
        // each commitment under its own blinding: V_0 = [N]G, or V_0 − V_1 = [N − T]G, would be public (review OA-1)
        let mut blinds = w.gamma_v.clone();
        blinds.push(w.gamma_b);
        for (i, x) in blinds.iter().enumerate() {
            assert!(!x.is_zero() && !blinds[..i].contains(x), "blinding {i}");
        }
        for (l, (v, x)) in t.proof.multi.legs.iter().zip(w.v.iter().zip(&w.gamma_v)) {
            assert!(l.v_v == g.g * v + g.h * x);
        }
        assert!(t.proof.multi.v_b == g.g * w.b_prime + g.h * w.gamma_b);
    }
}

/// A random source stuck on one output.
struct Stuck;
impl RngCore for Stuck {
    fn next_u32(&mut self) -> u32 {
        7
    }
    fn next_u64(&mut self) -> u64 {
        7
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        d.fill(7)
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        d.fill(7);
        Ok(())
    }
}
impl CryptoRng for Stuck {}

/// CTR-ZTH-0030, ZTX-0004: under a stuck random source two payments at one counter share a salt, and with it `s`, only when
/// they are the same: another amount, block word or class moves it.
#[test]
fn tax_salt_hedged() {
    let g = Gens::<C>::wide();
    let b = Block {
        tax_rate_lo: 80_000,
        tax_rate_hi: 100_000,
        tax_cap: 9,
        fee_payee: [1; 32],
        ..Block::default()
    };
    let a = Amounts {
        n: 1_000,
        t: 90,
        f: 7,
        fee: 0,
    };
    let mut p = payment(&b, a, true, 0);
    (p.balance, p.acc) = (9_999, acc_of(9_999));
    let salt = |p: &TaxPayment<C>| {
        let t = prove_tax(&g, &key(0), p, &mut Stuck).unwrap_or_else(|e| panic!("{e}"));
        t.statement.header.salt
    };
    let base = salt(&p);
    assert_eq!(salt(&p), base, "the same payment");
    type Edit = (&'static str, fn(&mut TaxPayment<C>));
    let edits: [Edit; 13] = [
        ("N", |p| p.payee.1 += 1),
        ("T", |p| p.tax.1 += 1),
        ("F", |p| p.relay_fee = p.relay_fee.map(|l| (l.0, l.1 + 1))),
        ("taxRateLo", |p| p.block.tax_rate_lo -= 1),
        ("taxFloor", |p| p.block.tax_floor += 1),
        ("taxRateHi", |p| p.block.tax_rate_hi += 1),
        ("taxCap", |p| p.block.tax_cap += 1),
        ("minAmt", |p| p.block.min_amt += 1),
        ("feeRateLo", |p| p.block.fee_rate_lo += 1),
        ("feeFloor", |p| p.block.fee_floor += 1),
        ("payId", |p| p.block.pay_id[31] = 1),
        ("taxClass", |p| p.tax_class += 1),
        ("the auditor", |p| p.auditor = false),
    ];
    for (what, f) in edits {
        let mut q = p.clone();
        f(&mut q);
        assert_ne!(salt(&q), base, "{what} is not in the salt");
    }
}

/// A random source that fails at its draw `at`.
struct FailAt(usize);
impl RngCore for FailAt {
    fn next_u32(&mut self) -> u32 {
        panic!("next_u32")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("next_u64")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("fill_bytes")
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        if self.0 == 0 {
            let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START);
            return Err(code.unwrap().into());
        }
        self.0 -= 1;
        d.fill(7);
        Ok(())
    }
}
impl CryptoRng for FailAt {}

/// Early audit CZT-5 on the taxed build: a random source that fails at the salt, at the blinds or at the proof's nonces is
/// `ZError::Rng`; with three draws served it builds.
#[test]
fn tax_rng_failure() {
    let (_, b, a) = settings().remove(0);
    let p = payment(&b, a, true, 1);
    for at in 0..3 {
        let r = prove_tax(&Gens::wide(), &key(0), &p, &mut FailAt(at));
        assert!(matches!(r, Err(ZError::Rng)), "draw {at}");
    }
    assert!(prove_tax(&Gens::wide(), &key(0), &p, &mut FailAt(3)).is_ok());
}
