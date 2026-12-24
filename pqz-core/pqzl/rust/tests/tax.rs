// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `R_TX_TAX` (spec 2026-12-22-pqz-taxed-payment §4.4, §7.4; UNAUDITED): the eight forms proved and verified; the rule's
//! known answers (`smartcontracts/vectors/tax/rule.json`) through the prover's witness check; per row L, U, M, F and 7 one
//! witness that violates that row alone, refused by the honest prover by name (PTX-0012) and, proved all the same by the
//! `test-hooks` prover that skips its checks, rejected by the verifier; a statement whose rule block changed after the proof.
use pqzl::{
    enc_seed_win, encrypt, keygen, tax_refusal, Ctx, Enc, Error, Key, TaxRefusal, TaxTerms,
    TaxWords, HEADER_BYTES, N, OP_TRANSFER_TAX, PROOF_SYSTEM_TAX_ID, PROOF_SYSTEM_TAX_SPLIT_ID,
    TAX_OP_TAG,
};
use serde_json::Value;

const FEE: u64 = 7;
const BALANCE: u64 = 1_000_000;
type Form = (bool, bool, bool);

fn forms() -> impl Iterator<Item = Form> {
    (0..8).map(|i| (i & 4 != 0, i & 2 != 0, i & 1 != 0))
}

fn digits(x: u64) -> [u8; 16] {
    core::array::from_fn(|i| (x >> (4 * i)) as u8 & 15)
}

/// the keys of the sender, the payee, the tax account, the fee payee and the auditor
struct Keys([Key; 5]);
fn keys() -> Keys {
    Keys(core::array::from_fn(|i| {
        keygen(&[0x30 + i as u8; 32]).unwrap()
    }))
}

/// T1 at 10 %, `minAmt` 500, and with a fee leg at least 1 % + 3
fn terms(fee_leg: bool) -> TaxWords {
    TaxWords {
        fee_leg,
        tax_rate_lo: 100_000,
        tax_floor: 0,
        tax_rate_hi: 100_000,
        tax_cap: 0,
        min_amt: 500,
        fee_rate_lo: if fee_leg { 10_000 } else { 0 },
        fee_floor: if fee_leg { 3 } else { 0 },
    }
}

fn block(t: &TaxWords) -> Vec<u8> {
    let mut b = vec![0u8; 384];
    b[..32].fill(0x11);
    b[32..64].fill(0x22);
    if t.fee_leg {
        b[64..96].fill(0x33);
    }
    let w = [
        t.tax_rate_lo,
        t.tax_floor,
        t.tax_rate_hi,
        t.tax_cap,
        t.min_amt,
        t.fee_rate_lo,
        t.fee_floor,
    ];
    for (i, x) in w.into_iter().enumerate() {
        b[32 * (3 + i) + 24..32 * (4 + i)].copy_from_slice(&x.to_be_bytes());
    }
    b[320..352].fill(0x44);
    b[352..].fill(0x55);
    b
}

/// the statement and witness of a payment of `[N, T, F]` from `balance`, the new balance `rest` (what is left, for an honest
/// one)
fn pay(
    k: &Keys,
    (s, f, a): Form,
    t: &TaxWords,
    am: [u64; 3],
    balance: u64,
    rest: u64,
) -> (Vec<u8>, Vec<u8>) {
    pay_fee(k, (s, f, a), t, am, FEE, balance, rest)
}

/// [`pay`] with the public fee named (< 256)
fn pay_fee(
    k: &Keys,
    (s, f, a): Form,
    t: &TaxWords,
    am: [u64; 3],
    fee: u64,
    balance: u64,
    rest: u64,
) -> (Vec<u8>, Vec<u8>) {
    let [kf, kn, kt, kr, ka] = &k.0;
    let sigma = enc_seed_win(&[&kf.pk], &[0], &[digits(balance)], &[1; 32]).unwrap();
    let dg = am.map(digits);
    let group = |legs: &[usize], own: bool, seed: u8| -> Enc {
        let (mut pks, mut win, mut msg) = (vec![], vec![], vec![]);
        for &j in legs {
            pks.push(&*[kn, kt, kr][j].pk);
            win.push(0);
            msg.push(dg[j]);
        }
        for (w, &j) in legs.iter().enumerate().take(if a { 3 } else { 0 }) {
            pks.push(&*ka.pk);
            win.push(w as u8);
            msg.push(dg[j]);
        }
        if own {
            pks.push(&*kf.pk);
            win.push(0);
            msg.push(digits(rest));
        }
        enc_seed_win(&pks, &win, &msg, &[seed; 32]).unwrap()
    };
    let mut g = vec![group(&[0, 1], !s, 2)];
    if f {
        g.push(group(&[2], false, 3));
    }
    if s {
        g.push(group(&[], true, 4));
    }
    let n = if f { 3 } else { 2 };
    let at = |j: usize| if j == 2 { (1, 0) } else { (0, j) };
    let copy = |j: usize| (at(j).0, at(j).1 + if j == 2 { 1 } else { 2 });
    let own = g.last().filter(|_| s).unwrap_or(&g[0]);
    let own_at = own.vs.len() - 1;

    let mut st = vec![0u8; HEADER_BYTES];
    st[..32].copy_from_slice(&TAX_OP_TAG);
    st[32..64].copy_from_slice(if s {
        &PROOF_SYSTEM_TAX_SPLIT_ID
    } else {
        &PROOF_SYSTEM_TAX_ID
    });
    st[256 + 31] = fee as u8;
    st[448 + 31] = a as u8;
    st.extend(block(t));
    st.extend_from_slice(&kf.pk[..]);
    for x in [kn, kt, kr].into_iter().take(n) {
        st.extend_from_slice(&x.pk[..]);
    }
    if a {
        st.extend_from_slice(&ka.pk[..]);
    }
    st.extend_from_slice(&sigma.u[..]);
    st.extend_from_slice(&sigma.vs[0]);
    g.iter().for_each(|x| st.extend_from_slice(&x.u[..]));
    (0..n).for_each(|j| st.extend_from_slice(&g[at(j).0].vs[at(j).1]));
    st.extend_from_slice(&own.vs[own_at]);
    if a {
        (0..n).for_each(|j| st.extend_from_slice(&g[copy(j).0].vs[copy(j).1]));
    }

    let mut w = Vec::new();
    let mut short = |r: &[i8], e: &[i16]| {
        w.extend(r.iter().map(|&x| x as u8));
        e.iter().for_each(|x| w.extend_from_slice(&x.to_le_bytes()));
    };
    short(&kf.s[..], &kf.e[..]);
    g.iter().for_each(|x| short(&x.r[..], &x.e1[..]));
    (0..n).for_each(|j| short(&[], &g[at(j).0].e2[at(j).1]));
    short(&[], &own.e2[own_at]);
    if a {
        (0..n).for_each(|j| short(&[], &g[copy(j).0].e2[copy(j).1]));
    }
    (0..n).for_each(|j| w.extend_from_slice(&dg[j]));
    w.extend_from_slice(&digits(rest));
    assert_eq!(
        w.len(),
        3 * N * (1 + g.len()) + 32 * (n + 1 + if a { n } else { 0 }) + 16 * (n + 1)
    );
    (st, w)
}

/// the honest amounts: N = 1,000, T = 100, F = 13 (its floor)
fn honest(k: &Keys, form: Form) -> (Vec<u8>, Vec<u8>) {
    let f = if form.1 { 13 } else { 0 };
    pay(
        k,
        form,
        &terms(form.1),
        [1000, 100, f],
        BALANCE,
        BALANCE - 1100 - f - FEE,
    )
}

/// the Rust prove; with `c-oracle` the C core gives the same proof, or refuses what Rust refuses (C has one input error)
fn prove(ctx: &mut Ctx, st: &[u8], w: &[u8]) -> Result<Vec<u8>, Error> {
    let p = ctx.prove(OP_TRANSFER_TAX, st, w, &[9; 32]);
    #[cfg(feature = "c-oracle")]
    {
        let c = pqzl::c_oracle::c_prove(OP_TRANSFER_TAX, st, w, &[9; 32]);
        let want = p.clone().map_err(|e| match e {
            Error::Tax(_) => Error::Input,
            e => e,
        });
        assert!(c == want, "C prove != Rust prove");
    }
    p
}

/// the generic and the specialised verifier's verdict, required equal, errors kept
fn verify_op(ctx: &mut Ctx, op: u8, st: &[u8], pf: &[u8]) -> Result<bool, Error> {
    let g = ctx.try_verify(op, st, pf);
    #[cfg(feature = "sv")]
    assert_eq!(ctx.try_verify_fast(op, st, pf), g, "verify_fast != verify");
    #[cfg(feature = "c-oracle")]
    assert_eq!(
        [
            Ok(pqzl::c_oracle::c_verify(op, st, pf)),
            Ok(pqzl::c_oracle::c_verify_fast(op, st, pf))
        ],
        [g, g],
        "C's verifiers != verify"
    );
    record(op, st, pf, g);
    g
}

/// With `PQZL_TAX_ROWS=<file>`: every verdict of this binary's tests appended as `u8(verdict) ‖ u8(op) ‖ be4(len stmt) ‖ be4(len
/// proof) ‖ stmt ‖ proof`, which test/run_wasm_rows.mjs replays through both wasm32 modules' verifiers.
fn record(op: u8, st: &[u8], pf: &[u8], g: Result<bool, Error>) {
    use std::io::Write;
    static FILE: std::sync::OnceLock<Option<std::sync::Mutex<std::fs::File>>> =
        std::sync::OnceLock::new();
    let f = FILE.get_or_init(|| {
        let p = std::env::var_os("PQZL_TAX_ROWS")?;
        Some(std::fs::File::create(p).expect("PQZL_TAX_ROWS").into())
    });
    if let (Some(f), Ok(v)) = (f, g) {
        let mut b = vec![v as u8, op];
        b.extend_from_slice(&(st.len() as u32).to_be_bytes());
        b.extend_from_slice(&(pf.len() as u32).to_be_bytes());
        b.extend_from_slice(st);
        b.extend_from_slice(pf);
        let mut f = f.lock().unwrap_or_else(|e| e.into_inner());
        f.write_all(&b).expect("PQZL_TAX_ROWS");
    }
}

fn verify(ctx: &mut Ctx, st: &[u8], pf: &[u8]) -> Result<bool, Error> {
    verify_op(ctx, OP_TRANSFER_TAX, st, pf)
}

#[test]
fn tax_every_form_proves_and_verifies() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let mut lens = std::collections::BTreeSet::new();
    for form in forms() {
        let (st, w) = honest(&k, form);
        assert!(lens.insert(st.len()), "{form:?}: a length of its own");
        let pf = prove(&mut ctx, &st, &w).expect("an honest payment");
        assert_eq!(verify(&mut ctx, &st, &pf), Ok(true), "{form:?}");
        eprintln!(
            "R_TX_TAX {form:?} ({}): statement {} B, proof {} B",
            pqzl::SET,
            st.len(),
            pf.len()
        );
        // a witness one byte longer or shorter: refused before it is read
        for bad in [&w[..w.len() - 1], &[&w[..], &[0]].concat()] {
            assert_eq!(prove(&mut ctx, &st, bad), Err(Error::Input), "{form:?}");
        }
        // the same proof under another op, and one byte of it changed
        assert_eq!(
            verify_op(&mut ctx, pqzl::OP_TRANSFER_MULTI, &st, &pf),
            Ok(false)
        );
        let mut bad = pf.clone();
        bad[pf.len() / 2] ^= 1;
        assert_eq!(verify(&mut ctx, &st, &bad), Ok(false), "{form:?}");
    }
}

/// the rounding is floor (PTX-0002): 10 % of 1,005 is 100, and 1 % is 10
#[test]
fn tax_floor_rounding_proves() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let form = (false, true, false);
    let (st, w) = pay(
        &k,
        form,
        &terms(true),
        [1005, 100, 13],
        BALANCE,
        BALANCE - 1118 - FEE,
    );
    let pf = prove(&mut ctx, &st, &w).expect("floor(100.5) = 100");
    assert_eq!(verify(&mut ctx, &st, &pf), Ok(true));
    // the largest remainder: 333,333 x 3 = 999,999, floored to a tax of 0
    let t = TaxWords {
        tax_rate_lo: 333_333,
        tax_rate_hi: 333_333,
        min_amt: 0,
        ..terms(false)
    };
    let form = (false, false, false);
    let (st, w) = pay(&k, form, &t, [3, 0, 0], BALANCE, BALANCE - 3 - FEE);
    let pf = prove(&mut ctx, &st, &w).expect("floor(0.999999) = 0");
    assert_eq!(verify(&mut ctx, &st, &pf), Ok(true));
}

fn rule() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../smartcontracts/vectors/tax/rule.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).expect("rule.json")).unwrap()
}

fn num(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

fn terms_of(w: &Value) -> TaxWords {
    let x = |k: &str| num(&w[k]) as u64;
    TaxWords {
        fee_leg: w["feePayee"].as_str().unwrap()[2..]
            .bytes()
            .any(|b| b != b'0'),
        tax_rate_lo: x("taxRateLo"),
        tax_floor: x("taxFloor"),
        tax_rate_hi: x("taxRateHi"),
        tax_cap: x("taxCap"),
        min_amt: x("minAmt"),
        fee_rate_lo: x("feeRateLo"),
        fee_floor: x("feeFloor"),
    }
}

/// PTX-0013: every row, and every width row, of rule.json through the prover's check; the layout row's block read back; the
/// balance named after (R)
#[test]
fn tax_rule_json() {
    let j = rule();
    let answer = |r: &Value, b: Option<u128>| {
        let am = ["N", "T", "F", "fee"].map(|k| num(&r[k]));
        let t = TaxTerms::new(terms_of(&r["words"])).expect("words in range");
        tax_refusal(&t, &am, b.as_ref())
            .expect("a well-formed row")
            .map_or("accept", TaxRefusal::name)
    };
    let mut n = 0;
    for r in j["rows"]
        .as_array()
        .unwrap()
        .iter()
        .chain(j["width"].as_array().unwrap())
    {
        assert_eq!(answer(r, None), r["answer"], "{}", r["id"]);
        n += 1;
    }
    assert!(n >= 40, "{n} rows");
    let l = &j["layout"];
    let hex = l["block"].as_str().unwrap()[2..].as_bytes().chunks(2);
    let b: Vec<u8> = hex
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(TaxTerms::read(&b).map(|t| *t), Some(terms_of(&l["words"])));
    let find = |a: &str| {
        j["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["answer"] == a)
            .unwrap()
    };
    let ok = find("accept");
    let total = num(&ok["N"]) + num(&ok["T"]) + num(&ok["F"]) + num(&ok["fee"]);
    assert_eq!(answer(ok, Some(total)), "accept");
    assert_eq!(answer(ok, Some(total - 1)), "BALANCE_BELOW_TOTAL");
    assert_eq!(answer(find("AMOUNT_RANGE"), Some(0)), "AMOUNT_RANGE");
    // a malformed payment is an error, never an answer (Codex T3-2; clientkeys' taxRefusal throws)
    let am = ["N", "T", "F", "fee"].map(|k| num(&ok[k]));
    let w = terms_of(&ok["words"]);
    let t = TaxTerms::new(w).unwrap();
    assert!(!t.fee_leg && am[2] == 0);
    assert_eq!(tax_refusal(&t, &am, None), Ok(None), "the control");
    let f1 = [am[0], am[1], 1, am[3]];
    let got = tax_refusal(&t, &f1, Some(&u128::MAX));
    assert_eq!(got, Err(Error::Input), "F = 1 without a fee payee");
    for (what, w) in [
        ("feeFloor", TaxWords { fee_floor: 1, ..w }),
        (
            "feeRateLo",
            TaxWords {
                fee_rate_lo: 1,
                ..w
            },
        ),
    ] {
        assert_eq!(TaxTerms::new(w), None, "{what} without a fee payee");
    }
}

/// Codex T4-1: no terms with a rate above 10^6, whose rule would leave 128 bits: `N = taxRateLo = 2^64 - 1` with this floor makes
/// the right side of (L) 2^128 + 896,769, a panic with overflow checks and an acceptance of T = 0 without them. The largest
/// terms there are answer at the largest amounts.
#[test]
fn tax_terms_only_in_range() {
    let max = TaxWords {
        fee_leg: true,
        tax_rate_lo: 1_000_000,
        tax_floor: u64::MAX,
        tax_rate_hi: 1_000_000,
        tax_cap: u64::MAX,
        min_amt: u64::MAX,
        fee_rate_lo: 1_000_000,
        fee_floor: u64::MAX,
    };
    let t = TaxTerms::new(max).expect("the largest terms");
    let n = u64::MAX as u128;
    let below = Ok(Some(TaxRefusal::TaxBelowFloor));
    assert_eq!(tax_refusal(&t, &[n, 0, 0, 0], None), below);
    let bad = TaxWords {
        tax_rate_lo: u64::MAX,
        tax_floor: 36_893_488_147_420,
        ..Default::default()
    };
    assert_eq!(TaxTerms::new(bad), None);
    for (what, w) in [
        (
            "taxRateLo",
            TaxWords {
                tax_rate_lo: 1_000_001,
                ..max
            },
        ),
        (
            "taxRateHi",
            TaxWords {
                tax_rate_hi: 1_000_001,
                ..max
            },
        ),
        (
            "feeRateLo",
            TaxWords {
                fee_rate_lo: 1_000_001,
                ..max
            },
        ),
    ] {
        assert_eq!(TaxTerms::new(w), None, "{what}");
    }
}

/// a statement whose rule block changed after the proof, one word at a time, each still decodable: rejected
#[test]
fn tax_block_word_changed_rejected() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let (st, w) = honest(&k, (false, true, true));
    let pf = prove(&mut ctx, &st, &w).unwrap();
    assert_eq!(verify(&mut ctx, &st, &pf), Ok(true), "the control");
    for i in 0..12 {
        let mut x = st.clone();
        x[HEADER_BYTES + 32 * i + 31] ^= 1;
        assert!(TaxTerms::read(&x[HEADER_BYTES..HEADER_BYTES + 384]).is_some());
        assert_eq!(verify(&mut ctx, &x, &pf), Ok(false), "word {i}");
    }
    // every header word is bound, those the relation does not read among them (19: memoHash)
    for i in 0..20 {
        let mut x = st.clone();
        x[32 * i + 31] ^= 1;
        assert_eq!(verify(&mut ctx, &x, &pf), Ok(false), "header word {i}");
    }
    // the parser: a word above its range, and a fee payee that is not the form's, refuse the prover too
    for (i, b) in [(3, 0x10u8), (5, 0x10), (8, 0x10)] {
        let mut x = st.clone();
        x[HEADER_BYTES + 32 * i + 28] = b; // above 10^6
        assert_eq!(prove(&mut ctx, &x, &w), Err(Error::Input), "word {i}");
    }
    let mut x = st.clone();
    x[HEADER_BYTES + 64..HEADER_BYTES + 96].fill(0);
    x[HEADER_BYTES + 8 * 32..HEADER_BYTES + 10 * 32].fill(0);
    assert_eq!(
        prove(&mut ctx, &x, &w),
        Err(Error::Input),
        "no fee payee on a form with the leg"
    );
}

/// one violated row: (what, terms, [N, T, F], balance less the total, the name)
type Row = (&'static str, TaxWords, [u64; 3], i64, TaxRefusal);

fn violations() -> Vec<Row> {
    let t = terms(true);
    let rest = 900_000;
    vec![
        ("L", t, [1000, 99, 13], rest, TaxRefusal::TaxBelowFloor),
        ("U", t, [1000, 101, 13], rest, TaxRefusal::TaxAboveCap),
        ("M", t, [499, 49, 13], rest, TaxRefusal::NetBelowMin),
        ("F", t, [1000, 100, 12], rest, TaxRefusal::FeeBelowFloor),
        ("7", t, [1000, 100, 13], -1, TaxRefusal::BalanceBelowTotal),
    ]
}

/// §4.4: the honest prover refuses each by its name
#[test]
fn tax_violated_row_refused_by_name() {
    let (k, mut ctx) = (keys(), Ctx::new());
    for form in [(false, true, false), (true, true, true)] {
        for (row, t, am, rest, name) in violations() {
            let total = am.iter().sum::<u64>() + FEE;
            let (st, w) = pay(
                &k,
                form,
                &t,
                am,
                total.wrapping_add_signed(rest),
                rest.max(0) as u64,
            );
            assert_eq!(
                prove(&mut ctx, &st, &w),
                Err(Error::Tax(name)),
                "row {row} {form:?}"
            );
        }
    }
    // malformed, no refusal: a leg digit of 16
    let (st, mut w) = honest(&k, (false, false, false));
    let d_n = w.len() - 48;
    w[d_n + 1] += 16;
    assert_eq!(prove(&mut ctx, &st, &w), Err(Error::Input));
}

/// §4.4, §7.4: the same witnesses through the prover that skips its checks (mode 5): the verifier rejects each. In the rows L,
/// U, F and M the slack digits and carries satisfy every position but the last, so what rejects them is the end carry fixed
/// to 0. The control: mode 5 on an honest payment is accepted.
#[cfg(feature = "test-hooks")]
#[test]
fn tax_violated_row_rejected_by_the_verifier() {
    let (k, mut ctx) = (keys(), Ctx::new());
    for form in [(false, true, false), (true, true, true)] {
        let (st, w) = honest(&k, form);
        assert_eq!(
            hooked(&mut ctx, 5, &st, &w),
            Ok(true),
            "the control {form:?}"
        );
        for (row, t, am, rest, _) in violations() {
            let total = am.iter().sum::<u64>() + FEE;
            let (st, w) = pay(
                &k,
                form,
                &t,
                am,
                total.wrapping_add_signed(rest),
                rest.max(0) as u64,
            );
            assert_eq!(
                hooked(&mut ctx, 5, &st, &w),
                Ok(false),
                "row {row} {form:?}"
            );
        }
    }
}

/// a prove (Rust) with the test hook's `mode`, then every verifier
#[cfg(feature = "test-hooks")]
fn hooked(ctx: &mut Ctx, mode: u32, st: &[u8], w: &[u8]) -> Result<bool, Error> {
    pqzl::set_cheat(mode);
    let p = ctx.prove(OP_TRANSFER_TAX, st, w, &[9; 32]);
    pqzl::set_cheat(0);
    verify(ctx, st, &p.expect("the hook prover proves it"))
}

/// a rate beside a floor and a finite cap, several digits each: `10 % + 70,005 <= T <= 10 % + 90,020`. T at both bounds
/// proves; one unit past each is refused by name and, through the prover that skips its checks, rejected by the verifiers
#[cfg(feature = "test-hooks")]
#[test]
fn tax_floor_and_cap_rows() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let t = TaxWords {
        tax_floor: 70_005,
        tax_cap: 90_020,
        ..terms(false)
    };
    let form = (false, false, false);
    for (tax, want) in [
        (70_105, None),
        (90_120, None),
        (70_104, Some(TaxRefusal::TaxBelowFloor)),
        (90_121, Some(TaxRefusal::TaxAboveCap)),
    ] {
        let rest = BALANCE - 1000 - tax - FEE;
        let (st, w) = pay(&k, form, &t, [1000, tax, 0], BALANCE, rest);
        assert_eq!(
            prove(&mut ctx, &st, &w).err(),
            want.map(Error::Tax),
            "T = {tax}"
        );
        assert_eq!(
            hooked(&mut ctx, 5, &st, &w),
            Ok(want.is_none()),
            "T = {tax}, no checks"
        );
    }
}

/// (R) in the relation is row 7's end carry: the top T1 payment with a public fee of 1 is a sum of exactly 2^64 from a balance
/// of 0 with 0 left; every position but the last holds, the last carry is −1. The control: fee 0 from 2^64 − 1
#[cfg(feature = "test-hooks")]
#[test]
fn tax_sum_of_2_64_rejected() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let am = [16_769_767_339_735_956_014, 1_676_976_733_973_595_601, 0];
    assert_eq!(am[0] as u128 + am[1] as u128, u64::MAX as u128);
    let form = (false, false, false);
    let (st, w) = pay_fee(&k, form, &terms(false), am, 0, u64::MAX, 0);
    prove(&mut ctx, &st, &w).expect("the control, no hook");
    assert_eq!(hooked(&mut ctx, 5, &st, &w), Ok(true), "the control");
    let (st, w) = pay_fee(&k, form, &terms(false), am, 1, 0, 0);
    let refused = Err(Error::Tax(TaxRefusal::AmountRange));
    assert_eq!(prove(&mut ctx, &st, &w), refused);
    assert_eq!(hooked(&mut ctx, 5, &st, &w), Ok(false), "the sum is 2^64");
}

/// every rule at its last unit, one term at a time: a rate of 1 ppm at N = 999,999 (every floor 0, every slack 0; a tax of 1
/// is one above the cap), and the two hidden-fee modes of PTX-0004 at N = minAmt: a fixed floor alone, a percentage alone
#[cfg(feature = "test-hooks")]
#[test]
fn tax_last_unit_of_each_term() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let form = (false, true, false);
    let ppm = TaxWords {
        tax_rate_lo: 1,
        tax_rate_hi: 1,
        min_amt: 0,
        fee_rate_lo: 1,
        fee_floor: 0,
        ..terms(true)
    };
    let fixed = TaxWords {
        fee_rate_lo: 0,
        fee_floor: 7,
        ..terms(true)
    };
    let percent = TaxWords {
        fee_rate_lo: 10_000,
        fee_floor: 0,
        ..terms(true)
    };
    let f = Some(TaxRefusal::FeeBelowFloor);
    for (what, t, am, want) in [
        ("1 ppm of 999,999 is 0", ppm, [999_999, 0, 0], None),
        (
            "1 ppm of 999,999, T = 1",
            ppm,
            [999_999, 1, 0],
            Some(TaxRefusal::TaxAboveCap),
        ),
        ("a fixed floor, F = 7", fixed, [500, 50, 7], None),
        ("a fixed floor, F = 6", fixed, [500, 50, 6], f),
        ("1 %, F = 5", percent, [500, 50, 5], None),
        ("1 %, F = 4", percent, [500, 50, 4], f),
    ] {
        let balance = 2_000_000;
        let (st, w) = pay(
            &k,
            form,
            &t,
            am,
            balance,
            balance - am.iter().sum::<u64>() - FEE,
        );
        assert_eq!(
            prove(&mut ctx, &st, &w).err(),
            want.map(Error::Tax),
            "{what}"
        );
        assert_eq!(
            hooked(&mut ctx, 5, &st, &w),
            Ok(want.is_none()),
            "{what}, no checks"
        );
    }
}

/// a digit above index 15 is the constant 0 (§7.4). T2 without a cap: T = 96 is below the floor of 100, T + 2^64 meets both L
/// and U; mode 15 gives the slacks and carries of T + 2^64, every end carry 0. The digits a widened row would read as index
/// 16 are the next block's first: T's own first digit for N (0 here), and the new balance's for T: 1 in the last case, so
/// a row that took it as a digit would accept
#[cfg(feature = "test-hooks")]
#[test]
fn tax_high_digit_rejected() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let t = TaxWords {
        tax_rate_hi: 1_000_000,
        tax_cap: u64::MAX,
        ..terms(false)
    };
    let mut run = |mode, tax: u64, rest: u64| {
        let (st, w) = pay(
            &k,
            (false, false, false),
            &t,
            [1000, tax, 0],
            rest + 1000 + tax + FEE,
            rest,
        );
        hooked(&mut ctx, mode, &st, &w)
    };
    assert_eq!(900_000 % 16, 0);
    assert_eq!(run(5, 112, 900_000), Ok(true), "the control");
    assert_eq!(run(5, 96, 900_000), Ok(false), "row L");
    assert_eq!(run(15, 96, 900_001), Ok(false), "a digit above index 15");
}

/// each slack digit is four bits: the witness that only a fifth bit on digit 0 (the next digit's first, what a range one bit
/// wider in the rows' layout reads) would make true is rejected, row L's and row M's, beside the honest one. rate 1 ppm of
/// N = 999,967 and T = 0 leave row L a slack of 32, and minAmt = N - 32 leaves row M the same; row U's digit 1 is even
#[cfg(feature = "test-hooks")]
#[test]
fn tax_slack_digit_of_five_bits_rejected() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let t = TaxWords {
        tax_rate_lo: 1,
        tax_rate_hi: 17,
        min_amt: 999_935,
        ..terms(false)
    };
    let am = [999_967, 0, 0];
    let (st, w) = pay(&k, (false, false, false), &t, am, 2_000_000, 1_000_026);
    assert_eq!(hooked(&mut ctx, 5, &st, &w), Ok(true), "the control");
    for (mode, row) in [(16, "row L"), (17, "row M")] {
        assert_eq!(
            hooked(&mut ctx, mode, &st, &w),
            Ok(false),
            "{row}, a digit of five bits"
        );
    }
}

/// rows 1 to 5 with the taxed groups, one false object each: the proof of the honest statement is rejected against it, and so
/// is a fresh proof of the false statement by the prover that skips its checks, which proves the honest one
#[cfg(feature = "test-hooks")]
#[test]
fn tax_ciphertext_rows() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let form = (true, true, true);
    let (st, w) = honest(&k, form);
    let pf = prove(&mut ctx, &st, &w).unwrap();
    assert_eq!(hooked(&mut ctx, 5, &st, &w), Ok(true), "the control");
    let pk = pqzl::POLYVEC_BYTES;
    let u = HEADER_BYTES + 384 + 6 * pk + 128; // u_pay, u_fee, u_f, then the v's: v_N, v_T, v_F, v_f, three copies
    let other = encrypt(&[&k.0[0].pk], &[[1; 16]], &[1; N], &[1; N], &[[1; 16]]).unwrap();
    let mut at: Vec<(String, usize, &[u8])> = (0..3)
        .map(|g| (format!("u of group {g}"), u + g * pk, &other.u[..]))
        .collect();
    at.extend((0..7).map(|j| {
        (
            format!("v number {j}"),
            u + 3 * pk + 128 * j,
            &other.vs[0][..],
        )
    }));
    for (what, off, b) in at {
        let mut x = st.clone();
        x[off..off + b.len()].copy_from_slice(b);
        assert_eq!(verify(&mut ctx, &x, &pf), Ok(false), "{what}");
        assert_eq!(
            hooked(&mut ctx, 5, &x, &w),
            Ok(false),
            "{what}, a fresh proof"
        );
    }
}
