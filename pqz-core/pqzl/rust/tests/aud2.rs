// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payments with the second auditor C, ops 18 and 19 (spec 2026-12-27-second-auditor, SAU-0020 to SAU-0025; UNAUDITED):
//! every form of the set proved and verified; the id word picks the form and an unknown one is refused; C's copy of another
//! amount, at another window, under another key or of another leg has no accepting proof (SAU-0080 row 3), through the honest
//! prover's refusal and through the `test-hooks` prover that skips its checks; the taxed rule's rows on the new forms. With
//! `c-oracle` each prove and verdict is the C core's too.
use pqzl::{
    enc_seed_win, keygen, Aud2Form, Ctx, Enc, Error, Key, TaxRefusal, TaxWords, AUD2_FORMS,
    HEADER_BYTES, MAX_PROOF_AUD2, N, OP_TRANSFER_AUD2, OP_TRANSFER_MULTI, OP_TRANSFER_TAX,
    OP_TRANSFER_TAX_AUD2, POLYVEC_BYTES as PV, PROOF_SYSTEM_AUD2_ID, PROOF_SYSTEM_AUD2_SPLIT_ID,
    PROOF_SYSTEM_ID, PROOF_SYSTEM_TAX_ID, V_BYTES,
};

const FEE: u64 = 7;
const BALANCE: u64 = 1_000_000;
/// the precompile's input: `u8(op) ‖ be4(len) ‖ statement ‖ proof`
const MAX_INPUT: usize = 524_288;

fn digits(x: u64) -> [u8; 16] {
    core::array::from_fn(|i| (x >> (4 * i)) as u8 & 15)
}

fn taxed(f: &Aud2Form) -> bool {
    f.op == OP_TRANSFER_TAX_AUD2
}

fn form(name: &str) -> &'static Aud2Form {
    AUD2_FORMS.iter().find(|f| f.name == name).unwrap()
}

/// the sender, eight payees (a taxed form: the payee, the tax account, the fee payee), the state's auditor, C, and a key no statement names
fn keys() -> Vec<Key> {
    (0..12u8)
        .map(|i| keygen(&[0x50 + i; 32]).unwrap())
        .collect()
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

/// what the block after the header holds: op 18's payId, or op 19's rule block
fn block(f: &Aud2Form) -> Vec<u8> {
    if !taxed(f) {
        return vec![0x66; 32];
    }
    let t = terms(f.fee);
    let mut b = [[0x11u8; 32], [0x22; 32], [0x33 * f.fee as u8; 32]].concat();
    for x in [
        t.tax_rate_lo,
        t.tax_floor,
        t.tax_rate_hi,
        t.tax_cap,
        t.min_amt,
        t.fee_rate_lo,
        t.fee_floor,
    ] {
        b.extend_from_slice(&[0; 24]);
        b.extend_from_slice(&x.to_be_bytes());
    }
    b.extend_from_slice(&[0x44; 32]);
    b.extend_from_slice(&[0x55; 32]);
    b
}

/// C's copy j as a test wants it: (window, key index, digits)
type Copy = (u8, usize, [u8; 16]);
fn honest_copies(f: &Aud2Form, am: &[u64]) -> Vec<Copy> {
    (0..f.copies)
        .map(|j| (f.place[j].1 as u8, 10, digits(am[j])))
        .collect()
}

/// the statement and witness of the form's payment of `am` from `balance`, `rest` left, with C's copies as given; each group one
/// encryption: its legs, the state's copies, v_f, C's copies last
fn pay(
    k: &[Key],
    f: &Aud2Form,
    am: &[u64],
    balance: u64,
    rest: u64,
    c: &[Copy],
) -> (Vec<u8>, Vec<u8>) {
    let m = f.place.len();
    let own = if f.aud { m } else { 0 };
    let sigma = enc_seed_win(&[&k[0].pk], &[0], &[digits(balance)], &[1; 32]).unwrap();
    // every v in the statement's order: its group, window, key and digits
    let mut v: Vec<(usize, u8, usize, [u8; 16])> = Vec::new();
    v.extend((0..m).map(|j| (f.place[j].0, 0, 1 + j, digits(am[j]))));
    v.push((f.own, 0, 0, digits(rest)));
    v.extend((0..own).map(|j| (f.place[j].0, f.place[j].1 as u8, 9, digits(am[j]))));
    v.extend(
        c.iter()
            .enumerate()
            .map(|(j, x)| (f.place[j].0, x.0, x.1, x.2)),
    );
    let groups: Vec<Enc> = (0..f.groups)
        .map(|g| {
            let is: Vec<usize> = (0..v.len()).filter(|&i| v[i].0 == g).collect();
            let pks: Vec<_> = is.iter().map(|&i| &*k[v[i].2].pk).collect();
            let win: Vec<u8> = is.iter().map(|&i| v[i].1).collect();
            let msg: Vec<_> = is.iter().map(|&i| v[i].3).collect();
            enc_seed_win(&pks, &win, &msg, &[2 + g as u8; 32]).unwrap()
        })
        .collect();
    let nth = |i: usize| (v[i].0, (0..i).filter(|&x| v[x].0 == v[i].0).count());

    let mut st = vec![0u8; HEADER_BYTES];
    st[32..64].copy_from_slice(if f.split {
        &PROOF_SYSTEM_AUD2_SPLIT_ID
    } else {
        &PROOF_SYSTEM_AUD2_ID
    });
    st[256 + 31] = FEE as u8;
    if !taxed(f) && !f.split {
        st[320 + 31] = m as u8;
    }
    st[448 + 31] = f.aud as u8;
    st.extend(block(f));
    st.extend_from_slice(&k[0].pk[..]);
    let aud = f.aud.then_some(9);
    for i in (1..=m).chain(aud).chain([10]) {
        st.extend_from_slice(&k[i].pk[..]);
    }
    st.extend_from_slice(&sigma.u[..]);
    st.extend_from_slice(&sigma.vs[0]);
    let after = f.split && !taxed(f);
    for g in &groups[..f.groups - after as usize] {
        st.extend_from_slice(&g.u[..]);
    }
    for i in 0..v.len() {
        let (g, n) = nth(i);
        st.extend_from_slice(&groups[g].vs[n]);
    }
    if after {
        st.extend_from_slice(&groups[f.own].u[..]);
    }
    assert_eq!(st.len(), f.stmt, "{}", f.name);

    let mut w = Vec::new();
    let mut short = |r: &[i8], e: &[i16]| {
        w.extend(r.iter().map(|&x| x as u8));
        e.iter().for_each(|x| w.extend_from_slice(&x.to_le_bytes()));
    };
    short(&k[0].s[..], &k[0].e[..]);
    groups.iter().for_each(|x| short(&x.r[..], &x.e1[..]));
    for i in 0..v.len() {
        let (g, n) = nth(i);
        short(&[], &groups[g].e2[n]);
    }
    am.iter().for_each(|&x| w.extend_from_slice(&digits(x)));
    w.extend_from_slice(&digits(rest));
    assert_eq!(
        w.len(),
        3 * N * (1 + f.groups) + 32 * v.len() + 16 * (m + 1)
    );
    (st, w)
}

/// the form's amounts: a net of 1,000, a tax of 100, a fee of 13; op 18: every leg another amount
fn amounts(f: &Aud2Form) -> Vec<u64> {
    let am = if taxed(f) {
        [1000, 100, 13, 0, 0, 0, 0, 0]
    } else {
        [123_456, 78, 9_012, 0, 345, 6, 7_890, 12]
    };
    am[..f.place.len()].to_vec()
}

fn honest(k: &[Key], f: &Aud2Form) -> (Vec<u8>, Vec<u8>) {
    let am = amounts(f);
    let rest = BALANCE - FEE - am.iter().sum::<u64>();
    pay(k, f, &am, BALANCE, rest, &honest_copies(f, &am))
}

/// the Rust prove; with `c-oracle` the C core gives the same proof, or refuses what Rust refuses (C has one input error), or
/// has no room for the relation and says so
fn prove(ctx: &mut Ctx, op: u8, st: &[u8], w: &[u8]) -> Result<Vec<u8>, Error> {
    let p = ctx.prove(op, st, w, &[9; 32]);
    #[cfg(feature = "c-oracle")]
    {
        let c = pqzl::c_oracle::c_prove(op, st, w, &[9; 32]);
        let want = if pqzl::c_oracle::c_fits(op, st) {
            p.clone().map_err(|e| match e {
                Error::Tax(_) => Error::Input,
                e => e,
            })
        } else {
            eprintln!("op {op}, {} B: the C prover was not run", st.len());
            Err(Error::Memory)
        };
        assert!(c == want, "C prove != Rust prove");
    }
    p
}

/// every verifier's verdict, required equal, errors kept
fn verify(ctx: &mut Ctx, op: u8, st: &[u8], pf: &[u8]) -> Result<bool, Error> {
    let g = ctx.try_verify(op, st, pf);
    #[cfg(feature = "sv")]
    assert_eq!(ctx.try_verify_fast(op, st, pf), g, "verify_fast != verify");
    #[cfg(feature = "c-oracle")]
    {
        use pqzl::c_oracle as c;
        assert_eq!(Ok(c::c_verify_fast(op, st, pf)), g, "C's verify_fast");
        if c::c_fits(op, st) {
            assert_eq!(Ok(c::c_verify(op, st, pf)), g, "C's verify");
        }
    }
    g
}

/// [`verify`], the verdict recorded for the wasm32 modules: with `PQZL_AUD2_ROWS=<file>` appended as tests/tax.rs's `record`
/// writes it, for test/run_wasm_rows.mjs
fn verify_row(ctx: &mut Ctx, op: u8, st: &[u8], pf: &[u8]) -> Result<bool, Error> {
    use std::io::Write;
    static FILE: std::sync::OnceLock<Option<std::sync::Mutex<std::fs::File>>> =
        std::sync::OnceLock::new();
    let g = verify(ctx, op, st, pf);
    let f = FILE.get_or_init(|| {
        let p = std::env::var_os("PQZL_AUD2_ROWS")?;
        Some(std::fs::File::create(p).expect("PQZL_AUD2_ROWS").into())
    });
    if let (Some(f), Ok(v)) = (f, g) {
        let mut b = vec![v as u8, op];
        b.extend_from_slice(&(st.len() as u32).to_be_bytes());
        b.extend_from_slice(&(pf.len() as u32).to_be_bytes());
        b.extend_from_slice(st);
        b.extend_from_slice(pf);
        let mut f = f.lock().unwrap_or_else(|e| e.into_inner());
        f.write_all(&b).expect("PQZL_AUD2_ROWS");
    }
    g
}

/// a prove (Rust) that skips its checks, then every verifier
#[cfg(feature = "test-hooks")]
fn hooked(ctx: &mut Ctx, op: u8, st: &[u8], w: &[u8]) -> Result<bool, Error> {
    pqzl::set_cheat(5);
    let p = ctx.prove(op, st, w, &[9; 32]);
    pqzl::set_cheat(0);
    verify_row(ctx, op, st, &p.expect("the hook prover proves it"))
}

/// SAU-0021, SAU-0025: every form the set generates, with its measured bytes against the two limits
#[test]
fn aud2_every_form_proves_and_verifies() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let mut max = 0;
    for f in AUD2_FORMS {
        #[cfg(feature = "c-oracle")]
        pqzl::c_oracle::c_arena(pqzl::c_oracle::ARENA); // a new core: the peak below is this form's alone
        let (st, w) = honest(&k, f);
        let pf = prove(&mut ctx, f.op, &st, &w).expect(f.name);
        assert_eq!(verify_row(&mut ctx, f.op, &st, &pf), Ok(true), "{}", f.name);
        eprintln!(
            "{} ({}): statement {} B, proof {} B",
            f.name,
            pqzl::SET,
            st.len(),
            pf.len()
        );
        max = max.max(pf.len());
        #[cfg(feature = "c-oracle")]
        eprintln!(
            "{}: C arena peak {} B, computed {} B",
            f.name,
            pqzl::c_oracle::c_arena_peak(),
            pqzl::c_oracle::c_prove_arena(f.op, &st)
        );
        assert!(pf.len() <= MAX_PROOF_AUD2, "{}", f.name);
        assert!(
            5 + st.len() + MAX_PROOF_AUD2 <= MAX_INPUT,
            "{}: the input at the limit",
            f.name
        );
        // a witness one byte longer or shorter: refused before it is read
        for bad in [&w[..w.len() - 1], &[&w[..], &[0]].concat()] {
            assert_eq!(prove(&mut ctx, f.op, &st, bad), Err(Error::Input));
        }
        // the same proof under every other op of a payment, and one byte of it changed
        for op in [
            1,
            OP_TRANSFER_MULTI,
            OP_TRANSFER_TAX,
            OP_TRANSFER_AUD2,
            OP_TRANSFER_TAX_AUD2,
        ] {
            if op != f.op {
                assert_eq!(verify(&mut ctx, op, &st, &pf), Ok(false), "{}", f.name);
            }
        }
        let mut bad = pf.clone();
        bad[pf.len() / 2] ^= 1;
        assert_eq!(verify_row(&mut ctx, f.op, &st, &bad), Ok(false));
    }
    eprintln!("the longest proof ({}): {max} B", pqzl::SET);
}

/// the id word picks the form, and an id that is not of the op's two is refused whatever the length (Fable, SAU-0025). At
/// n2048-kmax1024 aud2t001 and aud2t101 have one statement length, so under the other id each statement parses as the other
/// form: its proof is refused there
#[test]
fn aud2_id_picks_the_form() {
    let (k, mut ctx) = (keys(), Ctx::new());
    let (a, b) = (form("aud2t001"), form("aud2t101"));
    if pqzl::SET == "n2048-kmax1024" {
        assert_eq!((a.stmt, b.stmt), (132_992, 132_992), "the premise");
        assert_ne!(a.code, b.code);
    }
    for f in [a, b, form("aud2m11"), form("aud2s1")] {
        let (st, w) = honest(&k, f);
        let pf = prove(&mut ctx, f.op, &st, &w).unwrap();
        assert_eq!(
            verify(&mut ctx, f.op, &st, &pf),
            Ok(true),
            "{}: the control",
            f.name
        );
        let other = if f.split {
            PROOF_SYSTEM_AUD2_ID
        } else {
            PROOF_SYSTEM_AUD2_SPLIT_ID
        };
        for (what, id) in [
            ("the other id", other),
            ("the direct id", PROOF_SYSTEM_ID),
            ("the tax id", PROOF_SYSTEM_TAX_ID),
            ("no id", [0; 32]),
        ] {
            let mut x = st.clone();
            x[32..64].copy_from_slice(&id);
            assert_eq!(
                verify(&mut ctx, f.op, &x, &pf),
                Ok(false),
                "{}: {what}",
                f.name
            );
            // a form of the same length takes the bytes, the witness's too: its rows refuse them, not a length
            let twin = id == other && a.stmt == b.stmt && taxed(f);
            let want = if twin { Error::Internal } else { Error::Input };
            let got = prove(&mut ctx, f.op, &x, &w);
            assert_eq!(got, Err(want), "{}: {what}", f.name);
        }
    }
}

/// SAU-0080 row 3, for every form: C's copy of another amount, under another key and, on a form with several copies, the copies of
/// legs 0 and 1 exchanged; the honest prover refuses each, and the proof of the prover that skips its checks is rejected.
/// The control: that prover on the honest payment
#[cfg(feature = "test-hooks")]
#[test]
fn aud2_c_copy_is_the_leg() {
    let (k, mut ctx) = (keys(), Ctx::new());
    for f in AUD2_FORMS {
        let am = amounts(f);
        let rest = BALANCE - FEE - am.iter().sum::<u64>();
        let c = honest_copies(f, &am);
        let (st, w) = pay(&k, f, &am, BALANCE, rest, &c);
        assert_eq!(
            hooked(&mut ctx, f.op, &st, &w),
            Ok(true),
            "{}: the control",
            f.name
        );
        let last = f.copies - 1;
        let mut rows = vec![];
        let mut x = c.clone();
        x[last].2 = digits(am[last] + 1);
        rows.push(("another amount", x));
        let mut x = c.clone();
        // where another copy of the group holds that window, the two trade: the encryptor takes no key and window twice
        let w = x[last].0 ^ 1;
        if let Some(j) = (0..last).find(|&j| f.place[j].0 == f.place[last].0 && x[j].0 == w) {
            x[j].0 = x[last].0;
        }
        x[last].0 = w;
        rows.push(("another window", x));
        let mut x = c.clone();
        x[last].1 = 11;
        rows.push(("another key", x));
        if f.copies > 1 {
            let mut x = c.clone();
            (x[0].2, x[1].2) = (x[1].2, x[0].2);
            rows.push(("another leg's digits", x));
        }
        for (what, x) in rows {
            let (st, w) = pay(&k, f, &am, BALANCE, rest, &x);
            // well formed, but not the statement's: the prover's own check of its rows (tests/split.rs `PROVER_CHECK`)
            assert_eq!(
                prove(&mut ctx, f.op, &st, &w),
                Err(Error::Internal),
                "{}: {what}",
                f.name
            );
            assert_eq!(
                hooked(&mut ctx, f.op, &st, &w),
                Ok(false),
                "{}: {what}",
                f.name
            );
        }
    }
}

/// every object of a statement changed after the proof, one at a time: each header word, the block, every key, u and v
#[test]
fn aud2_every_object_is_bound() {
    let (k, mut ctx) = (keys(), Ctx::new());
    for f in [
        form("aud2m21"),
        form("aud2s1"),
        form("aud2t011"),
        form("aud2t111"),
    ] {
        let (st, w) = honest(&k, f);
        let pf = prove(&mut ctx, f.op, &st, &w).unwrap();
        assert_eq!(verify(&mut ctx, f.op, &st, &pf), Ok(true), "the control");
        let first = HEADER_BYTES + block(f).len();
        let words = (0..first / 32).map(|i| 32 * i + 31);
        // the objects in their order: pk's, u_T, v_T, u's, v's, and R_TXS2's u_f
        let (m, a) = (f.place.len(), f.aud as usize);
        let mut at = first;
        let mut objects = Vec::new();
        let mut step = |n: usize, b: usize| {
            for _ in 0..n {
                objects.push(at + b - 1);
                at += b;
            }
        };
        let after = (f.split && !taxed(f)) as usize;
        step(3 + m + a, PV);
        step(1, V_BYTES);
        step(f.groups - after, PV);
        step(m + 1 + a * m + f.copies, V_BYTES);
        step(after, PV);
        assert_eq!(at, st.len(), "{}: every object", f.name);
        for i in words.chain(objects) {
            let mut x = st.clone();
            x[i] ^= 1;
            assert_eq!(
                verify(&mut ctx, f.op, &x, &pf),
                Ok(false),
                "{}: byte {i}",
                f.name
            );
        }
    }
}

/// the rule's rows on the new forms, the two-group forms of n2048-kmax1024 among them: one violated row at a time, refused by its
/// name and, through the prover that skips its checks, rejected
#[cfg(feature = "test-hooks")]
#[test]
fn aud2_tax_rows() {
    let (k, mut ctx) = (keys(), Ctx::new());
    for f in [form("aud2t011"), form("aud2t111")] {
        for (row, am, rest, name) in [
            ("L", [1000, 99, 13], 900_000, TaxRefusal::TaxBelowFloor),
            ("U", [1000, 101, 13], 900_000, TaxRefusal::TaxAboveCap),
            ("M", [499, 49, 13], 900_000, TaxRefusal::NetBelowMin),
            ("F", [1000, 100, 12], 900_000, TaxRefusal::FeeBelowFloor),
            ("7", [1000, 100, 13], -1i64, TaxRefusal::BalanceBelowTotal),
        ] {
            let total = am.iter().sum::<u64>() + FEE;
            let (st, w) = pay(
                &k,
                f,
                &am,
                total.wrapping_add_signed(rest),
                rest.max(0) as u64,
                &honest_copies(f, &am),
            );
            assert_eq!(
                prove(&mut ctx, f.op, &st, &w),
                Err(Error::Tax(name)),
                "{}: row {row}",
                f.name
            );
            assert_eq!(
                hooked(&mut ctx, f.op, &st, &w),
                Ok(false),
                "{}: row {row}",
                f.name
            );
        }
    }
}

/// The C prover and the C reference verifier beside Rust on the form whose C prover is the largest: at n2048-kmax1024
/// `c_oracle::ARENA` does not hold it, so the tests above leave it to this one. The arena is the computed bound itself: a
/// bound under the need stops the process. Up to 4.2 GB at n2048-kmax1024, so it is run by hand and in CI's `pqz` job:
///
/// `cargo test --release --no-default-features --features set-n2048-kmax1024,sv,test-hooks,c-oracle --test aud2 -- --ignored aud2_c_core_proves_the_largest_form`
#[cfg(feature = "c-oracle")]
#[test]
#[ignore = "about 4 GB at n2048-kmax1024"]
fn aud2_c_core_proves_the_largest_form() {
    use pqzl::c_oracle as c;
    let (k, mut ctx) = (keys(), Ctx::new());
    let f = form("aud2m81");
    let (st, w) = honest(&k, f);
    c::c_arena(c::c_prove_arena(f.op, &st).next_multiple_of(16));
    let pf = prove(&mut ctx, f.op, &st, &w).unwrap();
    assert!(c::c_fits(f.op, &st), "the control: C ran");
    eprintln!(
        "{} ({}): C arena peak {} B",
        f.name,
        pqzl::SET,
        c::c_arena_peak()
    );
    assert_eq!(verify(&mut ctx, f.op, &st, &pf), Ok(true));
    c::c_arena(c::ARENA);
}
