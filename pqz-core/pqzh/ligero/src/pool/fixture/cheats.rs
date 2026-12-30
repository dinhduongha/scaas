// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The cheat rows of `cheat.json` (pqz-pool L0 Task 20b, PQP-0119, §15: a negative per binding and one per new
//! constraint): one row per `cheat_*` test of the relation tests (tests/pool_{withdraw,creator,hidden,note_in,
//! ragequit_link}.rs), its first case, built by the same builders with the same arguments, named
//! `<test file>::<test>[/<case>]`; the withdraw tests' key-chain cheats keep both cases, one per relation §15 names
//! (`PUB` = `WITHDRAW`, `STEP_A` = `WITHDRAW-COMMIT`; controller call on the rows' size, Task 20b). A row
//! with a `Cheat` is proved with that hook in force; every row is refused by the real verifier. `refusal_only` marks
//! the rows the plan names refusal-only (Codex Y-7, controller call 212); a "killing" row is one whose cheat test kills
//! its drop-the-constraint mutant with a fresh proof under the mutated builder: its stored bytes are replayed against
//! the real verifier only (L0 review Codex E-12). UNAUDITED.

use super::At;
use super::{creator, hidden, note_in, ragequit_link as rq, withdraw as wd};
use crate::fq::Q;
use crate::pool::hooks::Cheat;
use crate::pool::rel::Wit;
use crate::pool::PoolMatrix;
use crate::ring::N;
use crate::set::{BETA_2, BETA_E, BETA_S};

/// one cheat row: the statement and witness the test proves, the hook in force
pub struct CheatRow {
    pub name: String,
    pub op: u8,
    pub stmt: Vec<u8>,
    pub wit: Wit,
    pub cheat: Option<Cheat>,
    pub refusal_only: bool,
}

fn row(name: String, op: u8, (stmt, wit): (Vec<u8>, Wit), cheat: Option<Cheat>) -> CheatRow {
    CheatRow {
        name,
        op,
        stmt,
        wit,
        cheat,
        refusal_only: false,
    }
}

fn withdraw_rows(v: &mut Vec<CheatRow>) {
    let fx = |c: wd::Case, cheat: Option<Cheat>, t: wd::T| {
        let am = wd::Amounts::of(c);
        wd::fixture(c, am, am.v(), cheat, t)
    };
    let mut add = |n: &str, c: wd::Case, cheat: Option<Cheat>, t: wd::T| {
        v.push(row(
            format!("pool_withdraw::{n}"),
            wd::OP,
            fx(c, cheat, t),
            cheat,
        ));
    };
    for (n, ch) in [
        ("cheat_ak", Cheat::Ak),
        ("cheat_ivk", Cheat::Ivk),
        ("cheat_addr", Cheat::Addr),
        ("cheat_nf_nk", Cheat::NfNk),
    ] {
        add(&format!("{n}/PUB"), wd::PUB, Some(ch), wd::T::Honest);
        add(&format!("{n}/STEP_A"), wd::STEP_A, Some(ch), wd::T::Honest);
    }
    add("cheat_root", wd::PUB, None, wd::T::Root);
    add("cheat_asp_leaf_raw_label", wd::PUB, None, wd::T::AspRaw);
    add("cheat_asp_bit", wd::PUB, Some(Cheat::AspBit), wd::T::Honest);
    add("cheat_asp_root", wd::PUB, None, wd::T::AspRoot);
    add("cheat_nf", wd::PUB, None, wd::T::Nf);
    add(
        "cheat_nf_free_idx",
        wd::PUB,
        Some(Cheat::NfIdx),
        wd::T::Honest,
    );
    add("cheat_owner2", wd::PUB, Some(Cheat::Owner2), wd::T::Honest);
    add(
        "cheat_beta_prime_one",
        wd::PUB,
        Some(Cheat::BetaPrimeOne),
        wd::T::Honest,
    );
    add(
        "cheat_change_p",
        wd::PUB,
        Some(Cheat::ChangeP),
        wd::T::Honest,
    );
    add("cheat_spent_p", wd::PUB, Some(Cheat::SpentP), wd::T::Honest);
    add(
        "cheat_link_label",
        wd::PUB,
        Some(Cheat::LinkLabel),
        wd::T::Honest,
    );
    add("cheat_link_commit", wd::PUB, None, wd::T::LinkCommit);
    add("cheat_cw", wd::STEP_A, None, wd::T::Cw);
    add(
        "cheat_carry_5",
        wd::STEP_A,
        Some(Cheat::CarryM),
        wd::T::Honest,
    );
    v.last_mut().unwrap().refusal_only = true; // the intact low-limb equation refuses it too (Codex W-4)
    let c = wd::Case {
        step_a: false,
        a: false,
        l: false,
        m: PoolMatrix::Mds,
    };
    let val = 1_000_000;
    let am = wd::Amounts {
        w: val + 1,
        fee: 7,
        fee_b: 0,
        fee_l: 0,
        change: Q - 1 - 7,
    };
    let ch = Some(Cheat::CarryField);
    v.push(row(
        "pool_withdraw::cheat_carry_field".into(),
        wd::OP,
        wd::fixture(c, am, val, ch, wd::T::Honest),
        ch,
    ));
    // L0 review group 13: the overdraw in the change's low limb (q - X) and in step A's w (tests/pool_withdraw.rs)
    let (x, fee) = (100, 7);
    let am = wd::Amounts {
        w: val + x - fee,
        fee,
        fee_b: 0,
        fee_l: 0,
        change: Q - x,
    };
    let ch = Some(Cheat::ChangeLimb);
    v.push(row(
        "pool_withdraw::cheat_change_limb".into(),
        wd::OP,
        wd::fixture(c, am, val, ch, wd::T::Honest),
        ch,
    ));
    let mut am = wd::Amounts::of(wd::STEP_A);
    am.w = Q - x;
    am.change = val + x - am.fee - am.fee_b - am.fee_l;
    let ch = Some(Cheat::WLimb);
    v.push(row(
        "pool_withdraw::cheat_w_limb".into(),
        wd::OP,
        wd::fixture(wd::STEP_A, am, val, ch, wd::T::Honest),
        ch,
    ));
}

fn creator_rows(v: &mut Vec<CheatRow>) {
    let mut add = |n: &str, beta: u64, passed: bool, cheat: Option<Cheat>, t: creator::T| {
        let (stmt, wit, _) = creator::fixture(beta, passed, cheat, t);
        v.push(row(
            format!("pool_creator::{n}"),
            creator::OP,
            (stmt, wit),
            cheat,
        ));
    };
    use creator::T;
    add("cheat_beta_not_boolean", 2, false, None, T::Honest);
    add("cheat_x_not_boolean", 0, false, Some(Cheat::X2), T::Honest);
    add(
        "cheat_beta_prime_flag",
        0,
        false,
        Some(Cheat::BetaPrimeFlag),
        T::Honest,
    );
    add(
        "cheat_passed_twice",
        1,
        false,
        Some(Cheat::KeptOwner),
        T::Honest,
    );
    add("cheat_second_pass", 1, true, None, T::Honest);
    add("cheat_rho_next", 0, true, Some(Cheat::RhoNext), T::Honest);
    add(
        "cheat_first_pass_bare_pi",
        0,
        true,
        Some(Cheat::H8BarePi),
        T::Honest,
    );
    add("cheat_vmemo_pad", 0, false, None, T::MemoOtherSalt);
    add("cheat_pad_bare_pi", 0, false, None, T::MemoBarePi);
    add(
        "cheat_pad_domain",
        0,
        false,
        Some(Cheat::PadNf),
        T::MemoOtherNf,
    );
    add("cheat_nf_creator_uses_nk", 0, false, None, T::NfLineage);
    add("cheat_c1_ak", 1, false, Some(Cheat::Ak), T::Honest);
    add("cheat_c1_ivk", 1, false, Some(Cheat::Ivk), T::Honest);
    add("cheat_c1_addr", 1, false, Some(Cheat::Addr), T::Honest);
}

fn hidden_rows(v: &mut Vec<CheatRow>) {
    use hidden::{digits_of, Fx, OP_H, OP_O, W};
    let mut add = |n: &str, op: u8, f: &Fx| {
        let sw = if op == OP_H { f.hidden() } else { f.note_out() };
        v.push(row(format!("pool_hidden::{n}"), op, sw, f.cheat));
    };
    // the auditor leg's two bindings at both ops that carry it (U1; L0 review Codex E-13)
    for (op, o) in [(OP_H, "op 10"), (OP_O, "op 11")] {
        let mut f = Fx::new(false, true);
        f.r_a_bump = true;
        f.cheat = Some(Cheat::SharedR);
        add(&format!("cheat_shared_r/{o}"), op, &f);
        let mut f = Fx::new(false, true);
        f.enc_a = Some(digits_of(W + 1));
        add(&format!("cheat_va_digits/{o}"), op, &f);
    }
    let mut f = Fx::new(false, false);
    f.digits = digits_of(W + 1);
    f.cheat = Some(Cheat::WConserve);
    add("cheat_w_digits_conservation", OP_H, &f);
    let mut f = Fx::new(false, false);
    f.cw_other = true;
    add("cheat_noteout_cw", OP_O, &f);
    // L0+L1 review Fable C-1: a digit 16 of the same value (d0 + 16, d1 - 1) at ops 10 and 11, as op 8's
    for (n, op) in [
        ("cheat_h_digit_16/C0 U0", OP_H),
        ("cheat_noteout_digit_16/U0", OP_O),
    ] {
        let mut f = Fx::new(false, false);
        f.digits[0] += 16;
        f.digits[1] -= 1;
        add(n, op, &f);
    }
    let mut f = Fx::new(false, false);
    f.enc_r = Some(digits_of(W + 1));
    add("cheat_h_enc/C0 U0", OP_H, &f);
    let mut f = Fx::new(false, false);
    f.enc_r = Some(digits_of(W + 1));
    add("cheat_noteout_enc/U0", OP_O, &f);
    let mut f = Fx::new(false, true);
    f.e2_a = vec![0; 16];
    f.e2_a[0] = BETA_2 as i64;
    f.e2_a[1] = 1;
    add("cheat_e2a_norm", OP_H, &f);
    let mut f = Fx::new(false, false);
    f.r = vec![0; N];
    f.r[0] = 1;
    f.r[N - 1] = BETA_S as i64;
    f.cheat = Some(Cheat::L3Rest);
    add("cheat_l3_remainder", OP_H, &f);
    for (n, c) in [
        ("cheat_h_ak/C0", Cheat::Ak),
        ("cheat_h_ivk/C0", Cheat::Ivk),
        ("cheat_h_addr/C0", Cheat::Addr),
        ("cheat_h_nf_nk/C0", Cheat::NfNk),
    ] {
        let mut f = Fx::new(false, false);
        f.cheat = Some(c);
        add(n, OP_H, &f);
    }
}

fn note_in_rows(v: &mut Vec<CheatRow>) {
    use note_in::{digits_of, Fx, OP, VALUE};
    let mut add = |n: &str, f: &Fx, cheat: Option<Cheat>| {
        v.push(row(format!("pool_note_in::{n}"), OP, f.make(), cheat));
    };
    let mut f = Fx::new(true);
    f.c_beta = Some(1);
    add("cheat_c_beta", &f, None);
    let mut f = Fx::new(false);
    f.c_p = true;
    add("cheat_c_p", &f, None);
    let mut f = Fx::new(true);
    f.beta = 2;
    add("cheat_beta_two", &f, None);
    let mut f = Fx::new(false);
    f.cm_v = Some(VALUE + 1);
    add("cheat_cm_value", &f, Some(Cheat::CmValue));
    let mut f = Fx::new(false);
    f.beta = 1;
    add("cheat_beta_c0", &f, None);
    let mut f = Fx::new(false);
    f.r = vec![0; N];
    f.r[0] = BETA_S as i64;
    f.r[N - 1] = 1;
    add("cheat_r_norm", &f, None);
    let mut f = Fx::new(false);
    f.e1 = vec![0; N];
    f.e1[0] = BETA_E as i64;
    f.e1[N - 1] = 1;
    add("cheat_e1_norm", &f, None);
    let mut f = Fx::new(false);
    f.digits[0] += 16;
    f.digits[1] -= 1;
    add("cheat_ni_digit_16/C0", &f, None);
    let mut f = Fx::new(false);
    f.enc_digits = Some(digits_of(VALUE + 1));
    add("cheat_ni_enc/C0", &f, None);
}

fn ragequit_link_rows(v: &mut Vec<CheatRow>) {
    use rq::{digits_of, Ln, Rq, N_DEP, OP_LN, OP_RQ, V_NOTE};
    let mut add = |n: &str, op: u8, sw: (Vec<u8>, Wit), cheat: Option<Cheat>| {
        v.push(row(format!("pool_ragequit_link::{n}"), op, sw, cheat));
    };
    let mut f = Rq::new(false, false, false);
    f.cm_other = true;
    add("cheat_rq_leaf/C0", OP_RQ, f.make(), f.cheat);
    let mut f = Rq::new(false, false, false);
    f.nf_other = true;
    add("cheat_rq_nf/C0", OP_RQ, f.make(), f.cheat);
    for (n, c) in [
        ("cheat_rq_ak/hid=false", Cheat::Ak),
        ("cheat_rq_ivk/hid=false", Cheat::Ivk),
        ("cheat_rq_addr/hid=false", Cheat::Addr),
        ("cheat_rq_nf_nk/hid=false", Cheat::NfNk),
    ] {
        let mut f = Rq::new(false, false, false);
        f.cheat = Some(c);
        add(n, OP_RQ, f.make(), f.cheat);
    }
    let mut f = Rq::new(false, false, false);
    f.amount = V_NOTE + 1;
    add("cheat_rq_payout_value/C0", OP_RQ, f.make(), f.cheat);
    let mut f = Rq::new(false, true, true);
    f.enc_a = Some(digits_of(V_NOTE + 1));
    add("cheat_rq_va_digits", OP_RQ, f.make(), f.cheat);
    let mut f = Rq::new(false, true, true);
    f.r_a_bump = true;
    f.cheat = Some(Cheat::SharedR);
    add("cheat_rq_shared_r", OP_RQ, f.make(), f.cheat);
    let mut f = Rq::new(false, true, false);
    f.enc_d = Some(digits_of(V_NOTE + 1));
    add("cheat_rq_enc/C0 U0", OP_RQ, f.make(), f.cheat);
    // L0+L1 review Fable C-1: a digit 16 of the same value at op 12 HID and op 14
    let mut f = Rq::new(false, true, false);
    let mut d = digits_of(V_NOTE);
    d[0] += 16;
    d[1] -= 1;
    f.digits = Some(d);
    add("cheat_rq_digit_16/C0 U0", OP_RQ, f.make(), f.cheat);
    let mut f = Ln::new();
    f.digits[0] += 16;
    f.digits[1] -= 1;
    add("cheat_link_digit_16", OP_LN, f.make(), None);
    let mut f = Ln::new();
    f.digits[8] = 1;
    add("cheat_link_digit8", OP_LN, f.make(), None);
    let mut f = Ln::new();
    f.commit_other = true;
    add("cheat_link_commit", OP_LN, f.make(), None);
    let mut f = Ln::new();
    f.enc = Some(digits_of(u64::from(N_DEP) + 1));
    add("cheat_link_enc", OP_LN, f.make(), None);
}

/// op 17's (spec 2026-12-22-pqz-pool-taxed-payment PPX-0015; tests/pool_tax.rs, every shape there): each kind of refused payment
/// once, on the shape with every leg, copy and group; then the shared group's third window, and the two hooks. The set of
/// `cheat.json`, n2304-kmax4096, has all three shapes with the auditor
fn tax_rows(v: &mut Vec<CheatRow>) {
    use super::tax::{Lie, Tax};
    use pqz_stmt::pool::{Body, PoolName};
    let mut add = |test: &str, case: &str, t: &Tax, lie: Lie, cheat: Option<Cheat>| {
        let mut fx = t.build(&At::l0(), lie);
        if case == "cw" {
            if let Body::NoteOutTax(b) = &mut fx.stmt.body {
                b.cw[7] ^= 1;
            }
        }
        let name = format!("pool_tax::{test}/{} {case}", t.name.name());
        v.push(row(name, fx.op, (fx.bytes(), fx.wit), cheat));
    };
    let two = Tax::new(PoolName::NoteOutTaxFee2, true, PoolMatrix::Mds);
    for (case, amounts) in [
        ("L", [1_009, 99, 17]),
        ("U", [1_009, 101, 17]),
        ("M", [499, 49, 17]),
        ("F", [1_009, 100, 16]),
    ] {
        let t = Tax {
            amounts: amounts.to_vec(),
            ..two.clone()
        };
        add("a_bound_broken_is_refused", case, &t, Lie::None, None);
    }
    let lying = "a_lying_sender_is_refused";
    add(lying, "sum", &two, Lie::Sum, None);
    add(lying, "cw", &two, Lie::None, None);
    for j in 0..3 {
        add(lying, &format!("leg {j}"), &two, Lie::Leg(j), None);
        add(lying, &format!("copy {j}"), &two, Lie::Copy(j), None);
        add(
            "auditor_windows",
            &format!("{j}"),
            &two,
            Lie::Window(j),
            None,
        );
    }
    for g in 0..2 {
        add(lying, &format!("u {g}"), &two, Lie::U(g), None);
    }
    let shared = Tax::new(PoolName::NoteOutTaxFee, true, PoolMatrix::Mds);
    add(lying, "leg 2", &shared, Lie::Leg(2), None);
    add(lying, "copy 2", &shared, Lie::Copy(2), None);
    add("auditor_windows", "2", &shared, Lie::Window(2), None);
    let mut t = Tax::new(PoolName::NoteOutTax, false, PoolMatrix::Mds);
    t.amounts[1] = 99;
    for (case, c) in [
        ("digit", Cheat::TaxHighDigit),
        ("carry", Cheat::TaxEndCarry),
    ] {
        let test = "no_digit_above_15_and_no_end_carry";
        add(test, case, &t, Lie::None, Some(c));
    }
}

/// `cheat-aud2.json`'s (SAU-0026, SAU-0028): the second auditor's copy of another amount in every op and shape of the set, under another
/// `r` in ops 20 and 21, at another window in op 22; its `e2` one unit over `BETA_2`, once an op (`pool_hidden::cheat_e2c_norm`,
/// `pool_tax::a_second_copy_over_its_norm_is_refused`); last another amount in a withdrawal with a view key (`C1`)
pub fn aud2_cheats() -> Vec<CheatRow> {
    use super::tax::{Lie, Tax};
    use hidden::{digits_of, Fx, W};
    let mut v = vec![];
    for (n, f) in pqz_stmt::pool::aud2_variants() {
        let name = |case: &str| format!("{} U{}: {case}", n.name(), f.u as u8);
        if !n.leg_groups().is_empty() {
            for (case, lie) in [("amount", Lie::Second), ("window", Lie::SecondWindow)] {
                let fx = Tax::new(n, f.u, PoolMatrix::Mds).build(&At::l0(), lie);
                v.push(row(name(case), fx.op, (fx.bytes(), fx.wit), None));
            }
            continue;
        }
        if f.c {
            continue;
        }
        let mut amount = Fx::new(false, f.u);
        amount.c2 = true;
        let mut other_r = amount.clone();
        amount.enc_c = Some(digits_of(W + 1));
        other_r.r_c_bump = true;
        for (case, x) in [("amount", amount), ("r", other_r)] {
            let merged = n.op() == pqz_stmt::pool::OP_POOL_WITHDRAW_HIDDEN_AUD2;
            let sw = if merged { x.hidden() } else { x.note_out() };
            v.push(row(name(case), n.op(), sw, None));
        }
    }
    let mut norm = Fx::new(false, false);
    norm.c2 = true;
    norm.e2_c = vec![0; 16];
    (norm.e2_c[0], norm.e2_c[1]) = (BETA_2 as i64, 1);
    let op = pqz_stmt::pool::OP_POOL_NOTE_OUT_AUD2;
    v.push(row(
        "NOTE-OUT-AUD2 U0: e2 norm".into(),
        op,
        norm.note_out(),
        None,
    ));
    let op = pqz_stmt::pool::OP_POOL_WITHDRAW_HIDDEN_AUD2;
    let mut add = |case: &str, op, sw| {
        v.push(row(case.into(), op, sw, None));
    };
    add("WITHDRAW-HIDDEN-AUD2 U0: e2 norm", op, norm.hidden());
    let n = pqz_stmt::pool::PoolName::NoteOutTaxAud2;
    let fx = Tax::new(n, false, PoolMatrix::Mds).build(&At::l0(), Lie::SecondE2(1));
    let sw = (fx.bytes(), fx.wit);
    add("NOTE-OUT-TAX-AUD2 U0: e2 norm", fx.op, sw);
    let mut amount = Fx::new(true, false);
    amount.c2 = true;
    amount.enc_c = Some(digits_of(W + 1));
    add("WITHDRAW-HIDDEN-AUD2 C1 U0: amount", op, amount.hidden());
    v
}

/// every cheat row, in the test files' order
pub fn cheats() -> Vec<CheatRow> {
    let mut v = Vec::new();
    withdraw_rows(&mut v);
    creator_rows(&mut v);
    hidden_rows(&mut v);
    note_in_rows(&mut v);
    ragequit_link_rows(&mut v);
    tax_rows(&mut v);
    v
}
