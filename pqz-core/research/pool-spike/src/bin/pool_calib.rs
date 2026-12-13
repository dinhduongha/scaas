// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A-1 calibration runner (owner 2026-11-30: optimise first, then calibrate): the wall time of `lig::verify` per pool
//! relation and of the crate's R_REG verify (`ligero::verify`, the reference whose precompile row is 3,322,000 gas at
//! p99 9.25 ms), in one process, so that each pool op's price can be read as R_REG's row times the ratio of p99s.
//! A TIMING RUN: only on a quiet host, scheduled by the controller (owner rule: no timing next to other heavy work).
//!   CARGO_INCREMENTAL=0 scripts/capped cargo run --manifest-path pqz-core/research/pool-spike/Cargo.toml --release \
//!     --offline -j2 --features set-n2304-kmax4096 --bin pool_calib -- [--iterations N] [--dry]
//! `--dry` proves and verifies each relation once and times nothing (a check that the runner works).
//! Every layout (`cs::Layout`, ARCH-POS-0031 Change 2026-11-30) in the one run: each relation's verify per layout, against
//! the one R_REG reference, so the calibration picks the layout.
use pool_spike::cs::{self, Layout};
use pool_spike::lig;
use pool_spike::rel::{fixture, Mode, Rel};
use pool_spike::run;
use pqzh_ligero::{client, ligero, Form, Params, OP_REGISTER};
use std::time::Instant;

/// p50 and p99 in microseconds of `n` runs of `f` (after 5 warm-up runs)
fn time(n: usize, f: &dyn Fn() -> bool) -> (f64, f64) {
    for _ in 0..5 {
        assert!(f());
    }
    let mut t: Vec<f64> = (0..n)
        .map(|_| {
            let s = Instant::now();
            assert!(f(), "a verify failed during the run");
            s.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    t.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (t[n / 2], t[(n * 99).div_ceil(100) - 1])
}

fn pool<R: Rel>(name: &str, s: &R, w: &R::W, p: &Params, n: usize, dry: bool, reg: (f64, f64)) {
    let pf = run::prove(s, w, p, None);
    let b = s.build(&s.dummy(), p.ell, None);
    let c = b.circuit();
    let ok = || lig::verify(&c, s.op(), &s.bytes(None), &pf, p).is_ok();
    if dry {
        assert!(ok(), "{name}");
        println!("{name}: verifies (dry run, not timed)");
        return;
    }
    let (p50, p99) = time(n, &ok);
    println!(
        "{name} | {n} | {p50:.0} | {p99:.0} | {:.2} | {:.0}",
        p99 / reg.1,
        p99 / reg.1 * 3_322_000.0
    );
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dry = a.iter().any(|x| x == "--dry");
    let n: usize = a
        .iter()
        .position(|x| x == "--iterations")
        .map_or(200, |i| a[i + 1].parse().expect("--iterations N"));
    let pre = Params::proven();
    println!(
        "set {}; {n} iterations per relation; dry {dry}",
        pool_spike::params::SET
    );
    let st = client::setup();
    let (stmt, wit) = st.rel(Form::Register);
    let pf = ligero::prove(OP_REGISTER, stmt, wit, run::seed(), &pre).unwrap();
    let reg_ok = || ligero::verify(OP_REGISTER, stmt, &pf, &pre);
    let reg = if dry {
        assert!(reg_ok());
        (1.0, 1.0)
    } else {
        time(n, &reg_ok)
    };
    println!("relation | runs | p50 us | p99 us | p99 / R_REG p99 | price at R_REG's row x ratio [measured, gas]");
    if !dry {
        println!(
            "R_REG (crate) | {n} | {:.0} | {:.0} | 1.00 | 3322000",
            reg.0, reg.1
        );
    }
    for l in Layout::ALL {
        cs::set_layout(l);
        let p = run::params();
        println!("== layout {l:?}: l {}", p.ell);
        relations(&p, n, dry, reg);
    }
}

fn relations(p: &Params, n: usize, dry: bool, reg: (f64, f64)) {
    let (s, w) = fixture::withdraw(false, 0);
    pool("(a) withdraw, public amount", &s, &w, p, n, dry, reg);
    let (s, w) = fixture::withdraw(true, 0);
    pool("(b) withdraw + association tree", &s, &w, p, n, dry, reg);
    let (s, w) = fixture::withdraw(false, 1);
    pool("(a') step A", &s, &w, p, n, dry, reg);
    let (s, w) = fixture::note_in();
    pool("(c) R_NOTE_IN", &s, &w, p, n, dry, reg);
    let (s, w) = fixture::note_out();
    pool("(d) R_NOTE_OUT", &s, &w, p, n, dry, reg);
    let (s, w) = fixture::withdraw(false, 2);
    pool("(e) merged hidden withdraw", &s, &w, p, n, dry, reg);
    for hidden in [false, true] {
        let (s, w) = fixture::ragequit(3, hidden, Mode::Lineage);
        pool(
            if hidden {
                "(g) ragequit, hidden"
            } else {
                "(g) ragequit, public"
            },
            &s,
            &w,
            p,
            n,
            dry,
            reg,
        );
    }
}
