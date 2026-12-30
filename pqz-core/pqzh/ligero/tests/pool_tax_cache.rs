// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Ops 17 and 22 over the pool circuit cache (spec 2026-12-22-pqz-pool-taxed-payment, PPX-0015): the rates scale forms of rows L, U and
//! F, so a cached circuit is a statement's only with each rate word's terms. Per variant, matrix and rate word, statements
//! that differ in that word alone give the rebuilt circuit's combination, and both verifiers the same answer. Under each
//! provider (`circuit-cache-{preload,on-demand,file}`); off compares nothing. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{aud2_variants, tax_variants, Body, Flags, PoolName};
use pqzh_ligero::fq::{Fq, F4, Q};
use pqzh_ligero::pool::circuit_cache;
use pqzh_ligero::pool::fixture::tax::{fee_leg, Lie, Tax};
use pqzh_ligero::pool::fixture::{At, Fixture};
use pqzh_ligero::pool::rel;
use pqzh_ligero::pool::PoolMatrix::{Mds, P2};
use pqzh_ligero::Params;

/// the variants of ops 17 and 22
fn taxed() -> impl Iterator<Item = (PoolName, Flags)> {
    tax_variants().chain(aud2_variants().filter(|(n, _)| !n.leg_groups().is_empty()))
}

/// this build's provider made ready; `false` under off
fn ready() -> bool {
    let ell = Params::proven().ell;
    #[cfg(feature = "circuit-cache-file")]
    {
        static ONE: std::sync::Once = std::sync::Once::new();
        ONE.call_once(|| {
            let b = circuit_cache::serialise(&circuit_cache::build_all(ell).unwrap(), ell);
            circuit_cache::load_pinned(&b, ell, &circuit_cache::digest(&b)).unwrap();
        });
    }
    #[cfg(not(feature = "circuit-cache-file"))]
    circuit_cache::init(ell).unwrap();
    circuit_cache::MODE != "off"
}

/// both verifiers' answer
fn both(fx: &Fixture, proof: &[u8]) -> bool {
    let (s, p) = (fx.bytes(), Params::proven());
    let cached = rel::try_verify(fx.op, &s, proof, &p).unwrap();
    let rebuilt = rel::try_verify_rebuild(fx.op, &s, proof, &p).unwrap();
    assert_eq!(cached, rebuilt);
    cached
}

/// per rate word `x` a shape carries: `x` 0, then two non-zero values, the others non-zero and fixed
#[test]
fn pool_tax_cache_equals_rebuild() {
    if !ready() {
        return;
    }
    let ell = Params::proven().ell;
    let rho = F4([0x1234_5678_9abc, 1, 0, 0x0fed_cba9_8765].map(|x| Fq(x % Q)));
    let mut compared = 0;
    for (n, f) in taxed() {
        let words = 2 + usize::from(fee_leg(n));
        for m in [Mds, P2] {
            let mut fx = Tax::new(n, f.u, m).build(&At::l0(), Lie::None);
            for word in 0..words {
                let mut last = None;
                for x in [0, 100_000, 999_983] {
                    let (Body::NoteOutTax(b) | Body::NoteOutTaxAud2(b, _)) = &mut fx.stmt.body
                    else {
                        panic!("op 17 or 22")
                    };
                    let mut rates = [70_001, 120_007, if words == 3 { 10_009 } else { 0 }];
                    rates[word] = x;
                    [
                        b.block.tax_rate_lo,
                        b.block.tax_rate_hi,
                        b.block.fee_rate_lo,
                    ] = rates;
                    let (full, cached) =
                        rel::comb_pair(fx.op, &fx.bytes(), ell, rho).expect("a pair");
                    assert!(full == cached, "{n:?} {f:?} {m:?}: word {word} = {x}");
                    // the control: the word is in the combination
                    assert!(
                        last.as_ref() != Some(&full),
                        "{n:?}: word {word} moves nothing"
                    );
                    last = Some(full);
                    compared += 1;
                }
            }
        }
    }
    if pqz_stmt::pool::HAS_POOL {
        assert!(compared >= 2 * 2 * 3 * (2 * 2 + 3 * 3), "{compared}");
    }
}

/// end to end: an honest proof accepted and, at the true rate, a tax one below its floor refused, by both verifiers
#[test]
fn a_tax_below_its_floor_is_refused_by_both() {
    ready();
    let p = Params::proven();
    for (n, f) in taxed() {
        let mut t = Tax::new(n, f.u, Mds);
        let fx = t.build(&At::l0(), Lie::None);
        let pf = rel::prove(fx.op, &fx.bytes(), &fx.wit, [3; 32], &p).expect("proves");
        assert!(both(&fx, &pf), "{n:?}: the control");
        t.amounts[1] -= 1;
        let fx = t.build(&At::l0(), Lie::None);
        let pf = rel::prove_cheat(fx.op, &fx.bytes(), &fx.wit, [3; 32], &p, None).expect("proves");
        assert!(!both(&fx, &pf), "{n:?}: T one below (L)");
    }
    for n in [PoolName::NoteOutTaxFee2, PoolName::NoteOutTaxFee2Aud2] {
        assert!(!pqz_stmt::pool::HAS_POOL || taxed().any(|x| x.0 == n));
    }
}
