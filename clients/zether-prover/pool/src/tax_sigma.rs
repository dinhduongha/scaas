// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZPX-0004, ZPX-0007: the credit of a taxed withdraw and its Σ link (spec 2026-12-22-zether-pool-taxed-payment §3.3). Two or
//! three legs under one `dW = s·G` (0 the payee, 1 the tax account, 2 the fee payee), each `c_j = v_j·G + s·Y_j` with its
//! Pedersen commitment `V_j = v_j·G + γ_j·Hb` and, with the auditor copies, `(cA_j, dA_j)` under its own `t_j`; the link shows
//! that `cCpW` commits `Σ v_j` and that every point of a leg holds that leg's one value:
//!
//! ```text
//! L1     zS·G                               == a1   + e·dW
//! L2_j   zV_j·G + zS·Y_j                    == a2_j + e·c_j
//! L3_j   zT_j·G                             == a3_j + e·dA_j     (with the copies)
//! L4_j   zV_j·G + zT_j·Y_a                  == a4_j + e·cA_j     (with the copies)
//! L5     (Σ zV_j)·B1 + zR0·B2 + zR1·B3      == a5   + e·cCpW
//! L6_j   zV_j·G + zG_j·Hb                   == a6_j + e·V_j
//! L7     zV_0·G + zT_0·Y_c                  == a7   + e·cA2_0    (with a second auditor)
//! ```
//!
//! With a second auditor (`Z_POOL_OUT_TAX2`, SAU-0014) leg 0 carries `cA2_0 = v_0·G + t_0·Y_c` under its own `t_0`, so `dA_0` and
//! L3_0 are there without the state's copies too; the transcript is another's, by its init string.
//!
//! The transcript is ZAP-0070's under its own init string, `a5` last. The range proofs on the `V_j` and the one MSM that
//! checks both are [`crate::tax_range`]; the statement digest and the entry are [`crate::tax_ctx`]. UNAUDITED.

use crate::plonk::cp::Bases;
use crate::plonk::{fr_bytes, g1_bytes, g1_from_bytes};
use crate::sigma::{
    gen, key_ok, lca, pt, run, second_key, zether_ua, Domain, Items, Record, SigmaError, Trace,
};
use ark_bls12_381::{Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{One, UniformRand, Zero};
use rand_chacha::ChaCha20Rng;
use std::sync::OnceLock;
use zeroize::Zeroizing;
use zether_prover::tax::Check;
use zether_prover::tax_pool::{SLOT_G, SLOT_HB, SLOT_POINTS};

/// Used by no other transcript: a plain credit's link and a taxed one never share a challenge.
pub const INIT_TAX_CREDIT: &str = "SCAAS-ZETHER-POOL-TAXCREDIT-V1";
/// `Z_POOL_OUT_TAX2` (SAU-0014).
pub const INIT_TAX_CREDIT_AUD2: &str = "SCAAS-ZETHER-POOL-TAXCREDIT-AUD2-V1";
/// The payee, the tax account, the fee payee.
pub const MAX_LEGS: usize = 3;

/// `Hb` (zether.md §4), the base of a leg's blinding.
pub fn hb() -> G1Affine {
    static HB: OnceLock<G1Affine> = OnceLock::new();
    *HB.get_or_init(|| g1_from_bytes(&zether_prover::tax_pool::hb()).expect("a group point"))
}

/// Who is paid, under which keys: what the link's transcript holds beside the digest and the points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parties {
    pub domain: Domain,
    /// Each leg's key and the UA the statement names.
    pub legs: Vec<(G1Affine, [u8; 32])>,
    /// The auditor key exactly when the credit carries the copies.
    pub y_a: Option<G1Affine>,
    pub key_epoch: u64,
    /// The second auditor's key and the UA the statement names (SAU-0014).
    pub second: Option<(G1Affine, [u8; 32])>,
    /// `B1` on `w`'s row, `B2`, `B3` of the circuit's key.
    pub bases: Bases,
}

impl Parties {
    /// Every key a point a credit may be encrypted to, then every leg's key the one its UA names (`RECIPIENT_KEY_MISMATCH`):
    /// before anything is drawn, with an envelope or without (ZPX-0004).
    pub(crate) fn check(&self) -> Result<(), SigmaError> {
        for (y, _) in &self.legs {
            key_ok(y, "a leg's key: O or off the subgroup")?;
        }
        if let Some(y) = &self.y_a {
            key_ok(y, "Y_a: O or off the subgroup")?;
        }
        if let Some((y, ua)) = &self.second {
            second_key(y, ua, &self.keys())?;
        }
        self.recipients()
    }

    /// The keys a second auditor's may not be: every leg's and, with the state's copies, the auditor's.
    fn keys(&self) -> Vec<G1Affine> {
        self.legs.iter().map(|l| l.0).chain(self.y_a).collect()
    }

    pub(crate) fn recipients(&self) -> Result<(), SigmaError> {
        if self.legs.iter().any(|(y, ua)| zether_ua(y) != *ua) {
            return Err(SigmaError::Tax("RECIPIENT_KEY_MISMATCH"));
        }
        if self.second.is_some_and(|(y, ua)| zether_ua(&y) != ua) {
            return Err(SigmaError::Input("secondAuditorUA: not the UA of Y_c"));
        }
        Ok(())
    }

    /// Two equal keys among the legs' (ZPX-0007): under one `s` they show the difference of two amounts. The second auditor's
    /// is none of them nor the auditor's (SAU-0014).
    pub(crate) fn equal_keys(&self) -> bool {
        (0..self.legs.len()).any(|i| self.legs[..i].iter().any(|l| l.0 == self.legs[i].0))
            || self.second.is_some_and(|(y, _)| self.keys().contains(&y))
    }

    fn copies(&self) -> bool {
        self.y_a.is_some()
    }

    /// The legs, from leg 0, with a `t_j`: all with the state's copies, else leg 0 alone for a second auditor's.
    pub(crate) fn t_legs(&self) -> usize {
        if self.copies() {
            self.legs.len()
        } else {
            usize::from(self.second.is_some())
        }
    }
}

/// One leg of `ZetherPoolTaxCredit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditLeg {
    pub c: G1Affine,
    pub c_a: G1Affine,
    pub d_a: G1Affine,
    pub v: G1Affine,
}

/// `ZetherPoolTaxCredit`: `dW`, `cCpW` and the legs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxCredit {
    pub d_w: G1Affine,
    pub ccp_w: G1Affine,
    pub legs: Vec<CreditLeg>,
    /// `cA2_0`, the second auditor's copy of leg 0 (SAU-0014), exactly with one.
    pub c_a2: Option<G1Affine>,
}

impl TaxCredit {
    /// `(2 + 4M)·128` B: the points in the struct's order; `cA2_0` after `dA_0`, 128 B more.
    pub fn encode(&self) -> Vec<u8> {
        let legs = self.legs.iter().enumerate().flat_map(|(j, l)| {
            let own = self.c_a2.filter(|_| j == 0);
            [l.c, l.c_a, l.d_a].into_iter().chain(own).chain([l.v])
        });
        [self.d_w, self.ccp_w]
            .into_iter()
            .chain(legs)
            .flat_map(|p| g1_bytes(&p))
            .collect()
    }

    /// `abi.encode` of the struct: three static legs, the absent one all `O`.
    pub fn abi(&self) -> Vec<u8> {
        let mut b = self.encode();
        b.resize(
            (2 + 4 * MAX_LEGS + usize::from(self.c_a2.is_some())) * 128,
            0,
        );
        b
    }

    /// The stored credit record (ZPX-0012): per leg `Y_j ‖ c_j ‖ dW ‖ cA_j ‖ dA_j`; leg 0's then `cA2_0` (SAU-0039).
    pub fn record(&self, p: &Parties) -> Vec<u8> {
        p.legs
            .iter()
            .zip(&self.legs)
            .enumerate()
            .flat_map(|(j, ((y, _), l))| {
                let own = self.c_a2.filter(|_| j == 0);
                [*y, l.c, self.d_w, l.c_a, l.d_a].into_iter().chain(own)
            })
            .flat_map(|p| g1_bytes(&p))
            .collect()
    }
}

/// A leg's part of `ZetherPoolTaxSigma`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigmaLeg {
    pub a2: G1Affine,
    pub a3: G1Affine,
    pub a4: G1Affine,
    pub a6: G1Affine,
    pub z_v: Fr,
    pub z_t: Fr,
    pub z_g: Fr,
}

/// `ZetherPoolTaxSigma` without the opening proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxSigma {
    pub a1: G1Affine,
    pub a5: G1Affine,
    pub legs: Vec<SigmaLeg>,
    /// `a7 = k_v0·G + k_t0·Y_c`, exactly with a second auditor.
    pub a7: Option<G1Affine>,
    pub z_s: Fr,
    pub z_r0: Fr,
    pub z_r1: Fr,
}

impl TaxSigma {
    /// `(2 + 4M)·128 + (3 + 3M)·32` B, in the struct's order (`zS` after the legs), which is not the transcript's; `a7` after
    /// `a4_0`, 128 B more.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [g1_bytes(&self.a1), g1_bytes(&self.a5)].concat();
        for (j, l) in self.legs.iter().enumerate() {
            let own = self.a7.filter(|_| j == 0);
            let points = [l.a2, l.a3, l.a4].into_iter().chain(own).chain([l.a6]);
            b.extend(points.flat_map(|p| g1_bytes(&p)));
            b.extend([l.z_v, l.z_t, l.z_g].iter().flat_map(fr_bytes));
        }
        b.extend([self.z_s, self.z_r0, self.z_r1].iter().flat_map(fr_bytes));
        b
    }

    /// The responses in the sequence the fold's fork absorbs them (ZPX-0005): `zS`, the legs, `zR0`, `zR1`.
    pub(crate) fn responses(&self) -> Vec<u8> {
        let legs = self.legs.iter().flat_map(|l| [l.z_v, l.z_t, l.z_g]);
        [self.z_s]
            .into_iter()
            .chain(legs)
            .chain([self.z_r0, self.z_r1])
            .flat_map(|z| fr_bytes(&z))
            .collect()
    }
}

/// An equation of the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaxEq {
    L1,
    L2,
    L3,
    L4,
    L5,
    L6,
    L7,
}

mod hooks {
    //! Test-only switches (public under `test-hooks`; the crate's own otherwise, at their defaults).
    #![cfg_attr(not(feature = "test-hooks"), allow(dead_code))]
    use super::*;

    /// What a forged build changes from the honest one. The circuit, `cCpW` and its opening proof keep the witness's `w`.
    #[derive(Clone, Debug, Default)]
    pub struct TaxForge {
        /// The legs' values, field elements of any size and sum; the amounts by default.
        pub v: Option<Vec<Fr>>,
        /// `s` and the `t_j` (a value of 0, two equal ones, those of another build).
        pub s: Option<Fr>,
        pub t: Option<Vec<Fr>>,
        /// These draws of `γ_j` and of the link's nonces are 0, by the names of `GAMMA` and `K`, `k_s`, `k_r0`, `k_r1`.
        pub zero: &'static [&'static str],
        /// The equation's own point of that leg made for its value plus 1, every other point honest.
        pub bump: Option<(TaxEq, usize)>,
        /// Beside `bump` of L3_0 or L4_0: `cA2_0` made for its value minus 1, so that the errors of the two lines cancel.
        pub against: bool,
        /// `k_v0` and `k_t0` themselves.
        pub k_0: Option<(Fr, Fr)>,
        /// The point of that leg (`cA`, `dA`, `a3`, `a4`) that is `O` without the copies is `G`, absorbed as it is.
        pub stray: Option<(&'static str, usize)>,
        /// Without a second auditor `cA2_0`, `a7` or both all the same, absorbed as they are.
        pub surplus: [bool; 2],
        /// `a5`, `zR0`, `zR1` answer `cCpW` for leg 0 alone.
        pub l5_leg0: bool,
        /// Equal and mismatched keys let through, and the amounts' rule not checked.
        pub unchecked: bool,
        /// A word of the block left out of its range check.
        pub words: Option<Check>,
        /// The auditor link's Σ and its opening proof made for another digest (ZPX-0003: a plain withdraw's).
        pub link_digest: Option<[u8; 32]>,
    }

    impl TaxForge {
        pub(crate) fn zeroed(&self, name: &str, x: &mut Fr) {
            if self.zero.contains(&name) {
                *x = Fr::zero();
            }
        }

        /// A point that is not carried: `O`, or the stray one.
        pub(crate) fn absent(&self, name: &str, leg: usize) -> G1Affine {
            if self.stray == Some((name, leg)) {
                gen()
            } else {
                G1Affine::zero()
            }
        }

        /// The second auditor's point (0 `cA2_0`, 1 `a7`) where there is no second auditor.
        pub(crate) fn without_second(&self, i: usize) -> Option<G1Affine> {
            self.surplus[i].then(gen)
        }
    }

    /// The reference verifier without the named checks.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct TaxSkip {
        pub eq: Option<TaxEq>,
        /// L5 over `zV_0` alone.
        pub l5_leg0: bool,
        pub equal_keys: bool,
        pub recipients: bool,
        /// The copies' rules: all or none, `dA_j ≠ O`, none shared.
        pub copies: bool,
        /// ZAP-0036: a point that is `O`.
        pub identity: bool,
        /// `cA2_0` and `a7` exactly with a second auditor.
        pub surplus: bool,
        /// L7's own power of the fold: it takes the one of the line before it.
        pub own_weight: bool,
        /// A word range or a row of the range list.
        pub check: Option<Check>,
    }
}

#[cfg(feature = "test-hooks")]
pub use hooks::{TaxForge, TaxSkip};
#[cfg(not(feature = "test-hooks"))]
pub(crate) use hooks::{TaxForge, TaxSkip};

const S: [&str; 1] = ["s"];
const T: [&str; MAX_LEGS] = ["t_0", "t_1", "t_2"];
const GAMMA: [&str; MAX_LEGS] = ["gamma_0", "gamma_1", "gamma_2"];
const K: [[&str; 3]; MAX_LEGS] = [
    ["k_v0", "k_g0", "k_t0"],
    ["k_v1", "k_g1", "k_t1"],
    ["k_v2", "k_g2", "k_t2"],
];
/// ZPX-0004's label of each point of a leg: `Y`, its UA, the credit's four, the commitments' four.
const LEG: [[&str; 10]; MAX_LEGS] = [
    [
        "Y0", "ua0", "c0", "cA0", "dA0", "V0", "a20", "a30", "a40", "a60",
    ],
    [
        "Y1", "ua1", "c1", "cA1", "dA1", "V1", "a21", "a31", "a41", "a61",
    ],
    [
        "Y2", "ua2", "c2", "cA2", "dA2", "V2", "a22", "a32", "a42", "a62",
    ],
];

/// The legs' values and the call's own draws under them (ZAP-0068): never the caller's, never the note's.
pub(crate) struct LinkSecrets {
    pub v: Zeroizing<Vec<Fr>>,
    pub s: Zeroizing<Fr>,
    pub t: Zeroizing<Vec<Fr>>,
    pub gamma: Zeroizing<Vec<Fr>>,
}

impl LinkSecrets {
    /// `s`, the `t_j` of the first `t_legs` legs ([`Parties::t_legs`]; the others 0), every `γ_j`.
    pub fn draw(
        v: Zeroizing<Vec<Fr>>,
        t_legs: usize,
        rng: &mut ChaCha20Rng,
        tr: &mut Trace,
        forge: &TaxForge,
    ) -> Self {
        let m = v.len();
        let mut s = Zeroizing::new(Fr::rand(rng));
        tr.log("tax credit", 2, &S, &[*s]);
        let mut t = Zeroizing::new(vec![Fr::zero(); m]);
        if t_legs > 0 {
            t[..t_legs].iter_mut().for_each(|t| *t = Fr::rand(rng));
            tr.log("tax credit", 2, &T[..t_legs], &t[..t_legs]);
        }
        let mut gamma: Zeroizing<Vec<Fr>> = Zeroizing::new((0..m).map(|_| Fr::rand(rng)).collect());
        tr.log("tax credit", 2, &GAMMA, &gamma);
        for (g, name) in gamma.iter_mut().zip(GAMMA) {
            forge.zeroed(name, g);
        }
        if let Some(x) = forge.s {
            *s = x;
        }
        if let Some(x) = &forge.t {
            t.copy_from_slice(x);
        }
        Self { v, s, t, gamma }
    }

    /// The credit's points; `ccp_w` the circuit's commitment.
    pub fn credit(&self, p: &Parties, ccp_w: G1Affine, forge: &TaxForge) -> TaxCredit {
        let g = gen();
        let up = |eq, j, x: Fr| {
            if forge.bump == Some((eq, j)) {
                x + Fr::one()
            } else if forge.against && eq == TaxEq::L7 {
                x - Fr::one()
            } else {
                x
            }
        };
        let legs = p.legs.iter().enumerate().map(|(j, (y, _))| {
            let (v, t) = (self.v[j], self.t[j]);
            CreditLeg {
                c: lca(&[g, *y], &[up(TaxEq::L2, j, v), *self.s]),
                c_a: p.y_a.map_or(forge.absent("cA", j), |y_a| {
                    lca(&[g, y_a], &[up(TaxEq::L4, j, v), t])
                }),
                d_a: if j < p.t_legs() {
                    lca(&[g], &[up(TaxEq::L3, j, t)])
                } else {
                    forge.absent("dA", j)
                },
                v: lca(&[g, hb()], &[up(TaxEq::L6, j, v), self.gamma[j]]),
            }
        });
        TaxCredit {
            d_w: lca(&[g], &[up(TaxEq::L1, 0, *self.s)]),
            ccp_w,
            legs: legs.collect(),
            c_a2: p
                .second
                .map(|(y_c, _)| lca(&[g, y_c], &[up(TaxEq::L7, 0, self.v[0]), self.t[0]]))
                .or_else(|| forge.without_second(0)),
        }
    }
}

/// ZPX-0004's transcript: its own sequence, the commitments' `a5` last. With a second auditor SAU-0014's: `Y_c` and its UA after
/// `keyEpoch`, `cA2_0` after `dA0`, `a7` after `a40`. The challenge refused at 0, the state after it last in the record.
fn transcript(
    p: &Parties,
    digest: &[u8; 32],
    credit: &TaxCredit,
    sigma: &TaxSigma,
) -> (Result<Fr, SigmaError>, Record) {
    let b = &p.bases;
    let mut items: Items = vec![
        ("G", pt(&gen())),
        ("Hb", pt(&hb())),
        ("M", vec![p.legs.len() as u8]),
    ];
    for ((y, ua), l) in p.legs.iter().zip(LEG) {
        items.extend([(l[0], pt(y)), (l[1], ua.to_vec())]);
    }
    items.extend([
        ("Y_a", pt(&p.y_a.unwrap_or(G1Affine::zero()))),
        ("keyEpoch", p.key_epoch.to_be_bytes().to_vec()),
    ]);
    if let Some((y_c, ua)) = &p.second {
        items.extend([("Y_c", pt(y_c)), ("secondAuditorUA", ua.to_vec())]);
    }
    items.extend([
        ("B1", pt(&b.0)),
        ("B2", pt(&b.1)),
        ("B3", pt(&b.2)),
        ("dW", pt(&credit.d_w)),
    ]);
    for (j, (c, l)) in credit.legs.iter().zip(LEG).enumerate() {
        items.extend([(l[2], pt(&c.c)), (l[3], pt(&c.c_a)), (l[4], pt(&c.d_a))]);
        items.extend(credit.c_a2.filter(|_| j == 0).map(|p| ("cA2_0", pt(&p))));
        items.push((l[5], pt(&c.v)));
    }
    items.extend([("cCpW", pt(&credit.ccp_w)), ("a1", pt(&sigma.a1))]);
    for (j, (a, l)) in sigma.legs.iter().zip(LEG).enumerate() {
        items.extend([(l[6], pt(&a.a2)), (l[7], pt(&a.a3)), (l[8], pt(&a.a4))]);
        items.extend(sigma.a7.filter(|_| j == 0).map(|p| ("a7", pt(&p))));
        items.push((l[9], pt(&a.a6)));
    }
    items.push(("a5", pt(&sigma.a5)));
    let init = match p.second {
        None => INIT_TAX_CREDIT,
        Some(_) => INIT_TAX_CREDIT_AUD2,
    };
    run(init, &p.domain, digest, items)
}

fn state_of(rec: &Record) -> [u8; 32] {
    *rec.states.last().expect("the challenge's step")
}

/// The link over `credit`, `(r0, r1)` the blinders of `cCpW`, every nonce fresh. Also the transcript's state after `e`, on
/// which the range proofs run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_link(
    p: &Parties,
    digest: &[u8; 32],
    credit: &TaxCredit,
    x: &LinkSecrets,
    (r0, r1): (Fr, Fr),
    rng: &mut ChaCha20Rng,
    tr: &mut Trace,
    forge: &TaxForge,
) -> Result<(TaxSigma, [u8; 32]), SigmaError> {
    let (g, b) = (gen(), &p.bases);
    let mut k_s = Fr::rand(rng);
    tr.log("tax credit Σ", 2, &["k_s"], &[k_s]);
    forge.zeroed("k_s", &mut k_s);
    // per leg k_v, k_γ and, with a copy, k_t; wiped on drop, one block
    let mut k = Zeroizing::new(Vec::<[Fr; 3]>::with_capacity(p.legs.len()));
    for (j, names) in K.iter().take(p.legs.len()).enumerate() {
        let mut n = [Fr::rand(rng), Fr::rand(rng), Fr::zero()];
        tr.log("tax credit Σ", 2, &names[..2], &n[..2]);
        if j < p.t_legs() {
            n[2] = Fr::rand(rng);
            tr.log("tax credit Σ", 2, &names[2..], &n[2..]);
        }
        for (x, name) in n.iter_mut().zip(names) {
            forge.zeroed(name, x);
        }
        if let Some((k_v, k_t)) = forge.k_0.filter(|_| j == 0) {
            (n[0], n[2]) = (k_v, k_t);
        }
        k.push(n);
    }
    let (mut k_r0, mut k_r1) = (Fr::rand(rng), Fr::rand(rng));
    tr.log("tax credit Σ", 2, &["k_r0", "k_r1"], &[k_r0, k_r1]);
    forge.zeroed("k_r0", &mut k_r0);
    forge.zeroed("k_r1", &mut k_r1);
    let k_w: Fr = if forge.l5_leg0 {
        k[0][0]
    } else {
        k.iter().map(|n| n[0]).sum()
    };
    let mut sigma = TaxSigma {
        a1: lca(&[g], &[k_s]),
        a5: lca(&[b.0, b.1, b.2], &[k_w, k_r0, k_r1]),
        legs: Vec::with_capacity(p.legs.len()),
        a7: p
            .second
            .map(|(y_c, _)| lca(&[g, y_c], &[k[0][0], k[0][2]]))
            .or_else(|| forge.without_second(1)),
        z_s: Fr::zero(),
        z_r0: Fr::zero(),
        z_r1: Fr::zero(),
    };
    for (j, ((y, _), [k_v, k_g, k_t])) in p.legs.iter().zip(k.iter()).enumerate() {
        sigma.legs.push(SigmaLeg {
            a2: lca(&[g, *y], &[*k_v, k_s]),
            a3: if j < p.t_legs() {
                lca(&[g], &[*k_t])
            } else {
                forge.absent("a3", j)
            },
            a4: p
                .y_a
                .map_or(forge.absent("a4", j), |y_a| lca(&[g, y_a], &[*k_v, *k_t])),
            a6: lca(&[g, hb()], &[*k_v, *k_g]),
            z_v: Fr::zero(),
            z_t: Fr::zero(),
            z_g: Fr::zero(),
        });
    }
    let (e, rec) = transcript(p, digest, credit, &sigma);
    let state = state_of(&rec);
    tr.transcripts.push(rec);
    let e = e?;
    sigma.z_s = k_s + e * *x.s;
    (sigma.z_r0, sigma.z_r1) = (k_r0 + e * r0, k_r1 + e * r1);
    for (j, (l, [k_v, k_g, k_t])) in sigma.legs.iter_mut().zip(k.iter()).enumerate() {
        l.z_v = *k_v + e * x.v[j];
        l.z_g = *k_g + e * x.gamma[j];
        l.z_t = *k_t + e * x.t[j]; // 0 without a copy
    }
    Ok((sigma, state))
}

/// ZAP-0036: no point an equation of the link reads is `O`, the copies' where they are carried.
fn points_ok(p: &Parties, c: &TaxCredit, s: &TaxSigma) -> bool {
    let legs = c.legs.iter().zip(&s.legs);
    let own = legs.clone().flat_map(|(c, s)| [c.c, c.v, s.a2, s.a6]);
    let copies = legs.flat_map(|(c, s)| [c.c_a, s.a3, s.a4]);
    // the second auditor's line and L3_0, which is there with either copy
    let second = p.second.map(|(y_c, _)| {
        let own = [c.c_a2, s.a7].map(|x| x.unwrap_or(G1Affine::zero()));
        [y_c, own[0], own[1], c.legs[0].d_a, s.legs[0].a3]
    });
    let mut read = [s.a1, s.a5]
        .into_iter()
        .chain(second.into_iter().flatten())
        .chain(p.legs.iter().map(|(y, _)| *y))
        .chain(own)
        .chain(copies.filter(|_| p.copies()));
    !read.any(|x| x.is_zero())
}

/// The link's refusals by the points alone (ZPX-0004, ZPX-0007): as many legs as parties, no two equal keys, the copies all
/// present with every `dA_j ≠ O` and none shared, or all absent with `a3_j = a4_j = O` and `zT_j = 0`. With a second auditor
/// (SAU-0014) its copy and `a7` are there, and leg 0 keeps `dA_0`, `a3_0` and `zT_0` when the state's copies are absent.
fn shape_ok(p: &Parties, c: &TaxCredit, s: &TaxSigma, skip: &TaxSkip) -> bool {
    let m = p.legs.len();
    if !(2..=MAX_LEGS).contains(&m) || c.legs.len() != m || s.legs.len() != m {
        return false;
    }
    let second = p.second.is_some();
    // without one nothing else refuses them: no equation reads a surplus point
    if (c.c_a2.is_some() != second || s.a7.is_some() != second) && !skip.surplus {
        return false;
    }
    if p.equal_keys() && !skip.equal_keys {
        return false;
    }
    let copies = if p.copies() {
        c.legs.iter().enumerate().all(|(j, l)| {
            let shared = |o: &CreditLeg| o.c_a == l.c_a || o.d_a == l.d_a;
            !l.d_a.is_zero() && !c.legs[..j].iter().any(shared)
        })
    } else {
        let own = c.legs.iter().zip(&s.legs).enumerate();
        own.into_iter().all(|(j, (c, s))| {
            let t = c.d_a.is_zero() && s.a3.is_zero() && s.z_t.is_zero();
            c.c_a.is_zero() && s.a4.is_zero() && (t || j < p.t_legs())
        })
    };
    copies || skip.copies
}

/// An equation's name with its leg, and its terms on slots, which sum to `O`.
pub(crate) type Equation = ((TaxEq, usize), Vec<(usize, Fr)>);

/// The link as the merged check takes it: the points, and the equations on slots (`G`, `Hb`, then `points`).
pub(crate) struct Equations {
    pub state: [u8; 32],
    pub points: Vec<G1Affine>,
    pub eqs: Vec<Equation>,
    /// The slots of the `V_j`.
    pub legs: Vec<usize>,
}

/// The verifier's part of the link: the refusals, `e`, then the equations in ZPX-0005's order (L1; per leg L2, L3, L4, L6;
/// L5). L7 stands before L6_0: after L4_0, or after L3_0 where the state's copies are absent (SAU-0014).
pub(crate) fn equations(
    p: &Parties,
    digest: &[u8; 32],
    c: &TaxCredit,
    s: &TaxSigma,
    skip: &TaxSkip,
) -> Result<Equations, SigmaError> {
    let own =
        c.c_a2.is_some_and(|x| x.is_zero()) || c.legs.first().is_some_and(|l| l.d_a.is_zero());
    let own = p.second.is_some() && own && !skip.identity;
    if c.d_w.is_zero() || c.ccp_w.is_zero() || own {
        return Err(SigmaError::BadCredit);
    }
    if !(shape_ok(p, c, s, skip) && (skip.identity || points_ok(p, c, s))) {
        return Err(SigmaError::BadTaxSigma);
    }
    let (e, rec) = transcript(p, digest, c, s);
    let e = e.map_err(|_| SigmaError::BadTaxSigma)?;
    let mut points = vec![];
    let mut slot = |p: G1Affine| {
        points.push(p);
        SLOT_POINTS + points.len() - 1
    };
    let (one, b) = (Fr::one(), &p.bases);
    let [b1, b2, b3, d_w, ccp_w, a1, a5, y_a] = [
        b.0,
        b.1,
        b.2,
        c.d_w,
        c.ccp_w,
        s.a1,
        s.a5,
        p.y_a.unwrap_or(G1Affine::zero()),
    ]
    .map(&mut slot);
    // of a second auditor: its key, its copy, `a7`
    let second = match (p.second, c.c_a2, s.a7) {
        (Some((y_c, _)), Some(c_a2), Some(a7)) => Some([y_c, c_a2, a7].map(&mut slot)),
        _ => None,
    };
    let mut legs = vec![];
    let mut eqs = vec![((TaxEq::L1, 0), vec![(SLOT_G, s.z_s), (a1, -one), (d_w, -e)])];
    for (j, ((y, _), (c, l))) in p.legs.iter().zip(c.legs.iter().zip(&s.legs)).enumerate() {
        let [y, cw, c_a, d_a, v, a2, a3, a4, a6] =
            [*y, c.c, c.c_a, c.d_a, c.v, l.a2, l.a3, l.a4, l.a6].map(&mut slot);
        legs.push(v);
        eqs.push((
            (TaxEq::L2, j),
            vec![(SLOT_G, l.z_v), (y, s.z_s), (a2, -one), (cw, -e)],
        ));
        if j < p.t_legs() {
            eqs.push(((TaxEq::L3, j), vec![(SLOT_G, l.z_t), (a3, -one), (d_a, -e)]));
        }
        if p.copies() {
            eqs.push((
                (TaxEq::L4, j),
                vec![(SLOT_G, l.z_v), (y_a, l.z_t), (a4, -one), (c_a, -e)],
            ));
        }
        if let Some([y_c, c_a2, a7]) = second.filter(|_| j == 0) {
            let terms = vec![(SLOT_G, l.z_v), (y_c, l.z_t), (a7, -one), (c_a2, -e)];
            match eqs.last_mut().filter(|_| skip.own_weight) {
                Some((_, before)) => before.extend(terms),
                None => eqs.push(((TaxEq::L7, 0), terms)),
            }
        }
        eqs.push((
            (TaxEq::L6, j),
            vec![(SLOT_G, l.z_v), (SLOT_HB, l.z_g), (a6, -one), (v, -e)],
        ));
    }
    let z_w: Fr = if skip.l5_leg0 {
        s.legs[0].z_v
    } else {
        s.legs.iter().map(|l| l.z_v).sum()
    };
    eqs.push((
        (TaxEq::L5, 0),
        vec![
            (b1, z_w),
            (b2, s.z_r0),
            (b3, s.z_r1),
            (a5, -one),
            (ccp_w, -e),
        ],
    ));
    eqs.retain(|(name, _)| skip.eq != Some(name.0));
    Ok(Equations {
        state: state_of(&rec),
        points,
        eqs,
        legs,
    })
}

/// Test only: the link alone (no PLONK proof, no opening proof), and its equations one by one.
#[cfg(feature = "test-hooks")]
pub mod link {
    use super::*;
    use crate::sigma::lc;
    use rand_chacha::rand_core::SeedableRng;

    /// A credit of `v` with its link over any digest and any `w` in `cCpW`, from a seed.
    pub fn prove(
        p: &Parties,
        digest: &[u8; 32],
        v: &[Fr],
        w: Fr,
        seed: u64,
        forge: &TaxForge,
    ) -> Result<(TaxCredit, TaxSigma, Trace), SigmaError> {
        if !forge.unchecked {
            p.check()?;
        }
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut tr = Trace::default();
        let r = (Fr::rand(&mut rng), Fr::rand(&mut rng));
        let ccp = crate::plonk::cp::commit(w, r.0, r.1, &p.bases);
        let v = Zeroizing::new(v.to_vec());
        let x = LinkSecrets::draw(v, p.t_legs(), &mut rng, &mut tr, forge);
        let credit = x.credit(p, ccp, forge);
        let (sigma, _) = prove_link(p, digest, &credit, &x, r, &mut rng, &mut tr, forge)?;
        Ok((credit, sigma, tr))
    }

    /// The equations that do not hold, each checked alone; an error when the link is refused before them.
    pub fn failures(
        p: &Parties,
        digest: &[u8; 32],
        c: &TaxCredit,
        s: &TaxSigma,
        skip: &TaxSkip,
    ) -> Result<Vec<(TaxEq, usize)>, SigmaError> {
        p.recipients().or_else(|e| match skip.recipients {
            true => Ok(()),
            false => Err(e),
        })?;
        let e = equations(p, digest, c, s, skip)?;
        let at = [&[gen(), hb()][..], &e.points].concat();
        let holds = |terms: &[(usize, Fr)]| {
            let (p, k): (Vec<_>, Vec<_>) = terms.iter().map(|(i, k)| (at[*i], *k)).unzip();
            lc(&p, &k).is_zero()
        };
        Ok(e.eqs
            .iter()
            .filter(|(_, t)| !holds(t))
            .map(|(n, _)| *n)
            .collect())
    }

    /// The equations of a link in the merged check's order: the `i`-th has the fold weight `ρ^i`.
    pub fn order(
        p: &Parties,
        digest: &[u8; 32],
        c: &TaxCredit,
        s: &TaxSigma,
    ) -> Result<Vec<(TaxEq, usize)>, SigmaError> {
        let e = equations(p, digest, c, s, &TaxSkip::default())?;
        Ok(e.eqs.iter().map(|(n, _)| *n).collect())
    }

    /// The transcript of a link: every absorb, every state, `e`.
    pub fn record(p: &Parties, digest: &[u8; 32], c: &TaxCredit, s: &TaxSigma) -> Record {
        transcript(p, digest, c, s).1
    }
}
