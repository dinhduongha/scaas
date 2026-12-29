//! Bulletproofs range proof (Bünz et al. 2018 §4.2 + inner-product argument), byte-exact per
//! zether-design §8–§9. Proves `V = [v]G + [γ]Hb` with `v ∈ [0, 2^n)`, `n ∈ {32, 64, 128}`.
//! Challenges come from the caller's transcript so Sigma + both range proofs share one. `V` is the caller's: a commitment it
//! formed itself (shifted or combined, ZTX-0013) is proven with the blinding it supplies, and nothing here absorbs `V`.

use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};

use zeroize::Zeroizing;

use crate::curve::{
    decode_point, decode_scalar, encode_point, encode_scalar, generator, point_len, Fr, ZCurve, G,
};
use crate::nonce::Nonces;
use crate::transcript::Transcript;
use crate::ZError;

/// The built width: what [`Gens::new`] and [`Gens::blob`] hold.
pub const NMAX: usize = 64;
/// The width of [`Gens::wide`] (ZTX-0013): the bound proofs of a taxed payment.
pub const NMAX_EXT: usize = 128;

/// Generators (zether-design §3): `g` = curve generator, `h` = `Hb` (label `"h"`), `u` = `U`,
/// `gs`/`hs` = `G_i`/`H_i`, `i < 64` ([`Gens::wide`]: `i < 128`); a narrower proof uses the prefix.
#[derive(Clone)]
pub struct Gens<C: ZCurve> {
    pub g: G<C>,
    pub h: G<C>,
    pub u: G<C>,
    pub gs: Vec<G<C>>,
    pub hs: Vec<G<C>>,
}

impl<C: ZCurve> Gens<C> {
    pub fn new() -> Self {
        Self {
            g: generator::<C>(),
            h: C::gen(b"h", 0),
            u: C::gen(b"U", 0),
            gs: (0..NMAX as u32).map(|i| C::gen(b"G", i)).collect(),
            hs: (0..NMAX as u32).map(|i| C::gen(b"H", i)).collect(),
        }
    }

    /// The 128-wide list: [`Gens::new`], then `G_64 … G_127` and `H_64 … H_127`, derived by the same labels.
    pub fn wide() -> Self {
        let mut g = Self::new();
        let ext = NMAX as u32..NMAX_EXT as u32;
        g.gs.extend(ext.clone().map(|i| C::gen(b"G", i)));
        g.hs.extend(ext.map(|i| C::gen(b"H", i)));
        g
    }

    /// `Hb ‖ U ‖ G_0 … G_63 ‖ H_0 … H_63` — the verifier's SSTORE2 blob, the same from [`Gens::new`] and [`Gens::wide`].
    pub fn blob(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(130 * point_len::<C>());
        for p in [&self.h, &self.u]
            .into_iter()
            .chain(self.gs.iter().take(NMAX))
            .chain(self.hs.iter().take(NMAX))
        {
            b.extend_from_slice(&encode_point::<C>(p));
        }
        b
    }

    /// `G_64 … G_127 ‖ H_64 … H_127` (128 points): the second store's own serialization (ZTX-0013), never joined to
    /// [`Gens::blob`].
    pub fn blob_ext() -> Vec<u8> {
        [b"G", b"H"]
            .into_iter()
            .flat_map(|l| (NMAX as u32..NMAX_EXT as u32).map(move |i| C::gen(l, i)))
            .flat_map(|p| encode_point::<C>(&p))
            .collect()
    }

    /// The 128-wide list read back from the two stores in the slot order of ZTX-0013: `G_0 … G_63` from `blob` (points 2 to
    /// 65), `G_64 … G_127` from `ext` (0 to 63), `H_0 … H_63` from `blob` (66 to 129), `H_64 … H_127` from `ext` (64 to 127).
    /// It checks lengths and points, not whose they are: the caller has compared both blobs' keccak-256 with their pinned
    /// hashes first (under other points a commitment opens to any value and a verified proof proves nothing).
    pub fn from_blobs(blob: &[u8], ext: &[u8]) -> Result<Self, ZError> {
        let pl = point_len::<C>();
        if blob.len() != (2 + 2 * NMAX) * pl || ext.len() != 2 * (NMAX_EXT - NMAX) * pl {
            return Err(ZError::BadPoint("generator blob length"));
        }
        let read = |b: &[u8]| -> Result<Vec<G<C>>, ZError> {
            b.chunks_exact(pl).map(decode_point::<C>).collect()
        };
        let (b, e) = (read(blob)?, read(ext)?);
        let (e_g, e_h) = e.split_at(NMAX_EXT - NMAX);
        Ok(Self {
            g: generator::<C>(),
            h: b[0],
            u: b[1],
            gs: [&b[2..2 + NMAX], e_g].concat(),
            hs: [&b[2 + NMAX..], e_h].concat(),
        })
    }
}

impl<C: ZCurve> Default for Gens<C> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RangeProof<C: ZCurve> {
    pub a: G<C>,
    pub s: G<C>,
    pub t1: G<C>,
    pub t2: G<C>,
    pub ls: Vec<G<C>>,
    pub rs: Vec<G<C>>,
    pub taux: Fr<C>,
    pub mu: Fr<C>,
    pub t_hat: Fr<C>,
    pub ipa_a: Fr<C>,
    pub ipa_b: Fr<C>,
}

impl<C: ZCurve> RangeProof<C> {
    /// `A ‖ S ‖ T1 ‖ T2 ‖ L_1 ‖ R_1 ‖ … ‖ L_k ‖ R_k ‖ τ_x ‖ μ ‖ t̂ ‖ a ‖ b`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        for p in [&self.a, &self.s, &self.t1, &self.t2] {
            b.extend_from_slice(&encode_point::<C>(p));
        }
        for (l, r) in self.ls.iter().zip(&self.rs) {
            b.extend_from_slice(&encode_point::<C>(l));
            b.extend_from_slice(&encode_point::<C>(r));
        }
        for s in [&self.taux, &self.mu, &self.t_hat, &self.ipa_a, &self.ipa_b] {
            b.extend_from_slice(&encode_scalar::<C>(s));
        }
        b
    }

    /// `(4 + 2k)P + 160`, `k` = [`rounds`] (BLS12-381: 2,208 B at 64, 2,464 B at 128).
    pub fn wire_len(n: usize) -> usize {
        (4 + 2 * rounds(n)) * point_len::<C>() + 160
    }

    pub fn decode(n: usize, b: &[u8]) -> Result<Self, ZError> {
        if b.len() != Self::wire_len(n) {
            return Err(ZError::BadProof("range proof length"));
        }
        let pl = point_len::<C>();
        let pt = |i: usize| decode_point::<C>(&b[i * pl..(i + 1) * pl]);
        let k = rounds(n);
        let off = (4 + 2 * k) * pl;
        let sc = |i: usize| decode_scalar::<C>(&b[off + 32 * i..off + 32 * i + 32]);
        Ok(Self {
            a: pt(0)?,
            s: pt(1)?,
            t1: pt(2)?,
            t2: pt(3)?,
            ls: (0..k).map(|j| pt(4 + 2 * j)).collect::<Result<_, _>>()?,
            rs: (0..k).map(|j| pt(5 + 2 * j)).collect::<Result<_, _>>()?,
            taux: sc(0)?,
            mu: sc(1)?,
            t_hat: sc(2)?,
            ipa_a: sc(3)?,
            ipa_b: sc(4)?,
        })
    }
}

/// The inner-product rounds of width `n`, a power of two: 5, 6 or 7.
fn rounds(n: usize) -> usize {
    n.trailing_zeros() as usize
}

/// A width this module proves, with the generators for it.
fn check_width<C: ZCurve>(gens: &Gens<C>, n: usize) -> Result<(), ZError> {
    if !matches!(n, 32 | 64 | 128) {
        return Err(ZError::BadStatement("range proof width"));
    }
    if gens.gs.len() < n || gens.hs.len() < n {
        return Err(ZError::Generators("fewer than the range proof's width"));
    }
    Ok(())
}

/// `be4(n) ‖ A ‖ S`: the width is absorbed, so a proof of one width never stands in for another (ZTX-0013).
fn absorb_as<C: ZCurve>(tr: &mut Transcript, n: usize, a: &G<C>, s: &G<C>) {
    let mut d = (n as u32).to_be_bytes().to_vec();
    d.extend(encode_point::<C>(a));
    d.extend(encode_point::<C>(s));
    tr.absorb("bp.AS", &d);
}

fn powers<C: ZCurve>(x: Fr<C>, n: usize) -> Vec<Fr<C>> {
    let mut v = Vec::with_capacity(n);
    let mut cur = Fr::<C>::one();
    for _ in 0..n {
        v.push(cur);
        cur *= x;
    }
    v
}

fn inner<C: ZCurve>(a: &[Fr<C>], b: &[Fr<C>]) -> Fr<C> {
    a.iter().zip(b).map(|(x, y)| *x * y).sum()
}

pub(crate) fn msm<C: ZCurve>(bases: &[G<C>], scalars: &[Fr<C>]) -> G<C> {
    G::<C>::msm(&G::<C>::normalize_batch(bases), scalars).expect("equal lengths")
}

/// Challenge that the verifier rejects when zero; the prover fails the same way
/// (probability ~2^-254, the caller retries with fresh nonces).
pub(crate) fn nz_challenge<C: ZCurve>(tr: &mut Transcript, label: &str) -> Result<Fr<C>, ZError> {
    let c = tr.challenge::<C>(label);
    if c.is_zero() {
        return Err(ZError::Verify("zero challenge"));
    }
    Ok(c)
}

/// `v < 2^n` as a field element.
pub fn in_range<C: ZCurve>(v: &Fr<C>, n: usize) -> bool {
    // no bit vector: `to_bits_le` allocates one and frees it, and each block it grew out of, unwiped (Codex U2-1)
    let k = Zeroizing::new(v.into_bigint());
    (n..Fr::<C>::MODULUS_BIT_SIZE as usize).all(|i| !k.get_bit(i))
}

/// Prove `v ∈ [0, 2^n)`. Refuses an out-of-range witness.
pub fn prove<C: ZCurve>(
    tr: &mut Transcript,
    gens: &Gens<C>,
    n: usize,
    v: &Fr<C>,
    gamma: &Fr<C>,
    nonces: &mut Nonces,
) -> Result<RangeProof<C>, ZError> {
    if !in_range::<C>(v, n) {
        return Err(ZError::OutOfRange);
    }
    prove_low_bits(tr, gens, n, v, gamma, nonces)
}

/// [`prove`] without the witness range check: the bits are the low `n` bits of `v`. The crate's own Σ provers use it after
/// their checks; outside the crate it exists only under the test-only feature `test-hooks`, where a cheating prover's proof
/// is shown to be rejected.
#[cfg(feature = "test-hooks")]
pub fn prove_unchecked<C: ZCurve>(
    tr: &mut Transcript,
    gens: &Gens<C>,
    n: usize,
    v: &Fr<C>,
    gamma: &Fr<C>,
    nonces: &mut Nonces,
) -> Result<RangeProof<C>, ZError> {
    prove_low_bits(tr, gens, n, v, gamma, nonces)
}

/// The proof over the low `n` bits of `v`: valid exactly when `v < 2^n`, which the caller has checked.
pub(crate) fn prove_low_bits<C: ZCurve>(
    tr: &mut Transcript,
    gens: &Gens<C>,
    n: usize,
    v: &Fr<C>,
    gamma: &Fr<C>,
    nonces: &mut Nonces,
) -> Result<RangeProof<C>, ZError> {
    check_width(gens, n)?;
    // Early audit CZT-3: the bits of `v` and every vector derived from them or from the nonces are wiped on every exit
    // (`Zeroizing`); scalar copies on the stack are not (`TransferWitness`'s note).
    let one = Fr::<C>::one();
    let bits = Zeroizing::new(v.into_bigint());
    let a_l: Zeroizing<Vec<Fr<C>>> = Zeroizing::new(
        (0..n)
            .map(|i| {
                if bits.get_bit(i) {
                    one
                } else {
                    Fr::<C>::zero()
                }
            })
            .collect(),
    );
    let a_r: Zeroizing<Vec<Fr<C>>> = Zeroizing::new(a_l.iter().map(|b| *b - one).collect());
    let (gs, hs) = (&gens.gs[..n], &gens.hs[..n]);

    let blinds: Zeroizing<[Fr<C>; 4]> = Zeroizing::new(std::array::from_fn(|_| nonces.next::<C>()));
    let [alpha, rho, tau1, tau2] = &*blinds;
    let s_l: Zeroizing<Vec<Fr<C>>> = Zeroizing::new((0..n).map(|_| nonces.next::<C>()).collect());
    let s_r: Zeroizing<Vec<Fr<C>>> = Zeroizing::new((0..n).map(|_| nonces.next::<C>()).collect());
    let a = gens.h * alpha + msm(gs, &a_l) + msm(hs, &a_r);
    let s = gens.h * rho + msm(gs, &s_l) + msm(hs, &s_r);
    absorb_as::<C>(tr, n, &a, &s);
    let y = nz_challenge::<C>(tr, "bp.y")?;
    let z = nz_challenge::<C>(tr, "bp.z")?;

    let yn = powers::<C>(y, n);
    let twon = powers::<C>(Fr::<C>::from(2u64), n);
    let z2 = z * z;
    let l0: Zeroizing<Vec<Fr<C>>> = Zeroizing::new(a_l.iter().map(|x| *x - z).collect());
    let l1 = &s_l;
    let r0: Zeroizing<Vec<Fr<C>>> = Zeroizing::new(
        (0..n)
            .map(|i| yn[i] * (a_r[i] + z) + z2 * twon[i])
            .collect(),
    );
    let r1: Zeroizing<Vec<Fr<C>>> = Zeroizing::new((0..n).map(|i| yn[i] * s_r[i]).collect());
    let t1 = inner::<C>(&l0, &r1) + inner::<C>(l1, &r0);
    let t2 = inner::<C>(l1, &r1);
    let t1p = gens.g * t1 + gens.h * tau1;
    let t2p = gens.g * t2 + gens.h * tau2;
    let mut d = encode_point::<C>(&t1p);
    d.extend(encode_point::<C>(&t2p));
    tr.absorb("bp.T", &d);
    let x = nz_challenge::<C>(tr, "bp.x")?;

    let l: Vec<Fr<C>> = (0..n).map(|i| l0[i] + l1[i] * x).collect();
    let r: Vec<Fr<C>> = (0..n).map(|i| r0[i] + r1[i] * x).collect();
    let t_hat = inner::<C>(&l, &r);
    let taux = *tau2 * x * x + *tau1 * x + z2 * gamma;
    let mu = *alpha + *rho * x;
    let mut d = encode_scalar::<C>(&taux).to_vec();
    d.extend(encode_scalar::<C>(&mu));
    d.extend(encode_scalar::<C>(&t_hat));
    tr.absorb("bp.t", &d);
    let w = nz_challenge::<C>(tr, "bp.w")?;
    let q = gens.u * w;

    // IPA with H'_i = [y^{-i}]H_i.
    let yinvn = powers::<C>(y.inverse().expect("y != 0"), n);
    let mut gv: Vec<G<C>> = gs.to_vec();
    let mut hv: Vec<G<C>> = hs.iter().zip(&yinvn).map(|(h, s)| *h * s).collect();
    let (mut av, mut bv) = (Zeroizing::new(l), Zeroizing::new(r));
    let (mut ls, mut rs) = (vec![], vec![]);
    while av.len() > 1 {
        let m = av.len() / 2;
        let (a_lo, a_hi) = av.split_at(m);
        let (b_lo, b_hi) = bv.split_at(m);
        let (g_lo, g_hi) = gv.split_at(m);
        let (h_lo, h_hi) = hv.split_at(m);
        let lp = msm(g_hi, a_lo) + msm(h_lo, b_hi) + q * inner::<C>(a_lo, b_hi);
        let rp = msm(g_lo, a_hi) + msm(h_hi, b_lo) + q * inner::<C>(a_hi, b_lo);
        let mut d = encode_point::<C>(&lp);
        d.extend(encode_point::<C>(&rp));
        tr.absorb("ipa.LR", &d);
        let u = nz_challenge::<C>(tr, "ipa.u")?;
        let ui = u.inverse().expect("u != 0");
        let na = Zeroizing::new((0..m).map(|i| a_lo[i] * u + a_hi[i] * ui).collect());
        let nb = Zeroizing::new((0..m).map(|i| b_lo[i] * ui + b_hi[i] * u).collect());
        let ng = (0..m).map(|i| g_lo[i] * ui + g_hi[i] * u).collect();
        let nh = (0..m).map(|i| h_lo[i] * u + h_hi[i] * ui).collect();
        ls.push(lp);
        rs.push(rp);
        (av, bv, gv, hv) = (na, nb, ng, nh);
    }
    Ok(RangeProof {
        a,
        s,
        t1: t1p,
        t2: t2p,
        ls,
        rs,
        taux,
        mu,
        t_hat,
        ipa_a: av[0],
        ipa_b: bv[0],
    })
}

/// The two verification equations of one range proof as scalars on their points, `V`'s own terms left to the caller: the
/// merged check of a taxed payment (ZTX-0014) puts them on the slots of one MSM, [`verify`] checks each alone.
pub(crate) struct Equations<C: ZCurve> {
    /// BP-1 on `G`, `Hb`, `V`, `T1`, `T2`.
    pub bp1: [Fr<C>; 5],
    /// BP-2 on `G_i`, `H_i`.
    pub g: Vec<Fr<C>>,
    pub h: Vec<Fr<C>>,
    /// BP-2 on `S`, `Hb`, `U` (`A` has 1).
    pub s: Fr<C>,
    pub hb: Fr<C>,
    pub u: Fr<C>,
    /// BP-2 on `L_j`, `R_j`.
    pub lr: Vec<[Fr<C>; 2]>,
}

/// The equations of BP-1 and BP-2 (§8.2). Absorbs exactly what the prover absorbed.
pub(crate) fn equations<C: ZCurve>(
    tr: &mut Transcript,
    n: usize,
    p: &RangeProof<C>,
) -> Result<Equations<C>, ZError> {
    let k = rounds(n);
    if !matches!(n, 32 | 64 | 128) || p.ls.len() != k || p.rs.len() != k {
        return Err(ZError::Verify("range proof shape"));
    }
    absorb_as::<C>(tr, n, &p.a, &p.s);
    let y = nz_challenge::<C>(tr, "bp.y")?;
    let z = nz_challenge::<C>(tr, "bp.z")?;
    let mut d = encode_point::<C>(&p.t1);
    d.extend(encode_point::<C>(&p.t2));
    tr.absorb("bp.T", &d);
    let x = nz_challenge::<C>(tr, "bp.x")?;
    let mut d = encode_scalar::<C>(&p.taux).to_vec();
    d.extend(encode_scalar::<C>(&p.mu));
    d.extend(encode_scalar::<C>(&p.t_hat));
    tr.absorb("bp.t", &d);
    let w = nz_challenge::<C>(tr, "bp.w")?;
    let mut us = Vec::with_capacity(k);
    for j in 0..k {
        let mut d = encode_point::<C>(&p.ls[j]);
        d.extend(encode_point::<C>(&p.rs[j]));
        tr.absorb("ipa.LR", &d);
        us.push(nz_challenge::<C>(tr, "ipa.u")?);
    }

    let yn = powers::<C>(y, n);
    let twon = powers::<C>(Fr::<C>::from(2u64), n);
    let z2 = z * z;
    let sum_y: Fr<C> = yn.iter().sum();
    let sum_2: Fr<C> = twon.iter().sum();
    let delta = (z - z2) * sum_y - z2 * z * sum_2;

    let uinv: Vec<Fr<C>> = us.iter().map(|v| v.inverse().expect("u != 0")).collect();
    let mut s = vec![Fr::<C>::one(); n];
    for (i, si) in s.iter_mut().enumerate() {
        for j in 0..k {
            *si *= if (i >> (k - 1 - j)) & 1 == 1 {
                us[j]
            } else {
                uinv[j]
            };
        }
    }
    let yinvn = powers::<C>(y.inverse().expect("y != 0"), n);
    Ok(Equations {
        // BP-1  [t̂ − δ]G + [τ_x]Hb − [z²]V − [x]T1 − [x²]T2 == O
        bp1: [p.t_hat - delta, p.taux, -z2, -x, -(x * x)],
        // BP-2  A + [x]S + Σ[−z − a·s_i]G_i + Σ[z + y^{-i}(z²2^i − b·s_i⁻¹)]H_i − [μ]Hb
        //       + [w(t̂ − ab)]U + Σ[u_j²]L_j + Σ[u_j⁻²]R_j == O
        g: s.iter().map(|s| -z - p.ipa_a * s).collect(),
        // s_i^{-1} = s_{n-1-i}
        h: (0..n)
            .map(|i| z + yinvn[i] * (z2 * twon[i] - p.ipa_b * s[n - 1 - i]))
            .collect(),
        s: x,
        hb: -p.mu,
        u: w * (p.t_hat - p.ipa_a * p.ipa_b),
        lr: us
            .iter()
            .zip(&uinv)
            .map(|(u, ui)| [*u * u, *ui * ui])
            .collect(),
    })
}

/// Verify against commitment `v_com`, each of [`equations`] alone.
pub fn verify<C: ZCurve>(
    tr: &mut Transcript,
    gens: &Gens<C>,
    n: usize,
    v_com: &G<C>,
    p: &RangeProof<C>,
) -> Result<(), ZError> {
    check_width(gens, n)?;
    let e = equations::<C>(tr, n, p)?;
    if !msm::<C>(&[gens.g, gens.h, *v_com, p.t1, p.t2], &e.bp1).is_zero() {
        return Err(ZError::Verify("range proof: BP-1 (t_hat)"));
    }
    let mut bases = [&gens.gs[..n], &gens.hs[..n]].concat();
    let mut scalars = [e.g, e.h].concat();
    bases.extend([p.a, p.s, gens.h, gens.u]);
    scalars.extend([Fr::<C>::one(), e.s, e.hb, e.u]);
    for ((l, r), lr) in p.ls.iter().zip(&p.rs).zip(&e.lr) {
        bases.extend([*l, *r]);
        scalars.extend(lr);
    }
    if !msm(&bases, &scalars).is_zero() {
        return Err(ZError::Verify("range proof: BP-2 (inner product)"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::Bls12381;
    #[cfg(feature = "bn254")]
    use crate::curve::Bn254;
    use ark_ff::UniformRand;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn stmt<C: ZCurve>(vc: &G<C>, tag: &[u8]) -> Transcript {
        let mut tr = Transcript::new();
        tr.absorb("statement", tag);
        tr.absorb("V", &encode_point::<C>(vc));
        tr
    }

    fn setup<C: ZCurve>(gens: &Gens<C>, n: usize, v: Fr<C>) -> (G<C>, RangeProof<C>) {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let gamma = Fr::<C>::rand(&mut rng);
        let vc = gens.g * v + gens.h * gamma;
        let mut nonces = Nonces::new(b"t", &mut rng).unwrap();
        (
            vc,
            prove_low_bits(&mut stmt::<C>(&vc, b"s"), gens, n, &v, &gamma, &mut nonces).unwrap(),
        )
    }

    fn check<C: ZCurve>(
        gens: &Gens<C>,
        n: usize,
        vc: &G<C>,
        p: &RangeProof<C>,
    ) -> Result<(), ZError> {
        verify(&mut stmt::<C>(vc, b"s"), gens, n, vc, p)
    }

    fn suite<C: ZCurve>() {
        let g = Gens::<C>::new();
        for n in [32usize, 64] {
            let max = if n == 32 { u32::MAX as u64 } else { u64::MAX };
            for v in [0u64, 1, 12345, max] {
                let (vc, p) = setup::<C>(&g, n, Fr::<C>::from(v));
                check(&g, n, &vc, &p).unwrap();
                let enc = p.encode();
                assert_eq!(enc.len(), RangeProof::<C>::wire_len(n));
                assert!(RangeProof::<C>::decode(n, &enc).unwrap() == p);
            }
            // >= 2^n and negative: the honest prover refuses, a cheating proof fails.
            for bad in [Fr::<C>::from(1u128 << n), -Fr::<C>::one()] {
                let mut rng = ChaCha20Rng::seed_from_u64(1);
                let mut nn = Nonces::new(b"t", &mut rng).unwrap();
                let r = prove(
                    &mut Transcript::new(),
                    &g,
                    n,
                    &bad,
                    &Fr::<C>::one(),
                    &mut nn,
                );
                assert!(matches!(r, Err(ZError::OutOfRange)));
                let (vc, p) = setup::<C>(&g, n, bad);
                assert!(check(&g, n, &vc, &p).is_err());
            }
        }
        // Tampering: every element of the proof.
        let (vc, p) = setup::<C>(&g, 32, Fr::<C>::from(77u64));
        let (gen, one) = (g.g, Fr::<C>::one());
        let tampers: Vec<fn(&mut RangeProof<C>, G<C>, Fr<C>)> = vec![
            |t, p, _| t.a += p,
            |t, p, _| t.s += p,
            |t, p, _| t.t1 += p,
            |t, p, _| t.t2 += p,
            |t, _, s| t.taux += s,
            |t, _, s| t.mu += s,
            |t, _, s| t.t_hat += s,
            |t, p, _| t.ls[2] += p,
            |t, p, _| t.rs[4] += p,
            |t, _, s| t.ipa_a += s,
            |t, _, s| t.ipa_b += s,
        ];
        for f in tampers {
            let mut t = p.clone();
            f(&mut t, gen, one);
            assert!(check(&g, 32, &vc, &t).is_err());
        }
        // Tampered commitment; proof bound to a different statement; wrong n.
        assert!(check(&g, 32, &(vc + gen), &p).is_err());
        assert!(verify(&mut stmt::<C>(&vc, b"other"), &g, 32, &vc, &p).is_err());
        assert!(check(&g, 64, &vc, &p).is_err());
    }

    #[cfg(feature = "bn254")]
    #[test]
    fn bulletproofs_bn254() {
        suite::<Bn254>();
    }

    #[test]
    fn bulletproofs_bls12_381() {
        suite::<Bls12381>();
    }

    /// ZTX-0013: a single value at 128 bits, seven rounds, its edges; the two widths' wire lengths; what an honest prover
    /// refuses. A commitment the caller formed (`[3]V_a − [k]G`) with the blinding it computed, on a transcript state it was
    /// handed.
    #[test]
    fn range_128_roundtrip() {
        type C = Bls12381;
        let g = Gens::<C>::wide();
        assert_eq!(RangeProof::<C>::wire_len(64), 2_208);
        assert_eq!(RangeProof::<C>::wire_len(128), 2_464);
        for v in [0u128, 1, u64::MAX as u128 + 1, u128::MAX] {
            let (vc, p) = setup::<C>(&g, 128, Fr::<C>::from(v));
            assert_eq!(p.ls.len(), 7);
            check(&g, 128, &vc, &p).unwrap();
            let enc = p.encode();
            assert!(RangeProof::<C>::decode(128, &enc).unwrap() == p);
            for short in [0, 1, enc.len() - 1] {
                assert!(RangeProof::<C>::decode(128, &enc[..short]).is_err());
            }
            assert!(check(&g, 128, &(vc + g.g), &p).is_err());
        }
        // the 64-wide list has no 128-bit proof: an error on both sides, no panic
        let (vc, p) = setup::<C>(&g, 128, Fr::<C>::from(9u64));
        assert!(check(&Gens::<C>::new(), 128, &vc, &p).is_err());
        assert!(check(&g, 256, &vc, &p).is_err());

        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let (a, ga) = (1u64 << 60, Fr::<C>::rand(&mut rng));
        let va = g.g * Fr::<C>::from(a) + g.h * ga;
        let (three, k) = (Fr::<C>::from(3u64), Fr::<C>::from(5u64));
        let formed = va * three - g.g * k;
        let st = stmt::<C>(&va, b"s").state();
        let mut nn = Nonces::new(b"t", &mut rng).unwrap();
        let v = Fr::<C>::from(3 * a as u128 - 5);
        let p = prove(
            &mut Transcript::from_state(st),
            &g,
            128,
            &v,
            &(ga * three),
            &mut nn,
        )
        .unwrap();
        verify(&mut Transcript::from_state(st), &g, 128, &formed, &p).unwrap();
        assert!(check(&g, 128, &formed, &p).is_err(), "another state");
        assert!(verify(&mut Transcript::from_state(st), &g, 128, &va, &p).is_err());
    }

    /// `2^128` and a negative value: the honest prover refuses each, and a proof over their low bits is rejected.
    #[test]
    fn range_128_rejects_2pow128() {
        type C = Bls12381;
        let g = Gens::<C>::wide();
        let top = Fr::<C>::from(u128::MAX);
        let (vc, p) = setup::<C>(&g, 128, top);
        check(&g, 128, &vc, &p).unwrap();
        for bad in [top + Fr::<C>::one(), -Fr::<C>::one()] {
            let mut nn = Nonces::new(b"t", &mut ChaCha20Rng::seed_from_u64(1)).unwrap();
            let r = prove(
                &mut Transcript::new(),
                &g,
                128,
                &bad,
                &Fr::<C>::one(),
                &mut nn,
            );
            assert!(matches!(r, Err(ZError::OutOfRange)));
            let (vc, p) = setup::<C>(&g, 128, bad);
            assert!(check(&g, 128, &vc, &p).is_err());
        }
    }

    /// `be4(n)` leads `"bp.AS"` on both sides, so the first challenge of a 64-bit proof is not that of a 128-bit one over
    /// the same `A` and `S`.
    #[test]
    fn range_width_in_transcript() {
        type C = Bls12381;
        let g = Gens::<C>::wide();
        for n in [64usize, 128] {
            let (vc, p) = setup::<C>(&g, n, Fr::<C>::from(7u64));
            let mut tr = stmt::<C>(&vc, b"s");
            let start = tr.ops.len();
            verify(&mut tr, &g, n, &vc, &p).unwrap();
            let crate::transcript::Op::Absorb { label, data } = &tr.ops[start] else {
                panic!("the proof starts with an absorb");
            };
            assert_eq!(label, "bp.AS");
            assert_eq!(
                data[..],
                [
                    &(n as u32).to_be_bytes()[..],
                    &encode_point::<C>(&p.a),
                    &encode_point::<C>(&p.s)
                ]
                .concat(),
                "the width is absorbed"
            );
        }
        let (vc, p) = setup::<C>(&g, 64, Fr::<C>::from(7u64));
        let y = |n| {
            let mut tr = stmt::<C>(&vc, b"s");
            absorb_as::<C>(&mut tr, n, &p.a, &p.s);
            tr.challenge::<C>("bp.y")
        };
        assert_ne!(y(64), y(128));
        assert!(RangeProof::<C>::decode(128, &p.encode()).is_err());
        assert!(check(&g, 128, &vc, &p).is_err());
    }

    /// The vector file of the extension (`zether-cli tax-vectors`): the points, the hash of `blob_ext()`, the merged order.
    fn ext_file() -> serde_json::Value {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../smartcontracts/vectors/zether/generators_ext_bls12381.json"
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// ZTX-0013: the 128-wide list starts with the built 64; `blob()` and its hash are the built ones from either list; the
    /// extension has its own bytes and its own pinned hash.
    #[test]
    fn tax_generators_prefix() {
        type C = Bls12381;
        let (g, w) = (Gens::<C>::new(), Gens::<C>::wide());
        assert_eq!((g.gs.len(), w.gs.len(), w.hs.len()), (64, 128, 128));
        assert!(w.gs[..64] == g.gs && w.hs[..64] == g.hs && w.h == g.h && w.u == g.u);
        assert_eq!(w.blob(), g.blob(), "blob() is the built one");
        assert_eq!(g.blob().len(), 16_640);
        let keccak = |b: &[u8]| hex::encode(crate::curve::keccak256(b));
        assert_eq!(
            keccak(&w.blob()),
            "092c963ae2d7fb947435cdd0a51d5bb581eb870ae4c1070683c6908b0d2c1708"
        );
        let ext = Gens::<C>::blob_ext();
        assert_eq!(ext.len(), 16_384);
        assert_eq!(
            keccak(&ext),
            "486c723b8581893925021b13a152f47a2d40159981970362a56fefb0ef6b07af"
        );
        let f = ext_file();
        assert_eq!(f["blobExtKeccak"], format!("0x{}", keccak(&ext)));
        for (l, at) in [("G", 0), ("H", 64)] {
            for i in 0..64 {
                let enc = &ext[128 * (at + i)..128 * (at + i + 1)];
                assert_eq!(f[l][i], format!("0x{}", hex::encode(enc)), "{l}_{}", 64 + i);
            }
        }
    }

    /// A list shortened by its holder: `blob()` does not panic, and a proof over it is the caller's fault by its own error,
    /// never a verdict on a proof (Codex U2-5, Fable 3).
    #[test]
    fn short_generators_are_the_callers_fault() {
        type C = Bls12381;
        let mut g = Gens::<C>::new();
        let (vc, p) = setup::<C>(&g, 64, Fr::<C>::from(7u64));
        check(&g, 64, &vc, &p).unwrap();
        g.gs.truncate(63);
        assert_eq!(g.blob().len(), 129 * 128);
        assert!(matches!(check(&g, 64, &vc, &p), Err(ZError::Generators(_))));
        let wide = Gens::<C>::wide();
        let (vc, p) = setup::<C>(&wide, 128, Fr::<C>::from(7u64));
        let r = check(&Gens::<C>::new(), 128, &vc, &p);
        assert!(matches!(r, Err(ZError::Generators(_))));
    }

    /// The list rebuilt from the two stores is the derivation, index by index, and the file's runs say where each slot is.
    #[test]
    fn tax_generators_slot_order() {
        type C = Bls12381;
        let (blob, ext) = (Gens::<C>::new().blob(), Gens::<C>::blob_ext());
        let g = Gens::<C>::from_blobs(&blob, &ext).unwrap();
        for i in 0..128u32 {
            assert!(g.gs[i as usize] == <C as ZCurve>::gen(b"G", i), "G_{i}");
            assert!(g.hs[i as usize] == <C as ZCurve>::gen(b"H", i), "H_{i}");
        }
        assert!(g.h == <C as ZCurve>::gen(b"h", 0) && g.u == <C as ZCurve>::gen(b"U", 0));
        assert!(Gens::<C>::from_blobs(&blob[1..], &ext).is_err());
        assert!(Gens::<C>::from_blobs(&blob, &ext[128..]).is_err());
        let merged = [&g.gs[..], &g.hs[..]].concat();
        let f = ext_file();
        let mut slot = 0;
        for run in f["slotOrder"].as_array().unwrap() {
            assert_eq!(run["slot"], slot);
            let from = if run["store"] == "blob" { &blob } else { &ext };
            let (at, n) = (
                run["at"].as_u64().unwrap() as usize,
                run["count"].as_u64().unwrap(),
            );
            for i in 0..n as usize {
                let enc = &from[128 * (at + i)..128 * (at + i + 1)];
                assert_eq!(enc, encode_point::<C>(&merged[slot]), "slot {slot}");
                slot += 1;
            }
        }
        assert_eq!(slot, 256);
    }
}
