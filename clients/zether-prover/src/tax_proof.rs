// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The prover and the reference verifier of `Z_TX_TAX` (spec 2026-12-22-zether-taxed-payment §4): the multi-recipient Σ part
//! over the taxed statement (ZTX-0012), the range proofs of its block (ZTX-0013), one transcript and one merged check
//! (ZTX-0014). The statement and the list are [`crate::tax`]. UNAUDITED.

use ark_ff::{One, Zero};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::bulletproofs::{self as bp, msm, nz_challenge, Gens, RangeProof, NMAX, NMAX_EXT};
use crate::curve::{generator, keccak256, secret_mul, ua_of, Fr, ZCurve, G};
use crate::elgamal::Ciphertext;
use crate::keys::ZetherKey;
use crate::nonce::Nonces;
use crate::tax::{
    fr_of, is_wide, names_auditor, Amounts, Block, Body, Check, Equation, Range, Ranges,
    TaxStatement,
};
use crate::tax_build::{
    check_envelopes, env_hash, seal_envelopes, seed_pay, tax_salt_context, Envelope, EnvelopeSalt,
    EnvelopeTo, PayRef,
};
use crate::transcript::Transcript;
use crate::zether::{
    draw_salt, encrypt_legs, prove_sigma_multi, seal_memo, witness_bytes, Binding, Header,
    MultiTransferProof, MultiTransferWitness, SigmaPoints,
};
use crate::ZError;

/// A proof of `Z_TX_TAX`: a multi-recipient proof at `M = 2` or `3` over the taxed statement, then the bound proofs (rows 5
/// to 7 of the block's list) in order. No length field: the statement's words fix every length.
#[derive(Clone, PartialEq, Eq)]
pub struct TaxProof<C: ZCurve> {
    pub multi: MultiTransferProof<C>,
    pub bounds: Vec<RangeProof<C>>,
}

fn is_bound(r: &&Range) -> bool {
    r.row > 4
}

impl<C: ZCurve> TaxProof<C> {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.multi.encode();
        self.bounds.iter().for_each(|p| b.extend(p.encode()));
        b
    }

    /// `8,992 + 2,944·F` B and 2,208 B or 2,464 B a bound proof (BLS12-381).
    pub fn wire_len(ranges: &Ranges) -> usize {
        let bounds = ranges.iter().filter(is_bound);
        Self::prefix_len(ranges)
            + bounds
                .map(|r| RangeProof::<C>::wire_len(r.width))
                .sum::<usize>()
    }

    /// The prefix to `BP64(b′)`.
    fn prefix_len(ranges: &Ranges) -> usize {
        MultiTransferProof::<C>::wire_len(legs_of(ranges))
    }

    pub fn decode(b: &[u8], ranges: &Ranges) -> Result<Self, ZError> {
        if b.len() != Self::wire_len(ranges) {
            return Err(ZError::BadProof("tax proof length"));
        }
        let (prefix, mut rest) = b.split_at(Self::prefix_len(ranges));
        let multi = MultiTransferProof::decode(prefix, legs_of(ranges))?;
        let mut bounds = Vec::new();
        for r in ranges.iter().filter(is_bound) {
            let (p, tail) = rest.split_at(RangeProof::<C>::wire_len(r.width));
            bounds.push(RangeProof::decode(r.width, p)?);
            rest = tail;
        }
        Ok(Self { multi, bounds })
    }

    /// The range proofs in the list's order.
    fn ranges(&self) -> impl Iterator<Item = &RangeProof<C>> {
        let legs = self.multi.legs.iter().map(|l| &l.bp_v);
        legs.chain([&self.multi.bp_b]).chain(&self.bounds)
    }
}

/// `M` of a list: its rows 1 to 3.
fn legs_of(ranges: &[Range]) -> usize {
    ranges.iter().filter(|r| r.row <= 3).count()
}

fn check_gens<C: ZCurve>(gens: &Gens<C>, ranges: &[Range]) -> Result<usize, ZError> {
    let n = if is_wide(ranges) { NMAX_EXT } else { NMAX };
    if gens.gs.len() < n || gens.hs.len() < n {
        return Err(ZError::Generators(
            "fewer generators than the required proof width",
        ));
    }
    Ok(n)
}

/// Σ and the block's range proofs over the statement's bytes. Each range proof is of the list's combination, value and
/// blinding both formed from the legs' (ZTX-0013: no blinding is drawn). `low_bits`: without the range check of a value, the
/// test hooks' alone.
fn prove_core<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    stmt: &[u8],
    st: &TaxStatement<C>,
    w: &MultiTransferWitness<C>,
    commitments: impl FnOnce(&mut [[G<C>; 5]]),
    low_bits: bool,
    rng: &mut R,
) -> Result<TaxProof<C>, ZError> {
    let ranges = st.block.range_list();
    check_gens(gens, &ranges)?;
    let points = SigmaPoints {
        y_f: st.y_f,
        y_a: st.y_a,
        acc: st.acc,
        d_out: st.d_out,
        legs: &st.legs,
    };
    let (sigma, mut tr, mut n) = prove_sigma_multi(gens, stmt, &points, w, commitments, rng)?;
    let mut proofs = Vec::with_capacity(ranges.len());
    for r in ranges.iter() {
        let v = Zeroizing::new(r.value_fr::<C>(&w.v, &w.b_prime));
        let gamma = Zeroizing::new(r.combine::<C>(&w.gamma_v, &w.gamma_b));
        proofs.push(if low_bits {
            bp::prove_low_bits(&mut tr, gens, r.width, &v, &gamma, &mut n)?
        } else {
            bp::prove(&mut tr, gens, r.width, &v, &gamma, &mut n)?
        });
    }
    let bounds = proofs.split_off(legs_of(&ranges) + 1);
    let bp_b = proofs.pop().ok_or(ZError::BadStatement("no range proof"))?;
    Ok(TaxProof {
        multi: sigma.with_ranges(proofs, bp_b),
        bounds,
    })
}

/// The one MSM of the merged check (CTR-ZTH-0053): a scalar per slot, the next equation's weight a power of `ρ`. Its first
/// slots are the generators', `gi` and `hi` as wide as the block's list needs.
pub(crate) struct Fold<C: ZCurve> {
    points: Vec<G<C>>,
    f: Vec<Fr<C>>,
    rho: Fr<C>,
    w: Fr<C>,
    pub g: usize,
    pub hb: usize,
    u: usize,
    gi: Vec<usize>,
    hi: Vec<usize>,
}

impl<C: ZCurve> Fold<C> {
    pub fn new(gens: &Gens<C>, ranges: &[Range], rho: Fr<C>) -> Result<Self, ZError> {
        let n = check_gens(gens, ranges)?;
        let mut f = Self {
            points: Vec::new(),
            f: Vec::new(),
            rho,
            w: Fr::<C>::one(),
            g: 0,
            hb: 0,
            u: 0,
            gi: Vec::new(),
            hi: Vec::new(),
        };
        [f.g, f.hb, f.u] = f.slots([gens.g, gens.h, gens.u]);
        f.gi = gens.gs[..n].iter().map(|p| f.slot(*p)).collect();
        f.hi = gens.hs[..n].iter().map(|p| f.slot(*p)).collect();
        Ok(f)
    }

    pub fn slot(&mut self, p: G<C>) -> usize {
        self.points.push(p);
        self.f.push(Fr::<C>::zero());
        self.points.len() - 1
    }

    fn slots<const N: usize>(&mut self, p: [G<C>; N]) -> [usize; N] {
        p.map(|p| self.slot(p))
    }

    pub fn equation(&mut self, terms: impl IntoIterator<Item = (usize, Fr<C>)>) {
        for (slot, s) in terms {
            self.f[slot] += self.w * s;
        }
        self.w *= self.rho;
    }

    /// BP-1 and BP-2 of every range proof, in wire order, each over its row's combination of the legs' commitments (slots
    /// `v`; row 4 of `v_b`): what the taxed transfer and the pool's taxed credit fold alike.
    pub fn ranges<'p>(
        &mut self,
        tr: &mut Transcript,
        ranges: &[Range],
        proofs: impl IntoIterator<Item = &'p RangeProof<C>>,
        v: &[usize],
        v_b: Option<usize>,
        skip: Option<Check>,
    ) -> Result<(), ZError>
    where
        C: 'p,
    {
        for (r, p) in ranges.iter().zip(proofs) {
            let e = bp::equations::<C>(tr, r.width, p)?;
            if skip == Some(Check::Range(r.row)) {
                continue;
            }
            let [a, s, t1, t2] = self.slots([p.a, p.s, p.t1, p.t2]);
            let lr: Vec<[usize; 2]> =
                p.ls.iter()
                    .zip(&p.rs)
                    .map(|(l, r)| self.slots([*l, *r]))
                    .collect();
            // BP-1, `V` as its terms on V_0, V_1, V_2, V_b and G
            let [e_g, e_hb, e_v, e_t1, e_t2] = e.bp1;
            let shift = if skip == Some(Check::Shift(r.row)) && r.row <= 3 {
                0
            } else {
                r.g
            };
            let mut terms = vec![
                (self.g, e_g + e_v * fr_of::<C>(shift)),
                (self.hb, e_hb),
                (t1, e_t1),
                (t2, e_t2),
            ];
            terms.extend(v.iter().zip(r.v).map(|(s, k)| (*s, e_v * fr_of::<C>(k))));
            if r.vb {
                terms.push((
                    v_b.ok_or(ZError::BadStatement("tax: no balance commitment"))?,
                    e_v,
                ));
            }
            self.equation(terms);
            // BP-2
            let mut terms = vec![
                (a, Fr::<C>::one()),
                (s, e.s),
                (self.hb, e.hb),
                (self.u, e.u),
            ];
            terms.extend(self.gi.iter().copied().zip(e.g));
            terms.extend(self.hi.iter().copied().zip(e.h));
            terms.extend(lr.into_iter().flatten().zip(e.lr.into_iter().flatten()));
            self.equation(terms);
        }
        Ok(())
    }

    pub fn holds(&self) -> Result<(), ZError> {
        if !msm::<C>(&self.points, &self.f).is_zero() {
            return Err(ZError::Verify("tax: the merged check"));
        }
        Ok(())
    }
}

/// The reference verifier: ZTX-0011's decoder, ZTX-0016's refusals, ZTX-0014's one MSM, and nothing else, so its answer is
/// the one the chain's verifier gives. What the token keeps itself is [`TaxStatement::token_rules`]. The transcript on
/// success.
/// `gens`: [`Gens::wide`] for any statement; [`Gens::new`] serves one whose block lists no 128-bit proof, and on another
/// answers [`ZError::Generators`], the caller's fault and no verdict.
pub fn verify_tax<C: ZCurve>(
    gens: &Gens<C>,
    statement: &[u8],
    proof: &[u8],
) -> Result<Transcript, ZError> {
    verify_but(gens, statement, proof, None).map(|(tr, _)| tr)
}

/// [`verify_tax`], with `skip` one check left out ([`hooks::verify_without`]). Also `ρ`.
fn verify_but<C: ZCurve>(
    gens: &Gens<C>,
    statement: &[u8],
    proof: &[u8],
    skip: Option<Check>,
) -> Result<(Transcript, Fr<C>), ZError> {
    let st = Body::<C>::decode(statement, skip)?;
    st.refusals(skip)?;
    let ranges = st.block.range_list();
    check_gens(gens, &ranges)?;
    let p = TaxProof::<C>::decode(proof, &ranges)?;
    let m = &p.multi;

    let mut tr = Transcript::new();
    tr.absorb("statement", statement);
    tr.absorb("sigma.commit", &m.commit_bytes());
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    // a fork that absorbs the whole proof, so nothing the prover chose depends on ρ
    let mut fork = tr.clone();
    fork.absorb("fold.proof", proof);
    let rho = nz_challenge::<C>(&mut fork, "fold.rho")?;

    let mut f = Fold::new(gens, &ranges, rho)?;
    let (g, hb) = (f.g, f.hb);
    let [v_b, a_y, a_d, a_deb, a_bal, a_vb] =
        f.slots([m.v_b, m.a_y, m.a_d, m.a_deb, m.a_bal, m.a_vb]);
    let sigma: Vec<[usize; 5]> = m
        .legs
        .iter()
        .map(|l| f.slots([l.v_v, l.a_out, l.a_aud, l.a_daud, l.a_vv]))
        .collect();
    let [y_f, y_a, c_acc, d_acc, d_out, c_deb] =
        f.slots([st.y_f, st.y_a, st.acc.c, st.acc.d, st.d_out, st.c_deb]);
    let legs: Vec<[usize; 4]> = st
        .legs
        .iter()
        .map(|l| f.slots([l.y_t, l.c_out, l.c_aud, l.d_aud]))
        .collect();

    let one = Fr::<C>::one();
    let on = |e: Equation| skip != Some(Check::Sigma(e));
    // E1  [z_x]G − [c]Y_f − A_y        E2  [z_s]G − [c]D_out − A_D
    if on(Equation::E1) {
        f.equation([(g, m.z_x), (y_f, -c), (a_y, -one)]);
    }
    if on(Equation::E2) {
        f.equation([(g, m.z_s), (d_out, -c), (a_d, -one)]);
    }
    for ((z, s), l) in m.legs.iter().zip(&sigma).zip(&legs) {
        let [v_v, a_out, a_aud, a_daud, a_vv] = *s;
        let [y_t, c_out, c_aud, d_aud] = *l;
        // E3_j  [z_vj]G + [z_s]Y_j − [c]C_out_j − A_out_j
        if on(Equation::E3) {
            f.equation([(g, z.z_v), (y_t, m.z_s), (c_out, -c), (a_out, -one)]);
        }
        if st.auditor_on() {
            // E6_j  [z_vj]G + [z_tj]Y_a − [c]C_aud_j − A_aud_j        E6′_j  [z_tj]G − [c]D_aud_j − A_Daud_j
            if on(Equation::E6) {
                f.equation([(g, z.z_v), (y_a, z.z_t), (c_aud, -c), (a_aud, -one)]);
            }
            if on(Equation::E6Prime) {
                f.equation([(g, z.z_t), (d_aud, -c), (a_daud, -one)]);
            }
        } else if !(z.a_aud.is_zero() && z.a_daud.is_zero() && z.z_t.is_zero())
            && skip != Some(Check::ProofWithoutAuditor)
        {
            return Err(ZError::Verify("auditor off but A_aud, A_Daud or z_t != 0"));
        }
        // E7_j  [z_vj]G + [z_gvj]Hb − [c]V_j − A_Vj
        f.equation([(g, z.z_v), (hb, z.z_gv), (v_v, -c), (a_vv, -one)]);
    }
    // E4  [Σ z_vj]G + [z_s]Y_f − [c]C_deb − A_deb
    let z_v: Fr<C> = m.legs.iter().map(|l| l.z_v).sum();
    if on(Equation::E4) {
        f.equation([(g, z_v), (y_f, m.z_s), (c_deb, -c), (a_deb, -one)]);
    }
    // E5  [z_b + c·fee]G + [z_x](D_acc − D_out) − [c]C_acc + [c]C_deb − A_bal
    if on(Equation::E5) {
        f.equation([
            (g, m.z_b + c * Fr::<C>::from(st.fee)),
            (d_acc, m.z_x),
            (d_out, -m.z_x),
            (c_acc, -c),
            (c_deb, c),
            (a_bal, -one),
        ]);
    }
    // E8  [z_b]G + [z_gb]Hb − [c]V_b − A_Vb
    f.equation([(g, m.z_b), (hb, m.z_gb), (v_b, -c), (a_vb, -one)]);

    let v: Vec<usize> = sigma.iter().map(|s| s[0]).collect();
    f.ranges(&mut tr, &ranges, p.ranges(), &v, Some(v_b), skip)?;
    f.holds()?;
    Ok((tr, rho))
}

/// A taxed payment to build (`mtxConfidentialPayWithTax`). Every amount, `balance` and the inner fee are in shielded units: an
/// invoice's base units divided by the token's `shieldScale`.
#[derive(Clone)]
pub struct TaxPayment<C: ZCurve> {
    /// `fee` the public inner fee; the salt and the memo hash are the builder's.
    pub header: Header,
    /// The terms the call names. The party words are the accounts to pay: each key below must be its word's. `env_hash` is
    /// the builder's.
    pub block: Block,
    pub tax_class: u8,
    pub payee: (G<C>, u128),
    pub tax: (G<C>, u128),
    /// Exactly when the block names a fee payee.
    pub relay_fee: Option<(G<C>, u128)>,
    /// The token's auditor key, `O` on a token without one. No party may hold it, with the copies or without.
    pub token_auditor: G<C>,
    /// Whether this payment carries the auditor copies (Z-R2).
    pub auditor: bool,
    /// The sender's `acc` and its plaintext.
    pub acc: Ciphertext<C>,
    pub balance: u64,
    /// The reference `block.pay_id` commits to; needed for an envelope alone.
    pub reference: Option<PayRef>,
    /// The envelopes to seal it in, in role order. Each KEM key is the record's the caller authenticated.
    pub envelopes: Vec<EnvelopeTo>,
}

impl<C: ZCurve> TaxPayment<C> {
    /// Each envelope's part of the salt's context.
    fn envelope_salts(&self) -> Vec<EnvelopeSalt> {
        let Some(r) = &self.reference else {
            return Vec::new();
        };
        let reference_hash = keccak256(&crate::secret_cat(&[&r.salt, &r.pay_no]));
        self.envelopes
            .iter()
            .map(|e| EnvelopeSalt {
                role: e.role,
                recipient: *e.role.recipient(&self.block),
                kem_version: e.kem_version,
                kem_pk_hash: keccak256(&e.kem_pk),
                reference_hash,
            })
            .collect()
    }

    fn legs(&self) -> Zeroizing<Vec<(G<C>, u128)>> {
        let legs = [Some(self.payee), Some(self.tax), self.relay_fee];
        let mut l = Zeroizing::new(Vec::with_capacity(legs.len())); // no growth: one block, wiped
        l.extend(legs.into_iter().flatten());
        l
    }

    fn values(&self) -> Zeroizing<Vec<Fr<C>>> {
        Zeroizing::new(self.legs().iter().map(|l| Fr::<C>::from(l.1)).collect())
    }

    fn amounts(&self) -> Amounts {
        Amounts {
            n: self.payee.1,
            t: self.tax.1,
            f: self.relay_fee.map_or(0, |l| l.1),
            fee: self.header.fee as u128,
        }
    }

    fn y_aud(&self) -> G<C> {
        if self.auditor {
            self.token_auditor
        } else {
            G::<C>::zero()
        }
    }

    /// Every refusal of the builder that needs no secret but the amounts, before anything is drawn (PTX-0012, ZTX-0016).
    /// A recipient's KEM key is not checked here: [`seal_envelopes`] refuses one that is not scheme 1's by its length and
    /// scheme byte, after the draw and before any byte leaves.
    fn check(&self, y_from: &G<C>) -> Result<(), ZError> {
        let h = &self.header;
        // a direct call's word is the auditor's of its copies (ABS-0011), no other
        let word = matches!(h.binding, Binding::Unwrap(b) if !names_auditor(&self.y_aud(), &b));
        if word || h.amount != 0 || h.recipient != [0u8; 32] {
            return Err(ZError::BadStatement("tax: another operation's header"));
        }
        if h.beneficiary == [0u8; 32] && h.fee != 0 {
            return Err(ZError::BadStatement("fee without beneficiary"));
        }
        if !(1..=crate::tax::MAX_TAX_CLASS).contains(&self.tax_class) {
            return Err(ZError::BadStatement("tax: taxClass"));
        }
        if self.relay_fee.is_some() != self.block.fee_leg() {
            return Err(ZError::BadStatement(
                "tax: a fee leg exactly with a fee payee",
            ));
        }
        if self.auditor && self.token_auditor.is_zero() {
            return Err(ZError::BadStatement("tax: no auditor key to copy to"));
        }
        check_envelopes(&self.block, self.reference.as_ref(), &self.envelopes)?;
        let words = [
            self.block.payee,
            self.block.tax_account,
            self.block.fee_payee,
        ];
        for ((y, _), word) in self.legs().iter().zip(words) {
            if y.is_zero() {
                return Err(ZError::BadPoint("the identity key: no key to encrypt to"));
            }
            if ua_of::<C>(y) != word {
                return Err(ZError::Tax("RECIPIENT_KEY_MISMATCH"));
            }
        }
        let mut keys = vec![*y_from];
        keys.extend(self.legs().iter().map(|l| l.0));
        if !self.token_auditor.is_zero() {
            keys.push(self.token_auditor);
        }
        if (0..keys.len()).any(|i| keys[..i].contains(&keys[i])) {
            return Err(ZError::Tax("EQUAL_KEYS"));
        }
        Ok(())
    }

    /// The witness check of PTX-0002 by PTX-0012's names, with `balance` compared with `acc` before it decides one: a stale
    /// balance is an error of its own and never `BALANCE_BELOW_TOTAL`, on which a wallet would ask for a rollover.
    fn check_amounts(&self, key: &ZetherKey<C>) -> Result<(), ZError> {
        const BELOW: &str = "BALANCE_BELOW_TOTAL";
        let name = self
            .block
            .refusal(&self.amounts(), Some(self.balance as u128))?;
        if let Some(name) = name.filter(|n| *n != BELOW) {
            return Err(ZError::Tax(name));
        }
        let b = generator::<C>() * Fr::<C>::from(self.balance);
        if self.acc.c - secret_mul(&self.acc.d, &key.x)? != b {
            return Err(ZError::BadStatement("balance does not decrypt from acc"));
        }
        name.map_or(Ok(()), |n| Err(ZError::Tax(n)))
    }
}

/// A built payment: what the call carries, and the witness (its memo is the stored `salt ‖ sealedMemo`).
pub struct TaxBuilt<C: ZCurve> {
    pub statement: TaxStatement<C>,
    pub proof: TaxProof<C>,
    pub witness: MultiTransferWitness<C>,
    /// As asked, in role order; `envHash` is their hash.
    pub envelopes: Vec<Envelope>,
}

/// Build and prove a taxed payment. Refused by name before a salt is drawn; no gas table and no gas cap applies
/// (ZTX-0030). `gens`: [`Gens::wide`] when the block's list holds a 128-bit proof.
pub fn prove_tax<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    p: &TaxPayment<C>,
    rng: &mut R,
) -> Result<TaxBuilt<C>, ZError> {
    p.check(&key.y)?;
    p.check_amounts(key)?;
    check_gens(gens, &p.block.ranges()?)?;
    let b = Fr::<C>::from(p.balance);
    let b_prime = b - Fr::<C>::from(p.amounts().total());
    let (st, mut w, envelopes) = assemble(key, p, p.values(), b_prime, rng)?;
    st.token_rules(&p.token_auditor)?;
    let stmt = st.encode();
    Body::<C>::decode(&stmt, None)?.refusals(None)?;
    draw_blinds(&stmt, &mut w, rng)?;
    let proof = prove_core(gens, &stmt, &st, &w, |_| (), false, rng)?;
    Ok(TaxBuilt {
        statement: st,
        proof,
        witness: w,
        envelopes,
    })
}

/// The salt, `s` and every `t_j`, the memo, the statement and its witness, for the leg values `vs` (the amounts of `p` but
/// for the test hooks'); the blinds are [`draw_blinds`]'s.
fn assemble<C: ZCurve, R: RngCore + CryptoRng>(
    key: &ZetherKey<C>,
    p: &TaxPayment<C>,
    mut vs: Zeroizing<Vec<Fr<C>>>,
    b_prime: Fr<C>,
    rng: &mut R,
) -> Result<(TaxStatement<C>, MultiTransferWitness<C>, Vec<Envelope>), ZError> {
    let g = generator::<C>();
    let (mut header, y_aud, ua) = (p.header.clone(), p.y_aud(), key.ua());
    let legs: Zeroizing<Vec<(G<C>, u64)>> =
        Zeroizing::new(p.legs().iter().map(|(y, v)| (*y, *v as u64)).collect());
    let env = p.envelope_salts();
    let ctx = tax_salt_context::<C>(&header, &p.acc, &y_aud, &legs, &p.block, p.tax_class, &env);
    let n_t = if p.auditor { legs.len() } else { 0 };
    let (salt, s, mut t) = draw_salt::<C, R>(&key.x, &header, &ua, n_t, &ctx, rng)?;
    t.resize(legs.len(), Fr::<C>::zero());
    let memo = seal_memo::<C>(&key.x, &header, &ua, &salt, p.auditor, &legs)?;
    let envelopes = seal_envelopes(
        &seed_pay::<C>(&key.x, &header, &ua, &salt),
        (&header.chain_uid, &header.token),
        &p.block,
        p.reference.as_ref(),
        &p.envelopes,
    )?;
    (header.salt, header.memo_hash) = (salt, keccak256(&memo));
    let sum: Fr<C> = vs.iter().sum();
    let st = TaxStatement {
        header,
        block: Block {
            env_hash: env_hash(&envelopes),
            ..p.block.clone()
        },
        tax_class: p.tax_class,
        y_f: key.y,
        y_a: y_aud,
        acc: p.acc,
        d_out: g * s,
        c_deb: g * sum + key.y * s,
        legs: encrypt_legs(legs.iter().map(|l| l.0), &vs, &s, &y_aud, &t),
    };
    let w = MultiTransferWitness {
        x: key.x,
        s,
        v: std::mem::take(&mut *vs),
        t,
        b: Fr::<C>::from(p.balance),
        b_prime,
        gamma_v: Vec::new(),
        gamma_b: Fr::<C>::zero(),
        memo,
        decoy_fee: 0,
    };
    Ok((st, w, envelopes))
}

/// `γ_N`, `γ_T`, `[γ_F]`, `γ_b`, hedged over the final statement as the multi-recipient transfer's.
fn draw_blinds<C: ZCurve, R: RngCore + CryptoRng>(
    stmt: &[u8],
    w: &mut MultiTransferWitness<C>,
    rng: &mut R,
) -> Result<(), ZError> {
    let mut n = Nonces::new(&witness_bytes::<C>(&[&w.x], stmt), rng)?;
    w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();
    w.gamma_b = n.next::<C>();
    Ok(())
}

/// Test-only (feature `test-hooks`): a prover that skips every check of the witness and the statement, and the verifier with
/// one check left out, the positive control of a negative row.
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use super::*;

    /// Changes the statement and the witness between the build and the proof.
    pub type Edit<C> = Box<dyn FnOnce(&mut TaxStatement<C>, &mut MultiTransferWitness<C>)>;
    /// Changes each leg's `V_j A_out_j A_aud_j A_Daud_j A_Vj` before they are absorbed.
    pub type Commitments<C> = Box<dyn FnOnce(&mut [[G<C>; 5]])>;

    /// What a forged build changes from the honest one of its payment. Every change is made before the proof, which is over
    /// the changed statement.
    pub struct Forge<C: ZCurve> {
        /// The leg values, field elements of any size; the payment's amounts by default.
        pub v: Option<Vec<Fr<C>>>,
        /// `b′`; by default `balance − Σv − fee` in the field.
        pub b_prime: Option<Fr<C>>,
        pub edit: Option<Edit<C>>,
        /// Words of the statement's bytes by index, for a value its types do not hold.
        pub words: Vec<(usize, [u8; 32])>,
        /// Bytes after the statement.
        pub tail: Vec<u8>,
        pub commitments: Option<Commitments<C>>,
    }

    impl<C: ZCurve> Default for Forge<C> {
        fn default() -> Self {
            Self {
                v: None,
                b_prime: None,
                edit: None,
                words: Vec::new(),
                tail: Vec::new(),
                commitments: None,
            }
        }
    }

    /// The statement's bytes and a proof over them, no matter whether the witness meets the rule or a word its range.
    pub fn forge<C: ZCurve, R: RngCore + CryptoRng>(
        gens: &Gens<C>,
        key: &ZetherKey<C>,
        p: &TaxPayment<C>,
        how: Forge<C>,
        rng: &mut R,
    ) -> Result<(Vec<u8>, Vec<u8>), ZError> {
        let vs = how.v.map_or_else(|| p.values(), Zeroizing::new);
        let fee = Fr::<C>::from(p.header.fee);
        let rest = Fr::<C>::from(p.balance) - vs.iter().sum::<Fr<C>>() - fee;
        let (mut st, mut w, _) = assemble(key, p, vs, how.b_prime.unwrap_or(rest), rng)?;
        if let Some(edit) = how.edit {
            edit(&mut st, &mut w);
        }
        let mut stmt = st.encode();
        for (i, word) in how.words {
            stmt[32 * i..32 * i + 32].copy_from_slice(&word);
        }
        stmt.extend(how.tail);
        draw_blinds(&stmt, &mut w, rng)?;
        let commitments = |l: &mut [[G<C>; 5]]| {
            if let Some(f) = how.commitments {
                f(l)
            }
        };
        let proof = prove_core(gens, &stmt, &st, &w, commitments, true, rng)?;
        Ok((stmt, proof.encode()))
    }

    /// The salt a build with these fields draws from `rng`: the context's encoder and the draw alone, with synthetic fields
    /// (a whole build cannot move one of an envelope's fields by itself).
    #[allow(clippy::too_many_arguments)]
    pub fn salt_of<C: ZCurve, R: RngCore + CryptoRng>(
        key: &ZetherKey<C>,
        h: &Header,
        acc: &Ciphertext<C>,
        legs: &[(G<C>, u64)],
        block: &Block,
        tax_class: u8,
        envelopes: &[EnvelopeSalt],
        rng: &mut R,
    ) -> Result<(Vec<u8>, [u8; 16]), ZError> {
        let o = G::<C>::zero();
        let ctx = tax_salt_context::<C>(h, acc, &o, legs, block, tax_class, envelopes);
        let (salt, _, _) = draw_salt::<C, R>(&key.x, h, &key.ua(), 0, &ctx, rng)?;
        Ok((ctx.to_vec(), salt))
    }

    /// [`verify_tax`] without `check`.
    pub fn verify_without<C: ZCurve>(
        gens: &Gens<C>,
        statement: &[u8],
        proof: &[u8],
        check: Check,
    ) -> Result<(), ZError> {
        verify_but(gens, statement, proof, Some(check)).map(|_| ())
    }

    /// `ρ` of the merged check of a valid proof (the transcript's vector rows).
    pub fn fold_rho<C: ZCurve>(
        gens: &Gens<C>,
        statement: &[u8],
        proof: &[u8],
    ) -> Result<Fr<C>, ZError> {
        verify_but(gens, statement, proof, None).map(|(_, rho)| rho)
    }
}
