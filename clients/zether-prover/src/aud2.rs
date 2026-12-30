// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX2`, the multi-recipient transfer with a second auditor's copy on every leg (spec 2026-12-27-second-auditor, SAU-0010,
//! SAU-0011): its ids, statement, prover and reference verifier. The relation, the proof layout and the salt are the built
//! multi-recipient transfer's ([`crate::zether`]) with `Y_c`, `payId`, `C_aud2_j`, `A_aud2_j` and the line E6″_j; the payment to
//! one payee is `M = 1`. UNAUDITED.

use ark_ff::{One, Zero};
use rand_core::{CryptoRng, RngCore};

use crate::bulletproofs::{self as bp, msm, nz_challenge, Gens};
use crate::curve::{generator, keccak256, point_len, ua_of, Fr, ZCurve, G};
use crate::elgamal::Ciphertext;
use crate::envelope::NamedAuditor;
use crate::keys::ZetherKey;
use crate::nonce::Nonces;
use crate::schnorr::{entry_ref, SecondEntry};
use crate::tax::Range;
use crate::tax_proof::Fold;
use crate::transcript::Transcript;
use crate::zether::{
    be32_u64, build_multi, cat, fits_cap, prove_sigma_multi, u64_of, witness_bytes, Binding,
    Header, Leg, MultiTransferProof, MultiTransferStatement, MultiTransferWitness, Reader,
    SigmaPoints, TransferMode, HEADER_LEN, MAX_RECIPIENTS, N_B, N_V,
};
use crate::ZError;

/// `keccak256(label ‖ "/aud2")` over the curve's built label (SAU-0010).
pub fn proof_system_id_aud2<C: ZCurve>() -> [u8; 32] {
    keccak256(&[C::PROOF_SYSTEM_LABEL, b"/aud2"].concat())
}

/// Preimage of the op tag by record mode: the proof binds the mode, relayed and direct.
pub fn op_tag_label_aud2(mode: TransferMode) -> &'static [u8] {
    match mode {
        TransferMode::Hash => b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/HASH",
        TransferMode::Bundle => b"SCAAS-ZETHER-OP-TRANSFER-AUD2-V1/BUNDLE",
    }
}

pub fn op_tag_aud2(mode: TransferMode) -> [u8; 32] {
    keccak256(op_tag_label_aud2(mode))
}

/// The binding word of a direct call with a second auditor (SAU-0031): ABS-0011's digest of the state's auditor and its check
/// flag under a tag of its own, both 0 without the state's copies, so it is never 0 and never a built entry's.
pub fn direct_binding(auditor: &NamedAuditor) -> [u8; 32] {
    auditor.binding_under(b"SCAAS-ZETHER-AUDITOR2-V1")
}

/// Whether `b` is what the token writes at an entry with a second auditor beside state copies under `y_a` (`O`: none).
pub(crate) fn binds_auditor2<C: ZCurve>(b: &Binding, y_a: &G<C>) -> bool {
    let word = |ua, check| direct_binding(&NamedAuditor { ua, check });
    match b {
        Binding::Relayed(_) => true,
        Binding::Direct => false,
        Binding::Unwrap(w) if y_a.is_zero() => *w == word([0; 32], 0),
        Binding::Unwrap(w) => (0..3).any(|check| *w == word(ua_of::<C>(y_a), check)),
    }
}

/// SAU-0011: `Y_c` is a key, and none of the payment's: not the sender's, a leg's or the state's auditor's.
pub(crate) fn check_second_key<C: ZCurve>(
    y_c: &G<C>,
    y_a: &G<C>,
    parties: &[G<C>],
) -> Result<(), ZError> {
    let bad = |what| Err(ZError::BadStatement(what));
    if y_c.is_zero() {
        return bad("Y_c = O");
    }
    if parties.contains(y_c) {
        return bad("SecondAuditorAsParty: Y_c is the sender's or a recipient's key");
    }
    if y_c == y_a {
        return bad("SecondAuditorAsParty: Y_c = Y_a");
    }
    Ok(())
}

/// The regular gas of a transfer with a second auditor to `M = 1, 2, …, 16` recipients, BLS12-381, 2026-12-30:
/// `ZetherSecondAuditorGasLimit.t.sol` with `ZETHER_GAS_PROBE=1`, the method of the built rows
/// ([`crate::zether::transfer_gas`]): an isolated transaction, every account's first credit, an inner fee. One row a form, the
/// dearest of its three ways (the signed entry; the direct call is at most 5 % cheaper). State gas is not in them.
fn gas_row(mode: TransferMode, auditor: bool) -> &'static [u64; MAX_RECIPIENTS] {
    match (mode, auditor) {
        (TransferMode::Hash, true) => &[
            2_840_666, 3_602_802, 4_360_927, 5_127_491, 5_902_039, 6_687_327, 7_489_285, 8_290_688,
            9_101_047, 9_933_215, 10_763_666, 11_604_489, 12_455_708, 13_329_850, 14_204_294,
            15_090_587,
        ],
        (TransferMode::Hash, false) => &[
            2_821_280, 3_579_737, 4_333_995, 5_096_531, 5_866_541, 6_647_176, 7_444_296, 8_240_362,
            9_044_850, 9_871_272, 10_695_168, 11_529_730, 12_373_963, 13_241_771, 14_108_617,
            14_987_329,
        ],
        (TransferMode::Bundle, true) => &[
            3_085_219, 4_107_997, 5_138_393, 6_176_710, 7_223_221, 8_278_234, 9_341_709,
            10_414_286, 11_495_384, 12_586_368, 13_686_757, 14_797_210, 15_917_971, 17_049_661,
            18_192_442, 19_346_876,
        ],
        (TransferMode::Bundle, false) => &[
            3_025_725, 4_004_956, 4_991_501, 5_985_626, 6_987_639, 7_997_846, 9_016_447,
            10_043_530, 11_079_040, 12_123_936, 13_178_397, 14_242_326, 15_316_243, 16_400_670,
            17_496_470, 18_602_738,
        ],
    }
}

/// [`crate::zether::transfer_gas`] of the form with a second auditor, `1 ≤ m ≤ 16`.
pub fn transfer_gas_aud2(mode: TransferMode, auditor: bool, m: usize) -> u64 {
    gas_row(mode, auditor)[m - 1]
}

/// The most recipients a transfer with a second auditor takes on a chain whose per-transaction gas cap is `tx_gas_cap`, `None`
/// for none: a figure of the chain's, not of the form's. The form itself takes [`MAX_RECIPIENTS`], as the contract, the
/// statement's decoder and the verifier do.
pub fn max_recipients_aud2(mode: TransferMode, auditor: bool, tx_gas_cap: Option<u64>) -> usize {
    let row = gas_row(mode, auditor);
    row.iter().take_while(|g| fits_cap(**g, tx_gas_cap)).count()
}

/// The statement of `Z_TX2`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondTransferStatement<C: ZCurve> {
    /// The built statement's fields; its own encoding and ids are not this form's. `y_a = O`: no state's copy, each
    /// `D_aud_j` stays.
    pub multi: MultiTransferStatement<C>,
    /// The payment reference's commitment, 0 for none (SAU-0041).
    pub pay_id: [u8; 32],
    pub y_c: G<C>,
    /// `C_aud2_j = [v_j]G + [t_j]Y_c`, one a leg.
    pub c_aud2: Vec<G<C>>,
}

impl<C: ZCurve> SecondTransferStatement<C> {
    /// `576 + 7P + 5P·M`.
    pub fn len_for(m: usize) -> usize {
        HEADER_LEN + 64 + (7 + 5 * m) * point_len::<C>()
    }

    /// `header ‖ payId ‖ Y_f ‖ Y_a ‖ Y_c ‖ C_acc ‖ D_acc ‖ D_out ‖ C_deb ‖ be32(M) ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j ‖
    /// C_aud2_j)_j`.
    pub fn encode(&self) -> Vec<u8> {
        let st = &self.multi;
        let mut b = st
            .header
            .encode_with(op_tag_aud2(st.mode), proof_system_id_aud2::<C>());
        b.extend(self.pay_id);
        b.extend(cat::<C>(&[
            &st.y_f, &st.y_a, &self.y_c, &st.acc.c, &st.acc.d, &st.d_out, &st.c_deb,
        ]));
        b.extend(be32_u64(st.legs.len() as u64));
        for (l, c) in st.legs.iter().zip(&self.c_aud2) {
            b.extend(cat::<C>(&[&l.y_t, &l.c_out, &l.c_aud, &l.d_aud, c]));
        }
        b
    }

    /// The mode comes from the op tag; every other tag and id is refused.
    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        const LEN: ZError = ZError::BadStatement("transfer statement length");
        let at_m = HEADER_LEN + 32 + 7 * point_len::<C>();
        if b.len() < at_m + 32 {
            return Err(LEN);
        }
        let mode = TransferMode::ALL
            .into_iter()
            .find(|m| op_tag_aud2(*m) == b[..32])
            .ok_or(ZError::BadStatement("opTag"))?;
        // bounded before the cast and any allocation
        let m = u64_of(&b[at_m..at_m + 32])?;
        if m == 0 || m > MAX_RECIPIENTS as u64 || b.len() != Self::len_for(m as usize) {
            return Err(LEN);
        }
        let header = Header::decode_with(b, op_tag_aud2(mode), proof_system_id_aud2::<C>())?;
        let mut r = Reader::<C>::new(b, HEADER_LEN);
        let pay_id = r.take(32)?.try_into().expect("32 bytes");
        let (y_f, y_a, y_c) = (r.point()?, r.point()?, r.point()?);
        let acc = Ciphertext {
            c: r.point()?,
            d: r.point()?,
        };
        let (d_out, c_deb) = (r.point()?, r.point()?);
        r.take(32)?;
        let (mut legs, mut c_aud2) = (Vec::new(), Vec::new());
        for _ in 0..m {
            legs.push(Leg {
                y_t: r.point()?,
                c_out: r.point()?,
                c_aud: r.point()?,
                d_aud: r.point()?,
            });
            c_aud2.push(r.point()?);
        }
        Ok(Self {
            multi: MultiTransferStatement {
                header,
                mode,
                pool: false,
                y_f,
                y_a,
                acc,
                d_out,
                c_deb,
                legs,
            },
            pay_id,
            y_c,
            c_aud2,
        })
    }

    /// What the token stores or hashes (SAU-0038): `R2 = salt(16) ‖ 0x02 ‖ B2_1 ‖ … ‖ B2_M`, `B2_j = Y_tj ‖ C_out_j ‖ D_out ‖
    /// C_aud_j ‖ D_aud_j ‖ C_aud2_j`. The byte after the salt is the record's own; no reader takes the form from it.
    pub fn record(&self) -> Vec<u8> {
        let mut b = self.multi.header.salt.to_vec();
        b.push(2);
        for (l, c) in self.multi.legs.iter().zip(&self.c_aud2) {
            let d_out = &self.multi.d_out;
            b.extend(cat::<C>(&[&l.y_t, &l.c_out, d_out, &l.c_aud, &l.d_aud, c]));
        }
        b
    }

    /// The verifier's refusals before any equation: the built form's with `D_aud_j` in every form, then SAU-0011's.
    pub fn validate(&self) -> Result<(), ZError> {
        self.multi.validate_with(true)?;
        let mut parties = vec![self.multi.y_f];
        parties.extend(self.multi.legs.iter().map(|l| l.y_t));
        check_second_key(&self.y_c, &self.multi.y_a, &parties)?;
        if self.c_aud2.len() != self.multi.legs.len() {
            return Err(ZError::BadStatement("one C_aud2 a leg"));
        }
        for (j, c) in self.c_aud2.iter().enumerate() {
            if c.is_zero() {
                return Err(ZError::BadStatement("C_aud2 = O"));
            }
            if self.c_aud2[..j].contains(c) {
                return Err(ZError::BadStatement("two legs share C_aud2"));
            }
        }
        Ok(())
    }

    /// Leg `j` as the second auditor opens it, `second_auditor` the record's word.
    pub fn second_entry(
        &self,
        j: usize,
        second_auditor: [u8; 32],
    ) -> Result<SecondEntry<C>, ZError> {
        let none = ZError::BadStatement("no such leg");
        let h = &self.multi.header;
        Ok(SecondEntry {
            chain_id: h.chain_id,
            chain_uid: h.chain_uid,
            token: h.token,
            entry_ref: entry_ref(
                h.chain_id,
                &h.chain_uid,
                &h.token,
                &ua_of::<C>(&self.multi.y_f),
                h.send_counter,
            ),
            index: j as u64,
            c_aud2: *self.c_aud2.get(j).ok_or(none.clone())?,
            d_aud: self.multi.legs.get(j).ok_or(none)?.d_aud,
            second_auditor,
        })
    }
}

/// The built multi-recipient proof with `A_aud2_j = [k_vj]G + [k_tj]Y_c` after `A_Daud_j` in each leg; no new response.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondTransferProof<C: ZCurve> {
    pub multi: MultiTransferProof<C>,
    pub a_aud2: Vec<G<C>>,
}

impl<C: ZCurve> SecondTransferProof<C> {
    pub fn encode(&self) -> Vec<u8> {
        self.multi.encode_with(&self.a_aud2)
    }

    pub fn wire_len(m: usize) -> usize {
        MultiTransferProof::<C>::wire_len(m) + m * point_len::<C>()
    }

    pub fn decode(b: &[u8], m: usize) -> Result<Self, ZError> {
        let (multi, a_aud2) = MultiTransferProof::decode_with(b, m, m)?;
        Ok(Self { multi, a_aud2 })
    }
}

/// Σ and the range proofs over a statement (`stmt` its bytes) and witness as they are, as [`crate::zether::prove_transfer_multi_core`].
fn prove_core<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    stmt: &[u8],
    st: &SecondTransferStatement<C>,
    w: &MultiTransferWitness<C>,
    commitments: impl FnOnce(&mut [[G<C>; 5]]),
    rng: &mut R,
) -> Result<SecondTransferProof<C>, ZError> {
    let m = &st.multi;
    let points = SigmaPoints {
        y_f: m.y_f,
        y_a: m.y_a,
        acc: m.acc,
        d_out: m.d_out,
        legs: &m.legs,
        second: Some((st.y_c, m.legs.len())),
    };
    let (mut sigma, mut tr, mut n) = prove_sigma_multi(gens, stmt, &points, w, commitments, rng)?;
    let a_aud2 = std::mem::take(&mut sigma.aud2);
    let bps = (w.v.iter().zip(&w.gamma_v))
        .map(|(v, g)| bp::prove_low_bits(&mut tr, gens, N_V, v, g, &mut n))
        .collect::<Result<_, _>>()?;
    let bp_b = bp::prove_low_bits(&mut tr, gens, N_B, &w.b_prime, &w.gamma_b, &mut n)?;
    Ok(SecondTransferProof {
        multi: sigma.with_ranges(bps, bp_b),
        a_aud2,
    })
}

/// The reference verifier of `Z_TX2`: the refusals, then every line by itself, so a refusal names its line. The transcript on
/// success. The chain's check is [`verify_transfer_second_merged`].
pub fn verify_transfer_second<C: ZCurve>(
    gens: &Gens<C>,
    st: &SecondTransferStatement<C>,
    p: &SecondTransferProof<C>,
) -> Result<Transcript, ZError> {
    st.validate()?;
    let (tr, failed) = lines(gens, &st.encode(), st, p)?;
    match failed.first() {
        Some((line, _)) => Err(ZError::Verify(line)),
        None => Ok(tr),
    }
}

/// The verifier of `Z_TX2` as the chain runs it (CTR-ZTH-0053, SAU-0010): the refusals, then every line and every range equation
/// in one MSM, the lines present under consecutive powers of `ρ` in [`relation`]'s order. The transcript on success.
pub fn verify_transfer_second_merged<C: ZCurve>(
    gens: &Gens<C>,
    st: &SecondTransferStatement<C>,
    p: &SecondTransferProof<C>,
) -> Result<Transcript, ZError> {
    st.validate()?;
    merged(gens, st, p, false).map(|(tr, _)| tr)
}

/// A line of the relation: its name, its leg (0 for a line of the whole transfer), its terms, which sum to `O`, the line's own
/// commitment last.
type Line<C> = (&'static str, usize, Vec<(G<C>, Fr<C>)>);

/// The line of a leg without the state's copy: a refusal of the proof's bytes, no equation of the merged check.
const NO_COPY: &str = "auditor off but A_aud != O";

/// The merged check without the statement's refusals. `shared`: E6″_j under the power of the line before it, the fault its own
/// power guards against (the test hooks' alone).
fn merged<C: ZCurve>(
    gens: &Gens<C>,
    st: &SecondTransferStatement<C>,
    p: &SecondTransferProof<C>,
    shared: bool,
) -> Result<(Transcript, Fold<C>), ZError> {
    let (mut tr, lines) = relation(gens, &st.encode(), st, p)?;
    // a fork that absorbs the whole proof, so nothing the prover chose depends on ρ
    let mut fork = tr.clone();
    fork.absorb("fold.proof", &p.encode());
    let rho = nz_challenge::<C>(&mut fork, "fold.rho")?;
    let mut f = Fold::new(gens, &[], rho)?;
    for (name, _, terms) in lines {
        if name == NO_COPY {
            if terms.iter().any(|(p, _)| !p.is_zero()) {
                return Err(ZError::Verify(NO_COPY));
            }
            continue;
        }
        if shared && name == "E6''" {
            f.share_weight();
        }
        let terms: Vec<_> = terms.into_iter().map(|(p, s)| (f.slot(p), s)).collect();
        f.equation(terms);
    }
    // each proof of one commitment as it is: `V_j`, then `V_b`; no other term, no shift
    let range = |row, width, vb: bool| Range {
        row,
        width,
        v: [i128::from(!vb), 0, 0],
        vb,
        g: 0,
    };
    let of_v = [range(1, N_V, false)];
    for l in &p.multi.legs {
        let v = f.slot(l.v_v);
        f.ranges(&mut tr, &of_v, [&l.bp_v], &[v], None, None)?;
    }
    let v_b = Some(f.slot(p.multi.v_b));
    let of_b = [range(4, N_B, true)];
    f.ranges(&mut tr, &of_b, [&p.multi.bp_b], &[], v_b, None)?;
    let holds = f.holds();
    holds.map_err(|_| ZError::Verify("the merged check"))?;
    Ok((tr, f))
}

/// Every line of the relation that does not hold, with its leg; a range proof that fails ends the list, its transcript being no
/// longer the prover's.
fn lines<C: ZCurve>(
    gens: &Gens<C>,
    stmt: &[u8],
    st: &SecondTransferStatement<C>,
    p: &SecondTransferProof<C>,
) -> Result<(Transcript, Vec<(&'static str, usize)>), ZError> {
    let (mut tr, lines) = relation(gens, stmt, st, p)?;
    let mut failed = Vec::new();
    for (name, leg, terms) in lines {
        let (bases, scalars): (Vec<_>, Vec<_>) = terms.into_iter().unzip();
        if !msm(&bases, &scalars).is_zero() {
            failed.push((name, leg));
        }
    }
    let p = &p.multi;
    let ranges = (p.legs.iter().map(|l| (&l.v_v, &l.bp_v, N_V))).chain([(&p.v_b, &p.bp_b, N_B)]);
    for (j, (v, proof, width)) in ranges.enumerate() {
        if bp::verify(&mut tr, gens, width, v, proof).is_err() {
            failed.push(("range proof", j));
            break;
        }
    }
    Ok((tr, failed))
}

/// The lines of the relation under the transcript's `c`, in SAU-0010's order: E1, E2, per leg E3, E6 (with the state's copy),
/// E6′, E6″, E7, then E4, E5, E8. Also the transcript after `c`. `stmt`: the statement's bytes.
fn relation<C: ZCurve>(
    gens: &Gens<C>,
    stmt: &[u8],
    st: &SecondTransferStatement<C>,
    p: &SecondTransferProof<C>,
) -> Result<(Transcript, Vec<Line<C>>), ZError> {
    let (y_c, c_aud2, a_aud2) = (st.y_c, &st.c_aud2, &p.a_aud2);
    let (st, p) = (&st.multi, &p.multi);
    let m = st.legs.len();
    if c_aud2.len() != m || p.legs.len() != m || a_aud2.len() != m {
        return Err(ZError::Verify("leg count"));
    }
    let (g, hb) = (gens.g, gens.h);
    let mut tr = Transcript::new();
    tr.absorb("statement", stmt);
    tr.absorb("sigma.commit", &p.commit_bytes_with(a_aud2));
    let c = nz_challenge::<C>(&mut tr, "sigma.c")?;
    let one = Fr::<C>::one();
    let fee = Fr::<C>::from(st.header.fee);
    let z_v_sum: Fr<C> = p.legs.iter().map(|l| l.z_v).sum();
    let mut lines = Vec::new();
    let mut line = |name, leg, bases: &[G<C>], scalars: &[Fr<C>]| {
        let terms = bases.iter().copied().zip(scalars.iter().copied());
        lines.push((name, leg, terms.collect()));
    };
    line("E1", 0, &[g, st.y_f, p.a_y], &[p.z_x, -c, -one]);
    line("E2", 0, &[g, st.d_out, p.a_d], &[p.z_s, -c, -one]);
    for (j, (l, lp)) in st.legs.iter().zip(&p.legs).enumerate() {
        let (z_v, z_t) = (lp.z_v, lp.z_t);
        line(
            "E3",
            j,
            &[g, l.y_t, l.c_out, lp.a_out],
            &[z_v, p.z_s, -c, -one],
        );
        if st.auditor_on() {
            line(
                "E6",
                j,
                &[g, st.y_a, l.c_aud, lp.a_aud],
                &[z_v, z_t, -c, -one],
            );
        } else {
            // no equation reads it: a proof byte of the prover's choice
            line(NO_COPY, j, &[lp.a_aud], &[one]);
        }
        // with and without the state's copy: D_aud_j is the randomness point of the second auditor's copy too
        line("E6'", j, &[g, l.d_aud, lp.a_daud], &[z_t, -c, -one]);
        line(
            "E6''",
            j,
            &[g, y_c, c_aud2[j], a_aud2[j]],
            &[z_v, z_t, -c, -one],
        );
        line(
            "E7",
            j,
            &[g, hb, lp.v_v, lp.a_vv],
            &[z_v, lp.z_gv, -c, -one],
        );
    }
    line(
        "E4",
        0,
        &[g, st.y_f, st.c_deb, p.a_deb],
        &[z_v_sum, p.z_s, -c, -one],
    );
    line(
        "E5",
        0,
        &[g, st.acc.d, st.d_out, st.acc.c, st.c_deb, p.a_bal],
        &[p.z_b + c * fee, p.z_x, -p.z_x, -c, c, -one],
    );
    line("E8", 0, &[g, hb, p.v_b, p.a_vb], &[p.z_b, p.z_gb, -c, -one]);
    Ok((tr, lines))
}

/// A transfer with a second auditor to build.
#[derive(Clone)]
pub struct SecondPayment<C: ZCurve> {
    /// `fee` the txFee; `binding` [`Binding::Relayed`], or [`Binding::Unwrap`] of [`direct_binding`]. The salt and the memo hash
    /// are the builder's.
    pub header: Header,
    /// 0 for one recipient (SAU-0003).
    pub decoy_fee: u64,
    pub mode: TransferMode,
    /// `(Y_to, v)`, decoys with `v = 0`.
    pub recipients: Vec<(G<C>, u64)>,
    /// The state's auditor, `O` without its copies.
    pub y_a: G<C>,
    pub y_c: G<C>,
    pub pay_id: [u8; 32],
    /// The sender's `acc` and its plaintext.
    pub acc: Ciphertext<C>,
    pub balance: u64,
    /// [`crate::zether::ua_signer_gas`] of a relayed build.
    pub signer_gas: u64,
    /// The chain's cap on a transaction's regular gas (EIP-7825: 2^24), `None` on a chain without one: its chain profile's
    /// `tx_gas_cap`. A build over it is refused by name ([`ZError::GasCap`]) before anything is drawn.
    pub tx_gas_cap: Option<u64>,
}

impl<C: ZCurve> SecondPayment<C> {
    /// Every refusal of a build that is not the built transfer's, before anything is drawn or encrypted.
    fn check(&self, y_f: &G<C>) -> Result<(), ZError> {
        let m = self.recipients.len();
        if m == 1 && self.decoy_fee != 0 {
            return Err(ZError::BadStatement(
                "DecoyFeeOutOfRange: one recipient has no decoy fee",
            ));
        }
        if !binds_auditor2(&self.header.binding, &self.y_a) {
            return Err(ZError::BadStatement(
                "a direct call whose word is not its auditor's under SCAAS-ZETHER-AUDITOR2-V1",
            ));
        }
        let mut parties = vec![*y_f];
        parties.extend(self.recipients.iter().map(|r| r.0));
        if parties.iter().any(|y| y.is_zero()) {
            return Err(ZError::BadPoint("the identity key: no key to encrypt to"));
        }
        check_second_key(&self.y_c, &self.y_a, &parties)
    }

    /// The statement and its witness, `γ` still unset.
    fn build<R: RngCore + CryptoRng>(
        &self,
        key: &ZetherKey<C>,
        rng: &mut R,
    ) -> Result<(SecondTransferStatement<C>, MultiTransferWitness<C>), ZError> {
        let (mut multi, w) = build_multi(
            key,
            self.header.clone(),
            self.decoy_fee,
            self.mode,
            false,
            &self.recipients,
            self.y_a,
            self.acc,
            self.balance,
            self.signer_gas,
            self.tx_gas_cap,
            Some((&self.y_c, &self.pay_id)),
            rng,
        )?;
        let c_aud2 = second_copies(&mut multi.legs, &w, &self.y_c);
        let st = SecondTransferStatement {
            multi,
            pay_id: self.pay_id,
            y_c: self.y_c,
            c_aud2,
        };
        Ok((st, w))
    }
}

/// `C_aud2_j = [v_j]G + [t_j]Y_c` of each of `legs`, whose `D_aud_j = [t_j]G` is set without the state's copy too.
pub(crate) fn second_copies<C: ZCurve>(
    legs: &mut [Leg<C>],
    w: &MultiTransferWitness<C>,
    y_c: &G<C>,
) -> Vec<G<C>> {
    let g = generator::<C>();
    let own = legs.iter_mut().zip(w.v.iter().zip(&w.t));
    own.map(|(l, (v, t))| {
        l.d_aud = g * t;
        g * v + *y_c * t
    })
    .collect()
}

/// The commitment blinds `γ`, hedged over the final statement, as the built transfer's.
fn draw_blinds<C: ZCurve, R: RngCore + CryptoRng>(
    st: &SecondTransferStatement<C>,
    w: &mut MultiTransferWitness<C>,
    rng: &mut R,
) -> Result<(), ZError> {
    let mut n = Nonces::new(&witness_bytes::<C>(&[&w.x], &st.encode()), rng)?;
    w.gamma_v = w.v.iter().map(|_| n.next::<C>()).collect();
    w.gamma_b = n.next::<C>();
    Ok(())
}

/// Build and prove a transfer with a second auditor. Its copies are made here from the amounts the payees get; no caller hands
/// one in.
pub fn prove_transfer_second<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    p: &SecondPayment<C>,
    rng: &mut R,
) -> Result<
    (
        SecondTransferStatement<C>,
        SecondTransferProof<C>,
        MultiTransferWitness<C>,
    ),
    ZError,
> {
    p.check(&key.y)?;
    let (st, mut w) = p.build(key, rng)?;
    st.validate()?;
    draw_blinds(&st, &mut w, rng)?;
    let proof = prove_core(gens, &st.encode(), &st, &w, |_| (), rng)?;
    Ok((st, proof, w))
}

/// Test-only (feature `test-hooks`): the prover without its checks, and the lines a proof fails with the refusals left out, the
/// positive control of a negative row (one line in the list: a verifier without it accepts).
#[cfg(feature = "test-hooks")]
pub mod hooks {
    use super::*;

    /// The honest build of `p`, changed by `edit` before the challenge is drawn, and a proof over what it became: the
    /// responses stay the honest witness's.
    pub fn forge<C: ZCurve, R: RngCore + CryptoRng>(
        gens: &Gens<C>,
        key: &ZetherKey<C>,
        p: &SecondPayment<C>,
        edit: impl FnOnce(&mut SecondTransferStatement<C>, &mut MultiTransferWitness<C>),
        commitments: impl FnOnce(&mut [[G<C>; 5]]),
        rng: &mut R,
    ) -> Result<(SecondTransferStatement<C>, SecondTransferProof<C>), ZError> {
        let (mut st, mut w) = p.build(key, rng)?;
        edit(&mut st, &mut w);
        draw_blinds(&st, &mut w, rng)?;
        let proof = prove_core(gens, &st.encode(), &st, &w, commitments, rng)?;
        Ok((st, proof))
    }

    /// The honest build of `p`, proved over its statement's bytes as `edit` leaves them.
    pub fn forge_bytes<C: ZCurve, R: RngCore + CryptoRng>(
        gens: &Gens<C>,
        key: &ZetherKey<C>,
        p: &SecondPayment<C>,
        edit: impl FnOnce(&mut Vec<u8>),
        rng: &mut R,
    ) -> Result<(Vec<u8>, SecondTransferStatement<C>, SecondTransferProof<C>), ZError> {
        let (st, mut w) = p.build(key, rng)?;
        draw_blinds(&st, &mut w, rng)?;
        let mut stmt = st.encode();
        edit(&mut stmt);
        let proof = prove_core(gens, &stmt, &st, &w, |_| (), rng)?;
        Ok((stmt, st, proof))
    }

    /// [`failures`] of a verifier that reads `st` and absorbs `stmt`: the decoder's refusals left out.
    pub fn failures_bytes<C: ZCurve>(
        gens: &Gens<C>,
        stmt: &[u8],
        st: &SecondTransferStatement<C>,
        p: &SecondTransferProof<C>,
    ) -> Result<Vec<(&'static str, usize)>, ZError> {
        lines(gens, stmt, st, p).map(|(_, failed)| failed)
    }

    /// Every line that fails, no refusal applied.
    pub fn failures<C: ZCurve>(
        gens: &Gens<C>,
        st: &SecondTransferStatement<C>,
        p: &SecondTransferProof<C>,
    ) -> Result<Vec<(&'static str, usize)>, ZError> {
        lines(gens, &st.encode(), st, p).map(|(_, failed)| failed)
    }

    /// The merged check with E6″_j under the power of E6′_j, no refusal of the statement applied: what a verifier with that
    /// fault answers.
    pub fn verify_shared_weight<C: ZCurve>(
        gens: &Gens<C>,
        st: &SecondTransferStatement<C>,
        p: &SecondTransferProof<C>,
    ) -> Result<(), ZError> {
        merged(gens, st, p, true).map(|_| ())
    }

    /// `ρ` of the merged check of a valid proof and the weight each line took in it, in the check's order.
    pub fn fold_of<C: ZCurve>(
        gens: &Gens<C>,
        st: &SecondTransferStatement<C>,
        p: &SecondTransferProof<C>,
    ) -> Result<(Fr<C>, Vec<(String, Fr<C>)>), ZError> {
        let (_, f) = merged(gens, st, p, false)?;
        let weights = relation(gens, &st.encode(), st, p)?.1.into_iter();
        let weights = weights
            .filter(|(name, ..)| *name != NO_COPY)
            .map(|(name, j, terms)| {
                let own = terms.last().expect("the line's commitment").0;
                let whole = ["E1", "E2", "E4", "E5", "E8"].contains(&name);
                let name = if whole {
                    name.to_string()
                } else {
                    format!("{name}_{j}")
                };
                (name, f.weight_of(&own))
            });
        Ok((f.rho(), weights.collect()))
    }
}
