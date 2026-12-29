// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_TX_TAX2`, the taxed payment with a second auditor's copy on the payee's leg (spec 2026-12-27-second-auditor, SAU-0012):
//! its ids, statement, builder and reference verifier. The decoder, the refusals, the prover and the one merged check are the
//! built taxed payment's ([`crate::tax`], [`crate::tax_proof`]) with `Y_c`, `C_aud2_0`, `A_aud2_0` and the line E6″_0. In the
//! merged check E6″_0 stands after E6′_0 and before E7_0. UNAUDITED.

use rand_core::{CryptoRng, RngCore};

use crate::aud2::binds_auditor2;
use crate::bulletproofs::Gens;
use crate::curve::{keccak256, point_len, ua_of, ZCurve, G};
use crate::keys::ZetherKey;
use crate::schnorr::{entry_ref, SecondEntry};
use crate::tax::{Body, Ranges, TaxStatement, BLOCK_LEN};
use crate::tax_build::Envelope;
use crate::tax_proof::{build, draw_blinds, prove_core, verify_but, TaxPayment, TaxProof};
use crate::transcript::Transcript;
use crate::zether::{be32_u64, cat, Header, MultiTransferWitness, HEADER_LEN};
use crate::ZError;

/// Preimage of the op tag; one record mode, as the built taxed payment's.
pub const OP_TAG_LABEL_AUD2: &[u8] = b"SCAAS-ZETHER-OP-TRANSFER-TAX-AUD2-V1/HASH";

pub fn op_tag_tax_aud2() -> [u8; 32] {
    keccak256(OP_TAG_LABEL_AUD2)
}

/// `keccak256(label ‖ "/tax/aud2")` over the curve's built label.
pub fn proof_system_id_tax_aud2<C: ZCurve>() -> [u8; 32] {
    keccak256(&[C::PROOF_SYSTEM_LABEL, b"/tax/aud2"].concat())
}

/// The statement of `Z_TX_TAX2`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondTaxStatement<C: ZCurve> {
    /// The built statement's fields; its own encoding and ids are not this form's. Without the state's copies `y_a = O` and
    /// leg 0 alone keeps its `D_aud`.
    pub tax: TaxStatement<C>,
    pub y_c: G<C>,
    /// `[N]G + [t_0]Y_c`.
    pub c_aud2: G<C>,
}

/// ZTX-0011's order with `Y_c` after `Y_a` and `C_aud2_0` after `D_aud_0`.
pub(crate) fn encode_second<C: ZCurve>(st: &TaxStatement<C>, y_c: &G<C>, c_aud2: &G<C>) -> Vec<u8> {
    let mut b = st
        .header
        .encode_with(op_tag_tax_aud2(), proof_system_id_tax_aud2::<C>());
    b.extend(st.block.encode());
    b.extend(be32_u64(st.tax_class as u64));
    b.extend(cat::<C>(&[
        &st.y_f, &st.y_a, y_c, &st.acc.c, &st.acc.d, &st.d_out, &st.c_deb,
    ]));
    for (j, l) in st.legs.iter().enumerate() {
        b.extend(cat::<C>(&[&l.y_t, &l.c_out, &l.c_aud, &l.d_aud]));
        if j == 0 {
            b.extend(cat::<C>(&[c_aud2]));
        }
    }
    b
}

impl<C: ZCurve> SecondTaxStatement<C> {
    /// `928 + 8P + 4P·M`: 2,976 B or 3,488 B on BLS12-381.
    pub fn len_for(fee_leg: bool) -> usize {
        debug_assert_eq!(HEADER_LEN + BLOCK_LEN + 32, 928);
        TaxStatement::<C>::len_for(fee_leg) + 2 * point_len::<C>()
    }

    pub fn encode(&self) -> Vec<u8> {
        encode_second(&self.tax, &self.y_c, &self.c_aud2)
    }

    /// The verifier's decoder, then the header's words as the token writes them.
    pub fn decode(b: &[u8]) -> Result<Self, ZError> {
        let body = Body::<C>::decode(b, true, None)?;
        let header = Header::decode_with(b, op_tag_tax_aud2(), proof_system_id_tax_aud2::<C>())?;
        let second = body.second;
        let (y_c, c_aud2) = second.ok_or(ZError::BadStatement("tax statement length"))?;
        Ok(Self {
            tax: TaxStatement::of(header, body),
            y_c,
            c_aud2,
        })
    }

    /// What the token stores (SAU-0038): `R2 = salt(16) ‖ 0x03 ‖ B2_0 ‖ B_1 ‖ [B_2]`, `B2_0` the built block of the payee's leg
    /// with `C_aud2_0` after it, the others as built. The byte after the salt is the record's own; no reader takes the form
    /// from it.
    pub fn record(&self) -> Vec<u8> {
        let built = self.tax.record();
        let (salt, legs) = built.split_at(16);
        let (first, rest) = legs.split_at(5 * point_len::<C>());
        let copy = cat::<C>(&[&self.c_aud2]);
        [salt, &[3], first, &copy, rest].concat()
    }

    /// [`TaxStatement::token_rules`] with the word of a direct call SAU-0031's; `Y_c` against the parties is the verifier's too.
    pub fn token_rules(&self, token_auditor: &G<C>) -> Result<(), ZError> {
        let bound = binds_auditor2(&self.tax.header.binding, &self.tax.y_a);
        self.tax.token_rules_as(token_auditor, bound)
    }

    /// The payee's leg as the second auditor opens it, `second_auditor` the record's word. No other leg has a copy.
    pub fn second_entry(&self, second_auditor: [u8; 32]) -> Result<SecondEntry<C>, ZError> {
        let h = &self.tax.header;
        let leg = self.tax.legs.first();
        Ok(SecondEntry {
            chain_id: h.chain_id,
            chain_uid: h.chain_uid,
            token: h.token,
            entry_ref: entry_ref(
                h.chain_id,
                &h.chain_uid,
                &h.token,
                &ua_of::<C>(&self.tax.y_f),
                h.send_counter,
            ),
            index: 0,
            c_aud2: self.c_aud2,
            d_aud: leg.ok_or(ZError::BadStatement("no such leg"))?.d_aud,
            second_auditor,
        })
    }
}

/// The built taxed proof with `A_aud2_0` after `A_Daud_0`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondTaxProof<C: ZCurve> {
    pub tax: TaxProof<C>,
    pub a_aud2: G<C>,
}

impl<C: ZCurve> SecondTaxProof<C> {
    pub fn encode(&self) -> Vec<u8> {
        self.tax.encode_with(&[self.a_aud2])
    }

    pub fn wire_len(ranges: &Ranges) -> usize {
        TaxProof::<C>::wire_len(ranges) + point_len::<C>()
    }

    pub fn decode(b: &[u8], ranges: &Ranges) -> Result<Self, ZError> {
        let (tax, a) = TaxProof::decode_with(b, ranges, 1)?;
        let a_aud2 = *a.first().ok_or(ZError::BadProof("tax proof length"))?;
        Ok(Self { tax, a_aud2 })
    }
}

/// A taxed payment with a second auditor to build.
#[derive(Clone)]
pub struct SecondTaxPayment<C: ZCurve> {
    /// `header.binding`: `Relayed`, or `Unwrap` of [`crate::aud2::direct_binding`].
    pub tax: TaxPayment<C>,
    pub y_c: G<C>,
}

/// A built payment, as [`crate::tax_proof::TaxBuilt`].
pub struct SecondTaxBuilt<C: ZCurve> {
    pub statement: SecondTaxStatement<C>,
    pub proof: SecondTaxProof<C>,
    pub witness: MultiTransferWitness<C>,
    pub envelopes: Vec<Envelope>,
}

/// Build and prove a taxed payment with a second auditor: the built payment's refusals, `Y_c`'s among them, before a salt is
/// drawn; its copy is made here from the payee's own amount.
pub fn prove_tax_second<C: ZCurve, R: RngCore + CryptoRng>(
    gens: &Gens<C>,
    key: &ZetherKey<C>,
    p: &SecondTaxPayment<C>,
    rng: &mut R,
) -> Result<SecondTaxBuilt<C>, ZError> {
    let (tax, c_aud2, mut witness, envelopes) = build(gens, key, &p.tax, Some(&p.y_c), rng)?;
    let c_aud2 = c_aud2.ok_or(ZError::BadStatement("no such leg"))?;
    let y_c = p.y_c;
    let statement = SecondTaxStatement { tax, y_c, c_aud2 };
    statement.token_rules(&p.tax.token_auditor)?;
    let stmt = statement.encode();
    Body::<C>::decode(&stmt, true, None)?.refusals(None)?;
    draw_blinds(&stmt, &mut witness, rng)?;
    let st = &statement.tax;
    let (tax, a) = prove_core(gens, &stmt, st, Some(y_c), &witness, |_| (), false, rng)?;
    let a_aud2 = *a.first().ok_or(ZError::BadStatement("no such leg"))?;
    Ok(SecondTaxBuilt {
        statement,
        proof: SecondTaxProof { tax, a_aud2 },
        witness,
        envelopes,
    })
}

/// The reference verifier of `Z_TX_TAX2`, as [`crate::tax_proof::verify_tax`].
pub fn verify_tax_second<C: ZCurve>(
    gens: &Gens<C>,
    statement: &[u8],
    proof: &[u8],
) -> Result<Transcript, ZError> {
    verify_but(gens, statement, proof, true, None).map(|(tr, _)| tr)
}
