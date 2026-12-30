// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed withdraw in bytes (ZAP-0074: `ua-rs` and this crate exchange bytes only): the consuming entry of [`crate::tax_ctx`], its
//! reference verifier and the payer's recovery, every point and scalar decoded as ZAP-0036 reads it. UNAUDITED.

use crate::circuit::withdraw::WithdrawPublic;
use crate::plonk::{fr_bytes, g1_bytes, ProvingKey, VerifyingKey};
use crate::sigma::{
    fr_in, g1_in, g1_or_o, proof_err, withdraw_variant, Domain, LinkBytes, OpeningPok, SigmaError,
    WithdrawWitBytes,
};
use crate::tax_ctx::{
    prove_tax_withdraw, recover_tax_spend, verify_tax_withdraw, KemAt, LeafPage, Payment,
    SpendEntry, SpentNote, TaxWithdrawProof, TaxWithdrawStmt, TaxedEntry, TaxedSpend,
};
use crate::tax_sigma::{CreditLeg, SigmaLeg, TaxCredit, TaxSigma};
use ark_bls12_381::Fr;
use ark_ff::Zero;
use zeroize::Zeroizing;
use zether_prover::tax::Block;
use zether_prover::tax_build::{Envelope, ENVELOPE_LEN};
use zether_prover::tax_pool::range_proofs_len;

/// [`TaxWithdrawStmt`] in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxWithdrawStmtBytes {
    pub domain: Domain,
    pub pool_id: [u8; 32],
    pub relayer: [u8; 32],
    pub fee: u64,
    pub valid_until: u64,
    pub delivery_hash: [u8; 32],
    pub block: Block,
    pub tax_class: u8,
    /// In leg order.
    pub keys: Vec<[u8; 128]>,
    pub y_a: Option<[u8; 128]>,
    pub key_epoch: u64,
    pub credit_copies: bool,
}

impl TaxWithdrawStmtBytes {
    /// The count before a point is decoded.
    fn parse(&self) -> Result<TaxWithdrawStmt, SigmaError> {
        if self.keys.len() != 2 + usize::from(self.block.fee_leg()) {
            return Err(SigmaError::Input("keys: count"));
        }
        Ok(TaxWithdrawStmt {
            domain: self.domain,
            pool_id: fr_in(&self.pool_id, "poolId")?,
            relayer: self.relayer,
            fee: self.fee,
            valid_until: self.valid_until,
            delivery_hash: self.delivery_hash,
            block: self.block.clone(),
            tax_class: self.tax_class,
            keys: self
                .keys
                .iter()
                .map(|y| g1_in(y, "Y"))
                .collect::<Result<_, _>>()?,
            y_a: self.y_a.as_ref().map(|y| g1_in(y, "Y_a")).transpose()?,
            key_epoch: self.key_epoch,
            credit_copies: self.credit_copies,
            second: None,
        })
    }
}

/// A leg of the credit and its part of the Σ link, by the entry's names; the copies and their part all zero without the copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaxLegBytes {
    pub c: [u8; 128],
    pub c_a: [u8; 128],
    pub d_a: [u8; 128],
    pub v: [u8; 128],
    pub a2: [u8; 128],
    pub a3: [u8; 128],
    pub a4: [u8; 128],
    pub a6: [u8; 128],
    pub z_v: [u8; 32],
    pub z_t: [u8; 32],
    pub z_g: [u8; 32],
}

/// What the entry takes: [`TaxWithdrawProof`] in bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxWithdrawBytes {
    pub root: [u8; 32],
    pub asp_root: [u8; 32],
    pub nf: [u8; 32],
    pub change_leaf: [u8; 32],
    pub wmemo: [u8; 32],
    pub ctx: [u8; 32],
    pub digest: [u8; 32],
    pub proof: Vec<u8>,
    pub d_w: [u8; 128],
    pub ccp_w: [u8; 128],
    pub a1: [u8; 128],
    pub a5: [u8; 128],
    pub z_s: [u8; 32],
    pub z_r0: [u8; 32],
    pub z_r1: [u8; 32],
    pub legs: Vec<TaxLegBytes>,
    /// Of `cCpW`.
    pub pok: [u8; 224],
    pub range_proofs: Vec<u8>,
    pub envelopes: Vec<Envelope>,
    pub split_memo: [u8; 24],
    pub link: Option<LinkBytes>,
}

impl TaxWithdrawBytes {
    pub fn of(o: &TaxWithdrawProof) -> TaxWithdrawBytes {
        let (p, c, s) = (&o.public, &o.credit, &o.sigma);
        let leg = |(c, s): (&CreditLeg, &SigmaLeg)| TaxLegBytes {
            c: g1_bytes(&c.c),
            c_a: g1_bytes(&c.c_a),
            d_a: g1_bytes(&c.d_a),
            v: g1_bytes(&c.v),
            a2: g1_bytes(&s.a2),
            a3: g1_bytes(&s.a3),
            a4: g1_bytes(&s.a4),
            a6: g1_bytes(&s.a6),
            z_v: fr_bytes(&s.z_v),
            z_t: fr_bytes(&s.z_t),
            z_g: fr_bytes(&s.z_g),
        };
        TaxWithdrawBytes {
            root: fr_bytes(&p.root),
            asp_root: fr_bytes(&p.asp_root),
            nf: fr_bytes(&p.nf),
            change_leaf: fr_bytes(&p.change_leaf),
            wmemo: fr_bytes(&p.wmemo),
            ctx: fr_bytes(&p.ctx),
            digest: o.digest,
            proof: o.proof.to_bytes(),
            d_w: g1_bytes(&c.d_w),
            ccp_w: g1_bytes(&c.ccp_w),
            a1: g1_bytes(&s.a1),
            a5: g1_bytes(&s.a5),
            z_s: fr_bytes(&s.z_s),
            z_r0: fr_bytes(&s.z_r0),
            z_r1: fr_bytes(&s.z_r1),
            legs: c.legs.iter().zip(&s.legs).map(leg).collect(),
            pok: o.pok.to_bytes(),
            range_proofs: o.range_proofs.clone(),
            envelopes: o.envelopes.clone(),
            split_memo: o.split_memo,
            link: o.link.as_ref().map(LinkBytes::of),
        }
    }

    /// Every count and length first: nothing is decoded or copied for a proof of another size than the statement's.
    fn parse(&self, st: &TaxWithdrawStmt) -> Result<TaxWithdrawProof, SigmaError> {
        if self.proof.len() != crate::strict::proof_len(1 + usize::from(self.link.is_some())) {
            return Err(SigmaError::Input("proof: length"));
        }
        if self.legs.len() != st.keys.len() {
            return Err(SigmaError::Input("legs: count"));
        }
        let ranges = range_proofs_len(&st.block).map_err(|_| SigmaError::BadTaxSigma)?;
        if self.range_proofs.len() != ranges {
            return Err(SigmaError::Input("rangeProofs: length"));
        }
        // at most one a role, in the entry's order
        if !self.envelopes.is_sorted_by(|a, b| a.role < b.role) {
            return Err(SigmaError::Input("envelopes: count"));
        }
        if self.envelopes.iter().any(|e| e.bytes.len() != ENVELOPE_LEN) {
            return Err(SigmaError::Input("envelope: length"));
        }
        let (mut credit, mut sigma) = (Vec::new(), Vec::new());
        for l in &self.legs {
            // the verifier holds the copies' shape to the statement's
            credit.push(CreditLeg {
                c: g1_in(&l.c, "c")?,
                c_a: g1_or_o(&l.c_a, "cA")?,
                d_a: g1_or_o(&l.d_a, "dA")?,
                v: g1_in(&l.v, "v")?,
            });
            sigma.push(SigmaLeg {
                a2: g1_in(&l.a2, "a2")?,
                a3: g1_or_o(&l.a3, "a3")?,
                a4: g1_or_o(&l.a4, "a4")?,
                a6: g1_in(&l.a6, "a6")?,
                z_v: fr_in(&l.z_v, "zV")?,
                z_t: fr_in(&l.z_t, "zT")?,
                z_g: fr_in(&l.z_g, "zG")?,
            });
        }
        Ok(TaxWithdrawProof {
            public: WithdrawPublic {
                root: fr_in(&self.root, "root")?,
                nf: fr_in(&self.nf, "nf")?,
                change_leaf: fr_in(&self.change_leaf, "changeLeaf")?,
                w: Fr::zero(),
                wmemo: fr_in(&self.wmemo, "wMemo")?,
                fee: Fr::from(st.fee),
                ctx: fr_in(&self.ctx, "ctx")?,
                pool_id: st.pool_id,
                asp_root: fr_in(&self.asp_root, "aspRoot")?,
            },
            digest: self.digest,
            proof: crate::strict::proof_canonical(&self.proof).map_err(proof_err)?,
            credit: TaxCredit {
                d_w: g1_in(&self.d_w, "dW")?,
                ccp_w: g1_in(&self.ccp_w, "cCpW")?,
                legs: credit,
                c_a2: None,
            },
            sigma: TaxSigma {
                a1: g1_in(&self.a1, "a1")?,
                a5: g1_in(&self.a5, "a5")?,
                legs: sigma,
                a7: None,
                z_s: fr_in(&self.z_s, "zS")?,
                z_r0: fr_in(&self.z_r0, "zR0")?,
                z_r1: fr_in(&self.z_r1, "zR1")?,
            },
            pok: OpeningPok::from_bytes(&self.pok)?,
            range_proofs: self.range_proofs.clone(),
            envelopes: self.envelopes.clone(),
            split_memo: self.split_memo,
            link: self.link.as_ref().map(LinkBytes::parse).transpose()?,
        })
    }
}

/// [`prove_tax_withdraw`] in bytes, `circuitId` `id` (8 to 15).
pub fn prove_tax_withdraw_bytes(
    pk: &ProvingKey,
    id: u8,
    st: &TaxWithdrawStmtBytes,
    wit: &WithdrawWitBytes,
    pay: &Payment,
) -> Result<TaxWithdrawBytes, SigmaError> {
    let o = prove_tax_withdraw(pk, withdraw_variant(id)?, &st.parse()?, wit.parse()?, pay)?;
    Ok(TaxWithdrawBytes::of(&o))
}

/// [`verify_tax_withdraw`] in bytes, after ZAP-0036's decoding of both (a decoding refusal is `Input`).
pub fn verify_tax_withdraw_bytes(
    vk: &VerifyingKey,
    id: u8,
    st: &TaxWithdrawStmtBytes,
    out: &TaxWithdrawBytes,
) -> Result<(), SigmaError> {
    let st = st.parse()?;
    verify_tax_withdraw(vk, withdraw_variant(id)?, &st, &out.parse(&st)?)
}

/// The second auditor of a taxed withdraw in bytes: its key and its UA (SAU-0014).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaxSecondBytes {
    pub y_c: [u8; 128],
    pub ua: [u8; 32],
}

/// [`TaxWithdrawBytes`] with a second auditor: its copy of `N` and that copy's commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxWithdrawSecondBytes {
    pub withdraw: TaxWithdrawBytes,
    pub c_a2: [u8; 128],
    pub a7: [u8; 128],
}

fn second_stmt(
    st: &TaxWithdrawStmtBytes,
    second: &TaxSecondBytes,
) -> Result<TaxWithdrawStmt, SigmaError> {
    Ok(TaxWithdrawStmt {
        second: Some((g1_in(&second.y_c, "Y_c")?, second.ua)),
        ..st.parse()?
    })
}

/// [`prove_tax_withdraw_bytes`] with a copy of `N` for a second auditor.
pub fn prove_tax_withdraw_second_bytes(
    pk: &ProvingKey,
    id: u8,
    st: &TaxWithdrawStmtBytes,
    second: &TaxSecondBytes,
    wit: &WithdrawWitBytes,
    pay: &Payment,
) -> Result<TaxWithdrawSecondBytes, SigmaError> {
    let st = second_stmt(st, second)?;
    let o = prove_tax_withdraw(pk, withdraw_variant(id)?, &st, wit.parse()?, pay)?;
    let own = |p: Option<_>| p.map(|p| g1_bytes(&p)).ok_or(SigmaError::Prover);
    Ok(TaxWithdrawSecondBytes {
        withdraw: TaxWithdrawBytes::of(&o),
        c_a2: own(o.credit.c_a2)?,
        a7: own(o.sigma.a7)?,
    })
}

/// [`verify_tax_withdraw_bytes`] with a second auditor.
pub fn verify_tax_withdraw_second_bytes(
    vk: &VerifyingKey,
    id: u8,
    st: &TaxWithdrawStmtBytes,
    second: &TaxSecondBytes,
    out: &TaxWithdrawSecondBytes,
) -> Result<(), SigmaError> {
    let st = second_stmt(st, second)?;
    let mut o = out.withdraw.parse(&st)?;
    o.credit.c_a2 = Some(g1_in(&out.c_a2, "cA2")?);
    o.sigma.a7 = Some(g1_in(&out.a7, "a7")?);
    verify_tax_withdraw(vk, withdraw_variant(id)?, &st, &o)
}

/// [`recover_tax_spend`] in bytes: `ask` and `nsec` the spent note's two secrets, big-endian and canonical.
pub fn recover_tax_spend_bytes(
    domain: &Domain,
    ask: &Zeroizing<[u8; 32]>,
    nsec: &Zeroizing<[u8; 32]>,
    spend: &SpendEntry,
    leaves: &[LeafPage],
    taxed: &TaxedEntry,
    kem: &[KemAt],
) -> Result<Option<TaxedSpend>, SigmaError> {
    let (ask, nsec) = (
        Zeroizing::new(fr_in(ask, "ask")?),
        Zeroizing::new(fr_in(nsec, "nsec")?),
    );
    let note = SpentNote {
        domain,
        ask: &ask,
        nsec: &nsec,
    };
    recover_tax_spend(&note, spend, leaves, taxed, kem)
}
