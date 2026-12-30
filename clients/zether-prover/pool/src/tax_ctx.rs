// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `Z_POOL_OUT_TAX`, the taxed withdraw (spec 2026-12-22-zether-pool-taxed-payment): the context word (ZPX-0003), the split memo
//! and the envelopes' seed (ZPX-0009), the consuming entry with its reference verifier, and the payer's recovery from the
//! pool's pages. The circuit is a hidden withdraw's (ids 8 to 15), its key and public inputs unchanged (ZPX-0002):
//! `w = N + T + F` leaves the note, and `ctx` alone tells the two entries apart.
//!
//! ```text
//! ctx       = digest mod r, digest = EIP-712(ZetherPoolPayWithTaxCtx{p, envHash, creditHash, memoHash, deliveryHash, auditorLinkHash})
//! info(L)   = L ‖ chainUid ‖ token(20) ‖ nullifier ‖ changeLeaf ‖ keccak256(credit record)
//! seedPay   = HKDF-SHA256(be32(ask),  info("SCAAS-ZETHER-POOL-PAYENV-V1") ‖ be8(kemVersionPayee) ‖ be8(kemVersionTax), 32)
//! splitMemo = (be8(N) ‖ be8(T) ‖ be8(F)) XOR HKDF-SHA256(be32(nsec), info("SCAAS-ZETHER-POOL-TAXMEMO-V1"), 24)
//! ```
//!
//! The envelope is `zether-prover`'s seal (PTX-0011), called by bytes. UNAUDITED.

use crate::circuit::withdraw::{self, Variant, WithdrawPublic, WithdrawWit};
use crate::note;
use crate::plonk::{self, cp, fr_bytes, Proof, ProvingKey, VerifyingKey};
use crate::poseidon::fr_from_be32;
use crate::sigma::{
    audit_ok, audit_prove, auditor_link_hash, gen, keccak, key_is, lca, os_seed, pok_prove,
    prove_cp, publics, rngs, u256, verify_pok, AuditorLink, Domain, OpeningPok, SigmaError, Trace,
    WithdrawStmt,
};
use crate::tax_range::{prove_ranges, verify_merged};
use crate::tax_sigma::{prove_link, LinkSecrets, Parties, TaxCredit, TaxForge, TaxSigma, TaxSkip};
use ark_bls12_381::{Fr, G1Affine};
use ark_ec::AffineRepr;
use ark_ff::{PrimeField, UniformRand, Zero};
use sha2::Sha256;
use zeroize::Zeroizing;
use zether_prover::tax::{Amounts, Block, MAX_TAX_CLASS};
use zether_prover::tax_build::{
    check_envelopes, env_hash, reopen_envelope, seal_envelopes, Envelope, EnvelopeContext,
    EnvelopeTo, PayRef, Role, FAMILY_ZETHER_POOL,
};
use zether_prover::ZError;

/// ZPX-0010's struct, its members in the entry's order.
const PAY_TYPE: &str = "ZetherPoolPayWithTax(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass)";
const CTX_TYPE: &str = "ZetherPoolPayWithTaxCtx(ZetherPoolPayWithTax p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash)";
/// SAU-0014, SAU-0039: the twin's members, then the second auditor.
const SECOND_PAY_TYPE: &str = "ZetherPoolPayWithTaxSecondAuditor(bytes32 chainUid,bytes32 root,bytes32 aspRoot,bytes32 nullifier,bytes32 changeLeaf,bytes32 wMemo,bytes32 relayer,uint64 fee,uint64 validUntilBlock,bytes32 payee,bytes32 taxAccount,bytes32 feePayee,uint32 taxRateLo,uint64 taxFloor,uint32 taxRateHi,uint64 taxCap,uint64 minAmt,uint32 feeRateLo,uint64 feeFloor,bytes32 payId,uint64 kemVersionPayee,uint64 kemVersionTax,uint8 taxClass,bytes32 secondAuditorUA)";
const SECOND_CTX_TYPE: &str = "ZetherPoolPayWithTaxSecondAuditorCtx(ZetherPoolPayWithTaxSecondAuditor p,bytes32 envHash,bytes32 creditHash,bytes32 memoHash,bytes32 deliveryHash,bytes32 auditorLinkHash)";
const LABEL_SEED: &[u8] = b"SCAAS-ZETHER-POOL-PAYENV-V1";
const LABEL_MEMO: &[u8] = b"SCAAS-ZETHER-POOL-TAXMEMO-V1";

// ---- the context word (ZPX-0003) ----

/// Every word of the context. `block.env_hash` is the context's own member, every other block word one of `p`.
#[derive(Clone, Copy, Debug)]
pub struct PayWithTaxCtx<'a> {
    pub root: [u8; 32],
    /// 0 without association.
    pub asp_root: [u8; 32],
    pub nullifier: [u8; 32],
    pub change_leaf: [u8; 32],
    pub w_memo: [u8; 32],
    pub relayer: [u8; 32],
    pub fee: u64,
    pub valid_until: u64,
    pub block: &'a Block,
    /// Of the payee's and the tax account's envelope, 0 without one.
    pub kem_versions: [u64; 2],
    pub tax_class: u8,
    /// `secondAuditorUA`, with a second auditor: then the context is `ZetherPoolPayWithTaxSecondAuditorCtx`.
    pub second: Option<[u8; 32]>,
    pub credit_hash: [u8; 32],
    pub memo_hash: [u8; 32],
    pub delivery_hash: [u8; 32],
    pub auditor_link_hash: [u8; 32],
}

fn u256_wide(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

impl PayWithTaxCtx<'_> {
    /// The statement digest under the token's domain; the circuit takes it mod `r`, the links and the opening proofs whole.
    pub fn digest(&self, d: &Domain) -> [u8; 32] {
        let b = self.block;
        let (pay_type, ctx_type) = match self.second {
            None => (PAY_TYPE, CTX_TYPE),
            Some(_) => (SECOND_PAY_TYPE, SECOND_CTX_TYPE),
        };
        let mut p = [
            keccak(pay_type.as_bytes()),
            d.chain_uid,
            self.root,
            self.asp_root,
            self.nullifier,
            self.change_leaf,
            self.w_memo,
            self.relayer,
            u256(self.fee),
            u256(self.valid_until),
            b.payee,
            b.tax_account,
            b.fee_payee,
            u256_wide(b.tax_rate_lo),
            u256_wide(b.tax_floor),
            u256_wide(b.tax_rate_hi),
            u256_wide(b.tax_cap),
            u256_wide(b.min_amt),
            u256_wide(b.fee_rate_lo),
            u256_wide(b.fee_floor),
            b.pay_id,
            u256(self.kem_versions[0]),
            u256(self.kem_versions[1]),
            u256(self.tax_class as u64),
        ]
        .to_vec();
        p.extend(self.second);
        let p = keccak(&p.concat());
        d.typed(keccak(
            &[
                keccak([ctx_type, pay_type].concat().as_bytes()),
                p,
                b.env_hash,
                self.credit_hash,
                self.memo_hash,
                self.delivery_hash,
                self.auditor_link_hash,
            ]
            .concat(),
        ))
    }
}

// ---- the split memo and the envelopes' seed (ZPX-0009) ----

/// What both derivations are keyed to: one build. `record_hash = keccak256(credit record)` fixes the split, so two builds
/// share a mask only when they share the plaintext.
#[derive(Clone, Copy, Debug)]
pub struct Attempt<'a> {
    pub domain: &'a Domain,
    pub nullifier: [u8; 32],
    pub change_leaf: [u8; 32],
    pub record_hash: [u8; 32],
}

impl Attempt<'_> {
    fn hkdf(&self, ikm: &Fr, label: &[u8], tail: &[u8], out: &mut [u8]) {
        let info = [
            label,
            &self.domain.chain_uid,
            &self.domain.token,
            &self.nullifier,
            &self.change_leaf,
            &self.record_hash,
            tail,
        ]
        .concat();
        hkdf::Hkdf::<Sha256>::new(None, &Zeroizing::new(fr_bytes(ikm))[..])
            .expand(&info, out)
            .expect("L <= 255*32");
    }

    /// The envelopes' seed, from the spend secret of the spent note's key chain: no view key, no delivery and, under
    /// `CREATOR`, no holder of the note's `ρ` has it.
    pub fn seed_pay(&self, ask: &Fr, kem_versions: [u64; 2]) -> Zeroizing<[u8; 32]> {
        let mut seed = Zeroizing::new([0u8; 32]);
        let tail = kem_versions.map(u64::to_be_bytes).concat();
        self.hkdf(ask, LABEL_SEED, &tail, &mut seed[..]);
        seed
    }

    /// `(N, T, F)` under the note's `nsec` (`nk`, or `ρ` under `CREATOR`), as `wMemo` is read.
    pub fn split_memo(&self, nsec: &Fr, split: &[u64; 3]) -> [u8; 24] {
        let mut m = [0u8; 24];
        self.hkdf(nsec, LABEL_MEMO, &[], &mut m);
        for (o, x) in m.iter_mut().zip(split.iter().flat_map(|v| v.to_be_bytes())) {
            *o ^= x;
        }
        m
    }

    /// The payer's statement of the split, taken only when it sums to the `w` that the proven `wMemo` unmasks. It is no proven
    /// split.
    pub fn open_split(&self, nsec: &Fr, memo: &[u8; 24], w: u64) -> Option<[u64; 3]> {
        let mut m = Zeroizing::new([0u8; 24]);
        self.hkdf(nsec, LABEL_MEMO, &[], &mut m[..]);
        let mut split = [0u64; 3];
        for (i, (k, c)) in m.iter().zip(memo).enumerate() {
            split[i / 8] = split[i / 8] << 8 | (k ^ c) as u64;
        }
        let sum: u128 = split.iter().map(|v| *v as u128).sum();
        (sum == w as u128).then_some(split)
    }
}

/// The versions the context and `seedPay` take, in role order, 0 without that envelope.
fn kem_versions(envelopes: impl Iterator<Item = (Role, u64)> + Clone) -> [u64; 2] {
    [Role::Payee, Role::TaxAccount].map(|r| {
        let of = envelopes.clone().find(|e| e.0 == r);
        of.map_or(0, |e| e.1)
    })
}

fn versions(envelopes: &[Envelope]) -> [u64; 2] {
    kem_versions(envelopes.iter().map(|e| (e.role, e.kem_version)))
}

// ---- the entry ----

/// What the call names beside the note: the withdraw's own words, the terms and parties, their keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxWithdrawStmt {
    pub domain: Domain,
    pub pool_id: Fr,
    pub relayer: [u8; 32],
    pub fee: u64,
    pub valid_until: u64,
    pub delivery_hash: [u8; 32],
    /// `env_hash` is computed from the envelopes, on both sides; the field is not read.
    pub block: Block,
    pub tax_class: u8,
    /// The payee's, the tax account's and, with a fee payee in the block, its key: each read by `keyOf` of its word.
    pub keys: Vec<G1Affine>,
    /// The token's auditor key, whether the credit carries the copies or not.
    pub y_a: Option<G1Affine>,
    pub key_epoch: u64,
    pub credit_copies: bool,
    /// The second auditor's key and its UA (SAU-0014): the payout is then `Z_POOL_OUT_TAX2`, with a copy of `N` for it and its own
    /// context, transcript and record.
    pub second: Option<(G1Affine, [u8; 32])>,
}

impl TaxWithdrawStmt {
    /// The hidden withdraw's statement the shared parts read (`fee`, `poolId`, the domain, the auditor key and its epoch).
    fn plain(&self) -> WithdrawStmt {
        WithdrawStmt {
            domain: self.domain,
            pool_id: self.pool_id,
            leg: 0,
            recipient: [0; 32],
            relayer: self.relayer,
            fee: self.fee,
            valid_until: self.valid_until,
            delivery_hash: self.delivery_hash,
            y_rcpt: gen(),
            y_a: self.y_a,
            key_epoch: self.key_epoch,
            credit_copy: self.credit_copies,
        }
    }

    pub fn parties(&self, bases: cp::Bases) -> Result<Parties, SigmaError> {
        let b = &self.block;
        let mut words = vec![b.payee, b.tax_account];
        if b.fee_leg() {
            words.push(b.fee_payee);
        }
        if self.keys.len() != words.len() {
            return Err(SigmaError::Input("a key a leg, the third with a fee payee"));
        }
        if self.credit_copies && self.y_a.is_none() {
            return Err(SigmaError::Input("no auditor key"));
        }
        Ok(Parties {
            domain: self.domain,
            legs: self.keys.iter().copied().zip(words).collect(),
            y_a: self.y_a.filter(|_| self.credit_copies),
            key_epoch: self.key_epoch,
            second: self.second,
            bases,
        })
    }
}

/// The amounts and the reference of a build. `F` is 0 without a fee payee.
#[derive(Clone, Copy)]
pub struct Payment<'a> {
    /// `N`, `T`, `F`, in shielded units; the witness's `w` is their sum.
    pub split: [u64; 3],
    /// The reference `block.pay_id` commits to; needed for an envelope alone.
    pub reference: Option<&'a PayRef>,
    /// The envelopes to seal it in, in role order. Each KEM key is the record's the caller authenticated.
    pub envelopes: &'a [EnvelopeTo],
}

/// What the call carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxWithdrawProof {
    pub public: WithdrawPublic,
    pub digest: [u8; 32],
    pub proof: Proof,
    pub credit: TaxCredit,
    pub sigma: TaxSigma,
    /// Of `cCpW` (ZAP-0067, role 2).
    pub pok: OpeningPok,
    pub range_proofs: Vec<u8>,
    pub envelopes: Vec<Envelope>,
    pub split_memo: [u8; 24],
    pub link: Option<AuditorLink>,
}

fn digest_of(
    var: Variant,
    st: &TaxWithdrawStmt,
    p: &WithdrawPublic,
    credit: &TaxCredit,
    envelopes: &[Envelope],
    split_memo: &[u8; 24],
    link: Option<[&G1Affine; 3]>,
) -> [u8; 32] {
    PayWithTaxCtx {
        root: fr_bytes(&p.root),
        asp_root: if var.association {
            fr_bytes(&p.asp_root)
        } else {
            [0; 32]
        },
        nullifier: fr_bytes(&p.nf),
        change_leaf: fr_bytes(&p.change_leaf),
        w_memo: fr_bytes(&p.wmemo),
        relayer: st.relayer,
        fee: st.fee,
        valid_until: st.valid_until,
        block: &Block {
            env_hash: env_hash(envelopes),
            ..st.block.clone()
        },
        kem_versions: versions(envelopes),
        tax_class: st.tax_class,
        second: st.second.map(|c| c.1),
        credit_hash: keccak(&credit.abi()),
        memo_hash: keccak(split_memo),
        delivery_hash: st.delivery_hash,
        auditor_link_hash: auditor_link_hash(link),
    }
    .digest(&st.domain)
}

fn build_err(e: ZError) -> SigmaError {
    match e {
        ZError::Tax(name) => SigmaError::Tax(name),
        ZError::Rng => SigmaError::Rng,
        ZError::BadStatement(what) => SigmaError::Input(what),
        _ => SigmaError::Input("the taxed withdraw's inputs"),
    }
}

fn hidden(var: Variant, id: Option<u8>, bases: usize) -> Result<(), SigmaError> {
    if !var.hidden {
        return Err(SigmaError::Input(
            "circuitId: a taxed withdraw takes a hidden withdraw's",
        ));
    }
    key_is(id, var.id().id())?;
    if bases != 1 + usize::from(var.link) {
        return Err(SigmaError::KeyMismatch);
    }
    Ok(())
}

/// Every refusal of the builder, before anything is drawn: the keys (each its word's, no two equal, none the auditor's), the
/// class, the reference and the envelopes, then PTX-0002's rule by PTX-0012's names with the note's value as the balance.
fn check(
    var: Variant,
    st: &TaxWithdrawStmt,
    p: &Parties,
    wit: &WithdrawWit,
    pay: &Payment,
) -> Result<(), SigmaError> {
    p.check()?;
    let auditor = st.y_a.is_some_and(|y| st.keys.contains(&y));
    if p.equal_keys() || auditor {
        return Err(SigmaError::Tax("EQUAL_KEYS"));
    }
    if var.link && st.y_a.is_none_or(|y| y.is_zero()) {
        return Err(SigmaError::Input("no auditor key"));
    }
    if !(1..=MAX_TAX_CLASS).contains(&st.tax_class) {
        return Err(SigmaError::Input("tax: taxClass"));
    }
    check_envelopes(&st.block, pay.reference, pay.envelopes).map_err(build_err)?;
    let [n, t, f] = pay.split.map(u128::from);
    let amounts = Amounts {
        n,
        t,
        f,
        fee: st.fee as u128,
    };
    let refusal = st.block.refusal(&amounts, Some(wit.v as u128));
    if let Some(name) = refusal.map_err(build_err)? {
        return Err(SigmaError::Tax(name));
    }
    if n + t + f != wit.w as u128 {
        return Err(SigmaError::Input("w: not N + T + F"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn call(
    pk: &ProvingKey,
    var: Variant,
    st: &TaxWithdrawStmt,
    wit: WithdrawWit,
    pay: &Payment,
    seed: &mut [u8; 32],
    forge: &TaxForge,
) -> Result<(TaxWithdrawProof, Trace), SigmaError> {
    hidden(var, pk.vk.circuit_id(), pk.vk.cp_bases.len())?;
    let (b, plain) = (pk.vk.cp_bases[0], st.plain());
    let parties = st.parties(b)?;
    if !forge.unchecked {
        check(var, st, &parties, &wit, pay)?;
    }
    let honest = publics(var, &plain, &wit)?;
    let (mut plonk_rng, mut rng) = rngs(seed)?;
    let mut tr = Trace::default();
    let w = Fr::from(wit.w);

    // the commitments' blinders, then every secret of the credit and the link's t, before the digest (ZAP-0068)
    let mut blinders = Zeroizing::new(Vec::<(Fr, Fr)>::with_capacity(2));
    blinders.push((Fr::rand(&mut rng), Fr::rand(&mut rng)));
    tr.log("CP", 2, &["r_0", "r_1"], &[blinders[0].0, blinders[0].1]);
    let mut ccps = vec![cp::commit(w, blinders[0].0, blinders[0].1, &b)];
    let mut v = Zeroizing::new(Vec::with_capacity(parties.legs.len()));
    match &forge.v {
        Some(x) => v.extend(x.iter().copied()),
        None => v.extend(
            pay.split
                .iter()
                .take(parties.legs.len())
                .map(|x| Fr::from(*x)),
        ),
    }
    let x = LinkSecrets::draw(v, parties.t_legs(), &mut rng, &mut tr, forge);
    let credit = x.credit(&parties, ccps[0], forge);
    let mut link_t = Zeroizing::new(Fr::zero());
    let link = if let (true, Some(ya)) = (var.link, st.y_a) {
        let r = (Fr::rand(&mut rng), Fr::rand(&mut rng));
        tr.log("CP", 3, &["r_0", "r_1"], &[r.0, r.1]);
        blinders.push(r);
        ccps.push(cp::commit(wit.label, r.0, r.1, &pk.vk.cp_bases[1]));
        *link_t = Fr::rand(&mut rng);
        tr.log("auditor", 3, &["t"], &[*link_t]);
        let c_a = lca(&[gen(), ya], &[wit.label, *link_t]);
        Some((c_a, lca(&[gen()], &[*link_t]), ccps[1]))
    } else {
        None
    };

    // the envelopes and the split memo, keyed to this credit's record
    let at = Attempt {
        domain: &st.domain,
        nullifier: fr_bytes(&honest.nf),
        change_leaf: fr_bytes(&honest.change_leaf),
        record_hash: keccak(&credit.record(&parties)),
    };
    let kem = kem_versions(pay.envelopes.iter().map(|e| (e.role, e.kem_version)));
    let envelopes = seal_envelopes(
        &at.seed_pay(&wit.ask, kem),
        (&st.domain.chain_uid, &st.domain.token),
        &st.block,
        pay.reference,
        pay.envelopes,
    )
    .map_err(build_err)?;
    let split_memo = at.split_memo(if var.creator { &wit.rho } else { &wit.nk }, &pay.split);

    // the digest over the final fields and points, then the proof with ctx = digest mod r
    let link_points = link.as_ref().map(|l| [&l.0, &l.1, &l.2]);
    let digest = digest_of(
        var,
        st,
        &honest,
        &credit,
        &envelopes,
        &split_memo,
        link_points,
    );
    let public = WithdrawPublic {
        ctx: Fr::from_be_bytes_mod_order(&digest),
        ..honest
    };
    let (c, cm) =
        withdraw::build(var, &public, Some(wit.clone())).map_err(|_| SigmaError::Prover)?;
    let proof = prove_cp(&mut plonk_rng, pk, c, cm, &blinders, &ccps, None)?;
    let pb = proof.to_bytes();

    let (sigma, state) = prove_link(
        &parties,
        &digest,
        &credit,
        &x,
        blinders[0],
        &mut rng,
        &mut tr,
        forge,
    )?;
    let range_proofs = prove_ranges(state, &digest, &st.block, &x, &mut rng, &mut tr, forge)?;
    let k = [Fr::rand(&mut rng), Fr::rand(&mut rng), Fr::rand(&mut rng)];
    let pok = pok_prove(
        &st.domain,
        &digest,
        2,
        &pb,
        &b,
        &credit.ccp_w,
        (w, blinders[0].0, blinders[0].1),
        k,
        &mut tr,
    )?;
    let link = link
        .map(|points| {
            audit_prove(
                &plain,
                &pk.vk.cp_bases[1],
                forge.link_digest.as_ref().unwrap_or(&digest),
                &pb,
                points,
                blinders[1],
                (*link_t, wit.label, wit.label),
                &mut rng,
                &mut tr,
            )
        })
        .transpose()?;
    Ok((
        TaxWithdrawProof {
            public,
            digest,
            proof,
            credit,
            sigma,
            pok,
            range_proofs,
            envelopes,
            split_memo,
            link,
        },
        tr,
    ))
}

/// P1's taxed withdraw (circuits 8 to 15). Every refusal precedes the first draw, but for a KEM key that is not scheme 1's,
/// which leaves no byte either.
pub fn prove_tax_withdraw(
    pk: &ProvingKey,
    var: Variant,
    st: &TaxWithdrawStmt,
    wit: WithdrawWit,
    pay: &Payment,
) -> Result<TaxWithdrawProof, SigmaError> {
    let mut seed = os_seed()?;
    Ok(call(pk, var, st, wit, pay, &mut seed, &TaxForge::default())?.0)
}

/// Test only: the entry with its trace, from `seed` or fresh, with a forgery.
#[cfg(feature = "test-hooks")]
#[allow(clippy::too_many_arguments)]
pub fn prove_tax_withdraw_traced(
    pk: &ProvingKey,
    var: Variant,
    st: &TaxWithdrawStmt,
    wit: WithdrawWit,
    pay: &Payment,
    seed: Option<[u8; 32]>,
    forge: &TaxForge,
) -> Result<(TaxWithdrawProof, Trace), SigmaError> {
    let mut seed = match seed {
        Some(x) => Zeroizing::new(x),
        None => os_seed()?,
    };
    call(pk, var, st, wit, pay, &mut seed, forge)
}

fn verify_but(
    vk: &VerifyingKey,
    var: Variant,
    st: &TaxWithdrawStmt,
    out: &TaxWithdrawProof,
    skip: &TaxSkip,
) -> Result<(), SigmaError> {
    hidden(var, vk.circuit_id(), vk.cp_bases.len())?;
    let bases = &vk.cp_bases;
    // the shared `B2`, `B3` are the first column's, as the plain verifier asks (review Z-19)
    if bases.iter().any(|b| (b.1, b.2) != (bases[0].1, bases[0].2)) {
        return Err(SigmaError::KeyMismatch);
    }
    if out.link.is_some() != var.link {
        return Err(SigmaError::BadProof);
    }
    let parties = st.parties(bases[0])?;
    if !skip.recipients {
        parties.recipients()?;
    }
    let digest = digest_of(
        var,
        st,
        &out.public,
        &out.credit,
        &out.envelopes,
        &out.split_memo,
        out.link.as_ref().map(|l| [&l.c_a, &l.d_a, &l.ccp]),
    );
    let public = WithdrawPublic {
        w: Fr::zero(),
        fee: Fr::from(st.fee),
        pool_id: st.pool_id,
        ctx: Fr::from_be_bytes_mod_order(&digest),
        asp_root: if var.association {
            out.public.asp_root
        } else {
            Fr::zero()
        },
        ..out.public
    };
    if out.digest != digest || out.public != public {
        return Err(SigmaError::BadProof);
    }
    let mut ccp = vec![out.credit.ccp_w];
    ccp.extend(out.link.iter().map(|l| l.ccp));
    if !plonk::verify_any(vk, &public.inputs(var), &ccp, &out.proof) {
        return Err(SigmaError::BadProof);
    }
    if let Some(l) = &out.link {
        audit_ok(&st.plain(), &bases[1], &digest, l, None)?;
    }
    verify_merged(
        &parties,
        &digest,
        &st.block,
        &out.credit,
        &out.sigma,
        &out.range_proofs,
        skip,
    )?;
    let pb = out.proof.to_bytes();
    let pok = |role, b, ccp, pok| verify_pok(&st.domain, &digest, role, &pb, b, ccp, pok);
    pok(2, &bases[0], out.credit.ccp_w, &out.pok)?;
    if let Some(l) = &out.link {
        pok(3, &bases[1], l.ccp, &l.pok)?;
    }
    Ok(())
}

/// The reference verifier, in ZPX-0011 (7)'s order: each leg's key the one its word names (`RECIPIENT_KEY_MISMATCH`), the
/// PLONK proof under this entry's `ctx` (`BadProof`), the auditor link (`BadAuditorLink`), the taxed link with its range
/// proofs (`BadCredit`, `BadTaxSigma`), the opening proofs (`BadOpeningPok`). What the entry reads from its own state (the
/// class, the terms, the copies' mode, the auditor's key as a party) is the token's.
pub fn verify_tax_withdraw(
    vk: &VerifyingKey,
    var: Variant,
    st: &TaxWithdrawStmt,
    out: &TaxWithdrawProof,
) -> Result<(), SigmaError> {
    verify_but(vk, var, st, out, &TaxSkip::default())
}

/// Test only: the reference verifier with the checks `skip` names dropped.
#[cfg(feature = "test-hooks")]
pub fn verify_tax_withdraw_skipping(
    vk: &VerifyingKey,
    var: Variant,
    st: &TaxWithdrawStmt,
    out: &TaxWithdrawProof,
    skip: &TaxSkip,
) -> Result<(), SigmaError> {
    verify_but(vk, var, st, out, skip)
}

// ---- the payer's recovery (ZPX-0009, ZPX-0012) ----

/// A kind 4 spend of `poolSpends`, of a note the caller already holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendEntry {
    pub nullifier: [u8; 32],
    pub change_index: u32,
    pub w_memo: [u8; 32],
}

/// A page of `poolLeaves`: the leaves from position `from`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafPage {
    pub from: u32,
    pub leaves: Vec<[u8; 32]>,
}

/// The same position of `poolTaxedSpends`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxedEntry {
    /// The credit record's bytes.
    pub record: Vec<u8>,
    pub payee: [u8; 32],
    pub tax_account: [u8; 32],
    pub fee_payee: [u8; 32],
    pub pay_id: [u8; 32],
    pub tax_class: u8,
    pub split_memo: [u8; 24],
    pub envelopes: Vec<Envelope>,
}

/// `paymentKemAt(recipient, 1, version)`: the key state holds at the version an entry records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemAt {
    pub recipient: [u8; 32],
    pub version: u64,
    pub kem_pk: Vec<u8>,
}

/// The spent note's two secrets: `ask` of the participant that spent it, `nsec` its nullifier's.
pub struct SpentNote<'a> {
    pub domain: &'a Domain,
    pub ask: &'a Fr,
    pub nsec: &'a Fr,
}

/// A recovered taxed spend; the parties, the class and `payId` are the entry's own words.
pub struct TaxedSpend {
    /// What left the note, proven.
    pub w: u64,
    /// `N`, `T`, `F` as the payer wrote them; `None` when the memo does not sum to `w`.
    pub split: Option<[u64; 3]>,
    /// Each envelope's reference, `None` ("unavailable") when it does not open.
    pub references: Vec<(Role, Option<PayRef>)>,
}

/// The payer's own spend from its seed and the pages alone: `None` when the change's leaf word is in none of `leaves` (the line
/// waits, nothing is guessed). `kem` holds the answers for every envelope of the read, whoever's it is (ZPX-0012's read rule).
/// `Input` when `wMemo` is not one of this note's.
pub fn recover_tax_spend(
    note: &SpentNote,
    spend: &SpendEntry,
    leaves: &[LeafPage],
    taxed: &TaxedEntry,
    kem: &[KemAt],
) -> Result<Option<TaxedSpend>, SigmaError> {
    let Some(change_leaf) = leaves.iter().find_map(|p| {
        let i = spend.change_index.checked_sub(p.from)?;
        p.leaves.get(i as usize).copied()
    }) else {
        return Ok(None);
    };
    let word = |b: &[u8; 32], name| fr_from_be32(b).ok_or(SigmaError::Input(name));
    let w = note::wmemo_recover(
        word(&spend.w_memo, "wMemo")?,
        *note.nsec,
        word(&change_leaf, "changeLeaf")?,
    )
    .ok_or(SigmaError::Input("wMemo: not this note's"))?;
    let at = Attempt {
        domain: note.domain,
        nullifier: spend.nullifier,
        change_leaf,
        record_hash: keccak(&taxed.record),
    };
    let seed = at.seed_pay(note.ask, versions(&taxed.envelopes));
    let references = taxed.envelopes.iter().map(|e| {
        let recipient = match e.role {
            Role::Payee => &taxed.payee,
            Role::TaxAccount => &taxed.tax_account,
        };
        let c = EnvelopeContext {
            family: FAMILY_ZETHER_POOL,
            role: e.role,
            chain_uid: &note.domain.chain_uid,
            token: &note.domain.token,
            recipient,
            kem_version: e.kem_version,
            pay_id: &taxed.pay_id,
        };
        let key = kem
            .iter()
            .find(|k| k.recipient == *recipient && k.version == e.kem_version);
        let opened = key.and_then(|k| reopen_envelope(&seed, &c, &k.kem_pk, &e.bytes));
        (e.role, opened)
    });
    Ok(Some(TaxedSpend {
        w,
        split: at.open_split(note.nsec, &taxed.split_memo, w),
        references: references.collect(),
    }))
}
