// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The ragequit and the auditor link, proved (pqz-pool L3 Task 15; PQP-0030, PQP-0029, PQP-0036; the cooperative exit:
//! PQP-0114): the ragequit ([`PqzPoolSpend::prove_ragequit`], op 12, payout 1 or 2, `C0` or `C1`), its `PqzPoolRagequitAuth`
//! by the deposit record's depositor ([`super::sign_ragequit`], Task 11), the depositor's signature over a cooperative exit's
//! handoff ([`sign_ragequit_handoff`]) and the link ([`PqzPoolSpend::prove_link`], op 14).
//!
//! ```text
//! ragequit  nf as a withdraw's (LINEAGE C_10(ρ, nk; π + idx), CREATOR H_2(ρ; π + idx)); owner C0 (ask, nk, d_k), C1 the address a
//!           payout 1: amount v, keyVersion 0, openingsHash 0; payout 2: the depositor's credit, `seed_out` under the ragequit's
//!           label and a fresh salt (Task 12)
//! link      ρ_l    = HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-V1" ‖ chainUid ‖ token ‖ nf ‖ salt)        (the record's nf and salt)
//!           check  C_12(ρ_l, (n, 0^7); π) = the record's linkCommit, before anything else
//!           seed   HKDF(poolSeed, "SCAAS-PQZ-POOL-LINK-ENC-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ keccak256(pk_a)), the one leg's
//!                  encryption seed: a re-proof under a rotated auditor key never reuses its randomness
//!           (u_l, v_l) = Enc(pk_a, digits(n), seed); linkHash = keccak256(abi.encode((bytes u, bytes v))) of the stored forms
//! ```
//!
//! **The cooperative exit** (PQP-0030): a note's owner proves a payout 1 to the deposit's depositor only as shown, the depositor
//! and the value taken as named fields and compared with the record's depositor and the value the note rebuilds (`Argument`,
//! no proof); the depositor signs the handoff only when the owner's proof verifies over the statement rebuilt here from its `op`
//! and the leaf the depositor read.
//!
//! **One record fixes one value** (PQP-0064's Change of 2026-12-22): a link's `n` is held to the record's `linkCommit` before
//! the link group's seed is derived, so a wrong `n` is refused with nothing encrypted or proved, after a restart too.
//!
//! No answer holds a secret; a failed proof answers nothing. PQZ ≠ Zether. UNAUDITED.
use super::derive::{link_commitment, nullifier, Derived, Elem, Line};
use super::prove::{encrypt, fresh_salt, PayoutOp, PqzPoolPayoutKeys};
use super::request::{agreed, key_on_record, PqzPoolToken};
use super::sink::{line_words, PqzPoolLineWords};
use super::tree::Trees;
use super::typed::{
    digest_elem, sign_ragequit, word, PqzPoolDomain, PqzPoolSignature, PqzPoolSigner,
};
use super::verify::verified;
use super::withdraw::{
    coeffs, header, lanes, number, readers, registered, spent_id, Hash, PqzPoolOpening,
    PqzPoolOutput, PqzPoolReaderKey, PqzPoolRules, PqzPoolSender, PqzPoolWithdrawBuilt,
};
use super::PqzPoolSpend;
use crate::facade::pqz_pack::pack;
use crate::wallet::entries::abi_encode;
use crate::wallet::{pool_digest, to_hex, Error, Expect, Result};
use pqz_ffi::pqzl::PK_BYTES;
use pqz_ffi::stmt::pool::{Body, Flags, Link, Payout, PoolName, PoolStmt, Ragequit};
use pqz_ffi::stmt::u64_word;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const NO_FLAGS: Flags = Flags {
    a: false,
    c: false,
    l: false,
    u: false,
};

/// Whom a ragequit pays and who builds it.
pub enum PqzPoolRagequitTo<'a> {
    /// Payout 1, the note's whole value public, built by the depositor (this handle's UA).
    Public,
    /// Payout 2, a credit to the depositor (this handle's UA) at its current key, held to its registry record; the auditor's
    /// key exactly when the token has one. `value`: the note's, as the depositor was shown it, since the signed operation states
    /// no amount.
    Credit {
        value: u64,
        key: PqzPoolReaderKey<'a>,
        auditor: Option<PqzPoolReaderKey<'a>>,
    },
    /// The cooperative exit's owner proof (payout 1): the depositor and the note's value the owner was shown.
    Cooperative { depositor: [u8; 32], value: u64 },
}

/// A ragequit to build.
pub struct PqzPoolRagequitArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    pub rules: PqzPoolRules,
    /// The deposit record's `depositor` and the deposit's number.
    pub depositor: [u8; 32],
    pub deposit_no: u32,
    /// `leaves[leafIndex]` as stored, its index and `poolNextIndex` of the same read.
    pub leaf: Elem,
    pub leaf_index: u32,
    pub leaf_count: u64,
    pub opening: PqzPoolOpening<'a>,
    /// A received note's on a token with openings.
    pub line: Option<PqzPoolLineWords<'a>>,
    pub to: PqzPoolRagequitTo<'a>,
    pub valid_until_block: u64,
}

/// A link record as read: the withdraw's nullifier, its nullifier record's salt, `linkCommit`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolLinkRecord {
    pub nullifier: Elem,
    pub salt: [u8; 16],
    pub link_commit: Elem,
}

name_alone!(PqzPoolLinkRecord);

/// What a link is proved for.
#[derive(Clone, Copy)]
pub enum PqzPoolLinkFor<'a> {
    /// `mtxPoolLink` of a link not landed yet, sent and paid by these words
    Landing(PqzPoolSender),
    /// the auditor's evidence of a link that landed (PFS-0030): `stored` its ciphertext in state, `u ‖ v` in the stored form, which
    /// the one made again must equal. It names no sender and its last block is 0, which the token refuses at every block
    Evidence { stored: &'a [u8] },
}

name_alone!(PqzPoolLinkFor<'a>);

/// A link to build.
pub struct PqzPoolLinkArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    pub rules: PqzPoolRules,
    pub record: &'a PqzPoolLinkRecord,
    /// The label's deposit number the wallet holds for the note spent; held to the record's `linkCommit`.
    pub deposit_no: u32,
    /// The record's epoch auditor's current key, held to its registry record.
    pub auditor: PqzPoolReaderKey<'a>,
    pub made_for: PqzPoolLinkFor<'a>,
}

/// The sender of a link that is evidence alone.
const NO_SENDER: PqzPoolSender = PqzPoolSender {
    relayer: [0; 20],
    fee_recipient: [0; 32],
    valid_until_block: 0,
};

/// A link, proved: `op` the entry's `PqzPoolLinkOpen`, `u` and `v` the `PqzPoolLink` in the stored form. Public outputs only.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolLinkBuilt {
    pub op: Value,
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

name_alone!(PqzPoolLinkBuilt);

/// `linkHash = keccak256(abi.encode(PqzPoolLink(u, v)))` of the stored forms (PQP-0029): the struct's offset, then its
/// fields.
pub(super) fn link_hash(u: &[u8], v: &[u8]) -> Result<[u8; 32]> {
    let mut offset = [0u8; 32];
    offset[31] = 32;
    let fields = abi_encode(&["bytes", "bytes"], &[&to_hex(u).into(), &to_hex(v).into()])?;
    Ok(crate::keccak256(&[&offset[..], &fields].concat()))
}

/// Test-only (feature `vectors`): [`link_hash`] of the expanded (`be8`) lanes `u`, `v`, packed here as the entry takes them.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_link_hash(u: &[u8], v: &[u8]) -> Result<[u8; 32]> {
    let part = |b: &[u8]| pack(b).ok_or(Error::Argument);
    link_hash(&part(u)?, &part(v)?)
}

impl PqzPoolSpend {
    /// The ragequit (op 12, PQP-0030) of the note at `a.leaf_index`, proved; its `PqzPoolRagequitAuth` is the depositor's
    /// ([`super::sign_ragequit`], or [`sign_ragequit_handoff`] for a cooperative exit). The answer's `op` is the entry's
    /// `PqzPoolRagequit`, `out` a credit's ciphertext and openings.
    ///
    /// Nothing derived, encrypted or proved on: `Argument` for reads not agreed, another token, a position at or above the
    /// leaf count, a payout 1 or 2 not built by the depositor itself, a credit to another UA or to a key off its record, a
    /// cooperative exit whose shown depositor is not the record's; then, once the note is opened, for a note its source does not
    /// open at that leaf, another deposit number, `β` 1 under `LINEAGE`, a value of 0, a cooperative exit or a credit whose
    /// shown value is not the note's, a received note whose line fails the payee's check ([`PqzPoolLineWords`];
    /// `PqzSinkCreditNeeded` where it was not given), a head of another owner's note (`poolRecover`) but by its own depositor
    /// under `CREATOR`; `PqzSetMismatch`; the payout's codes (Task 12); `Rng`, `KeyRevoked`, `InternalFault`.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_ragequit;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_ragequit;
    /// ```
    pub fn prove_ragequit(&self, a: &PqzPoolRagequitArgs<'_>) -> Result<PqzPoolWithdrawBuilt> {
        let (t, d, rules) = (a.token, a.domain, &a.rules);
        agreed(rules.reads_agreed)?;
        let h = Hash::of(t)?;
        if (t.chain_uid, t.token) != (d.chain_uid, d.contract)
            || u64::from(a.leaf_index) >= a.leaf_count
        {
            return Err(Error::Argument);
        }
        let own = a.depositor == self.0.ua;
        let keys: Option<PqzPoolPayoutKeys> = match &a.to {
            PqzPoolRagequitTo::Public if own => None,
            PqzPoolRagequitTo::Credit { key, auditor, .. } if own && key.ua == self.0.ua => {
                Some(readers(rules, registered(rules, key)?, auditor.as_ref())?)
            }
            PqzPoolRagequitTo::Cooperative { depositor, .. } if *depositor == a.depositor => None,
            _ => return Err(Error::Argument),
        };
        a.opening.one_wallet(self)?;
        let credit = a.opening.check(d, &a.leaf)?;
        if credit.as_ref().is_some_and(|s| s.from_ua != self.0.ua) {
            return Err(Error::Argument);
        }
        let at = (a.leaf_index, a.leaf, a.leaf_count);
        let line = line_words(t, rules, at, a.line.as_ref())?;
        self.0.leased(|l| {
            let mut note = l.note(&h, t, &a.opening, a.leaf_index, credit.as_ref())?;
            let shown_value = match &a.to {
                PqzPoolRagequitTo::Credit { value, .. }
                | PqzPoolRagequitTo::Cooperative { value, .. } => *value,
                // stated by the operation: `sign_ragequit` holds it to what is shown
                PqzPoolRagequitTo::Public => note.v,
            };
            if note.deposit_no != a.deposit_no
                || (note.beta && !rules.creator)
                || note.v == 0
                || shown_value != note.v
                // another owner's note: its depositor's own ragequit under CREATOR, whose relation takes the address alone
                || (note.other.is_some() && !(own && rules.creator))
            {
                return Err(Error::Argument);
            }
            let trees = Trees::new(h.set, h.m, &t.chain_uid, &t.token);
            let label = trees.label(note.deposit_no);
            let mut owner = l.spend_keys(&h, note.version, note.k)?;
            owner.a = note.other.unwrap_or(owner.a);
            if h.leaf(note.v, note.beta, &label, &owner.a, &note.rho)? != a.leaf {
                return Err(Error::Argument);
            }
            l.held_to_line(t, &h, rules.opening, &mut note, a.leaf_index, line.as_ref())?;
            let nk = (!rules.creator).then_some(&*owner.nk);
            let nf = nullifier(h.set, h.m, &h.pi, a.leaf_index, &note.rho, nk)?;
            let salt = fresh_salt(None)?;
            let paid = keys
                .as_ref()
                .map(|k| {
                    let op = PayoutOp::Ragequit {
                        salt,
                        amount: note.v,
                    };
                    let p = l.payout(t, &op, &nf, k)?;
                    let (out, hash) = PqzPoolOutput::of(&p)?;
                    Ok::<_, Error>((k, p, out, hash))
                })
                .transpose()?;
            let (key_version, openings_hash) = paid
                .as_ref()
                .map_or((0, [0; 32]), |(k, _, _, hash)| (k.stated().0, *hash));
            let op = json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token),
                "depositor": to_hex(&a.depositor), "depositNo": a.deposit_no, "leafIndex": a.leaf_index,
                "nullifier": pool_digest(&nf), "payout": if paid.is_some() { 2 } else { 1 },
                "amount": if paid.is_some() { 0 } else { note.v }, "keyVersion": key_version,
                "salt": to_hex(&salt), "openingsHash": to_hex(&openings_hash),
                "validUntilBlock": a.valid_until_block});
            let payout = match &paid {
                None => Payout::Public(note.v),
                Some((k, p, _, _)) => {
                    let (_, pk_d, pk_a) = k.stated();
                    Payout::Hidden {
                        pk_d: coeffs(pk_d),
                        pk_a: pk_a.map(coeffs),
                        u: coeffs(&p.enc.u[..]),
                        v_d: lanes(p.enc.vs.first().ok_or(Error::InternalFault)?)?,
                        v_a: p.enc.vs.get(1).map(|v| lanes(v)).transpose()?,
                    }
                }
            };
            let body = Ragequit {
                depositor: a.depositor,
                pi: h.pi,
                idx: a.leaf_index,
                cm: a.leaf,
                label,
                nf,
                payout,
            };
            let stmt = ragequit_statement(t, u64_word(d.chain_id), rules.creator, &op, body)?;
            let p = paid.as_ref().map(|(_, p, _, _)| (p, note.v));
            let proof = wit::ragequit(l, &stmt, rules.creator, &note, &owner, p)?;
            Ok(PqzPoolWithdrawBuilt {
                op,
                stmt,
                proof,
                out: paid.map(|(_, _, out, _)| out),
                second: None,
            })
        })
    }

    /// The auditor link (op 14, PQP-0036, PQP-0029) of the landed withdraw `a.record`, proved; unsigned, its authority the
    /// proof. `n` is held to the record's `linkCommit` first (module doc), so it is built again after a rotation or a restart
    /// with nothing kept.
    ///
    /// Nothing encrypted or proved on: `Argument` for reads not agreed, another token, a token without the link, an auditor's
    /// key that is not its record's, a record that is not this seed's under its nullifier and salt, an `n` its `linkCommit`
    /// does not commit to; `PqzSetMismatch`; `Rng`, `KeyRevoked`, `InternalFault`. `Argument` too, nothing proved, for a
    /// ciphertext made again that is not the stored one of a link that landed.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_link;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_link;
    /// ```
    pub fn prove_link(&self, a: &PqzPoolLinkArgs<'_>) -> Result<PqzPoolLinkBuilt> {
        let (t, d, r, k) = (a.token, a.domain, a.record, &a.auditor);
        agreed(a.rules.reads_agreed)?;
        let h = Hash::of(t)?;
        if (t.chain_uid, t.token) != (d.chain_uid, d.contract) || !a.rules.auditor_link {
            return Err(Error::Argument);
        }
        key_on_record(a.rules.key_scope, k.key, k.open_kem, k.record)?;
        let pk: &[u8; PK_BYTES] = k.key.try_into().map_err(|_| Error::Argument)?;
        self.0.leased(|l| {
            let id = spent_id(t, &r.nullifier, r.salt);
            let rho_l = l.el(h.set, &Line::RhoL(id.clone()))?;
            if link_commitment(h.set, h.m, &h.pi, &rho_l, a.deposit_no)? != r.link_commit {
                return Err(Error::Argument);
            }
            let line = Line::LinkSeed {
                spent: id,
                pk_a_hash: crate::keccak256(pk),
            };
            let Derived::Bytes(b) = l.derive(h.set, &line)? else {
                return Err(Error::Argument);
            };
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(b.get(..32).ok_or(Error::Argument)?);
            let enc = encrypt(&[pk], a.deposit_no.into(), &seed)?;
            let v_l = enc.vs.first().ok_or(Error::InternalFault)?;
            let part = |b: &[u8]| pack(b).ok_or(Error::InternalFault);
            let (u, v) = (part(&enc.u[..])?, part(v_l)?);
            let s = match a.made_for {
                PqzPoolLinkFor::Landing(s) => s,
                PqzPoolLinkFor::Evidence { stored } if *stored == [&u[..], &v].concat() => {
                    NO_SENDER
                }
                PqzPoolLinkFor::Evidence { .. } => return Err(Error::Argument),
            };
            let op = json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token),
                "nullifier": pool_digest(&r.nullifier), "linkHash": to_hex(&link_hash(&u, &v)?),
                "relayer": to_hex(&s.relayer), "feeRecipient": to_hex(&s.fee_recipient),
                "validUntilBlock": s.valid_until_block});
            let parts = LinkParts {
                link_commit: r.link_commit,
                pk_a: pk,
                ct: &[&enc.u[..], &v_l[..]].concat(),
            };
            let stmt = link_statement(t, u64_word(d.chain_id), &h, &op, &parts)?;
            let proof = wit::link(l, &stmt, a.deposit_no, &rho_l, &enc)?;
            Ok(PqzPoolLinkBuilt {
                op,
                stmt,
                proof,
                u,
                v,
            })
        })
    }
}

/// Op 12's statement of the `PqzPoolRagequit` `op`; the payout names its relation.
fn ragequit_statement(
    t: &PqzPoolToken,
    chain_id: [u8; 32],
    creator: bool,
    op: &Value,
    body: Ragequit,
) -> Result<Vec<u8>> {
    let (name, u) = match &body.payout {
        Payout::Public(_) => (PoolName::RagequitPub, false),
        Payout::Hidden { pk_a, .. } => (PoolName::RagequitHid, pk_a.is_some()),
    };
    let f = Flags {
        c: creator,
        u,
        ..NO_FLAGS
    };
    let stmt = PoolStmt {
        header: header(t, chain_id, (name, f), "PqzPoolRagequit", op)?,
        body: Body::Ragequit(body),
    };
    stmt.encode().map_err(|_| Error::Argument)
}

/// What op 14's statement holds beside its header: the record's commitment, the auditor's key and the link's `u_l ‖ v_l` in
/// 64-bit lanes.
pub(super) struct LinkParts<'a> {
    pub(super) link_commit: Elem,
    pub(super) pk_a: &'a [u8],
    pub(super) ct: &'a [u8],
}
/// Op 14's statement for the `PqzPoolLinkOpen` `op`, as the prover and the auditor's read build it.
pub(super) fn link_statement(
    t: &PqzPoolToken,
    chain_id: [u8; 32],
    h: &Hash,
    op: &Value,
    p: &LinkParts<'_>,
) -> Result<Vec<u8>> {
    let (u, v) = p.ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
    let stmt = PoolStmt {
        header: header(
            t,
            chain_id,
            (PoolName::Link, NO_FLAGS),
            "PqzPoolLinkOpen",
            op,
        )?,
        body: Body::Link(Link {
            pi: h.pi,
            link_commit: p.link_commit,
            pk_a: coeffs(p.pk_a),
            u_l: coeffs(u),
            v_l: lanes(v)?,
        }),
    };
    stmt.encode().map_err(|_| Error::Argument)
}

/// A cooperative exit's handoff as its depositor checks it: the owner's two values and the depositor's own reads.
pub struct PqzPoolHandoffArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    /// The token's `ragequitMode` is `CREATOR`, else `LINEAGE`.
    pub creator: bool,
    /// `leaves[op.leafIndex]` as stored.
    pub leaf: Elem,
    /// The caller's statement that its reads (`token`, `creator`, `leaf`) met ARCH-POS-0015; without it `Argument`.
    pub reads_agreed: bool,
    /// The handoff: the complete `PqzPoolRagequit` the owner proved over, every field by name, and the proof.
    pub op: &'a Value,
    pub proof: &'a [u8],
}

/// The check of a cooperative exit's handoff where the depositor prepares it, with no signer (OPL-0001, PQP-0116): op 12's
/// payout 1 statement is rebuilt from `op` and the stored leaf as the token builds it, and the proof verified over it. The answer
/// is that statement, what an `OFFCHAIN` exit's verifier request carries (PQP-0101). The owner's own statement is not taken: the
/// handoff has none.
///
/// `Argument` for reads not agreed, another token, a payout other than 1, a proof empty or over its relation's bound (before the
/// verifier runs) or one that does not verify; `PqzSetMismatch`; `InternalFault` when the verifier could not run, never a refusal
/// of the handoff. The depositor against the signing UA and the amount against the confirmed one are [`sign_ragequit_handoff`]'s
/// too. The deposit record, the leaf count, the nullifier's record and the block are the caller's to compare: they are the
/// token's state, and no word here shows them.
pub fn check_ragequit_handoff(a: &PqzPoolHandoffArgs<'_>) -> Result<Vec<u8>> {
    let (t, d, op) = (a.token, a.domain, a.op);
    agreed(a.reads_agreed)?;
    let h = Hash::of(t)?;
    if (t.chain_uid, t.token) != (d.chain_uid, d.contract) || number(op, "payout")? != 1 {
        return Err(Error::Argument);
    }
    let index = |k: &str| u32::try_from(number(op, k)?).map_err(|_| Error::Argument);
    let body = Ragequit {
        depositor: word(op, "depositor")?,
        pi: h.pi,
        idx: index("leafIndex")?,
        cm: a.leaf,
        label: Trees::new(h.set, h.m, &t.chain_uid, &t.token).label(index("depositNo")?),
        nf: digest_elem(op.get("nullifier").ok_or(Error::Argument)?)?,
        payout: Payout::Public(number(op, "amount")?),
    };
    let stmt = ragequit_statement(t, u64_word(d.chain_id), a.creator, op, body)?;
    let tag = stmt.first_chunk().ok_or(Error::InternalFault)?;
    let most = pqz_ffi::pool::max_proof_len(12, tag, &t.pool_psid);
    if a.proof.is_empty() || Some(a.proof.len()) > most {
        return Err(Error::Argument);
    }
    verified(12, &stmt, a.proof)?;
    Ok(stmt)
}

/// The depositor's signature over a cooperative exit's handoff (PQP-0030, PQP-0116): [`check_ragequit_handoff`], then
/// [`sign_ragequit`]'s checks and signature; nothing signed on a refusal of either.
pub fn sign_ragequit_handoff(
    a: &PqzPoolHandoffArgs<'_>,
    shown: &Expect,
    by: &PqzPoolSigner<'_>,
) -> Result<PqzPoolSignature> {
    check_ragequit_handoff(a)?;
    sign_ragequit(a.domain, a.op, a.proof, shown, by)
}

/// The witnesses, each built at the prover's call and wiped by its own drop.
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
mod wit {
    use super::super::prove::Payout as Built;
    use super::super::slot::Leased;
    use super::super::withdraw::{wit::out, Keys, Note};
    use super::*;
    use pqz_ffi::pool::{d8, Keys as KeysWit, LinkWit, Owner, RagequitWit, Wit};
    use pqz_ffi::pqzl::Enc;
    use pqz_ffi::selftest::digits;

    /// Op 12's: under `C1` the owner's address, under `C0` its key chain.
    pub(super) fn ragequit(
        l: &Leased<'_>,
        stmt: &[u8],
        creator: bool,
        n: &Note,
        k: &Keys,
        payout: Option<(&Built, u64)>,
    ) -> Result<Vec<u8>> {
        let owner = if creator {
            Owner::Addr(d8(&k.a))
        } else {
            Owner::Keys(KeysWit {
                ask: d8(&k.ask),
                nk: d8(&k.nk),
                d_k: d8(&k.d_k),
            })
        };
        let wit = Wit::Ragequit(RagequitWit {
            v: n.v,
            beta: n.beta.into(),
            rho: d8(&n.rho),
            owner,
            out: payout.map(|(p, w)| out(p, w)).transpose()?,
        });
        l.prove(PoolName::RagequitPub.op(), stmt, &wit)
    }

    /// Op 14's.
    pub(super) fn link(
        l: &Leased<'_>,
        stmt: &[u8],
        n: u32,
        rho_l: &Elem,
        e: &Enc,
    ) -> Result<Vec<u8>> {
        let wit = Wit::Link(LinkWit {
            digits: digits(n.into()).map(u64::from),
            rho_l: d8(rho_l),
            r: e.r.iter().map(|x| i64::from(*x)).collect(),
            e1: e.e1.iter().map(|x| i64::from(*x)).collect(),
            e2: e
                .e2
                .first()
                .ok_or(Error::InternalFault)?
                .iter()
                .map(|x| i64::from(*x))
                .collect(),
        });
        l.prove(PoolName::Link.op(), stmt, &wit)
    }
}
/// A build without a pool proves nothing (its `instance` refused before).
#[cfg(feature = "pqz-set-n2816-kmax65536")]
mod wit {
    use super::super::prove::Payout as Built;
    use super::super::slot::Leased;
    use super::super::withdraw::{Keys, Note};
    use super::*;
    pub(super) fn ragequit(
        _: &Leased<'_>,
        _: &[u8],
        _: bool,
        n: &Note,
        k: &Keys,
        _: Option<(&Built, u64)>,
    ) -> Result<Vec<u8>> {
        let _ = (n.beta, &n.rho, &k.ask, &k.d_k);
        Err(Error::PqzSetMismatch)
    }
    pub(super) fn link(
        _: &Leased<'_>,
        _: &[u8],
        _: u32,
        _: &Elem,
        _: &pqz_ffi::pqzl::Enc,
    ) -> Result<Vec<u8>> {
        Err(Error::PqzSetMismatch)
    }
}

/// Test-only (feature `vectors`): op 12's and op 14's statements over drawn words ([`PqzPoolDrawn`]).
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::withdraw::{PqzPoolDrawn, PqzPoolDrawnCt};
    use super::*;

    /// The ragequit `op` of the note `n`, `ct` a hidden payout's ciphertext.
    pub fn vectors_pqz_pool_ragequit_statement(
        t: &PqzPoolToken,
        chain_id: [u8; 32],
        creator: bool,
        n: &PqzPoolDrawn,
        op: &Value,
        ct: Option<&PqzPoolDrawnCt>,
    ) -> Result<Vec<u8>> {
        let h = Hash::of(t)?;
        let label = Trees::new(h.set, h.m, &t.chain_uid, &t.token).label(n.deposit_no);
        let nk = (!creator).then_some(&n.nk);
        let body = Ragequit {
            depositor: *crate::wallet::encode_atom("bytes32", op.get("depositor"))?
                .first_chunk()
                .ok_or(Error::Argument)?,
            pi: h.pi,
            idx: n.idx,
            cm: h.leaf(n.v, false, &label, &n.a, &n.rho)?,
            label,
            nf: nullifier(h.set, h.m, &h.pi, n.idx, &n.rho, nk)?,
            payout: match ct {
                None => Payout::Public(n.v),
                Some(c) => Payout::Hidden {
                    pk_d: coeffs(&c.pk_r),
                    pk_a: c.pk_a.as_deref().map(coeffs),
                    u: coeffs(&c.u),
                    v_d: lanes(&c.v_r)?,
                    v_a: c.v_a.as_deref().map(lanes).transpose()?,
                },
            },
        };
        ragequit_statement(t, chain_id, creator, op, body)
    }

    /// The link `op` of the note `n`'s deposit number to the auditor's key `pk_a`, `ct` = `u ‖ v`.
    pub fn vectors_pqz_pool_link_statement(
        t: &PqzPoolToken,
        chain_id: [u8; 32],
        n: &PqzPoolDrawn,
        op: &Value,
        pk_a: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>> {
        let h = Hash::of(t)?;
        let link_commit = link_commitment(h.set, h.m, &h.pi, &n.rho_l, n.deposit_no)?;
        let parts = LinkParts {
            link_commit,
            pk_a,
            ct,
        };
        link_statement(t, chain_id, &h, op, &parts)
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{vectors_pqz_pool_link_statement, vectors_pqz_pool_ragequit_statement};
