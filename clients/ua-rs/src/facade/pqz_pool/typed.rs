// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's three signed structs and their checked calls (pqz-pool L3 Task 11; PQP-0109, PQP-0112, PQP-0114;
//! CTR-PQZ-0012): `PqzPoolPublicDeposit`, `PqzPoolRagequitAuth` and `PqzPoolAspRoot`, each signed under
//! `PURPOSE_PQZ_POOL` by its call here and by no other route of the crate. The typed data of every pool struct is
//! `wallet::eip712`'s [`pqz_pool_typed_data`]; the terms the signer was shown are an [`Expect`] variant per struct.
//!
//! Each call builds the struct from named fields, rebuilds it with the shown terms in place of its own and signs only the
//! same digest (`PolicyRefused`, nothing signed). Beside the shown terms:
//! - the public deposit ([`PqzPoolSpend::sign_public_deposit`]) holds the shown payee to the checked request, and
//!   rebuilds the struct's precommitment from this handle's seed, the salt and the owner's address, so a note for another
//!   owner is refused; and holds the delivery to its form, PQP-0081's lengths for a payee, empty for "self". A second
//!   member of an `msig` holds another seed and cannot rebuild it: it signs over the building member's attestation
//!   (`deposit`). Whether the delivery is sealed to that payee cannot be seen here, so the check is internal: its one
//!   caller, the deposit's build (`deposit`), seals the delivery itself;
//! - the ragequit ([`sign_ragequit`]) takes the proof's bytes and hashes them itself, never a hash;
//! - the ASP root ([`sign_asp_root`]) is signed as the signer's own UA: the struct does not name `aspUA`, and the token
//!   refuses any other signer's.
//!
//! Only a PQZ key holder signs: a single-key PQ kind, or an `msig` whose current structure is PQ-eligible (`UAPqzHolder`).
//! The entries' calldata is not built here. UNAUDITED.
use super::delivery::{POOL_CREATOR_MEMO, POOL_KEM_CT, POOL_SEALED_NOTE};
use super::derive::{precommitment, q_of, Line};
use super::keys::{elem, PqzPoolSpend};
use super::request::{instance, PqzPoolPayout, PqzPoolToken};
use super::slot::{Leased, PqzPoolUse};
use super::tree::pool_dom;
use super::wire::PqzPoolRequest;
use super::Elem;
use crate::ua_portable::{Inner, MemberSig, MsigAt, UASig};
use crate::wallet::{
    confirmed, encode_atom, from_hex, msig_holds_pqz, msig_slot_sig_checked, msig_slot_sig_current,
    msig_slot_sig_pool, pool_digest, pqz_pool_typed_data, signer_id, to_hex, ua_sig,
    ua_sig_checked, ua_sig_pool, Error, Expect, KeyRef, PoolFamily, PqzPoolPayee,
    PqzPoolRagequitPayout, Result, Signer, Slot, StoreId, TypedData,
};
use crate::{Domain, UAError};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const MSIG: u16 = 0x0120;

/// A PQZ token's salted domain `("SCaaS PqzToken", "1", chainId, contract, chainUid)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolDomain {
    pub contract: [u8; 20],
    pub chain_id: u64,
    pub chain_uid: [u8; 32],
}

impl PqzPoolDomain {
    /// [`pqz_pool_typed_data`] in this domain.
    pub fn typed_data(&self, primary: &str, message: &Value) -> Result<TypedData> {
        pqz_pool_typed_data(
            primary,
            &self.contract,
            self.chain_id,
            &self.chain_uid,
            message,
        )
    }
}

/// Who signs a pool struct.
pub enum PqzPoolSigner<'a> {
    /// A UA key of a PQ kind.
    Ua(&'a dyn Signer),
    /// One slot of the `msig` whose first structure is `first`, as `msig_slot_sig_current` takes it; `registry` for a
    /// native slot (its chain word the pool's).
    Msig {
        first: &'a [u8],
        current: &'a MsigAt<'a>,
        inner: &'a Inner<'a>,
        slot: &'a Slot<'a>,
        registry: Option<&'a Domain>,
    },
}

/// A pool struct's signature: a single key's `UASig`, or an `msig` slot's `MemberSig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqzPoolSignature {
    Ua(UASig),
    Member(MemberSig),
}

impl PqzPoolSigner<'_> {
    /// The UA this signs for, a PQZ key holder on the pool's chain (CTR-PQZ-0012: `UAPqzHolder` for any other kind and
    /// for an `msig` that is not PQ-eligible as it stands; `Argument` for a native key and a registry of another chain).
    pub(super) fn holder(&self, chain_uid: &[u8; 32]) -> Result<[u8; 32]> {
        match self {
            PqzPoolSigner::Ua(key) => {
                let KeyRef::Ua { kind, key_data } = key.key_ref() else {
                    return Err(Error::Argument);
                };
                if !crate::is_pqz_holder(kind) {
                    return Err(UAError::PqzHolder(kind).into());
                }
                Ok(crate::derive_ua(kind, &key_data, false)?)
            }
            PqzPoolSigner::Msig {
                first,
                current,
                inner,
                registry,
                ..
            } => {
                if registry.is_some_and(|r| r.chain_uid != *chain_uid) {
                    return Err(Error::Argument);
                }
                if !msig_holds_pqz(first, current, inner)? {
                    return Err(UAError::PqzHolder(MSIG).into());
                }
                Ok(crate::derive_ua(MSIG, first, false)?)
            }
        }
    }

    /// The wallet store of each key that signs (a nested slot's keys too), `None` for an external signer's.
    pub(super) fn stores(&self) -> Vec<Option<StoreId>> {
        match self {
            PqzPoolSigner::Ua(key) => vec![key.wallet_store()],
            PqzPoolSigner::Msig { slot, .. } => match slot {
                Slot::Member { key, .. } => vec![key.wallet_store()],
                Slot::Msig { members, .. } => members.iter().map(|m| m.1.wallet_store()).collect(),
            },
        }
    }

    pub(super) fn sign(&self, digest: &[u8; 32]) -> Result<PqzPoolSignature> {
        Ok(match self {
            PqzPoolSigner::Ua(key) => {
                PqzPoolSignature::Ua(ua_sig_pool(PoolFamily::Pqz, *key, None, digest)?)
            }
            PqzPoolSigner::Msig {
                first,
                current,
                inner,
                slot,
                registry,
            } => PqzPoolSignature::Member(msig_slot_sig_pool(
                PoolFamily::Pqz,
                first,
                current,
                inner,
                digest,
                *registry,
                slot,
            )?),
        })
    }

    /// The UA or native id this signs a verifier request as: no PQZ key needed ([`PqzPoolSigner::holder`]'s rule is the pool
    /// structs'). `Argument` for a registry of another chain.
    pub(super) fn subject(
        &self,
        chain_uid: &[u8; 32],
        registry: Option<&Domain>,
    ) -> Result<[u8; 32]> {
        let (id, own) = match self {
            PqzPoolSigner::Ua(key) => (signer_id(&key.key_ref())?, registry),
            PqzPoolSigner::Msig {
                first, registry, ..
            } => (crate::derive_ua(MSIG, first, false)?, *registry),
        };
        if own.is_some_and(|r| r.chain_uid != *chain_uid) {
            return Err(Error::Argument);
        }
        Ok(id)
    }

    /// `digest` under `PURPOSE_PQZ_VERIFY_REQUEST` (PQP-0113), which its one caller (`verdict`) has checked; `registry` for a native
    /// key alone.
    pub(super) fn sign_verify(
        &self,
        registry: Option<&Domain>,
        digest: &[u8; 32],
    ) -> Result<PqzPoolSignature> {
        let purpose = crate::pqz_verify_request_purpose_tag();
        Ok(match self {
            PqzPoolSigner::Ua(key) => {
                PqzPoolSignature::Ua(ua_sig_checked(&purpose, *key, registry, digest)?)
            }
            PqzPoolSigner::Msig {
                first,
                current,
                inner,
                slot,
                registry,
            } => PqzPoolSignature::Member(msig_slot_sig_checked(
                &purpose, first, current, inner, digest, *registry, slot,
            )?),
        })
    }

    /// Step 1's signature: op 1's own purpose (`zether-auth`), as any debit's `PqzAuth`. The caller has checked the terms:
    /// the digest alone shows no pool.
    pub(super) fn sign_auth(&self, digest: &[u8; 32]) -> Result<PqzPoolSignature> {
        self.sign_under("zether-auth", digest)
    }

    /// `digest` under the purpose named, on the general routes: its struct's checked call has checked it.
    pub(super) fn sign_under(&self, purpose: &str, digest: &[u8; 32]) -> Result<PqzPoolSignature> {
        let purpose = crate::purpose_tag(purpose)?;
        Ok(match self {
            PqzPoolSigner::Ua(key) => PqzPoolSignature::Ua(ua_sig(*key, None, &purpose, digest)?),
            PqzPoolSigner::Msig {
                first,
                current,
                inner,
                slot,
                registry,
            } => PqzPoolSignature::Member(msig_slot_sig_current(
                first, current, inner, &purpose, digest, *registry, None, slot,
            )?),
        })
    }
}

/// PQP-0081's two forms, the one a deposit takes (PQP-0020, PQP-0024): the exact lengths for a payee, empty for "self".
pub(super) fn delivery_form(m: &Value, payee: bool) -> Result<()> {
    let d = m.get("delivery").ok_or(Error::Argument)?;
    let n = |field: &str| Some(from_hex(d.get(field)?.as_str()?)?.len());
    let scheme = d.get("kemScheme").and_then(Value::as_u64);
    let have = (scheme, n("kemCt"), n("sealedNote"), n("creatorMemo"));
    let form = |s, ct, note, memo| (Some(s), Some(ct), Some(note), Some(memo));
    let want = if payee {
        form(1, POOL_KEM_CT, POOL_SEALED_NOTE, POOL_CREATOR_MEMO)
    } else {
        form(0, 0, 0, 0)
    };
    (have == want).then_some(()).ok_or(Error::Argument)
}

/// The five terms a deposit's payee is shown by, from the checked request (PQP-0114).
pub(super) fn payee_terms(r: &PqzPoolRequest) -> PqzPoolPayee {
    PqzPoolPayee {
        recipient: r.recipient,
        kem_version: r.kem_version,
        kem_pk_hash: r.kem_pk_hash,
        k: r.k,
        a_k: r.a_k,
    }
}

/// A `bytes32` field of a struct's message.
pub(super) fn word(m: &Value, name: &str) -> Result<[u8; 32]> {
    encode_atom("bytes32", m.get(name))
}

/// The eight words of a `PqzPoolDigest` (PQP-0008; the inverse of `pool_digest`).
pub(super) fn digest_elem(d: &Value) -> Result<Elem> {
    let w = [
        encode_atom("uint256", d.get("w0"))?,
        encode_atom("uint256", d.get("w1"))?,
    ]
    .concat();
    let mut e = [0; 8];
    for (e, w) in e.iter_mut().zip(w.as_chunks::<8>().0) {
        *e = u64::from_be_bytes(*w);
    }
    Ok(e)
}

impl Leased<'_> {
    /// The precommitment of this handle's deposit under the record's `salt` for its owner, `payee`'s `a_k` or (`None`: a
    /// self-deposit) this UA's `a_0`: `ρ` from this seed (PQP-0090). The one derivation of the public deposit's signature,
    /// of role 1's custody check and, by [`step1_commitment`](super::derive::step1_commitment) over it, of step 1's
    /// commitment.
    pub(super) fn precommitment(
        &self,
        set: PoolSet,
        m: PoolMatrix,
        t: &PqzPoolToken,
        salt: [u8; 16],
        payee: Option<&PqzPoolRequest>,
    ) -> Result<Elem> {
        let owner = match payee {
            Some(r) => r.a_k,
            None => self.address(set, m, 0, 0)?,
        };
        self.precommitment_of(set, m, t, salt, &owner)
    }

    /// [`Leased::precommitment`] for an owner's address.
    pub(super) fn precommitment_of(
        &self,
        set: PoolSet,
        m: PoolMatrix,
        t: &PqzPoolToken,
        salt: [u8; 16],
        owner: &Elem,
    ) -> Result<Elem> {
        let dom = pool_dom(q_of(set), &t.chain_uid, &t.token);
        precommitment(set, m, &dom, owner, &*self.deposit_rho(set, t, salt)?)
    }

    /// A deposit's `ρ` under its record's `salt`: this seed's, whoever owns the note (PQP-0090).
    pub(super) fn deposit_rho(
        &self,
        set: PoolSet,
        t: &PqzPoolToken,
        salt: [u8; 16],
    ) -> Result<Zeroizing<Elem>> {
        elem(self.derive(
            set,
            &Line::Rho {
                chain_uid: t.chain_uid,
                token: t.token,
                salt,
            },
        )?)
    }
}

impl PqzPoolSpend {
    /// Every key of `by` is of this handle's wallet store; an external signer's binding is its caller's ([`one_store`]'s doc).
    ///
    /// [`one_store`]: crate::wallet::one_store
    pub(super) fn signs_here(&self, by: &PqzPoolSigner<'_>) -> Result<()> {
        by.stores()
            .into_iter()
            .try_for_each(|s| self.0.one_wallet(s))
    }

    /// The signature of the `PqzPoolPublicDeposit` `deposit` (every field by name) of this handle's UA into the pool of
    /// `t`, by `by`, once `shown` ([`Expect::PqzPoolPublicDeposit`]) rebuilds it (module doc). `payee`: the request paid,
    /// or `None` for a self-deposit. Nothing signed on a refusal: `UAPqzHolder`; `Argument` for a domain or a signer not
    /// this pool's or this UA's, a value its type refuses and a delivery not of its form ([`delivery_form`]; its key is not
    /// checked); the payer's codes for a request (`PqzSetMismatch`,
    /// `AnonRequestForeign`, `KemHashMismatch`, `KemCheck`); `PolicyRefused` for a shown term that differs and for a precommitment
    /// that is not this seed's `ρ` for the owner shown; `KeyRevoked` once the wallet was locked.
    ///
    /// Internal: a delivery handed in is held to its form and not to its key, so the public call
    /// ([`PqzPoolSpend::seal_and_sign_public_deposit`]) takes none and seals its own.
    pub(super) fn sign_public_deposit(
        &self,
        t: &PqzPoolToken,
        domain: &PqzPoolDomain,
        deposit: &Value,
        payee: Option<&PqzPoolRequest>,
        shown: &Expect,
        by: &PqzPoolSigner<'_>,
    ) -> Result<PqzPoolSignature> {
        if (t.chain_uid, t.token) != (domain.chain_uid, domain.contract) {
            return Err(Error::Argument);
        }
        self.signs_here(by)?;
        let (set, m) = instance(t)?;
        let td = domain.typed_data("PqzPoolPublicDeposit", deposit)?;
        if by.holder(&domain.chain_uid)? != self.0.ua
            || word(td.message(), "depositor")? != self.0.ua
        {
            return Err(Error::Argument);
        }
        delivery_form(td.message(), payee.is_some())?;
        if let Some(r) = payee {
            r.payer_check(t, &PqzPoolPayout::Note)?;
        }
        let paid = payee.map(payee_terms);
        match shown {
            Expect::PqzPoolPublicDeposit { payee, .. } if *payee == paid => {}
            _ => return Err(Error::PolicyRefused),
        }
        let digest = confirmed(&td, shown)?;

        let salt = encode_atom("bytes16", td.message().get("salt"))?;
        let salt = core::array::from_fn(|i| salt[i]);
        let pre = self.0.leased(|l| {
            let p = l.precommitment(set, m, t, salt, payee)?;
            l.at(PqzPoolUse::Rebuild);
            Ok(p)
        })?;
        let mut own = td.message().clone();
        own["precommitment"] = pool_digest(&pre);
        if domain.typed_data("PqzPoolPublicDeposit", &own)?.digest()? != digest {
            return Err(Error::PolicyRefused);
        }
        by.sign(&digest)
    }
}

/// Test-only (feature `vectors`): [`PqzPoolSpend::sign_public_deposit`] over a struct and a delivery of the caller's.
#[cfg(feature = "vectors")]
impl PqzPoolSpend {
    pub fn vectors_sign_public_deposit(
        &self,
        t: &PqzPoolToken,
        domain: &PqzPoolDomain,
        deposit: &Value,
        payee: Option<&PqzPoolRequest>,
        shown: &Expect,
        by: &PqzPoolSigner<'_>,
    ) -> Result<PqzPoolSignature> {
        self.sign_public_deposit(t, domain, deposit, payee, shown, by)
    }
}

/// The signature of the `PqzPoolRagequitAuth` of the ragequit `op` (every field of `PqzPoolRagequit` by name) and `proof`,
/// by its depositor, once `shown` ([`Expect::PqzPoolRagequit`]) rebuilds it. `proofHash` is computed here from `proof`'s
/// bytes: no proof, no signature (`Argument`). `UAPqzHolder`, `Argument` (another UA's deposit, a value its type refuses, a
/// public payout of 0, which the token refuses) or `PolicyRefused` otherwise, nothing signed.
pub fn sign_ragequit(
    domain: &PqzPoolDomain,
    op: &Value,
    proof: &[u8],
    shown: &Expect,
    by: &PqzPoolSigner<'_>,
) -> Result<PqzPoolSignature> {
    if proof.is_empty() {
        return Err(Error::Argument);
    }
    let td = domain.typed_data(
        "PqzPoolRagequitAuth",
        &json!({"op": op, "proofHash": to_hex(&crate::keccak256(proof))}),
    )?;
    if by.holder(&domain.chain_uid)? != word(op, "depositor")? {
        return Err(Error::Argument);
    }
    if !matches!(shown, Expect::PqzPoolRagequit { .. }) {
        return Err(Error::PolicyRefused);
    }
    let signed = confirmed(&td, shown)?;
    // payout 1 of 0, shown and built: the token's `PoolPayoutKind` (PQP-0030; Codex part A B-4)
    if let Expect::PqzPoolRagequit {
        payout: PqzPoolRagequitPayout::Public { value: 0 },
        ..
    } = shown
    {
        return Err(Error::Argument);
    }
    by.sign(&signed)
}

/// The signature of the `PqzPoolAspRoot` `root` (every field by name) by the pool's `aspUA`, once `shown`
/// ([`Expect::PqzPoolAspRoot`]) rebuilds it. `UAPqzHolder`, `Argument` (a value its type refuses) or `PolicyRefused`
/// otherwise, nothing signed. The struct names no signer: a UA that is not the token's `aspUA` signs a root the token refuses.
pub fn sign_asp_root(
    domain: &PqzPoolDomain,
    root: &Value,
    shown: &Expect,
    by: &PqzPoolSigner<'_>,
) -> Result<PqzPoolSignature> {
    let td = domain.typed_data("PqzPoolAspRoot", root)?;
    by.holder(&domain.chain_uid)?;
    if !matches!(shown, Expect::PqzPoolAspRoot { .. }) {
        return Err(Error::PolicyRefused);
    }
    by.sign(&confirmed(&td, shown)?)
}
