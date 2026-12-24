// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The public deposit's checked call (zether-pool L3 Task 16 (2/3); ZAP-0074's public-deposit row, ZAP-0075's, ZAP-0017,
//! ZAP-0024, ZAP-0053's custody terms; plan review U-6, U-9; fix rounds 3-5, R3-1, R4-2, R5-1; controller call 12).
//!
//! [`ZetherPoolSpend::deposit_public`] builds the deposit on the spend handle from named fields: the label is the
//! contract's (ZAP-0024, source public, the depositor's `poolNonce`), `ρ` drawn with a fresh salt for the owner (`a_0` or
//! the payee's `a_k`), the delivery sealed to the checked request (Task 10) or, for "self", empty or the dummy. Before
//! anything is sealed or signed it compares the terms the signer was shown ([`DepositShown`]) with what it builds: the
//! denomination, no fee, the payee's five terms against the checked request the seal takes ("self" against none), and
//! the signer's own terms; one that differs is `Argument`, nothing sealed, nothing signed. Who signs (ZAP-0074): a UA key
//! of the depositor, a native id by `UAAuth` under the registry domain the caller names (its chain word the pool's), a
//! `bls12381-multi` participant's partial once ZAP-0053's custody terms were shown; an `msig`'s building member builds
//! unsigned, attests (Task 13), and every member signs its slot by [`cosign_deposit_public`] over the verified
//! attestation. Under `LINEAGE` a deposit for another owner returns its outgoing entry, sealed on its own and named by
//! its label and built leaf. UNAUDITED.
use super::custody::{
    custody_check, deposit_typed, word_of, CustodyAsked, CustodyAttestation, CustodyMember,
    CustodyVerdict,
};
use super::delivery::{deposit_passed, Delivery, Note};
use super::kept::{Pocket, POOL_MARK_OUTGOING, POOL_POSITION_UNKNOWN};
use super::{Word, ZetherPoolSpend};
use crate::facade::zether::ZetherKey;
use crate::facade::zether_pool::typed::{self, PayeeTerms, PoolDomain};
use crate::facade::zether_pool::wire::PaymentRequest;
use crate::ua_portable::{Inner, MemberSig, MsigAt, UASig};
use crate::wallet::eip712::{to_hex, TypedData};
use crate::wallet::sign::PoolFamily;
use crate::wallet::signer::SigRole;
use crate::wallet::uasig::{msig_slot_sig_pool, native_id, ua_sig_pool, Slot};
use crate::wallet::{Error, KeyRef, Result, SignRequest, Signer};
use crate::Domain;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;
use zether_prover::pool::{label, DepositSource};

pub(super) const MSIG: u16 = 0x0120;
pub(super) const BLS_MULTI: u16 = 0x0121;

/// What the signer was shown (ZAP-0075), as named fields; each is compared with what the call builds or checks. `Debug`
/// prints the name alone (a hidden deposit's amount).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DepositShown {
    /// The denomination of a public deposit.
    pub amount: u64,
    /// The transfer's fee (a public deposit has none: 0).
    pub fee: u64,
    /// A hidden deposit's resolved auditor choice: `true` include, `false` omit (a public deposit has no transfer: `false`).
    pub auditor: bool,
    /// The payee's five terms, or `None`: "self".
    pub payee: Option<PayeeTerms>,
    /// On a group-key UA: ZAP-0053's custody terms were shown before the partial.
    pub group_terms: bool,
    /// On an `msig`: the attesting member shown (ZAP-0053's custody line).
    pub attesting: Option<Word>,
}

/// Prints its name alone: a log line that holds a wallet's answer must not tell an amount it holds (row 16's class).
impl core::fmt::Debug for DepositShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DepositShown").finish_non_exhaustive()
    }
}

/// Who signs a public deposit or a ragequit (ZAP-0074's rows).
pub enum DepositSigner<'a> {
    /// A UA key of the depositor itself.
    Ua(&'a dyn Signer),
    /// The Zether key of the depositor, the recorded one of a hidden deposit's label: a ragequit only (a public deposit is
    /// a SIGNING kind's, ZAP-0017).
    Zether(&'a ZetherKey),
    /// A native id (an EVM key) by `UAAuth` under `registry`, whose chain word must be the pool's.
    Native {
        key: &'a dyn Signer,
        registry: &'a Domain,
    },
    /// A participant of the `bls12381-multi` group `key_data` (the depositor): its partial.
    Group {
        key: &'a dyn Signer,
        key_data: &'a [u8],
    },
    /// A member slot of the `msig` whose first structure is `first` (the depositor), as `msig_slot_sig_current` takes
    /// it, over the building member's `attestation` checked against `members` as read; `registry` for a native slot.
    Msig {
        first: &'a [u8],
        current: &'a MsigAt<'a>,
        inner: &'a Inner<'a>,
        slot: &'a Slot<'a>,
        registry: Option<&'a Domain>,
        attestation: &'a CustodyAttestation,
        members: &'a [CustodyMember],
    },
}

/// A deposit's signature: a single key's `UASig`, a group participant's partial, an `msig` slot's `MemberSig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositSignature {
    Ua(UASig),
    Partial(Vec<u8>),
    Member(MemberSig),
}

/// A public deposit's build fields (the entry's own; `chainUid` is the domain's).
#[derive(Clone, Copy)]
pub struct PublicDepositArgs<'a> {
    pub domain: &'a PoolDomain,
    pub denomination: u64,
    /// The payee's checked request, or `None`: a self-deposit.
    pub payee: Option<&'a PaymentRequest>,
    /// The depositor's `poolNonce`.
    pub nonce: u64,
    pub valid_until_block: u64,
    /// The token's ragequit mode is `CREATOR`.
    pub creator: bool,
    /// A self-deposit's dummy delivery record (ZAP-0074); `Argument` beside a payee.
    pub dummy: bool,
}

/// Under `LINEAGE`, the opening of a deposit for another owner, sealed on its own, named by its label and built leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingEntry {
    pub label: Word,
    pub leaf: Word,
    pub entry: String,
}

/// What [`ZetherPoolSpend::deposit_public`] gives: the signed struct, the entry's named fields, the public outputs, the
/// signature (none when built for an `msig`'s attestation first) and the outgoing entry.
#[derive(Clone, Debug)]
pub struct PublicDeposit {
    /// The `ZetherPoolDepositPublic` signed; its message holds the signed fields (`chainUid`, `deliveryHash`).
    pub typed: TypedData,
    /// The entry's named fields (`depositor`, `denomination`, `rightPair`, `salt`, `nonce`, `delivery`, `validUntilBlock`).
    pub fields: Value,
    pub label: Word,
    pub leaf: Word,
    pub signature: Option<DepositSignature>,
    pub outgoing: Option<OutgoingEntry>,
}

/// The build's draws: `ρ`'s salt, the encapsulation's `m` and `e`, the outgoing entry's IV.
pub(super) struct Draws {
    pub(super) salt: [u8; 16],
    pub(super) m: Zeroizing<[u8; 32]>,
    pub(super) e: Zeroizing<[u8; 32]>,
    pub(super) iv: [u8; 12],
}

impl Draws {
    pub(super) fn fresh() -> Result<Draws> {
        Draws::from_rng(&mut OsRng)
    }

    pub(super) fn from_rng(rng: &mut impl RngCore) -> Result<Draws> {
        let mut d = Draws {
            salt: [0; 16],
            m: Zeroizing::new([0; 32]),
            e: Zeroizing::new([0; 32]),
            iv: [0; 12],
        };
        for b in [&mut d.salt[..], &mut d.m[..], &mut d.e[..], &mut d.iv[..]] {
            rng.try_fill_bytes(b).map_err(|_| Error::Rng)?;
        }
        Ok(d)
    }
}

/// The delivery's named fields; `None` the empty form.
pub(super) fn delivery_value(d: Option<&Delivery>) -> Value {
    match d {
        None => json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}),
        Some(d) => json!({"kemScheme": 1, "kemCt": to_hex(&d.kem_ct),
            "sealedNote": to_hex(&d.sealed_note), "creatorMemo": to_hex(&d.creator_memo)}),
    }
}

/// The shown amount, fee and auditor choice those of the struct.
pub(super) fn amount_shown(
    shown: &DepositShown,
    amount: u64,
    fee: u64,
    auditor: bool,
) -> Result<()> {
    if shown.amount != amount {
        return Err(Error::Argument);
    }
    if shown.fee != fee {
        return Err(Error::Argument);
    }
    if shown.auditor != auditor {
        return Err(Error::Argument);
    }
    Ok(())
}

/// ZAP-0075 "The shown payee names the request's key and index": the five shown terms those of the checked request the
/// seal takes, "self" none.
pub(super) fn payee_shown(shown: Option<&PayeeTerms>, req: Option<&PaymentRequest>) -> Result<()> {
    match (shown, req) {
        (None, None) => Ok(()),
        (Some(s), Some(r))
            if s.recipient == r.recipient
                && s.kem_version == r.kem_version
                && s.kem_pk_hash == r.kem_pk_hash
                && s.k == r.k
                && s.a_k == r.a_k =>
        {
            Ok(())
        }
        _ => Err(Error::Argument),
    }
}

/// A group participant's terms: ZAP-0053's custody terms shown, the group `key_data` the depositor's.
fn group_shown(shown: &DepositShown, key_data: &[u8], depositor: &Word) -> Result<()> {
    if !shown.group_terms {
        return Err(Error::Argument);
    }
    if crate::derive_ua(BLS_MULTI, key_data, false).ok() != Some(*depositor) {
        return Err(Error::Argument);
    }
    Ok(())
}

/// A registry domain under which a native id signs: the pool's chain word (controller call 16g).
pub(super) fn registry_of(registry: &Domain, chain_uid: &Word) -> Result<()> {
    if registry.chain_uid != *chain_uid {
        return Err(Error::Argument);
    }
    Ok(())
}

/// The signature of `digest` by `by`, its terms checked before.
pub(super) fn sign(by: &DepositSigner<'_>, digest: &Word) -> Result<DepositSignature> {
    Ok(match by {
        DepositSigner::Ua(key) => {
            DepositSignature::Ua(ua_sig_pool(PoolFamily::Zether, *key, None, digest)?)
        }
        DepositSigner::Zether(key) => {
            DepositSignature::Ua(super::hidden::sign_zether(key, digest, &mut OsRng)?)
        }
        DepositSigner::Native { key, registry } => DepositSignature::Ua(ua_sig_pool(
            PoolFamily::Zether,
            *key,
            Some(*registry),
            digest,
        )?),
        DepositSigner::Group { key, key_data } => {
            let message = crate::ua_message(BLS_MULTI, &crate::purpose_tag("zether-pool")?, digest)
                .map_err(|_| Error::Argument)?;
            DepositSignature::Partial(key.sign_request(&SignRequest::BlsMultiMember {
                key_data: key_data.to_vec(),
                message,
                role: SigRole::Authorization,
            })?)
        }
        DepositSigner::Msig {
            first,
            current,
            inner,
            slot,
            registry,
            ..
        } => DepositSignature::Member(msig_slot_sig_pool(
            PoolFamily::Zether,
            first,
            current,
            inner,
            digest,
            *registry,
            slot,
        )?),
    })
}

impl ZetherPoolSpend {
    /// The public deposit of `args` into this handle's pool by its UA, signed by `by` once `shown` equals what it builds
    /// (module doc); `by` `None` builds unsigned (an `msig`'s building member, before its attestation). `Argument`,
    /// nothing sealed or signed: a domain not this pool's, a shown term that differs, a dummy beside a payee, a signer
    /// that is not the depositor (a UA key's, a native id's, a group's key data), a registry domain of another chain
    /// word, a group participant without the custody terms shown, an `msig` slot (it signs by [`cosign_deposit_public`]);
    /// `AnonRequestForeign` for a request checked for another pool.
    pub fn deposit_public(
        &self,
        args: &PublicDepositArgs<'_>,
        shown: &DepositShown,
        by: Option<&DepositSigner<'_>>,
    ) -> Result<PublicDeposit> {
        self.deposit_public_with(args, shown, by, &Draws::fresh()?)
    }

    fn deposit_public_with(
        &self,
        args: &PublicDepositArgs<'_>,
        shown: &DepositShown,
        by: Option<&DepositSigner<'_>>,
        draws: &Draws,
    ) -> Result<PublicDeposit> {
        let d = args.domain;
        if d.chain_uid != self.chain_uid || d.contract != self.token {
            return Err(Error::Argument);
        }
        amount_shown(shown, args.denomination, 0, false)?;
        payee_shown(shown.payee.as_ref(), args.payee)?;
        if args.dummy && args.payee.is_some() {
            return Err(Error::Argument);
        }
        match by {
            None => {}
            Some(DepositSigner::Ua(key)) => {
                self.same_wallet(*key)?;
                let KeyRef::Ua { kind, key_data } = key.key_ref() else {
                    return Err(Error::Argument);
                };
                if crate::derive_ua(kind, &key_data, false).ok() != Some(self.ua) {
                    return Err(Error::Argument);
                }
            }
            Some(DepositSigner::Native { key, registry }) => {
                self.same_wallet(*key)?;
                if native_id(&key.key_ref()) != Some(self.ua) {
                    return Err(Error::Argument);
                }
                registry_of(registry, &self.chain_uid)?;
            }
            Some(DepositSigner::Group { key, key_data }) => {
                self.same_wallet(*key)?;
                group_shown(shown, key_data, &self.ua)?
            }
            Some(DepositSigner::Msig { .. } | DepositSigner::Zether(_)) => {
                return Err(Error::Argument)
            }
        }
        if let Some(req) = args.payee {
            self.paid_by(req)?;
        }
        // re-review FR1-1 (T21 L82): the store secrets this call copies out of the guard are leased to their last use;
        // re-review RR2-1: the signer is caller code (it may call `lock()`), so its identity is checked above and it signs
        // below, both outside the lease
        let (td, fields, lbl, leaf, outgoing) = {
            let _lease = self.secret.lease();
            self.deposit_public_built(args, draws)?
        };
        let signature = match by {
            Some(by) => Some(sign(by, &td.digest()?)?),
            None => None,
        };
        Ok(PublicDeposit {
            typed: td,
            fields,
            label: lbl,
            leaf,
            signature,
            outgoing,
        })
    }

    /// [`ZetherPoolSpend::deposit_public`]'s build once checked (under the caller's lease): the typed data, its fields,
    /// the label, the leaf and the outgoing entry.
    fn deposit_public_built(
        &self,
        args: &PublicDepositArgs<'_>,
        draws: &Draws,
    ) -> Result<(TypedData, Value, Word, Word, Option<OutgoingEntry>)> {
        let d = args.domain;
        let lbl = label(
            &self.chain_uid,
            &self.token,
            &self.ua,
            DepositSource::Public,
            args.nonce,
        );
        let owner = match args.payee {
            Some(req) => req.a_k,
            None => self.address(0, 0)?,
        };
        let rho = self.with_seed(|ps| self.rho(ps, 2, args.nonce, &draws.salt, &owner))?;
        crate::wallet::store::copied();
        let note = Note {
            v: args.denomination,
            label: lbl,
            rho,
            passed: deposit_passed(args.creator, args.payee.is_some()),
            k: args.payee.map_or(0, |r| r.k),
        };
        let right = note.right(&owner)?;
        let leaf = note.leaf(&owner)?;
        let delivery = match args.payee {
            Some(req) => {
                let note2 = Note {
                    rho: Zeroizing::new(*note.rho),
                    ..note
                };
                Some(
                    self.seal_with(req, note2, &draws.m, &draws.e, args.creator, draws.salt)?
                        .delivery,
                )
            }
            None if args.dummy => Some(self.dummy_delivery(&leaf, args.creator)?),
            None => None,
        };
        let outgoing = match (args.payee, args.creator) {
            (Some(req), false) => Some(OutgoingEntry {
                label: lbl,
                leaf,
                entry: self.keep_with(
                    POOL_MARK_OUTGOING,
                    POOL_POSITION_UNKNOWN,
                    &note,
                    &req.a_k,
                    &draws.iv,
                )?,
            }),
            _ => None,
        };
        let fields = json!({"depositor": to_hex(&self.ua), "denomination": args.denomination,
            "rightPair": to_hex(&right), "salt": to_hex(&draws.salt), "nonce": args.nonce,
            "delivery": delivery_value(delivery.as_ref()), "validUntilBlock": args.valid_until_block});
        let td = typed::deposit_public(d, &fields)?
            .signed
            .ok_or(Error::Argument)?;
        Ok((td, fields, lbl, leaf, outgoing))
    }
}

/// A group participant's or an `msig` member's signature over a public deposit another member built (`deposit` the
/// signed fields, `chainUid` and `deliveryHash` included, as the proposal gives them), once `shown` equals the struct:
/// the denomination, no fee; a group participant only after ZAP-0053's custody terms were shown (the builder is not
/// verified); an `msig` member only over the building member's attestation, verified against the members as read
/// ([`custody_check`], role 1, rebuilt with the shown payee), its member the one shown, the slot's `msig` the depositor.
/// `Argument`, nothing signed, otherwise, and for a UA key or a native id (each signs its own deposit by
/// [`ZetherPoolSpend::deposit_public`], which checks the payee against the seal).
pub fn cosign_deposit_public(
    domain: &PoolDomain,
    deposit: &Value,
    shown: &DepositShown,
    by: &DepositSigner<'_>,
) -> Result<DepositSignature> {
    let digest = deposit_typed(domain, deposit)?.digest()?;
    let get = |k: &str| deposit.get(k).ok_or(Error::Argument);
    let depositor = word_of("bytes32", get("depositor")?)?;
    let chain_uid = domain.chain_uid;
    let denomination = u64::from_be_bytes(
        word_of("uint64", get("denomination")?)?[24..]
            .try_into()
            .map_err(|_| Error::Argument)?,
    );
    amount_shown(shown, denomination, 0, false)?;
    match by {
        DepositSigner::Group { key_data, .. } => group_shown(shown, key_data, &depositor)?,
        DepositSigner::Msig {
            first,
            current,
            registry,
            attestation,
            members,
            ..
        } => {
            if crate::derive_ua(MSIG, first, false).ok() != Some(depositor) {
                return Err(Error::Argument);
            }
            if let Some(r) = registry {
                registry_of(r, &chain_uid)?;
            }
            let asked = CustodyAsked::Deposit {
                domain,
                deposit,
                payee: shown.payee.as_ref(),
            };
            let CustodyVerdict::Verified { member } =
                custody_check(&depositor, first, *current, members, &asked, attestation)?
            else {
                return Err(Error::Argument);
            };
            if shown.attesting != Some(member) {
                return Err(Error::Argument);
            }
        }
        DepositSigner::Ua(_) | DepositSigner::Zether(_) | DepositSigner::Native { .. } => {
            return Err(Error::Argument)
        }
    }
    sign(by, &digest)
}

/// Test-only entry points (feature `vectors`, never in a release build): the draws given.
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    impl ZetherPoolSpend {
        /// [`ZetherPoolSpend::deposit_public`] with the draws given: `ρ`'s salt, the encapsulation's `m` and `e`, the
        /// outgoing entry's IV.
        #[allow(clippy::too_many_arguments)]
        pub fn vectors_deposit_public(
            &self,
            args: &PublicDepositArgs<'_>,
            shown: &DepositShown,
            by: Option<&DepositSigner<'_>>,
            salt: [u8; 16],
            m: [u8; 32],
            e: [u8; 32],
            iv: [u8; 12],
        ) -> Result<PublicDeposit> {
            let draws = Draws {
                salt,
                m: Zeroizing::new(m),
                e: Zeroizing::new(e),
                iv,
            };
            self.deposit_public_with(args, shown, by, &draws)
        }
    }
}
