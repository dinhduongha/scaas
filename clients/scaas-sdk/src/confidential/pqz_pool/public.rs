// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The signed direct entries of the pool as prepared operations (PQZ anonymity L4 Task 29; PQP-0116 "The paths of the signed
//! direct entries", PQP-0124, PQP-0169): the public deposit and the ASP's root. Each is on its signer's UA nonce, pays no relayer
//! and goes to every gateway that lists it, or by a payer's own transaction. The deposit's delivery is sealed and its struct
//! signed by one call of `scaas-ua` once the payee's terms are the confirmed ones, so its signature exists from the prepare on, in
//! this process alone; the ASP's is made at `submit`. After either call nothing is read. An `msig`'s deposit is built by one member's
//! wallet ([`Confidential::pqz_anon_deposit_public_propose`]), attested by it and signed by the members at `submit`, each over that
//! attestation. PQZ != Zether. UNAUDITED.
use super::cosign;
use super::custody::{self, custody_lines, PqzAnonCustodyAttestation};
use super::deposit::{
    domain, ends_of, lines, payee, public, signature, AspPost, Modes, Public, Signed, Slot,
};
use super::door::{Handle, Tier, Token, W};
use super::gas::{Entry, Modes as Priced};
use super::ops::{group, Class, Path, PoolRow};
use super::pages::{Reader, NAMED_ASP};
use super::receive::published;
use super::records::{record, record_scope, seal, Kind, Pqz};
use super::tries::Choice;
use super::viewkey::PqzAnonViewKey;
use crate::confidential::pool_shelf::{open_set, put, Scope, Shelf};
use crate::confidential::receive::{AnonPayee, AnonPayeeTerms};
use crate::op::gas::MSIG;
use crate::op::pool_door::reviewed;
use crate::op::{
    addr20, dec, evm, field, final_block, hex, unhex, Draft, Key, KeyRef, Op, Prepared, Reads,
    ReviewField, Source,
};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::BlockChoice;
use serde_json::{json, Value};
use std::sync::Arc;

/// `pqz_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonDepositPublic {
    /// the open set whose pool keys the note is of
    pub seed: String,
    /// the depositor's key: a UA's own, or an `msig` that may hold a PQZ key
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    pub denomination: String,
    /// none: a deposit for oneself
    #[serde(default)]
    pub payee: Option<AnonPayee>,
    /// the payee's terms the person confirmed; with a payee alone
    #[serde(default)]
    pub confirmed: Option<AnonPayeeTerms>,
    /// the nonce batch of the depositor's UA; none: 0
    #[serde(default)]
    pub batch: Option<String>,
    pub valid_until_block: u64,
    /// of an `msig`: what its building member's wallet made ([`Confidential::pqz_anon_deposit_public_propose`])
    #[serde(default)]
    pub group: Option<PqzAnonGroupDepositPublic>,
    /// of an `msig`: that member's attestation of this deposit ([`Confidential::pqz_anon_custody_attest`])
    #[serde(default)]
    pub attestation: Option<PqzAnonCustodyAttestation>,
}

/// What a member's wallet made of its `msig`'s public deposit; the rest of the struct is the request's own.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonGroupDepositPublic {
    /// the nonce of the `msig` on the request's batch, decimal
    pub nonce: String,
    pub salt: String,
    /// `0x` + 128 hex
    pub precommitment: String,
    pub delivery: PqzAnonDelivery,
}

/// A deposit's delivery, as the entry carries it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PqzAnonDelivery {
    pub kem_scheme: u8,
    pub kem_ct: String,
    pub sealed_note: String,
    pub creator_memo: String,
}

crate::text::name_only!(PqzAnonGroupDepositPublic, PqzAnonDelivery);

/// `pqz_anon_post_asp_root`: the ASP's next root on this token's pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonPostAspRoot {
    /// the pool's `aspUA`: a UA's key, or an `msig`
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    /// `0x` + 128 hex
    pub root: String,
    #[serde(default)]
    pub batch: Option<String>,
    pub valid_until_block: u64,
}

/// What a signed direct entry reads of the token at one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub token: Token,
    pub association: u8,
    pub creator: bool,
    pub asp: W,
    pub asp_seq: u64,
    pub offchain: bool,
    /// where it reads a UA's PQZ key
    pub space: super::keys::KeySpace,
    pub step: u8,
    /// the auditor link
    pub link: bool,
    /// `auditorMode` is not `NONE`
    pub auditor: bool,
    pub opening: bool,
    /// it takes a proof by its hash ([`crate::confidential::pqz::hash_carry`])
    pub hash_carry: bool,
    /// the lists' lengths
    pub from: super::facts::From,
}

/// What a deposit for another owner needs later: neither the seed nor the chain gives the paid request again.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Outgoing {
    pub request: Value,
    pub value: u64,
    pub salt: String,
    pub commitment: String,
    /// [`super::deposit::delivery_hash`]
    pub delivery: String,
}

crate::text::name_only!(Outgoing);

/// What a `submit` seals before anything leaves.
pub(crate) struct Keep {
    pub seed: String,
    pub scope: Scope,
    /// what another owner is paid, by the record of its kind
    pub of: Option<(Kind, Outgoing)>,
    /// a withdraw's
    pub choice: Option<Choice>,
}

/// Where a prepared entry stands in its operation and whom it is bound to; the default: an operation of its own that names nobody.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    /// the operation it is a later transaction or attempt of
    pub group: Option<String>,
    /// its number among the attempts of the same transaction
    pub n: u32,
    /// the address its proof binds, what it is paid, and the one gateway that takes it
    pub relayer: Option<[u8; 20]>,
    pub fee: u64,
    pub door: Option<String>,
}

/// The chain's own words of the token.
pub(super) struct At<'a> {
    pub sdk: &'a Arc<Sdk>,
    pub chain: &'a str,
    pub token: [u8; 20],
    pub chain_id: u64,
    pub chain_uid: W,
}

impl<'a> At<'a> {
    pub(super) fn of(sdk: &'a Arc<Sdk>, chain: &'a str, token: &str) -> Result<At<'a>, SdkError> {
        let (chain_profile, chain_id, _) = evm(sdk, chain)?;
        let uid = unhex(&chain_profile.chain_uid)?.try_into();
        Ok(At {
            sdk,
            chain,
            token: addr20(&token.to_ascii_lowercase())?,
            chain_id,
            chain_uid: uid.map_err(|_| SdkError::Argument)?,
        })
    }

    pub(super) async fn terms(&self, at: BlockChoice) -> Result<Terms, SdkError> {
        let (chain_profile, _, pool) = evm(self.sdk, self.chain)?;
        reader(&chain_profile, &pool, self.token)?.terms(at).await
    }

    /// The payee's request; the terms are its own words, checked for this token (PQP-0092). An off-chain one asks nothing.
    async fn request(&self, p: &AnonPayee) -> Result<(Value, bool), SdkError> {
        match p {
            AnonPayee::Request { request } => {
                let v = serde_json::from_str(request).map_err(|_| SdkError::Argument)?;
                Ok((v, false))
            }
            AnonPayee::Published { ua } => {
                let ua = unhex(&ua.to_ascii_lowercase())?.try_into();
                let ua = ua.map_err(|_| SdkError::Argument)?;
                Ok((published(self.sdk, self.chain, ua, self.token).await?, true))
            }
        }
    }

    /// The operation's nonce of `ua` on `batch`, the reads its build and its quote rest on.
    pub(super) async fn reads(
        &self,
        key: &KeyRef,
        ua: &W,
        batch: U256,
    ) -> Result<(Reads, U256), SdkError> {
        let lane = Some((self.token, &ua[..], batch, None));
        let reads = Op::reads(self.sdk, self.chain, "pqz", key, lane).await?;
        let nonce = reads.nonce().ok_or(SdkError::Internal)?;
        Ok((reads.on(*ua, batch), nonce))
    }
}

pub(super) fn reader<'a>(
    c: &ChainProfile,
    pool: &'a EvmPool,
    token: [u8; 20],
) -> Result<Reader<'a>, SdkError> {
    let factory = c.factory.clone().ok_or(SdkError::Argument)?;
    let uid = unhex(&c.chain_uid)?.try_into();
    Ok(Reader {
        pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid: uid.map_err(|_| SdkError::Argument)?,
        token: Address::from(token),
        ua: [0; 32],
    })
}

fn terms_of(t: &Token, request: &Value, published: bool) -> Result<AnonPayeeTerms, SdkError> {
    let v = payee(t, request, published)?;
    let of = |k: &str| v.get(k).cloned().ok_or(SdkError::Internal);
    let version = u64::try_from(dec(&of("kemVersion")?)?).map_err(|_| SdkError::Internal)?;
    let named = json!({"recipient": of("recipient")?, "kemVersion": version, "kemPkHash": of("kemPkHash")?,
        "k": of("k")?, "aK": of("aK")?});
    serde_json::from_value(named).map_err(|_| SdkError::Internal)
}

pub(super) fn batch_of(b: Option<&String>) -> Result<U256, SdkError> {
    b.map_or(Ok(U256::ZERO), |b| dec(&json!(b)))
}

/// Who signs a pool entry: a UA's own key, or an `msig`, whose slots sign at `submit`.
pub(super) struct By {
    /// none on an `msig`
    pub key: Option<Key>,
    pub ua: W,
    pub kind: u16,
    /// of an `msig`: the kinds of the slots that sign, an inner `msig`'s own slots after them all
    pub slots: Vec<u16>,
}

/// The kinds of a single key that may hold a PQZ key, and so be a depositor (CTR-PQZ-0012).
const HOLDERS: [u16; 5] = [0x0130, 0x0131, 0x0132, 0x0134, 0x0135];

impl By {
    /// A depositor of `kind` whose UA is not known.
    pub(super) fn holder(kind: u16) -> By {
        By {
            key: None,
            ua: [0; 32],
            kind,
            slots: vec![],
        }
    }

    /// Whoever may be a depositor, for the reads by kind: an `msig`'s signature is no shorter than one of a member's.
    pub(super) fn any_holder() -> By {
        By {
            slots: HOLDERS.to_vec(),
            ..By::holder(MSIG)
        }
    }

    /// The kinds whose signatures the entry carries.
    pub(super) fn kinds(&self) -> &[u16] {
        match self.slots.as_slice() {
            [] => std::slice::from_ref(&self.kind),
            s => s,
        }
    }

    /// The longest signature of each single key that signs; of an `msig` that names no slot yet, the longest of any.
    /// `None`: a kind no verdict takes.
    pub(super) fn lens(&self) -> Option<Vec<usize>> {
        let len = |k: &u16| Some(super::price::signature_len(*k, self.kind == MSIG)?.0);
        match self.kind == MSIG && self.slots.is_empty() {
            true => Some(vec![super::price::SIG_MAX_FLOOR]),
            false => self
                .kinds()
                .iter()
                .filter(|k| **k != MSIG)
                .map(len)
                .collect(),
        }
    }

    /// The calldata of an `msig`'s signature at its longest, beside the empty one's; 0: a single key.
    pub(super) fn members_len(&self) -> u64 {
        let of_msig = self.kind == MSIG;
        let one = |n: usize| super::price::MEMBER_WORDS + super::price::pad32(n);
        let all = self.lens().unwrap_or_default().into_iter().map(one);
        // an inner `msig`'s slot has its own words beside its members'
        let inner = self.slots.iter().filter(|k| **k == MSIG).count();
        let all = all.sum::<usize>() + inner * super::price::MEMBER_WORDS;
        if of_msig {
            all as u64
        } else {
            0
        }
    }
}

/// The signer `r` names, one the token takes a pool signature of on `chain`. `UAPqzHolder`: an `msig` that may hold no PQZ key as it
/// stands. `Argument`: a UA of a kind that holds none (CTR-PQZ-0012, the token's `UAPqzHolder`), a native, a Zether or a stored external
/// key, for which `scaas-ua` has no call of a pool struct.
pub(super) async fn ua_key(sdk: &Sdk, chain: &str, r: &KeyRef) -> Result<By, SdkError> {
    if let KeyRef::Msig { ua, slots } = r {
        let (ua, slots) = cosign::holder(sdk, chain, ua, slots).await?;
        return Ok(By {
            key: None,
            ua,
            kind: MSIG,
            slots,
        });
    }
    let key = crate::op::key_opened(sdk, r).await?;
    let (ua, kind) = match &key {
        Key::Ua(_, k) if scaas_ua::is_pqz_holder(k.kind()) => {
            (k.ua().ok_or(SdkError::Argument)?, k.kind())
        }
        _ => return Err(SdkError::Argument),
    };
    Ok(By {
        key: Some(key),
        ua,
        kind,
        slots: vec![],
    })
}

/// `StateFull` where the operations' item has no room for `rows` more rows of the pool: asked before a proof.
pub(super) async fn room(sdk: &Sdk, rows: usize) -> Result<(), SdkError> {
    use crate::op::state;
    let row = state::row_room(crate::confidential::pqz_tax::CALLDATA);
    state::room(sdk, rows.saturating_mul(row)).await
}

/// What each entry hands to [`finish`].
pub(super) struct Built<'a> {
    pub at: &'a At<'a>,
    pub name: &'static str,
    pub class: Class,
    /// the call's arguments, the struct's first
    pub args: Value,
    pub message: Value,
    pub signer: KeyRef,
    pub kind: u16,
    pub reads: Reads,
    /// its token's ([`Terms::hash_carry`])
    pub hash_carry: bool,
    pub review: Vec<ReviewField>,
    pub ends: super::ops::Ends,
    pub until: u64,
    pub from: super::facts::From,
    pub entry: Entry,
    /// what its gas row goes by
    pub modes: Priced,
    pub place: Place,
    /// the verifier's request of an `OFFCHAIN` token's proof
    pub verdict: Option<Value>,
}

impl Terms {
    /// `audited`: the entry carries the auditor's copy.
    pub(super) fn modes(&self, audited: bool) -> Priced {
        Priced {
            offchain: self.offchain,
            assoc_step: self.step,
            audited,
            opening: self.opening,
            ..Priced::default()
        }
    }
}

/// The prepared operation, offline.
pub(super) fn finish(b: Built<'_>) -> Result<Arc<Prepared>, SdkError> {
    signed(b, Value::Null)
}

/// [`finish`] of an entry signed at its prepare: its `signature` stays beside the arguments, which hold it from the submit on alone.
fn signed(mut b: Built<'_>, signature: Value) -> Result<Arc<Prepared>, SdkError> {
    if b.verdict.is_some() {
        b.review.push(line("commitment", "at-request"));
    }
    let d = Draft {
        chain: b.at.chain.to_owned(),
        name: b.name,
        kind: "pqz",
        contract: b.at.token,
        message: b.message,
        extra: b.args,
        signer: b.signer,
        expect: None,
        review: b.review,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: U256::ZERO,
        target: None,
    };
    // the call signs or signed this struct, no generic route does
    let p = Op::build(
        b.at.sdk,
        d,
        Some((signature, b.kind)),
        b.reads.sealed(b.modes.opening).hash_carry(b.hash_carry),
        b.verdict,
    )?;
    let row = PoolRow {
        class: b.class,
        group: match b.place.group {
            Some(g) => g,
            None => group()?,
        },
        path: Path::Gateway,
        relayer: b.place.relayer,
        door: b.place.door,
        ends: b.ends,
        from: b.from,
        until: Some(b.until),
        n: b.place.n,
        fee: b.place.fee,
        owes: match b.class {
            Class::FirstSpend => (matches!(b.entry, Entry::StepA { .. }), b.modes.link),
            _ => (false, false),
        },
        dead: false,
        variants: vec![b.entry.variant(&b.modes)],
    };
    let kept = p.t.gas_variants.set(row.variants.clone()).is_ok() && p.t.pqz_pool.set(row).is_ok();
    kept.then_some(p).ok_or(SdkError::Internal)
}

pub(super) fn line(n: &str, v: &str) -> ReviewField {
    field(n, v, v, Source::Derived)
}

/// The review's lines of a deposit beside its signed fields (PQP-0114, PQP-0116); `reveals`: what the chain shows of it.
pub(super) fn shown(t: &Terms, to: Option<&AnonPayeeTerms>, reveals: &str) -> Vec<ReviewField> {
    let mut out = vec![line("reveals", reveals)];
    let Some(p) = to else {
        out.push(line("payee", "self"));
        return out;
    };
    let named = |n: &str, v: &str| field(n, v, v, Source::Request);
    out.extend([
        named("payee.recipient", &p.recipient),
        named("payee.kemVersion", &p.kem_version.to_string()),
        named("payee.kemPkHash", &p.kem_pk_hash),
        named("payee.k", &p.k.to_string()),
        named("payee.aK", &p.a_k),
    ]);
    for l in super::deposit::lines(&modes(t), true, false) {
        out.push(match l {
            "revocable" => line(
                "payee.revocable",
                "the note stays revocable by the depositor until it is withdrawn",
            ),
            "noLoneRagequit" => line(
                "payee.exit",
                "the depositor alone cannot take the note back: only the cooperative exit with the payee's proof",
            ),
            _ => line(
                "payee.locked",
                "leaving this deposit out of the ASP's list locks the note unless the depositor and the payee cooperate",
            ),
        });
    }
    out
}

pub(super) fn modes(t: &Terms) -> Modes {
    Modes {
        creator: t.creator,
        named_asp: t.association == NAMED_ASP,
        reads_agreed: true,
    }
}

/// The request `payee` names, once its terms are the `confirmed` ones; `None`: a deposit for oneself.
pub(super) async fn paid(
    at: &At<'_>,
    t: &Terms,
    payee: Option<&AnonPayee>,
    confirmed: Option<&AnonPayeeTerms>,
) -> Result<Option<Value>, SdkError> {
    match (payee, confirmed) {
        (None, None) => Ok(None),
        (Some(p), Some(confirmed)) => {
            let (v, published) = at.request(p).await?;
            // other terms than the confirmed ones: a request replaced since
            if terms_of(&t.token, &v, published)? != *confirmed {
                return Err(SdkError::Argument);
            }
            Ok(Some(v))
        }
        _ => Err(SdkError::Argument),
    }
}

/// What a public deposit reads before anything is sealed or signed.
struct Front {
    t: Terms,
    from: super::facts::From,
    request: Option<Value>,
    reads: Reads,
    at: Slot,
    /// the denomination
    v: u64,
}

impl Front {
    async fn read(at: &At<'_>, r: &PqzAnonDepositPublic, ua: W) -> Result<Front, SdkError> {
        let v = u64::try_from(dec(&json!(r.denomination))?).map_err(|_| SdkError::Argument)?;
        let batch = batch_of(r.batch.as_ref())?;
        let (chain_profile, _, _) = evm(at.sdk, &r.chain)?;
        let from = at.terms(final_block(&chain_profile)).await?.from;
        let t = at.terms(BlockChoice::Latest).await?;
        let request = paid(at, &t, r.payee.as_ref(), r.confirmed.as_ref()).await?;
        let (reads, nonce) = at.reads(&r.key, &ua, batch).await?;
        Ok(Front {
            t,
            from,
            request,
            reads,
            at: Slot {
                ua,
                batch,
                nonce,
                until: r.valid_until_block,
            },
            v,
        })
    }

    fn terms(&self, chain_id: u64) -> Public<'_> {
        Public {
            token: &self.t.token,
            chain_id,
            modes: modes(&self.t),
            denomination: self.v,
            request: self.request.as_ref(),
            at: self.at,
        }
    }
}

/// What the wallet `seed` keeps of a deposit of `ua` that pays the `request`: `None` without one.
pub(super) fn outgoing(
    at: &At<'_>,
    (seed, ua): (&str, W),
    request: Option<Value>,
    value: u64,
    (salt, commitment, delivery): (String, String, Option<W>),
) -> Result<Option<Keep>, SdkError> {
    match (request, delivery) {
        (Some(request), Some(d)) => Ok(Some(Keep {
            seed: seed.to_owned(),
            scope: Scope::Pool {
                chain_uid: at.chain_uid,
                ua,
                token: at.token,
            },
            choice: None,
            of: Some((
                Kind::Outgoing,
                Outgoing {
                    request,
                    value,
                    salt,
                    commitment,
                    delivery: hex(&d),
                },
            )),
        })),
        (None, None) => Ok(None),
        _ => Err(SdkError::Internal),
    }
}

/// The struct built and sealed by the wallet of `r.seed`, signed by `key` where one is given, and what that wallet keeps of it.
fn sealed(
    at: &At<'_>,
    r: &PqzAnonDepositPublic,
    f: &Front,
    key: Option<&Key>,
) -> Result<(Signed, Option<Keep>), SdkError> {
    let set = open_set(at.sdk, &r.seed)?;
    let h = Handle::Spend(set.wallet.pqz_pool_spend(f.at.ua)?);
    let p = f.terms(at.chain_id);
    let s = public(&h, Tier::Spend, key.map(Key::signer), &p, &p.shown()?)?;
    let salt = s.message.get("salt").and_then(Value::as_str);
    let of = (
        salt.ok_or(SdkError::Internal)?.to_owned(),
        match &s.ends {
            super::ops::Ends::PublicDeposit { commitment, .. } => hex(commitment),
            _ => return Err(SdkError::Internal),
        },
        s.delivery,
    );
    let keep = outgoing(at, (&r.seed, f.at.ua), f.request.clone(), f.v, of)?;
    Ok((s, keep))
}

async fn deposit(sdk: &Arc<Sdk>, r: PqzAnonDepositPublic) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let by = ua_key(sdk, &r.chain, &r.key).await?;
    let Some(key) = &by.key else {
        return deposit_group(&at, &r, by).await;
    };
    if r.group.is_some() || r.attestation.is_some() {
        return Err(SdkError::Argument);
    }
    let f = Front::read(&at, &r, by.ua).await?;
    // --- no read from here (CLI-SDK-0010) ---
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (s, keep) = sealed(&at, &r, &f, Some(key))?;
    let signature = s.signature.clone();
    let p = signed(entry(&at, &r, f, (by.kind, s), vec![])?, signature)?;
    let kept = keep.is_none_or(|k| p.t.pqz_keep.set(k).is_ok());
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// The deposit `s` as [`finish`] takes it; `more`: the review's lines of a group's.
fn entry<'a>(
    at: &'a At<'a>,
    r: &PqzAnonDepositPublic,
    f: Front,
    (kind, s): (u16, Signed),
    more: Vec<ReviewField>,
) -> Result<Built<'a>, SdkError> {
    let none = json!({"keyData": "0x", "signature": "0x", "members": []});
    let reveals = "the depositor, the denomination and the time";
    let mut review = shown(&f.t, r.confirmed.as_ref(), reveals);
    review.extend(more);
    Ok(Built {
        at,
        name: "PqzPoolPublicDeposit",
        class: Class::PublicDeposit,
        args: json!({"d": s.message.clone(), "poolAuth": none}),
        message: s.message,
        signer: r.key.clone(),
        kind,
        reads: f.reads,
        hash_carry: f.t.hash_carry,
        review,
        ends: s.ends,
        until: r.valid_until_block,
        from: f.from,
        entry: Entry::DepositPublic {
            delivery: Some(s.delivery.is_some()),
        },
        modes: f.t.modes(false),
        place: Place::default(),
        verdict: None,
    })
}

/// A group's own terms, before any read: an `msig`, and nothing another member made yet.
pub(super) fn proposes(key: &KeyRef, made: bool) -> Result<(), SdkError> {
    let of_group = matches!(key, KeyRef::Msig { .. });
    (of_group && !made).then_some(()).ok_or(SdkError::Argument)
}

async fn propose(
    sdk: &Arc<Sdk>,
    r: PqzAnonDepositPublic,
) -> Result<PqzAnonGroupDepositPublic, SdkError> {
    proposes(&r.key, r.group.is_some() || r.attestation.is_some())?;
    let at = At::of(sdk, &r.chain, &r.token)?;
    let by = ua_key(sdk, &r.chain, &r.key).await?;
    let f = Front::read(&at, &r, by.ua).await?;
    // --- no read from here (CLI-SDK-0010) ---
    let (s, keep) = sealed(&at, &r, &f, None)?;
    // any member may land it from here on, with this device away
    if let Some(k) = keep {
        seal_keep(sdk, &k, "").await?;
    }
    let of = |k: &str| s.message.get(k).cloned().ok_or(SdkError::Internal);
    Ok(PqzAnonGroupDepositPublic {
        nonce: f.at.nonce.to_string(),
        salt: serde_json::from_value(of("salt")?).map_err(|_| SdkError::Internal)?,
        precommitment: match &s.ends {
            super::ops::Ends::PublicDeposit { commitment, .. } => hex(commitment),
            _ => return Err(SdkError::Internal),
        },
        delivery: serde_json::from_value(of("delivery")?).map_err(|_| SdkError::Internal)?,
    })
}

/// `0x` + 128 hex as a struct's `{w0, w1}`.
pub(super) fn pair(s: &str) -> Result<Value, SdkError> {
    let b = unhex(&s.to_ascii_lowercase())?;
    let (w0, w1) = b.split_at_checked(32).ok_or(SdkError::Argument)?;
    (w1.len() == 32)
        .then(|| json!({"w0": hex(w0), "w1": hex(w1)}))
        .ok_or(SdkError::Argument)
}

/// The `PqzPoolPublicDeposit` of the `msig` `ua` that `r` states and its building member's `r.group` completes, under the token's
/// terms `t`. `Argument`: a field out of form, a delivery beside no payee, or none beside one.
pub(super) fn stated(
    at: &At<'_>,
    ua: &W,
    r: &PqzAnonDepositPublic,
    t: &Terms,
) -> Result<Value, SdkError> {
    let g = r.group.as_ref().ok_or(SdkError::Argument)?;
    let v = u64::try_from(dec(&json!(r.denomination))?).map_err(|_| SdkError::Argument)?;
    let delivery = serde_json::to_value(&g.delivery).map_err(|_| SdkError::Internal)?;
    if super::deposit::delivery_hash(&delivery)?.is_some() != r.payee.is_some() {
        return Err(SdkError::Argument);
    }
    let passed = u8::from(t.creator && r.payee.is_some());
    Ok(
        json!({"chainUid": hex(&at.chain_uid), "token": hex(&at.token), "depositor": hex(ua),
        "denomination": v, "passed": passed, "precommitment": pair(&g.precommitment)?,
        "salt": g.salt.to_ascii_lowercase(), "delivery": delivery, "batch": batch_of(r.batch.as_ref())?.to_string(),
        "nonce": dec(&json!(g.nonce))?.to_string(), "validUntilBlock": r.valid_until_block}),
    )
}

/// The payee's five terms as an attestation binds them; `None`: a deposit for the group itself.
pub(super) fn payee_of(c: Option<&AnonPayeeTerms>) -> Result<Option<Value>, SdkError> {
    let v = c.map(serde_json::to_value).transpose();
    v.map_err(|_| SdkError::Internal)
}

/// An `msig`'s deposit that a member's wallet built, prepared for the members' signatures: its attestation is checked here and again
/// before a slot signs, and every other word is this device's own.
async fn deposit_group(
    at: &At<'_>,
    r: &PqzAnonDepositPublic,
    by: By,
) -> Result<Arc<Prepared>, SdkError> {
    let (Some(g), Some(a)) = (&r.group, &r.attestation) else {
        return Err(SdkError::Argument);
    };
    let f = Front::read(at, r, by.ua).await?;
    let message = stated(at, &by.ua, r, &f.t)?;
    let (record, to) = (
        json!({"public": {"deposit": message}}),
        payee_of(r.confirmed.as_ref())?,
    );
    let domain = domain(&f.t.token, at.chain_id);
    let asked = custody::Asked::Deposit {
        domain: &domain,
        record: &record,
        payee: to.as_ref(),
        lineage: !f.t.creator,
    };
    let c = custody::verified(at.sdk, at.chain, by.ua, &asked, a).await?;
    // another operation of the group took the nonce: this deposit can no longer land
    if dec(&json!(g.nonce))? != f.at.nonce {
        return Err(SdkError::PreparedStale);
    }
    let member = c.member.clone().ok_or(SdkError::Internal)?;
    let m = modes(&f.t);
    let mut rows: Vec<Value> = lines(&m, to.is_some(), false)
        .into_iter()
        .map(Value::from)
        .collect();
    rows.push(json!({"attested": {"member": member, "payeeSpends": to.is_some()}}));
    let body = json!({"domain": domain, "deposit": message,
        "modes": {"creator": m.creator, "namedAsp": m.named_asp, "readsAgreed": m.reads_agreed},
        "shown": f.terms(at.chain_id).shown()?, "lines": rows, "custody": custody::of(&by.ua, &asked, a)?});
    let (ends, delivery) = ends_of(&message, &f.at)?;
    let s = Signed {
        message,
        signature: Value::Null,
        ends,
        delivery,
    };
    let p = finish(entry(at, r, f, (by.kind, s), custody_lines(&c))?)?;
    let kept = p.t.signs.set((cosign::PUBLIC, super::door::bytes(&body)?));
    kept.map_err(|_| SdkError::Internal)?;
    Ok(p)
}

/// Seals what `p`, sent as the row `op`, needs later, before anything of it leaves and before that row is written: a stop between the
/// two leaves a choice no attempt has. Nothing for an operation that keeps nothing.
pub(crate) async fn keep(sdk: &Arc<Sdk>, p: &Prepared, op: &str) -> Result<(), SdkError> {
    match p.t.pqz_keep.get() {
        Some(k) => seal_keep(sdk, k, op).await,
        None => Ok(()),
    }
}

/// [`keep`] of `k` itself; `op` is a withdraw's choice's alone.
pub(super) async fn seal_keep(sdk: &Arc<Sdk>, k: &Keep, op: &str) -> Result<(), SdkError> {
    let set = open_set(sdk, &k.seed)?;
    let Scope::Pool { ua, .. } = &k.scope else {
        return Err(SdkError::Internal);
    };
    let h = Handle::Spend(set.wallet.pqz_pool_spend(*ua)?);
    let shelf = Shelf::<Pqz>::of(sdk, &k.seed, &set, &k.scope)?;
    let scope = record_scope(&k.scope);
    if let Some((kind, of)) = &k.of {
        let name = record(*kind, of.commitment.trim_start_matches("0x"));
        put(&shelf, &name, &seal(&h, *kind, &scope, of)?).await?;
    }
    if let Some(c) = &k.choice {
        let c = Choice {
            op: op.to_owned(),
            ..c.clone()
        };
        let name = super::tries::choice_name(op);
        put(&shelf, &name, &seal(&h, Kind::Owes, &scope, &c)?).await?;
    }
    Ok(())
}

/// [`Reader::exclusion_path`] of `token` on `chain`. `Argument`: nothing there to exclude.
#[cfg(feature = "admin")]
pub(crate) async fn exclusion_path(
    sdk: &Sdk,
    chain: &str,
    token: [u8; 20],
    no: u64,
) -> Result<Vec<super::pages::abi::PqzPoolDigest>, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let r = reader(&chain_profile, &pool, token)?;
    r.exclusion_path(no).await?.ok_or(SdkError::Argument)
}

/// The entry's signature and the call's arguments of the operation `p`, whose struct a call of the pool signs at `submit` over the
/// terms `body` holds: a step 1's envelope, or one that is among the arguments: the ASP's root, a ragequit's, a group's deposit. An
/// `msig` signs by its slots ([`cosign`]).
pub(crate) async fn sign(
    sdk: &Sdk,
    p: &Prepared,
    call: &str,
    body: &[u8],
) -> Result<(Value, Value), SdkError> {
    let mut args = p.t.extra.clone();
    let mut sigs = match p.signer() {
        KeyRef::Msig { ua, slots } => cosign::sigs(sdk, p, &ua, &slots).await?,
        r => {
            let by = ua_key(sdk, &p.chain(), &r).await?;
            let key = by.key.ok_or(SdkError::Internal)?;
            #[cfg(test)]
            sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = serde_json::from_slice(body).map_err(|_| SdkError::Internal)?;
            vec![signature(call, key.signer(), &body)?]
        }
    }
    .into_iter();
    let s = sigs.next().ok_or(SdkError::Internal)?;
    match call {
        "poolSignEnvelope" => return Ok((s, args)),
        cosign::HIDDEN => {
            let auth = sigs.next().ok_or(SdkError::Internal)?;
            super::door::set(&mut args, cosign::AUTH, auth)?;
            return Ok((s, args));
        }
        "poolSignAspRoot" => super::door::set(&mut args, "auth", s)?,
        cosign::PUBLIC | "poolSignRagequit" | "poolSignRagequitHandoff" => {
            super::door::set(&mut args, "poolAuth", s)?;
        }
        _ => return Err(SdkError::Internal),
    }
    Ok((Value::Null, args))
}

/// `admin::pqz_anon_post_asp_root` (PQP-0038, PQP-0114): the token named is the one shown, signed and posted to.
#[cfg_attr(not(feature = "admin"), allow(dead_code))]
pub(crate) async fn post_asp_root(
    sdk: &Arc<Sdk>,
    r: PqzAnonPostAspRoot,
) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let root = unhex(&r.root.to_ascii_lowercase())?;
    if root.len() != 64 {
        return Err(SdkError::Argument);
    }
    let batch = batch_of(r.batch.as_ref())?;
    let By { ua, kind, .. } = ua_key(sdk, &r.chain, &r.key).await?;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    if t.association != NAMED_ASP || t.asp != ua {
        return Err(SdkError::Argument);
    }
    let (reads, nonce) = at.reads(&r.key, &ua, batch).await?;
    let post = AspPost {
        token: &t.token,
        chain_id: at.chain_id,
        root: &root,
        at: Slot {
            ua,
            batch,
            nonce,
            until: r.valid_until_block,
        },
        seq: t.asp_seq,
    };
    let message = post.message()?;
    let none = json!({"keyData": "0x", "signature": "0x", "members": []});
    let next = post.next()?.to_string();
    let p = finish(Built {
        at: &at,
        name: "PqzPoolAspRoot",
        class: Class::AspRoot,
        args: json!({"a": message.clone(), "auth": none}),
        message,
        signer: r.key.clone(),
        kind,
        reads,
        hash_carry: t.hash_carry,
        review: vec![line("sequence", &next)],
        ends: post.ends(),
        until: r.valid_until_block,
        from,
        entry: Entry::PostAspRoot,
        modes: t.modes(false),
        place: Place::default(),
        verdict: None,
    })?;
    let body = super::door::bytes(&post.body(&post.shown())?)?;
    let kept = p.t.signs.set(("poolSignAspRoot", body)).is_ok();
    reviewed(sdk, kept.then_some(p).ok_or(SdkError::Internal)?).await
}

impl super::super::Confidential {
    /// The terms of `payee` for `token`'s PQZ pool on `chain`, for the person to confirm (PQP-0114). `AnonRequestForeign`,
    /// `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`.
    pub async fn pqz_anon_payee_terms(
        &self,
        chain: String,
        token: String,
        payee: AnonPayee,
    ) -> Result<AnonPayeeTerms, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &chain, &token)?;
                let t = at.terms(BlockChoice::Latest).await?;
                let (v, published) = at.request(&payee).await?;
                terms_of(&t.token, &v, published)
            })
            .await
    }

    /// Prepares a public deposit into the PQZ pool for a request, a payee's UA alone or oneself (PQP-0024, PQP-0116). `Argument`:
    /// a payee without its confirmed terms or with others than they are now, a key that is neither a UA's own nor an `msig`, an `msig`'s
    /// deposit without what its building member made and attested; the refusals of [`Self::pqz_anon_payee_terms`]; at `submit`,
    /// `SubmitPathNone`: no gateway lists the entry and no payer is given. An `msig`'s, each of its members preparing the same deposit:
    /// `UAPqzHolder`: it may hold no PQZ key as it stands; `CustodyAttestationRefused`; `PreparedStale`: its nonce moved past the build's.
    /// Its slots sign by [`Op::member_sign`] or at `submit`, each over the attestation checked again; `PreparedStale` there too, nothing
    /// sent, where its structure changed after a member signed.
    pub async fn pqz_anon_deposit_public(
        &self,
        req: PqzAnonDepositPublic,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { reviewed(&sdk, deposit(&sdk, req).await?).await })
            .await
    }

    /// Builds an `msig`'s public deposit on this member's wallet (PQP-0090), for its members to sign: `req.key` the `msig`'s,
    /// `req.group` and `req.attestation` absent. Nothing is signed or sent. What a payment needs later is sealed into this wallet's
    /// store first. Then this member attests the deposit ([`Self::pqz_anon_custody_attest`]), and every member, this one too, prepares it
    /// with [`Self::pqz_anon_deposit_public`] over the same fields, this answer and the attestation. `ConfirmationMissing`, before any
    /// read, until the person was told (`told`) that this wallet's seed alone holds and recovers the note's opening and alone spends a
    /// deposit for the `msig` itself. `AnonTierRefused`: on a view key `from`; `UAPqzHolder`; `Argument`: a key that is no `msig`'s; the
    /// refusals of [`Self::pqz_anon_payee_terms`].
    pub async fn pqz_anon_deposit_public_propose(
        &self,
        req: PqzAnonDepositPublic,
        told: bool,
        from: Option<Arc<PqzAnonViewKey>>,
    ) -> Result<PqzAnonGroupDepositPublic, SdkError> {
        may_propose(told, from.as_ref())?;
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { propose(&sdk, req).await })
            .await
    }
}

/// What a proposal asks before any read: no view key, and a person who was told.
pub(super) fn may_propose(told: bool, from: Option<&Arc<PqzAnonViewKey>>) -> Result<(), SdkError> {
    match (from, told) {
        (Some(_), _) => Err(SdkError::AnonTierRefused),
        (None, false) => Err(SdkError::ConfirmationMissing),
        (None, true) => Ok(()),
    }
}

#[cfg(all(test, feature = "zether-anon", feature = "vectors"))]
#[path = "public_tests.rs"]
mod tests;
