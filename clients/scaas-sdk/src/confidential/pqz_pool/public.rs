// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The signed direct entries of the pool as prepared operations (PQZ anonymity L4 Task 29; PQP-0116 "The paths of the signed
//! direct entries", PQP-0124, PQP-0169): the public deposit and the ASP's root. Each is on its signer's UA nonce, pays no relayer
//! and goes to every gateway that lists it, or by a payer's own transaction. The deposit's delivery is sealed and its struct
//! signed by one call of `scaas-ua` once the payee's terms are the confirmed ones, so its signature exists from the prepare on, in
//! this process alone; the ASP's is made at `submit`. After either call nothing is read. PQZ != Zether. UNAUDITED.
use super::deposit::{payee, public, signature, AspPost, Modes, Public, Signed, Slot};
use super::door::{Handle, Tier, Token, W};
use super::gas::{Entry, Modes as Priced};
use super::ops::{group, Class, Path, PoolRow};
use super::pages::{Reader, NAMED_ASP};
use super::receive::published;
use super::records::{record, record_scope, seal, Kind, Pqz};
use super::tries::Choice;
use crate::confidential::pool_shelf::{open_set, put, Scope, Shelf};
use crate::confidential::receive::{AnonPayee, AnonPayeeTerms};
use crate::confidential::Confidential;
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
#[serde(deny_unknown_fields)]
pub struct PqzAnonDepositPublic {
    /// the open set whose pool keys the note is of
    pub seed: String,
    /// the depositor's key: a UA's own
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
}

/// `pqz_anon_post_asp_root`: the ASP's next root on this token's pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqzAnonPostAspRoot {
    /// the pool's `aspUA`: a UA's key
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
    pub step: u8,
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
    sdk: &'a Arc<Sdk>,
    chain: &'a str,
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

fn reader<'a>(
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

/// The UA key `r` names, one the token takes a pool signature of. `Argument`: a UA of a kind that holds no PQZ key (CTR-PQZ-0012, the
/// token's `UAPqzHolder`), a native, a Zether or a stored external key, for which `scaas-ua` has no call of a pool struct, and an
/// `msig`, whose members' custody check is not built here.
pub(super) async fn ua_key(sdk: &Sdk, r: &KeyRef) -> Result<(Key, W, u16), SdkError> {
    let key = crate::op::key_opened(sdk, r).await?;
    let (ua, kind) = match &key {
        Key::Ua(_, k) if scaas_ua::is_pqz_holder(k.kind()) => {
            (k.ua().ok_or(SdkError::Argument)?, k.kind())
        }
        _ => return Err(SdkError::Argument),
    };
    Ok((key, ua, kind))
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
            ..Priced::default()
        }
    }
}

/// The prepared operation, offline.
pub(super) fn finish(b: Built<'_>) -> Result<Arc<Prepared>, SdkError> {
    signed(b, Value::Null)
}

/// [`finish`] of an entry signed at its prepare: its `signature` stays beside the arguments, which hold it from the submit on alone.
fn signed(b: Built<'_>, signature: Value) -> Result<Arc<Prepared>, SdkError> {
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
    let p = Op::build(b.at.sdk, d, Some((signature, b.kind)), b.reads, b.verdict)?;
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

async fn deposit(sdk: &Arc<Sdk>, r: PqzAnonDepositPublic) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = u64::try_from(dec(&json!(r.denomination))?).map_err(|_| SdkError::Argument)?;
    let batch = batch_of(r.batch.as_ref())?;
    let (key, ua, kind) = ua_key(sdk, &r.key).await?;
    let h = Handle::Spend(open_set(sdk, &r.seed)?.wallet.pqz_pool_spend(ua)?);
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let from = at.terms(final_block(&chain_profile)).await?.from;
    let t = at.terms(BlockChoice::Latest).await?;
    let request = paid(&at, &t, r.payee.as_ref(), r.confirmed.as_ref()).await?;
    let (reads, nonce) = at.reads(&r.key, &ua, batch).await?;
    // --- no read from here (CLI-SDK-0010) ---
    let p = Public {
        token: &t.token,
        chain_id: at.chain_id,
        modes: modes(&t),
        denomination: v,
        request: request.as_ref(),
        at: Slot {
            ua,
            batch,
            nonce,
            until: r.valid_until_block,
        },
    };
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let Signed {
        message,
        signature,
        ends,
        delivery,
    } = public(&h, Tier::Spend, key.signer(), &p, &p.shown()?)?;
    let word = |k: &str| message.get(k).and_then(Value::as_str).map(str::to_owned);
    let keep = match (request, delivery) {
        (Some(request), Some(d)) => Some(Keep {
            seed: r.seed.clone(),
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
                    value: v,
                    salt: word("salt").ok_or(SdkError::Internal)?,
                    commitment: match &ends {
                        super::ops::Ends::PublicDeposit { commitment, .. } => hex(commitment),
                        _ => return Err(SdkError::Internal),
                    },
                    delivery: hex(&d),
                },
            )),
        }),
        (None, None) => None,
        _ => return Err(SdkError::Internal),
    };
    let entry = Entry::DepositPublic {
        delivery: Some(keep.is_some()),
    };
    let none = json!({"keyData": "0x", "signature": "0x", "members": []});
    let built = Built {
        at: &at,
        name: "PqzPoolPublicDeposit",
        class: Class::PublicDeposit,
        args: json!({"d": message.clone(), "poolAuth": none}),
        message,
        signer: r.key.clone(),
        kind,
        reads,
        review: shown(
            &t,
            r.confirmed.as_ref(),
            "the depositor, the denomination and the time",
        ),
        ends,
        until: r.valid_until_block,
        from,
        entry,
        modes: t.modes(false),
        place: Place::default(),
        verdict: None,
    };
    let p = signed(built, signature)?;
    let kept = keep.is_none_or(|k| p.t.pqz_keep.set(k).is_ok());
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// Seals what `p`, sent as the row `op`, needs later, before anything of it leaves and before that row is written: a stop between the
/// two leaves a choice no attempt has. Nothing for an operation that keeps nothing.
pub(crate) async fn keep(sdk: &Arc<Sdk>, p: &Prepared, op: &str) -> Result<(), SdkError> {
    let Some(k) = p.t.pqz_keep.get() else {
        return Ok(());
    };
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

/// The entry's signature and the call's arguments of an operation whose struct a call of the pool signs at `submit`, over the terms
/// `body` holds: a step 1's envelope, or one that is among the arguments `args`: the ASP's root, a ragequit's.
pub(crate) async fn sign(
    sdk: &Sdk,
    r: &KeyRef,
    call: &str,
    body: &[u8],
    mut args: Value,
) -> Result<(Value, Value), SdkError> {
    let (key, _, _) = ua_key(sdk, r).await?;
    #[cfg(test)]
    sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let body = serde_json::from_slice(body).map_err(|_| SdkError::Internal)?;
    let s = signature(call, key.signer(), &body)?;
    match call {
        "poolSignEnvelope" => return Ok((s, args)),
        "poolSignAspRoot" => super::door::set(&mut args, "auth", s)?,
        "poolSignRagequit" | "poolSignRagequitHandoff" => {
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
    let (_, ua, kind) = ua_key(sdk, &r.key).await?;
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
    kept.then_some(p).ok_or(SdkError::Internal)
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Confidential {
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
    /// a payee without its confirmed terms or with others than they are now, a key that is not a UA's own; the refusals of
    /// [`Self::pqz_anon_payee_terms`]; at `submit`, `SubmitPathNone`: no gateway lists the entry and no payer is given.
    pub async fn pqz_anon_deposit_public(
        &self,
        req: PqzAnonDepositPublic,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { deposit(&sdk, req).await })
            .await
    }
}

#[cfg(all(test, feature = "zether-anon", feature = "vectors"))]
#[path = "public_tests.rs"]
mod tests;
