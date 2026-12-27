// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's deposits (Zether anonymity L4 Tasks 20 and 21; ZAP-0077's deposit rows, ZAP-0059, ZAP-0075).
//!
//! The person confirms before the call: the payee's terms ([`super::Confidential::zether_anon_payee_terms`]) and, for a hidden
//! deposit, the relayer with its fee ([`super::Confidential::zether_anon_relayers`]). The prepare reads all it needs, holds
//! what it read to what was confirmed, and then makes the one facade call: `ua-rs` compares the confirmed terms with what it
//! builds and signs only then. `ua-rs` signs a pool struct nowhere else (its generic routes refuse one), so the signature
//! exists from the prepare on, in this process alone, and leaves it at `submit`. After the facade call nothing is read
//! (CLI-SDK-0010, BCF-0003): a hidden deposit's outcome shows in no request.
//!
//! What a payment to another owner needs later, the outgoing opening and the paid request by the label, is sealed into the
//! store at `submit`, before anything leaves ([`keep`]): a preview never sent keeps nothing (BCF-0005). A group UA's and an `msig`'s deposit wait for the custody calls: `Argument`. UNAUDITED.
use super::pool::{json_bytes, spend, Door as _};
use super::pool_gas::PoolEntry;
use super::pool_notes::{keep_paid, Paid};
use super::pool_read::{terms, Terms};
use super::pool_receive::{published, request_check};
use super::pool_store::{put, Name, Scope, Shelf};
use super::words::W;
use super::zether::{auditor_on, ZetherAuditorChoice};
use super::{read, ZETHER_KIND};
use crate::op::pool_door::{relayers, Door, Priced};
use crate::op::row::{Ends, PoolRow};
use crate::op::{
    addr20, dec, evm, field, final_block, hex, unhex, Draft, Key, KeyRef, Op, Prepared, Reads,
    ReviewField, Source,
};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::wallet::{Signer, ZetherPoolSpend};
use serde_json::{json, Value};
use std::sync::Arc;

/// `associationMode` (ZAP-0044).
pub(super) const NAMED_ASP: u8 = 2;

// CLI-SDK-0002: a log line never holds a hidden amount nor a payee's request
crate::text::name_only!(ZetherAnonDepositHidden);
crate::text::variant_only!(ZetherAnonPayee {
    Request { .. },
    Published { .. },
});

/// Whom a deposit pays.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ZetherAnonPayee {
    /// a payment request got off chain: ZAP-0055's named fields as JSON text
    Request { request: String },
    /// the latest request the UA published for the token (ZAP-0056 "Paying by UA alone"), `0x` + 64 hex
    Published { ua: String },
}

/// A payee's terms as the person confirms them (ZAP-0075).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ZetherAnonPayeeTerms {
    /// the recipient UA
    pub recipient: String,
    pub kem_version: u64,
    pub kem_pk_hash: String,
    pub k: u32,
    pub a_k: String,
}

/// A gateway a relayer-bound pool entry may go through, as it announces itself now.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonRelayer {
    /// its index in the chain profile's list
    pub gateway: u32,
    /// the native id it is paid at (`0x` + 64 hex; zero: it takes no fee)
    pub relayer: String,
    pub fee: String,
}

/// `zether_anon_deposit_public`: a public denomination of the depositor's own balance into the pool.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonDepositPublic {
    /// the open set whose pool keys the note is of
    pub seed: String,
    /// the depositor's key: a UA's or a native EVM one
    pub key: KeyRef,
    pub chain: String,
    pub token: String,
    pub denomination: String,
    /// none: a deposit for oneself
    #[serde(default)]
    pub payee: Option<ZetherAnonPayee>,
    /// the payee's terms the person confirmed; with a payee alone
    #[serde(default)]
    pub confirmed: Option<ZetherAnonPayeeTerms>,
    pub valid_until_block: u64,
    /// writes a dummy delivery record, so a deposit for oneself looks like a payment
    #[serde(default)]
    pub dummy: bool,
}

/// `zether_anon_deposit_hidden`: a hidden amount of the wallet's Zether account into the pool.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonDepositHidden {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub amount: String,
    #[serde(default)]
    pub payee: Option<ZetherAnonPayee>,
    #[serde(default)]
    pub confirmed: Option<ZetherAnonPayeeTerms>,
    pub valid_until_block: u64,
    #[serde(default)]
    pub dummy: bool,
    /// the gateway the person confirmed, with its payee and its fee
    pub relayer: ZetherAnonRelayer,
    /// the nested transfer's auditor copy; absent, the token's mode decides
    #[serde(default)]
    pub auditor: Option<ZetherAuditorChoice>,
    /// the BSGS bits of the balance the proof needs, as `zether_transfer`'s
    #[serde(default)]
    pub table_bits: Option<u32>,
    #[serde(default)]
    pub bound_bits: Option<u32>,
}

/// Where a pool entry goes: the chain profile's own words of the token.
pub(crate) struct At<'a> {
    pub sdk: &'a Arc<Sdk>,
    pub chain: &'a str,
    pub token: [u8; 20],
    pub chain_id: u64,
    pub chain_uid: W,
}

impl<'a> At<'a> {
    pub(crate) fn of(sdk: &'a Arc<Sdk>, chain: &'a str, token: &str) -> Result<At<'a>, SdkError> {
        let (chain_profile, chain_id, _) = evm(sdk, chain)?;
        Ok(At {
            sdk,
            chain,
            token: addr20(&token.to_ascii_lowercase())?,
            chain_id,
            chain_uid: unhex(&chain_profile.chain_uid)?
                .try_into()
                .map_err(|_| SdkError::Argument)?,
        })
    }

    pub(crate) fn domain(&self) -> Value {
        json!({"contract": hex(&self.token), "chainId": self.chain_id, "chainUid": hex(&self.chain_uid)})
    }

    /// The payee's request, checked for this pool. An off-chain one asks nothing.
    async fn request(&self, p: &ZetherAnonPayee) -> Result<Value, SdkError> {
        match p {
            ZetherAnonPayee::Request { request } => {
                let v = serde_json::from_str(request).map_err(|_| SdkError::Argument)?;
                request_check(&v, &self.chain_uid, &self.token)?;
                Ok(v)
            }
            ZetherAnonPayee::Published { ua } => {
                let ua = unhex(&ua.to_ascii_lowercase())?
                    .try_into()
                    .map_err(|_| SdkError::Argument)?;
                published(self.sdk, self.chain, ua, self.token).await
            }
        }
    }

    pub(crate) fn terms_of(&self, request: &Value) -> Result<ZetherAnonPayeeTerms, SdkError> {
        let v = request_check(request, &self.chain_uid, &self.token)?;
        serde_json::from_value(v).map_err(|_| SdkError::Internal)
    }

    /// The request of `payee`, its terms the confirmed ones. `Argument`: a payee without a confirmation, a confirmation
    /// without a payee, other terms (a request replaced since), a dummy record beside a payee.
    pub(crate) async fn paying(
        &self,
        payee: Option<&ZetherAnonPayee>,
        confirmed: Option<&ZetherAnonPayeeTerms>,
        dummy: bool,
    ) -> Result<Option<Value>, SdkError> {
        let Some(p) = payee else {
            return match confirmed {
                None => Ok(None),
                Some(_) => Err(SdkError::Argument),
            };
        };
        if dummy {
            return Err(SdkError::Argument);
        }
        let v = self.request(p).await?;
        if Some(&self.terms_of(&v)?) != confirmed {
            return Err(SdkError::Argument);
        }
        Ok(Some(v))
    }

    /// The wallet's shelf of this pool.
    pub(crate) fn shelf(
        &self,
        seed: &str,
        set: &Arc<OpenSeed>,
        ua: W,
    ) -> Result<Shelf<'a>, SdkError> {
        let scope = Scope::Pool {
            chain_uid: self.chain_uid,
            ua,
            token: self.token,
        };
        Shelf::of(self.sdk, seed, set, &scope)
    }
}

/// The key that signs for a label's depositor, and what `ua-rs` is told of it.
pub(crate) struct Depositor {
    key: Own,
    pub ua: W,
    pub kind: u16,
    /// `ua-rs`'s `by`
    pub by: Value,
}

enum Own {
    Key(Key),
    /// a hidden deposit's: the Zether UA's own key
    Zether(Arc<ZetherKey>),
}

/// The signature of the checked call `call` of `ua-rs` over `body` by the key `r`, which is opened again and reads nothing:
/// at `submit`, once the person confirmed what `body` says (OPL §4 step 6).
pub(crate) async fn sign_call(
    sdk: &Sdk,
    r: &KeyRef,
    call: &str,
    body: &[u8],
) -> Result<Value, SdkError> {
    let key = match zether_key_of(sdk, r)? {
        Some(k) => Own::Zether(k),
        None => Own::Key(crate::op::key_opened(sdk, r).await?),
    };
    let sig = key.sign(sdk, |k| {
        Ok(scaas_ua::facade::zether_pool::cmd::pool_call(
            call, body, k,
        )?)
    })?;
    let sig: Value = serde_json::from_str(&sig).map_err(|_| SdkError::Internal)?;
    sig.get("ua").cloned().ok_or(SdkError::Internal)
}

/// The Zether account's own key `r` names, a hidden deposit's signer.
fn zether_key_of(sdk: &Sdk, r: &KeyRef) -> Result<Option<Arc<ZetherKey>>, SdkError> {
    let KeyRef::Ua {
        seed,
        kind: ZETHER_KIND,
        account,
        ..
    } = r
    else {
        return Ok(None);
    };
    Ok(Some(Arc::new(super::handle(sdk, seed, *account)?.1)))
}

impl Depositor {
    /// The signer `r` names; a native one's registry domain is read here, by nobody's name. `Argument`: a stored external key,
    /// for which `ua-rs` has no call of a pool struct.
    pub(crate) async fn of(at: &At<'_>, r: &KeyRef) -> Result<Depositor, SdkError> {
        if let Some(key) = zether_key_of(at.sdk, r)? {
            return Ok(Depositor {
                ua: key.ua(),
                kind: ZETHER_KIND,
                by: json!({"zether": {}}),
                key: Own::Zether(key),
            });
        }
        let key = crate::op::key_opened(at.sdk, r).await?;
        let (ua, kind, by) = match &key {
            Key::Ua(_, k) => (
                k.ua().ok_or(SdkError::Argument)?,
                k.kind(),
                json!({"ua": 0}),
            ),
            // an EVM key's native id: its address, padded
            Key::Native(_, k) => {
                let a = addr20(&k.address().ok_or(SdkError::Argument)?.to_ascii_lowercase())?;
                let bound = |_, _, _| async { Ok(()) };
                let purpose = scaas_rpc::Purpose::Plain;
                let head = BlockChoice::Latest;
                let (_, line) =
                    crate::line::read_line(at.sdk, at.chain, head, purpose, bound).await?;
                let d = line.domain(None, at.chain_id, at.chain_uid);
                let by = json!({"native": {"signer": 0, "registry": {"generation": d.generation,
                    "chainId": d.chain_id, "registry": hex(&d.registry), "chainUid": hex(&d.chain_uid)}}});
                (super::words::pad(&a), 0, by)
            }
            _ => return Err(SdkError::Argument),
        };
        Ok(Depositor {
            key: Own::Key(key),
            ua,
            kind,
            by,
        })
    }

    /// [`Own::sign`] with this signer's key.
    fn sign<T>(
        &self,
        sdk: &Sdk,
        f: impl FnOnce(&PoolHandles<'_>) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        self.key.sign(sdk, f)
    }
}

impl Own {
    /// `f` with this key's handle, counted as one signature.
    fn sign<T>(
        &self,
        #[cfg_attr(not(test), allow(unused_variables))] sdk: &Sdk,
        f: impl FnOnce(&PoolHandles<'_>) -> Result<T, SdkError>,
    ) -> Result<T, SdkError> {
        #[cfg(test)]
        sdk.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self {
            Own::Zether(k) => f(&PoolHandles {
                zether: Some(k),
                ..PoolHandles::default()
            }),
            Own::Key(k) => {
                let signer: &dyn Signer = k.signer();
                f(&PoolHandles {
                    signers: &[signer],
                    ..PoolHandles::default()
                })
            }
        }
    }
}

/// The review's lines of ZAP-0075 and §12 beside the signed fields.
fn shown(
    t: &Terms,
    payee: Option<&ZetherAnonPayeeTerms>,
    hidden: bool,
    dummy: bool,
) -> Vec<ReviewField> {
    let line = |n: &str, v: &str| field(n, v, v, Source::Derived);
    let mut out = vec![line(
        "reveals",
        match hidden {
            true => "the depositor, the time, the label and that its Zether balance dropped; a delivery record shows a deposit for someone else",
            false => "the depositor, the denomination, the time and the label",
        },
    )];
    let Some(p) = payee else {
        out.push(line("payee", "self"));
        if dummy {
            out.push(line(
                "dummy",
                "a delivery record of a payment's lengths is written, so the deposit looks like one for someone else",
            ));
        }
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
    out.push(match t.creator {
        true => line(
            "payee.revocable",
            "the note stays revocable by the depositor until it is withdrawn",
        ),
        false => line(
            "payee.exit",
            "the depositor alone cannot take the note back: only the cooperative exit with the payee's proof",
        ),
    });
    if t.association == NAMED_ASP {
        out.push(line(
            "payee.locked",
            "leaving this label out of the ASP's list locks the note unless the depositor and the payee cooperate",
        ));
    }
    out
}

pub(super) fn text<'v>(v: &'v Value, k: &str) -> Result<&'v str, SdkError> {
    v.get(k).and_then(Value::as_str).ok_or(SdkError::Internal)
}

/// What both deposits hand to [`finish`] once the facade answered.
struct Built<'a> {
    at: &'a At<'a>,
    h: &'a ZetherPoolSpend,
    seed: &'a str,
    out: Value,
    terms: Terms,
    /// the counts of the final block
    from: (u64, u64),
    /// the `poolNonce` handed; none: the nested transfer's `sendCounter`, which the facade read from the account's words
    counter: Option<u64>,
    value: u64,
    request: Option<Value>,
    signer: KeyRef,
    kind: u16,
    dummy: bool,
    until: u64,
    review: Vec<ReviewField>,
    reads: Reads,
    door: Option<Door>,
}

/// What neither the seed nor the chain gives again of a payment to another owner.
pub(crate) struct Keep {
    seed: String,
    ua: W,
    label: String,
    /// the outgoing entry's name and sealed text
    outgoing: Option<(String, String)>,
    paid: Paid,
}

/// Seals what `p`'s payment needs later, at its `submit`; nothing for any other operation.
pub(crate) async fn keep(sdk: &Arc<Sdk>, p: &Prepared) -> Result<(), SdkError> {
    let Some(k) = p.t.keep.get() else {
        return Ok(());
    };
    let chain = p.chain();
    let at = At::of(sdk, &chain, &hex(&p.t.contract))?;
    let (set, h) = spend(sdk, &k.seed, k.ua, at.chain_uid, at.token)?;
    let shelf = at.shelf(&k.seed, &set, k.ua)?;
    if let Some((name, entry)) = &k.outgoing {
        put(&shelf, &Name::Outgoing(name.clone()), entry).await?;
    }
    keep_paid(&h, &shelf, &k.label, k.paid.clone()).await
}

/// The prepared operation over the facade's answer, offline.
fn finish(b: Built<'_>) -> Result<Arc<Prepared>, SdkError> {
    let hidden = b.door.is_some();
    let (name, taken): (_, &[&str]) = match hidden {
        true => (
            "ZetherPoolDepositHidden",
            &["transferProof", "sigma", "depositProof", "delivery"],
        ),
        false => ("ZetherPoolDepositPublic", &["delivery"]),
    };
    let v = |p: &str| b.out.pointer(p).cloned().ok_or(SdkError::Internal);
    let fields = v("/fields")?;
    let mut extra = serde_json::Map::new();
    for k in taken {
        let x = fields.get(*k).cloned().ok_or(SdkError::Internal)?;
        extra.insert((*k).into(), x);
    }
    let message = v("/typed/message")?;
    let counter = match (
        b.counter,
        message.pointer("/statement/transfer/sendCounter"),
    ) {
        (Some(n), _) => n,
        (None, Some(n)) => u64::try_from(dec(n)?).map_err(|_| SdkError::Internal)?,
        (None, None) => return Err(SdkError::Internal),
    };
    let (label, leaf) = (
        text(&b.out, "label")?.to_owned(),
        text(&b.out, "leaf")?.to_owned(),
    );
    let keep = match &b.request {
        Some(request) => {
            let salt = match hidden {
                true => "/statement/transfer/salt",
                false => "/salt",
            };
            let salt = message.pointer(salt).cloned().ok_or(SdkError::Internal)?;
            let outgoing = match b.out.get("outgoing").filter(|o| !o.is_null()) {
                Some(o) => Some((
                    text(o, "leaf")?.trim_start_matches("0x").to_owned(),
                    text(o, "entry")?.to_owned(),
                )),
                None => None,
            };
            Some(Keep {
                seed: b.seed.to_owned(),
                ua: b.h.ua(),
                label: label.clone(),
                outgoing,
                paid: Paid {
                    request: request.clone(),
                    kem_pk_hash: text(request, "kemPkHash")?.to_owned(),
                    from: json!({"deposit": {"v": b.value, "source": if hidden { 1 } else { 2 },
                        "nonce": counter, "salt": salt}}),
                    creator_memo: match b.terms.creator {
                        true => Some(text(&v("/fields/delivery")?, "creatorMemo")?.to_owned()),
                        false => None,
                    },
                },
            })
        }
        None => None,
    };
    let mut review = b.review;
    review.push(field("label", &label, &label, Source::Derived));
    let signature = match hidden {
        true => v("/signature")?,
        false => v("/signature/ua")?,
    };
    let d = Draft {
        chain: b.at.chain.to_owned(),
        name,
        kind: "zether",
        contract: b.at.token,
        message,
        extra: Value::Object(extra),
        signer: b.signer,
        expect: None,
        review,
        touched: vec![],
        opaque: false,
        ids: false,
        relay_call: None,
        owner: None,
        key_index: alloy::primitives::U256::ZERO,
        target: None,
    };
    let paid = b.door.as_ref().map(|d| (hex(&d.relayer), d.fee));
    let reads = match b.door {
        Some(d) => b.reads.with_door(d),
        None => b.reads,
    };
    let p = Op::build(b.at.sdk, d, Some((signature, b.kind)), reads, None)?;
    // the facade's digest and scaas-ua's are one
    if p.id() != text(&b.out, "digest")? {
        return Err(SdkError::Internal);
    }
    let delivery = b.request.is_some() || b.dummy;
    let entry = match hidden {
        true => PoolEntry::DepositHidden { delivery },
        false => PoolEntry::DepositPublic { delivery },
    };
    let variants = entry.variants(&b.terms.facts())?;
    let row = PoolRow {
        paid,
        ends: Ends::Deposit {
            ua: hex(&b.h.ua()),
            label,
            leaf,
            hidden,
            counter,
        },
        from: b.from,
        until: b.until,
        attempt: None,
    };
    let kept = p.t.gas_variants.set(variants).is_ok()
        && p.t.pool.set(row).is_ok()
        && keep.is_none_or(|k| p.t.keep.set(k).is_ok());
    kept.then_some(p).ok_or(SdkError::Internal)
}

/// The amount as the pool holds one.
pub(super) fn units(s: &str) -> Result<u64, SdkError> {
    u64::try_from(dec(&json!(s))?).map_err(|_| SdkError::Argument)
}

async fn deposit_public(
    sdk: &Arc<Sdk>,
    r: ZetherAnonDepositPublic,
) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = units(&r.denomination)?;
    let by = Depositor::of(&at, &r.key).await?;
    if by.kind == ZETHER_KIND {
        return Err(SdkError::Argument);
    }
    let (ua, kind) = (by.ua, by.kind);
    let (_, h) = spend(sdk, &r.seed, ua, at.chain_uid, at.token)?;
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), r.dummy)
        .await?;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    let last = terms(sdk, &r.chain, at.token, &ua, final_block(&chain_profile)).await?;
    // the next nonce as the head has it: a deposit of a moment ago took one
    let t = terms(sdk, &r.chain, at.token, &ua, BlockChoice::Latest).await?;
    let reads = Op::reads(sdk, &r.chain, "zether", &r.key, None).await?;
    let body = json!({
        "args": {"domain": at.domain(), "denomination": v, "payee": request, "nonce": t.pool_nonce,
            "validUntilBlock": r.valid_until_block, "creator": t.creator, "dummy": r.dummy},
        "shown": {"amount": v, "fee": 0, "auditor": false, "payee": r.confirmed, "groupTerms": false},
        "by": by.by,
    });
    let body = json_bytes(&strip(body))?;
    let out = by.sign(sdk, |k| Ok(h.door("poolDepositPublic", &body, k)?))?;
    let review = shown(&t, r.confirmed.as_ref(), false, r.dummy);
    finish(Built {
        at: &at,
        h: &h,
        seed: &r.seed,
        out: serde_json::from_str(&out).map_err(|_| SdkError::Internal)?,
        terms: t,
        from: (last.deposit_count, last.spend_count),
        counter: Some(t.pool_nonce),
        value: v,
        request,
        signer: r.key.clone(),
        kind,
        dummy: r.dummy,
        until: r.valid_until_block,
        review,
        reads,
        door: None,
    })
}

/// `v` without its null members: the facade takes an absent field, never a null one.
pub(super) fn strip(v: Value) -> Value {
    match v {
        Value::Object(o) => o
            .into_iter()
            .filter(|(_, x)| !x.is_null())
            .map(|(k, x)| (k, strip(x)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        v => v,
    }
}

async fn deposit_hidden(
    sdk: &Arc<Sdk>,
    r: ZetherAnonDepositHidden,
) -> Result<Arc<Prepared>, SdkError> {
    let at = At::of(sdk, &r.chain, &r.token)?;
    let v = units(&r.amount)?;
    super::pool_srs::ready()?;
    let (_, key) = super::handle(sdk, &r.seed, r.account)?;
    let (y, ua) = (key.y(), key.ua());
    let (_, h) = spend(sdk, &r.seed, ua, at.chain_uid, at.token)?;
    // --- every read first (CLI-SDK-0010, BCF-0003): the same ones whatever the balance and whatever the proof answers ---
    let request = at
        .paying(r.payee.as_ref(), r.confirmed.as_ref(), r.dummy)
        .await?;
    let (chain_profile, _, _) = evm(sdk, &r.chain)?;
    // OPL-0005: a debit of the account, held as one and before its words
    let held = super::hold::debit(sdk, &r.chain, (&at.token, "zether"), &ua, None).await?;
    let t = terms(sdk, &r.chain, at.token, &ua, final_block(&chain_profile)).await?;
    let words = read::zether(sdk, &r.chain, &r.token, Some(&y), ua, &[]).await?;
    let door = confirmed_door(&at, &r.relayer, t.confidential_fee).await?;
    let signer = KeyRef::Ua {
        seed: r.seed.clone(),
        kind: ZETHER_KIND,
        account: r.account,
        index: 0,
    };
    let reads = Op::reads(sdk, &r.chain, "zether", &signer, None)
        .await?
        .held_by(held.over(words.block))
        .with_quote(sdk, &r.chain, &signer, at.token)
        .await?;
    // --- and nothing asked from here ---
    // CLI-SDK-0042: an entry no block takes is refused before the decryption and the proof
    let delivery = request.is_some() || r.dummy;
    let variants = PoolEntry::DepositHidden { delivery }.variants(&t.facts())?;
    let op = ("ZetherPoolDepositHidden", "zether");
    reads.fits(sdk, &r.chain, op, &signer, &Value::Null, &variants)?;
    let audited = auditor_on(words.auditor_mode, words.y_aud.as_deref(), r.auditor)?;
    let account = words.words;
    let (pool, sink) = (
        hex(&at.token),
        zether_prover::pool::h_pool_bytes(&at.chain_uid, &at.token),
    );
    let body = json!({
        "args": {"domain": at.domain(), "amount": v, "payee": request, "compact": t.compact, "hPool": hex(&sink),
            "auditor": audited.then(|| words.y_aud.as_deref().map(hex)).flatten(), "fee": door.fee,
            "beneficiary": hex(&door.relayer), "validUntilBlock": r.valid_until_block, "creator": t.creator,
            "dummy": r.dummy, "account": account},
        "shown": {"amount": v, "fee": door.fee, "auditor": audited, "payee": r.confirmed, "groupTerms": false},
    });
    let mut review = shown(&t, r.confirmed.as_ref(), true, r.dummy);
    let line = |n: &str, v: &str, s| field(n, v, v, s);
    review.extend([
        line("request.amount", &r.amount, Source::Request),
        line("pool", &pool, Source::Derived),
        line("fee", &door.fee.to_string(), Source::Derived),
        line(
            "auditor",
            if audited { "include" } else { "omit" },
            Source::Derived,
        ),
    ]);
    // the proof off the runtime's own threads
    let (h, out) = {
        let mut body = strip(body);
        let bits = (r.table_bits, r.bound_bits);
        sdk.heavy(move || {
            let account = body.pointer_mut("/args/account");
            with_balance(&key, account.ok_or(SdkError::Internal)?, bits)?;
            let body = json_bytes(&body)?;
            let handles = PoolHandles {
                zether: Some(&key),
                ..PoolHandles::default()
            };
            let out = h.door("poolDepositHidden", &body, &handles);
            Ok((h, out))
        })
        .await?
    };
    finish(Built {
        at: &at,
        h: &h,
        seed: &r.seed,
        out: serde_json::from_str(&out?).map_err(|_| SdkError::Internal)?,
        terms: t,
        from: (t.deposit_count, t.spend_count),
        counter: None,
        value: v,
        request,
        signer,
        kind: ZETHER_KIND,
        dummy: r.dummy,
        until: r.valid_until_block,
        review,
        reads,
        door: Some(door),
    })
}

/// Puts beside the account's `words` the balance they hold, searched for with the caller's bits, in the holder's own
/// sealed box: the debit takes no bits (zether-prover `state::debit`) and checks the box against the words.
fn with_balance(
    key: &ZetherKey,
    words: &mut Value,
    (table, bound): (Option<u32>, Option<u32>),
) -> Result<(), SdkError> {
    if table.is_none() && bound.is_none() {
        return Ok(());
    }
    let mut ask = words.clone();
    for (k, b) in [("tableBits", table), ("boundBits", bound)] {
        if let Some(b) = b {
            super::set(&mut ask, k, json!(b))?;
        }
    }
    let out = zeroize::Zeroizing::new(key.call("balance", &json_bytes(&ask)?)?);
    let out: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
    let of = |k: &str| words.get(k).and_then(Value::as_str);
    let name = of("ua").zip(of("token")).ok_or(SdkError::Internal)?;
    let entry = json!({"balance": super::at(&out, &["amount"])?, "accSeq": super::at(&out, &["state", "accSeq"])?});
    let mut all = serde_json::Map::new();
    all.insert(format!("{}:{}", name.0, name.1), entry);
    let sealed = key.seal_balance_cache(&json_bytes(&all)?)?;
    let sealed = serde_json::from_str(&sealed).map_err(|_| SdkError::Internal)?;
    super::set(words, "cacheBox", sealed)
}

/// The gateway the person confirmed, as it announces itself now: its payee and its fee are the ones the proof gets, field by
/// field (`#door-fee-and-relayer`), else `Argument`, nothing proved.
async fn confirmed_door(at: &At<'_>, c: &ZetherAnonRelayer, fee: u64) -> Result<Door, SdkError> {
    let e = Priced::DepositHidden {
        confidential_fee: fee,
    };
    confirmed(relayers(at.sdk, at.chain, &at.token, e).await?, c)
}

/// The gateway `c` names of those that announce the entry now, `all`. `SubmitPathNone`: it is not among them; `Argument`:
/// its payee or its fee is another.
pub(super) fn confirmed(all: Vec<Door>, c: &ZetherAnonRelayer) -> Result<Door, SdkError> {
    let d = all.into_iter().find(|d| d.gateway == c.gateway);
    let d = d.ok_or(SdkError::SubmitPathNone)?;
    if hex(&d.relayer) != c.relayer.to_ascii_lowercase() || d.fee != units(&c.fee)? {
        return Err(SdkError::Argument);
    }
    Ok(d)
}

impl super::Confidential {
    /// The terms of `payee` for `token` on `chain`, for the person to confirm (ZAP-0075). An off-chain request asks no
    /// node. `AnonRequestForeign`, `KemHashMismatch`, `AnonRequestNone`, `AnonRequestUnverified`.
    pub async fn zether_anon_payee_terms(
        &self,
        chain: String,
        token: String,
        payee: ZetherAnonPayee,
    ) -> Result<ZetherAnonPayeeTerms, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &chain, &token)?;
                at.terms_of(&at.request(&payee).await?)
            })
            .await
    }

    /// The gateways a hidden deposit into `token`'s pool may go through, each with its payee and what it is paid there: the
    /// token's `confidentialFee`, nothing to a zero payee (CTR-ZTH-0005). `SubmitPathNone`: none.
    pub async fn zether_anon_relayers(
        &self,
        chain: String,
        token: String,
    ) -> Result<Vec<ZetherAnonRelayer>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let at = At::of(&sdk, &chain, &token)?;
                let (chain_profile, _, _) = evm(&sdk, &chain)?;
                let last = final_block(&chain_profile);
                let t = terms(&sdk, &chain, at.token, &[0; 32], last).await?;
                let e = Priced::DepositHidden {
                    confidential_fee: t.confidential_fee,
                };
                let all = relayers(&sdk, &chain, &at.token, e).await?;
                Ok(all
                    .into_iter()
                    .map(|d| ZetherAnonRelayer {
                        gateway: d.gateway,
                        relayer: hex(&d.relayer),
                        fee: d.fee.to_string(),
                    })
                    .collect())
            })
            .await
    }

    /// Prepares a public deposit (ZAP-0077): the review names what it reveals, the payee and the label; signed here, in
    /// memory, and released by `submit`. The deposit is found with its leaf index by the next `zether_anon_scan` after it
    /// landed. The payee's refusals ([`Self::zether_anon_payee_terms`]); `Argument`: other terms than the confirmed ones, a
    /// dummy record beside a payee, a signer this layer signs no deposit with.
    pub async fn zether_anon_deposit_public(
        &self,
        req: ZetherAnonDepositPublic,
    ) -> Result<Arc<Prepared>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { deposit_public(&sdk, req).await })
            .await
    }

    /// Prepares a hidden deposit (ZAP-0077): proved and signed here once every read is made; the reference string must be
    /// loaded (`PoolTranscript`). `Argument`: other terms than the confirmed ones, a gateway whose payee or fee is not the
    /// confirmed one, an auditor choice the token's mode refuses, a balance below the amount and the fee.
    pub async fn zether_anon_deposit_hidden(
        &self,
        req: ZetherAnonDepositHidden,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { deposit_hidden(&sdk, req).await })
            .await
    }
}

#[cfg(test)]
#[path = "pool_deposit_tests.rs"]
pub(crate) mod tests;
