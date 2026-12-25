// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The build read of a taxed Zether payment (ZTX-0005, PTX-0043): the seller's tax account, the auditor, the terms, every key
//! the payment encrypts to and what its credits will write, one answer of one block under the rule for a read that feeds a
//! decryption. `scaas-ua` checks each key against its UA and each payment KEM record's signature, and builds nothing from an
//! answer that lacks an item ([`ZetherBuildRead`]).
//!
//! It is made once for a payment and kept with it ([`Record`], in `sdk.state` beside the payment's operations): every later
//! build encrypts to the record and asks a node nothing about the seller. The one refresh rule is [`refresh`]'s: a refusal that
//! shows a value of the record changed, a lost record, or a fee payee it does not hold, for which that account's key alone is
//! read. Whatever a new read changes waits for the person, who sees it in the payment's review. UNAUDITED.
use super::read::{
    auditor_key, auditor_list, field, ns, point_words, registered, Asked, Auditors, ListSlots,
};
use super::words::{
    add, be, class_kind, code_within, held_at, map_slot, rec_slot, word, CLASS_TOKEN, CODE_MAX, W,
};
use super::zether::{auditor_on, named, ZetherAuditorChoice, ZetherAuditorOf};
use super::ZETHER_KIND;
use crate::line::{view_at, At};
use crate::op::{addr20, evm, hex, state, unhex};
use crate::tax::terms::{
    classes, confFeeFloorsCall, confMinAmtCall, shieldScaleCall, taxAccountOfCall,
};
use crate::tax::TaxClassView;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::{Policy, Purpose};
use scaas_ua::facade::tax_read::{KemLatest, PaymentKemRead, PaymentKemRecord, Served, TermsRead};
use scaas_ua::facade::zether_tax::{AuditorKey, ZetherAuditorRead, ZetherBuildRead};
use scaas_ua::tax::{TaxClass, TaxRefusal};
use scaas_ua::ua_portable::UASig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod abi {
    alloy::sol! {
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
        function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
        function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
    }
}
use abi::*;

/// The payment KEM family of the Zether routes (`zether-pool`).
const FAMILY: u8 = 1;
/// The most accounts one read may ask about beside the payment's own.
const ALSO_MAX: usize = 32;
/// The kinds with confidential tax classes: `REGULATED_ZETHER`, `REGULATED_ZETHER_WRAPPED`.
pub(super) const TAX_KINDS: [u16; 2] = [10, 11];

/// What a build read asks.
#[derive(Clone, Debug)]
pub(crate) struct Ask {
    /// the sender; `None` for a payment from a note, which names no account
    pub from: Option<W>,
    pub payee: W,
    /// the hidden-fee UA of the relayer this build goes through and of every other one the wallet may turn to
    pub fee_payees: Vec<W>,
    /// an envelope to the payee, one to the tax account
    pub envelopes: [bool; 2],
    pub auditor_of: ZetherAuditorOf,
    /// accounts asked about in the same read that are no party: nothing of them is kept
    pub also: Vec<W>,
}

/// Which slots a credit to an account finds written: the account's counters, and each point of its `pending`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Occupied {
    pub counters: bool,
    pub points: u8,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartyKept {
    ua: W,
    /// `Y`, `0x` hex; empty where the registry holds no Zether key under the UA
    key: String,
    /// `None`: an account added at a retry, whose credit is priced at the dearest row (ZTX-0030)
    occupied: Option<Occupied>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KemKept {
    ua: W,
    /// `None`: none published
    version: Option<u64>,
    kem_pk: String,
    /// the stored signature of the record
    sig: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
enum ServedBy {
    NamedOrDefault,
    Agreed { asked: u32, agreed: u32 },
}

/// One build read as it is kept: public data only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kept {
    pub chain: String,
    pub token: [u8; 20],
    chain_id: u64,
    chain_uid: W,
    registry: [u8; 20],
    served: ServedBy,
    pub block: u64,
    from: Option<W>,
    pub payee: W,
    pub tax_account: W,
    pub auditor_mode: u8,
    /// a note's payment alone, whose proof holds them (ZAP-0040, ZAP-0065): the shared auditor key's epoch, and whether each
    /// spend carries the auditor link; 0 and false of a balance's
    #[serde(default)]
    pub auditor_epoch: u64,
    #[serde(default)]
    pub auditor_link: bool,
    auditors: Auditors,
    /// the auditor asked about by its UA, on the list or not
    listed: Option<W>,
    pub classes: Vec<TaxClassView>,
    pub min_amt: u64,
    pub fee_rate_lo: u32,
    pub fee_floor: u64,
    /// decimal
    pub shield_scale: String,
    fee_payees: Vec<W>,
    parties: Vec<PartyKept>,
    kems: Vec<KemKept>,
}

/// What one endpoint answered, unchecked (compared whole under agreement).
#[derive(Clone, Debug, PartialEq)]
enum Raw {
    /// not a token of the factory's of a kind with tax classes
    Other,
    Answer(Box<Kept>, RawAuditors),
}

type RawAuditors = (Vec<W>, super::read::RawList);

fn kem_pk(k: &KemKey) -> Vec<u8> {
    [&[k.scheme][..], &k.mlkemEk, k.x25519.as_slice()].concat()
}

/// `ua`'s Zether key where its record is held; empty where there is none.
async fn key_of(pool: &EvmPool, at: &At, reg: Address, ua: &W) -> Result<String, ReadError> {
    let (held, _) = held_at(pool, at, reg, ua).await?;
    // the registry's records are its slot 0, keyed by the UA
    let rec = word(pool, at, held, &map_slot(ua, &be(0))).await?;
    let ptr = Address::from_slice(rec.get(5..25).unwrap_or_default());
    if ptr.is_zero() {
        return Ok(String::new());
    }
    let code = code_within(pool, at, ptr, CODE_MAX).await?;
    Ok(registered(ua, &rec, &code).map_or(String::new(), |y| hex(&y)))
}

/// What a credit to `ua` finds: the length words of `pending`'s two points, the counters word.
async fn occupied(pool: &EvmPool, at: &At, token: Address, ua: &W) -> Result<Occupied, ReadError> {
    let base = map_slot(ua, &add(&zether_prover::state::ROOT, ACCT));
    let mut points = 0;
    for i in [PEND_C, PEND_C + 1] {
        points += u8::from(word(pool, at, token, &add(&base, i)).await? != [0; 32]);
    }
    Ok(Occupied {
        counters: word(pool, at, token, &add(&base, COUNTERS)).await? != [0; 32],
        points,
    })
}

/// `acct` in `scaas.zether`, and `pendC` (`pendD` after it) and the counters in an account (`zether_prover::state::LAYOUT`).
const ACCT: u64 = 8;
const PEND_C: u64 = 2;
const COUNTERS: u64 = 4;

/// `ua`'s payment KEM record published last: the token's own view of it.
async fn payment_kem(pool: &EvmPool, at: &At, reg: Address, ua: W) -> Result<KemKept, ReadError> {
    let (id, family) = (B256::from(ua), FAMILY);
    let count = view_at(pool, at, reg, paymentKemCountCall { ua: id, family }).await?;
    if count.is_zero() {
        return Ok(KemKept {
            ua,
            version: None,
            kem_pk: String::new(),
            sig: String::new(),
        });
    }
    let version = view_at(pool, at, reg, paymentKemLatestCall { ua: id, family }).await?;
    let c = paymentKemAtCall {
        ua: id,
        family,
        version,
    };
    let k = view_at(pool, at, reg, c).await?;
    Ok(KemKept {
        ua,
        version: Some(version),
        kem_pk: hex(&kem_pk(&k.kem)),
        sig: hex(&k.sig),
    })
}

/// The epoch of `token`'s shared auditor key, and whether its pool's spends carry the auditor link.
#[cfg(feature = "zether-anon")]
async fn pool_auditor(
    pool: &EvmPool,
    at: &At,
    token: Address,
    modes: &W,
) -> Result<(u64, bool), ReadError> {
    let layout = |_: SdkError| crate::line::malformed(at, "the token's layout");
    let epoch = field(modes, "auditorEpoch").map_err(layout)?;
    let config = super::pool_read::ns("auditorLink").map_err(layout)?;
    let config = word(pool, at, token, &config).await?;
    let link = super::pool_read::field(&config, "auditorLink").map_err(layout)?;
    Ok((epoch, link != 0))
}

/// The whole read at `at`'s block, by `at`'s endpoint.
async fn fetch(
    pool: &EvmPool,
    at: At,
    (chain, chain_id): (&str, u64),
    factory: Address,
    token: Address,
    ask: &Ask,
) -> Result<Raw, ReadError> {
    let at = &at;
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let (class, kind) = class_kind(&rec);
    let env = scaas_ua::factory::clone_env(&code)
        .map(|(_, e)| (e.chain_uid, e.registry))
        .filter(|_| class == CLASS_TOKEN && TAX_KINDS.contains(&kind));
    let Some((chain_uid, registry)) = env else {
        return Ok(Raw::Other);
    };
    let reg = Address::from(registry);
    let slots = ListSlots::new().map_err(|_| crate::line::malformed(at, "the token's layout"))?;
    let modes = word(pool, at, token, &zether_prover::state::ROOT).await?;
    let shared = ns("auditorKey").map_err(|_| crate::line::malformed(at, "the token's layout"))?;
    let shared = point_words(pool, at, token, &shared).await?;
    let asked = Asked {
        parties: ask.from.into_iter().chain([ask.payee]).collect(),
        listed: match &ask.auditor_of {
            // one that is no id was refused before anything was asked
            ZetherAuditorOf::Listed { ua } => unhex(ua).ok().and_then(|u| u.try_into().ok()),
            _ => None,
        },
    };
    let list = auditor_list(pool, at, token, &modes, &slots, &asked).await?;
    let classes = classes(pool, at, token).await?;
    let min = view_at(pool, at, token, confMinAmtCall {}).await?;
    let floors = view_at(pool, at, token, confFeeFloorsCall {}).await?;
    let seller = B256::from(ask.payee);
    let tax_account = view_at(pool, at, token, taxAccountOfCall { seller })
        .await?
        .0;
    let scale = view_at(pool, at, token, shieldScaleCall {}).await?;

    let of_payment: BTreeSet<W> = [ask.payee, tax_account]
        .into_iter()
        .chain(ask.fee_payees.iter().copied())
        .filter(|u| *u != [0; 32])
        .collect();
    let mut parties = vec![];
    for ua in of_payment.iter().chain(&ask.also) {
        let p = PartyKept {
            ua: *ua,
            key: key_of(pool, at, reg, ua).await?,
            occupied: Some(occupied(pool, at, token, ua).await?),
        };
        // an account that is no party leaves the read with the answer that carried it
        if of_payment.contains(ua) {
            parties.push(p);
        } else if p.key.is_empty() {
            return Err(crate::line::malformed(
                at,
                "a batch without one of its accounts",
            ));
        }
    }
    let mut kems: Vec<KemKept> = vec![];
    for (ua, on) in [ask.payee, tax_account].into_iter().zip(ask.envelopes) {
        if on && ua != [0; 32] && !kems.iter().any(|k| k.ua == ua) {
            kems.push(payment_kem(pool, at, reg, ua).await?);
        }
    }
    #[cfg(feature = "zether-anon")]
    let (epoch, link) = match ask.from {
        Some(_) => (0, false),
        None => pool_auditor(pool, at, token, &modes).await?,
    };
    #[cfg(not(feature = "zether-anon"))]
    let (epoch, link) = (0, false);
    let mode = field(&modes, "auditorMode");
    let mode = mode.ok().and_then(|m| u8::try_from(m).ok());
    let kept = Kept {
        chain: chain.into(),
        token: token.into_array(),
        chain_id,
        chain_uid,
        registry,
        // written by the caller, who knows how the pool answered
        served: ServedBy::NamedOrDefault,
        block: at.number,
        from: ask.from,
        payee: ask.payee,
        tax_account,
        auditor_mode: mode.ok_or_else(|| crate::line::malformed(at, "a mode of the token"))?,
        auditor_epoch: epoch,
        auditor_link: link,
        // from the raw words, once the pool's rule was met
        auditors: Auditors::default(),
        listed: asked.listed,
        classes: classes.iter().map(TaxClassView::from).collect(),
        min_amt: min.minAmt,
        fee_rate_lo: floors.feeRateLo,
        fee_floor: floors.feeFloor,
        shield_scale: scale.to_string(),
        fee_payees: ask.fee_payees.clone(),
        parties,
        kems,
    };
    Ok(Raw::Answer(Box::new(kept), (shared, list)))
}

/// `f`'s answer of one block behind the head under the serving rule, and how it was served: a node the user or the wallet
/// named, alone, or the agreement of a strict majority of at least three. `Tax(ReadUnverified)`: no node the rule admits gave
/// the whole of it; nothing is taken from a second node to complete it.
async fn serve<T, F, Fut>(pool: &EvmPool, f: F) -> Result<(T, ServedBy), SdkError>
where
    T: Clone + PartialEq,
    F: Fn(At) -> Fut,
    Fut: std::future::Future<Output = Result<T, ReadError>>,
{
    let block = BlockChoice::Depth(1);
    let nodes = pool.list().endpoints().len();
    let count = |n: usize| u32::try_from(n).map_err(|_| SdkError::Internal);
    if nodes >= 3 && pool.pool().policy() == Policy::StrictMajority {
        let a = pool
            .read_at_block_agreed(block, Purpose::Plain, f)
            .await
            .map_err(|_| TaxRefusal::ReadUnverified)?;
        let agreed = count(a.members.len())?;
        let asked = count(nodes)?;
        return Ok((a.value, ServedBy::Agreed { asked, agreed }));
    }
    let a = pool
        .read_at_block(block, Purpose::FeedsDecryption, f)
        .await
        .map_err(|_| TaxRefusal::ReadUnverified)?;
    Ok((a.value, ServedBy::NamedOrDefault))
}

/// One build read of `token` on `chain`. `Tax(ReadUnverified)`: [`serve`].
pub(crate) async fn build_read(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ask: &Ask,
) -> Result<Kept, SdkError> {
    let (chain_profile, chain_id, pool) = evm(sdk, chain)?;
    if ask.payee == [0; 32] || ask.also.len() + ask.fee_payees.len() > ALSO_MAX {
        return Err(SdkError::Argument);
    }
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = Address::from(addr20(&token.to_ascii_lowercase())?);
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let p = &pool;
    let read = |at: At| fetch(p, at, (chain, chain_id), factory, token, ask);
    let (raw, served) = serve(p, read).await?;
    let Raw::Answer(mut kept, (shared, list)) = raw else {
        return Err(SdkError::TokenUncatalogued);
    };
    if kept.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    kept.served = served;
    let y = auditor_key(&shared)?;
    kept.auditors = Auditors::new(y.as_deref(), list)?;
    Ok(*kept)
}

fn bytes(s: &str) -> Result<Vec<u8>, SdkError> {
    if s.is_empty() {
        return Ok(vec![]);
    }
    unhex(s)
}

/// The auditor of a payment: who, how it was chosen, and whether its copies go along.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chosen {
    pub ua: W,
    y: Vec<u8>,
    pub how: &'static str,
    pub audited: bool,
}

impl Kept {
    /// The auditor this payment names (ABS-0002, ABS-0015: the recipient's side is the payee's alone); `None` on a token
    /// without one. [`named`]'s refusals.
    pub(crate) fn auditor(
        &self,
        of: &ZetherAuditorOf,
        check: u8,
        choice: Option<ZetherAuditorChoice>,
    ) -> Result<Option<Chosen>, SdkError> {
        if self.auditor_mode == 0 {
            return match check == 0 && choice.is_none() && *of == ZetherAuditorOf::Sender {
                true => Ok(None),
                false => Err(SdkError::Argument),
            };
        }
        let audited = auditor_on(self.auditor_mode, self.auditors.key(), choice)?;
        // without the copies a payment names none and checks nothing
        if !audited && (check != 0 || *of != ZetherAuditorOf::Sender) {
            return Err(SdkError::Argument);
        }
        // a note's payment has no sender to resolve
        let from = match (self.from, of, check) {
            (Some(f), ..) => f,
            (None, ZetherAuditorOf::Sender, _) | (None, _, 1) => return Err(SdkError::Argument),
            (None, ..) => [0; 32],
        };
        let to = [self.payee];
        let (a, how) = named(&self.auditors, of, check, &from, &to, &to)?;
        Ok(Some(Chosen {
            ua: a.ua,
            y: a.y.clone(),
            how,
            audited,
        }))
    }

    /// The auditor of a payment from a note: the token's shared one, which a spend's proof is made under, never one of a list,
    /// since the chain shows no sender to resolve. `None` on a token without one. `Argument`: a choice the mode refuses.
    #[cfg(feature = "zether-anon")]
    pub(crate) fn shared_auditor(
        &self,
        choice: Option<ZetherAuditorChoice>,
    ) -> Result<Option<Chosen>, SdkError> {
        let audited = auditor_on(self.auditor_mode, self.auditors.key(), choice)?;
        let shared = self.auditors.shared().filter(|_| self.auditor_mode != 0);
        Ok(shared.map(|a| Chosen {
            ua: a.ua,
            y: a.y.clone(),
            how: "the token's",
            audited,
        }))
    }

    /// Whether the registry holds a Zether key under `ua`, as the record has it.
    #[cfg(feature = "zether-anon")]
    pub(crate) fn has_key(&self, ua: &W) -> bool {
        let of = |p: &PartyKept| p.ua == *ua && !p.key.is_empty();
        self.parties.iter().any(of)
    }

    /// `f` over the read as `scaas-ua`'s builder takes it, `auditor` the one chosen of it.
    pub(crate) fn with<R>(
        &self,
        auditor: Option<&Chosen>,
        f: impl FnOnce(&ZetherBuildRead) -> R,
    ) -> Result<R, SdkError> {
        let mut keys = vec![];
        for p in self.parties.iter().filter(|p| !p.key.is_empty()) {
            keys.push((p.ua, bytes(&p.key)?));
        }
        let mut signed = vec![];
        for k in &self.kems {
            let own = keys.iter().find(|x| x.0 == k.ua);
            let sig = UASig {
                signature: bytes(&k.sig)?,
                ..UASig::default()
            };
            signed.push((bytes(&k.kem_pk)?, sig, own.map_or(&[][..], |x| &x.1)));
        }
        let payment_kem = self
            .kems
            .iter()
            .zip(&signed)
            .map(|(k, (kem_pk, sig, key_data))| PaymentKemRead {
                ua: k.ua,
                latest: Some(
                    k.version
                        .map_or(KemLatest::NonePublished, KemLatest::Version),
                ),
                record: k.version.map(|version| PaymentKemRecord {
                    version,
                    kem_pk,
                    sig,
                    kind: ZETHER_KIND,
                    key_data,
                    members: &|_| None,
                    at: &|_, _| None,
                    accepted: None,
                }),
            })
            .collect();
        let key = auditor.map(|a| AuditorKey { ua: a.ua, y: &a.y });
        let r = ZetherBuildRead {
            served: match self.served {
                ServedBy::NamedOrDefault => Served::NamedOrDefault,
                ServedBy::Agreed { asked, agreed } => Served::Agreed { asked, agreed },
            },
            chain_id: self.chain_id,
            chain_uid: self.chain_uid,
            registry: self.registry,
            token: self.token,
            tax_account: Some(self.tax_account),
            auditor: Some(match (key, self.auditor_mode) {
                (None, _) => ZetherAuditorRead::Off,
                (Some(k), 2) => ZetherAuditorRead::Optional(k),
                (Some(k), _) => ZetherAuditorRead::Required(k),
            }),
            terms: Some(TermsRead {
                classes: self.classes.iter().map(TaxClass::from).collect(),
                min_amt: self.min_amt,
                fee_rate_lo: self.fee_rate_lo,
                fee_floor: self.fee_floor,
            }),
            keys: keys.iter().map(|(ua, y)| (*ua, y.as_slice())).collect(),
            payment_kem,
        };
        Ok(f(&r))
    }

    /// The payment KEM version an envelope to `ua` is sealed to.
    pub(crate) fn kem_version(&self, ua: &W) -> Option<u64> {
        self.kems.iter().find(|k| k.ua == *ua)?.version
    }

    /// What the record holds of the credit to `ua`; `None`: it was added at a retry.
    pub(crate) fn occupied(&self, ua: &W) -> Option<Occupied> {
        self.parties.iter().find(|p| p.ua == *ua)?.occupied
    }

    /// Whether the read holds everything `ask` needs but its fee payees: a read of another shape is made whole again.
    fn covers(&self, ask: &Ask) -> bool {
        let kem = |ua: &W| self.kems.iter().any(|k| k.ua == *ua);
        let listed = match &ask.auditor_of {
            ZetherAuditorOf::Listed { ua } => self
                .listed
                .is_some_and(|w| ua.eq_ignore_ascii_case(&hex(&w))),
            _ => true,
        };
        listed
            && (!ask.envelopes[0] || kem(&self.payee))
            && (!ask.envelopes[1] || self.tax_account == [0; 32] || kem(&self.tax_account))
    }

    fn has_party(&self, ua: &W) -> bool {
        self.parties.iter().any(|p| p.ua == *ua)
    }

    /// The items that differ between `self` and the later read `o`, by name with both values; the block and what the credits
    /// find are none.
    pub(crate) fn changes(&self, o: &Kept) -> Vec<ZetherTaxChange> {
        let mut out = vec![];
        let mut one = |item: String, was: String, now: String| {
            if was != now {
                out.push(ZetherTaxChange { item, was, now });
            }
        };
        let json = |v: &[TaxClassView]| serde_json::to_string(v).unwrap_or_default();
        one("classes".into(), json(&self.classes), json(&o.classes));
        for (item, was, now) in [
            ("min_amt", self.min_amt, o.min_amt),
            ("fee_rate_lo", self.fee_rate_lo.into(), o.fee_rate_lo.into()),
            ("fee_floor", self.fee_floor, o.fee_floor),
            ("auditor_epoch", self.auditor_epoch, o.auditor_epoch),
            (
                "auditor_link",
                self.auditor_link.into(),
                o.auditor_link.into(),
            ),
            (
                "auditor_mode",
                self.auditor_mode.into(),
                o.auditor_mode.into(),
            ),
        ] {
            one(item.into(), was.to_string(), now.to_string());
        }
        for (item, was, now) in [
            ("tax_account", hex(&self.tax_account), hex(&o.tax_account)),
            ("auditor", self.auditors.shown(), o.auditors.shown()),
            (
                "shield_scale",
                self.shield_scale.clone(),
                o.shield_scale.clone(),
            ),
        ] {
            one(item.into(), was, now);
        }
        let of = |k: &Kept| k.parties.iter().map(|p| p.ua).collect::<BTreeSet<W>>();
        for ua in of(self).union(&of(o)) {
            let v = |k: &Kept| {
                let p = k.parties.iter().find(|p| p.ua == *ua);
                p.map_or("-".into(), |p| p.key.clone())
            };
            one(format!("key {}", hex(ua)), v(self), v(o));
        }
        let of = |k: &Kept| k.kems.iter().map(|p| p.ua).collect::<BTreeSet<W>>();
        for ua in of(self).union(&of(o)) {
            let v = |k: &Kept| {
                let p = k.kems.iter().find(|p| p.ua == *ua);
                p.map_or("-".into(), |p| match p.version {
                    None => "none".into(),
                    Some(n) => format!(
                        "version {n} {}",
                        hex(&scaas_ua::keccak256(p.kem_pk.as_bytes()))
                    ),
                })
            };
            one(format!("payment key {}", hex(ua)), v(self), v(o));
        }
        out
    }
}

/// One value of a payment's build read that is no longer what it was.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTaxChange {
    /// `classes`, `min_amt`, `fee_rate_lo`, `fee_floor`, `tax_account`, `auditor`, …, or `key <ua>`, `payment key <ua>`
    pub item: String,
    /// `-`: not held before
    pub was: String,
    pub now: String,
}

/// A payment proven from the record: which operation is this payment's, and what its proof was checked against.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Built {
    /// the statement's salt, or of a note's payment the leaf of its change: public once sent
    pub salt: String,
    /// `0x` hex; the proof is in the operation's row. Empty of a note's payment, whose proof was checked before it was kept
    pub statement: String,
    /// the note it spends, by its leaf's position
    #[serde(default)]
    pub note: Option<u64>,
}

/// What a note's payment keeps of the pool's deposits for its warning (ZPX §6.2), as the first build's scan had them: the data,
/// not the numbers made of it, since the public terms of a later build may move. No label and no position of a deposit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Deposits {
    /// how many deposit records and spend records were counted
    pub from: (u64, u64),
    /// how many admitted deposits were made in public at each value
    pub public: std::collections::BTreeMap<u64, u64>,
    /// how many admitted ones were made hidden
    pub hidden: u64,
    pub ragequits: u64,
}

/// Where a payment's record is kept: beside the operations, or, of a note's, sealed with the pool's other records.
#[derive(Clone, Copy)]
pub(crate) enum Place<'a> {
    State(&'a Sdk),
    #[cfg(feature = "zether-anon")]
    Pool(
        &'a super::pool_store::Shelf<'a>,
        &'a scaas_ua::wallet::ZetherPoolSpend,
    ),
}

/// ZAP-0074's record type of what a payer keeps of a payment.
#[cfg(feature = "zether-anon")]
const PAID_RECORD: u8 = 2;

#[cfg(feature = "zether-anon")]
fn record_name(payment: &str) -> super::pool_store::Name {
    let h = hex(&scaas_ua::keccak256(payment.as_bytes()));
    super::pool_store::Name::Record {
        kind: PAID_RECORD,
        key: format!("tax-{}", h.trim_start_matches("0x")),
    }
}

/// A payment's kept read with what waits for the person, and the operations built from it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub read: Kept,
    /// the read the person confirmed before `read` replaced it; `None`: nothing changed since
    pub was: Option<Box<Kept>>,
    /// the reference: the salt and `payNo` its commitment is of
    pub meta: Option<(W, W)>,
    pub built: Vec<Built>,
    /// how many of them a later whole read has answered for
    pub answered: usize,
    /// a refusal that a whole new read did not explain: the same values are not proven again
    pub stands: Option<String>,
    /// of a note's payment
    #[serde(default)]
    pub deposits: Option<Deposits>,
}

/// The key a payment's record is kept under: a PQZ payment of the same id is another payment.
fn key(payment: &str) -> String {
    format!("zether:{payment}")
}

impl Record {
    fn new(read: Kept) -> Self {
        Self {
            read,
            was: None,
            meta: None,
            built: vec![],
            answered: 0,
            stands: None,
            deposits: None,
        }
    }

    pub(crate) async fn load(at: Place<'_>, payment: &str) -> Result<Option<Record>, SdkError> {
        match at {
            Place::State(sdk) => {
                let v = state::kept_tax(sdk, &key(payment)).await?;
                // one that does not parse is a lost record: read again
                Ok(v.and_then(|v| serde_json::from_value(v).ok()))
            }
            #[cfg(feature = "zether-anon")]
            Place::Pool(shelf, h) => {
                let v = super::pool_store::get(shelf, &record_name(payment)).await?;
                Ok(v.and_then(|v| super::pool_notes::open(h, PAID_RECORD, &v).ok()))
            }
        }
    }

    pub(crate) async fn keep(&self, at: Place<'_>, payment: &str) -> Result<(), SdkError> {
        match at {
            Place::State(sdk) => {
                let v = serde_json::to_value(self).map_err(|_| SdkError::Internal)?;
                state::keep_tax(sdk, &key(payment), &v).await
            }
            #[cfg(feature = "zether-anon")]
            Place::Pool(shelf, h) => {
                let v = super::pool_notes::seal(h, PAID_RECORD, self)?;
                super::pool_store::put(shelf, &record_name(payment), &v).await
            }
        }
    }

    /// Adds `built`, about to be sent, to `payment`'s record as its build took it, and what changed before it is confirmed with
    /// it. `PreparedStale`: another build of the payment was sent since, maybe of another note: one of the two, never both.
    #[cfg(feature = "zether-anon")]
    pub(crate) async fn built_on(
        shelf: &super::pool_store::Shelf<'_>,
        h: &scaas_ua::wallet::ZetherPoolSpend,
        payment: &str,
        taken: &Record,
        built: &Built,
    ) -> Result<(), SdkError> {
        super::pool_store::replace(shelf, &record_name(payment), |was| {
            let now: Option<Record> = match was {
                Some(v) => Some(super::pool_notes::open(h, PAID_RECORD, v)?),
                None => None,
            };
            if now.as_ref().map(|r| &r.built) != Some(&taken.built) {
                return Err(SdkError::PreparedStale);
            }
            let mut r = taken.clone();
            r.was = None;
            r.built.push(built.clone());
            Ok((super::pool_notes::seal(h, PAID_RECORD, &r)?, ()))
        })
        .await
    }

    /// The kept record of `payment` for a build that asks a node nothing. `TaxReadUnconfirmed`: none, or the refresh rule asks
    /// for a read first ([`refresh`]); its other refusals.
    pub(crate) async fn held(
        place: Place<'_>,
        payment: &str,
        (chain, token): (&str, &str),
        ask: &Ask,
        rows: &[state::Row],
    ) -> Result<Record, SdkError> {
        let r = Record::load(place, payment).await?;
        let r = r.ok_or(SdkError::TaxReadUnconfirmed)?;
        r.is_of(chain, token, ask)?;
        let known = ask.fee_payees.iter().all(|u| r.read.has_party(u));
        if r.refused(rows).is_some() || !r.read.covers(ask) || !known {
            return Err(SdkError::TaxReadUnconfirmed);
        }
        Ok(r)
    }

    /// `Argument`: the id is another payment's; `TaxRefusalStands`.
    fn is_of(&self, chain: &str, token: &str, ask: &Ask) -> Result<(), SdkError> {
        let t = addr20(&token.to_ascii_lowercase())?;
        let k = &self.read;
        if (k.chain.as_str(), k.token, k.payee, k.from) != (chain, t, ask.payee, ask.from) {
            return Err(SdkError::Argument);
        }
        match self.stands {
            Some(_) => Err(SdkError::TaxRefusalStands),
            None => Ok(()),
        }
    }

    /// What a new read replaced since the person last confirmed this payment.
    pub(crate) fn changes(&self) -> Vec<ZetherTaxChange> {
        let was = self.was.as_ref();
        was.map_or(vec![], |w| w.changes(&self.read))
    }

    /// The rows of this payment among `rows`, in the order they were built.
    pub(crate) fn rows<'a>(&self, rows: &'a [state::Row]) -> Vec<(usize, &'a state::Row)> {
        let salt = |r: &state::Row| {
            let m = &r.message;
            let of = m.pointer("/args/salt").or(m.pointer("/p/changeLeaf"));
            Some(of?.as_str()?.to_owned())
        };
        let of = |b: &Built| rows.iter().find(|r| salt(r).as_ref() == Some(&b.salt));
        self.built
            .iter()
            .enumerate()
            .filter_map(|(i, b)| Some((i, of(b)?)))
            .collect()
    }

    /// Notes `why`, a relayer's word, as the refusal of this payment's last operation, which is still its own to end.
    pub(crate) async fn report(
        &self,
        sdk: &Sdk,
        rows: &[state::Row],
        why: &str,
    ) -> Result<(), SdkError> {
        let Some((_, last)) = self.rows(rows).pop().filter(|(_, r)| !r.terminal()) else {
            return Ok(());
        };
        let mut row = last.clone();
        row.refusal = Some(why.chars().take(state::REFUSAL_MAX).collect());
        state::put(sdk, &row).await
    }

    /// The first refusal no whole read has answered for, of a row that names a changed value of the record; `Some(None)`: a
    /// transaction that reverted without a reason here.
    pub(crate) fn refused(&self, rows: &[state::Row]) -> Option<Option<String>> {
        self.rows(rows)
            .into_iter()
            .filter(|(i, _)| *i >= self.answered)
            .find_map(|(i, r)| {
                let b = self.built.get(i)?;
                match r.refusal.as_deref() {
                    Some(why) if changed(why, r, b) => Some(Some(why.to_owned())),
                    _ if r.state == "reverted" => Some(None),
                    _ => None,
                }
            })
    }
}

/// The token's refusals that name a value of the build read as no longer the token's, and the node's of a payment that fitted
/// by the record.
const CHANGED: [&str; 10] = [
    "TaxAccountMismatch(bytes32,bytes32)",
    "TaxTermsMismatch()",
    "FeeFloorMismatch()",
    "ConfTaxClassRetired(uint8)",
    "ConfTaxClassUnknown(uint8)",
    "PayEnvelopeNoKey(bytes32,uint64)",
    "AccountNotRegistered(bytes32)",
    "AuditorKeyAsParty()",
    "AuditorNotListed(bytes32)",
    "AuditorNotAssigned(bytes32,bytes32)",
];
const LIMIT: &str = "TX_EXCEEDS_CHAIN_LIMIT";
const REJECTED: &str = "ProofRejected()";
/// The pool verifier's of a payment's own proof, whose auditor key is the chain's (ZPX §6.2).
const REJECTED_FROM_A_NOTE: [&str; 2] = ["BadTaxSigma()", "BadAuditorLink()"];

/// Whether the refusal `why` names `error`, as the endpoint decoded it or by its selector.
fn names(why: &str, error: &str) -> bool {
    let name = error.split('(').next().unwrap_or(error);
    let id = scaas_ua::keccak256(error.as_bytes());
    why.contains(name) || why.contains(&hex(id.get(..4).unwrap_or_default()))
}

/// Whether the refusal `why` of `row` shows a value of the record changed. A verifier takes the auditor's key from state, so its
/// refusal of a proof that holds over the record's own statement does; one that does not hold is no news of the record.
fn changed(why: &str, row: &state::Row, b: &Built) -> bool {
    let holds = || {
        let proof = row.message.get("proof").and_then(|p| p.as_str());
        let (Ok(s), Some(Ok(p))) = (unhex(&b.statement), proof.map(unhex)) else {
            return false;
        };
        scaas_ua::facade::zether_tax::tax_proof_holds(&s, &p)
    };
    why.contains(LIMIT)
        || CHANGED.iter().any(|e| names(why, e))
        || (names(why, REJECTED) && holds())
        || (b.note.is_some() && REJECTED_FROM_A_NOTE.iter().any(|e| names(why, e)))
}

/// The record of `payment` with everything `ask` needs, kept: its own, or read now where the refresh rule asks for it
/// (ZTX-0005). Two requests keyed by the seller are never made for one build. `TaxRefusalStands`: a whole new read that
/// changes nothing answers a refusal, and its values are not proven again; `Argument`: the id is another payment's.
pub(crate) async fn refresh(
    sdk: &Sdk,
    place: Place<'_>,
    payment: &str,
    (chain, token): (&str, &str),
    ask: &Ask,
    rows: &[state::Row],
) -> Result<Record, SdkError> {
    let Some(mut r) = Record::load(place, payment).await? else {
        let r = Record::new(build_read(sdk, chain, token, ask).await?);
        r.keep(place, payment).await?;
        return Ok(r);
    };
    r.is_of(chain, token, ask)?;
    let refused = r.refused(rows);
    if refused.is_some() || !r.read.covers(ask) {
        // every account the record held is asked again, so a former relayer's stays with it
        let mut fee_payees = r.read.fee_payees.clone();
        fee_payees.extend(&ask.fee_payees);
        fee_payees.sort_unstable();
        fee_payees.dedup();
        let whole = Ask {
            fee_payees,
            ..ask.clone()
        };
        let now = build_read(sdk, chain, token, &whole).await?;
        let same = r.read.changes(&now).is_empty() && r.read.occupancy() == now.occupancy();
        r.answered = r.built.len();
        if let (true, Some(Some(why))) = (same, refused) {
            r.stands = Some(why);
        }
        replace(&mut r, now);
        r.keep(place, payment).await?;
        if r.stands.is_some() {
            return Err(SdkError::TaxRefusalStands);
        }
        return Ok(r);
    }
    let missing: Vec<W> = ask
        .fee_payees
        .iter()
        .copied()
        .filter(|u| !r.read.has_party(u))
        .collect();
    if !missing.is_empty() {
        let mut now = r.read.clone();
        for ua in missing {
            now.parties.push(added(sdk, &r.read, ua).await?);
            now.fee_payees.push(ua);
        }
        replace(&mut r, now);
        r.keep(place, payment).await?;
    }
    Ok(r)
}

/// `now` in place of the record's read; what the person confirmed last stays beside it until the next confirmation.
fn replace(r: &mut Record, now: Kept) {
    let before = std::mem::replace(&mut r.read, now);
    if r.was.is_none() {
        r.was = Some(Box::new(before));
    }
    if r.was
        .as_ref()
        .is_some_and(|w| w.changes(&r.read).is_empty())
    {
        r.was = None;
    }
}

impl Kept {
    fn occupancy(&self) -> Vec<(W, Option<Occupied>)> {
        self.parties.iter().map(|p| (p.ua, p.occupied)).collect()
    }
}

/// A fee payee the record does not hold: its key and nothing else, no state of the token among it.
async fn added(sdk: &Sdk, held: &Kept, ua: W) -> Result<PartyKept, SdkError> {
    let (_, _, pool) = evm(sdk, &held.chain)?;
    let (p, reg) = (&pool, Address::from(held.registry));
    let read = |at: At| async move { key_of(p, &at, reg, &ua).await };
    let (key, served) = serve(p, read).await?;
    // the record says how it was served as one: a part of it never rests on less
    if key.is_empty()
        || matches!(
            (held.served, served),
            (ServedBy::Agreed { .. }, ServedBy::NamedOrDefault)
        )
    {
        return Err(TaxRefusal::ReadUnverified.into());
    }
    Ok(PartyKept {
        ua,
        key,
        occupied: None,
    })
}

/// The tax account of this wallet's latest other payment to the same seller on the same token.
pub(crate) async fn last_account(
    sdk: &Sdk,
    payment: &str,
    now: &Kept,
) -> Result<Option<W>, SdkError> {
    let own = key(payment);
    let all = state::kept_taxes(sdk).await?.into_iter();
    let others = all.filter(|(k, _)| k.starts_with("zether:") && *k != own);
    Ok(others
        .filter_map(|(_, v)| serde_json::from_value::<Record>(v).ok())
        .filter(|r| !r.built.is_empty())
        .map(|r| r.read)
        .filter(|r| (&r.chain, r.token, r.payee) == (&now.chain, now.token, now.payee))
        .max_by_key(|r| r.block)
        .map(|r| r.tax_account))
}
