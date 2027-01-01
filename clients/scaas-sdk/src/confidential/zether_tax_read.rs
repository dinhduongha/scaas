// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The build read of a taxed Zether payment (ZTX-0005, PTX-0043): the seller's tax account, the auditor, the terms, every key
//! the payment encrypts to and what its credits will write, one answer of one block under the rule for a read that feeds a
//! decryption. `scaas-ua` checks each key against its UA and each payment KEM record's signature, and builds nothing from an
//! answer that lacks an item ([`ZetherBuildRead`]).
//!
//! It is made once for a payment and kept with it ([`Record`], sealed, in `sdk.state` beside the payment's operations): every later
//! build encrypts to the record and asks a node nothing about the seller. The one refresh rule is [`refresh`]'s: a refusal that
//! shows a value of the record changed, a lost record, or a fee payee it does not hold, for which that account's key alone is
//! read. Whatever a new read changes waits for the person, who sees it in the payment's review. UNAUDITED.
use super::read::{auditor_key, auditor_list, field, ns, point_words, Asked, Auditors, ListSlots};
use super::tax_shared::{bytes, latest_kem, serve, ServedBy};
use super::words::{
    add, be, class_kind, code_within, held_at, map_slot, rec_slot, word, CLASS_TOKEN, CODE_MAX, W,
};
use super::zether::{auditor_on, named, ZetherAuditorChoice, ZetherAuditorOf};
use super::zether_second::{RawSecond, Second};
use super::ZETHER_KIND;
use crate::line::{view_at, At};
use crate::op::row::{names, CHANGED, LIMIT, REJECTED};
use crate::op::{addr20, evm, hex, state, unhex};
use crate::tax::terms::{
    classes, confFeeFloorsCall, confMinAmtCall, shieldScaleCall, taxAccountOfCall,
};
use crate::tax::TaxClassView;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::tax_read::{KemLatest, PaymentKemRead, PaymentKemRecord, TermsRead};
use scaas_ua::facade::zether_tax::{AuditorKey, ZetherAuditorRead, ZetherBuildRead};
use scaas_ua::tax::{TaxClass, TaxRefusal};
use scaas_ua::ua_portable::UASig;
use scaas_ua::wallet::ZetherPoolSpend;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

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
    /// the second auditor the payer named (SAU-0004)
    pub second: Option<W>,
    /// accounts asked about in the same read that are no party, each asked what the payee is (ZTX-0005): nothing of them is kept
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
    /// `Y` as the registry's record gave it, `0x` hex; empty where it holds no Zether key under the UA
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
    /// the registry's hash of the key, zero with no version
    kem_pk_hash: W,
    /// the stored signature of the record
    sig: String,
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
    pub from: Option<W>,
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
    /// the second auditor the payer named, with its key of this read
    #[serde(default)]
    pub second: Option<Second>,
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

impl PartyKept {
    /// Whether the key is the one `ua` is the hash of.
    fn own(&self) -> bool {
        let of = |y: Vec<u8>| scaas_ua::derive_ua(ZETHER_KIND, &y, false).ok();
        bytes(&self.key).is_ok_and(|y| of(y) == Some(self.ua))
    }
}

/// What one endpoint answered, unchecked (compared whole under agreement): every account of a batch in it.
#[derive(Clone, Debug, PartialEq)]
enum Raw {
    /// not a token of the factory's of a kind with tax classes
    Other,
    Answer(Box<Kept>, Beside),
}

/// The auditors' words, each seller asked about with its tax account, and the second auditor's words.
type Beside = (Vec<W>, super::read::RawList, Vec<(W, W)>, Option<RawSecond>);

/// The Zether key of `ua`'s record where that is held, as answered ([`PartyKept::own`] checks it); empty where there is none.
pub(super) async fn key_of(
    pool: &EvmPool,
    at: &At,
    reg: Address,
    ua: &W,
) -> Result<String, ReadError> {
    let (held, _) = held_at(pool, at, reg, ua).await?;
    // the registry's records are its slot 0, keyed by the UA
    let rec = word(pool, at, held, &map_slot(ua, &be(0))).await?;
    let ptr = Address::from_slice(rec.get(5..25).unwrap_or_default());
    if ptr.is_zero() {
        return Ok(String::new());
    }
    let code = code_within(pool, at, ptr, CODE_MAX).await?;
    let zether = rec.ends_with(&ZETHER_KIND.to_be_bytes());
    Ok(match code.split_first() {
        Some((0, y)) if zether && y.len() == 128 => hex(y),
        _ => String::new(),
    })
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
    let k = latest_kem(pool, at, reg, ua, FAMILY).await?;
    let hexed = |of: fn(&super::tax_shared::LatestKem) -> &[u8]| {
        k.as_ref().map_or(String::new(), |k| hex(of(k)))
    };
    Ok(KemKept {
        ua,
        version: k.as_ref().map(|k| k.version),
        kem_pk: hexed(|k| &k.kem_pk),
        kem_pk_hash: k.as_ref().map_or([0; 32], |k| k.kem_pk_hash),
        sig: hexed(|k| &k.sig),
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
    // ZTX-0005's batch: every seller asked the same views, in one order that does not say which is paid
    let sellers: BTreeSet<W> = ask.also.iter().copied().chain([ask.payee]).collect();
    // a note's payment takes the shared auditor: the list and the assignments are not read for it (ABS-0009)
    let resolved = ask
        .from
        .iter()
        .flat_map(|from| [from].into_iter().chain(&sellers));
    let asked = Asked {
        parties: resolved.copied().collect(),
        listed: match &ask.auditor_of {
            // one that is no id was refused before anything was asked
            ZetherAuditorOf::Listed { ua } => unhex(ua).ok().and_then(|u| u.try_into().ok()),
            _ => None,
        },
        ..Asked::default()
    };
    let list = auditor_list(pool, at, token, &modes, &slots, &asked).await?;
    let second = match ask.second {
        Some(ua) => Some(RawSecond::fetch(pool, at, (token, Some(reg)), &slots, ua).await?),
        None => None,
    };
    let classes = classes(pool, at, token).await?;
    let min = view_at(pool, at, token, confMinAmtCall {}).await?;
    let floors = view_at(pool, at, token, confFeeFloorsCall {}).await?;
    // an envelope to the seller, one to its tax account
    let mut accounts = sellers.clone();
    let (mut sealed_to, mut assigned) = (vec![], vec![]);
    let mut tax_account = [0; 32];
    for s in &sellers {
        let seller = B256::from(*s);
        let account = view_at(pool, at, token, taxAccountOfCall { seller })
            .await?
            .0;
        accounts.insert(account);
        assigned.push((*s, account));
        let of = [*s, account].into_iter().zip(ask.envelopes);
        sealed_to.extend(of.filter(|(u, on)| *on && *u != [0; 32]).map(|(u, _)| u));
        if *s == ask.payee {
            tax_account = account;
        }
    }
    let scale = view_at(pool, at, token, shieldScaleCall {}).await?;

    accounts.extend(&ask.fee_payees);
    accounts.remove(&[0; 32]);
    let mut parties = vec![];
    for ua in &accounts {
        parties.push(PartyKept {
            ua: *ua,
            key: key_of(pool, at, reg, ua).await?,
            occupied: Some(occupied(pool, at, token, ua).await?),
        });
    }
    let mut kems: Vec<KemKept> = vec![];
    for ua in sealed_to {
        if !kems.iter().any(|k| k.ua == ua) {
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
        second: None,
        classes,
        min_amt: min.minAmt,
        fee_rate_lo: floors.feeRateLo,
        fee_floor: floors.feeFloor,
        shield_scale: scale.to_string(),
        fee_payees: ask.fee_payees.clone(),
        parties,
        kems,
    };
    Ok(Raw::Answer(
        Box::new(kept),
        (shared, list, assigned, second),
    ))
}

impl Kept {
    /// The whole answer of a batch held to its rule, then cut to the payment `ask`: every seller `assigned` names and its tax account
    /// has its own key. Decided here, once every request was made and the nodes agreed on all of it, by one rule for the paid
    /// seller and the others, so that no request says which it is. `Tax(RecipientKeyMismatch)`: the paid ones' keys alone are another
    /// UA's. `Tax(ReadUnverified)`: any other fault.
    fn cut(&mut self, ask: &Ask, assigned: &[(W, W)]) -> Result<(), SdkError> {
        let paid = [ask.payee, self.tax_account];
        let batch = |u: &W| assigned.iter().any(|(s, a)| s == u || a == u);
        let mut bad = self.parties.iter().filter(|p| batch(&p.ua) && !p.own());
        if let Some(first) = bad.next() {
            let named = |p: &PartyKept| paid.contains(&p.ua) && !p.key.is_empty();
            return Err(match named(first) && bad.all(named) {
                true => TaxRefusal::RecipientKeyMismatch.into(),
                false => TaxRefusal::ReadUnverified.into(),
            });
        }
        let party = |u: &W| paid.contains(u) || ask.fee_payees.contains(u);
        self.parties.retain(|p| party(&p.ua));
        let sealed = |u: &W| paid.iter().zip(ask.envelopes).any(|(p, on)| on && p == u);
        self.kems.retain(|k| sealed(&k.ua));
        Ok(())
    }
}

/// One build read of `token` on `chain`. `Tax(ReadUnverified)`: [`serve`] and [`Kept::cut`], whose other refusal it has too.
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
    let (raw, served) = serve(p, false, read).await?;
    let Raw::Answer(mut kept, (shared, list, assigned, second)) = raw else {
        return Err(SdkError::TokenUncatalogued);
    };
    if kept.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    kept.served = served;
    kept.cut(ask, &assigned)?;
    let list = list.only(&Asked {
        parties: ask.from.iter().flat_map(|f| [*f, ask.payee]).collect(),
        listed: kept.listed,
        ..Asked::default()
    });
    let y = auditor_key(&shared)?;
    kept.auditors = Auditors::new(y.as_deref(), list)?;
    let second = second.map(|s| s.resolve(kept.auditors.shared()));
    kept.second = second.transpose()?;
    Ok(*kept)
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
        // without the copies a payment names none and checks nothing; the token holds its parties apart from the shared auditor
        if !audited {
            return match check == 0 && *of == ZetherAuditorOf::Sender {
                true => Ok(self.shared(false)),
                false => Err(SdkError::Argument),
            };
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

    fn shared(&self, audited: bool) -> Option<Chosen> {
        let shared = self.auditors.shared().filter(|_| self.auditor_mode != 0);
        shared.map(|a| Chosen {
            ua: a.ua,
            y: a.y.clone(),
            how: "the token's",
            audited,
        })
    }

    /// The auditor of a payment from a note: the token's shared one, which a spend's proof is made under, never one of a list,
    /// since the chain shows no sender to resolve. `None` on a token without one. `Argument`: a choice the mode refuses.
    #[cfg(feature = "zether-anon")]
    pub(crate) fn shared_auditor(
        &self,
        choice: Option<ZetherAuditorChoice>,
    ) -> Result<Option<Chosen>, SdkError> {
        let audited = auditor_on(self.auditor_mode, self.auditors.key(), choice)?;
        Ok(self.shared(audited))
    }

    /// Whether the record's Zether key of `ua` is its own; `None`: it has none.
    pub(crate) fn own_key(&self, ua: &W) -> Option<bool> {
        let p = self.parties.iter().find(|p| p.ua == *ua)?;
        (!p.key.is_empty()).then(|| p.own())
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
                    kem_pk_hash: k.kem_pk_hash,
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
            served: self.served.into(),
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

    /// The accounts that `ask` seals an envelope to.
    fn sealed_to(&self, ask: &Ask) -> impl Iterator<Item = &W> {
        let to = [&self.payee, &self.tax_account].into_iter();
        let to = to.zip(ask.envelopes);
        to.filter(|(ua, on)| *on && **ua != [0; 32])
            .map(|(ua, _)| ua)
    }

    /// Whether the read holds everything `ask` needs but its fee payees, a payment key version for each envelope among it.
    fn covers(&self, ask: &Ask) -> bool {
        let mut to = self.sealed_to(ask);
        self.asked(ask) && to.all(|ua| self.kem_version(ua).is_some())
    }

    /// Whether everything `ask` needs but its fee payees was asked about, a payment key that was not there among it: a read of
    /// another shape is made whole again.
    fn asked(&self, ask: &Ask) -> bool {
        let kem = |ua: &W| self.kems.iter().any(|k| k.ua == *ua);
        let listed = match &ask.auditor_of {
            ZetherAuditorOf::Listed { ua } => self
                .listed
                .is_some_and(|w| ua.eq_ignore_ascii_case(&hex(&w))),
            _ => true,
        };
        let second = self.second.as_ref().map(|s| s.ua) == ask.second;
        listed && second && self.sealed_to(ask).all(kem)
    }

    /// Of the later read `now`, the payment keys this one has no version of; the rest of it stays as it was.
    fn take_keys(&mut self, now: &Kept) -> Result<(), SdkError> {
        self.no_less(now.served)?;
        for k in self.kems.iter_mut().filter(|k| k.version.is_none()) {
            if let Some(n) = now.kems.iter().find(|n| n.ua == k.ua) {
                *k = n.clone();
            }
        }
        Ok(())
    }

    /// The record says how it was served as one: a part of it never rests on less.
    fn no_less(&self, part: ServedBy) -> Result<(), SdkError> {
        match (self.served, part) {
            (ServedBy::Agreed { .. }, ServedBy::NamedOrDefault) => {
                Err(TaxRefusal::ReadUnverified.into())
            }
            _ => Ok(()),
        }
    }

    fn has_party(&self, ua: &W) -> bool {
        self.parties.iter().any(|p| p.ua == *ua)
    }

    /// The second auditor the payment names, with where the token has its key.
    fn named(&self) -> String {
        self.second.as_ref().map_or("-".into(), Second::shown)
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
            ("second_auditor", self.named(), o.named()),
            (
                "shield_scale",
                self.shield_scale.clone(),
                o.shield_scale.clone(),
            ),
        ] {
            one(item.into(), was, now);
        }
        // whose auditor is whose, where the list alone does not say it; a note's payment names the shared one whatever they are
        for ua in self.from.iter().flat_map(|from| [from, &self.payee]) {
            let v = |k: &Kept| k.auditors.of(ua).map_or("-".into(), |(a, _)| hex(&a.ua));
            one(format!("auditor {}", hex(ua)), v(self), v(o));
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
    /// `classes`, `min_amt`, `fee_rate_lo`, `fee_floor`, `tax_account`, `auditor`, `second_auditor`, …, or `auditor <ua>`, `key <ua>`, `payment key <ua>`
    pub item: String,
    /// `-`: not held before
    pub was: String,
    pub now: String,
}

/// A payment proven from the record: which operation is this payment's, and what its proof was checked against.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Built {
    /// what tells its row: the statement's salt, or of a note's payment the statement's digest (two attempts over
    /// one note may leave the same change)
    pub salt: String,
    /// `0x` hex; the proof is in the operation's row. Empty of a note's payment, whose proof was checked before it was kept
    pub statement: String,
    /// the note it spends, by its leaf's position
    #[serde(default)]
    pub note: Option<u64>,
}
crate::text::name_only!(Built);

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

/// Where a payment's record is kept, sealed by the account's own spend handle: beside the operations, or, of a note's, with the
/// pool's other records.
#[derive(Clone, Copy)]
pub(crate) enum Place<'a> {
    State(&'a Sdk, &'a ZetherPoolSpend),
    #[cfg(feature = "zether-anon")]
    Pool(&'a super::pool_store::Shelf<'a>, &'a ZetherPoolSpend),
}

/// ZAP-0074's record type of what a payer keeps of a payment: of a note's under its pool's scope, of a balance's under the UA's.
const PAID_RECORD: u8 = 2;

/// What `sdk.state` holds of a balance's payment: the [`Record`] sealed, since it has the reference's salt and `payNo`, which no
/// one but the payee may learn, and in clear the account it is of.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    /// the payer's UA (`0x` hex), on every operation of the payment too: one id is one account's payment
    from: String,
    /// `seal_record` of `(name, Record)`
    record: String,
}

/// The name of the payment `payment` to `payee`, on its record and on each of its operations: one for both routes and every
/// account, chain and token of the seed. An id is the caller's over one payee: two sellers' equal numbers are two payments. Keyed
/// from the seed, so it says nothing of the id, which may be the seller's number, nor of the payee.
pub(crate) fn pay_name(seed: &OpenSeed, payment: &str, payee: &W) -> Result<String, SdkError> {
    let of = [b"payment/", &payee[..], payment.as_bytes()].concat();
    Ok(format!("zether:{}", keyed(seed, &of)?))
}

/// The name of the reference `pay_id` on (chain, token), for the rows of the payments that carry it and what their pruning leaves
/// (OPL-0010, 8); `None`: no reference. Its input is of another kind than a payment's, so it is no payment's name.
pub(crate) fn reference_name(
    seed: &OpenSeed,
    (chain_uid, token): (&W, &[u8; 20]),
    pay_id: &W,
) -> Result<Option<String>, SdkError> {
    let of = [&b"reference/"[..], chain_uid, token, pay_id].concat();
    let some = (*pay_id != [0; 32]).then(|| keyed(seed, &of));
    some.transpose()
}

/// `of` under a key of the seed alone, 32 digits.
fn keyed(seed: &OpenSeed, of: &[u8]) -> Result<String, SdkError> {
    let h = seed.wallet.zether_pool_spend([0; 32], [0; 32], [0; 20])?;
    Ok(hex(&h.store_name(of)?).trim_start_matches("0x").to_owned())
}

/// What seals the records of payments from the balance of `ua`: its own spend handle under the UA's scope, so it names no pool.
pub(crate) fn sealer(seed: &OpenSeed, ua: W) -> Result<ZetherPoolSpend, SdkError> {
    Ok(seed.wallet.zether_pool_spend(ua, [0; 32], [0; 20])?)
}

impl Sealed {
    fn seal(h: &ZetherPoolSpend, name: &str, r: &Record) -> Result<Value, SdkError> {
        let plain = super::json_bytes(&(name, r))?;
        let sealed = Sealed {
            from: hex(&h.ua()),
            record: h.seal_record(PAID_RECORD, true, &plain)?,
        };
        serde_json::to_value(sealed).map_err(|_| SdkError::Internal)
    }

    /// What `v`, kept under `at`, holds. One that `h` does not open, or of another payment, is a lost record: `None`.
    fn open(h: &ZetherPoolSpend, at: &str, v: &Value) -> Result<Option<Record>, SdkError> {
        let Ok(s) = Sealed::deserialize(v) else {
            return Ok(None);
        };
        let plain = match h
            .open_record(PAID_RECORD, true, &s.record)
            .map_err(SdkError::from)
        {
            Ok(p) => p,
            Err(e) if matches!(e.code(), "Aead" | "Argument") => return Ok(None),
            Err(e) => return Err(e),
        };
        let r = serde_json::from_slice::<(String, Record)>(&plain).ok();
        Ok(r.filter(|(name, _)| name == at).map(|(_, r)| r))
    }
}

#[cfg(feature = "zether-anon")]
fn record_name(name: &str) -> super::pool_store::Name {
    let digits = name.trim_start_matches("zether:");
    super::pool_store::Name::Record {
        kind: PAID_RECORD,
        key: format!("{POOL_KEY}{digits}"),
    }
}

/// What the key of a payment's record on a pool's shelf begins with.
#[cfg(feature = "zether-anon")]
const POOL_KEY: &str = "tax-";

/// The place of one payment's record and the text it held when it was read: every write of it is against that text, under the
/// store's lock, so of two calls that read the same one the second to write is refused.
pub(crate) struct Slot<'a> {
    place: Place<'a>,
    pub name: String,
    pub was: Option<String>,
    /// what is kept there is a lost record: it does not open, or is of another payment, token or chain
    pub lost: bool,
}

impl<'a> Slot<'a> {
    /// The slot of the payment `name` on (chain, token) and the record in it; `None`: none, or a lost one, which a later write
    /// replaces: another account's, token's or chain's too, whose operations bind the payment by their rows alone.
    pub(crate) async fn load(
        place: Place<'a>,
        name: String,
        (chain, token): (&str, &str),
    ) -> Result<(Slot<'a>, Option<Record>), SdkError> {
        let (was, record) = match place {
            Place::State(sdk, h) => match state::kept_tax(sdk, &name).await? {
                None => (None, None),
                Some(v) => (Some(v.to_string()), Sealed::open(h, &name, &v)?),
            },
            #[cfg(feature = "zether-anon")]
            Place::Pool(shelf, h) => {
                let v = super::pool_store::get(shelf, &record_name(&name)).await?;
                let r = v.as_deref().and_then(|v| pool_record(h, &name, v));
                (v, r)
            }
        };
        let t = addr20(&token.to_ascii_lowercase())?;
        let here = |r: &Record| (r.read.chain.as_str(), r.read.token) == (chain, t);
        let record = record.filter(here);
        let lost = was.is_some() && record.is_none();
        let slot = Slot {
            place,
            name,
            was,
            lost,
        };
        Ok((slot, record))
    }

    /// Writes `r` in the place of what was read or written here last. `PreparedStale`, nothing written: another call wrote since.
    pub(crate) async fn keep(&mut self, r: &Record) -> Result<(), SdkError> {
        let text = match self.place {
            Place::State(sdk, h) => {
                let v = Sealed::seal(h, &self.name, r)?;
                state::keep_tax(sdk, &self.name, self.was.as_deref(), &v).await?;
                v.to_string()
            }
            #[cfg(feature = "zether-anon")]
            Place::Pool(shelf, h) => {
                let v = super::pool_notes::seal(h, PAID_RECORD, &(&self.name, r))?;
                write_over(shelf, &self.name, |now| now == self.was.as_deref(), &v).await?;
                v
            }
        };
        self.was = Some(text);
        Ok(())
    }
}

/// `r` as `sdk.state` keeps it for the payment `name`: for the write that its operation's row goes in.
pub(crate) fn sealed(h: &ZetherPoolSpend, name: &str, r: &Record) -> Result<Value, SdkError> {
    Sealed::seal(h, name, r)
}

/// A note's payment about to be sent: its record with this build in it, and the text that record was made from.
#[cfg(feature = "zether-anon")]
#[derive(Clone, PartialEq)]
pub(crate) struct Building {
    name: String,
    was: Option<String>,
    record: Record,
}

#[cfg(feature = "zether-anon")]
crate::text::name_only!(Building);

#[cfg(feature = "zether-anon")]
impl Building {
    /// The build `built` of the payment `name`, made from `record`, whose kept text was `was`.
    pub(crate) fn new(
        (name, was): (String, Option<String>),
        mut record: Record,
        built: Built,
    ) -> Building {
        record.was = None;
        record.built.push(built);
        Building { name, was, record }
    }

    /// Writes the record before the operation's row. `PreparedStale`: the payment was reviewed anew or another build of it was sent
    /// since, maybe of another note: one of the two, never both.
    pub(crate) async fn keep(
        &self,
        shelf: &super::pool_store::Shelf<'_>,
        h: &ZetherPoolSpend,
    ) -> Result<(), SdkError> {
        let v = super::pool_notes::seal(h, PAID_RECORD, &(&self.name, &self.record))?;
        // written by this same build before its row was refused: the build is as it was
        let mine = |now: &str| pool_record(h, &self.name, now).as_ref() == Some(&self.record);
        let same = |now: Option<&str>| now == self.was.as_deref() || now.is_some_and(mine);
        write_over(shelf, &self.name, same, &v).await
    }
}

/// `v` in the place of the record of `name` where `same` holds of the text kept now, else `PreparedStale`.
#[cfg(feature = "zether-anon")]
async fn write_over(
    shelf: &super::pool_store::Shelf<'_>,
    name: &str,
    same: impl Fn(Option<&str>) -> bool,
    v: &str,
) -> Result<(), SdkError> {
    super::pool_store::replace(shelf, &record_name(name), |now| match same(now) {
        true => Ok((v.to_owned(), ())),
        false => Err(SdkError::PreparedStale),
    })
    .await
}

/// The record of the payment `name` in `v`; `None`: it does not open or is another payment's.
#[cfg(feature = "zether-anon")]
fn pool_record(h: &ZetherPoolSpend, name: &str, v: &str) -> Option<Record> {
    let r = super::pool_notes::open::<_, (String, Record)>(h, PAID_RECORD, v).ok();
    r.filter(|(of, _)| of == name).map(|(_, r)| r)
}

/// A payment's kept read with what waits for the person, and the operations built from it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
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

crate::text::name_only!(Record);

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

    /// `held` for a build that asks a node nothing. `TaxReadUnconfirmed`: none, or the refresh rule asks for a read first
    /// ([`refresh`]).
    pub(crate) fn held(
        held: Option<Record>,
        ask: &Ask,
        rows: &[state::Row],
    ) -> Result<Record, SdkError> {
        let r = held.ok_or(SdkError::TaxReadUnconfirmed)?;
        let known = ask.fee_payees.iter().all(|u| r.read.has_party(u));
        if r.refused(rows).is_some() || !r.read.covers(ask) || !known {
            return Err(SdkError::TaxReadUnconfirmed);
        }
        Ok(r)
    }

    /// Whether a refusal stands that no new read explains. It is a relayer's word and ends no operation of the payment: what the
    /// answer is depends on whether one may still land.
    pub(crate) fn stands(&self) -> bool {
        self.stands.is_some()
    }

    /// What a new read replaced since the person last confirmed this payment.
    pub(crate) fn changes(&self) -> Vec<ZetherTaxChange> {
        let was = self.was.as_ref();
        was.map_or(vec![], |w| w.changes(&self.read))
    }

    /// The rows of this payment among `rows`, in the order they were built.
    pub(crate) fn rows<'a>(&self, rows: &'a [state::Row]) -> Vec<(usize, &'a state::Row)> {
        let is = |r: &state::Row, b: &Built| match r.message.pointer("/args/salt") {
            Some(salt) => salt.as_str() == Some(&b.salt),
            None => r.digest == b.salt,
        };
        let of = |b: &Built| rows.iter().find(|r| is(r, b));
        self.built
            .iter()
            .enumerate()
            .filter_map(|(i, b)| Some((i, of(b)?)))
            .collect()
    }

    /// Whether `row` is this payment's and its proof holds by the wallet's own verifier.
    pub(crate) fn proof_holds(&self, row: &state::Row) -> bool {
        let built = self.rows(std::slice::from_ref(row)).pop();
        let built = built.and_then(|(i, _)| self.built.get(i));
        built.is_some_and(|b| holds(row, b))
    }

    /// Notes `why`, a relayer's word, as the refusal of this payment's last operation, which is still its own to end.
    pub(crate) async fn report(
        &self,
        sdk: &Sdk,
        rows: &[state::Row],
        why: &str,
    ) -> Result<(), SdkError> {
        match self.rows(rows).pop() {
            Some((_, last)) => state::refuse(sdk, last, why).await,
            None => Ok(()),
        }
    }

    /// The first refusal no whole read has answered for, of a row that names a changed value of the record. A revert that says no
    /// reason here is none: a changed value is named by the next simulation (ZTX-0005).
    pub(crate) fn refused(&self, rows: &[state::Row]) -> Option<String> {
        self.rows(rows)
            .into_iter()
            .filter(|(i, _)| *i >= self.answered)
            .find_map(|(i, r)| {
                let b = self.built.get(i)?;
                r.refusal.clone().filter(|why| changed(why, r, b))
            })
    }
}

/// The pool verifier's of a payment's own proof, whose auditor key is the chain's (ZPX §6.2).
const REJECTED_FROM_A_NOTE: [&str; 2] = ["BadTaxSigma()", "BadAuditorLink()"];

/// Whether the wallet's own verifier accepts the proof of `row` over the statement it was built for.
fn holds(row: &state::Row, b: &Built) -> bool {
    let proof = row.message.get("proof").and_then(|p| p.as_str());
    let (Ok(s), Some(Ok(p))) = (unhex(&b.statement), proof.map(unhex)) else {
        return false;
    };
    scaas_ua::facade::zether_tax::tax_proof_holds(&s, &p)
}

/// Whether the refusal `why` of `row` shows a value of the record changed. A verifier takes the auditor's key from state, so its
/// refusal of a proof that holds over the record's own statement does; one that does not hold is no news of the record. A row the
/// chain decided keeps no proof to look at: its values are read again.
fn changed(why: &str, row: &state::Row, b: &Built) -> bool {
    names(why, LIMIT)
        || CHANGED.iter().any(|e| names(why, e))
        || (names(why, REJECTED) && (!row.may_land() || holds(row, b)))
        || (b.note.is_some() && REJECTED_FROM_A_NOTE.iter().any(|e| names(why, e)))
}

/// The record of `slot`'s payment with everything `ask` needs, kept: `held`, its own, or read now where the refresh rule asks for
/// it (ZTX-0005). Two requests keyed by the seller are never made for one build. A whole new read that changes nothing answers a
/// refusal and leaves it standing ([`Record::stands`]) while an operation of the payment may land: its values are not proven again
/// beside that one. With none left that may, the payment is read anew and may be built again.
pub(crate) async fn refresh(
    sdk: &Sdk,
    slot: &mut Slot<'_>,
    held: Option<Record>,
    (chain, token): (&str, &str),
    ask: &Ask,
    rows: &[state::Row],
) -> Result<Record, SdkError> {
    let Some(mut r) = held else {
        let r = Record::new(build_read(sdk, chain, token, ask).await?);
        slot.keep(&r).await?;
        return Ok(r);
    };
    let refused = r.refused(rows);
    let live = rows.iter().any(|x| x.pays(&slot.name) && x.may_land());
    if refused.is_some() || (r.stands() && !live) || !r.read.asked(ask) {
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
        r.stands = match same && live {
            true => refused.or(r.stands),
            false => None,
        };
        replace(&mut r, now);
        slot.keep(&r).await?;
        return Ok(r);
    }
    // a payment key that was missing is looked for again while the payment has no operation: by the same read as the first, whole, so
    // the requests say no more of who is paid (one of a batch among them), and of its answer the missing versions alone are taken
    let unbuilt = r.built.is_empty() && !rows.iter().any(|x| x.pays(&slot.name));
    if unbuilt && !r.read.covers(ask) {
        let mut now = r.read.clone();
        now.take_keys(&build_read(sdk, chain, token, ask).await?)?;
        replace(&mut r, now);
        slot.keep(&r).await?;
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
        slot.keep(&r).await?;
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
    let (key, served) = serve(p, false, read).await?;
    held.no_less(served)?;
    if key.is_empty() {
        return Err(TaxRefusal::ReadUnverified.into());
    }
    let p = PartyKept {
        ua,
        key,
        occupied: None,
    };
    match p.own() {
        true => Ok(p),
        false => Err(TaxRefusal::RecipientKeyMismatch.into()),
    }
}

/// The tax account of this seed's latest other payment to the same seller on the same token: from whichever of its accounts; from a
/// note of that pool, by the shelf `notes`; and by its row among `rows`, whoever of the seed owned it, its record kept or lost.
pub(crate) async fn last_account(
    sdk: &Sdk,
    seed: &OpenSeed,
    #[cfg(feature = "zether-anon")] notes: Option<(
        &super::pool_store::Shelf<'_>,
        &ZetherPoolSpend,
    )>,
    own: &str,
    now: &Kept,
    rows: &[state::Row],
) -> Result<Option<W>, SdkError> {
    let mut others = vec![];
    for (k, v) in state::kept_taxes(sdk).await? {
        let from = Sealed::deserialize(&v).ok().map(|s| unhex(&s.from));
        let from = from.and_then(|f| W::try_from(f.ok()?).ok());
        if let Some(ua) = from.filter(|_| k.starts_with("zether:") && k != own) {
            let r = Sealed::open(&sealer(seed, ua)?, &k, &v)?;
            others.extend(r.map(|r| (k, r)));
        }
    }
    #[cfg(feature = "zether-anon")]
    if let Some((shelf, h)) = notes {
        let at = match super::pool_store::stored(shelf).await {
            // a payment from a balance does not wait for a scan of the pool; one from a note is refused before this
            Err(SdkError::PoolIndexRefused) => None,
            at => Some(at?),
        };
        let names = at.as_ref().map(|at| at.names()).transpose()?;
        for (at, n) in at
            .iter()
            .zip(names)
            .flat_map(|(at, ns)| ns.into_iter().map(move |n| (at, n)))
        {
            let super::pool_store::Name::Record { kind, key } = &n else {
                continue;
            };
            let digits = key.strip_prefix(POOL_KEY).filter(|_| *kind == PAID_RECORD);
            let Some(name) = digits.map(|d| format!("zether:{d}")).filter(|n| n != own) else {
                continue;
            };
            let v = at.get(&n).await?;
            let r = v.and_then(|v| pool_record(h, &name, &v));
            others.extend(r.map(|r| (name, r)));
        }
    }
    others.retain(|(_, r)| (&r.read.chain, r.read.token) == (&now.chain, now.token));
    let kept = others
        .into_iter()
        .filter(|(_, r)| !r.built.is_empty() && r.read.payee == now.payee)
        // where a new read waits for the person, what was sent is of the one before it
        .map(|(_, r)| r.was.map_or(r.read, |was| *was))
        .map(|r| (r.block, r.tax_account));
    let token = hex(&now.token);
    let named = rows.iter().filter_map(|r| {
        let of = r.payment.as_deref().is_some_and(|n| n != own);
        let here = r.chain == now.chain && r.contract.eq_ignore_ascii_case(&token);
        let to = || super::zether_tax::payee_of(r) == Some(now.payee);
        let account = || super::zether_tax::tax_account_of(r);
        (of && here && to()).then(|| Some((r.read_at?, account()?)))?
    });
    let last = kept.chain(named).max_by_key(|r| r.0);
    Ok(last.map(|r| r.1))
}
