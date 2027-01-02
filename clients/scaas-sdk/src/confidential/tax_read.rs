// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The build read of a taxed confidential payment (PTX-0043): the tax account, the auditor, the terms and every key the payment
//! encrypts to, one answer of one block, served by a named or default node alone or, for discovered nodes, by the agreement of a
//! strict majority of at least three. The checks of what it holds are `scaas-ua`'s ([`BuildRead`]), which build nothing from
//! an incomplete one.
//!
//! The first read of a payment is kept in `sdk.state`, sealed, under a keyed name of the payment, and every later build of it
//! encrypts to that record with no request. It is replaced only through [`super::Confidential::pqz_tax_reread`], and the new one is
//! used only once the person confirmed what changed ([`super::Confidential::pqz_tax_confirm`]).
//!
//! The registry's proof of a key is read too where the registry did not check it itself. No key outlives its payment's record:
//! a wallet-wide cache of checked keys (`scaas-ua`'s `KeyCache`) serves the tokens whose keys the registry does not check, and
//! waits for their debits. UNAUDITED.
use super::pqz::{field as word_field, holder_ua, ns, PQZ_KINDS};
use super::pqz_tax::w32;
use super::tax_shared::{bytes, kem_pk, latest_kem, serve, ServedBy};
use super::words::{class_kind, rec_slot, word, CLASS_TOKEN, W};
use crate::error::SecondAuditorNoKey;
use crate::line::{malformed, view_at, At, Line};
use crate::op::{addr20, evm, hex, state, unhex, KeyRef};
use crate::records::{records, stored_sig, tagged_versions, Rec, Recs};
use crate::tax::terms::{
    announced, confFeeFloorsCall, confMinAmtCall, shieldScaleCall, taxAccountOfCall,
};
use crate::tax::TaxClassView;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::pqz::{
    AuditorRead, BuildRead, KemLatest, KeyRecord, PartyRead, PaymentKemRead, PaymentKemRecord,
    TermsRead, TokenKeyClass,
};
use scaas_ua::facade::pqz_pool::{PqzPoolRecordScope, PqzPoolSpend};
use scaas_ua::tax::TaxClass;
use scaas_ua::ua_portable::{Accepted, Members, MsigAt, UASig};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

mod abi {
    alloy::sol! {
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function kindOf(bytes32 ua) external view returns (uint16);
        function pqzKeyOf(bytes32 ua) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedKeyOf(bytes32 ua, address scope) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedPopOf(bytes32 ua, address scope, uint64 version) external view returns (bytes);
        function pqzOpenKemAt(bytes32 ua, address scope, uint64 version) external view returns (KemKey);
        function secondAuditorBothMaxPayees() external view returns (uint256);
    }
}
use abi::*;

/// The payment KEM family of the PQZ routes (`pqz-pool`).
const FAMILY: u8 = 2;
/// The most accounts one read may ask about beside the payment's own.
const ALSO_MAX: usize = 32;

/// A UA as an ABI word.
type Id = alloy::primitives::B256;

/// What a build read asks. Kept with the read, so that a later whole read asks the same.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ask {
    pub payee: W,
    pub fee_payee: Option<W>,
    /// an envelope to the payee, one to the tax account
    pub envelopes: [bool; 2],
    /// sellers asked about in the same read as the payee is: no answer about one that is no party is kept
    pub also: Vec<W>,
    /// the read by agreement even where a named node could serve it (an `msig`'s payment key needs it)
    pub majority: bool,
    /// the payment's second auditor, its key read with the parties' (SAU-0070)
    #[serde(default)]
    pub second: Option<W>,
    /// the legs of a transfer with a second auditor, which names no `payee` and has no terms to read; empty: a taxed payment
    #[serde(default)]
    pub legs: Vec<W>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartyKept {
    ua: W,
    kind: u16,
    version: u64,
    ptr: [u8; 20],
    pop_hash: W,
    proven: bool,
    /// `0x` hex; empty where there is none to read
    key: String,
    proof: String,
    open_kem: String,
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
    records: Vec<(W, Rec)>,
}

/// One build read as it is kept: public data only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kept {
    pub chain: String,
    pub token: [u8; 20],
    chain_uid: W,
    registry: [u8; 20],
    served: ServedBy,
    pub block: u64,
    verify_mode: u8,
    own_key: bool,
    opening: bool,
    pub payee: W,
    pub tax_account: W,
    pub auditor_mode: u8,
    pub auditor: W,
    pub auditor_epoch: u64,
    pub proof_store: u8,
    pub classes: Vec<TaxClassView>,
    /// `(class, time)` of a change of it announced and not in force at the read
    #[serde(default)]
    pub announced: Vec<(u8, u64)>,
    /// a raise of `min_amt` announced and not in force at the read, with its time; none, as in a record written before it was kept:
    /// none is known
    #[serde(default)]
    pub min_announced: Option<(u64, u64)>,
    pub min_amt: u64,
    fee_rate_lo: u32,
    fee_floor: u64,
    /// decimal
    pub shield_scale: String,
    parties: Vec<PartyKept>,
    kems: Vec<KemKept>,
    /// the payment's second auditor; none, as in a record written before it was kept: the payment has none
    #[serde(default)]
    pub second: Option<W>,
    /// of a transfer with one: the most payees the token takes with both auditors, by its view (SAU-0022)
    #[serde(default)]
    pub both_max: Option<u64>,
}

/// What one endpoint answered, unchecked (compared whole under agreement).
#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    env: Option<(W, [u8; 20])>,
    rest: Option<Kept>,
    /// each seller asked about with its tax account
    assigned: Vec<(W, W)>,
}

/// A key's bytes behind its `SSTORE2` pointer.
async fn behind(pool: &EvmPool, at: &At, ptr: Address) -> Result<Vec<u8>, ReadError> {
    let code = pool.code_at(at, ptr).await?;
    match code.split_first() {
        Some((0, key)) => Ok(key.to_vec()),
        _ => Err(malformed(at, "a key pointer without its key")),
    }
}

async fn party(
    pool: &EvmPool,
    at: &At,
    reg: Address,
    scope: Option<Address>,
    opening: bool,
    ua: W,
) -> Result<PartyKept, ReadError> {
    let id = Id::from(ua);
    let kind = view_at(pool, at, reg, kindOfCall { ua: id }).await?;
    let (version, ptr, pop, proven) = match scope {
        None => {
            let k = view_at(pool, at, reg, pqzKeyOfCall { ua: id }).await?;
            (k.version, k.ptr, k.pqzPopHash, k.proven)
        }
        Some(scope) => {
            let k = view_at(pool, at, reg, pqzScopedKeyOfCall { ua: id, scope }).await?;
            (k.version, k.ptr, k.pqzPopHash, k.proven)
        }
    };
    let held = ptr != Address::ZERO;
    let key = if held {
        behind(pool, at, ptr).await?
    } else {
        vec![]
    };
    let (mut proof, mut open_kem) = (vec![], vec![]);
    if let Some(scope) = scope.filter(|_| held) {
        if !proven {
            let c = pqzScopedPopOfCall {
                ua: id,
                scope,
                version,
            };
            proof = view_at(pool, at, reg, c).await?.to_vec();
        }
        if opening {
            let c = pqzOpenKemAtCall {
                ua: id,
                scope,
                version,
            };
            let k = view_at(pool, at, reg, c).await?;
            open_kem = kem_pk(k.scheme, &k.mlkemEk, &k.x25519);
        }
    }
    Ok(PartyKept {
        ua,
        kind,
        version,
        ptr: ptr.into_array(),
        pop_hash: pop.0,
        proven,
        key: hex(&key),
        proof: hex(&proof),
        open_kem: hex(&open_kem),
    })
}

/// `ua`'s payment KEM record published last, with every registry record its signature is checked against.
async fn payment_kem(
    pool: &EvmPool,
    at: &At,
    reg: Address,
    line: &Line,
    ua: W,
) -> Result<KemKept, ReadError> {
    let Some(k) = latest_kem(pool, at, reg, ua, FAMILY).await? else {
        return Ok(KemKept {
            ua,
            version: None,
            kem_pk: String::new(),
            kem_pk_hash: [0; 32],
            sig: String::new(),
            records: vec![],
        });
    };
    let mut recs = records(pool, at, line, ua).await?;
    if let Some(sig) = stored_sig(recs.members(ua).map_or(0, |m| m.0), &k.sig) {
        tagged_versions(pool, at, line, ua, &sig, &mut recs).await?;
    }
    Ok(KemKept {
        ua,
        version: Some(k.version),
        kem_pk: hex(&k.kem_pk),
        kem_pk_hash: k.kem_pk_hash,
        sig: hex(&k.sig),
        records: recs.to_list(),
    })
}

/// The whole read at `at`'s block, by `at`'s endpoint.
async fn fetch(
    pool: &EvmPool,
    at: At,
    chain: &str,
    factory: Address,
    token: Address,
    ask: &Ask,
) -> Result<Raw, ReadError> {
    let at = &at;
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = pool.code_at(at, token).await?;
    let env = scaas_ua::factory::clone_env(&code).map(|(_, e)| (e.chain_uid, e.registry));
    let Some((chain_uid, registry)) = env.filter(|_| {
        let (class, kind) = class_kind(&rec);
        class == CLASS_TOKEN && PQZ_KINDS.contains(&kind)
    }) else {
        return Ok(Raw {
            rec,
            env,
            rest: None,
            assigned: vec![],
        });
    };
    let reg = Address::from(registry);
    let slot0 = word(pool, at, token, &ns("disclosureMode")).await?;
    let f = |k: &str| word_field(&slot0, k);
    let small = |k: &str| u8::try_from(f(k)).map_err(|_| malformed(at, "a mode of the token"));
    let (verify_mode, own_key, opening) = (
        small("pqzVerifyMode")?,
        f("pqzOwnKey") == 1,
        f("pqzOpening") == 1,
    );
    let auditor_mode = small("auditorMode")?;
    let auditor = if auditor_mode == 0 {
        [0; 32]
    } else {
        word(pool, at, token, &ns("auditorUA")).await?
    };
    let scope = (verify_mode == 1).then_some(if own_key { token } else { Address::ZERO });
    // what a transfer and a taxed payment read alike
    let base = Kept {
        chain: chain.into(),
        token: token.into_array(),
        chain_uid,
        registry,
        // written by the caller, who knows how the pool answered
        served: ServedBy::NamedOrDefault,
        block: at.number,
        verify_mode,
        own_key,
        opening,
        payee: ask.payee,
        tax_account: [0; 32],
        auditor_mode,
        auditor,
        auditor_epoch: f("auditorEpoch"),
        proof_store: small("proofStore")?,
        classes: vec![],
        announced: vec![],
        min_announced: None,
        min_amt: 0,
        fee_rate_lo: 0,
        fee_floor: 0,
        shield_scale: String::new(),
        parties: vec![],
        kems: vec![],
        second: ask.second,
        both_max: None,
    };
    if !ask.legs.is_empty() {
        // a token without tax terms has none of their views
        let max = view_at(pool, at, token, secondAuditorBothMaxPayeesCall {}).await?;
        let max = u64::try_from(max).map_err(|_| malformed(at, "a payee cap"))?;
        let mut accounts: BTreeSet<W> = ask.legs.iter().copied().chain(ask.second).collect();
        accounts.insert(auditor);
        accounts.remove(&[0; 32]);
        let mut parties = vec![];
        for ua in accounts {
            parties.push(party(pool, at, reg, scope, opening, ua).await?);
        }
        let rest = Kept {
            parties,
            both_max: Some(max),
            ..base
        };
        return Ok(Raw {
            rec,
            env,
            rest: Some(rest),
            assigned: vec![],
        });
    }
    let (classes, announced, now) = announced(pool, at, token).await?;
    let min = view_at(pool, at, token, confMinAmtCall {}).await?;
    let floors = view_at(pool, at, token, confFeeFloorsCall {}).await?;
    // PTX-0043's batch: every seller by one order that names none of them as the payee, and below every account's keys by one too
    let sellers: BTreeSet<W> = ask.also.iter().copied().chain([ask.payee]).collect();
    let mut accounts = sellers.clone();
    let (mut tax_account, mut assigned) = ([0; 32], vec![]);
    for s in sellers {
        let seller = Id::from(s);
        let account = view_at(pool, at, token, taxAccountOfCall { seller })
            .await?
            .0;
        accounts.insert(account);
        assigned.push((s, account));
        if s == ask.payee {
            tax_account = account;
        }
    }
    let scale = view_at(pool, at, token, shieldScaleCall {}).await?;

    accounts.extend(ask.fee_payee.into_iter().chain(ask.second));
    accounts.insert(auditor);
    accounts.remove(&[0; 32]);
    let mut parties = vec![];
    for ua in accounts {
        parties.push(party(pool, at, reg, scope, opening, ua).await?);
    }
    let mut kems: Vec<KemKept> = vec![];
    if ask.envelopes.contains(&true) {
        let line = Line::read(pool, at, reg).await?;
        let of = |(s, a): &(W, W)| [(*s, ask.envelopes[0]), (*a, ask.envelopes[1])];
        for (ua, on) in assigned.iter().flat_map(of) {
            if on && ua != [0; 32] && !kems.iter().any(|k| k.ua == ua) {
                kems.push(payment_kem(pool, at, reg, &line, ua).await?);
            }
        }
    }
    let rest = Kept {
        tax_account,
        classes,
        announced,
        min_announced: (min.eta > now).then_some((min.pendingMinAmt, min.eta)),
        min_amt: min.minAmt,
        fee_rate_lo: floors.feeRateLo,
        fee_floor: floors.feeFloor,
        shield_scale: scale.to_string(),
        parties,
        kems,
        ..base
    };
    Ok(Raw {
        rec,
        env,
        rest: Some(rest),
        assigned,
    })
}

/// One build read of `token` on `chain`. `Tax(ReadUnverified)`: [`serve`].
pub(crate) async fn build_read(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ask: &Ask,
) -> Result<Kept, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let transfer = !ask.legs.is_empty();
    if (ask.payee == [0; 32]) != transfer || ask.also.len() > ALSO_MAX {
        return Err(SdkError::Argument);
    }
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let token = Address::from(addr20(&token.to_ascii_lowercase())?);
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let p = &pool;
    let read = |at: At| fetch(p, at, chain, factory, token, ask);
    let (raw, served) = serve(p, ask.majority, read).await?;
    let mut kept = raw.rest.ok_or(SdkError::TokenUncatalogued)?;
    if kept.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    kept.served = served;
    // PTX-0043: an account that is no party leaves the read, once the nodes' whole answers were compared
    let paid = [kept.payee, kept.tax_account];
    let party = |u: &W| {
        let named = [ask.fee_payee, ask.second];
        paid.contains(u) || named.contains(&Some(*u)) || kept.auditor == *u || ask.legs.contains(u)
    };
    kept.parties.retain(|p| party(&p.ua));
    let sealed = |u: &W| paid.iter().zip(ask.envelopes).any(|(p, on)| on && p == u);
    kept.kems.retain(|k| sealed(&k.ua));
    Ok(kept)
}

/// The keys of `ua` alone, as [`build_read`] reads a party's.
async fn party_read(sdk: &Sdk, held: &Kept, ua: W) -> Result<PartyKept, SdkError> {
    let (_, _, pool) = evm(sdk, &held.chain)?;
    let (p, reg, scope) = (&pool, Address::from(held.registry), held.scope());
    let read = |at: At| async move { party(p, &at, reg, scope, held.opening, ua).await };
    Ok(serve(p, held.served != ServedBy::NamedOrDefault, read)
        .await?
        .0)
}

/// `SecondAuditorKeyMissing`: the second auditor `ua` has no key of `class`, which the token reads its keys by; with what it has to
/// register (SAU-0027).
pub(crate) fn no_second_key(ua: &W, class: TokenKeyClass) -> SdkError {
    let registration = match class {
        TokenKeyClass::Registry => "its PQZ key in the registry",
        TokenKeyClass::OffchainShared => {
            "its PQZ key for this chain's tokens of an off-chain verifier, with its opening key"
        }
        TokenKeyClass::OffchainToken { opening: true } => {
            "its PQZ key of this one token, with its opening key"
        }
        TokenKeyClass::OffchainToken { opening: false } => "its PQZ key of this one token",
    };
    SdkError::SecondAuditorKeyMissing(SecondAuditorNoKey {
        ua: hex(ua),
        registration: registration.into(),
    })
}

impl Kept {
    /// `f` over the read as `scaas-ua`'s builder takes it.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&BuildRead) -> R) -> Result<R, SdkError> {
        struct Signed<'a> {
            kind: u16,
            key_data: Vec<u8>,
            kem_pk: Vec<u8>,
            sig: UASig,
            members: Box<Members<'a>>,
            at: Box<MsigAt<'a>>,
            accepted: Box<Accepted<'a>>,
        }
        let recs: Vec<Recs> = self
            .kems
            .iter()
            .map(|k| Recs::of_list(k.records.clone()))
            .collect();
        let mut signed = Vec::with_capacity(recs.len());
        for (k, r) in self.kems.iter().zip(&recs) {
            let (kind, key_data) = r.members(k.ua).unwrap_or_default();
            signed.push(Signed {
                kind,
                key_data,
                kem_pk: bytes(&k.kem_pk)?,
                // one that does not decode verifies as no signature does
                sig: stored_sig(kind, &bytes(&k.sig)?).unwrap_or_default(),
                members: Box::new(|x| r.members(x)),
                at: Box::new(|x, v| r.msig_at(x, v)),
                accepted: Box::new(|x, i| r.accepted(x, i)),
            });
        }
        let payment_kem = self
            .kems
            .iter()
            .zip(&signed)
            .map(|(k, s)| PaymentKemRead {
                ua: k.ua,
                latest: Some(
                    k.version
                        .map_or(KemLatest::NonePublished, KemLatest::Version),
                ),
                record: k.version.map(|version| PaymentKemRecord {
                    version,
                    kem_pk: &s.kem_pk,
                    kem_pk_hash: k.kem_pk_hash,
                    sig: &s.sig,
                    kind: s.kind,
                    key_data: &s.key_data,
                    members: &*s.members,
                    at: &*s.at,
                    accepted: Some(&*s.accepted),
                }),
            })
            .collect();
        let class = self.class();
        let mut parties = Vec::with_capacity(self.parties.len());
        for p in &self.parties {
            let some = |s: &str, on: bool| on.then(|| bytes(s)).transpose();
            let held = p.ptr != [0; 20];
            parties.push(PartyRead {
                ua: p.ua,
                record: Some(KeyRecord {
                    kind: p.kind,
                    version: p.version,
                    ptr: p.ptr,
                    pop_hash: p.pop_hash,
                    proven: p.proven,
                }),
                key: some(&p.key, held)?,
                proof: some(&p.proof, held && !p.proven)?,
                open_kem: some(&p.open_kem, held && class.opening())?,
            });
        }
        let (ua, epoch) = (self.auditor, self.auditor_epoch);
        let r = BuildRead {
            served: self.served.into(),
            chain_uid: self.chain_uid,
            registry: self.registry,
            token: self.token,
            class,
            tax_account: Some(self.tax_account),
            auditor: Some(match self.auditor_mode {
                0 => AuditorRead::Off,
                2 => AuditorRead::Optional { ua, epoch },
                _ => AuditorRead::Required { ua, epoch },
            }),
            terms: Some(TermsRead {
                classes: self.classes.iter().map(TaxClass::from).collect(),
                min_amt: self.min_amt,
                fee_rate_lo: self.fee_rate_lo,
                fee_floor: self.fee_floor,
            }),
            parties,
            payment_kem,
        };
        Ok(f(&r))
    }

    /// The auditor with the version of the key read of it; `None`: the token has none.
    pub(crate) fn auditor_key(&self) -> Option<(W, u64)> {
        let v = self.key_version(&self.auditor)?;
        (self.auditor_mode != 0).then_some((self.auditor, v))
    }

    /// The version of the key read of `ua`; `None`: it was not asked about.
    pub(crate) fn key_version(&self, ua: &W) -> Option<u64> {
        self.parties.iter().find(|p| p.ua == *ua).map(|p| p.version)
    }

    /// The version of the second auditor `ua`'s key where the token reads it. `SecondAuditorKeyMissing`: it has none of the token's
    /// class there, or one the registry of a token that checks the proofs itself has not checked (SAU-0004, SAU-0027).
    pub(crate) fn second_version(&self, ua: &W) -> Result<u64, SdkError> {
        let p = self.parties.iter().find(|p| p.ua == *ua);
        let p = p.ok_or(SdkError::Internal)?;
        match self.usable(p) {
            true => Ok(p.version),
            false => Err(no_second_key(ua, self.class())),
        }
    }

    /// Whether the token reads the key of `p`: one of its class, which the registry checked where the token checks the proofs itself.
    fn usable(&self, p: &PartyKept) -> bool {
        let held = p.ptr != [0; 20];
        match self.class() {
            TokenKeyClass::Registry => held && p.proven,
            c => held && (!c.opening() || p.open_kem.len() > 2),
        }
    }

    /// `ReceiverUnregistered`: one of `to` has no key the token reads, so nothing can be credited to it; the zero account is none of them.
    pub(crate) fn registered(&self, to: &[W]) -> Result<(), SdkError> {
        let has = |ua: &W| self.parties.iter().any(|p| p.ua == *ua && self.usable(p));
        match to.iter().all(|ua| *ua == [0; 32] || has(ua)) {
            true => Ok(()),
            false => Err(SdkError::ReceiverUnregistered),
        }
    }

    /// What the token's floors make certain of a hidden fee: `feeFloor + feeRateLo * minAmt / 10^6` (PPX-0061).
    pub(crate) fn fee_floor_at_least(&self) -> u64 {
        let by_rate = u128::from(self.fee_rate_lo) * u128::from(self.min_amt) / 1_000_000;
        let least = by_rate.saturating_add(self.fee_floor.into());
        u64::try_from(least).unwrap_or(u64::MAX)
    }

    pub(crate) fn class(&self) -> TokenKeyClass {
        match (self.verify_mode, self.own_key) {
            (0, _) => TokenKeyClass::Registry,
            (_, false) => TokenKeyClass::OffchainShared,
            (_, true) => TokenKeyClass::OffchainToken {
                opening: self.opening,
            },
        }
    }

    /// Whether the read holds the payment's hidden-fee payee and the payment keys its envelopes need, by the agreement it asks.
    pub(crate) fn holds(&self, ask: &Ask) -> bool {
        let party = |ua: &W| self.parties.iter().any(|p| p.ua == *ua);
        let kem = |ua: &W| self.kems.iter().any(|k| k.ua == *ua);
        (!ask.majority || self.served != ServedBy::NamedOrDefault)
            && ask.fee_payee.as_ref().is_none_or(party)
            && self.second == ask.second
            && (!ask.envelopes[0] || kem(&self.payee))
            && (!ask.envelopes[1] || self.tax_account == [0; 32] || kem(&self.tax_account))
    }

    /// The accounts whose items `self` holds and `o` holds others of, and the terms that differ, by name with both values.
    fn changes(&self, o: &Kept) -> Vec<PqzTaxChange> {
        let mut out = vec![];
        let mut one = |item: String, was: String, now: String| {
            if was != now {
                out.push(PqzTaxChange { item, was, now });
            }
        };
        let json = |v: &[TaxClassView]| serde_json::to_string(v).unwrap_or_default();
        one("classes".into(), json(&self.classes), json(&o.classes));
        for (item, was, now) in [
            ("min_amt", self.min_amt, o.min_amt),
            ("fee_rate_lo", self.fee_rate_lo.into(), o.fee_rate_lo.into()),
            ("fee_floor", self.fee_floor, o.fee_floor),
            (
                "auditor_mode",
                self.auditor_mode.into(),
                o.auditor_mode.into(),
            ),
            ("proof_store", self.proof_store.into(), o.proof_store.into()),
        ] {
            one(item.into(), was.to_string(), now.to_string());
        }
        one(
            "tax_account".into(),
            hex(&self.tax_account),
            hex(&o.tax_account),
        );
        one("auditor".into(), hex(&self.auditor), hex(&o.auditor));
        let second = |k: &Kept| k.second.map_or("-".into(), |u| hex(&u));
        one("second_auditor".into(), second(self), second(o));
        one(
            "shield_scale".into(),
            self.shield_scale.clone(),
            o.shield_scale.clone(),
        );
        one(
            "key_class".into(),
            format!("{:?}", self.class()),
            format!("{:?}", o.class()),
        );
        let ids = |a: BTreeSet<W>, b: BTreeSet<W>| a.into_iter().chain(b).collect::<BTreeSet<W>>();
        let of = |k: &Kept| k.parties.iter().map(|p| p.ua).collect();
        for ua in ids(of(self), of(o)) {
            let v = |k: &Kept| {
                let p = k.parties.iter().find(|p| p.ua == ua);
                p.map_or("-".into(), |p| {
                    let key = scaas_ua::keccak256(format!("{}{}", p.key, p.open_kem).as_bytes());
                    format!("version {} {}", p.version, hex(&key))
                })
            };
            one(format!("key {}", hex(&ua)), v(self), v(o));
        }
        let of = |k: &Kept| k.kems.iter().map(|p| p.ua).collect();
        for ua in ids(of(self), of(o)) {
            let v = |k: &Kept| {
                let p = k.kems.iter().find(|p| p.ua == ua);
                p.map_or("-".into(), |p| match p.version {
                    None => "none".into(),
                    Some(n) => format!(
                        "version {n} {}",
                        hex(&scaas_ua::keccak256(p.kem_pk.as_bytes()))
                    ),
                })
            };
            one(format!("payment key {}", hex(&ua)), v(self), v(o));
        }
        out
    }

    /// The scope the parties' keys are registered under; `None`: the registry key.
    fn scope(&self) -> Option<Address> {
        (self.verify_mode == 1).then_some(if self.own_key {
            Address::from(self.token)
        } else {
            Address::ZERO
        })
    }

    /// The record with `p` in place of what it held of that account: a relayer change asks about the new relayer alone.
    fn with_party(mut self, p: PartyKept) -> Self {
        self.parties.retain(|x| x.ua != p.ua);
        self.parties.push(p);
        self
    }
}

/// A payment's kept read with what waits for the person, and the operations built from it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub read: Kept,
    /// what the payment's last build asked
    pub ask: Ask,
    /// a later read whose changes the person has not confirmed: nothing is built meanwhile
    pub proposed: Option<Kept>,
    /// the statement salts of the payments built from this record, public once sent: which operations are this payment's
    pub salts: Vec<String>,
    /// how many of them a later whole read has answered for
    pub answered: usize,
    /// how many `proposed` answers for once it is confirmed
    pub answers: usize,
    /// of a payment from the pool
    #[serde(default)]
    pub pool: Option<super::pqz_pool::tax_pay::Side>,
}

/// The name of the payment `payment` to `payee`, on its record and on each of its operations: one for every account, chain and token
/// of the seed. Keyed from the seed, so it says nothing of the id nor of the payee. A Zether payment of the same id is another
/// payment.
fn pay_name(seed: &OpenSeed, payment: &str, payee: &W) -> Result<String, SdkError> {
    let of = [b"payment/", &payee[..], payment.as_bytes()].concat();
    Ok(format!("pqz:{}", keyed(seed, &of)?))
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
    let h = seed.wallet.pqz_pool_spend([0; 32])?;
    let name = hex(&h.pool_store_name(&PqzPoolRecordScope::Ua, of)?);
    Ok(name.trim_start_matches("0x").to_owned())
}

/// PQP-0112's record type of what a payer keeps of a payment: of a balance's under the UA's scope.
const PAID_RECORD: u8 = 2;

/// The place of one payment's record and the text it held when it was read: every write of it is against that text, under the
/// store's lock, so of two calls that read the same one the second to write is refused.
pub(crate) struct Slot {
    pub name: String,
    /// the text that was there, of a lost record too
    pub was: Option<String>,
    /// the paying account's own handle, which seals its records
    h: PqzPoolSpend,
}

impl Slot {
    /// The slot of the payment `payment` of the account `ua` to `payee` and the record in it; one that does not open, another
    /// account's or another payment's, is a lost record: read again.
    pub(crate) async fn load(
        sdk: &Sdk,
        (seed, ua): (&OpenSeed, W),
        payment: &str,
        payee: &W,
    ) -> Result<(Slot, Option<Record>), SdkError> {
        let name = pay_name(seed, payment, payee)?;
        let h = seed.wallet.pqz_pool_spend(ua)?;
        let v = state::kept_tax(sdk, &name).await?;
        let mut held = None;
        if let Some(s) = v.as_ref().and_then(Value::as_str) {
            let open = h.pool_record_open(PAID_RECORD, &PqzPoolRecordScope::Ua, s);
            held = match open.map_err(SdkError::from) {
                Ok(b) => serde_json::from_slice::<(String, Record)>(&b).ok(),
                Err(e) if e.code() == "Argument" => None,
                Err(e) => return Err(e),
            };
        }
        let r = held.filter(|(of, _)| *of == name).map(|(_, r)| r);
        let was = v.map(|v| v.to_string());
        Ok((Slot { name, was, h }, r))
    }

    /// `r` as `sdk.state` keeps it: sealed, with the payment's name in it.
    pub(crate) fn seal(&self, r: &Record) -> Result<Value, SdkError> {
        let plain = super::json_bytes(&(&self.name, r))?;
        let of = &PqzPoolRecordScope::Ua;
        Ok(self.h.pool_record_seal(PAID_RECORD, of, &plain)?.into())
    }

    /// Writes `r` in the place of what was read or written here last. `PreparedStale`, nothing written: another call wrote since.
    pub(crate) async fn keep(&mut self, sdk: &Sdk, r: &Record) -> Result<(), SdkError> {
        let v = self.seal(r)?;
        state::keep_tax(sdk, &self.name, self.was.as_deref(), &v).await?;
        self.was = Some(v.to_string());
        Ok(())
    }
}

impl Record {
    pub(crate) fn new(read: Kept, ask: Ask) -> Self {
        Self {
            read,
            ask,
            proposed: None,
            salts: vec![],
            answered: 0,
            answers: 0,
            pool: None,
        }
    }
}

/// One value of a payment's build read that is no longer what it was.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxChange {
    /// `classes`, `min_amt`, `fee_rate_lo`, `fee_floor`, `tax_account`, `auditor`, …, or `key <ua>`, `payment key <ua>`
    pub item: String,
    /// `-`: not held before
    pub was: String,
    pub now: String,
}

// CLI-SDK-0002: the word is a hash without a salt over the payment's parties, from which they can be guessed
crate::text::name_only!(PqzTaxReread);

/// A new build read of a payment: what changed, and the word that confirms it.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTaxReread {
    /// empty: nothing changed, and there is nothing to confirm
    pub changes: Vec<PqzTaxChange>,
    /// what [`super::Confidential::pqz_tax_confirm`] takes once the person has seen `changes`
    pub confirm: String,
}

/// [`super::Confidential::pqz_tax_reread`] for the account `ua` of `seed`; `scanned`: the block of the latest scan that showed the pool
/// payment's landed record, which no whole read may be older than.
pub(crate) async fn reread(
    sdk: &Sdk,
    (seed, ua): (&OpenSeed, W),
    payment: &str,
    payee: &str,
    fee_payee: Option<String>,
    scanned: u64,
) -> Result<PqzTaxReread, SdkError> {
    let to = w32(payee)?;
    let (mut slot, r) = Slot::load(sdk, (seed, ua), payment, &to).await?;
    let mut r = r.ok_or(SdkError::Argument)?;
    // a relayer's keys join what already waits, and answer for no refusal
    let held = match &fee_payee {
        Some(_) => r.proposed.clone().unwrap_or_else(|| r.read.clone()),
        None => r.read.clone(),
    };
    let answers = match (&fee_payee, &r.proposed) {
        (None, _) => r.salts.len(),
        (Some(_), Some(_)) => r.answers,
        (Some(_), None) => r.answered,
    };
    let token = hex(&held.token);
    let now = match &fee_payee {
        Some(ua) => {
            let ua = w32(ua)?;
            r.ask.fee_payee = Some(ua);
            let p = party_read(sdk, &held, ua).await?;
            held.clone().with_party(p)
        }
        None => {
            let now = build_read(sdk, &held.chain, &token, &r.ask).await?;
            super::pqz_pool::tax::as_late(&now, scanned)?;
            now
        }
    };
    let changes = r.read.changes(&now);
    let confirm = if changes.is_empty() {
        r.read = now;
        r.proposed = None;
        r.answered = answers;
        String::new()
    } else {
        let c = confirm_word(&now)?;
        r.proposed = Some(now);
        r.answers = answers;
        c
    };
    slot.keep(sdk, &r).await?;
    Ok(PqzTaxReread { changes, confirm })
}

/// [`super::Confidential::pqz_tax_confirm`] for the account `ua` of `seed`.
pub(crate) async fn confirmed(
    sdk: &Sdk,
    (seed, ua): (&OpenSeed, W),
    payment: &str,
    payee: &str,
    confirm: &str,
) -> Result<(), SdkError> {
    let to = w32(payee)?;
    let (mut slot, r) = Slot::load(sdk, (seed, ua), payment, &to).await?;
    let mut r = r.ok_or(SdkError::Argument)?;
    let now = r.proposed.take().ok_or(SdkError::Argument)?;
    if confirm_word(&now)? != confirm {
        return Err(SdkError::Argument);
    }
    r.read = now;
    r.answered = r.answers;
    slot.keep(sdk, &r).await
}

fn confirm_word(k: &Kept) -> Result<String, SdkError> {
    let b = serde_json::to_vec(k).map_err(|_| SdkError::Internal)?;
    Ok(hex(&scaas_ua::keccak256(&b)))
}

impl super::Confidential {
    /// Reads anew what the taxed payment `payment` of the account `signer` to `payee` is built from, as its last build asked it
    /// (its relayer, envelopes and agreement), after a refusal that named a changed value, after a landed state showed one, or for
    /// a relayer that asks its hidden fee to `fee_payee` (then that account's keys alone; the rest of the record stays as it was).
    /// What changed is returned and waits: no build of this payment encrypts to it before [`Self::pqz_tax_confirm`]. `Argument`: no such payment is kept.
    pub async fn pqz_tax_reread(
        &self,
        signer: KeyRef,
        payment: String,
        payee: String,
        fee_payee: Option<String>,
    ) -> Result<PqzTaxReread, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (ua, seed, ..) = holder_ua(&sdk, &signer)?;
                reread(&sdk, (&seed, ua), &payment, &payee, fee_payee, 0).await
            })
            .await
    }

    /// The person saw the changes [`Self::pqz_tax_reread`] returned with `confirm`: the payment is built from the new read from
    /// now on. `Argument`: nothing waits, or another read does.
    pub async fn pqz_tax_confirm(
        &self,
        signer: KeyRef,
        payment: String,
        payee: String,
        confirm: String,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (ua, seed, ..) = holder_ua(&sdk, &signer)?;
                confirmed(&sdk, (&seed, ua), &payment, &payee, &confirm).await
            })
            .await
    }
}
