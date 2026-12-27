// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's side of the receiving calls (PQZ anonymity L4 Tasks 13 to 16; PQP-0116's request, dedication, published-request,
//! payment KEM and first-receive rows, PQP-0117): the calls are [`crate::confidential::receive`]'s, for both pools; here is how this
//! one names, seals, numbers and issues, and the request a view handle issues. UNAUDITED.
use super::door::{free, Handle, Pool, Tier, FAMILY, W};
use super::keys::Current;
use super::pages::Reader;
use super::records::{open_bytes, record, seal, seal_bytes, Kind, Name, Pqz, PqzShelf};
use super::request::{self, Dedicated, Dedications, IssueRead, KeyRecord, Publish, VersionUse};
use super::scan::{word32, On, DEDICATIONS};
use super::viewkey::{PqzAnonVersion, PqzAnonVersionUse, PqzAnonViewKey};
use crate::confidential::pool_shelf::{begin_again, names, replace};
use crate::confidential::receive::{
    self, change, facts, group_id, listed, next, owes, prepare, quote, resume, submit,
    AnonDedication, AnonOwed, AnonPaymentNotice, AnonReceive, AnonReceiveCall, AnonReceiveRequest,
    AnonReceiveTerm, AnonReceived, Me, Pair, Publishes, Receives,
};
use crate::op::{addr20, evm, final_block, hex, unhex, SubmitQuote};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use alloy::rpc::types::Filter;
use scaas_ua::facade::pqz_pool::{PqzPoolHandles, PqzPoolRecordScope};
use scaas_ua::ua_portable::PaymentRequestRecord;
use scaas_ua::wallet::UaKey;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroizing;

/// What an issuance reads of the token.
pub(crate) use super::pages::Issuance;

impl Issuance {
    /// The hidden payout's bundle and the record it is held to.
    fn bundle(&self) -> Result<Option<(Value, KeyRecord)>, SdkError> {
        let Some(c) = &self.own else {
            return Ok(None);
        };
        let Current {
            scope,
            version,
            key,
            open_kem,
        } = c;
        let mut b = json!({"scope": hex(&[*scope]), "version": hex(&version.to_be_bytes()), "pqzKey": hex(&key.0),
            "pqzKeyHash": hex(&key.1)});
        if *scope != 1 {
            super::door::set(&mut b, "openKemHash", hex(&open_kem.1).into())?;
            if !open_kem.0.is_empty() {
                super::door::set(&mut b, "openKem", hex(&open_kem.0).into())?;
            }
        }
        let record = KeyRecord {
            scope: *scope,
            version: *version,
            pqz_key_hash: key.1,
            open_kem_hash: open_kem.1,
        };
        Ok(Some((b, record)))
    }
}

fn scope(pair: &Pair) -> PqzPoolRecordScope {
    PqzPoolRecordScope::Pool {
        chain_uid: pair.0,
        token: pair.1,
    }
}

fn kind_of(kind: u8) -> Result<Kind, SdkError> {
    Kind::of(kind).ok_or(SdkError::Internal)
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Receives for Pqz {
    const FAMILY: u8 = FAMILY;
    const PENDING: u8 = Kind::Published as u8;
    const OWED: u8 = Kind::OwedStep as u8;
    const LIST: (u8, &'static str) = (Kind::Dedications as u8, DEDICATIONS);
    const EVERY_REQUEST: bool = true;
    type Handle = Handle;
    type List = Dedications;
    type Token = Issuance;

    fn handle(set: &OpenSeed, ua: &W, _: &Pair) -> Result<Handle, SdkError> {
        Ok(Handle::Spend(set.wallet.pqz_pool_spend(*ua)?))
    }

    fn record(kind: u8, key: String) -> Name {
        Name::Record { kind, key }
    }

    fn record_key(n: &Name, kind: u8) -> Option<&str> {
        match n {
            Name::Record { kind: k, key } if *k == kind => Some(key),
            _ => None,
        }
    }

    fn seal_record(h: &Handle, pair: &Pair, kind: u8, plain: &[u8]) -> Result<String, SdkError> {
        seal_bytes(h, kind_of(kind)?, &scope(pair), plain)
    }

    fn open_record(
        h: &Handle,
        pair: &Pair,
        kind: u8,
        sealed: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        open_bytes(h, kind_of(kind)?, &scope(pair), sealed)
    }

    /// The wallet that publishes the UA's first version on every registry it uses knows them all, and issued every request.
    fn publishes(mut list: Dedications, p: &Publishes<'_>) -> Result<Dedications, SdkError> {
        if !list.confirmed {
            if p.any {
                return Err(SdkError::KemDedicationsUnconfirmed);
            }
            list = Dedications::first();
        }
        if p.v1_missing {
            list = list.publish(1, None, false)?;
        }
        match p.pairs.as_deref() {
            Some([pool]) => list.publish(p.version, Some(*pool), p.listed),
            // one pool over all chains (PQP-0126)
            Some(_) => Err(SdkError::KemVersionDedicated),
            // a version of its own published before under a dedication keeps it
            None if p.listed || matches!(list.what(p.version), VersionUse::Dedicated(_)) => {
                Ok(list)
            }
            None => list.publish(p.version, None, false),
        }
    }

    fn may_issue(list: &Dedications, pair: &Pair, version: u64) -> Result<(), SdkError> {
        list.may_issue(Tier::Spend, pair, version, &[])
    }

    async fn token(
        sdk: &Sdk,
        chain: &str,
        ua: W,
        pair: Pair,
        offers: bool,
    ) -> Result<Issuance, SdkError> {
        issuance(sdk, chain, ua, pair, offers).await
    }

    async fn index(
        h: &Handle,
        at: &PqzShelf<'_>,
        published: &[(u64, u32)],
        of: (u64, Option<u32>),
        take: bool,
    ) -> Result<u32, SdkError> {
        index(h, at, published, of, take).await
    }

    fn issue(h: &Handle, t: &Issuance, of: (u64, u32), registered: &W) -> Result<Value, SdkError> {
        issue(h, t, of, registered)
    }

    fn sign_request(
        h: &Handle,
        t: &Issuance,
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &W,
    ) -> Result<Vec<u8>, SdkError> {
        let p = Publish {
            ua: &r.ua,
            token: &t.token,
            request: &json!({"aK": hex(&r.a_k)}),
            version: r.kem_version,
            k: r.k,
            count: r.seq,
            kem_pk_hash: *registered,
            unnamed_key: r.kem_pk_hash == [0; 32],
            reads_agreed: true,
        };
        unhex(&request::sign_published(h, Tier::Spend, key, &p)?.1)
    }
}

/// The token of an issuance and, where it `offers` a hidden payout, the UA's own current keys: one read under the rule of a read a
/// decryption depends on.
async fn issuance(
    sdk: &Sdk,
    chain: &str,
    ua: W,
    (chain_uid, token): Pair,
    offers: bool,
) -> Result<Issuance, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let r = Reader {
        pool: &pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid,
        token: Address::from(token),
        ua,
    };
    r.issuance(final_block(&chain_profile), offers).await
}

pub(super) fn issue(
    h: &Handle,
    t: &Issuance,
    (version, k): (u64, u32),
    registered: &W,
) -> Result<Value, SdkError> {
    let bundle = t.bundle()?;
    let read = IssueRead {
        kem_pk_hash: *registered,
        record: bundle.as_ref().map(|(_, r)| *r),
        reads_agreed: true,
    };
    let bundle = bundle.as_ref().map(|(b, _)| b);
    request::issue(h, &t.token, version, k, &read, bundle)
}

/// The `(version, k)` a kept item says is used: a request issued here, or the highest a scan or an imported opening saw.
pub(crate) fn used(n: &Name) -> Option<(u64, u32)> {
    match n {
        Name::Used { version, k } => Some((*version, *k)),
        n => issued(n),
    }
}

/// The `(version, k)` of the request a kept record is of.
pub(crate) fn issued(n: &Name) -> Option<(u64, u32)> {
    let (v, k) = Pqz::record_key(n, Kind::Issued as u8)?.split_once('-')?;
    Some((v.parse().ok()?, k.parse().ok()?))
}

/// The index of the next request of the pool `at` keeps the items of, on the handle `h`: `k`, or the one above every index of the
/// version used (PQP-0117). `Argument`: a `k` not above them, which would give one address to two payers. With `take` it is kept
/// as issued before it is returned, once.
async fn index(
    h: &Handle,
    at: &PqzShelf<'_>,
    published: &[(u64, u32)],
    (version, k): (u64, Option<u32>),
    take: bool,
) -> Result<u32, SdkError> {
    let kept = names(at).await?;
    let seen = kept.iter().filter_map(used);
    let next = request::next_k(version, seen.chain(published.iter().copied()))?;
    let k = k.unwrap_or(next);
    if k < next {
        return Err(SdkError::Argument);
    }
    if take {
        // the index says the pool; the record its type's scope wants
        let of = &at.key.1;
        let name = record(Kind::Issued, &format!("{version}-{k}"));
        replace(at, &name, |was| match was {
            None => Ok((seal(h, Kind::Issued, of, &(version, k))?, ())),
            Some(_) => Err(SdkError::StoreConflict),
        })
        .await?;
    }
    Ok(k)
}

/// A UA's payment KEM versions and what each is for on one chain.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqzAnonVersions {
    pub versions: Vec<PqzAnonVersion>,
    pub notice: AnonPaymentNotice,
}

fn dedicated(e: &AnonDedication) -> Result<Dedicated, SdkError> {
    Ok(Dedicated {
        pool: (
            word32(&e.chain_uid)?,
            addr20(&e.token.to_ascii_lowercase())?,
        ),
        version: e.version,
    })
}

/// The blocks the UA's versions landed at on `chain`, from its own `UAPaymentKemSet` events: display data alone (PQP-0092's Change
/// of 2026-12-09), nothing where the logs are not served. The filter names that UA and no other.
async fn points(sdk: &Sdk, chain: &str, ua: W) -> BTreeMap<u64, u64> {
    let Ok((registry, pool)) = crate::line::bound(sdk, chain) else {
        return BTreeMap::new();
    };
    let mut family = [0; 32];
    family[31] = FAMILY;
    let filter = Filter::new()
        .address(registry)
        .event("UAPaymentKemSet(bytes32,uint8,uint64,bytes32)")
        .topic1(B256::from(ua))
        .topic2(B256::from(family));
    let logs = pool.logs_back(filter, u64::MAX).await.unwrap_or_default();
    let of = |l: &alloy::rpc::types::Log| {
        let v = l.topics().get(3)?.last_chunk().copied()?;
        Some((u64::from_be_bytes(v), l.block_number?))
    };
    logs.iter().filter_map(of).collect()
}

async fn versions(me: &Me<'_, Pqz>) -> Result<PqzAnonVersions, SdkError> {
    let (uid, token) = me.pair;
    let f = facts::<Pqz>(me.sdk, &me.req.chain, me.ua, token).await?;
    let list = me.list().await?;
    let here = |v: &u64| matches!(list.what(*v), VersionUse::Dedicated(p) if p.0 == uid);
    let landed = match f.order.iter().any(here) {
        true => points(me.sdk, &me.req.chain, me.ua).await,
        false => BTreeMap::new(),
    };
    let shared = |v: &&u64| list.what(**v) == VersionUse::Shared;
    let version = |version: &u64| PqzAnonVersion {
        version: *version,
        outside: me.kem_pk_hash(*version).ok() != f.versions.get(version).copied(),
        used: match list.what(*version) {
            VersionUse::Dedicated((chain_uid, token)) => PqzAnonVersionUse::Dedicated {
                chain_uid: hex(&chain_uid),
                token: hex(&token),
                point: landed.get(version).copied().filter(|_| here(version)),
                // of its own chain's list alone: another's says nothing of when it began there
                earlier: match here(version) {
                    true => {
                        let before = f.order.iter().take_while(|v| *v != version);
                        before.filter(shared).copied().collect()
                    }
                    false => vec![],
                },
            },
            VersionUse::Shared => PqzAnonVersionUse::Shared,
            VersionUse::Unconfirmed => PqzAnonVersionUse::Unconfirmed,
        },
    };
    Ok(PqzAnonVersions {
        versions: f.order.iter().map(version).collect(),
        notice: me.notice(&f).await?.0,
    })
}

/// `payee`'s latest published request for `token` on `chain`, verified (ZAP-0054's payer rule), in PQP-0092's named fields without a
/// bundle: note-only. `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`.
pub(crate) async fn published(
    sdk: &Sdk,
    chain: &str,
    payee: W,
    token: [u8; 20],
) -> Result<Value, SdkError> {
    let (uid, _, mut body) = receive::published(sdk, chain, FAMILY, payee, token).await?;
    let t = issuance(sdk, chain, payee, (uid, token), false).await?;
    super::door::set(&mut body, "token", t.token.json())?;
    let mut v = free("poolPublishedRequest", &body, &PqzPoolHandles::default())?;
    // ponytail: every structure of an `msig` payee within one call's bounds, as the Zether pool's; `carry` takes a longer chain
    v.get_mut("request")
        .map(Value::take)
        .ok_or(SdkError::AnonRequestUnverified)
}

/// `pqz_anon_request` on the imported handle `view` for its pool of `token` (PQP-0126), what refuses it before a read first: its
/// `check` not compared, a version's key whose entries do not name the pool. `AnonTierRefused`: version 1 or `version` is not
/// registered on the chain, and a view handle publishes none.
async fn view_request(
    sdk: &Sdk,
    view: &PqzAnonViewKey,
    token: &str,
    (version, k): (u64, Option<u32>),
    offers: bool,
) -> Result<Value, SdkError> {
    let state = view.kept();
    state.compared()?;
    let r = view.request(token.to_owned(), None);
    let on = On::of(sdk, &r, view.handle(), state.tier)?;
    let pool: Pool = (on.chain_uid, on.token);
    let list = &state.dedications;
    list.before_reads(state.tier, &pool, version)?;
    let f = facts::<Pqz>(sdk, &r.chain, on.who.ua, on.token).await?;
    let hash = f
        .versions
        .get(&version)
        .filter(|_| f.versions.contains_key(&1));
    let hash = hash.ok_or(SdkError::AnonTierRefused)?;
    list.may_issue(state.tier, &pool, version, &f.order)?;
    let t = issuance(sdk, &r.chain, on.who.ua, pool, offers).await?;
    let k = index(view.handle(), &on.at, &f.requests, (version, k), false).await?;
    let out = issue(view.handle(), &t, (version, k), hash)?;
    index(view.handle(), &on.at, &f.requests, (version, Some(k)), true).await?;
    Ok(out)
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl crate::confidential::Confidential {
    /// Plans the publication of the payment KEM version `req.version` (PQP-0116), dedicated to `req.token` or shared: version 1 first
    /// on a UA without it; with a published or pending request of the token under another version, its republication. Nothing is
    /// signed. `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`, `SubmitPathNone`, `WalletLocked`, a read's failure.
    pub async fn pqz_anon_publish_kem(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        self.pqz_receive(AnonReceiveCall::PublishKem, req).await
    }

    /// Plans a payment request under `req.version`: the versions missing first, then the request itself, issued by the submit of its
    /// step once its version's record is final. As [`Self::pqz_anon_publish_kem`]; `Argument`: a `k` no longer unused;
    /// `PayoutBundleNotCurrent`: `req.hidden_payout` on a UA without a key at the token's scope.
    pub async fn pqz_anon_request(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        self.pqz_receive(AnonReceiveCall::Request, req).await
    }

    /// Plans the registry's `setPaymentRequest`: as [`Self::pqz_anon_request`], the request signed and landed on the registry, from
    /// which anyone pays the UA by its id alone. Note-only.
    pub async fn pqz_anon_publish_request(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        self.pqz_receive(AnonReceiveCall::PublishRequest, req).await
    }

    async fn pqz_receive(
        &self,
        call: AnonReceiveCall,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { prepare::<Pqz>(&sdk, call, &req, group_id()?).await })
            .await
    }

    /// The quote of the registry write the plan's first step sends; `None`: the step sends nothing.
    pub async fn pqz_anon_receive_quote(
        &self,
        plan: Arc<AnonReceive>,
    ) -> Result<Option<SubmitQuote>, SdkError> {
        quote(&self.sdk, &plan).await
    }

    /// Signs and sends the plan's first step, `terms` the plan's own as the user confirmed them; the later steps are owed under
    /// [`AnonReceived::owed`]. `ConfirmationMissing`: other terms; `PreparedUnknown`: the steps changed since the plan was shown, it
    /// was submitted before, or it is another pool's.
    pub async fn pqz_anon_receive_submit(
        &self,
        plan: Arc<AnonReceive>,
        quote: Option<SubmitQuote>,
        terms: Vec<AnonReceiveTerm>,
    ) -> Result<AnonReceived, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { submit::<Pqz>(&sdk, &plan, quote, &terms).await })
            .await
    }

    /// The calls of `req`'s UA whose later steps wait; reads nothing from the chain.
    pub async fn pqz_anon_receive_owed(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Vec<AnonOwed>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { owes::<Pqz>(&sdk, &req).await })
            .await
    }

    /// The next step of the owed call `group` as a plan to show and submit; `None`: it waits still, or its write ended without a
    /// record and nothing is owed any more.
    pub async fn pqz_anon_receive_next(
        &self,
        req: AnonReceiveRequest,
        group: String,
    ) -> Result<Option<Arc<AnonReceive>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { next::<Pqz>(&sdk, &req, &group).await })
            .await
    }

    /// The next step of the owed call `group` signed and sent on the confirmation this process holds from the call's own submit (an
    /// unlock within the session). `ConfirmationMissing`: after a restart, the step is planned by [`Self::pqz_anon_receive_next`],
    /// shown and confirmed again.
    pub async fn pqz_anon_receive_resume(
        &self,
        req: AnonReceiveRequest,
        group: String,
    ) -> Result<Option<AnonReceived>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { resume::<Pqz>(&sdk, &req, &group).await })
            .await
    }

    /// `payee`'s latest published request for `token`, verified, as PQP-0092's named fields in JSON text. `AnonRequestNone`,
    /// `AnonRequestUnverified`, `KemHashMismatch`; a read's failure.
    pub async fn pqz_anon_published_request(
        &self,
        chain: String,
        payee: String,
        token: String,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let (payee, token) = (word32(&payee)?, addr20(&token.to_ascii_lowercase())?);
                Ok(published(&sdk, &chain, payee, token).await?.to_string())
            })
            .await
    }

    /// What each payment KEM version of `req`'s UA is for on `req.chain`, and the payment notice of `req.token`.
    pub async fn pqz_anon_versions(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<PqzAnonVersions, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { versions(&Me::of(&sdk, &req).await?).await })
            .await
    }

    /// Confirms the dedications of `req`'s UA (PQP-0116, PQP-0126), `entries` as the user was shown them: a version the registries
    /// list and no entry names is a shared one. `Argument`: an entry that does not hold, 1,025 of them.
    pub async fn pqz_anon_dedications_confirm(
        &self,
        req: AnonReceiveRequest,
        entries: Vec<AnonDedication>,
    ) -> Result<PqzAnonVersions, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let me = Me::<Pqz>::of(&sdk, &req).await?;
                let l = listed::<Pqz>(&sdk, me.ua, me.pair.1).await?;
                let entries: Vec<_> = entries.iter().map(dedicated).collect::<Result<_, _>>()?;
                // it names the whole list, so one whose index is refused begins again here
                begin_again(&me.ua_at).await?;
                let of = |d: Dedications| d.confirm(Tier::Spend, &entries, &l);
                change(&me.ua_at, &me.h, &me.pair, of).await?;
                versions(&me).await
            })
            .await
    }

    /// A payment request of the pool of `token` under `version`, issued by the imported handle `view` (PQP-0126), as PQP-0092's named
    /// fields in JSON text. `ViewKeyCheckUnconfirmed`, `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `AnonTierRefused`: a version
    /// is to be published first; `Argument`: a `k` no longer unused.
    pub async fn pqz_anon_view_request(
        &self,
        view: Arc<PqzAnonViewKey>,
        token: String,
        version: u64,
        k: Option<u32>,
        hidden_payout: bool,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let r = view_request(&sdk, &view, &token, (version, k), hidden_payout).await?;
                Ok(r.to_string())
            })
            .await
    }

    /// [`Self::pqz_anon_dedications_confirm`] on an imported handle: the entries are held to what its key carried, nothing is kept and
    /// no version's use changes.
    pub async fn pqz_anon_view_dedications_confirm(
        &self,
        view: Arc<PqzAnonViewKey>,
        entries: Vec<AnonDedication>,
    ) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let l = listed::<Pqz>(&sdk, word32(&view.scope().ua)?, [0; 20]).await?;
                let entries: Vec<_> = entries.iter().map(dedicated).collect::<Result<_, _>>()?;
                let state = view.kept();
                (state.dedications.confirm(state.tier, &entries, &l)).map(|_| ())
            })
            .await
    }
}

#[cfg(all(test, feature = "zether-anon", feature = "vectors"))]
#[path = "receive_tests.rs"]
pub(super) mod tests;
