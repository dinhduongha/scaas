// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's side of the receiving calls (Zether anonymity L4 Tasks 11, 13 and 14; ZAP-0077's payment KEM,
//! payment-request, published-request and first-receive rows; ZAP-0078's owed-step record): the calls are
//! [`crate::confidential::receive`]'s, for both pools; here is how this one names, seals, numbers and issues. UNAUDITED.
use super::pool::{free, on_handle, Door};
use super::pool_dedications::{self as dedications, Held, Listed, ZetherAnonVersionUse};
use super::pool_notes::{open, scanned_k, seal};
use super::pool_store::{get, replace, Name, Shelf, Zether};
use super::receive::{
    self, facts, group_id, next, owes, prepare, quote, resume, submit,
    AnonDedication, AnonOwed, AnonPaymentNotice, AnonReceive, AnonReceiveCall, AnonReceiveRequest,
    AnonReceiveTerm, AnonReceived, Me, Pair, Publishes, Receives,
};
use super::words::W;
use crate::op::{hex, unhex, SubmitQuote};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_pool::cmd::PoolHandles;
use scaas_ua::ua_portable::PaymentRequestRecord;
use scaas_ua::wallet::{UaKey, ZetherPoolSpend};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use zeroize::Zeroizing;

/// ZAP-0053's gap limit: a request's `k` is at most this far above the highest a scanned note of its version used.
const GAP: u32 = 20;
/// `ua-rs`'s record type of the issued indices (ZAP-0074).
const ISSUED: u8 = 3;
/// The spend handle's tier, by its line records' type.
const SPEND: u8 = 8;

impl Receives for Zether {
    const FAMILY: u8 = 1;
    const PENDING: u8 = 5;
    const OWED: u8 = 9;
    const LIST: (u8, &'static str) = (dedications::KIND, "list");
    const EVERY_REQUEST: bool = false;
    type Handle = ZetherPoolSpend;
    type List = Held;
    type Token = ();

    fn handle(
        set: &OpenSeed,
        ua: &W,
        (chain_uid, token): &Pair,
    ) -> Result<ZetherPoolSpend, SdkError> {
        Ok(set.wallet.zether_pool_spend(*ua, *chain_uid, *token)?)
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

    fn seal_record(
        h: &ZetherPoolSpend,
        _: &Pair,
        kind: u8,
        plain: &[u8],
    ) -> Result<String, SdkError> {
        let body = json!({"recordType": kind, "uaScope": of_the_ua(kind), "plaintext": hex(plain)});
        let r = on_handle(h, "poolSealRecord", &body)?;
        let sealed = r.get("record").and_then(Value::as_str);
        Ok(sealed.ok_or(SdkError::Internal)?.to_owned())
    }

    fn open_record(
        h: &ZetherPoolSpend,
        _: &Pair,
        kind: u8,
        sealed: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SdkError> {
        let body = json!({"recordType": kind, "uaScope": of_the_ua(kind), "record": sealed});
        let r = on_handle(h, "poolOpenRecord", &body)?;
        let plain = r.get("plaintext").and_then(Value::as_str);
        Ok(Zeroizing::new(unhex(plain.ok_or(SdkError::Internal)?)?))
    }

    fn publishes(list: Held, p: &Publishes<'_>) -> Result<Held, SdkError> {
        let mut list = list.known_here(p.any)?;
        if p.v1_missing {
            list = list.share(1)?;
        }
        match &p.pairs {
            Some(pairs) => list.dedicate(p.version, pairs, p.listed, p.orders),
            // a version of its own published before under a dedication keeps it
            None if p.listed || !list.pairs(p.version).is_empty() => Ok(list),
            None => list.share(p.version),
        }
    }

    fn may_issue(list: &Held, (chain_uid, token): &Pair, version: u64) -> Result<(), SdkError> {
        list.may_issue(chain_uid, token, version)
    }

    /// Its payouts are its own token's: a request offers none.
    async fn token(_: &Sdk, _: &str, _: W, _: Pair, offers: bool) -> Result<(), SdkError> {
        (!offers).then_some(()).ok_or(SdkError::Argument)
    }

    async fn index(
        h: &ZetherPoolSpend,
        at: &Shelf<'_>,
        _: &[(u64, u32)],
        (version, k): (u64, Option<u32>),
        take: bool,
    ) -> Result<u32, SdkError> {
        index(h, at, SPEND, version, k, take).await
    }

    fn issue(
        h: &ZetherPoolSpend,
        _: &(),
        (version, k): (u64, u32),
        registered: &W,
    ) -> Result<Value, SdkError> {
        issue(h, version, k, registered)
    }

    fn sign_request(
        h: &ZetherPoolSpend,
        _: &(),
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &W,
    ) -> Result<Vec<u8>, SdkError> {
        let body = json!({
            "record": {"ua": hex(&r.ua), "family": r.family, "chainUid": hex(&r.chain_uid), "token": hex(&r.token),
                "seq": r.seq, "kemVersion": r.kem_version, "kemPkHash": hex(&r.kem_pk_hash), "k": r.k, "aK": hex(&r.a_k)},
            "registered": hex(registered),
            "shown": {"chainUid": hex(&r.chain_uid), "token": hex(&r.token), "version": r.kem_version, "k": r.k,
                "kemPkHash": hex(&r.kem_pk_hash), "zeroLimit": r.kem_pk_hash == [0; 32]},
            "count": r.seq,
        });
        let b = super::pool::json_bytes(&body)?;
        let handles = PoolHandles {
            ua: Some(key),
            ..PoolHandles::default()
        };
        let out = h.pool_call("poolSignPaymentRequest", &b, &handles);
        let out = out.map_err(|e| not_own(e.into()))?;
        let v: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
        unhex((v.get("signature").and_then(Value::as_str)).ok_or(SdkError::Internal)?)
    }
}

/// Whether a record type is the UA's, no pool's.
fn of_the_ua(kind: u8) -> bool {
    kind == dedications::KIND || kind == Zether::OWED
}

fn issued_name(version: u64) -> Name {
    Name::Record {
        kind: ISSUED,
        key: format!("issued-{version}"),
    }
}

/// The index of the next request under `version` on the handle `h` whose records `at` keeps: the caller's `k`, or one above
/// every issued one and every one a scanned note used. `Argument`: 0, or more than [`GAP`] above the highest used one,
/// the default too. With `take` it is kept as issued before it is returned.
pub(crate) async fn index<H: Door>(
    h: &H,
    at: &Shelf<'_>,
    tier: u8,
    version: u64,
    k: Option<u32>,
    take: bool,
) -> Result<u32, SdkError> {
    let used = scanned_k(h, at, tier, version).await?;
    let next = |was: Option<&str>| -> Result<(u32, u32), SdkError> {
        let issued: u32 = match was {
            Some(t) => open(h, ISSUED, t)?,
            None => 0,
        };
        let k = match k {
            Some(k) => k,
            None => issued.max(used).checked_add(1).ok_or(SdkError::Argument)?,
        };
        if k == 0 || k > used.saturating_add(GAP) {
            return Err(SdkError::Argument);
        }
        Ok((k, issued.max(k)))
    };
    let name = issued_name(version);
    if !take {
        return Ok(next(get(at, &name).await?.as_deref())?.0);
    }
    replace(at, &name, |was| {
        let (k, top) = next(was)?;
        Ok((seal(h, ISSUED, &top)?, k))
    })
    .await
}

/// ZAP-0053's issuance on `h`: the request form of `(version, k)` under the registry's `kemPkHash`. `KemKeyNotOwn`: that
/// hash is not this seed's.
pub(crate) fn issue<H: Door>(h: &H, version: u64, k: u32, hash: &W) -> Result<Value, SdkError> {
    let body = json!({"version": version, "k": k, "registered": hex(hash)});
    on_handle(h, "poolIssueRequest", &body).map_err(not_own)
}

fn not_own(e: SdkError) -> SdkError {
    match e.code() {
        "KemHashMismatch" => SdkError::KemKeyNotOwn,
        _ => e,
    }
}

/// ZAP-0077's `zether_anon_dedications_confirm` and what it is shown over: the UA's versions on every registry the wallet
/// uses.
pub(super) async fn listed_of(
    sdk: &Sdk,
    ua: W,
    token: [u8; 20],
) -> Result<BTreeMap<W, Listed>, SdkError> {
    let all = receive::listed::<Zether>(sdk, ua, token).await?;
    // ponytail: the publication blocks come from logs, display data alone; read them here when a chain serves them
    let of = |(uid, versions)| {
        let points = BTreeMap::new();
        (uid, Listed { versions, points })
    };
    Ok(all.into_iter().map(of).collect())
}

/// A UA's versions and what each is for on one chain.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ZetherAnonVersions {
    pub versions: Vec<(u64, ZetherAnonVersionUse)>,
    pub notice: AnonPaymentNotice,
    /// the last published version where it is a token's own (ZTX-0004): until a shared one is published after it, whoever is
    /// given its key also reads `payNo` in the envelopes of taxed payments on every other token
    pub taxed_envelopes: Option<u64>,
}

async fn versions(me: &Me<'_, Zether>) -> Result<ZetherAnonVersions, SdkError> {
    let (uid, token) = me.pair;
    let f = facts::<Zether>(me.sdk, &me.req.chain, me.ua, token).await?;
    let notice = me.notice(&f).await?.0;
    let l = Listed {
        versions: f.order,
        points: BTreeMap::new(),
    };
    let versions = me.list().await?.uses(&uid, &l);
    let own = |(_, u): &&(u64, ZetherAnonVersionUse)| {
        matches!(
            u,
            ZetherAnonVersionUse::Dedicated { .. } | ZetherAnonVersionUse::DedicatedElsewhere
        )
    };
    let last = l.versions.last();
    let last = versions.iter().find(|(v, _)| Some(v) == last);
    Ok(ZetherAnonVersions {
        taxed_envelopes: last.filter(own).map(|(v, _)| *v),
        versions,
        notice,
    })
}

// --- the payer's read ---

/// `payee`'s latest published request for `token` on `chain`, verified (ZAP-0054's payer rule), in the form an off-chain
/// request has (ZAP-0055), its chain word the registry's own, read as [`receive::published`] reads it. `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`.
pub(crate) async fn published(
    sdk: &Sdk,
    chain: &str,
    payee: W,
    token: [u8; 20],
) -> Result<Value, SdkError> {
    let (uid, r, mut body) = receive::published(sdk, chain, Zether::FAMILY, payee, token).await?;
    let o = body.as_object_mut().ok_or(SdkError::Internal)?;
    o.insert("chainUid".into(), hex(&uid).into());
    o.insert("token".into(), hex(&token).into());
    let v = free("poolPublishedRequestCheck", &body)?;
    let of = |k: &str| v.get(k).cloned().ok_or(SdkError::Internal);
    let int = |k: &str| of(k)?.as_u64().ok_or(SdkError::Internal);
    let request = json!({"chainUid": hex(&uid), "token": hex(&token), "recipient": of("recipient")?,
        "family": "0x01", "kemVersion": hex(&int("kemVersion")?.to_be_bytes()), "kemPkHash": of("kemPkHash")?,
        "kemPk": hex(&r.kem_pk), "k": hex(&(int("k")? as u32).to_be_bytes()), "aK": of("aK")?});
    request_check(&request, &uid, &token)?;
    Ok(request)
}

/// The terms of the request `v` once it is one of the pool `(chain_uid, token)` (ZAP-0055's checks, by `ua-rs`):
/// `KemHashMismatch`, `AnonRequestForeign`; `Argument`: not a request.
pub(crate) fn request_check(v: &Value, chain_uid: &W, token: &[u8; 20]) -> Result<Value, SdkError> {
    let body = json!({"request": v, "chainUid": hex(chain_uid), "token": hex(token)});
    free("poolRequestCheck", &body)
}

// --- the calls ---

impl super::Confidential {
    /// Plans the publication of the payment KEM version `req.version` (ZAP-0077), dedicated to `req.token` or shared:
    /// version 1 first on a UA without it; with a published or pending request of the token under another version, its
    /// republication. Nothing is signed. `KemVersionDedicated`, `KemDedicationsUnconfirmed`, `KemKeyNotOwn`,
    /// `SubmitPathNone`, `WalletLocked`, a read's failure.
    pub async fn zether_anon_publish_kem(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        self.receive(AnonReceiveCall::PublishKem, req).await
    }

    /// Plans a payment request under `req.version` (ZAP-0077): the versions missing first, then the request itself, issued by
    /// the submit of its step once its version's record is final. As [`Self::zether_anon_publish_kem`]; `Argument`: `k` 0
    /// or more than 20 above the highest a scanned note of the version used.
    pub async fn zether_anon_request(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        self.receive(AnonReceiveCall::Request, req).await
    }

    /// Plans the registry's `setPaymentRequest` (ZAP-0077): as [`Self::zether_anon_request`], the request signed and landed
    /// on the registry, from which anyone pays the UA by its id alone.
    pub async fn zether_anon_publish_request(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        self.receive(AnonReceiveCall::PublishRequest, req)
            .await
    }

    async fn receive(
        &self,
        call: AnonReceiveCall,
        req: AnonReceiveRequest,
    ) -> Result<Arc<AnonReceive>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { prepare::<Zether>(&sdk, call, &req, group_id()?).await })
            .await
    }

    /// The quote of the registry write the plan's first step sends; `None`: the step sends nothing.
    pub async fn zether_anon_receive_quote(
        &self,
        plan: Arc<AnonReceive>,
    ) -> Result<Option<SubmitQuote>, SdkError> {
        quote(&self.sdk, &plan).await
    }

    /// Signs and sends the plan's first step, `terms` the plan's own as the user confirmed them; the later steps are owed
    /// under [`AnonReceived::owed`]. `ConfirmationMissing`: other terms; `PreparedUnknown`: the steps changed since
    /// the plan was shown, or it was submitted before.
    pub async fn zether_anon_receive_submit(
        &self,
        plan: Arc<AnonReceive>,
        quote: Option<SubmitQuote>,
        terms: Vec<AnonReceiveTerm>,
    ) -> Result<AnonReceived, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { submit::<Zether>(&sdk, &plan, quote, &terms).await })
            .await
    }

    /// The calls of `req`'s UA whose later steps wait; reads nothing from the chain.
    pub async fn zether_anon_receive_owed(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<Vec<AnonOwed>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { owes::<Zether>(&sdk, &req).await })
            .await
    }

    /// The next step of the owed call `group` as a plan to show and submit; `None`: it waits still, or its write ended
    /// without a record and nothing is owed any more.
    pub async fn zether_anon_receive_next(
        &self,
        req: AnonReceiveRequest,
        group: String,
    ) -> Result<Option<Arc<AnonReceive>>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { next::<Zether>(&sdk, &req, &group).await })
            .await
    }

    /// The next step of the owed call `group` signed and sent on the confirmation this process holds from the call's own
    /// submit (an unlock within the session). `ConfirmationMissing`: after a restart, the step is planned by
    /// [`Self::zether_anon_receive_next`], shown and confirmed again.
    pub async fn zether_anon_receive_resume(
        &self,
        req: AnonReceiveRequest,
        group: String,
    ) -> Result<Option<AnonReceived>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { resume::<Zether>(&sdk, &req, &group).await })
            .await
    }

    /// `payee`'s latest published request for `token` (ZAP-0077), verified, as ZAP-0055's named fields in JSON text.
    /// `AnonRequestNone`, `AnonRequestUnverified`, `KemHashMismatch`; a read's failure.
    pub async fn zether_anon_published_request(
        &self,
        chain: String,
        payee: String,
        token: String,
    ) -> Result<String, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let payee = unhex(&payee)?.try_into().map_err(|_| SdkError::Argument)?;
                let token = crate::op::addr20(&token.to_ascii_lowercase())?;
                Ok(published(&sdk, &chain, payee, token).await?.to_string())
            })
            .await
    }

    /// What each payment KEM version of `req`'s UA is for on `req.chain`, and the payment notice of `req.token`.
    pub async fn zether_anon_versions(
        &self,
        req: AnonReceiveRequest,
    ) -> Result<ZetherAnonVersions, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { versions(&Me::of(&sdk, &req).await?).await })
            .await
    }

    /// Confirms the dedications of `req`'s UA (ZAP-0077, ZAP-0087), `entries` as the user was shown them: a version the
    /// registries list and no entry names is a shared one. `Argument`: an entry that does not hold, 1,025 of them.
    pub async fn zether_anon_dedications_confirm(
        &self,
        req: AnonReceiveRequest,
        entries: Vec<AnonDedication>,
    ) -> Result<ZetherAnonVersions, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let me = Me::of(&sdk, &req).await?;
                let l = listed_of(&sdk, me.ua, me.pair.1).await?;
                dedications::confirm(&me.ua_at, &me.h, &entries, &l).await?;
                versions(&me).await
            })
            .await
    }
}

#[cfg(test)]
#[path = "pool_receive_tests.rs"]
pub(crate) mod tests;
