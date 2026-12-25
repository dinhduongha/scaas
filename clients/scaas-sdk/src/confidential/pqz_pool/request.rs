// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The payment request and the dedications (PQZ anonymity L4 Tasks 13 and 14, the first receive of Task 15; PQP-0116's request,
//! dedication, published-request and first-receive rows, PQP-0117, PQP-0126 with its Changes of 2026-12-14). The registry shows which
//! payment KEM versions a UA has, never which pool uses which: that is this list, kept sealed by its caller. `scaas-ua` checks a
//! list's form at an export and decides none of these refusals. A version's key is one on every chain, so a version is dedicated
//! to one pool over all chains together. UNAUDITED.
use super::door::{set, Handle, Pool, Tier, Token, FAMILY, W};
use crate::text::hex;
use crate::SdkError;
use scaas_ua::facade::pqz_pool::{PqzPoolHandles, POOL_VIEW_DEDICATIONS_MAX};
use scaas_ua::wallet::UaKey;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// `pool` is dedicated to payment KEM version `version`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dedicated {
    pub pool: Pool,
    pub version: u64,
}

impl Dedicated {
    /// One of the two names what the other names with another partner.
    fn against(&self, o: &Dedicated) -> bool {
        (self.pool == o.pool) != (self.version == o.version)
    }
}

/// What the sealed store knows of the UA's versions.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dedications {
    /// the user confirmed the list here, or this wallet made the seed; an import carries its exporter's
    pub confirmed: bool,
    /// this wallet made the seed: what its records say it issued is all it ever did (PQP-0117)
    #[serde(default)]
    pub made_here: bool,
    /// the versions known: published here, covered by a confirmation, or an import's `knownVersions`
    pub known: BTreeSet<u64>,
    pub entries: Vec<Dedicated>,
}

/// What one registered version is, to a shared or a full view handle's display and to the wallet's own list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VersionUse {
    Dedicated(Pool),
    Shared,
    Unconfirmed,
}

impl Dedications {
    /// The list of a wallet that just made its seed: complete, and empty. A restored one starts from `default()`.
    pub(crate) fn of_new_seed() -> Self {
        Dedications {
            confirmed: true,
            made_here: true,
            ..Default::default()
        }
    }

    fn of_pool(&self, pool: &Pool) -> Option<u64> {
        Some(self.entries.iter().find(|e| e.pool == *pool)?.version)
    }

    fn of_version(&self, version: u64) -> Option<Pool> {
        Some(self.entries.iter().find(|e| e.version == version)?.pool)
    }

    pub(crate) fn what(&self, version: u64) -> VersionUse {
        match self.of_version(version) {
            Some(p) => VersionUse::Dedicated(p),
            None if self.confirmed && self.known.contains(&version) => VersionUse::Shared,
            None => VersionUse::Unconfirmed,
        }
    }

    /// `pqz_anon_dedications_confirm`: the list after the user confirmed `entries` over `listed`, the versions each chain's
    /// registry lists for the UA. On the spend handle the entries of versions not yet confirmed are added and every other listed
    /// version is shared; on a view handle nothing is kept. `Argument`: more than 1,024 entries; a version its chain does not
    /// list, or on a per-version handle another version; one that contradicts an entry held; a list that contradicts itself.
    pub(crate) fn confirm(
        &self,
        tier: Tier,
        entries: &[Dedicated],
        listed: &BTreeMap<W, Vec<u64>>,
    ) -> Result<Dedications, SdkError> {
        if entries.len() > POOL_VIEW_DEDICATIONS_MAX {
            return Err(SdkError::Argument);
        }
        for (i, e) in entries.iter().enumerate() {
            let on = listed.get(&e.pool.0).ok_or(SdkError::Argument)?;
            let of_handle = !matches!(tier, Tier::Version(v) if v != e.version);
            let mut others = self.entries.iter().chain(entries.iter().take(i));
            if !on.contains(&e.version) || !of_handle || others.any(|o| o.against(e)) {
                return Err(SdkError::Argument);
            }
        }
        let mut out = self.clone();
        if tier != Tier::Spend {
            return Ok(out);
        }
        for e in entries {
            // a version confirmed as shared stays so
            if self.what(e.version) != VersionUse::Shared && !out.entries.contains(e) {
                out.entries.push(*e);
            }
        }
        out.known.extend(listed.values().flatten());
        out.confirmed = true;
        Ok(out)
    }

    /// The list once this wallet publishes `version`, dedicated to `pool` or (`None`) shared. `used`: a registry the wallet uses
    /// lists the version. `KemVersionDedicated`: a version used or known already, but by exactly this dedication or as the shared
    /// one it is; a pool that has another version. Version 1 is the shared one.
    pub(crate) fn publish(
        &self,
        version: u64,
        pool: Option<Pool>,
        used: bool,
    ) -> Result<Dedications, SdkError> {
        let held = self.of_version(version);
        let taken = used || self.known.contains(&version);
        let refused = match pool {
            None => held.is_some(),
            Some(p) => {
                let same = held == Some(p);
                version == 1
                    || (!same && (held.is_some() || taken))
                    || self.of_pool(&p).is_some_and(|v| v != version)
            }
        };
        if refused {
            return Err(SdkError::KemVersionDedicated);
        }
        let mut out = self.clone();
        out.known.insert(version);
        if let (Some(pool), None) = (pool, held) {
            out.entries.push(Dedicated { pool, version });
        }
        Ok(out)
    }

    /// The part of the issuance's gate that needs no read, before any: `KemVersionDedicated` on a per-version handle for another
    /// version or a pool none of its carried entries names. The other tiers pass on to [`Dedications::may_issue`].
    pub(crate) fn before_reads(
        &self,
        tier: Tier,
        pool: &Pool,
        version: u64,
    ) -> Result<(), SdkError> {
        match tier {
            Tier::Version(v) if v != version || self.of_version(v) != Some(*pool) => {
                Err(SdkError::KemVersionDedicated)
            }
            _ => Ok(()),
        }
    }

    /// Whether a request for `pool` under `version` may be issued, `listed` the versions the issuance's own read found on the
    /// pool's chain. `KemDedicationsUnconfirmed`: a spend handle before its confirmation, or under a version it does not know;
    /// a shared or a full view handle on a chain that lists a version neither its `knownVersions` nor an entry names, for every
    /// pool there. `KemVersionDedicated`: a version of another pool, or another version for a pool that has its own.
    pub(crate) fn may_issue(
        &self,
        tier: Tier,
        pool: &Pool,
        version: u64,
        listed: &[u64],
    ) -> Result<(), SdkError> {
        self.before_reads(tier, pool, version)?;
        let known = |v: &u64| self.what(*v) != VersionUse::Unconfirmed;
        let complete = match tier {
            Tier::Version(_) => true,
            Tier::Spend => self.confirmed && known(&version),
            Tier::Full | Tier::Incoming => known(&version) && listed.iter().all(known),
        };
        if !complete {
            return Err(SdkError::KemDedicationsUnconfirmed);
        }
        let own = self.of_pool(pool).is_none_or(|v| v == version);
        let free = self.of_version(version).is_none_or(|p| p == *pool);
        (own && free)
            .then_some(())
            .ok_or(SdkError::KemVersionDedicated)
    }
}

/// The next address number under `version`: above the highest this wallet kept, saw in an accepted delivery or in a published
/// request (`seen`, `(version, k)`), from 1. `Argument`: none is left.
pub(crate) fn next_k(
    version: u64,
    seen: impl IntoIterator<Item = (u64, u32)>,
) -> Result<u32, SdkError> {
    let of = seen.into_iter().filter(|(v, _)| *v == version);
    let top = of.map(|(_, k)| k).max().unwrap_or(0);
    top.checked_add(1).ok_or(SdkError::Argument)
}

/// The UA's own current PQZ key record at the token's scope, as read; `open_kem_hash` zero without an opening key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    pub scope: u8,
    pub version: u64,
    pub pqz_key_hash: W,
    pub open_kem_hash: W,
}

/// What an issuance reads of the registry, once its reads agreed under the decryption-read rule.
#[derive(Clone, Copy, Debug)]
pub(crate) struct IssueRead {
    /// of `(ua, 2, version)`
    pub kem_pk_hash: W,
    /// of the UA, where the request offers a hidden payout
    pub record: Option<KeyRecord>,
    pub reads_agreed: bool,
}

fn named<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// `PayoutBundleNotCurrent`: `b` (PQP-0092's fields, big-endian hex) names another scope, version or key than the record in force.
fn current(b: &Value, r: &KeyRecord) -> Result<(), SdkError> {
    let is = |k: &str, want: &[u8]| {
        let v = named(b, k).and_then(|s| crate::text::unhex(s).ok());
        v.is_some_and(|v| v == want)
    };
    let open = match b.get("openKemHash") {
        None => r.scope == 1 || r.open_kem_hash == [0; 32],
        Some(_) => is("openKemHash", &r.open_kem_hash),
    };
    let ok = is("scope", &[r.scope])
        && is("version", &r.version.to_be_bytes())
        && is("pqzKeyHash", &r.pqz_key_hash)
        && open;
    ok.then_some(()).ok_or(SdkError::PayoutBundleNotCurrent)
}

/// `pqz_anon_request`'s issuance on `h` once the gate passed: PQP-0092's named fields, the address `k` at the token's own hash
/// instance. `KemKeyNotOwn`: the registered key of the version is another seed's. `PayoutBundleNotCurrent`. Nothing is issued on a
/// refusal.
pub(crate) fn issue(
    h: &Handle,
    t: &Token,
    version: u64,
    k: u32,
    read: &IssueRead,
    bundle: Option<&Value>,
) -> Result<Value, SdkError> {
    let mut b = json!({"token": t.json(), "version": version, "k": k});
    let mut of = json!({"kemPkHash": hex(&read.kem_pk_hash), "readsAgreed": read.reads_agreed});
    if let Some(bundle) = bundle {
        let r = read.record.as_ref().ok_or(SdkError::Argument)?;
        current(bundle, r)?;
        set(&mut b, "bundle", bundle.clone())?;
        let record = json!({"scope": r.scope, "version": r.version,
            "pqzKeyHash": hex(&r.pqz_key_hash), "openKemHash": hex(&r.open_kem_hash)});
        set(&mut of, "record", record)?;
    }
    set(&mut b, "read", of)?;
    h.call("poolIssueRequest", &b, &PqzPoolHandles::default())
        .map_err(not_own)
}

fn not_own(e: SdkError) -> SdkError {
    match e {
        SdkError::KemHashMismatch => SdkError::KemKeyNotOwn,
        e => e,
    }
}

/// A request to publish: the issued one's address under the token's next `seq`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Publish<'a> {
    pub ua: &'a W,
    pub token: &'a Token,
    /// [`issue`]'s answer: note-only
    pub request: &'a Value,
    pub version: u64,
    pub k: u32,
    /// `paymentRequestCount(ua, 2, token)`: the record's `seq`
    pub count: u32,
    pub kem_pk_hash: W,
    /// the user's option: the record's `kemPkHash` word left zero, its limit shown
    pub unnamed_key: bool,
    pub reads_agreed: bool,
}

/// The `UAPaymentRequestRecord` of `p` and `key`'s signature of it: made only once the version's record landed, since the read it
/// takes is that record's. On the spend handle alone.
pub(crate) fn sign_published(
    h: &Handle,
    tier: Tier,
    key: &UaKey,
    p: &Publish<'_>,
) -> Result<(Value, String), SdkError> {
    tier.may(super::door::Restricted::PublishRequest)?;
    let (chain, token) = (hex(&p.token.pool.0), hex(&p.token.pool.1));
    let named_key = if p.unnamed_key {
        [0; 32]
    } else {
        p.kem_pk_hash
    };
    let a_k = named(p.request, "aK").ok_or(SdkError::Argument)?;
    let record = json!({"ua": hex(p.ua), "family": FAMILY, "chainUid": chain, "token": token, "seq": p.count,
        "kemVersion": p.version, "kemPkHash": hex(&named_key), "k": p.k, "aK": a_k});
    let body = json!({"token": p.token.json(), "record": record,
        "read": {"kemPkHash": hex(&p.kem_pk_hash), "requestCount": p.count, "readsAgreed": p.reads_agreed},
        "shown": {"chainUid": chain, "token": token, "version": p.version, "k": p.k,
            "kemPkHash": hex(&named_key), "zeroLimit": p.unnamed_key}});
    let keys = PqzPoolHandles {
        ua: Some(key),
        ..PqzPoolHandles::default()
    };
    let out = h
        .call("poolSignPaymentRequest", &body, &keys)
        .map_err(not_own)?;
    let sig = named(&out, "signature").ok_or(SdkError::Internal)?;
    Ok((record, sig.to_owned()))
}

/// The payment notice (ARCH-POS-0031's late dedication): the version of the latest published request, none at count zero (a payment
/// by UA is then `AnonRequestNone`), and whether a request signed here may still land: anyone can land it until the count passes
/// its `seq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Notice {
    pub published: Option<u64>,
    pub pending: bool,
}

pub(crate) fn notice(count: u32, latest: Option<u64>, signed: &[u32]) -> Notice {
    Notice {
        published: latest.filter(|_| count > 0),
        pending: signed.iter().any(|seq| *seq >= count),
    }
}

/// A write or an issuance of a receiving call, each made only once the one before it is final: nothing signed waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// `setPaymentKemKey` of the version
    Kem(u64),
    /// the request the call names, under the version
    Request(u64),
}

/// The steps of a receiving call that names `version`, `held` telling the versions `paymentKemAt` holds (never their count: a
/// dedicated version published first does not stand for version 1). `request`: the call issues or publishes one, or a pool with a
/// published or pending request is republished. A version held is never sent again. `KemVersionDedicated`: version 1 is due and the
/// store has it as a pool's.
pub(crate) fn steps(
    d: &Dedications,
    version: u64,
    held: impl Fn(u64) -> bool,
    request: bool,
) -> Result<Vec<Step>, SdkError> {
    if !held(1) && d.of_version(1).is_some() {
        return Err(SdkError::KemVersionDedicated);
    }
    let mut due = vec![1];
    due.extend((version != 1).then_some(version));
    let mut out: Vec<Step> = due
        .into_iter()
        .filter(|v| !held(*v))
        .map(Step::Kem)
        .collect();
    out.extend(request.then_some(Step::Request(version)));
    Ok(out)
}

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;
