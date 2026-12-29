// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verdict of an operation written ahead Committed (OPL-0005 (b), PQP-0104, PQP-0105): asked of the token's own signers by an
//! authenticated request, at their endpoints and stores, one round a call. What was asked is the caller's to keep on the row before a
//! round, so that a restart asks the same request; the operation's own signature authenticates every renewal. UNAUDITED.
use super::carrier::signed_form;
use super::price::{counted, Admission, Asked, Encoding, Verifier, Worst, SIG_MAX_FLOOR};
use super::verifier::{
    reach, read, read_with, renewal, times, About, Action, Direct, Life, On, Paths, Phase, Renewal,
    Side, ENTRIES,
};
use crate::config::{PqzSignerConfig, PqzStoreConfig};
use crate::op::row::STATEMENT_MOVED;
use crate::op::state::REFUSAL_MAX;
use crate::op::{addr20, hex, unhex};
use crate::{EndpointConfig, Sdk, SdkError};
use alloy::primitives::Bytes;
use alloy::sol_types::SolValue;
use scaas_rpc::verify::{VerifyClient, VerifyStore};
use scaas_rpc::NodeList;
use scaas_ua::facade::pqz_pool::{pqz_statement_calldata, PqzPoolDomain};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

type W = [u8; 32];

/// The caps of a signer the configuration names none of: `(sig_max, request_max_secs, valid_max_secs)`, VS-0005's floor, VS-0004's
/// default, and the least validity PQP-0098 (d) counts; a signer with less answers so, and is asked with shorter ones.
pub(super) const CAPS: (usize, u64, u64) = (SIG_MAX_FLOOR, 600, 300);

/// Where the signers of a chain's tokens are asked, and their operators' caps: the chain profile's `pqz_signers`.
#[derive(Clone, Default)]
pub(crate) struct Lean {
    pub paths: Paths,
    pub caps: BTreeMap<W, (usize, u64, u64)>,
}

impl Lean {
    /// Of the chain profile's list, `list` making one of an entry's endpoints. `Argument`: a UA that is not `0x` + 64 hex, or one named
    /// twice; two paths of one signer under one name; a store of no built adapter, or whose place is not its adapter's or carries a
    /// credential ([`opened`]); `EndpointScheme`: an endpoint that is not HTTPS, loopback excepted.
    pub(crate) fn of(
        signers: &[PqzSignerConfig],
        list: impl Fn(&[EndpointConfig]) -> Result<NodeList, SdkError>,
    ) -> Result<Self, SdkError> {
        let mut out = Self::default();
        for s in signers {
            if !crate::config::is_word_hex(&s.ua) {
                return Err(SdkError::Argument);
            }
            let ua = unhex(&s.ua.to_ascii_lowercase())?.try_into();
            let ua: W = ua.map_err(|_| SdkError::Argument)?;
            let caps = (
                s.sig_max.map_or(CAPS.0, |n| n as usize),
                s.request_max_secs.unwrap_or(CAPS.1),
                s.valid_max_secs.unwrap_or(CAPS.2),
            );
            if out.caps.insert(ua, caps).is_some() {
                return Err(SdkError::Argument);
            }
            if !s.endpoints.is_empty() {
                let names = distinct(s.endpoints.iter().map(endpoint_name).collect())?;
                let client = VerifyClient::new(list(&s.endpoints)?)?;
                out.paths.endpoints.insert(ua, Direct { names, client });
            }
            if !s.stores.is_empty() {
                distinct(s.stores.iter().map(|x| x.name.clone()).collect())?;
                let stores = s.stores.iter().map(|x| Ok((x.name.clone(), opened(x)?)));
                let stores = stores.collect::<Result<_, SdkError>>()?;
                out.paths.stores.insert(ua, stores);
            }
        }
        Ok(out)
    }

    /// Whether a signer of `side`'s verifier has a path here.
    fn reaches(&self, side: &Side) -> bool {
        reach(side, &self.paths, |_| CAPS).iter().any(|r| r.path)
    }
}

/// An endpoint's name on a row: its label, else a hash of its URL, which may hold what no row keeps.
pub(crate) fn endpoint_name(e: &EndpointConfig) -> String {
    let of = |url: &String| hex(&scaas_ua::keccak256(url.as_bytes()));
    e.label.clone().unwrap_or_else(|| of(&e.url))
}

/// A row finds a path by its name alone: `Argument` for one named twice, or by nothing.
fn distinct(names: Vec<String>) -> Result<Vec<String>, SdkError> {
    let set: BTreeSet<&String> = names.iter().collect();
    match set.len() == names.len() && !names.iter().any(String::is_empty) {
        true => Ok(names),
        false => Err(SdkError::Argument),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn unix() -> u64 {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.map_or(0, |d| d.as_secs())
}

/// The store `s`. `dir`, the one built adapter: a directory that processes of this machine share, by its absolute path, its permissions its
/// only credentials, so there is none to name. `Argument`: another adapter, a place that is none or that carries a credential (user
/// information, a query), a directory that does not open.
fn opened(s: &PqzStoreConfig) -> Result<Arc<dyn VerifyStore>, SdkError> {
    let place = std::path::Path::new(&s.place);
    let carries = s.place.contains(['@', '?', '#']) || s.place.contains("://");
    if s.adapter != "dir" || !place.is_absolute() || carries {
        return Err(SdkError::Argument);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // the client puts no row but its own, within the times its signer takes
        let limits = scaas_rpc::verify_store::StoreLimits {
            request_json: usize::MAX,
            request_abi: usize::MAX,
            request_max_secs: u64::MAX,
            clock: Arc::new(unix),
        };
        let dir = scaas_rpc::verify_store::Dir::open(place, limits);
        Ok(Arc::new(dir.map_err(|_| SdkError::Argument)?))
    }
    #[cfg(target_arch = "wasm32")]
    Err(SdkError::Argument)
}

/// `SignerPathUnconfigured`: the chain profile names no path for any signer of the verifier `side`, an `OFFCHAIN` token's (`None`:
/// the token asks no verifier). Every call of the pool that needs a verdict takes it before it opens or builds anything (PQP-0097).
pub(crate) fn pathed(sdk: &Sdk, chain: &str, side: Option<&Side>) -> Result<(), SdkError> {
    let lean = sdk.lean(chain);
    match side {
        Some(s) if !lean.is_some_and(|l| l.reaches(s)) => Err(SdkError::SignerPathUnconfigured),
        _ => Ok(()),
    }
}

/// [`pathed`], then `NoFittingPath`: the signers of `side` this configuration reaches and may ask, their request signed by leaves of
/// `auth` bytes, are below the threshold (PQP-0098). Nothing is asked of them.
pub(crate) fn listed(
    sdk: &Sdk,
    chain: &str,
    side: Option<&Side>,
    auth: &[usize],
) -> Result<(), SdkError> {
    pathed(sdk, chain, side)?;
    let (Some(side), Some(lean)) = (side, sdk.lean(chain)) else {
        return Ok(());
    };
    let caps = |ua: &W| lean.caps.get(ua).copied().unwrap_or(CAPS);
    let asked = Asked {
        chain_id: crate::op::evm(sdk, chain)?.1,
        epoch: side.epoch.into(),
        valid_until: sdk.now(),
        auth,
        margin: sdk.limits.verdict_margin_secs,
    };
    let reached = reach(side, &lean.paths, caps);
    match side.verifier.reached(&reached, &asked) {
        true => Ok(()),
        false => Err(SdkError::NoFittingPath),
    }
}

/// How the verdict of an `OFFCHAIN` debit is asked: the review's `commitment`, and its `commitment.reason` where there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Commitment {
    /// `at-request`
    Request,
    /// `at-send`: an entry whose own signature authenticates no request
    Send,
    /// `at-send`: an entry that would ask, on a chain profile without a path to any signer of the token's verifier
    SendUnpathed,
}

/// The entries whose own signature authenticates their request. The taxed payment's row does not ask here yet: it stays `at-send`.
const AT_REQUEST: [&str; 8] = [
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxUnshield",
    "mtxUnshieldUnwrap",
    "mtxPoolDepositHidden",
    "mtxPoolRagequit",
];

/// The review field `commitment` of an `OFFCHAIN` operation of `entry` on `token`, decided by the configuration alone: the token's
/// verifier is read from the chain only where the chain profile names a path at all, to tell whose it is; no signer is asked.
/// `NoFittingPath`: a verifier reached in part, below its threshold.
pub(crate) async fn commitment(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    entry: &str,
) -> Result<Commitment, SdkError> {
    if !AT_REQUEST.contains(&entry) {
        return Ok(Commitment::Send);
    }
    // no path of any signer: the verifier is not asked for, since no answer changes this
    let pathed = |l: &Arc<Lean>| {
        !l.paths.endpoints.is_empty() || l.paths.stores.values().any(|s| !s.is_empty())
    };
    let Some(lean) = sdk.lean(chain).filter(pathed) else {
        return Ok(Commitment::SendUnpathed);
    };
    let side = read(sdk, chain, token).await?.0;
    if !lean.reaches(&side) {
        return Ok(Commitment::SendUnpathed);
    }
    listed(sdk, chain, Some(&side), &[])?;
    Ok(Commitment::Request)
}

/// What was asked and answered, on the row.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// the newest first, while a verdict over one can be used
    lives: Vec<Life>,
    /// the signers this proof or statement is not asked of again
    ended: Vec<W>,
    /// those asked in ABI from now on
    abi: Vec<W>,
    /// how often a signer found the times too long: the caps halved each time
    shorter: u32,
    /// a new request is due before this one's end
    renew: bool,
    /// a signer's endpoint answered that the statement is not the chain's: no new request before the token's view, read at a final block
    /// above this one, is the statement still (PQP-0100)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reread: Option<u64>,
    /// the token's view was read again and is another statement or reverts: the operation's refusal ([`STATEMENT_MOVED`]). Nothing is asked
    /// over this statement any more; what was asked is read on, since a verdict over it still wins
    #[serde(default, skip_serializing_if = "Option::is_none")]
    moved: Option<String>,
}

/// What every request over one proof shares: kept once on the row, not in each.
const SHARED: [&str; 3] = ["op", "statement", "proof"];

/// The asking of one row in this call.
pub(crate) struct Ask {
    lean: Arc<Lean>,
    side: Side,
    domain: PqzPoolDomain,
    registry: scaas_ua::Domain,
    head: u64,
    /// the final block the token was read at
    at: u64,
    chain: String,
    request: Value,
    kept: Kept,
}

/// The lengths of a `UASig`'s leaf signatures, by its named form.
fn leaves(sig: &Value, out: &mut Vec<usize>) {
    let members = sig.get("members").and_then(Value::as_array);
    match members.filter(|m| !m.is_empty()) {
        Some(m) => m.iter().for_each(|m| leaves(m, out)),
        None => {
            let s = sig.get("signature").or(sig.get("sig"));
            let n = s
                .and_then(Value::as_str)
                .map_or(usize::MAX, |s| (s.len() / 2).saturating_sub(1));
            out.push(n);
        }
    }
}

impl Ask {
    /// The requests of the row whose stored part is `pending` (`{request, sig, extra, asked?}`) and message `message`, a new one among them
    /// where one is due; nothing has left yet: [`Ask::kept`] is written first. Before a signer answered: `SignerPathUnconfigured`,
    /// `NoFittingPath`, the chain profile's paths or the verifier changed since `prepare`. `VerdictRefused`: after what the signers answered
    /// too few are left, or no time is.
    pub(crate) async fn open(
        sdk: &Sdk,
        chain: &str,
        message: &Value,
        pending: &Value,
    ) -> Result<Self, SdkError> {
        let request = pending.get("request").ok_or(SdkError::Internal)?;
        let text = |k: &str| {
            request
                .get(k)
                .and_then(Value::as_str)
                .ok_or(SdkError::Internal)
        };
        let lean = sdk.lean(chain).ok_or(SdkError::SignerPathUnconfigured)?;
        let mut kept: Kept = match pending.get("asked") {
            None => Kept::default(),
            Some(k) => serde_json::from_value(k.clone()).map_err(|_| SdkError::Internal)?,
        };
        let view = match kept.reread {
            Some(at) => {
                let op = request.get("op").ok_or(SdkError::Internal)?;
                Some((at, pqz_statement_calldata(op)?.into()))
            }
            None => None,
        };
        let ((side, at, viewed), line) = read_with(sdk, chain, text("token")?, view).await?;
        if let Some(v) = viewed {
            let same = Bytes::from(unhex(text("statement")?)?).abi_encode();
            kept.reread = None;
            match v {
                Ok(b) if b == same => kept.renew = true,
                Ok(_) => kept.moved = Some(STATEMENT_MOVED.into()),
                Err(why) => {
                    let why = format!("{STATEMENT_MOVED}: {why}");
                    kept.moved = Some(why.chars().take(REFUSAL_MAX).collect());
                }
            }
        }
        let (chain_profile, chain_id, pool) = crate::op::evm(sdk, chain)?;
        let (_, head) = crate::op::head(&pool).await?;
        let uid: W = unhex(&chain_profile.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        for l in &mut kept.lives {
            for k in SHARED {
                let of = l.request.as_object_mut().ok_or(SdkError::Internal)?;
                of.insert(k.into(), request.get(k).cloned().unwrap_or_default());
            }
        }
        let margin = sdk.limits.verdict_margin_secs;
        let phase = |l: &Life| l.phase(head, &side.ua, side.epoch, margin);
        let behind = kept.lives.first().map(|l| l.behind(head));
        kept.lives.retain(|l| phase(l) != Phase::Over);
        let open = kept
            .lives
            .iter()
            .any(|l| phase(l) == Phase::Open && l.goes_on());
        let mut ask = Ask {
            domain: PqzPoolDomain {
                contract: addr20(&text("token")?.to_ascii_lowercase())?,
                chain_id,
                chain_uid: uid,
            },
            registry: line.domain(None, chain_id, uid),
            head,
            at,
            chain: chain.into(),
            request: request.clone(),
            lean,
            side,
            kept,
        };
        let held = ask.on().verdict(&ask.kept.lives, None, |_| true)?.is_some();
        let waits = ask.kept.reread.is_some() || ask.kept.moved.is_some();
        if !held && !waits && (ask.kept.renew || !open) {
            match ask.renewed(message, pending, margin)? {
                Some(mut l) => {
                    l.goes_on_behind(behind.unwrap_or_default());
                    ask.kept.renew = false;
                    ask.kept.lives.insert(0, l);
                }
                None if ask.kept.lives.is_empty() => return Err(SdkError::VerdictRefused),
                None => {}
            }
        }
        Ok(ask)
    }

    fn on(&self) -> On<'_> {
        On {
            domain: &self.domain,
            registry: &self.registry,
            side: &self.side,
        }
    }

    /// A new request over the row's statement and proof, by its own signature (PQP-0104). `None`: the signers that can be asked now reach no
    /// verdict, their caps leave no time, or the last request ends at the same time, which the same signer would answer as it did.
    fn renewed(
        &self,
        message: &Value,
        pending: &Value,
        margin: u64,
    ) -> Result<Option<Life>, SdkError> {
        let (side, r) = (&self.side, &self.request);
        let text = |k: &str| r.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
        let op = r.get("op").and_then(Value::as_object);
        let mut named: Map<String, Value> = op.cloned().ok_or(SdkError::Internal)?;
        let entry = named.remove("entry").ok_or(SdkError::Internal)?;
        let entry = ENTRIES.iter().find(|e| entry == **e);
        let entry = *entry.ok_or(SdkError::Internal)?;
        let Renewal::Own(field) = renewal(entry, side)? else {
            return Err(SdkError::Internal);
        };
        let auth = pending.pointer(&format!("/extra/{field}"));
        let auth = auth.ok_or(SdkError::Internal)?;
        let mut lens = vec![];
        leaves(auth, &mut lens);
        let caps = |ua: &W| {
            let (sig, request, valid) = self.lean.caps.get(ua).copied().unwrap_or(CAPS);
            let n = self.kept.shorter.min(63);
            (sig, request >> n, valid >> n)
        };
        let all = reach(side, &self.lean.paths, caps);
        let mut reached = all.clone();
        reached.retain(|x| !self.kept.ended.contains(&x.ua));
        let asked = Asked {
            chain_id: self.domain.chain_id,
            epoch: side.epoch.into(),
            valid_until: self.head.saturating_add(3_600),
            auth: &lens,
            margin,
        };
        let member = matches!(side.verifier, Verifier::Msig { .. });
        let (mut signers, mut weight, mut least) = (vec![], 0u64, (u64::MAX, u64::MAX));
        for s in side.verifier.signers() {
            let Some(mut e) = counted(s, member, &reached, &asked) else {
                continue;
            };
            if self.kept.abi.contains(&s.ua) {
                e = Encoding::Abi;
            }
            let (_, request, valid) = caps(&s.ua);
            least = (least.0.min(request), least.1.min(valid));
            weight = weight.saturating_add(s.weight);
            signers.push((s.index, e));
        }
        if signers.is_empty() || weight < side.verifier.threshold() {
            // the configuration's own shortfall, whoever answered what; else the answers'
            return match self.kept.shorter == 0 && !side.verifier.reached(&all, &asked) {
                true if !all.iter().any(|r| r.path) => Err(SdkError::SignerPathUnconfigured),
                true => Err(SdkError::NoFittingPath),
                false => Ok(None),
            };
        }
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
        let pick = |n: u64| u64::from_le_bytes(b) % n.max(1);
        let Some(t) = times(self.head, least, None, margin, pick) else {
            return Ok(None);
        };
        let last = self.kept.lives.first();
        if last.is_some_and(|l| l.expires_at == t.expires_at) {
            return Ok(None);
        }
        let about = About {
            chain_id: self.domain.chain_id,
            token: self.domain.contract,
            entry,
            args: named.remove("args").ok_or(SdkError::Internal)?,
            named,
            statement: unhex(text("statement")?)?,
            proof: unhex(text("proof")?)?,
            subject: unhex(text("subject")?)?
                .try_into()
                .map_err(|_| SdkError::Internal)?,
        };
        let admitted = Admission {
            signers,
            worst: Worst::default(),
        };
        let mut l = Life::with_auth(&about, side, t, (field, auth.clone()), &admitted)?;
        if field == "pqzAuth" {
            // the operation is committed: whoever reads the store may land it
            let sig = pending.get("sig").ok_or(SdkError::Internal)?;
            l.signed_form = Some(signed_form(entry, message, sig)?);
        }
        Ok(Some(l))
    }

    /// What the row keeps as `asked`.
    pub(crate) fn kept(&self) -> Result<Value, SdkError> {
        let mut k = self.kept.clone();
        for r in k.lives.iter_mut().filter_map(|l| l.request.as_object_mut()) {
            SHARED.iter().for_each(|k| drop(r.remove(*k)));
        }
        serde_json::to_value(k).map_err(|_| SdkError::Internal)
    }

    /// Whether the last round recorded a put: the row is written, then [`Ask::put`].
    pub(crate) fn due(&self) -> bool {
        self.kept.lives.iter().any(Life::due)
    }

    /// Makes the puts recorded on the row, and the verdict once the chain takes it, as [`Ask::round`].
    pub(crate) async fn put(&mut self, sdk: &Sdk) -> Result<Option<Value>, SdkError> {
        let on = On {
            domain: &self.domain,
            registry: &self.registry,
            side: &self.side,
        };
        for l in &mut self.kept.lives {
            l.put(&on, (sdk, &self.chain), &self.lean.paths).await;
        }
        on.usable(sdk, &self.chain, &self.kept.lives).await
    }

    /// One round, and the verdict once the chain takes it: `{pqzVerdict, sig}`. `None`: none yet.
    pub(crate) async fn round(&mut self, sdk: &Sdk) -> Result<Option<Value>, SdkError> {
        let Ask {
            lean,
            side,
            domain,
            registry,
            head,
            at,
            chain,
            kept,
            ..
        } = self;
        // past every expiry nothing is put or posted, and what was sent is fetched on
        let head = if kept.moved.is_some() {
            u64::MAX
        } else {
            *head
        };
        let on = On {
            domain,
            registry,
            side,
        };
        let mut said = vec![];
        for (n, l) in kept.lives.iter_mut().enumerate() {
            let out = l.round(&on, (sdk, chain), &lean.paths, head).await;
            for (ua, a) in out {
                said.push((n, ua, a, l.encoding(&ua)));
            }
        }
        for (n, ua, action, asked) in said {
            let abi = asked == Some(Encoding::Json);
            match action {
                Action::FixRequest | Action::EndStatement | Action::EndProof => kept.ended.push(ua),
                Action::AskInAbi if !abi => kept.ended.push(ua),
                // an older request's answer asks nothing the newest did not
                _ if n > 0 => {}
                Action::AskInAbi => {
                    kept.abi.push(ua);
                    kept.renew = true;
                }
                Action::ShorterTimes => {
                    kept.shorter += 1;
                    kept.renew = true;
                }
                Action::NewRequest => kept.renew = true,
                Action::ReadChain => kept.reread = kept.moved.is_none().then_some(*at),
                Action::SameAgain | Action::NextEndpoint => {}
            }
        }
        on.usable(sdk, chain, &kept.lives).await
    }
}

/// The verdict request of an operation written ahead Committed, as its row keeps it.
pub(crate) fn stored(
    (chain, token): (&str, &str),
    op: Value,
    (statement, proof): (&[u8], &str),
    subject: &W,
) -> Value {
    json!({"commitment": "at-request", "chain": chain, "token": token, "op": op, "statement": hex(statement), "proof": proof,
        "subject": hex(subject)})
}

#[cfg(all(test, feature = "vectors"))]
#[path = "ask_tests.rs"]
pub(super) mod tests;
