// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verdict of an operation written ahead Committed (OPL-0005 (b), PQP-0104, PQP-0105): asked of the token's own signers by an
//! authenticated request, at their endpoints and stores, one round a call. What was asked is the caller's to keep on the row before a
//! round, so that a restart asks the same request; the operation's own signature authenticates every renewal. UNAUDITED.
use super::auth::{last_block, signed, By, PqzAnonPayoutHandoff};
use super::carrier::signed_form;
use super::handoff::{PqzAnonAskedSigner, PqzAnonRequestAuth};
use super::price::{counted, Admission, Asked, Encoding, Verifier, Worst, SIG_MAX_FLOOR};
use super::verifier::{
    reach, read, read_with, renewal, times, About, Action, Before, Direct, Life, On, Paths, Phase,
    Renewal, Side, Times, ENTRIES, UNKNOWN_ENTRY,
};
use crate::config::{PqzSignerConfig, PqzStoreConfig};
use crate::op::row::STATEMENT_MOVED;
use crate::op::state::REFUSAL_MAX;
use crate::op::{addr20, hex, unhex, SubmitPath};
use crate::{EndpointConfig, Sdk, SdkError};
use alloy::primitives::Bytes;
use alloy::sol_types::SolValue;
use scaas_rpc::verify::{VerifyClient, VerifyStore};
use scaas_rpc::NodeList;
use scaas_ua::facade::pqz_pool::{pqz_request_op, pqz_statement_calldata, PqzPoolDomain};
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

/// The entries whose own signature authenticates their request.
const AT_REQUEST: [&str; 9] = [
    "mtxConfidentialPayWithTax",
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
    /// what the operation waits for where no answer of a signer to it says so, in the words shown (PQP-0100): the record before it to be
    /// final, or services that know the entry. Said anew by every call
    #[serde(default, skip_serializing_if = "Option::is_none")]
    waits: Option<String>,
}

/// How what a continuation waits for begins, in the words shown (PQP-0100).
const FIRST_SPEND: &str = "this step waits for the first spend to be final: it is";

/// The record before a continuation is final and is not the one the operation was built over.
const OTHER_RECIPIENT: &str =
    "the first spend's record names another recipient: no verifier was asked";

/// Whether `subject` is the relayer the struct of `op` binds, a party of its request beside the recipient (VS-0003).
fn relayed(op: &Value, subject: &str) -> Result<bool, SdkError> {
    let args = op.get("args").and_then(Value::as_object);
    let of = args.and_then(|a| a.get("b").or(a.get("l")));
    let relayer = super::withdraw::field(of.ok_or(SdkError::Internal)?, "relayer")?;
    let relayer: [u8; 20] = relayer.try_into().map_err(|_| SdkError::Internal)?;
    Ok(relayer != [0; 20] && hex(&crate::confidential::words::pad(&relayer)) == subject)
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
    /// the head's number
    number: u64,
    /// the endpoints the next request does not begin with, per signer ([`Life::behind`])
    behind: Vec<(W, BTreeSet<String>)>,
    /// why no request could be made where one is due; one made earlier may still be answered
    why: Option<SdkError>,
}

/// The signers that are counted now, and their caps.
struct Admitted {
    of: Admission,
    /// the shortest `(request_max_secs, valid_max_secs)` among them
    least: (u64, u64),
    asked: Vec<PqzAnonAskedSigner>,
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
    /// where one is due; nothing has left yet: [`Ask::kept`] is written first. Why none could be made is [`Ask::unanswered`]'s, after the
    /// round: `SignerPathUnconfigured`, `NoFittingPath`, the chain profile's paths or the verifier changed since `prepare`;
    /// `VerdictRefused`, after what the signers answered too few are left, or no time is.
    pub(crate) async fn open(
        sdk: &Sdk,
        chain: &str,
        message: &Value,
        pending: &Value,
    ) -> Result<Self, SdkError> {
        let mut ask = Self::load(sdk, chain, pending).await?;
        ask.renew(sdk, message, pending).await?;
        Ok(ask)
    }

    /// The row as it stands at the token's verifier and the head read now; no request is made.
    pub(crate) async fn load(sdk: &Sdk, chain: &str, pending: &Value) -> Result<Self, SdkError> {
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
            // one that another build wrote otherwise is none: the signers are asked again
            Some(k) => serde_json::from_value(k.clone()).unwrap_or_default(),
        };
        let op = request.get("op").ok_or(SdkError::Internal)?;
        let view = match kept.reread {
            Some(at) => Some((at, pqz_statement_calldata(op)?.into())),
            None => None,
        };
        let before = Before::of(op)?;
        let ((side, at, viewed, to), line) =
            read_with(sdk, chain, text("token")?, view, before.as_ref()).await?;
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
        let (number, head) = crate::op::head(&pool).await?;
        kept.waits = match (&before, to) {
            (Some(before), Some(to)) if to == W::default() => {
                let token = addr20(&text("token")?.to_ascii_lowercase())?.into();
                let block = before.block(&pool, token, (at, number)).await;
                let block =
                    block.map_or(format!("no block up to {number}"), |b| format!("block {b}"));
                Some(format!("{FIRST_SPEND} in {block}, the final block read is {at}: no verifier was asked yet"))
            }
            (Some(_), Some(to)) => {
                let subject = text("subject")?;
                let party = hex(&to) == subject || relayed(op, subject)?;
                (!party).then(|| OTHER_RECIPIENT.into())
            }
            _ => None,
        };
        let uid: W = unhex(&chain_profile.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        for l in &mut kept.lives {
            for k in SHARED {
                let of = l.request.as_object_mut().ok_or(SdkError::Internal)?;
                of.insert(k.into(), request.get(k).cloned().unwrap_or_default());
            }
            l.id = scaas_ua::facade::pqz_pool::pqz_request_id(&l.request)?;
        }
        let margin = sdk.limits.verdict_margin_secs;
        let phase = |l: &Life| l.phase(head, &side.ua, side.epoch, margin);
        let behind = kept.lives.first().map(|l| l.behind(head));
        kept.lives.retain(|l| phase(l) != Phase::Over);
        Ok(Ask {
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
            number,
            behind: behind.unwrap_or_default(),
            why: None,
        })
    }

    /// A new request where one is due.
    async fn renew(&mut self, sdk: &Sdk, message: &Value, pending: &Value) -> Result<(), SdkError> {
        let margin = sdk.limits.verdict_margin_secs;
        let (head, side) = (self.head, &self.side);
        let open = |l: &Life| l.phase(head, &side.ua, side.epoch, margin) == Phase::Open;
        let open = self.kept.lives.iter().any(|l| open(l) && l.goes_on());
        let held = self.on().verdict(&self.kept.lives, None, |_| true)?;
        let waits = self.kept.reread.is_some() || self.kept.moved.is_some();
        if held.is_some() || waits || (open && !self.kept.renew) {
            return Ok(());
        }
        // no request exists before the record its subject comes from is final here (PQP-0100)
        if self.kept.waits.is_some() {
            self.why = Some(SdkError::RecipientUnverified);
            return Ok(());
        }
        match self.renewed(sdk, message, pending, margin).await {
            Ok(Some(l)) => self.begin(l),
            Ok(None) => {}
            // the row is kept as it is read now, and an earlier request may still be answered: the round says it
            Err(e) => self.why = Some(e),
        }
        Ok(())
    }

    fn begin(&mut self, mut l: Life) {
        l.goes_on_behind(std::mem::take(&mut self.behind));
        self.kept.renew = false;
        self.kept.lives.insert(0, l);
    }

    /// Why a round that brought no verdict brought none.
    pub(crate) fn unanswered(&mut self) -> SdkError {
        self.why.take().unwrap_or(SdkError::VerdictRefused)
    }

    fn on(&self) -> On<'_> {
        On {
            domain: &self.domain,
            registry: &self.registry,
            side: &self.side,
        }
    }

    /// The signers that can be asked now by a request signed with leaves of `lens` bytes. `None`: after what they answered, too few to reach
    /// a verdict.
    fn admitted(&self, lens: &[usize], margin: u64) -> Result<Option<Admitted>, SdkError> {
        let side = &self.side;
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
            auth: lens,
            margin,
        };
        let member = matches!(side.verifier, Verifier::Msig { .. });
        let (mut signers, mut weight, mut least) = (vec![], 0u64, (u64::MAX, u64::MAX));
        let mut named = vec![];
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
            named.push(PqzAnonAskedSigner {
                ua: hex(&s.ua),
                request_max_secs: request,
                valid_max_secs: valid,
            });
        }
        if signers.is_empty() || weight < side.verifier.threshold() {
            // the configuration's own shortfall, whoever answered what; else the answers'
            return match self.kept.shorter == 0 && !side.verifier.reached(&all, &asked) {
                true if !all.iter().any(|r| r.path) => Err(SdkError::SignerPathUnconfigured),
                true => Err(SdkError::NoFittingPath),
                false => Ok(None),
            };
        }
        let of = Admission {
            signers,
            worst: Worst::default(),
        };
        Ok(Some(Admitted {
            of,
            least,
            asked: named,
        }))
    }

    /// The row's own statement and proof, as every request over them asks.
    fn about(&self) -> Result<About, SdkError> {
        let r = &self.request;
        let text = |k: &str| r.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
        let op = r.get("op").and_then(Value::as_object);
        let mut named: Map<String, Value> = op.cloned().ok_or(SdkError::Internal)?;
        let entry = named.remove("entry").ok_or(SdkError::Internal)?;
        let entry = ENTRIES.iter().find(|e| entry == **e);
        Ok(About {
            chain_id: self.domain.chain_id,
            token: self.domain.contract,
            entry: entry.ok_or(SdkError::Internal)?,
            args: named.remove("args").ok_or(SdkError::Internal)?,
            named,
            statement: unhex(text("statement")?)?,
            proof: unhex(text("proof")?)?,
            subject: unhex(text("subject")?)?
                .try_into()
                .map_err(|_| SdkError::Internal)?,
        })
    }

    /// Who signs the row's requests; `Argument`: the operation's own signature does.
    fn by(&self) -> Result<By, SdkError> {
        let by = self.request.get("by").ok_or(SdkError::Argument)?;
        serde_json::from_value(by.clone()).map_err(|_| SdkError::Internal)
    }

    /// What the party that signs the next request over the row's statement and proof is given; `origin`: the operation's name.
    fn handed(
        &self,
        a: &About,
        of: Admitted,
        origin: &str,
    ) -> Result<PqzAnonPayoutHandoff, SdkError> {
        let text = |k: &str| {
            let v = self.request.get(k).and_then(Value::as_str);
            v.map(str::to_owned).ok_or(SdkError::Internal)
        };
        Ok(PqzAnonPayoutHandoff {
            entry: a.entry.into(),
            args: a.args.to_string(),
            statement: text("statement")?,
            proof: text("proof")?,
            statement_hash: hex(&scaas_ua::keccak256(&a.statement)),
            proof_hash: hex(&scaas_ua::keccak256(&a.proof)),
            valid_until_block: last_block(&a.args).ok_or(SdkError::Internal)?,
            verifier: hex(&self.side.ua),
            pqz_verifier_epoch: self.side.epoch,
            signers: of.asked,
            verdict_valid_until: self.kept.lives.first().map(|l| l.expected.valid_until()),
            origin: origin.into(),
        })
    }

    /// No signature is asked, or taken, for a request that is not sent: `PreparedStale`, the statement moved; `RecipientUnverified`, the
    /// record before a continuation is not final yet ([`Kept::waits`]).
    fn asks(&self) -> Result<(), SdkError> {
        match (&self.kept.moved, &self.kept.waits) {
            (Some(_), _) => Err(SdkError::PreparedStale),
            (None, Some(_)) => Err(SdkError::RecipientUnverified),
            (None, None) => Ok(()),
        }
    }

    /// PQP-0143 point 4: what the recipient signs for the row of `op`, which waits for it. `VerdictRefused`: no signer is left to ask;
    /// `Argument`: a row another party's signature is not waited for; else as [`Ask::asks`].
    pub(crate) fn handoff(&self, sdk: &Sdk, op: &str) -> Result<PqzAnonPayoutHandoff, SdkError> {
        if self.by()? != By::Handed {
            return Err(SdkError::Argument);
        }
        self.asks()?;
        let of = self.admitted(&[SIG_MAX_FLOOR], sdk.limits.verdict_margin_secs)?;
        self.handed(&self.about()?, of.ok_or(SdkError::VerdictRefused)?, op)
    }

    /// Takes the recipient's signature `a` as the row's next request once this device's own checks pass (PQP-0143 point 4); nothing is
    /// asked. `RequestAuthRefused`: one of them does not; else as [`Ask::asks`].
    pub(crate) async fn attach(
        &mut self,
        sdk: &Sdk,
        a: &PqzAnonRequestAuth,
    ) -> Result<(), SdkError> {
        const NO: SdkError = SdkError::RequestAuthRefused;
        if self.by()? != By::Handed {
            return Err(SdkError::Argument);
        }
        self.asks()?;
        let margin = sdk.limits.verdict_margin_secs;
        let sig: Value = serde_json::from_str(&a.request_sig).map_err(|_| NO)?;
        let mut lens = vec![];
        leaves(&sig, &mut lens);
        let Admitted { of, least, .. } = match self.admitted(&lens, margin) {
            // the configuration fits a signature of a usual size: this one is none, or too long
            Ok(None) | Err(SdkError::NoFittingPath) => return Err(NO),
            r => r?.ok_or(NO)?,
        };
        let (about, head) = (self.about()?, self.head);
        let (expires, until) = (a.expires_at, a.verdict_valid_until);
        // PQP-0105's range; the last one posted stays while the caps and the margin take it (R9-1)
        let last = self.kept.lives.first().map(|l| l.expected.valid_until());
        // a new one is a minute past the request's end at least, but where the caps leave no such minute (R1-20)
        let tight = least.1 < least.0.min(600).saturating_add(60);
        let next = expires.saturating_add(if tight { 0 } else { 60 });
        let checks = [
            super::scan::word32(&a.verifier).is_ok_and(|v| v == self.side.ua),
            a.pqz_verifier_epoch == self.side.epoch,
            expires.is_multiple_of(60) && until.is_multiple_of(60),
            expires > head && expires <= head.saturating_add(least.0),
            until >= expires && until <= head.saturating_add(least.1),
            until >= head.saturating_add(margin).saturating_add(60),
            (next..=expires.saturating_add(600)).contains(&until) || last == Some(until),
            last_block(&about.args).is_some_and(|b| self.number < b),
        ];
        if checks.contains(&false) {
            return Err(NO);
        }
        let t = Times {
            expires_at: expires,
            valid_until: until,
        };
        let l = Life::with_auth(&about, &self.side, t, ("requestSig", sig), &of);
        let l = l.map_err(|_| NO)?;
        // over exactly the statement and the proof held here, by the party the operation names (VS-0006)
        let on = self.on();
        if !on.asked_by((sdk, &self.chain), &l, &about.subject).await? {
            return Err(NO);
        }
        self.begin(l);
        Ok(())
    }

    /// A new request over the row's statement and proof, by its own signature or by its party's (PQP-0104). `None`: the signers that can be
    /// asked now reach no verdict, their caps leave no time, the last request ends at the same time, which the same signer would answer as
    /// it did, or the party is another's ([`Ask::handoff`]).
    async fn renewed(
        &mut self,
        sdk: &Sdk,
        message: &Value,
        pending: &Value,
        margin: u64,
    ) -> Result<Option<Life>, SdkError> {
        let about = self.about()?;
        let own = match renewal(about.entry, &self.side)? {
            Renewal::Own(field) => {
                let auth = pending.pointer(&format!("/extra/{field}"));
                Some((field, auth.ok_or(SdkError::Internal)?))
            }
            Renewal::RelayerOrRecipient | Renewal::Depositor => None,
        };
        let mut lens = vec![];
        match own {
            Some((_, auth)) => leaves(auth, &mut lens),
            None => lens.push(SIG_MAX_FLOOR),
        }
        let Some(admitted) = self.admitted(&lens, margin)? else {
            return Ok(None);
        };
        let of = admitted.of.clone();
        let (t, field, auth) = match own {
            Some((field, auth)) => {
                let mut b = [0u8; 8];
                getrandom::getrandom(&mut b).map_err(|_| SdkError::Internal)?;
                let pick = |n: u64| u64::from_le_bytes(b) % n.max(1);
                let Some(t) = times(self.head, admitted.least, None, margin, pick) else {
                    return Ok(None);
                };
                (t, field, auth.clone())
            }
            None => {
                let by = self.by()?;
                let h = self.handed(&about, admitted, "")?;
                let path = pending.pointer("/quote/path").cloned();
                let path = path.map(serde_json::from_value::<SubmitPath>);
                let payer = match path.transpose().map_err(|_| SdkError::Internal)? {
                    Some(SubmitPath::SelfRelay { payer }) => Some(payer),
                    _ => None,
                };
                let at = (self.chain.as_str(), about.token);
                let a = signed(sdk, at, &h, (&about.subject, &by), payer.as_ref()).await?;
                let Some(a) = a else {
                    self.why = Some(SdkError::RequestAuthDue);
                    return Ok(None);
                };
                let sig = serde_json::from_str(&a.request_sig).map_err(|_| SdkError::Internal)?;
                let t = Times {
                    expires_at: a.expires_at,
                    valid_until: a.verdict_valid_until,
                };
                (t, "requestSig", sig)
            }
        };
        let last = self.kept.lives.first();
        if last.is_some_and(|l| l.expires_at == t.expires_at) {
            return Ok(None);
        }
        let mut l = Life::with_auth(&about, &self.side, t, (field, auth), &of)?;
        if field == "pqzAuth" {
            // the operation is committed: whoever reads the store may land it
            let sig = pending.get("sig").ok_or(SdkError::Internal)?;
            l.signed_form = Some(signed_form(about.entry, message, sig)?);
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
        let verdict = on.usable(sdk, chain, &kept.lives).await;
        // a signature that is due says more
        if let (Ok(None), None, Some(l)) = (&verdict, &self.why, kept.lives.first()) {
            let of = l.unserved(&lean.paths);
            if !of.is_empty() {
                let of: Vec<_> = of.iter().map(|ua| hex(ua)).collect();
                let of = of.join(", ");
                kept.waits = Some(format!(
                    "{UNKNOWN_ENTRY}: the services of {of} do not serve {} yet",
                    l.entry
                ));
            }
        }
        verdict
    }
}

/// The verdict request of an operation written ahead Committed, as its row keeps it: `op` as the service reads it (VS-0007), whatever
/// form its values were made in.
pub(crate) fn stored(
    (chain, token): (&str, &str),
    op: Value,
    (statement, proof): (&[u8], &str),
    subject: &W,
) -> Result<Value, SdkError> {
    let op = pqz_request_op(&op)?;
    Ok(
        json!({"commitment": "at-request", "chain": chain, "token": token, "op": op, "statement": hex(statement), "proof": proof,
        "subject": hex(subject)}),
    )
}

#[cfg(all(test, feature = "vectors"))]
#[path = "ask_tests.rs"]
pub(super) mod tests;
