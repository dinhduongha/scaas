// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A received message (CLI-PQC-0007, CLI-PQC-0014): the checks in their order, each reached only after the ones before it pass:
//! the envelope opens (`envelope`), its record decodes within bounds (`decode`), its portable signature verifies against the
//! sender's registry record (`signature`), the sender is a member of the epoch as its home orders it (`member`), its
//! `messageId` is new (`duplicate`), its counter is fresh in its scope (`counter`); only then is its chain walked, at most
//! 2^20 steps from the nearest held position (`too-far`), and its content opened, unpadded and checked canonical in `ua-rs`
//! (`content`). A failure is a drop reason: no error, no write, no network call that depends on it.
use crate::check::DropReason;
use crate::content::Content;
use crate::model::at;
use crate::model::{bytes, h, list, num, Epoch, ZERO32};
use crate::order::{self, Shown};
use crate::reads::SessionRef;
use crate::session::Me;
use crate::store::epoch_item;
use crate::{Items, PqChat, PqChatError};
use scaas_sdk::app_core::AppKey;
use scaas_sdk::pqchat_keys::{PqMessageHeader, PqSealedMessage};
use scaas_sdk::pqchat_records::PqChatMessage;
use scaas_sdk::SecretBytes;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// CLI-PQC-0014's walk bound.
pub const WALK_MAX: u64 = 1 << 20;
/// Chain positions held per session; the least recently used is dropped.
pub const POSITIONS_MAX: usize = 64;
/// Counters remembered per received scope `(epoch, sender, device)`.
pub const SEEN_MAX: usize = 1024;
/// Message ids remembered per session for the dedupe.
pub const IDS_MAX: usize = 4096;
/// Envelopes of an epoch not open yet kept per session (the oldest dropped; read again from the stores).
pub const PENDING_MAX: usize = 64;
/// The 1,024-B bucket: a `postMessage` above it only with the user's cost confirmation (UA-7 §6.5).
pub const POST_BUCKET: usize = 1024;
/// AES-256-GCM-SIV's tag: a ciphertext is its padded plaintext's bucket and this (UA-7 §6.4).
pub const TAG: usize = 16;
/// Epochs followed at home in one send before it gives up (`EpochNotFinal`).
pub const EPOCH_STEPS: usize = 64;
/// Distinct devices read per (epoch, sender) (review C-1): a record from one more is dropped (`devices`) before any store write.
pub const DEVICES_MAX: usize = 16;
/// Epochs kept per session below the newest one put in use (review C-1, CLI-PQC-0009): when epoch `n` is put in use, the items
/// of the session's epochs at or below `n - EPOCHS_KEPT` (seen counters, own counters, read positions) are pruned and their
/// records dropped (`pruned`).
// ponytail: a fixed count, not the head's completed ancestors walked; enough for a late send under a parent until its child is final
pub const EPOCHS_KEPT: u64 = 4;

/// An epoch the user can read: its record at home and its key handle (unwrapped or drawn), on the home chain's chain profile.
#[derive(Clone)]
pub struct OpenEpoch {
    pub chain: String,
    pub epoch: Epoch,
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub k: Arc<AppKey>,
}

/// A message that passed every check.
pub struct Received {
    pub message_id: String,
    pub record: PqChatMessage,
    /// the canonical JSON content, only as the SDK's handle (owner 2026-11-22, spec §11)
    pub content: Arc<SecretBytes>,
}

/// The held chain positions and seen ids, in memory only (handles die at the lock; derived again).
#[derive(Default)]
pub struct Chains {
    /// (session, epoch, sender, device) → (counter, position), in use order
    pos: HashMap<String, VecDeque<(String, u64, Arc<AppKey>)>>,
    ids: HashMap<String, VecDeque<String>>,
}

impl Chains {
    /// The nearest held position at or below `counter` of the scope, and its counter.
    fn nearest(&mut self, session: &str, scope: &str, counter: u64) -> Option<(u64, Arc<AppKey>)> {
        let q = self.pos.get_mut(session)?;
        let i = q.iter().position(|(s, c, _)| s == scope && *c <= counter)?;
        let e = q.remove(i)?;
        let out = (e.1, e.2.clone());
        q.push_back(e);
        Some(out)
    }
    fn hold(&mut self, session: &str, scope: &str, counter: u64, p: Arc<AppKey>) {
        let q = self.pos.entry(session.to_string()).or_default();
        q.retain(|(s, _, _)| s != scope);
        q.push_back((scope.to_string(), counter, p));
        while q.len() > POSITIONS_MAX {
            q.pop_front();
        }
    }
    /// How many positions `session` holds.
    pub fn held(&self, session: &str) -> usize {
        self.pos.get(session).map_or(0, VecDeque::len)
    }
    fn seen_id(&self, session: &str, id: &str) -> bool {
        self.ids
            .get(session)
            .is_some_and(|q| q.iter().any(|x| x == id))
    }
    fn add_id(&mut self, session: &str, id: String) {
        let q = self.ids.entry(session.to_string()).or_default();
        q.push_back(id);
        while q.len() > IDS_MAX {
            q.pop_front();
        }
    }
    /// Every handle released (the seed's lock).
    pub fn clear(&mut self) {
        self.pos.clear();
    }
}

/// The record as V1 reads it, its fields by name (no byte format: the SDK builds the typed data).
pub fn record_json(r: &PqChatMessage) -> String {
    serde_json::json!({"sessionId": r.session_id, "epochId": r.epoch_id, "sender": r.sender, "device": r.device,
        "counter": r.counter, "parents": r.parents, "ciphertext": crate::model::hex(&r.ciphertext)})
    .to_string()
}

/// Why a record read did not count: a drop (counted), or a store fault (review C-3 = F-2 (d): the check could not run;
/// nothing counted, the store's code by name, the caller hands the record in again).
#[derive(Debug)]
pub enum Unread {
    Dropped(DropReason),
    Store(PqChatError),
}

impl Unread {
    /// The drop reason; `None` for a store fault.
    pub fn dropped(&self) -> Option<DropReason> {
        match self {
            Unread::Dropped(d) => Some(*d),
            Unread::Store(_) => None,
        }
    }
}

impl From<DropReason> for Unread {
    fn from(d: DropReason) -> Self {
        Unread::Dropped(d)
    }
}

impl From<PqChatError> for Unread {
    fn from(e: PqChatError) -> Self {
        Unread::Store(e)
    }
}

/// A check's outcome as the receive paths take it: `Err` a store fault, `Ok(Err)` a drop.
fn split(r: Result<Received, Unread>) -> Result<Result<Received, DropReason>, PqChatError> {
    match r {
        Ok(m) => Ok(Ok(m)),
        Err(Unread::Dropped(d)) => Ok(Err(d)),
        Err(Unread::Store(e)) => Err(e),
    }
}

/// An RPC failure of the registry read while checking a record's signature (CLI-PQC-0007: not a failed check); any other `Err`
/// of [`PqChat::receive_checked`] is a store fault.
pub(crate) fn unchecked(e: &PqChatError) -> bool {
    matches!(e, PqChatError::Sdk(scaas_sdk::SdkError::Rpc(_)))
}

fn seen_key(e: &Epoch, sender: &str, device: &str) -> String {
    epoch_item(e, &format!("seen/{}/{sender}/{device}", e.id))
}

/// The devices read so far from `sender` in `e` (at most [`DEVICES_MAX`]).
fn devices_key(e: &Epoch, sender: &str) -> String {
    epoch_item(e, &format!("devices/{}/{sender}", e.id))
}

impl PqChat {
    /// An envelope of `ep` read from a store: the checked message, or the reason it was dropped (counted). An RPC error while
    /// verifying its signature counts as `signature` here (the caller holds the envelope); a store read keeps its position
    /// instead ([`PqChat::read_chain_store`]). A store fault is [`Unread::Store`] by the store's code (review C-3), nothing
    /// counted: the caller holds the envelope and hands it in again.
    pub async fn receive(&self, ep: &OpenEpoch, env: Vec<u8>) -> Result<Received, Unread> {
        match self.receive_checked(ep, env).await {
            Ok(r) => r.map_err(Unread::Dropped),
            Err(e) if unchecked(&e) => {
                self.drops.add(&ep.epoch.session_id, DropReason::Signature);
                Err(Unread::Dropped(DropReason::Signature))
            }
            Err(e) => Err(Unread::Store(e)),
        }
    }

    /// [`PqChat::receive`] with an RPC error while verifying the record's signature apart (CLI-PQC-0007: drop what fails, not
    /// what could not be checked): `Err`, nothing counted, the caller reads it again; so is a store fault ([`unchecked`]
    /// tells them apart).
    pub(crate) async fn receive_checked(
        &self,
        ep: &OpenEpoch,
        env: Vec<u8>,
    ) -> Result<Result<Received, DropReason>, PqChatError> {
        let r = self.receive_inner(ep, env).await?;
        if let Err(d) = &r {
            self.drops.add(&ep.epoch.session_id, *d);
        }
        Ok(r)
    }

    async fn receive_inner(
        &self,
        ep: &OpenEpoch,
        env: Vec<u8>,
    ) -> Result<Result<Received, DropReason>, PqChatError> {
        let (sid, eid) = (&ep.epoch.session_id, &ep.epoch.id);
        let inner = match self
            .app
            .pqchat_open_envelope(ep.k.clone(), sid.clone(), eid.clone(), env)
        {
            Ok(i) => i,
            Err(e) if e.code() == "Aead" => return Ok(Err(DropReason::Envelope)),
            Err(_) => return Ok(Err(DropReason::Decode)),
        };
        let r = inner.record;
        if r.session_id.to_ascii_lowercase() != *sid || r.epoch_id.to_ascii_lowercase() != *eid {
            return Ok(Err(DropReason::Envelope));
        }
        // a non-member's record is dropped before any registry read: its author would choose what that read costs (R-2)
        if !ep.epoch.has_member(&r.sender.to_ascii_lowercase()) {
            return Ok(Err(DropReason::Member));
        }
        match self
            .app
            .verify_pqchat_record(
                ep.chain.clone(),
                r.sender.clone(),
                "PqChatMessage".into(),
                record_json(&r),
                inner.sig,
            )
            .await
        {
            Ok(true) => {}
            // a revert is the registry's own answer for that block: the check failed; any other RPC failure could not check
            Err(e @ scaas_sdk::SdkError::Rpc(_)) if e.code() != "Revert" => return Err(e.into()),
            _ => return Ok(Err(DropReason::Signature)),
        }
        split(self.accept_record(ep, r).await)
    }

    /// A message posted at `instance` (`messageAt(sessionId, index)`, a trusted read), only from a listed instance: on an
    /// `sstore2` instance with the sender's kept signature verified (CLI-PQC-0015); on a `none` one on the contract's check
    /// (K12), or refused under `require_signed_records`; then the sender's membership checked again at the home (`ep`, read
    /// there) and the checks after the signature. A store fault is [`Unread::Store`] by the store's code (review C-3),
    /// nothing counted.
    pub async fn posted(
        &self,
        instance: &str,
        index: u64,
        ep: &OpenEpoch,
    ) -> Result<Received, Unread> {
        let r = self.posted_inner(instance, index, ep).await;
        if let Err(Unread::Dropped(d)) = &r {
            self.drops.add(&ep.epoch.session_id, *d);
        }
        r
    }

    async fn posted_inner(
        &self,
        instance: &str,
        index: u64,
        ep: &OpenEpoch,
    ) -> Result<Received, Unread> {
        if !self
            .listed(&ep.chain, instance)
            .await
            .map_err(|_| DropReason::Unlisted)?
        {
            return Err(DropReason::Unlisted.into());
        }
        let a = serde_json::json!({ "sessionId": ep.epoch.session_id, "index": index.to_string() });
        let v = self
            .net
            .read(&ep.chain, instance, "IPqChat.messageAt", a)
            .await
            .map_err(|_| DropReason::Decode)?;
        let m = &at(&v, "m");
        let d = |_| DropReason::Decode;
        let r = PqChatMessage {
            session_id: h(at(m, "sessionId")).map_err(d)?,
            epoch_id: h(at(m, "epochId")).map_err(d)?,
            sender: h(at(m, "sender")).map_err(d)?,
            device: h(at(m, "device")).map_err(d)?,
            counter: num(at(m, "counter")).map_err(d)?,
            parents: list(at(m, "parents")).map_err(d)?,
            ciphertext: bytes(at(m, "ciphertext")).map_err(d)?,
        };
        if r.session_id != ep.epoch.session_id || r.epoch_id != ep.epoch.id {
            return Err(DropReason::Control.into());
        }
        // CLI-PQC-0015: an `sstore2` instance keeps the message's signature, so it counts only when the sender's verifies; a
        // `none` one counts on the contract's check (K12), or is refused under `require_signed_records`
        if self.verifies(&ep.chain, instance).await? {
            let rec: serde_json::Value =
                serde_json::from_str(&record_json(&r)).map_err(|_| DropReason::Decode)?;
            let a =
                serde_json::json!({ "sessionId": ep.epoch.session_id, "index": index.to_string() });
            self.verify_kept(
                &ep.chain,
                instance,
                &r.sender,
                "PqChatMessage",
                &rec,
                ("IPqChat.messageSig", a),
            )
            .await?;
        }
        self.accept_record(ep, r).await
    }

    /// The checks after the signature (or, for a `messageAt` record, after the contract's): member at home, dedupe,
    /// counter, walk, content. A store fault is [`Unread::Store`] (review C-3 = F-2 (d)), never a drop.
    async fn accept_record(&self, ep: &OpenEpoch, r: PqChatMessage) -> Result<Received, Unread> {
        let sid = &ep.epoch.session_id;
        let sender = r.sender.to_ascii_lowercase();
        let device = r.device.to_ascii_lowercase();
        if !ep.epoch.has_member(&sender) {
            return Err(DropReason::Member.into());
        }
        let id = self
            .app
            .pqchat_message_id(r.clone())
            .map_err(|_| DropReason::Decode)?;
        if self.chains().seen_id(sid, &id) {
            return Err(DropReason::Duplicate.into());
        }
        // review C-1: an epoch pruned, then a device past the bound, before any store write
        let store = Items(&*self.store);
        let w = store.pruned(sid).await?;
        if w.is_some_and(|w| ep.epoch.epoch <= w) {
            return Err(DropReason::Pruned.into());
        }
        let dkey = devices_key(&ep.epoch, &sender);
        let devices: Vec<String> = store.get(&dkey).await?.unwrap_or_default();
        let new_device = !devices.contains(&device);
        if new_device && devices.len() >= DEVICES_MAX {
            return Err(DropReason::Devices.into());
        }
        let key = seen_key(&ep.epoch, &sender, &device);
        let seen: Vec<u64> = store.get(&key).await?.unwrap_or_default();
        if seen.contains(&r.counter)
            || (seen.len() >= SEEN_MAX && seen.first().is_some_and(|m| r.counter <= *m))
        {
            return Err(DropReason::Counter.into());
        }
        let pos = self.position(ep, &sender, &device, r.counter)?;
        let content = Arc::new(
            self.app
                .pqchat_open_message(pos, r.clone())
                .map_err(|_| DropReason::Content)?,
        );
        // counted only once it opened: a record that fails later spends nothing of the scope
        if new_device {
            let mut full = false;
            store
                .update::<Vec<String>, _>(&dkey, |v| {
                    let mut v = v.unwrap_or_default();
                    full = !v.contains(&device) && v.len() >= DEVICES_MAX;
                    if !full && !v.contains(&device) {
                        v.push(device.clone());
                    }
                    Ok(v)
                })
                .await?;
            if full {
                return Err(DropReason::Devices.into());
            }
        }
        let c = r.counter;
        store
            .update::<Vec<u64>, _>(&key, |v| {
                let mut v = v.unwrap_or_default();
                if let Err(i) = v.binary_search(&c) {
                    v.insert(i, c);
                }
                while v.len() > SEEN_MAX {
                    v.remove(0);
                }
                Ok(v)
            })
            .await?;
        self.chains().add_id(sid, id.clone());
        let p = content.with(Content::parse);
        self.show(ep, &r, &id, p, content.clone());
        Ok(Received {
            message_id: id,
            record: r,
            content,
        })
    }

    /// The position of `(sender, device)`'s chain at `counter`: from the nearest held one at or below it, else from `ck_0`,
    /// in one `advance` of at most [`WALK_MAX`] steps (`too-far` beyond).
    fn position(
        &self,
        ep: &OpenEpoch,
        sender: &str,
        device: &str,
        counter: u64,
    ) -> Result<Arc<AppKey>, DropReason> {
        let sid = &ep.epoch.session_id;
        let scope = format!("{}/{sender}/{device}", ep.epoch.id);
        let near = self.chains().nearest(sid, &scope, counter);
        let (from, p) = match near {
            Some(x) => x,
            None => {
                let p = self
                    .app
                    .pqchat_chain(
                        ep.k.clone(),
                        sid.clone(),
                        ep.epoch.id.clone(),
                        sender.into(),
                        device.into(),
                    )
                    .map_err(|_| DropReason::Content)?;
                (0, p)
            }
        };
        let n = counter - from;
        if n > WALK_MAX {
            return Err(DropReason::TooFar);
        }
        let at = if n == 0 {
            p
        } else {
            self.app
                .pqchat_advance(p, n)
                .map_err(|_| DropReason::TooFar)?
        };
        self.chains().hold(sid, &scope, counter, at.clone());
        Ok(at)
    }

    fn chains(&self) -> std::sync::MutexGuard<'_, Chains> {
        self.chains
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A message sealed and signed for every store of its epoch (S5): the bytes each store takes are the same.
pub struct Outgoing {
    pub epoch: Arc<OpenEpoch>,
    pub sealed: PqSealedMessage,
}

impl Outgoing {
    /// The padded plaintext's bucket: the ciphertext less its tag.
    pub fn bucket(&self) -> usize {
        self.sealed.record.ciphertext.len().saturating_sub(TAG)
    }

    /// `postMessage`'s arguments by name: the envelope's own record and signature (their ABI encoding is the SDK's `inner`,
    /// the envelope's inner bytes), so the message has one `messageId` on every store. Rust-only (a JSON value).
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub fn post_args(&self) -> Value {
        let r = &self.sealed.record;
        json!({"m": {"sessionId": r.session_id, "epochId": r.epoch_id, "sender": r.sender, "device": r.device,
            "counter": r.counter.to_string(), "parents": r.parents, "ciphertext": crate::model::hex(&r.ciphertext)},
            "sig": crate::session::sig_json(&self.sealed.sig)})
    }
}

/// What became of an envelope handed in from a store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    Shown(String),
    /// kept until its epoch is open (bounded)
    Buffered,
    Dropped(DropReason),
}

/// An epoch in use and its hint.
type Hinted = (Vec<u8>, Arc<OpenEpoch>);

/// The epochs in use on this device (in memory: handles die at the lock), per session, with their hints.
#[derive(Default)]
pub(crate) struct InUse(HashMap<String, Vec<Hinted>>);

fn pending_key(session: &str) -> String {
    format!("pending/{session}")
}

impl PqChat {
    /// How many chain positions `session` holds (CLI-PQC-0014's bound: [`POSITIONS_MAX`]).
    pub fn held_positions(&self, session: &str) -> usize {
        self.chains().held(&session.to_ascii_lowercase())
    }

    /// The seed was locked (or the app starts with it locked): every chain position and epoch key handle released;
    /// positions are derived again, lazily, when a message needs one after the epochs are open again; Matrix events kept
    /// until [`PqChat::resume`] (CLI-PQC-0010).
    pub fn locked(&self) {
        self.set_locked(true);
        self.chains().clear();
        self.in_use().0.clear();
        // `sealedInfo` plaintext (a waiting room's id): found again after the unlock
        self.added
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        // R2-C-6 of the T4-T9 re-check: the tree epochs' info goes with their `K` (opened again by `tree_open`)
        self.tree_epochs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn in_use(&self) -> std::sync::MutexGuard<'_, InUse> {
        self.in_use
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `session`'s newest epoch in use.
    pub(crate) fn newest(&self, session: &str) -> Option<Arc<OpenEpoch>> {
        let u = self.in_use();
        let v = u.0.get(&session.to_ascii_lowercase())?;
        v.iter()
            .map(|x| &x.1)
            .max_by_key(|e| e.epoch.epoch)
            .cloned()
    }

    fn timelines(&self) -> std::sync::MutexGuard<'_, HashMap<String, order::Timeline>> {
        self.timelines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `session`'s messages in display order (UA-7 P19, P49).
    pub fn timeline(&self, session: &str) -> Vec<order::Message> {
        self.timelines()
            .get(&session.to_ascii_lowercase())
            .map(order::Timeline::view)
            .unwrap_or_default()
    }

    pub(crate) fn show(
        &self,
        ep: &OpenEpoch,
        r: &PqChatMessage,
        id: &str,
        p: crate::content::Parsed,
        content: Arc<SecretBytes>,
    ) {
        let sender = r.sender.to_ascii_lowercase();
        // display only, and only from a leaf of that seat in the epoch
        let on_behalf_of = p.on_behalf_of.filter(|seat| {
            *seat != ZERO32
                && ep
                    .epoch
                    .members
                    .iter()
                    .any(|m| m.ua == sender && m.via == *seat)
        });
        let m = Shown {
            id: id.to_string(),
            epoch: ep.epoch.id.clone(),
            sender,
            device: r.device.to_ascii_lowercase(),
            counter: r.counter,
            parents: r.parents.iter().map(|x| x.to_ascii_lowercase()).collect(),
            ts: p.ts,
            on_behalf_of,
            kind: p.content.kind(),
            target: p.content.target().map(str::to_string),
            content,
        };
        self.timelines()
            .entry(ep.epoch.session_id.clone())
            .or_default()
            .add(m);
    }

    /// `ep` of `s` in use on this device: its envelopes read from now on, those kept for it read now; when it is a complete
    /// child of an epoch in use, sends under the parent are held until the home's final block shows it (CLI-PQC-0007); a
    /// rekey naming a store the user has not confirmed is told (`StoresChanged`, CLI-PQC-0006).
    pub async fn use_epoch(
        &self,
        s: &SessionRef,
        ep: OpenEpoch,
    ) -> Result<Arc<OpenEpoch>, PqChatError> {
        let hint = self.app.pqchat_hint(ep.k.clone())?;
        let sid = ep.epoch.session_id.clone();
        let ep = Arc::new(ep);
        let parent = {
            let mut u = self.in_use();
            let v = u.0.entry(sid.clone()).or_default();
            v.retain(|(_, e)| e.epoch.id != ep.epoch.id);
            v.push((hint.clone(), ep.clone()));
            v.iter()
                .find(|(_, e)| e.epoch.id == ep.epoch.parent)
                .map(|(_, e)| e.epoch.admins.clone())
        };
        self.stores_changed(&ep, parent.as_deref()).await;
        // review C-1: the epochs EPOCHS_KEPT or more below this one pruned (the watermark only rises)
        if let Some(w) = ep.epoch.epoch.checked_sub(EPOCHS_KEPT) {
            Items(&*self.store).prune(&sid, w).await?;
        }
        if parent.is_some() && ep.epoch.epoch > 0 {
            let c = self
                .net
                .read(
                    &s.chain,
                    &s.home,
                    "IPqChat.epochComplete",
                    json!({ "epochId": ep.epoch.id }),
                )
                .await?;
            if at(&c, "0") == true {
                self.saw_child(&ep.epoch.parent, &ep.epoch.id);
            }
        }
        let key = pending_key(&sid);
        let ours = |h: &String| *h == crate::model::hex(&hint);
        let waiting: Vec<(String, String)> =
            Items(&*self.store).get(&key).await?.unwrap_or_default();
        // each kept envelope of this epoch read, and removed once read (shown or dropped); a check that could not run (an RPC
        // failure) keeps it for the next use (R-7); a store fault stops here by its code, every unread one still kept
        // (review C-3: removed only after the read, so a lock part-way loses none)
        let (mut done, mut fault) = (vec![], None);
        for x in waiting.into_iter().filter(|(h, _)| ours(h)) {
            if let Ok(b) = crate::model::unhex(&x.1) {
                match self.receive_checked(&ep, b).await {
                    Err(e) if unchecked(&e) => continue,
                    Err(e) => {
                        fault = Some(e);
                        break;
                    }
                    Ok(_) => {}
                }
            }
            done.push(x);
        }
        if !done.is_empty() {
            Items(&*self.store)
                .update::<Vec<(String, String)>, _>(&key, |v| {
                    let mut v = v.unwrap_or_default();
                    v.retain(|x| !done.contains(x));
                    Ok(v)
                })
                .await?;
        }
        match fault {
            Some(e) => Err(e),
            None => Ok(ep),
        }
    }

    /// An envelope under `hint` handed in from a store of `session`: read under its epoch, or kept (at most
    /// [`PENDING_MAX`] per session, the oldest dropped) until that epoch is in use.
    pub async fn incoming(
        &self,
        session: &str,
        hint: &[u8],
        env: Vec<u8>,
    ) -> Result<Incoming, PqChatError> {
        Ok(self.incoming_from(session, hint, env).await?.0)
    }

    /// [`PqChat::incoming`], with the sender UA of a message shown.
    pub(crate) async fn incoming_from(
        &self,
        session: &str,
        hint: &[u8],
        env: Vec<u8>,
    ) -> Result<(Incoming, Option<String>), PqChatError> {
        let sid = session.to_ascii_lowercase();
        if hint.len() != 8 {
            self.drops.add(&sid, DropReason::Decode);
            return Ok((Incoming::Dropped(DropReason::Decode), None));
        }
        let ep = self.in_use().0.get(&sid).and_then(|v| {
            v.iter()
                .find(|(h, _)| h.as_slice() == hint)
                .map(|(_, e)| e.clone())
        });
        if let Some(ep) = ep {
            return Ok(match self.receive(&ep, env).await {
                Ok(r) => (
                    Incoming::Shown(r.message_id),
                    Some(r.record.sender.to_ascii_lowercase()),
                ),
                Err(Unread::Dropped(d)) => (Incoming::Dropped(d), None),
                Err(Unread::Store(e)) => return Err(e),
            });
        }
        let item = (crate::model::hex(hint), crate::model::hex(&env));
        Items(&*self.store)
            .update::<Vec<(String, String)>, _>(&pending_key(&sid), |v| {
                let mut v = v.unwrap_or_default();
                v.push(item.clone());
                while v.len() > PENDING_MAX {
                    v.remove(0);
                }
                Ok(v)
            })
            .await?;
        Ok((Incoming::Buffered, None))
    }

    /// How many envelopes `session` keeps for epochs not in use.
    pub async fn pending(&self, session: &str) -> Result<usize, PqChatError> {
        Ok(Items(&*self.store)
            .get::<Vec<(String, String)>>(&pending_key(&session.to_ascii_lowercase()))
            .await?
            .map_or(0, |v| v.len()))
    }

    /// The epoch a send of `s` goes under: the latest in use, followed at home to its final child (opened for `me`, then in
    /// use); `EpochNotFinal` while a complete child seen is not final; `SessionEnded` when `me` left or was removed at or below
    /// it, read before anything is sealed or signed; `NotMember` when `me` is no member of it.
    pub(crate) async fn send_under(
        &self,
        s: &SessionRef,
        me: &Me,
    ) -> Result<Arc<OpenEpoch>, PqChatError> {
        let sid = s.session_id.to_ascii_lowercase();
        let latest = |u: &InUse| {
            u.0.get(&sid)
                .and_then(|v| v.iter().max_by_key(|(_, e)| e.epoch.epoch))
                .map(|(_, e)| e.clone())
        };
        let in_use = |id: &str| {
            self.in_use().0.get(&sid).and_then(|v| {
                v.iter()
                    .find(|(_, e)| e.epoch.id == id)
                    .map(|(_, e)| e.clone())
            })
        };
        let ua = me.ua.to_ascii_lowercase();
        let mut ep = latest(&self.in_use()).ok_or(PqChatError::SessionUnknown)?;
        // a child seen and not final yet: its parent's final state at home decides
        let parent = self
            .unfinal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(_, c)| **c == ep.epoch.id)
            .map(|(p, _)| p.clone());
        if let Some(p) = parent.and_then(|p| in_use(&p)) {
            ep = p;
        }
        if self.tree_epoch(&ep.epoch.id).is_some() {
            self.tree_exit_refused(s, &ua).await?;
        }
        for _ in 0..EPOCH_STEPS {
            let id = self.send_epoch(s, &ep.epoch.id).await?;
            if id == ep.epoch.id {
                // a flat session's exits under its head, read at each send (a tree's: above, `goneOf`)
                if self.tree_epoch(&id).is_none() {
                    crate::ended::refuse(self.flat_ended(s, &ep.epoch, &ua).await?)?;
                }
                return Ok(ep);
            }
            ep = match in_use(&id) {
                Some(e) => e,
                // a tree epoch's child opens only through a replay (CLI-PQC-0017): the app replays, then sends
                None if self.tree_epoch(&ep.epoch.id).is_some() => {
                    return Err(PqChatError::EpochTaken)
                }
                None => match self.open_epoch(s, &id, &me.key, &me.ua, None).await {
                    Ok(open) => self.use_epoch(s, open).await?,
                    Err(DropReason::Member) => {
                        return Err(self.ended_or(s, &ua, PqChatError::NotMember).await)
                    }
                    Err(_) => return Err(PqChatError::Internal),
                },
            };
        }
        Err(PqChatError::EpochNotFinal)
    }

    /// The own chain's position at `counter`: from the nearest held one at or below it, else from `ck_0`, in steps of at
    /// most [`WALK_MAX`].
    fn own_position(
        &self,
        ep: &OpenEpoch,
        ua: &str,
        device: &str,
        counter: u64,
    ) -> Result<Arc<AppKey>, PqChatError> {
        let sid = &ep.epoch.session_id;
        let scope = format!("{}/{ua}/{device}", ep.epoch.id);
        let near = self.chains().nearest(sid, &scope, counter);
        let (mut at, mut p) = match near {
            Some(x) => x,
            None => (
                0,
                self.app.pqchat_chain(
                    ep.k.clone(),
                    sid.clone(),
                    ep.epoch.id.clone(),
                    ua.into(),
                    device.into(),
                )?,
            ),
        };
        while at < counter {
            let n = (counter - at).min(WALK_MAX);
            p = self.app.pqchat_advance(p, n)?;
            at += n;
        }
        self.chains().hold(sid, &scope, counter, p.clone());
        Ok(p)
    }

    /// `content` sealed and signed for every store of `s` by `me` (S5, no per-message prompt): under the epoch
    /// [`PqChat::send_under`] gives, at the own chain's next counter, **taken before the seal**, its `parents` the session's
    /// heads; shown at once, its id seen (its copy from a store is a duplicate). Rust-only, as [`Content`] is.
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub async fn seal(
        &self,
        s: &SessionRef,
        me: &Me,
        content: &Content,
        ts: Option<u64>,
    ) -> Result<Outgoing, PqChatError> {
        crate::session::seed_of(&me.key)?;
        let v = content.value(ts)?;
        let ep = self.send_under(s, me).await?;
        let out = self.seal_under(&ep, me, &v, None).await?;
        self.mine(&out, &v);
        Ok(out)
    }

    /// An own message sent: shown, its id seen (its copy from a store is a duplicate).
    pub(crate) fn mine(&self, out: &Outgoing, v: &Value) {
        let sealed = &out.sealed;
        self.chains()
            .add_id(&out.epoch.epoch.session_id, sealed.message_id.clone());
        // review T26 C-10: the content's text in a buffer that wipes itself, moved into the handle (sealed: no copy call writes it)
        let Ok(text) = serde_json::to_vec(v) else {
            return;
        };
        let text = zeroize::Zeroizing::new(text);
        let p = Content::parse(&text);
        let Ok(h) = SecretBytes::from_zeroizing(text) else {
            return;
        };
        self.show(
            &out.epoch,
            &sealed.record,
            &sealed.message_id,
            p,
            Arc::new(h),
        );
    }

    /// `v` sealed at the own chain's next counter; with `file`, a `file` content whose key the SDK enters from that handle.
    pub(crate) async fn seal_under(
        &self,
        ep: &Arc<OpenEpoch>,
        me: &Me,
        v: &Value,
        file: Option<Arc<AppKey>>,
    ) -> Result<Outgoing, PqChatError> {
        let ua = me.ua.to_ascii_lowercase();
        let sid = ep.epoch.session_id.clone();
        if !ep.epoch.has_member(&ua) {
            return Err(PqChatError::NotMember);
        }
        let device = self.device().await?;
        let counter = self.take_counter(&ep.epoch, &device).await?;
        let heads = self
            .timelines()
            .get(&sid)
            .map(|t| t.heads().to_vec())
            .unwrap_or_default();
        let parents = order::parents(&heads)?;
        let pos = self.own_position(ep, &ua, &device, counter)?;
        let header = PqMessageHeader {
            session_id: sid.clone(),
            epoch_id: ep.epoch.id.clone(),
            device,
            counter,
            parents,
        };
        let (key, k) = (me.key.clone(), ep.k.clone());
        let sealed = match file {
            None => {
                self.app
                    .pqchat_seal_message(key, k, pos, header, v.to_string())
                    .await?
            }
            Some(f) => {
                self.app
                    .pqchat_seal_file_message(key, k, pos, header, v.to_string(), f)
                    .await?
            }
        };
        if sealed.record.sender.to_ascii_lowercase() != ua {
            return Err(PqChatError::Internal);
        }
        Ok(Outgoing {
            epoch: ep.clone(),
            sealed,
        })
    }
}
