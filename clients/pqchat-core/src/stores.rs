// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A session's stores (CLI-PQC-0006; UA-7 P27, P29, P49, §6.5): one send builds one signed record and one envelope and delivers
//! the same bytes to every store of the epoch's list that its type may use (`typing` to the Matrix room only, none without
//! one); a list naming a kind this build does not implement refuses the send before anything is signed (`StoreUnsupported`);
//! chain-store gas is spent only under the session's consent (`ChainCostUnconfirmed`), `receipt` off by default while a chain
//! store is listed; `postMessage` only on the user's choice, above the 1,024-B bucket only with the cost confirmation
//! (`ContentTooLarge`); a store the user has not confirmed is neither written nor read (`StoreUnconfirmed`), and a rekey that
//! brings one is told (`StoresChanged`, by an admin or not).
use crate::content::Content;
use crate::file::{FileToSend, FileUpload};
use crate::message::{OpenEpoch, POST_BUCKET};
use crate::reads::SessionRef;
use crate::session::{check_stores, Info, Me, StoreEntry};
use crate::{Event, Items, PqChat, PqChatError};
use scaas_sdk::op::KeyRef;
use scaas_sdk::SecretBytes;
use std::sync::Arc;

/// The user's choices for a session on this device (spec §7): the stores confirmed, the chain-store spend consent, receipts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Prefs {
    pub confirmed: Vec<StoreEntry>,
    pub chain_spend: bool,
    /// `None`: on unless a chain store is listed
    pub receipts: Option<bool>,
    /// the store list the user last previewed while the session was pending: what an acceptance confirms (CLI-PQC-0006)
    #[serde(default)]
    pub seen: Vec<StoreEntry>,
    /// the spend consent was asked with a gas figure, or asked again since one exists (message-cost, point 4); a consent kept
    /// before this field was asked with none
    #[serde(default)]
    pub figure_shown: bool,
    /// a consent given with no figure was cleared because there is one now, and the user has not answered again yet
    #[serde(default)]
    pub asked: bool,
    /// a list was shown while the session was pending (an empty one too), or confirmed: no open confirms one any more
    #[serde(default)]
    pub listed: bool,
}

/// How one message goes on chain: the payer of its chain writes, and the user's choices for it.
#[derive(Debug, Clone)]
pub struct SendOpts {
    pub payer: KeyRef,
    /// `postMessage` at the home instance as well (D2)
    pub post: bool,
    /// the user confirmed the cost of a `postMessage` above the 1,024-B bucket
    pub post_cost_confirmed: bool,
}

/// The user's answer to the question whether messages may be stored on a chain for gas (asked at creation, at acceptance, and when
/// [`Opened::ask_spend`](crate::consent::Opened::ask_spend) says so).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainSpend {
    /// nothing is written to a chain store
    No,
    /// yes, with [`PqChat::message_cost`]'s figure shown with the question for every chain store of the session
    YesWithFigure,
    /// yes, with no figure shown (there was none): asked again once there is one
    YesWithoutFigure,
}

/// One store's outcome of a send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// the SDK operation's id (a chain write) or empty (a Matrix event sent)
    Sent(String),
    /// this store only; the code
    Failed(&'static str),
    /// a store of the list the user has not confirmed: not written
    Unconfirmed,
}

/// What a send did: the message's id (none when nothing was sent), each store's outcome, the `postMessage`'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendReport {
    pub message_id: Option<String>,
    /// each store by its index in the epoch's list (the list itself is `sealedInfo` plaintext, read through
    /// [`PqChat::info`])
    pub stores: Vec<(u32, Delivery)>,
    pub post: Option<Delivery>,
}

/// What a send carries: a content, or a file the SDK seals first (`file`).
#[derive(Clone, Copy)]
pub(crate) enum Body<'a> {
    Content(&'a Content),
    File(&'a FileToSend),
}

/// A `sealedInfo` handle read by its named fields.
pub(crate) fn read_info(h: &SecretBytes) -> Result<Info, PqChatError> {
    h.with(|b| serde_json::from_slice(b))
        .map_err(|_| PqChatError::Internal)
}

fn prefs_key(session: &str) -> String {
    format!("prefs/{}", session.to_ascii_lowercase())
}

fn is_matrix(e: &StoreEntry) -> bool {
    matches!(e, StoreEntry::Matrix { .. })
}

impl PqChat {
    /// The user's choices for `session` on this device (its confirmed stores are `sealedInfo` plaintext: crate-only).
    pub(crate) async fn prefs(&self, session: &str) -> Result<Prefs, PqChatError> {
        let key = prefs_key(session);
        match Items(&*self.store).get(&key).await {
            Ok(p) => Ok(p.unwrap_or_default()),
            // rolled back: deleted unread, the defaults (CLI-PQC-0009)
            Err(e) => self
                .reset_rolled_back(&key, e)
                .await
                .map(|()| Prefs::default()),
        }
    }

    pub(crate) async fn set_prefs(
        &self,
        session: &str,
        f: impl Fn(&mut Prefs),
    ) -> Result<(), PqChatError> {
        let key = prefs_key(session);
        let g = |p: Option<Prefs>| {
            let mut p = p.unwrap_or_default();
            f(&mut p);
            Ok(p)
        };
        if let Err(e) = Items(&*self.store).update(&key, &g).await {
            self.reset_rolled_back(&key, e).await?;
            Items(&*self.store).update(&key, &g).await?;
        }
        Ok(())
    }

    /// The user's per-session consent to chain-store gas (asked with the figure per message at creation or acceptance). A consent
    /// given without a figure is asked again, once: the first [`PqChat::open_session`] that finds a figure clears it, and every
    /// open says so ([`Opened::ask_spend`](crate::consent::Opened::ask_spend)) until this call answers.
    pub async fn consent_chain_spend(
        &self,
        session: &str,
        spend: ChainSpend,
    ) -> Result<(), PqChatError> {
        self.set_prefs(session, |p| {
            (p.chain_spend, p.asked) = (spend != ChainSpend::No, false);
            // once asked again (message-cost, point 4) it is not a third time
            p.figure_shown |= spend == ChainSpend::YesWithFigure;
        })
        .await
    }

    /// Whether a send of `ep` needs the user's spend consent and has none (a chain store of its list is confirmed; nothing is
    /// sent to an unconfirmed one): the front-end asks, since the send would be refused (`ChainCostUnconfirmed`; CLI-PQC-0006).
    pub async fn chain_spend_asked(&self, ep: &OpenEpoch) -> Result<bool, PqChatError> {
        let (info, p) = (self.info_of(ep)?, self.prefs(&ep.epoch.session_id).await?);
        let used = |s: &StoreEntry| s.on_chain() && p.confirmed.contains(s);
        Ok(!p.chain_spend && info.stores.iter().any(used))
    }

    /// The user's choice of read receipts for `session`.
    pub async fn set_receipts(&self, session: &str, on: bool) -> Result<(), PqChatError> {
        self.set_prefs(session, |p| p.receipts = Some(on)).await
    }

    /// Every store `ep`'s list names, confirmed by the user: written to and read from from now on. A chain store added to a
    /// session that had stores confirmed already (a rekey's) clears the spend consent: asked again with the new figure
    /// (CLI-PQC-0006).
    pub async fn confirm_stores(&self, ep: &OpenEpoch) -> Result<(), PqChatError> {
        let stores = self.info_of(ep)?.stores;
        self.set_prefs(&ep.epoch.session_id, |p| {
            let later = !p.confirmed.is_empty();
            p.listed = true;
            for s in &stores {
                if !p.confirmed.contains(s) {
                    if later && s.on_chain() {
                        (p.chain_spend, p.figure_shown) = (false, false);
                    }
                    p.confirmed.push(s.clone());
                }
            }
        })
        .await
    }

    /// The stores `ep` lists confirmed on the session's first open on this device where no preview showed a list; at every
    /// other open nothing: what the acceptance confirmed holds, a later epoch's new store waits for the user (CLI-PQC-0006).
    pub async fn confirm_first_stores(&self, ep: &OpenEpoch) -> Result<(), PqChatError> {
        let p = self.prefs(&ep.epoch.session_id).await?;
        if p.confirmed.is_empty() && !p.listed {
            self.confirm_stores(ep).await?;
        }
        Ok(())
    }

    /// The store list a preview of `session` showed, kept for the acceptance to confirm ([`PqChat::accept`]); of an accepted
    /// session nothing is kept. [`PqChat::preview`] calls it; the caller does where it previews a tree session.
    pub async fn stores_shown(
        &self,
        session: &str,
        stores: &[StoreEntry],
    ) -> Result<(), PqChatError> {
        if self.is_accepted(session).await? {
            return Ok(());
        }
        self.set_prefs(session, |p| {
            p.seen = stores.to_vec();
            p.listed = true;
        })
        .await
    }

    /// `ep`'s `sealedInfo` opened (K5), its JSON only as the SDK's handle (owner 2026-11-22, spec §11); a tree epoch's
    /// ([`PqChat::tree_open`]) is the info in force there from the replay (`TreeInfoMissing` when the device holds none).
    pub fn info(&self, ep: &OpenEpoch) -> Result<Arc<SecretBytes>, PqChatError> {
        if let Some(i) = self.tree_epoch(&ep.epoch.id) {
            return i.ok_or(PqChatError::TreeInfoMissing);
        }
        Ok(Arc::new(self.app.pqchat_open_info(
            ep.k.clone(),
            ep.epoch.session_id.clone(),
            ep.epoch.id.clone(),
            ep.epoch.sealed_info.clone(),
        )?))
    }

    /// `ep`'s `sealedInfo` read by its named fields, where the crate acts on it.
    pub(crate) fn info_of(&self, ep: &OpenEpoch) -> Result<Info, PqChatError> {
        read_info(&*self.info(ep)?)
    }

    /// The chain stores of `info` on a test chain the app serves (its chain profile key `…-testnet`): warned about, since a test
    /// chain can be retired with its data (UA-7 P27).
    pub fn test_chain_stores(&self, info: &Info) -> Vec<StoreEntry> {
        info.stores
            .iter()
            .filter(|e| match e {
                StoreEntry::Chain {
                    chain_id,
                    chain_uid,
                    ..
                }
                | StoreEntry::Chainstore {
                    chain_id,
                    chain_uid,
                    ..
                } => {
                    self.conf.chains.iter().any(|c| {
                        self.serves(c, chain_id, chain_uid) && c.chain.ends_with("-testnet")
                    })
                }
                _ => false,
            })
            .cloned()
            .collect()
    }

    /// A rekey's list naming a store the user has not confirmed: `StoresChanged`, with whether its author is an admin of the
    /// parent (`parent_admins`; the epoch's own when the parent is not in use). Nothing for a session the user has confirmed
    /// nothing of yet.
    pub(crate) async fn stores_changed(&self, ep: &OpenEpoch, parent_admins: Option<&[String]>) {
        if ep.epoch.epoch == 0 {
            return;
        }
        let (Ok(info), Ok(p)) = (self.info_of(ep), self.prefs(&ep.epoch.session_id).await) else {
            return;
        };
        if p.confirmed.is_empty() || info.stores.iter().all(|s| p.confirmed.contains(s)) {
            return;
        }
        let admins = parent_admins.unwrap_or(&ep.epoch.admins);
        self.event(Event::StoresChanged {
            session: ep.epoch.session_id.clone(),
            author: ep.epoch.author.clone(),
            by_admin: admins.contains(&ep.epoch.author),
        });
    }

    /// The content whose JSON `content` holds ([`Content::from_json`]: the bindings send a content only as this handle, owner
    /// 2026-11-23) sent by `me` to every store of `s`'s current epoch its type may use, the same bytes to each (CLI-PQC-0006).
    /// Refused before anything is signed: a store list out of UA-7 §4.2's rules (`StoreListInvalid`) or naming a kind not
    /// implemented (`StoreUnsupported`), every store it would use unconfirmed (`StoreUnconfirmed`), a Matrix room without an
    /// attached client (`MatrixDetached`), chain writes without the session's spend consent (`ChainCostUnconfirmed`). A
    /// `postMessage` above the 1,024-B bucket without `post_cost_confirmed`: `ContentTooLarge`, nothing sent (the counter
    /// skipped). A `typing` with no room listed and a `receipt` while receipts are off send nothing.
    pub async fn send(
        &self,
        s: &SessionRef,
        me: &Me,
        content: Arc<SecretBytes>,
        ts: Option<u64>,
        o: &SendOpts,
    ) -> Result<SendReport, PqChatError> {
        let c = content.with(Content::from_json)?;
        self.send_content(s, me, &c, ts, o).await
    }

    /// [`PqChat::send`] of a content built in Rust (Rust-only: the bindings send only a handle).
    #[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
    pub async fn send_content(
        &self,
        s: &SessionRef,
        me: &Me,
        content: &Content,
        ts: Option<u64>,
        o: &SendOpts,
    ) -> Result<SendReport, PqChatError> {
        Ok(self
            .send_with(s, me, Body::Content(content), ts, o)
            .await?
            .0)
    }

    /// [`PqChat::send`] of a content, or of a file sealed by the SDK just before the message ([`PqChat::send_file`]).
    pub(crate) async fn send_with(
        &self,
        s: &SessionRef,
        me: &Me,
        body: Body<'_>,
        ts: Option<u64>,
        o: &SendOpts,
    ) -> Result<(SendReport, Option<FileUpload>), PqChatError> {
        crate::session::seed_of(&me.key)?;
        self.require_accepted(&s.session_id).await?;
        match body {
            // a `file` only through `send_file`, which enters its key
            Body::Content(Content::File { .. }) => return Err(PqChatError::ContentInvalid),
            Body::Content(c) => drop(c.value(ts)?),
            Body::File(f) => f.check(ts)?,
        }
        let content = match body {
            Body::Content(c) => Some(c),
            Body::File(_) => None,
        };
        let ep = self.send_under(s, me).await?;
        let prefs = self.prefs(&ep.epoch.session_id).await?;
        // R11: a tree session sends no automatic receipt, whatever its store list: only the user's own choice turns them on
        if matches!(content, Some(Content::Receipt { .. }))
            && self.tree_epoch(&ep.epoch.id).is_some()
            && prefs.receipts != Some(true)
        {
            return Ok((
                SendReport {
                    message_id: None,
                    stores: vec![],
                    post: None,
                },
                None,
            ));
        }
        let info = self.info_of(&ep)?;
        check_stores(&info)?;
        let mut report = SendReport {
            message_id: None,
            stores: vec![],
            post: None,
        };
        let typing = matches!(content, Some(Content::Typing { .. }));
        let chain_listed = info.stores.iter().any(StoreEntry::on_chain);
        if matches!(content, Some(Content::Receipt { .. }))
            && !prefs.receipts.unwrap_or(!chain_listed)
        {
            return Ok((report, None));
        }
        // (index in the list, store, confirmed) in the list's order
        let mut plan = vec![];
        for (i, e) in (0u32..).zip(&info.stores) {
            // `typing`: the room only (P49)
            if !e.holds_messages() || (typing && !is_matrix(e)) {
                continue;
            }
            plan.push((i, e.clone(), prefs.confirmed.contains(e)));
        }
        let targets: Vec<&StoreEntry> = plan.iter().filter(|p| p.2).map(|p| &p.1).collect();
        let post = o.post && !typing;
        if targets.is_empty() && !post {
            return if plan.is_empty() {
                Ok((report, None))
            } else {
                Err(PqChatError::StoreUnconfirmed)
            };
        }
        if targets.iter().any(|e| is_matrix(e)) && self.matrix().is_none() {
            return Err(PqChatError::MatrixDetached);
        }
        if (post || targets.iter().any(|e| e.on_chain())) && !prefs.chain_spend {
            return Err(PqChatError::ChainCostUnconfirmed);
        }
        let (v, key, upload) = match body {
            Body::Content(c) => (c.value(ts)?, None, None),
            Body::File(f) => {
                let (v, key, up) = self.seal_file_for(me, f, ts)?;
                (v, Some(key), Some(up))
            }
        };
        let out = self.seal_under(&ep, me, &v, key.clone()).await;
        if let Some(k) = key {
            let _ = self.app.destroy(k);
        }
        let out = out?;
        if post && out.bucket() > POST_BUCKET && !o.post_cost_confirmed {
            return Err(PqChatError::ContentTooLarge);
        }
        self.mine(&out, &v);
        for (i, e, confirmed) in plan {
            let d = if !confirmed {
                Delivery::Unconfirmed
            } else {
                match self.deliver(&e, &out, &o.payer).await {
                    Ok(id) => Delivery::Sent(id),
                    Err(x) => Delivery::Failed(x.code()),
                }
            };
            report.stores.push((i, d));
        }
        if post {
            report.post = Some(match self.post_message(s, &out, &o.payer).await {
                Ok(id) => Delivery::Sent(id),
                Err(x) => Delivery::Failed(x.code()),
            });
        }
        report.message_id = Some(out.sealed.message_id.clone());
        Ok((report, upload))
    }

    /// One store's copy of `out`: a Matrix event `{v, hint, env}` to the room, or `storeMessage(1, hint, env)`.
    async fn deliver(
        &self,
        e: &StoreEntry,
        out: &crate::message::Outgoing,
        payer: &KeyRef,
    ) -> Result<String, PqChatError> {
        match e {
            StoreEntry::Matrix { room } => {
                // only the room bound to this session (CLI-PQC-0005)
                if self.room_session(room).await?.as_deref()
                    != Some(out.epoch.epoch.session_id.as_str())
                {
                    return Err(PqChatError::MatrixRoom);
                }
                let m = self.matrix().ok_or(PqChatError::MatrixDetached)?;
                m.send_event(
                    room,
                    crate::matrix::event(&out.sealed.hint, &out.sealed.env),
                )
                .await?;
                Ok(String::new())
            }
            StoreEntry::Chain { .. } | StoreEntry::Chainstore { .. } => {
                self.deliver_chain(e, out, payer).await
            }
            _ => Err(PqChatError::StoreUnsupported),
        }
    }
}
