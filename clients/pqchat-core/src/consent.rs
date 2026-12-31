// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Pending until accepted (CLI-PQC-0008, UA-7 P12): a session found in state is pending on this device until its user accepts
//! it. Before that the crate reads it from contract state only, opens its own wrap and `sealedInfo` only when the user looks
//! at it ([`PqChat::preview`]), hands its room to the transport to hold the invite, and makes no store read, no Matrix join,
//! no subscription, no receipt and no write; declining writes nothing. Acceptance is local and the store is a cache: on a
//! fresh device the user is asked again (spec §13 O6 (a), open with the owner), and a session the UA left before it was
//! accepted here is declined (K11).
use crate::ended::Ended;
use crate::matrix::room_of;
use crate::message::OpenEpoch;
use crate::model::{at, h};
use crate::reads::SessionRef;
use crate::session::Me;
use crate::stores::ChainSpend;
use crate::{DropReason, Items, PqChat, PqChatError};
use scaas_sdk::op::KeyRef;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

/// A session's consent on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Consent {
    Pending,
    Accepted,
    Declined,
}

/// A session this device knows: where it lives and its consent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Known {
    pub s: SessionRef,
    pub consent: Consent,
}

/// What the user sees of a pending session before accepting it: from its latest epoch, opened locally.
#[derive(Clone)]
pub struct Preview {
    pub creator: String,
    pub epoch: String,
    pub members: Vec<String>,
    pub admins: Vec<String>,
    /// the epoch's `sealedInfo` JSON (its name and topic), only as the SDK's handle (owner 2026-11-22, spec §11)
    pub info: Arc<scaas_sdk::SecretBytes>,
    /// the chain stores a send writes (each costs gas per message, CLI-PQC-0006)
    pub chain_stores: usize,
    /// the session lists a Matrix room (its invite held until acceptance)
    pub matrix: bool,
}

/// What [`PqChat::open_session`] did after acceptance.
#[derive(Clone)]
pub struct Opened {
    pub epoch: Arc<OpenEpoch>,
    pub room: crate::matrix::RoomUse,
    /// messages shown from the chain stores and the room's history
    pub shown: usize,
    /// the chain stores not read this time, each by its index in the epoch's list with its code (unserved, unconfirmed, an RPC
    /// failure: CLI-PQC-0006, the session readable from the others); read again at the next open
    pub skipped: Vec<(u32, String)>,
    /// the chain stores read only in part (the page cap per read, or the failure in `skipped`), each by its index with the
    /// payloads left: read on with [`PqChat::read_chain_store`] or the next open, never a complete history (review R-3)
    pub behind: Vec<(u32, u64)>,
    /// the chain-store spend consent, given while the release had no gas figure, was cleared since it has one now: the app asks
    /// again with [`PqChat::message_cost`]'s, and every open says so until [`PqChat::consent_chain_spend`] answers; a send to a
    /// chain store waits for it (`ChainCostUnconfirmed`)
    pub ask_spend: bool,
    /// the session ended for this device under its head (its UA left or was removed there, no rekey yet): to be drawn so, read
    /// alone; a send, a rekey, a removal and a leave are `SessionEnded` (docs/clients/pqchat-core.md, flat-session-ended)
    pub ended: Option<Ended>,
}

const KNOWN: &str = "sessions";

pub(crate) fn drop_err(d: DropReason) -> PqChatError {
    match d {
        DropReason::Member => PqChatError::NotMember,
        DropReason::Unlisted => PqChatError::InstanceUnlisted,
        _ => PqChatError::SessionUnknown,
    }
}

impl PqChat {
    /// Every session this device knows, by id.
    pub async fn known(&self) -> Result<BTreeMap<String, Known>, PqChatError> {
        match Items(&*self.store).get(KNOWN).await {
            Ok(m) => Ok(m.unwrap_or_default()),
            // rolled back: deleted unread, rebuilt from the chain by recovery (CLI-PQC-0009)
            Err(e) => self
                .reset_rolled_back(KNOWN, e)
                .await
                .map(|()| BTreeMap::new()),
        }
    }

    /// `session`'s consent on this device (`None`: never seen here).
    pub async fn consent(&self, session: &str) -> Result<Option<Consent>, PqChatError> {
        Ok(self
            .known()
            .await?
            .get(&session.to_ascii_lowercase())
            .map(|k| k.consent))
    }

    /// `s` recorded with `consent` (`force`: replacing the one held; else only when none is).
    pub(crate) async fn set_consent(
        &self,
        s: &SessionRef,
        consent: Consent,
        force: bool,
    ) -> Result<Consent, PqChatError> {
        let sid = s.session_id.to_ascii_lowercase();
        let mut out = consent;
        let mut f = |m: Option<BTreeMap<String, Known>>| {
            let mut m = m.unwrap_or_default();
            match m.get(&sid) {
                Some(k) if !force => out = k.consent,
                _ => {
                    let mut s = s.clone();
                    s.session_id.clone_from(&sid);
                    m.insert(sid.clone(), Known { s, consent });
                }
            }
            Ok(m)
        };
        if let Err(e) = Items(&*self.store).update(KNOWN, &mut f).await {
            self.reset_rolled_back(KNOWN, e).await?;
            Items(&*self.store).update(KNOWN, &mut f).await?;
        }
        Ok(out)
    }

    pub(crate) async fn is_accepted(&self, session: &str) -> Result<bool, PqChatError> {
        Ok(self.consent(session).await? == Some(Consent::Accepted))
    }

    /// `SessionPending` unless the user accepted `session` on this device.
    pub(crate) async fn require_accepted(&self, session: &str) -> Result<(), PqChatError> {
        if self.is_accepted(session).await? {
            Ok(())
        } else {
            Err(PqChatError::SessionPending)
        }
    }

    /// The user's acceptance of `s` on this device, with the chain-store spend consent (local; the reads follow in
    /// [`PqChat::open_session`]): the store list of the epoch last shown by [`PqChat::preview`] is confirmed with it, so a
    /// later epoch's new store waits for the user's confirmation (CLI-PQC-0006). Accepted without a preview, the list of the
    /// latest epoch at the first open is confirmed. `spend` as [`PqChat::consent_chain_spend`]'s.
    pub async fn accept(&self, s: &SessionRef, spend: ChainSpend) -> Result<(), PqChatError> {
        self.set_consent(s, Consent::Accepted, true).await?;
        self.set_prefs(&s.session_id, |p| {
            for e in &p.seen.clone() {
                if !p.confirmed.contains(e) {
                    p.confirmed.push(e.clone());
                }
            }
        })
        .await?;
        self.consent_chain_spend(&s.session_id, spend).await
    }

    /// The user declines `s`: recorded on this device, nothing written, nothing sent.
    pub async fn decline(&self, s: &SessionRef) -> Result<(), PqChatError> {
        self.set_consent(s, Consent::Declined, true).await?;
        Ok(())
    }

    /// The latest epoch of `s` at home (`latestEpoch`, a trusted read at the final block).
    pub(crate) async fn latest_epoch(&self, s: &SessionRef) -> Result<String, PqChatError> {
        let v = self
            .net
            .read(
                &s.chain,
                &s.home,
                "IPqChat.latestEpoch",
                json!({ "sessionId": s.session_id }),
            )
            .await?;
        h(at(&v, "epochId"))
    }

    /// A pending session as the user looks at it: its latest epoch at home opened locally for `me` (the own wrap, then
    /// `sealedInfo`), its room handed to the transport to hold the invite unanswered (`MatrixRoom` when the transport refuses
    /// it). No store read, no join, no write; the store list shown is kept on the device for the acceptance.
    pub async fn preview(&self, s: &SessionRef, me: &Me) -> Result<Preview, PqChatError> {
        let latest = self.latest_epoch(s).await?;
        let ep = self
            .open_epoch(s, &latest, &me.key, &me.ua.to_ascii_lowercase(), None)
            .await
            .map_err(drop_err)?;
        let handle = self.info(&ep)?;
        let info = crate::stores::read_info(&handle)?;
        // what an acceptance confirms (CLI-PQC-0006: the list the user saw, not a later epoch's)
        self.set_prefs(&s.session_id, |p| p.seen = info.stores.clone())
            .await?;
        if let (Some(room), Some(t)) = (room_of(&info.stores), self.matrix()) {
            // a room the transport refuses to hold (scaas-matrix: one the account already uses as a Matrix room) is not
            // this session's: the preview fails closed
            // a room the account is already joined to (the user's own session on a fresh device) needs no hold
            if !t.joined(room).await? {
                t.hold_invite(room, true).await?;
            }
        }
        let creator = match ep.epoch.epoch {
            0 => ep.epoch.author.clone(),
            _ => {
                self.signed_record_at(&s.chain, &s.home, &s.session_id, &s.session_id)
                    .await
                    .map_err(drop_err)?
                    .ok_or(PqChatError::SessionUnknown)?
                    .author
            }
        };
        Ok(Preview {
            creator,
            epoch: ep.epoch.id.clone(),
            members: crate::check::distinct(&ep.epoch)
                .into_iter()
                .cloned()
                .collect(),
            admins: ep.epoch.admins.clone(),
            info: handle,
            chain_stores: info.stores.iter().filter(|e| e.on_chain()).count(),
            matrix: room_of(&info.stores).is_some(),
        })
    }

    /// An accepted session put to use on this device: its latest epoch at home opened for `me` and in use; on the session's
    /// first open here the stores it lists confirmed (the acceptance: a later epoch's new store waits for
    /// [`PqChat::confirm_stores`], CLI-PQC-0006); its room joined (an attached client) and the latest messages read from its
    /// chain stores (`storedRange`) and the room's history. A chain store that cannot be read is skipped with its code
    /// ([`Opened::skipped`]), the others and the room read. A spend consent given with no gas figure is asked again once the
    /// release has one ([`Opened::ask_spend`]). A UA that left or was removed under the head opens it as ended
    /// ([`Opened::ended`]); one a rekey took out is `SessionEnded` with its last epoch, which [`PqChat::open_epoch`] still opens
    /// (`ExitUnread`: the way down to that epoch is not read yet, ask again).
    pub async fn open_session(&self, s: &SessionRef, me: &Me) -> Result<Opened, PqChatError> {
        self.require_accepted(&s.session_id).await?;
        let ua = me.ua.to_ascii_lowercase();
        let latest = self.latest_epoch(s).await?;
        let ep = match self.open_epoch(s, &latest, &me.key, &ua, None).await {
            Ok(ep) => ep,
            // a rekey took the UA out: the head holds no wrap of it
            Err(DropReason::Member) => {
                return Err(self.ended_or(s, &ua, PqChatError::NotMember).await)
            }
            Err(d) => return Err(drop_err(d)),
        };
        // the head's own exits: until the next rekey it still holds the wrap of a UA that left or was removed
        let ended = self.flat_ended(s, &ep.epoch, &ua).await?;
        let ep = self.use_epoch(s, ep).await?;
        if self.prefs(&s.session_id).await?.confirmed.is_empty() {
            self.confirm_stores(&ep).await?;
        }
        let info = self.info_of(&ep)?;
        let ask_spend = ended.is_none() && self.ask_spend_again(s, me, &info).await?;
        let (mut shown, mut skipped, mut behind) = (0, vec![], vec![]);
        for (i, e) in (0u32..).zip(&info.stores) {
            if e.on_chain() {
                match self.read_store(&ep, e).await {
                    Ok(r) => {
                        shown += r.shown;
                        if r.remaining > 0 {
                            behind.push((i, r.remaining));
                        }
                        if let Some(x) = r.failed {
                            skipped.push((i, x.code().to_string()));
                        }
                    }
                    Err(x) => skipped.push((i, x.code().to_string())),
                }
            }
        }
        let mut room = crate::matrix::RoomUse::None;
        if self.matrix().is_some() {
            room = self.join_room(&ep).await?;
            if let (crate::matrix::RoomUse::Bound, Some(r)) = (room, room_of(&info.stores)) {
                shown += self.read_room(r).await?;
            }
        }
        Ok(Opened {
            epoch: ep,
            room,
            shown,
            skipped,
            behind,
            ask_spend,
            ended,
        })
    }

    /// Message-cost, point 4: a chain-store spend consent given with no figure, on a session whose every chain store has one now,
    /// cleared so that the user is asked again with it, once; whether an answer to that is due (no request: the gas rows alone).
    async fn ask_spend_again(
        &self,
        s: &SessionRef,
        me: &Me,
        info: &crate::session::Info,
    ) -> Result<bool, PqChatError> {
        let p = self.prefs(&s.session_id).await?;
        let KeyRef::Ua { kind, .. } = me.key else {
            return Ok(false);
        };
        let again = p.chain_spend && !p.figure_shown && self.has_figure(&info.stores, kind);
        if again {
            self.set_prefs(&s.session_id, |p| {
                (p.chain_spend, p.figure_shown, p.asked) = (false, true, true);
            })
            .await?;
        }
        Ok(again || p.asked)
    }
}
