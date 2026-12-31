// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A session that ended for this device (docs/clients/pqchat-core.md, session-ended and flat-session-ended): its UA left or was
//! removed, so its range of the session ends at an epoch while the session goes on. Said from the home's public records alone
//! (ARCH-POS-0013: nothing read here depends on what opened); it refuses the writes, never a read of an epoch in the range.
//! UNAUDITED.
use crate::drops::DropReason;
use crate::model::{at, h, num, Epoch, ZERO32};
use crate::reads::SessionRef;
use crate::{PqChat, PqChatError};
use serde_json::{json, Value};
use std::collections::HashMap;

/// How the UA went out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    /// by its own signed leave
    Left,
    /// by an admin
    Removed,
}

impl ExitReason {
    /// The home's kind of an exit (`goneOf`): 0 none, 1 a leave, 2 a removal.
    fn of(kind: u64) -> Option<Self> {
        match kind {
            0 => None,
            1 => Some(ExitReason::Left),
            _ => Some(ExitReason::Removed),
        }
    }
    /// `left` or `removed`.
    pub fn name(self) -> &'static str {
        match self {
            ExitReason::Left => "left",
            ExitReason::Removed => "removed",
        }
    }
}

/// Where the device's range of a session ends, and why. Public facts of the home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// the last epoch the device was in
    pub epoch: u64,
    pub reason: ExitReason,
}

/// The ended state of the UA `ua` in a tree replay, from the walk's pin of the head. A device out of the tree from epoch `end` on:
/// the reason is the `gone` register's (`[ua, kind, epoch]`, 1 left, 2 removed). One whose leaf is live at the head: ended there
/// when the exits kept under the head (`exits`, `[ua, kind]`) name its UA, since no commit has to follow an exit. `None` for a UA
/// that is in the session, and for a key taken out of a UA that stayed (R16).
pub(crate) fn in_tree(end: Option<u64>, pin: &Value, ua: &str) -> Option<Ended> {
    let kind = |list: &str| {
        let row = pin.get(list)?.as_array()?.iter().find(|g| {
            g.get(0)
                .and_then(Value::as_str)
                .is_some_and(|u| u.eq_ignore_ascii_case(ua))
        })?;
        row.get(1)?.as_u64()
    };
    let (epoch, kind) = match end {
        Some(end) => (end.checked_sub(1)?, kind("gone").or_else(|| kind("exits"))?),
        None => (pin.get("epoch")?.as_u64()?, kind("exits")?),
    };
    let reason = ExitReason::of(kind)?;
    Some(Ended { epoch, reason })
}

/// The most epoch records one call reads down a flat session for the end of a UA's range.
// ponytail: 256 signed reads, one after another, is the most a call waits for; a UA taken out more epochs ago asks again (the
// progress is kept). A view of a UA's exit at the contract would be one read.
pub const EXIT_STEPS: usize = 256;

/// By chain, home, session and UA: the head a walk started from and the epoch it stopped at. In memory alone: public records, read
/// again after a restart.
pub(crate) type Walks = HashMap<[String; 4], (String, Epoch)>;

impl PqChat {
    /// The ended state of `ua` in the flat session `s` whose head at home is `head`: the last epoch that lists it (a member or
    /// an admin) is below the head, or the head keeps its exit (`leftIn`, `removedIn`: trusted reads at home) and no rekey took
    /// it out yet. A UA that a rekey dropped with no exit kept was removed by that rekey's author. `None`: it is in the
    /// session at the head, or never was.
    /// The walk down from the head reads at most [`EXIT_STEPS`] records a call; where it stopped is kept in memory under the head
    /// it started from, so a later call reads the epochs since that head alone and goes on. An epoch that lists the UA is met
    /// first, so nothing kept turns a UA that was added again into an ended one. `ExitUnread`: not at the end yet, or a record of
    /// the walk was not read.
    pub(crate) async fn flat_ended(
        &self,
        s: &SessionRef,
        head: &Epoch,
        ua: &str,
    ) -> Result<Option<Ended>, PqChatError> {
        let key = [&s.chain, &s.home, &s.session_id, ua].map(|x| x.to_ascii_lowercase());
        let mut kept = self.walks().get(&key).cloned();
        let (mut e, mut steps, mut end) = (head.clone(), 0, Ok(true));
        while !(e.has_member(ua) || e.admins.iter().any(|a| a == ua)) {
            if let Some((_, to)) = kept.take_if(|(from, _)| *from == e.id) {
                e = to;
                continue;
            }
            if e.epoch == 0 || e.parent == ZERO32 {
                end = Ok(false);
                break;
            }
            if steps == EXIT_STEPS {
                end = Err(PqChatError::ExitUnread);
                break;
            }
            steps += 1;
            match self.walk_record(s, &e.parent).await {
                // the walk goes down by one, so it ends whatever the home answers
                Ok(p) if p.epoch + 1 == e.epoch => e = p,
                r => {
                    end = Err(r.err().unwrap_or(PqChatError::ExitUnread));
                    break;
                }
            }
        }
        if e.id != head.id {
            self.walks().insert(key, (head.id.clone(), e.clone()));
        }
        if !end? {
            return Ok(None);
        }
        let reason = if self.flag(s, &e, "IPqChat.leftIn", ua).await? {
            ExitReason::Left
        } else if e.id != head.id || self.flag(s, &e, "IPqChat.removedIn", ua).await? {
            ExitReason::Removed
        } else {
            return Ok(None);
        };
        Ok(Some(Ended {
            epoch: e.epoch,
            reason,
        }))
    }

    fn walks(&self) -> std::sync::MutexGuard<'_, Walks> {
        self.walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A record the walk stands on; `ExitUnread` when it does not read or does not hold.
    async fn walk_record(&self, s: &SessionRef, id: &str) -> Result<Epoch, PqChatError> {
        match self
            .signed_record_at(&s.chain, &s.home, &s.session_id, id)
            .await
        {
            Ok(Some(e)) => Ok(e),
            Err(DropReason::Unlisted) => Err(PqChatError::InstanceUnlisted),
            _ => Err(PqChatError::ExitUnread),
        }
    }

    /// The name of a refusal `e` of a flat write or open by `ua`: `SessionEnded` when the home's head says that `ua` ended there,
    /// else `e` as it is. A `NotMember` stands only on a home read to the end: that read's failure comes back in its place.
    pub(crate) async fn ended_or(&self, s: &SessionRef, ua: &str, e: PqChatError) -> PqChatError {
        match self.ended_at_home(s, ua).await {
            Ok(Some(x)) => PqChatError::SessionEnded(x),
            Err(x) if matches!(e, PqChatError::NotMember) => x,
            _ => e,
        }
    }

    async fn ended_at_home(&self, s: &SessionRef, ua: &str) -> Result<Option<Ended>, PqChatError> {
        let id = self.latest_epoch(s).await?;
        let head = self.walk_record(s, &id).await?;
        self.flat_ended(s, &head, ua).await
    }

    /// `SessionEnded` before a write of `ua` in the tree session `s` when it is out of it by the home's `goneOf` (a trusted read
    /// at the final block): asked at each write, since an exit after this device's last replay, with no commit after it, shows
    /// nowhere else, and `storeMessage` checks no sender.
    pub(crate) async fn tree_exit_refused(
        &self,
        s: &SessionRef,
        ua: &str,
    ) -> Result<(), PqChatError> {
        let (sid, ua) = (s.session_id.to_ascii_lowercase(), ua.to_ascii_lowercase());
        let read = |item, args| self.net.read(&s.chain, &s.home, item, args);
        let g = read(
            "IPqChatTreeViews.goneOf",
            json!({"sessionId": sid, "ua": ua}),
        )
        .await?;
        let Some(reason) = ExitReason::of(num(at(&g, "kind"))?) else {
            return Ok(());
        };
        let mut epoch = num(at(&g, "epoch"))?;
        if reason == ExitReason::Removed {
            // a removal's record names the last epoch the UA was in and flags it there; a commit's Remove leaves no flag, and the
            // epoch named is the commit's own, the first one without the UA
            let a = json!({"sessionId": sid, "offset": epoch.to_string(), "limit": "1"});
            let ids = read("IPqChat.epochsOf", a).await?;
            let id = h(at(&ids, "0").get(0).unwrap_or(&Value::Null))?;
            let a = json!({"epochId": id, "member": ua});
            if at(&read("IPqChat.removedIn", a).await?, "0") != true {
                epoch = epoch.saturating_sub(1);
            }
        }
        Err(PqChatError::SessionEnded(Ended { epoch, reason }))
    }
}

/// `SessionEnded` for an ended state.
pub(crate) fn refuse(e: Option<Ended>) -> Result<(), PqChatError> {
    e.map_or(Ok(()), |e| Err(PqChatError::SessionEnded(e)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The reason is the register's kind of this UA alone, or of its exit under the head; a device in the tree whose UA did not
    /// exit, or a key taken out of a UA that stayed, has no ended state.
    #[test]
    fn a_tree_ended_state_is_the_registers() {
        let pin = json!({"epoch": 6, "gone": [["0xAA", 1, 3], ["0xbb", 2, 4]], "exits": [["0xDD", 1], ["0xee", 2]]});
        let e = |epoch, reason| Some(Ended { epoch, reason });
        assert_eq!(in_tree(Some(4), &pin, "0xaa"), e(3, ExitReason::Left));
        assert_eq!(in_tree(Some(5), &pin, "0xBB"), e(4, ExitReason::Removed));
        assert_eq!(in_tree(None, &pin, "0xaa"), None);
        assert_eq!(in_tree(Some(4), &pin, "0xcc"), None);
        assert_eq!(in_tree(None, &pin, "0xdd"), e(6, ExitReason::Left));
        assert_eq!(in_tree(None, &pin, "0xEE"), e(6, ExitReason::Removed));
        assert_eq!(in_tree(Some(3), &pin, "0xee"), e(2, ExitReason::Removed));
        assert_eq!(in_tree(None, &pin, "0xcc"), None);
    }
}
