// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A session that ended for this device (docs/clients/pqchat-core.md, session-ended and flat-session-ended): its UA left or was
//! removed, so its range of the session ends at an epoch while the session goes on. Said from the home's public records alone
//! (ARCH-POS-0013: nothing read here depends on what opened); it refuses the writes, never a read of an epoch in the range.
//! UNAUDITED.
use crate::consent::drop_err;
use crate::model::{at, num, Epoch, ZERO32};
use crate::reads::SessionRef;
use crate::{PqChat, PqChatError};
use serde_json::{json, Value};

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

/// The ended state of the UA `ua` in a tree replay whose device is out of the tree from epoch `end` on: the reason is the
/// `gone` register's of the walk's pin (`[ua, kind, epoch]`, 1 left, 2 removed). `None` while the device is in the tree, and
/// for a key taken out of a UA that stayed (R16).
pub(crate) fn in_tree(end: Option<u64>, pin: &Value, ua: &str) -> Option<Ended> {
    let epoch = end?.checked_sub(1)?;
    let row = pin.get("gone")?.as_array()?.iter().find(|g| {
        g.get(0)
            .and_then(Value::as_str)
            .is_some_and(|u| u.eq_ignore_ascii_case(ua))
    })?;
    let reason = ExitReason::of(row.get(1)?.as_u64()?)?;
    Some(Ended { epoch, reason })
}

impl PqChat {
    /// The ended state of `ua` in the flat session `s` whose head at home is `head`: the last epoch that lists it (a member or
    /// an admin) is below the head, or the head keeps its exit (`leftIn`, `removedIn`: trusted reads at home) and no rekey took
    /// it out yet. A UA that a rekey dropped with no exit kept was removed by that rekey's author. `None`: it is in the
    /// session at the head, or never was.
    // ponytail: one signed record read per epoch since the exit; the contract would need a view of a UA's exit for less
    pub(crate) async fn flat_ended(
        &self,
        s: &SessionRef,
        head: &Epoch,
        ua: &str,
    ) -> Result<Option<Ended>, PqChatError> {
        let mut e = head.clone();
        while !(e.has_member(ua) || e.admins.iter().any(|a| a == ua)) {
            if e.epoch == 0 || e.parent == ZERO32 {
                return Ok(None);
            }
            let p = self
                .signed_record_at(&s.chain, &s.home, &s.session_id, &e.parent)
                .await
                .map_err(drop_err)?
                .ok_or(PqChatError::SessionUnknown)?;
            // the walk goes down by one, so it ends whatever the home answers
            if p.epoch + 1 != e.epoch {
                return Err(PqChatError::SessionUnknown);
            }
            e = p;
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

    /// The name of a refusal `e` of a flat write or open by `ua`: `SessionEnded` when the home's head says that `ua` ended there,
    /// else `e` as it is (also when the head does not read: refused either way).
    pub(crate) async fn ended_or(&self, s: &SessionRef, ua: &str, e: PqChatError) -> PqChatError {
        match self.ended_at_home(s, ua).await {
            Ok(Some(x)) => PqChatError::SessionEnded(x),
            _ => e,
        }
    }

    async fn ended_at_home(&self, s: &SessionRef, ua: &str) -> Result<Option<Ended>, PqChatError> {
        let id = self.latest_epoch(s).await?;
        let head = self
            .signed_record_at(&s.chain, &s.home, &s.session_id, &id)
            .await
            .map_err(drop_err)?
            .ok_or(PqChatError::SessionUnknown)?;
        self.flat_ended(s, &head, ua).await
    }

    /// The ended state the last replay of the tree session `session` found for `ua` on this device.
    pub(crate) fn tree_ended(&self, session: &str, ua: &str) -> Option<Ended> {
        self.ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(session.to_ascii_lowercase(), ua.to_ascii_lowercase()))
            .copied()
    }

    /// `SessionEnded` before a tree exit is built when `ua` is out of the tree session `s`: by the last replay here, else by the
    /// home's `goneOf` (a public view, the epoch the home names its exit at).
    pub(crate) async fn tree_exit_refused(
        &self,
        s: &SessionRef,
        ua: &str,
    ) -> Result<(), PqChatError> {
        refuse(self.tree_ended(&s.session_id, ua))?;
        let a =
            json!({"sessionId": s.session_id.to_ascii_lowercase(), "ua": ua.to_ascii_lowercase()});
        let g = self
            .net
            .read(&s.chain, &s.home, "IPqChatTreeViews.goneOf", a)
            .await?;
        let epoch = num(at(&g, "epoch"))?;
        refuse(ExitReason::of(num(at(&g, "kind"))?).map(|reason| Ended { epoch, reason }))
    }

    /// What a replay found, kept for the writes that take no state (a send, an exit).
    pub(crate) fn keep_tree_ended(&self, session: &str, ua: &str, ended: Option<Ended>) {
        let key = (session.to_ascii_lowercase(), ua.to_ascii_lowercase());
        let mut m = self
            .ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match ended {
            Some(e) => m.insert(key, e),
            None => m.remove(&key),
        };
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

    /// The reason is the register's kind of this UA alone; a device in the tree, or a key taken out of a UA that stayed, has
    /// no ended state.
    #[test]
    fn a_tree_ended_state_is_the_registers() {
        let pin = json!({"gone": [["0xAA", 1, 3], ["0xbb", 2, 4]]});
        let e = |epoch, reason| Some(Ended { epoch, reason });
        assert_eq!(in_tree(Some(4), &pin, "0xaa"), e(3, ExitReason::Left));
        assert_eq!(in_tree(Some(5), &pin, "0xBB"), e(4, ExitReason::Removed));
        assert_eq!(in_tree(None, &pin, "0xaa"), None);
        assert_eq!(in_tree(Some(4), &pin, "0xcc"), None);
    }
}
