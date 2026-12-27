// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The head a withdraw is proved on (PQZ anonymity L4 Task 30; PQP-0092, PQP-0116): the token's words, its rings and what its trees took
//! since the last scan, read the same way whatever the note ([`super::pages::Reader::tip`]); from here on nothing is asked. A note's
//! path and its label's are rebuilt from whole lists and held to the block's newest root: no node is told which leaf is spent. PQZ !=
//! Zether. UNAUDITED.
use super::door::W;
use super::kept::Kept;
use super::keys::Current;
use super::pages::{
    deposit_path, leaf_path, node_fault, Deposit, El, Head, CHAIN_DERIVED, LANDED, NAMED_ASP,
};
use crate::text::hex;
use crate::SdkError;
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tip {
    pub association: u8,
    pub creator: bool,
    /// the auditor link
    pub link: bool,
    /// `poolWithdrawForm()`
    pub form: u8,
    pub step: u8,
    /// `auditorMode` is not `NONE`
    pub auditor: bool,
    /// its UA and its current key; none: it has no key a payout can carry
    pub reader: Option<(W, Current)>,
    /// the reader's own current key, where it was asked for: a hidden exit's credit is proved to it at this block
    pub own: Option<Current>,
    pub opening: bool,
    /// the key scope, [`super::keys::KeySpace::number`]
    pub scope: u8,
    pub head: Head,
    /// those after the kept ones
    pub leaves: Vec<El>,
    /// under `CHAIN_DERIVED`, every one
    pub deposits: Vec<Deposit>,
}

fn hexes(l: &[El]) -> Vec<String> {
    l.iter().map(|r| hex(r.as_slice())).collect()
}

impl Tip {
    /// The words of the token that shape a withdraw's statement.
    pub(crate) fn rules(&self) -> Value {
        json!({"creator": self.creator, "association": self.association != 0, "auditorLink": self.link,
            "withdrawForm": self.form, "auditor": self.auditor, "opening": self.opening, "keyScope": self.scope,
            "readsAgreed": true})
    }

    /// The note at leaf `index`, over the `kept` leaves of the last scan and those the head added: `path`, `roots`, `leafCount`.
    pub(crate) fn note(&self, token: &Value, kept: &[El], index: u32) -> Result<Value, SdkError> {
        let root = self.head.roots.first().ok_or_else(node_fault)?;
        let count = kept.len() as u64 + self.leaves.len() as u64;
        let all = kept.iter().chain(&self.leaves).copied();
        // leaves that are not the root's: the node's fault, not the caller's
        let path = leaf_path(token, all, index.into(), root).map_err(|_| node_fault())?;
        Ok(json!({"path": path, "roots": hexes(&self.head.roots), "leafCount": count}))
    }

    /// The path of the label of deposit `no` and the roots it is held to; null on a token without association. Under `NAMED_ASP` the
    /// kept lists of the head's roots, the newest first. `Argument`: an excluded label, or one no list held names.
    pub(crate) async fn association(
        &self,
        token: &Value,
        kept: &Kept<'_>,
        no: u64,
    ) -> Result<Value, SdkError> {
        let (path, roots) = match self.association {
            CHAIN_DERIVED => {
                let d = usize::try_from(no).ok().and_then(|i| self.deposits.get(i));
                let own = d.filter(|d| !d.excluded && d.status == LANDED);
                own.ok_or(SdkError::Argument)?;
                let root = self.head.assoc.first().ok_or_else(node_fault)?;
                let p = deposit_path(token, self.step, &self.deposits, no, root);
                (p.map_err(|_| node_fault())?, &self.head.assoc)
            }
            NAMED_ASP => {
                let label = super::asp::label(token, no)?;
                let p = super::asp::path(kept, token, &self.head.asp, &label).await?;
                (p.ok_or(SdkError::Argument)?, &self.head.asp)
            }
            _ => return Ok(Value::Null),
        };
        Ok(json!({"path": path, "roots": hexes(roots)}))
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "tip_tests.rs"]
mod tests;
