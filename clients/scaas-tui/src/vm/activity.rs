// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The activity list (spec §5.5 "Follow", CLI-TUI-0003, CLI-TUI-0009): one row per operation, its state the SDK's (`op state`,
//! `Event::OpState`), in words; in flight is never drawn as an end, never "failed" or "dead". Rows come from `submit` (with
//! what the review showed and the request, for resend), from `wallet history`'s operations per account and chain (another
//! process, a restart), and from the sends of `op resume` at open, which are listed first. The selection follows the row's
//! id (CLI-TUI-0008 (7)); events change rows, never the selection. A lane or `payNo` with an operation in flight is busy
//! ([`Activity::blocking`]): a row whose chain, account or lane is not known blocks every lane of its account (fail closed).
//! UNAUDITED.

use super::review::Shown;
use super::send::Req;
use crate::input::Action;
use scaas_sdk::op::{KeyRef, ReviewField, Source, SubmitPath};
use scaas_sdk::{InFlight, OpState};

/// The stored states `wallet history` gives that are ends (`OpItem::state`).
const ENDS: [&str; 4] = ["landed", "reverted", "consumed", "expired"];

/// What an operation was prepared from: its seed, the request, the path reviewed last, and the payer the form named whatever
/// that path is (`Err`: its field named no account of the seed).
pub type Again = (
    String,
    Req,
    SubmitPath,
    Result<Option<KeyRef>, &'static str>,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// the SDK's operation id
    pub op: String,
    /// empty: not known yet (a row `op resume` sent before the list was read)
    pub chain: String,
    pub entry: String,
    /// the SDK's state; `None` until `op state` or an event gave it
    pub state: Option<OpState>,
    /// the stored state `wallet history` gave, drawn until the state is read
    pub stored: Option<String>,
    /// the signer's subject id (the `from` it signed, or the account it was listed under); empty: not known
    pub from: String,
    /// the lane (`batch`) and the `payNo` (as signed) it signed, when known
    pub batch: Option<String>,
    pub pay_no: Option<String>,
    /// what its review showed (rows this process submitted): resend shows these fields
    pub shown: Option<Shown>,
    /// what it was prepared from: resend's new quote is of the same request
    pub again: Option<Again>,
    /// sent by `op resume` at open: listed first
    pub resumed: bool,
    /// signed, its send not reported yet: quit waits for it (CLI-TUI-0009)
    pub sending: bool,
    /// an `op state` read is out
    pub reading: bool,
}

impl Row {
    fn new(op: String, chain: String, entry: String) -> Row {
        Row {
            op,
            chain,
            entry,
            state: None,
            stored: None,
            from: String::new(),
            batch: None,
            pay_no: None,
            shown: None,
            again: None,
            resumed: false,
            sending: false,
            reading: false,
        }
    }

    /// Whether it may still land: in flight, or not read yet and not stored as an end.
    pub fn in_flight(&self) -> bool {
        match &self.state {
            Some(s) => !s.is_terminal(),
            None => !self.stored.as_deref().is_some_and(|s| ENDS.contains(&s)),
        }
    }

    /// A review field's value by name (rows this process submitted).
    pub fn field(&self, name: &str) -> Option<&str> {
        let s = self.shown.as_ref()?;
        s.fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_str())
    }
}

/// Two ids compared in one form: no `0x`, lower case, no leading zeros (a 20-byte address and its 32-byte word agree).
pub fn same_id(a: &str, b: &str) -> bool {
    let n = |s: &str| {
        s.trim_start_matches("0x")
            .to_ascii_lowercase()
            .trim_start_matches('0')
            .to_string()
    };
    !a.is_empty() && !b.is_empty() && n(a) == n(b)
}

/// The subject, lane and `payNo` of a prepared value from its review fields `from`, `batch`, `payNo` (the SDK keeps the lane
/// crate-private: controller ruling after T5a), or those of the message's `payment` (`UAPayWithTax`, `UAPayeeFee`: the SDK's
/// `envelope`); a `payNo` of zeros is none. An order's own cancel holds a lane of the venue's, named apart: it never meets an
/// envelope's.
pub fn lane_of(s: &Shown) -> (String, Option<String>, Option<String>) {
    let f = |n: &str| {
        s.fields
            .iter()
            .find(|x| x.name == n)
            .map(|x| x.value.clone())
    };
    let pay_no = f("payNo").filter(|p| p.trim_start_matches("0x").chars().any(|c| c != '0'));
    let (from, batch) = match (f("from"), f("order.from")) {
        (None, Some(maker)) => (Some(maker), f("order.batch").map(|b| format!("order {b}"))),
        (None, None) => (f("payment.from"), f("payment.batch")),
        (from, _) => (from, f("batch")),
    };
    (from.unwrap_or_default(), batch, pay_no)
}

/// Whether `entry` spends a lane's nonce and moves no token (a token's, a smart account's and the router's `mtxCancelNonce`,
/// the router's `mtxCancelNonceFor`).
pub fn is_cancel(entry: &str) -> bool {
    matches!(entry, "mtxCancelNonce" | "mtxCancelNonceFor")
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Activity {
    /// in display order: the rows `op resume` sent at open first
    pub rows: Vec<Row>,
    /// the selected row's operation id (selection by id, CLI-TUI-0008 (7))
    pub selected: Option<String>,
    /// `op resume` runs, or its sends' events are still coming: an `OpState` of an operation the list does not hold is one
    /// it sent
    pub resuming: bool,
    /// how many rows `op resume` said it sent (their events may come after its answer)
    pub expect: Option<u32>,
    /// the last `wallet history` read refused: the SDK's code
    pub failed: Option<&'static str>,
    /// a line under the list (the TUI's own words)
    pub note: Option<&'static str>,
    /// the first document line the last completed frame drew
    pub top: usize,
}

impl Activity {
    pub fn get(&self, op: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.op == op)
    }

    pub fn get_mut(&mut self, op: &str) -> Option<&mut Row> {
        self.rows.iter_mut().find(|r| r.op == op)
    }

    fn put(&mut self, r: Row) {
        self.selected.get_or_insert_with(|| r.op.clone());
        if r.resumed {
            let at = self.rows.iter().take_while(|x| x.resumed).count();
            self.rows.insert(at, r);
        } else {
            self.rows.push(r);
        }
    }

    /// The row `submit` returned the id of: in flight, signed and written, its send not reported yet (whatever it does next);
    /// `shown` and `again` when its review was still open.
    pub fn add(
        &mut self,
        op: String,
        chain: String,
        entry: String,
        shown: Option<Shown>,
        again: Option<Again>,
    ) {
        if self.get(&op).is_some() {
            return;
        }
        let mut r = Row::new(op, chain, entry);
        r.state = Some(OpState::InFlight {
            detail: InFlight::Signed,
        });
        r.sending = true;
        if let Some(s) = &shown {
            (r.from, r.batch, r.pay_no) = lane_of(s);
        }
        r.shown = shown;
        r.again = again;
        self.put(r);
    }

    /// An operation `wallet history` listed for `account` on `chain`: a new row (its state to be read), or the chain, entry
    /// and account filled into a row that lacked them. Whether its state is to be read now (`op state`).
    pub fn listed(
        &mut self,
        op: &str,
        chain: &str,
        entry: &str,
        account: &str,
        stored: &str,
    ) -> bool {
        match self.get_mut(op) {
            Some(r) => {
                for (have, got) in [
                    (&mut r.chain, chain),
                    (&mut r.entry, entry),
                    (&mut r.from, account),
                ] {
                    if have.is_empty() {
                        *have = got.into();
                    }
                }
                r.stored = Some(stored.into());
                let read = r.in_flight() && !r.reading;
                r.reading |= read;
                read
            }
            None => {
                let mut r = Row::new(op.into(), chain.into(), entry.into());
                r.from = account.into();
                r.stored = Some(stored.into());
                r.reading = true;
                self.put(r);
                true
            }
        }
    }

    /// The SDK's new state of `op` (`event`: `Event::OpState`, else an `op state` read). While `op resume` runs, the event of
    /// an operation not submitted here (unknown, or read from the SDK's state) is one it sent at open: listed first (a new row's chain and entry filled by
    /// the next read of the list). Whether that was the last of the rows it said it sent (the list is then read again).
    pub fn state(&mut self, op: &str, state: &OpState, event: bool) -> bool {
        let resumes = event && self.resuming;
        let i = self.rows.iter().position(|r| r.op == op);
        let mut r = match i {
            Some(i)
                if resumes
                    && !self
                        .rows
                        .get(i)
                        .is_some_and(|r| r.resumed || r.stored.is_none()) =>
            {
                self.rows.remove(i)
            }
            Some(i) => {
                if let Some(r) = self.rows.get_mut(i) {
                    r.state = Some(state.clone());
                    if event {
                        r.sending = false;
                    } else {
                        r.reading = false;
                    }
                }
                return false;
            }
            None if resumes => Row::new(op.into(), String::new(), String::new()),
            None => return false,
        };
        r.state = Some(state.clone());
        r.sending = false;
        r.resumed = true;
        self.put(r);
        self.expect.is_some() && self.resumed(self.expect)
    }

    /// `op resume` answered that it sent `n` rows (`None`: it failed). Whether its rows are all listed (their events may
    /// come after its answer): then it no longer runs.
    pub fn resumed(&mut self, n: Option<u32>) -> bool {
        self.expect = n;
        let have = self.rows.iter().filter(|r| r.resumed).count();
        let done = n.is_none_or(|n| have >= n as usize);
        if done {
            self.resuming = false;
            self.expect = None;
        }
        done
    }

    /// The in-flight operations that make a new one on `chain`, signed by `from` on lane `batch` or with `pay_no`, a second
    /// one (CLI-TUI-0009). A row whose chain, account or lane is not known counts for every lane (fail closed), but not
    /// against a lane's cancel (`cancel`): it moves no token, so beside an operation in flight it pays nothing twice, and it
    /// is the way out of one. A known row on the cancel's own lane does count.
    pub fn blocking(
        &self,
        chain: &str,
        from: &str,
        batch: Option<&str>,
        pay_no: Option<&str>,
        cancel: bool,
    ) -> Vec<String> {
        self.rows
            .iter()
            .filter(|r| r.in_flight())
            .filter(|r| {
                let chain_ok = r.chain.is_empty() || r.chain == chain;
                let lane = (r.from.is_empty() || same_id(&r.from, from))
                    && match &r.batch {
                        None => !cancel,
                        b => b.as_deref() == batch,
                    };
                let pay = pay_no.is_some() && r.pay_no.as_deref() == pay_no;
                chain_ok && (lane || pay)
            })
            .map(|r| r.op.clone())
            .collect()
    }

    /// What a lane's cancel `s` does, for its review: the lane and the nonce it spends (as an operation in flight there
    /// signed it; the SDK gives no lane's nonce), what falls with it, and the operations in flight known on that lane.
    pub fn cancels(&self, s: &Shown) -> Vec<ReviewField> {
        let Some(lane) = s.fields.iter().find(|f| f.name == "lane").map(|f| &f.value) else {
            return vec![];
        };
        let (from, ..) = lane_of(s);
        // `mtxCancelNonceFor`: the lane is of its `target`'s map, no row's own
        let keyed = s.fields.iter().any(|f| f.name == "target");
        let there: Vec<&Row> = self
            .rows
            .iter()
            .filter(|_| !keyed)
            .filter(|r| r.in_flight() && r.chain == s.chain && same_id(&r.from, &from))
            .filter(|r| r.batch.as_ref() == Some(lane))
            // each contract keeps its own lanes
            .filter(|r| {
                let on = s.fields.iter().find(|f| f.name == "contract");
                on.zip(r.field("contract"))
                    .is_none_or(|(a, b)| same_id(&a.value, b))
            })
            .collect();
        let nonce = match there.iter().find_map(|r| r.field("nonce")) {
            Some(n) => format!("nonce {n}"),
            None => "its next nonce, not known on this device".into(),
        };
        let row = |name: &str, t: String| ReviewField {
            name: name.into(),
            value: t.clone(),
            display: t,
            source: Source::Derived,
        };
        let mut out = vec![row(
            "cancels",
            format!(
                "lane {lane}, {nonce}: every operation signed on this lane and not landed is cancelled with it"
            ),
        )];
        out.extend(
            there
                .iter()
                .map(|r| row("in flight there", format!("{} {}", r.entry, r.op))),
        );
        out
    }

    /// The signed rows whose send is not reported yet: quit and hang-up wait for them.
    pub fn sending(&self) -> usize {
        self.rows.iter().filter(|r| r.sending).count()
    }

    pub fn selected_row(&self) -> Option<&Row> {
        self.get(self.selected.as_deref()?)
    }

    /// The selection moved by `by` rows, held to the list.
    pub fn step(&mut self, by: isize) {
        let Some(last) = self.rows.len().checked_sub(1) else {
            return;
        };
        let i = self
            .rows
            .iter()
            .position(|r| Some(&r.op) == self.selected.as_ref())
            .unwrap_or(0) as isize;
        let j = (i + by).clamp(0, last as isize) as usize;
        self.selected = self.rows.get(j).map(|r| r.op.clone());
    }

    /// The rows in flight with no `op state` read out (on `chain`, or on every chain): their reads are now out.
    pub fn follow(&mut self, chain: Option<&str>) -> Vec<String> {
        let mut out = vec![];
        for r in &mut self.rows {
            if r.in_flight() && !r.reading && chain.is_none_or(|c| r.chain == c) {
                r.reading = true;
                out.push(r.op.clone());
            }
        }
        out
    }

    /// The screen's actions: moving with two rows; resend and cancel on a selected row in flight.
    pub fn actions(&self) -> Vec<Action> {
        let mut v = vec![];
        if self.rows.len() >= 2 {
            v.extend([
                Action::Up,
                Action::Down,
                Action::PageUp,
                Action::PageDown,
                Action::First,
                Action::Last,
            ]);
        }
        if self.selected_row().is_some_and(Row::in_flight) {
            v.extend([Action::Resend, Action::Cancel]);
        }
        v
    }
}

/// A state in words (CLI-TUI-0007): an end, or `in flight:` and the SDK's detail; never "failed" or "dead" while it may land.
/// A row's state in words, by its class (CLI-TUI-0003): a registry write or a native send (an entry not `mtx*`) ends on its
/// own transaction's facts, so its revert and replacement are said as that transaction's ends; a relayed operation's by
/// [`word`].
pub fn word_of(r: &Row, s: &OpState) -> &'static str {
    let own = !r.entry.is_empty() && !r.entry.starts_with("mtx");
    match s {
        OpState::Reverted { .. } if own => "reverted: its transaction failed, final",
        OpState::Consumed { .. } if own => {
            "replaced: its nonce spent by another transaction, final"
        }
        s => word(s),
    }
}

pub fn word(s: &OpState) -> &'static str {
    match s {
        OpState::Landed { .. } => "landed",
        OpState::Consumed { .. } => "consumed",
        OpState::Reverted { .. } => "reverted",
        OpState::Expired { .. } => "expired",
        OpState::InFlight { detail } => match detail {
            InFlight::Signed => "in flight: signed",
            InFlight::Queued => "in flight: queued",
            InFlight::GivenUpByEveryNode => "in flight: given up by every gateway",
            InFlight::Sent => "in flight: sent",
            InFlight::BroadcastRejected => "in flight: broadcast rejected",
            InFlight::TxIncluded => "in flight: transaction included",
            InFlight::TxFinalFailed => "in flight: its transaction reverted, it may still land",
            InFlight::TxReplaced => "in flight: its transaction replaced, it may still land",
            InFlight::SimRefused => "in flight: simulation refused, not sent",
            InFlight::Imported => "in flight: imported, not read or sent yet",
            InFlight::VerdictPending => "in flight: no verdict yet, nothing sent",
            InFlight::VerdictCommitted => "in flight: no verdict yet, it may still land",
        },
    }
}
