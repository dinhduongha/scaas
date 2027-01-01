// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The review and its confirm gate (spec §6; CLI-TUI-0002, CLI-TUI-0008, CLI-TUI-0009). The review document (`ui::review::doc`) is
//! every `ReviewField` of the prepared value, its chain, entry, signer and expiry, the quote with the caps in force, then the
//! prompt. What was seen is the set of document lines drawn in completed, uncovered frames, keyed to the quote shown and the
//! width (a new quote or path starts it empty; a new prepared value is a new `Review`). `Ctrl-Y` counts only when every line
//! was seen, the quote is there, the last completed frame drew the prompt uncovered, 500 ms after the frame that completed
//! that, the key read after it, not a repeat, not within 500 ms of an earlier `Ctrl-Y`, not in a burst, and the value is not
//! opaque. Keys read before the review's first frame are drained. UNAUDITED.

use super::registration::{Registration, Stage};
use super::seeds::Form;
use crate::ui::Drawn;
use scaas_sdk::op::{KeyRef, ReviewField, SubmitPath, SubmitQuote};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// The settle interval (CLI-TUI-0008 (3), (5)).
pub const SETTLE: Duration = Duration::from_millis(500);

/// What the SDK's `Prepared` shows, copied out of it (the Runner keeps the object by `id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub id: String,
    pub chain: String,
    pub entry: String,
    pub fields: Vec<ReviewField>,
    pub signer: KeyRef,
    pub expires_at: u64,
    pub opaque: bool,
}

/// A line drawn in place of the prompt (an error line: confirm is dead while it is up).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// the SDK refused before it wrote the operation's row (CLI-TUI-0009)
    NothingSigned(&'static str),
    /// a registration's signing did not finish: none of its signatures is left, nothing was sent
    NotAllSigned(&'static str),
    /// the quote was refused
    Quote(&'static str),
    /// `p`: the form's payer field names no native EVM account of the seed (the TUI's own words); the path stays
    Payer(&'static str),
    /// a resend refused before it sent anything
    NothingSent(&'static str),
    /// a session's stores were not confirmed
    NotConfirmed(&'static str),
}

#[derive(Debug, Clone)]
pub struct Review {
    pub seed: String,
    pub prepared: Shown,
    pub path: SubmitPath,
    pub quote: Option<SubmitQuote>,
    /// moves with every new quote or path: what was seen is keyed to it
    pub serial: u64,
    /// the form it came from, its fields kept (`PreparedStale` returns to it)
    pub form: Option<Form>,
    /// a resend of this operation (plan T5): `prepared` shows the stored operation's fields, its `id` the same request
    /// prepared again, whose quote is the new one; confirm resends the same signed bytes (`op resend`)
    pub resend: Option<String>,
    /// a resend's payer, as its first review's form named it (a form's is its own field)
    pub payer: Result<Option<KeyRef>, &'static str>,
    pub top: usize,
    /// the document's length at the last completed frame
    pub len: usize,
    pub seen: BTreeSet<usize>,
    seen_for: Option<(u64, u16)>,
    /// the first completed frame of this review (or of its quote): keys read before it are drained
    pub since: Option<Instant>,
    /// the completed frame from which the gate was open
    pub ready: Option<Instant>,
    /// the last `Ctrl-Y`, counted or not
    pressed: Option<Instant>,
    /// the submission runs: no key does anything
    pub busy: bool,
    pub note: Option<Note>,
    /// a UA registration: the review of all its writes, one signed write's own, or the outcome (CLI-TUI-0009's Change of
    /// 2026-12-13)
    pub reg: Option<Box<Registration>>,
    /// the quote's payer's native balance (CLI-TUI-0013): read after the quote came; `None` while it is read
    pub payer_balance: Option<Result<String, &'static str>>,
    /// a trade order (plan T9): signed and placed at the venue by a gateway of the list; it has no quote (no transaction
    /// from the signer, no fee path), so the gate opens without one
    pub order: bool,
    /// a router creation (plan T10): its CREATE3 preview (salt word, proxy, instance) is part of the document and the gate
    /// waits for it; `None` while it is computed
    pub creation: bool,
    pub preview: Option<Result<[String; 3], &'static str>>,
    /// a vault write (CLI-SDK-0036): the confirm signs the record; it is sent on that confirm only within this review's
    /// quote, else after a second review of the fresh one (CLI-PQV-0018)
    pub app: bool,
    /// such a write with no gas row: reviewed unquoted (said in the document), so its send always takes the second review
    pub unquoted: bool,
    /// a topic write relayed by the chain's gateways (CLI-PQC-0021): fee 0, no transaction from the signer, so no quote
    pub relayed: bool,
    /// a user profile's create, export or import (plan S9a): its document, each row a name and a text; on this device only
    pub doc: Option<Vec<super::user_profile::Row2>>,
    /// a PqChat session's stores that wait (CLI-TUI-0031): confirmed on this device, nothing signed or sent, so no quote
    #[cfg(feature = "pqchat")]
    pub stores: Option<Box<crate::vm::chat::StoresReview>>,
}

impl Review {
    pub fn new(seed: &str, prepared: Shown, path: SubmitPath, form: Option<Form>) -> Review {
        Review {
            seed: seed.into(),
            prepared,
            path,
            quote: None,
            serial: 0,
            form,
            resend: None,
            payer: Ok(None),
            top: 0,
            len: 0,
            seen: BTreeSet::new(),
            seen_for: None,
            since: None,
            ready: None,
            pressed: None,
            busy: false,
            note: None,
            reg: None,
            payer_balance: None,
            order: false,
            creation: false,
            preview: None,
            app: false,
            unquoted: false,
            relayed: false,
            doc: None,
            #[cfg(feature = "pqchat")]
            stores: None,
        }
    }

    /// Whether the confirm of a session's stores was refused and its new list is being read: nothing signed, nothing sent.
    pub fn waits_for_list(&self) -> bool {
        self.busy && self.note == Some(Note::NotConfirmed("StoreListChanged"))
    }

    /// Whether its path is the SDK's one (a registry write's, a native send's: its payer's own transaction); `p` only asks
    /// the quote again.
    pub fn fixed_path(&self) -> bool {
        !self.prepared.entry.starts_with("mtx")
    }

    /// Whether this is the review of a whole registration, unsigned: its quote is each write's own, among its rows.
    pub fn whole(&self) -> bool {
        self.reg.as_ref().is_some_and(|r| r.stage == Stage::Whole)
    }

    /// Whether this is a registration's outcome: nothing to confirm.
    pub fn ended(&self) -> bool {
        self.reg
            .as_ref()
            .is_some_and(|r| matches!(r.stage, Stage::Ended(_)))
    }

    /// The document changed under the same quote (the payer's balance came): every line is to be drawn again.
    pub fn redrawn(&mut self) {
        self.seen_for = None;
        self.ready = None;
    }

    /// A new quote or path: what was seen goes, the input queue is drained again.
    pub fn void(&mut self) {
        self.serial += 1;
        self.since = None;
        self.ready = None;
    }

    /// Whether every line of a document of `len` lines was seen.
    pub fn all_seen(&self, len: usize) -> bool {
        (0..len).all(|i| self.seen.contains(&i))
    }

    /// Whether what it costs is on the document: its quote, or the words that say why there is none.
    pub fn quoted(&self) -> bool {
        self.quote.is_some()
            || self.order
            || self.unquoted
            || self.relayed
            || self.whole()
            || self.local()
    }

    /// Whether its confirm only writes on this device (a session's stores, a user profile): no quote and no path.
    pub fn local(&self) -> bool {
        #[cfg(feature = "pqchat")]
        if self.stores.is_some() {
            return true;
        }
        self.doc.is_some()
    }

    /// A completed frame `d` at `at` that drew this review.
    pub fn frame(&mut self, d: &Drawn, at: Instant) {
        let key = (self.serial, d.width);
        if self.seen_for != Some(key) {
            self.seen.clear();
            self.seen_for = Some(key);
            self.ready = None;
        }
        self.since.get_or_insert(at);
        let uncovered = !d.too_small && !d.covered;
        if uncovered {
            self.seen.extend(d.lines.clone());
            self.top = d.lines.start;
            self.len = d.len;
        }
        let open = uncovered
            && d.prompt
            && self.quoted()
            && (!self.creation || matches!(self.preview, Some(Ok(_))))
            && !self.prepared.opaque
            && self.all_seen(d.len);
        self.ready = if open { self.ready.or(Some(at)) } else { None };
    }

    /// Whether a key read at `at` was read before the review's first frame (type-ahead: drained).
    pub fn drained(&self, at: Instant) -> bool {
        self.since.is_none_or(|s| at < s)
    }

    /// A `Ctrl-Y` read at `at`: whether it confirms.
    pub fn confirm(&mut self, at: Instant, repeat: bool, burst: bool) -> bool {
        let prev = self.pressed.replace(at);
        if repeat || burst || self.busy || self.prepared.opaque {
            return false;
        }
        if prev.is_some_and(|p| at.saturating_duration_since(p) < SETTLE) {
            return false;
        }
        self.ready.is_some_and(|t| at >= t + SETTLE)
    }

    /// The view moved by `by` lines (no jump to the end: the callers step by a line or a view).
    pub fn scroll(&mut self, by: isize, view: usize) {
        let last = self.len.saturating_sub(view);
        self.top = self.top.saturating_add_signed(by).min(last);
        // a refused quote's line stays until a new quote is asked (it sits at the document's end: scrolling there to read it
        // must not clear it), and so does an unknown payer's; a refused submit's clears, so confirm counts again
        if !matches!(self.note, Some(Note::Quote(_) | Note::Payer(_))) {
            self.note = None;
        }
    }
}
