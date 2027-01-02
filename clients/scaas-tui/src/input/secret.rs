// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Fields (spec §8, CLI-TUI-0016): a fixed-capacity zeroed buffer that refuses input past its capacity (it never reallocates,
//! Fable U20); a secret field is drawn as its state in one word ([`Field::state`]), never a character nor a length, and its bytes
//! move into one `SecretBytes` ([`Field::take`]), the buffer zeroed. A text field (a label, the typed word `reveal`) uses the same buffer and
//! is drawn through the label filter. `Debug` prints no value and `Clone` gives an empty field, so neither the App's `Debug`
//! nor a clone of it carries a typed value. A pasted `String` is zeroed by [`wipe`] after the App copied it. UNAUDITED.

use scaas_sdk::SecretBytes;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

/// A secret value where it is only shown (a review's row, an item): no characters, no mask, no count.
pub const PLACEHOLDER: &str = "(secret)";
/// A word or a passphrase.
pub const WORD: usize = 1024;
/// A phrase (the words of an import, joined).
pub const PHRASE: usize = 4096;

/// A secret handed to the SDK: an `Arc<SecretBytes>` whose `Debug` prints nothing; equal only to itself.
#[derive(Clone)]
pub struct Sec(pub Arc<SecretBytes>);

impl std::fmt::Debug for Sec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sec")
    }
}

impl PartialEq for Sec {
    fn eq(&self, o: &Sec) -> bool {
        Arc::ptr_eq(&self.0, &o.0)
    }
}
impl Eq for Sec {}

impl Sec {
    fn of(z: Zeroizing<Vec<u8>>) -> Result<Sec, &'static str> {
        SecretBytes::from_zeroizing(z)
            .map(|s| Sec(Arc::new(s)))
            .map_err(|_| "Argument")
    }
}

/// A word-list verdict on an import word field (the SDK's `word_in_list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Check {
    #[default]
    None,
    Asked,
    InList,
    NotInList,
}

pub struct Field {
    /// the field's name, drawn before it
    pub name: &'static str,
    /// a number after the name (`word 12`)
    pub number: Option<u32>,
    pub secret: bool,
    pub check: Check,
    /// the size of a stored value this field cannot hold (over its capacity, or not text; 0: of a shape not decoded): the
    /// field takes no input and the value stays as it is stored
    pub kept: Option<usize>,
    /// a stored secret stands behind the field, its bytes never here: `Some(true)` it stays as it is while the field is empty,
    /// `Some(false)` the user erased it
    pub stored: Option<bool>,
    buf: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Field({})", self.name)
    }
}

impl Clone for Field {
    /// An empty field of the same kind and capacity: a clone never copies a value (what is stored behind it still stays).
    fn clone(&self) -> Field {
        Field {
            kept: self.kept,
            stored: self.stored.map(|_| true),
            ..Field::new(self.name, self.number, self.secret, self.capacity())
        }
    }
}

impl Field {
    pub fn new(name: &'static str, number: Option<u32>, secret: bool, cap: usize) -> Field {
        Field {
            name,
            number,
            secret,
            check: Check::None,
            kept: None,
            stored: None,
            buf: Zeroizing::new(Vec::with_capacity(cap)),
        }
    }

    pub fn secret(name: &'static str) -> Field {
        Field::new(name, None, true, WORD)
    }

    pub fn text(name: &'static str, cap: usize) -> Field {
        Field::new(name, None, false, cap)
    }

    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Where the buffer lives (the tests: it never moves).
    pub fn addr(&self) -> usize {
        self.buf.as_ptr() as usize
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// One typed character; false (nothing added) past the capacity.
    pub fn push(&mut self, c: char) -> bool {
        let mut b = [0u8; 4];
        let s = c.encode_utf8(&mut b);
        let ok = self.append(s.as_bytes());
        b.zeroize();
        ok
    }

    /// Pasted text; false (nothing added) when it does not fit whole.
    pub fn paste(&mut self, s: &str) -> bool {
        self.append(s.as_bytes())
    }

    fn append(&mut self, b: &[u8]) -> bool {
        if self.kept.is_some() || self.buf.len() + b.len() > self.buf.capacity() {
            return false;
        }
        self.buf.extend_from_slice(b);
        self.check = Check::None;
        self.unerase();
        true
    }

    /// A stored value given for editing: whole, or not at all (never cut), its size then in [`Field::kept`].
    pub fn fill(&mut self, b: &[u8]) {
        self.clear();
        if std::str::from_utf8(b).is_err() || !self.append(b) {
            self.kept = Some(b.len());
        }
    }

    /// A stored secret given for editing: what is typed replaces it, never adds to it. One this field cannot hold is
    /// [`Field::kept`].
    pub fn stand(&mut self, b: &[u8]) {
        self.fill(b);
        if self.kept.is_none() {
            self.clear();
            self.stored = Some(true);
        }
    }

    /// Whether what is stored stays: nothing was typed over it and it was not erased.
    pub fn unchanged(&self) -> bool {
        self.kept.is_some() || (self.stored == Some(true) && self.buf.is_empty())
    }

    /// A secret field's state, all that is drawn of it: whether it holds anything, or what becomes of the stored secret.
    pub fn state(&self) -> &'static str {
        match (self.stored, self.buf.is_empty()) {
            (None, true) => "(empty)",
            (None, false) => "(filled)",
            (Some(true), true) => "(unchanged)",
            (Some(false), true) => "(will be erased)",
            (Some(_), false) => "(replaced)",
        }
    }

    /// An erase taken back; false where there was none.
    pub fn unerase(&mut self) -> bool {
        let was = self.stored == Some(false);
        if was {
            self.stored = Some(true);
        }
        was
    }

    /// What was typed zeroed; a stored secret stands as it is again.
    pub fn wipe(&mut self) {
        let (kept, stored) = (self.kept, self.stored.map(|_| true));
        self.clear();
        (self.kept, self.stored) = (kept, stored);
    }

    /// The character before the end removed, its bytes zeroed; on an empty field the stored secret behind it is erased.
    pub fn pop(&mut self) {
        if self.buf.is_empty() && self.stored.is_some() {
            self.stored = Some(false);
        }
        // back to the last character's first byte (UTF-8 continuation bytes are 0b10xx_xxxx)
        let mut keep = self.buf.len().saturating_sub(1);
        while keep > 0 && self.buf.get(keep).is_some_and(|b| b & 0xC0 == 0x80) {
            keep -= 1;
        }
        if let Some(tail) = self.buf.get_mut(keep..) {
            tail.zeroize();
        }
        self.buf.truncate(keep);
        self.check = Check::None;
    }

    /// Emptied and zeroed (the capacity kept).
    pub fn clear(&mut self) {
        self.buf.iter_mut().for_each(|b| *b = 0);
        self.buf.clear();
        self.check = Check::None;
        self.kept = None;
        self.stored = None;
    }

    /// A text field's content (empty for a secret field: it is never drawn).
    pub fn text_value(&self) -> &str {
        if self.secret {
            ""
        } else {
            std::str::from_utf8(&self.buf).unwrap_or_default()
        }
    }

    /// Whether the field holds exactly `s`.
    pub fn is(&self, s: &str) -> bool {
        self.buf.as_slice() == s.as_bytes()
    }

    /// Whether two fields hold the same bytes (a passphrase typed twice).
    pub fn same(&self, o: &Field) -> bool {
        self.buf.as_slice() == o.buf.as_slice()
    }

    /// The bytes moved into one `SecretBytes`; the field is left empty with its capacity.
    pub fn take(&mut self) -> Result<Sec, &'static str> {
        let cap = self.buf.capacity();
        let b = std::mem::replace(&mut self.buf, Zeroizing::new(Vec::with_capacity(cap)));
        self.check = Check::None;
        Sec::of(b)
    }

    /// A copy of the bytes as a `SecretBytes` (the field kept: the word-list check).
    pub fn copy(&self) -> Result<Sec, &'static str> {
        Sec::of(Zeroizing::new(self.buf.to_vec()))
    }
}

/// The non-empty fields' bytes joined by single spaces in one `SecretBytes` of at most `cap` bytes.
pub fn join<'a>(fields: impl Iterator<Item = &'a Field>, cap: usize) -> Result<Sec, &'static str> {
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    for f in fields.filter(|f| !f.is_empty()) {
        let sep = usize::from(!out.is_empty());
        if out.len() + sep + f.buf.len() > cap {
            return Err("Argument");
        }
        if sep == 1 {
            out.push(b' ');
        }
        out.extend_from_slice(&f.buf);
    }
    Sec::of(out)
}

/// Every pasted `String` of a batch zeroed and every key overwritten (after the App copied what it took): the event loop calls
/// it after `App::input`.
pub fn wipe(batch: &mut [crossterm::event::Event]) {
    use crossterm::event::Event;
    for e in batch {
        match e {
            Event::Paste(s) => s.zeroize(),
            // ponytail: a plain store the compiler may drop as dead; crossterm's own buffers keep a copy either way (spec §8)
            Event::Key(_) => *std::hint::black_box(e) = Event::FocusLost,
            _ => {}
        }
    }
}
