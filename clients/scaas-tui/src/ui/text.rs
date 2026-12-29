// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Untrusted text (CLI-TUI-0005, spec §9). Text the TUI did not write (from a chain, a node, a chain profile, the keystore's labels,
//! an endpoint, a file) reaches a screen only as [`Inert`], whose one field is private: the builders below are the only way to
//! make one, and render functions take `&Inert` or the TUI's own `&'static str`, never a `String`. Every builder draws a
//! character the allow-list does not pass as a visible escape `\u{XXXX}` (a backslash too, so an escape in the text cannot pass
//! for one of ours) and breaks `://` as `:⁄⁄` (ASCII mode `:/ /`) so no terminal makes a link of it. UNAUDITED.
//!
//! The allow-lists:
//! - names, symbols and a node's detail (chain and node text): printable ASCII (U+0020 to U+007E) only;
//! - labels the user wrote: letters, numbers, punctuation, symbols and space separators (general categories L, N, P, S, Zs) of
//!   width 1 or 2; no format character (Cf), no line or paragraph separator, no mark, no private use;
//! - review and quote values: printable ASCII only, unbounded, nothing removed; the value is marked hidden when one of its
//!   characters fails the label list too (a control, a format character, a separator): a visible non-ASCII letter is escaped
//!   (no bidi reordering, no look-alike on a review) but is not called hidden.
//!
//! An ASCII form is kept beside the UTF-8 one (spec §12: `ascii = true` or a non-UTF-8 locale): the same text with every
//! non-ASCII character escaped.
//!
//! ```
//! use scaas_tui::ui::text::{inert_name, Inert};
//! let t: Inert = inert_name("pqUSD");
//! let _ = scaas_tui::ui::line(&t, false);
//! ```
//!
//! A render function given a `String` does not compile (`inert_is_a_type`):
//!
//! ```compile_fail
//! let _ = scaas_tui::ui::line(&String::from("pqUSD"), false);
//! ```
//!
//! Nor can an `Inert` be made outside its builders:
//!
//! ```compile_fail
//! let _ = scaas_tui::ui::text::Inert(String::from("pqUSD"));
//! ```

use icu_properties::props::{GeneralCategory, GeneralCategoryGroup as G};
use icu_properties::CodePointMapData;
use unicode_width::UnicodeWidthChar;

/// The bound of a name or symbol, in bytes (spec §9).
pub const NAME_MAX: usize = 64;
/// The bound of a node's `detail`, in bytes (CLI-RPC-0011).
pub const DETAIL_MAX: usize = 256;
const CUT: &str = "\u{2026}(cut)";
const CUT_ASCII: &str = "...(cut)";

/// Text from outside, filtered: the only string type a render function takes beside `&'static str`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inert {
    utf8: String,
    ascii: String,
    hidden: bool,
}

impl Inert {
    /// The text to draw: the ASCII form when `ascii`.
    pub fn text(&self, ascii: bool) -> &str {
        if ascii {
            &self.ascii
        } else {
            &self.utf8
        }
    }

    /// True when a character failed the label list (drawn as an escape): the row's "contains hidden characters" mark.
    pub fn hidden(&self) -> bool {
        self.hidden
    }
}

#[derive(Clone, Copy)]
enum Allow {
    Ascii,
    Label,
}

fn printable_ascii(c: char) -> bool {
    (' '..='~').contains(&c)
}

/// The label list: general categories L, N, P, S, Zs of width 1 or 2.
fn label_char(c: char) -> bool {
    if c.is_ascii() {
        return printable_ascii(c);
    }
    let gc: GeneralCategory = CodePointMapData::<GeneralCategory>::new().get(c);
    let class = [
        G::Letter,
        G::Number,
        G::Punctuation,
        G::Symbol,
        G::SpaceSeparator,
    ]
    .iter()
    .any(|g| g.contains(gc));
    class && matches!(c.width(), Some(1 | 2))
}

fn escape(c: char) -> String {
    format!("\\u{{{:04X}}}", c as u32)
}

/// One input character (or `://`) as its UTF-8 and ASCII pieces.
struct Unit {
    utf8: String,
    ascii: String,
}

fn units(text: &str, allow: Allow) -> (Vec<Unit>, bool) {
    let mut out = Vec::with_capacity(text.len());
    let mut hidden = false;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("://") {
            out.push(Unit {
                utf8: ":\u{2044}\u{2044}".into(),
                ascii: ":/ /".into(),
            });
            rest = rest.get(3..).unwrap_or_default();
            continue;
        }
        rest = rest.get(c.len_utf8()..).unwrap_or_default();
        let label = label_char(c);
        hidden |= !label;
        let pass = c != '\\'
            && match allow {
                Allow::Ascii => printable_ascii(c),
                Allow::Label => label,
            };
        let utf8 = if pass { c.to_string() } else { escape(c) };
        let ascii = if c.is_ascii() {
            utf8.clone()
        } else {
            escape(c)
        };
        out.push(Unit { utf8, ascii });
    }
    (out, hidden)
}

/// The pieces joined, cut on a unit boundary to `bound` bytes with the mark when they do not fit.
fn join(pieces: impl Iterator<Item = String> + Clone, bound: Option<usize>, mark: &str) -> String {
    let all: String = pieces.clone().collect();
    let Some(bound) = bound else { return all };
    if all.len() <= bound {
        return all;
    }
    let room = bound.saturating_sub(mark.len());
    let mut out = String::with_capacity(bound);
    for p in pieces {
        if out.len() + p.len() > room {
            break;
        }
        out.push_str(&p);
    }
    out.push_str(mark);
    out
}

fn build(text: &str, allow: Allow, bound: Option<usize>) -> Inert {
    let (u, hidden) = units(text, allow);
    Inert {
        utf8: join(u.iter().map(|x| x.utf8.clone()), bound, CUT),
        ascii: join(u.iter().map(|x| x.ascii.clone()), bound, CUT_ASCII),
        hidden,
    }
}

/// A name or symbol from a chain or a node: printable ASCII, 64 bytes.
pub fn inert_name(text: &str) -> Inert {
    build(text, Allow::Ascii, Some(NAME_MAX))
}

/// A node's `detail`: printable ASCII, 256 bytes (shown only on request, framed as raw text from the node).
pub fn inert_detail(text: &str) -> Inert {
    build(text, Allow::Ascii, Some(DETAIL_MAX))
}

/// A seed or account label the user wrote: the label list, 64 bytes.
pub fn inert_label(text: &str) -> Inert {
    build(text, Allow::Label, Some(NAME_MAX))
}

/// A review or quote value: printable ASCII, no bound, nothing removed; [`Inert::hidden`] says whether to mark the row.
pub fn inert_value(text: &str) -> Inert {
    build(text, Allow::Ascii, None)
}

/// A node `code`: shown when it matches `[A-Za-z0-9_]{1,64}`, else `<invalid code>`.
pub fn node_code(code: &str) -> Inert {
    let ok = (1..=64).contains(&code.len())
        && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    build(if ok { code } else { "<invalid code>" }, Allow::Ascii, None)
}

/// The one print outside the screen (before the terminal is set up, after it is restored): the ASCII form, on stderr.
pub fn print_outside(t: &Inert) {
    eprintln!("{}", t.text(true));
}
