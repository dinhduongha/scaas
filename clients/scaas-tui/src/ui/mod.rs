// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Render functions: pure functions of the view models onto ratatui widgets, taking [`text::Inert`] and the TUI's own
//! `&'static str` only (CLI-TUI-0005). Each frame reports what it drew ([`Drawn`]), which the App keeps once the frame has
//! completed (`App::frame_done`, CLI-TUI-0008 (1)). UNAUDITED.
pub mod accounts;
pub mod activity;
pub mod backup;
pub mod balances;
#[cfg(feature = "pqchat")]
pub mod chat;
#[cfg(any(feature = "zether", feature = "pqz"))]
pub mod confidential;
#[cfg(feature = "dex")]
pub mod dex;
pub mod endpoints;
pub mod layout;
pub mod messages;
pub mod receive;
pub mod review;
pub mod seeds;
pub mod settings;
pub mod text;
#[cfg(feature = "pqchat")]
pub mod topics;
pub mod user_profile;
#[cfg(feature = "pqvault")]
pub mod vault;

use crate::vm::Screen;
use ratatui::style::Style;
use ratatui::symbols::border;
use ratatui::text::Line;
use std::ops::Range;
use text::Inert;

/// How frames look (spec §12): colour off under `NO_COLOR` or `colour = false`; ASCII under `ascii = true` or a non-UTF-8
/// locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    pub colour: bool,
    pub ascii: bool,
}

impl Default for Look {
    fn default() -> Self {
        Look {
            colour: true,
            ascii: false,
        }
    }
}

const ASCII_BORDER: border::Set<'static> = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

impl Look {
    /// The style when colour is on; none at all when it is off (meaning is always in the words).
    pub fn style(self, s: Style) -> Style {
        if self.colour {
            s
        } else {
            Style::default()
        }
    }

    pub fn border(self) -> border::Set<'static> {
        if self.ascii {
            ASCII_BORDER
        } else {
            border::PLAIN
        }
    }
}

/// The locale is UTF-8: the first set of `LC_ALL`, `LC_CTYPE`, `LANG` names UTF-8 (none set: the C locale, not UTF-8).
pub fn utf8_locale(var: impl Fn(&str) -> Option<String>) -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| var(k).filter(|v| !v.is_empty()))
        .map(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
        .unwrap_or(false)
}

/// What one frame drew: its size, whether the too-small message or an overlay covered the screen, and the range of the
/// screen's document lines on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drawn {
    pub width: u16,
    pub height: u16,
    pub too_small: bool,
    /// help (later: a detail popup, an error line) covers the screen
    pub covered: bool,
    pub screen: Screen,
    pub lines: Range<usize>,
    /// the document's length (the review's; plan T5)
    pub len: usize,
    /// the review's confirm prompt is on the frame, uncovered (CLI-TUI-0008 (6))
    pub prompt: bool,
}

/// One line of outside text.
pub fn line(t: &Inert, ascii: bool) -> Line<'_> {
    Line::from(t.text(ascii))
}
