// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The settings screen: the session's configuration, each value in words, read from `tui.toml` at start. UNAUDITED.

use super::review::{gas_cap, CHAIN_GAS, CHAIN_REGULAR_GAS};
use super::Look;
use crate::config::Keymap;
use crate::vm::settings::Settings;
use ratatui::layout::Rect;
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

fn on(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// A cap in force, and whether it lowers the build's figure or, where the build sets none, the chain's own (named in words).
fn cap(name: &str, now: &str, build: &str) -> Line<'static> {
    let number = build.starts_with(|c: char| c.is_ascii_digit());
    if now == build && !number {
        return Line::from(format!("  {name:<16}{now}"));
    }
    let how = if now == build {
        "the build's".to_string()
    } else if number {
        format!("lowered from the build's {build}")
    } else {
        format!("lowered from {build}")
    };
    Line::from(format!("  {name:<16}{now}  ({how})"))
}

pub fn draw(f: &mut Frame, area: Rect, s: &Settings, look: Look) -> Range<usize> {
    let keymap = match s.keymap {
        Keymap::Basic => "basic",
        Keymap::Vim => "vim",
    };
    let chain_profile = s
        .default_chain_profile
        .as_ref()
        .map_or("none (the first EVM chain profile)", |p| p.text(look.ascii));
    let mut lines = vec![
        Line::from("Read from tui.toml in the configuration directory at start; edit it there."),
        Line::from("A protected user profile's own settings, sealed in it, are applied over it."),
        Line::from(""),
        Line::from(format!(
            "idle lock         every seed locked after {} s without a key",
            s.idle_secs
        )),
        Line::from(format!(
            "colour            {} (off under NO_COLOR or colour = false)",
            on(s.look.colour)
        )),
        Line::from(format!(
            "ASCII             {} (on under ascii = true or a non-UTF-8 locale)",
            on(s.look.ascii)
        )),
        Line::from(format!("key map           {keymap}")),
        Line::from(format!(
            "clipboard         {} (when on: y copies an id or an address, by OSC 52)",
            on(s.clipboard)
        )),
        Line::from(format!("chain profile     {chain_profile}")),
        Line::from(""),
        Line::from("caps in force (tui.toml may lower each, never raise it):"),
        cap(
            "max_fee_per_gas",
            &s.caps.max_fee_per_gas,
            &s.build.max_fee_per_gas,
        ),
        cap(
            "max_gas",
            &gas_cap(s.caps.max_gas, CHAIN_GAS),
            &gas_cap(s.build.max_gas, CHAIN_GAS),
        ),
        cap(
            "max_regular_gas",
            &gas_cap(s.caps.max_regular_gas, CHAIN_REGULAR_GAS),
            &gas_cap(s.build.max_regular_gas, CHAIN_REGULAR_GAS),
        ),
        cap("max_cost", &s.caps.max_cost, &s.build.max_cost),
    ];
    if s.old_matrix.is_some() {
        lines.extend([
            Line::from(""),
            Line::from(
                "older Matrix data: tui-matrix in the data directory; Enter: what it is, remove it",
            ),
        ]);
    }
    let n = lines.len().min(usize::from(area.height));
    f.render_widget(Paragraph::new(lines), area);
    0..n
}
