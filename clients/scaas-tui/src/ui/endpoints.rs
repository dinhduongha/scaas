// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The endpoints screen: per chain profile its RPC policy and what it tolerates, then the RPC list and the gateway list apart; per
//! endpoint its index, "decides" on the first, class, label, host or "label only", health. Never a URL (CLI-RPC-0011). UNAUDITED.

use super::layout::wrapped;
use super::Look;
use crate::vm::endpoints::{failure, tolerance, Endpoint, Endpoints};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use std::ops::Range;

/// The health line's lead (the SDK reports no counts; its errors name the endpoints that failed).
pub const HEALTH: &str = "health: the last failure the SDK's errors named (it reports no counts)";
/// The gateway list's lead.
pub const FANOUT: &str =
    "fan-out is the chain profile's: each quote names the gateways a send goes to";

fn endpoint(e: &Endpoint, rpc: bool, look: Look, width: usize) -> Vec<Line<'static>> {
    let decides = if e.index == 0 { "decides" } else { "" };
    let lead = vec![Span::raw(format!(
        "  #{:<2} {decides:<8} {:<8} ",
        e.index, e.class
    ))];
    let mut out = wrapped(lead, 24, e.label.text(look.ascii), width.saturating_sub(24));
    match &e.host {
        Some(h) => out.extend(wrapped(
            vec![Span::raw("       host ")],
            12,
            h.text(look.ascii),
            width.saturating_sub(12),
        )),
        None => out.push(Line::from("       host not shown: shown by its label only")),
    }
    if rpc {
        out.push(Line::from(match e.failed {
            Some(k) => format!("       health: last failure: {}", failure(k)),
            None => "       health: no failure seen".to_string(),
        }));
    }
    out
}

/// The document's lines.
pub fn doc(vm: &Endpoints, look: Look, width: usize) -> Vec<Line<'static>> {
    let bold = look.style(Style::new().add_modifier(Modifier::BOLD));
    if vm.chain_profiles.is_empty() {
        return vec![Line::from(
            "No chain profile in this build: no endpoint to list.",
        )];
    }
    let mut out = vec![Line::from(HEALTH), Line::from("")];
    for p in &vm.chain_profiles {
        let id = p
            .chain_id
            .map_or(String::new(), |c| format!(" (chain id {c})"));
        out.push(Line::from(vec![
            Span::styled(p.name.text(look.ascii).to_string(), bold),
            Span::raw(id),
        ]));
        out.extend(wrapped(
            vec![Span::raw("RPC: ")],
            5,
            &tolerance(p.policy, p.rpc.len()),
            width.saturating_sub(5),
        ));
        for e in &p.rpc {
            out.extend(endpoint(e, true, look, width));
        }
        out.push(Line::from("gateways:"));
        if p.gateways.is_empty() {
            out.push(Line::from("  none"));
        } else {
            out.extend(wrapped(
                vec![Span::raw("  ")],
                2,
                FANOUT,
                width.saturating_sub(2),
            ));
        }
        for e in &p.gateways {
            out.extend(endpoint(e, false, look, width));
        }
        out.push(Line::from(""));
    }
    out
}

/// The window from the model's top into `area`: the lines drawn and the document's length.
pub fn draw(f: &mut Frame, area: Rect, vm: &Endpoints, look: Look) -> (Range<usize>, usize) {
    let lines = doc(vm, look, usize::from(area.width));
    let (len, h) = (lines.len(), usize::from(area.height));
    let top = vm.top.min(len.saturating_sub(h));
    let end = (top + h).min(len);
    f.render_widget(
        Paragraph::new(lines.into_iter().skip(top).take(h).collect::<Vec<_>>()),
        area,
    );
    (top..end, len)
}
