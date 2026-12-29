// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Receive (spec §5.4, CLI-TUI-0008 (8)): the row's id (`AccountInfo::id_text`: the UA of a UA or key row, the address of a
//! native row, the watched id) whole, in groups of four characters for reading aloud, eight groups a line, never shortened;
//! for an unverified row (a locked seed's) the SDK's code `AccountUnverified` instead, and no id. UNAUDITED.

use crate::ui::text::{inert_value, Inert};

/// The refusal an unverified row shows (the SDK's code).
pub fn refused() -> &'static str {
    scaas_sdk::SdkError::AccountUnverified.code()
}

/// `id` in groups of four (after a `0x`), eight groups a line, each line through the value filter.
pub fn grouped(id: &str) -> Vec<Inert> {
    let (head, rest) = match id.strip_prefix("0x") {
        Some(r) => ("0x ", r),
        None => ("", id),
    };
    let chars: Vec<char> = rest.chars().collect();
    let groups: Vec<String> = chars.chunks(4).map(|c| c.iter().collect()).collect();
    let pad = " ".repeat(head.len());
    groups
        .chunks(8)
        .enumerate()
        .map(|(n, g)| {
            let lead = if n == 0 { head } else { pad.as_str() };
            inert_value(&format!("{lead}{}", g.join(" ")))
        })
        .collect()
}
