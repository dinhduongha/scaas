// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Golden frames (spec §14, Q-T9: plain files, no snapshot crate): `tests/golden/<name>.txt` holds a frame's text, then its
//! styled runs. A frame that differs from its golden, or one without a golden, fails and nothing is written; only
//! `SCAAS_TUI_BLESS=1` (exactly) writes the golden, for a change the commit states and its diff shows.
#![allow(dead_code)]

use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};
use std::path::{Path, PathBuf};

/// The frame as text: each row's symbols (trailing blanks cut), then `-- styles` and one line per run of cells with a colour
/// or a modifier: `row col..end fg bg modifier`.
pub fn frame(buf: &Buffer) -> String {
    let w = usize::from(buf.area.width);
    let (mut text, mut styles) = (String::new(), String::new());
    for (y, row) in buf.content().chunks(w).enumerate() {
        let line: String = row.iter().map(|c| c.symbol()).collect();
        text.push_str(line.trim_end());
        text.push('\n');
        let key = |x: usize| row.get(x).map(|c| (c.fg, c.bg, c.modifier));
        let plain = (Color::Reset, Color::Reset, Modifier::empty());
        let mut x = 0;
        while let Some(k) = key(x) {
            if k == plain {
                x += 1;
                continue;
            }
            let start = x;
            while key(x) == Some(k) {
                x += 1;
            }
            styles.push_str(&format!(
                "{y:>2} {start:>3}..{x:<3} {:?} {:?} {:?}\n",
                k.0, k.1, k.2
            ));
        }
    }
    format!("{text}-- styles\n{styles}")
}

/// The directory of the goldens.
pub fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

/// `actual` against the golden `name`, blessing only when `SCAAS_TUI_BLESS` is `1`.
pub fn check(name: &str, actual: &str) -> Result<(), String> {
    check_in(
        &dir(),
        name,
        actual,
        std::env::var("SCAAS_TUI_BLESS").ok().as_deref(),
    )
}

/// The comparison, with the environment's value passed in (`bless_is_explicit`).
pub fn check_in(dir: &Path, name: &str, actual: &str, bless: Option<&str>) -> Result<(), String> {
    let path = dir.join(format!("{name}.txt"));
    if bless == Some("1") {
        std::fs::create_dir_all(dir).map_err(|e| format!("{name}: {e}"))?;
        return std::fs::write(&path, actual).map_err(|e| format!("{name}: {e}"));
    }
    match std::fs::read_to_string(&path) {
        Ok(golden) if golden == actual => Ok(()),
        Ok(golden) => Err(format!(
            "golden {name} differs (SCAAS_TUI_BLESS=1 rewrites it)\n--- golden\n{golden}--- frame\n{actual}"
        )),
        Err(_) => Err(format!("golden {name} missing (SCAAS_TUI_BLESS=1 writes it)\n{actual}")),
    }
}
