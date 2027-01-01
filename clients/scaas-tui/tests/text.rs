// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Untrusted text (plan T1; CLI-TUI-0005, spec §9), and the verify-at-T1 probe of ratatui's handling of control and zero-width
//! characters (Fable U7; runs/2026-11-17-scaas-tui-t1-verify.md).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use scaas_tui::ui::text::{inert_detail, inert_label, inert_name, inert_value, node_code};

/// Every class of spec §9 a name must draw as an escape, one at a time, between two letters.
const CLASSES: &[(char, &str)] = &[
    ('\u{0}', "C0 NUL"),
    ('\u{7}', "C0 BEL"),
    ('\u{1b}', "ESC"),
    ('\u{7f}', "DEL"),
    ('\u{85}', "C1 NEL"),
    ('\u{9b}', "C1 CSI"),
    ('\u{061C}', "ALM"),
    ('\u{200B}', "ZWSP"),
    ('\u{200C}', "ZWNJ"),
    ('\u{200D}', "ZWJ"),
    ('\u{200E}', "LRM"),
    ('\u{200F}', "RLM"),
    ('\u{202A}', "LRE"),
    ('\u{202B}', "RLE"),
    ('\u{202C}', "PDF"),
    ('\u{202D}', "LRO"),
    ('\u{202E}', "RLO"),
    ('\u{2060}', "WJ"),
    ('\u{2066}', "LRI"),
    ('\u{2067}', "RLI"),
    ('\u{2068}', "FSI"),
    ('\u{2069}', "PDI"),
    ('\u{FEFF}', "BOM"),
    ('\u{2028}', "LS"),
    ('\u{2029}', "PS"),
    ('\u{00AD}', "SHY"),
    ('\u{E0001}', "tag LANGUAGE"),
    ('\u{E0041}', "tag A"),
    ('\u{E007F}', "cancel tag"),
];

fn esc(c: char) -> String {
    format!("\\u{{{:04X}}}", c as u32)
}

#[test]
fn inert_allow_list() {
    for &(c, what) in CLASSES {
        let s = format!("a{c}b");
        let want = format!("a{}b", esc(c));
        // a chain name, a node detail, a label, a value: the escape, never the character
        for (form, t) in [
            ("name", inert_name(&s)),
            ("detail", inert_detail(&s)),
            ("label", inert_label(&s)),
            ("value", inert_value(&s)),
        ] {
            assert_eq!(t.text(false), want, "{what} in a {form}");
            assert!(!t.text(true).contains(c), "{what} in a {form} (ascii)");
            assert!(t.hidden(), "{what} in a {form}: not marked hidden");
        }
    }
    // ESC sequences: a CSI and an OSC 52 drawn inert
    let csi = inert_name("x\u{1b}[2Jy\u{1b}]52;c;QQ==\u{7}");
    assert_eq!(
        csi.text(false),
        "x\\u{001B}[2Jy\\u{001B}]52;c;QQ==\\u{0007}"
    );
    // Hebrew letters in a chain name: escapes; in a label the user wrote: kept (letters)
    let he = "\u{05E9}\u{05DC}\u{05D5}\u{05DD}";
    assert_eq!(
        inert_name(he).text(false),
        "\\u{05E9}\\u{05DC}\\u{05D5}\\u{05DD}"
    );
    assert_eq!(inert_label(he).text(false), he);
    assert!(!inert_label(he).hidden());
    assert_eq!(inert_label("Hà Nội ₫ 3½").text(false), "Hà Nội ₫ 3½");
    // a mark (zero width) and a private-use character are not label characters
    assert_eq!(inert_label("e\u{0301}").text(false), "e\\u{0301}");
    assert_eq!(inert_label("\u{E000}").text(false), "\\u{E000}");
    // a backslash drawn as an escape too, so the text cannot fake one; not hidden
    let bs = inert_name("a\\u{202E}");
    assert_eq!(bs.text(false), "a\\u{005C}u{202E}");
    assert!(!bs.hidden());
    // the bound: 64 bytes, cut on a character boundary, marked
    let long = "é".repeat(40);
    let cut = inert_label(&long);
    assert!(cut.text(false).len() <= 64, "{}", cut.text(false).len());
    assert!(cut.text(false).ends_with("…(cut)"));
    assert!(cut.text(false).starts_with("ééé"));
    assert!(inert_name(&"x".repeat(65)).text(false).ends_with("…(cut)"));
    assert!(inert_detail(&"x".repeat(256)).text(false) == "x".repeat(256));
    assert!(inert_detail(&"x".repeat(257))
        .text(false)
        .ends_with("…(cut)"));
    // the ASCII form escapes every non-ASCII character
    assert_eq!(inert_label("Hà").text(true), "H\\u{00E0}");
    // the control: plain ASCII unchanged and not hidden
    for t in [
        inert_name("pqUSD 1.0"),
        inert_label("pqUSD 1.0"),
        inert_value("pqUSD 1.0"),
    ] {
        assert_eq!(
            (t.text(false), t.text(true), t.hidden()),
            ("pqUSD 1.0", "pqUSD 1.0", false)
        );
    }
    assert_eq!(inert_name(&"x".repeat(64)).text(false), "x".repeat(64));
}

#[test]
fn inert_value_never_strips() {
    // no bound
    let v = "7".repeat(10_000);
    assert_eq!(inert_value(&v).text(false), v);
    // escapes, nothing removed, marked
    let t = inert_value("pay\u{202E}dcba\u{200B}");
    assert_eq!(t.text(false), "pay\\u{202E}dcba\\u{200B}");
    assert!(t.hidden());
    // a visible non-ASCII letter is escaped on a review but not called hidden
    let a = inert_value("Hà");
    assert_eq!((a.text(false), a.hidden()), ("H\\u{00E0}", false));
    // the control
    let plain = inert_value("0x00000000000000000000000000000000000000aa");
    assert_eq!(
        plain.text(false),
        "0x00000000000000000000000000000000000000aa"
    );
    assert!(!plain.hidden());
}

#[test]
fn links_broken() {
    for t in [
        inert_name("see https://evil.example/x"),
        inert_detail("see https://evil.example/x"),
        inert_label("see https://evil.example/x"),
        inert_value("see https://evil.example/x"),
    ] {
        assert_eq!(t.text(false), "see https:\u{2044}\u{2044}evil.example/x");
        assert_eq!(t.text(true), "see https:/ /evil.example/x");
        assert!(!t.text(false).contains("://") && !t.text(true).contains("://"));
    }
    // the control: a colon or a slash alone is kept
    assert_eq!(inert_name("a: b/c").text(false), "a: b/c");
}

#[test]
fn node_code_pattern() {
    for ok in ["NONCE_USED", "x", "A1_b2", &"a".repeat(64)] {
        assert_eq!(node_code(ok).text(false), ok);
    }
    for bad in [
        "",
        "has space",
        "dash-ed",
        "\u{1b}[2J",
        "é",
        &"a".repeat(65),
        "x://y",
    ] {
        assert_eq!(node_code(bad).text(false), "<invalid code>", "{bad:?}");
    }
}

/// Fable U7 at ratatui 0.30.2 (ratatui-core 0.1.2): `Buffer::set_stringn` drops a grapheme holding a control character AND a
/// grapheme of width 0 (U+202E, U+061C, U+200B alone); a `Span` drawn as a widget keeps the zero-width ones, appended to the
/// cell before. So a frame test that only scans for an absent character proves nothing: the tests assert the escape is drawn.
#[test]
fn ratatui_drops_controls_keeps_format_in_spans() {
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;
    use ratatui::text::Span;
    use ratatui::widgets::Widget;
    let area = Rect::new(0, 0, 8, 1);
    let mut b = Buffer::empty(area);
    b.set_stringn(
        0,
        0,
        "a\u{1b}b\u{202E}c\u{200B}d",
        8,
        ratatui::style::Style::default(),
    );
    let cells: String = (0..4).map(|x| b[(x, 0)].symbol().to_string()).collect();
    assert_eq!(cells, "abcd", "set_stringn");
    let mut b = Buffer::empty(area);
    Span::raw("a\u{202E}b\u{061C}c").render(area, &mut b);
    assert_eq!(b[(0, 0)].symbol(), "a\u{202E}", "a span keeps U+202E");
    assert_eq!(b[(1, 0)].symbol(), "b\u{061C}", "a span keeps U+061C");
    // and a control character in a span is dropped
    let mut b = Buffer::empty(area);
    Span::raw("a\u{7}b").render(area, &mut b);
    assert_eq!((b[(0, 0)].symbol(), b[(1, 0)].symbol()), ("a", "b"));
}
