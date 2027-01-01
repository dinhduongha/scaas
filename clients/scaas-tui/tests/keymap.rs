// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The key maps (plan T2; CLI-TUI-0018, CLI-TUI-0016, CLI-TUI-0008 (5)): `basic` and `vim` alike in text and secret fields and on
//! the confirm screen; never `Ctrl-B`, `Ctrl-A`, `Ctrl-S`, `Ctrl-Q` or `Ctrl-\`; no action reachable only by `Alt` or a
//! function key; `vim`'s sequences; `Ctrl-Y` on the confirm screen only.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use crossterm::event::{KeyCode as K, KeyEvent, KeyEventKind, KeyModifiers as M};
use scaas_tui::config::Keymap;
use scaas_tui::input::{
    table, Action, Binding, Chord, Key, Keys, Mode, BASIC, CONFIRM, FIELD, VIM,
};

const TABLES: [(&str, &[Binding]); 4] = [
    ("basic", BASIC),
    ("vim", VIM),
    ("field", FIELD),
    ("confirm", CONFIRM),
];
const MAPS: [Keymap; 2] = [Keymap::Basic, Keymap::Vim];
const MODES: [Mode; 3] = [Mode::Keys, Mode::Field, Mode::Confirm];

/// Every key a terminal can send that the tests try: the tables' keys, printable characters, `Ctrl` and `Alt` letters, the
/// function keys, the named keys.
fn universe() -> Vec<KeyEvent> {
    let mut v: Vec<KeyEvent> = TABLES
        .iter()
        .flat_map(|(_, t)| {
            t.iter()
                .flat_map(|b| b.keys.iter().map(|c| KeyEvent::new(c.0, c.1)))
        })
        .collect();
    for c in (' '..='~').chain(['é', 'Ж']) {
        for m in [M::NONE, M::SHIFT, M::CONTROL, M::ALT] {
            v.push(KeyEvent::new(K::Char(c), m));
        }
    }
    for n in 1..=12 {
        v.push(KeyEvent::new(K::F(n), M::NONE));
    }
    for k in [
        K::Up,
        K::Down,
        K::Left,
        K::Right,
        K::Home,
        K::End,
        K::PageUp,
        K::PageDown,
        K::Tab,
        K::BackTab,
        K::Enter,
        K::Esc,
        K::Backspace,
        K::Delete,
        K::Insert,
    ] {
        v.push(KeyEvent::new(k, M::NONE));
        v.push(KeyEvent::new(k, M::SHIFT));
    }
    v
}

/// In a field (text or secret alike: one mode) and on the confirm screen, both maps give the same result for every key,
/// one at a time and as one stream (so a pending sequence cannot differ either). The control: outside them they differ.
#[test]
fn maps_alike_in_fields_and_confirm() {
    let keys = universe();
    for mode in [Mode::Field, Mode::Confirm] {
        let (mut b, mut v) = (Keys::new(Keymap::Basic), Keys::new(Keymap::Vim));
        for k in &keys {
            assert_eq!(
                Keys::new(Keymap::Basic).key(mode, k),
                Keys::new(Keymap::Vim).key(mode, k),
                "{mode:?} {k:?}"
            );
            assert_eq!(b.key(mode, k), v.key(mode, k), "{mode:?} {k:?} in a stream");
        }
    }
    // every printable key is input in a field, the command keys included (CLI-TUI-0016)
    for c in ['q', 'L', '?', 'j', 'G', 'g', ' ', '/', ':'] {
        for map in MAPS {
            assert_eq!(
                Keys::new(map).key(Mode::Field, &KeyEvent::new(K::Char(c), M::NONE)),
                Key::Input(c)
            );
        }
    }
    for (k, a) in [
        (K::Esc, Action::Back),
        (K::Tab, Action::NextField),
        (K::Enter, Action::Open),
    ] {
        assert_eq!(
            Keys::new(Keymap::Vim).key(Mode::Field, &KeyEvent::new(k, M::NONE)),
            Key::Act(a)
        );
    }
    // no jump to the end on the confirm screen, under either map (CLI-TUI-0008 (2))
    for map in MAPS {
        assert!(table(map, Mode::Confirm)
            .all(|b| b.action != Action::Last && b.action != Action::First));
    }
    let j = KeyEvent::new(K::Char('j'), M::NONE);
    assert_eq!(Keys::new(Keymap::Basic).key(Mode::Keys, &j), Key::Nothing);
    assert_eq!(
        Keys::new(Keymap::Vim).key(Mode::Keys, &j),
        Key::Act(Action::Down)
    );
}

/// `Ctrl-Y` confirms on the confirm screen and nowhere else.
#[test]
fn confirm_key_only_on_confirm() {
    let y = KeyEvent::new(K::Char('y'), M::CONTROL);
    for map in MAPS {
        assert_eq!(
            Keys::new(map).key(Mode::Confirm, &y),
            Key::Act(Action::Confirm)
        );
        for mode in [Mode::Keys, Mode::Field] {
            assert_eq!(
                Keys::new(map).key(mode, &y),
                Key::Nothing,
                "{map:?} {mode:?}"
            );
            assert!(table(map, mode).all(|b| b.action != Action::Confirm));
        }
    }
}

fn refused(c: &Chord) -> bool {
    // Ctrl-\ arrives as Ctrl-4 from many terminals
    c.1.contains(M::CONTROL)
        && matches!(
            c.0,
            K::Char('b' | 'a' | 's' | 'q' | '\\' | '4' | 'B' | 'A' | 'S' | 'Q')
        )
}

/// No binding uses `Ctrl-B`, `Ctrl-A`, `Ctrl-S`, `Ctrl-Q` or `Ctrl-\`, and no sequence starts with a modifier (a prefix key
/// in the manner of tmux); `gg` is the one sequence, `vim`'s. The control: the check sees a planted `Ctrl-S`.
#[test]
fn never_bound() {
    assert!(refused(&Chord(K::Char('s'), M::CONTROL)) && !refused(&Chord(K::Char('s'), M::NONE)));
    for (name, t) in TABLES {
        for b in t {
            assert!(
                !b.keys.iter().any(refused),
                "{name}: {} binds a refused key",
                b.label
            );
            if b.keys.len() > 1 {
                assert_eq!((name, b.label), ("vim", "gg"), "a sequence");
                assert!(
                    b.keys.iter().all(|c| c.1 == M::NONE),
                    "{name}: {} is a prefix chord",
                    b.label
                );
            }
        }
    }
    // and nothing resolves a refused key to an action, under any map and mode
    for map in MAPS {
        for mode in MODES {
            for c in ['b', 'a', 's', 'q', '\\', '4'] {
                let k = KeyEvent::new(K::Char(c), M::CONTROL);
                assert!(
                    !matches!(Keys::new(map).key(mode, &k), Key::Act(_)),
                    "{map:?} {mode:?} Ctrl-{c}"
                );
            }
        }
    }
}

fn needs_alt_or_fn(c: &Chord) -> bool {
    c.1.contains(M::ALT) || matches!(c.0, K::F(_))
}

/// Every action of every map and mode has a binding without `Alt` and without a function key. The control: an action bound
/// only to `F1` is caught.
#[test]
fn no_action_only_alt_or_function() {
    let ok = |bs: &[&Binding], a: Action| {
        bs.iter()
            .any(|b| b.action == a && !b.keys.iter().any(needs_alt_or_fn))
    };
    let planted = Binding {
        keys: &[Chord(K::F(1), M::NONE)],
        label: "F1",
        action: Action::Help,
    };
    assert!(!ok(&[&planted], Action::Help));
    for map in MAPS {
        for mode in MODES {
            let bs: Vec<&Binding> = table(map, mode).collect();
            for b in &bs {
                assert!(
                    ok(&bs, b.action),
                    "{map:?} {mode:?}: {:?} only by Alt or a function key",
                    b.action
                );
            }
        }
    }
}

/// `vim`'s `gg` and `G`; a `g` followed by another key gives that key; `basic` takes neither; `Shift` carried by the
/// character; a release does nothing.
#[test]
fn vim_sequences() {
    let ev = |c: char| KeyEvent::new(K::Char(c), M::NONE);
    let mut v = Keys::new(Keymap::Vim);
    assert_eq!(v.key(Mode::Keys, &ev('g')), Key::Wait);
    assert_eq!(v.key(Mode::Keys, &ev('g')), Key::Act(Action::First));
    assert_eq!(v.key(Mode::Keys, &ev('g')), Key::Wait);
    assert_eq!(v.key(Mode::Keys, &ev('j')), Key::Act(Action::Down));
    assert_eq!(
        v.key(Mode::Keys, &KeyEvent::new(K::Char('G'), M::SHIFT)),
        Key::Act(Action::Last)
    );
    let mut b = Keys::new(Keymap::Basic);
    for c in ['g', 'g', 'G', 'h', 'l', 'k'] {
        assert_eq!(b.key(Mode::Keys, &ev(c)), Key::Nothing, "{c}");
    }
    assert_eq!(
        b.key(Mode::Keys, &KeyEvent::new(K::Char('L'), M::SHIFT)),
        Key::Act(Action::LockAll)
    );
    assert_eq!(
        b.key(Mode::Keys, &KeyEvent::new(K::BackTab, M::SHIFT)),
        Key::Act(Action::PrevScreen)
    );
    let release = KeyEvent::new_with_kind(K::Char('q'), M::NONE, KeyEventKind::Release);
    assert_eq!(b.key(Mode::Keys, &release), Key::Nothing);
    assert_eq!(b.key(Mode::Keys, &ev('q')), Key::Act(Action::Quit));
}
