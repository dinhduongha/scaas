// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The render harness (plan T2; spec §12, §14; CLI-TUI-0007, CLI-TUI-0018): the shell and the seed list headless on ratatui's
//! `TestBackend` against golden frames at 80 x 24 and 120 x 40, colour, monochrome and ASCII; the too-small message; meaning
//! never by colour alone; the footer equal to the keys that act, both ways; goldens blessed only on request.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;
use ratatui::Terminal;
use scaas_sdk::vault::SeedInfo;
use scaas_tui::app::{App, Cmd, Exit, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::input::{table, Chord, Mode, BASIC, CONFIRM, FIELD, VIM};
use scaas_tui::ui::layout::TOO_SMALL;
use scaas_tui::ui::text::inert_label;
use scaas_tui::ui::{utf8_locale, Look};
use scaas_tui::vm::seeds::{Flow, Mark, SeedRow};
use std::time::Instant;

fn info(id: &str, label: &str, unlocked: bool, backup: &str, warnings: &[&str]) -> SeedInfo {
    SeedInfo {
        id: id.into(),
        label: label.into(),
        words: 24,
        origin: "generated".into(),
        class: "pq-rooted".into(),
        warnings: warnings.iter().map(|w| w.to_string()).collect(),
        backup: backup.into(),
        unlocked,
        verified: unlocked,
    }
}

/// The fixed rows: every mark, a label that wraps at 80 columns, a label with a bidi override and non-ASCII letters.
fn rows() -> Vec<SeedInfo> {
    vec![
        info("s1", "daily", true, "verified", &[]),
        info("s2", "savings 2026", false, "pending", &[]),
        info("s3", "imported twelve", false, "verified", &["short_seed"]),
        info(
            "s4",
            "a label long enough to wrap at eighty columns: sixty-four bytes",
            false,
            "verified",
            &[],
        ),
        info("s5", "Ünïcödé pay\u{202E}fdp", true, "pending", &[]),
        info("s6", "an old key", false, "verified", &["imported_key"]),
    ]
}

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn press(app: &mut App, c: KeyCode) -> Vec<Cmd> {
    app.input(&[key(c)], Instant::now())
}

fn app(look: Look, map: Keymap, seeds: Option<Vec<SeedInfo>>) -> App {
    let mut a = App::new(vec![], look, map);
    if let Some(s) = seeds {
        assert_eq!(a.msg(Msg::Seeds(Ok(s))), vec![]);
    }
    a
}

/// One frame drawn and completed (as the event loop does); its buffer.
fn draw(app: &mut App, w: u16, h: u16) -> Buffer {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut d = None;
    t.draw(|f| d = Some(app.render(f))).unwrap();
    app.frame_done(d.unwrap(), Instant::now());
    t.backend().buffer().clone()
}

fn text(app: &mut App, w: u16, h: u16) -> String {
    golden::frame(&draw(app, w, h))
}

const COLOUR: Look = Look {
    colour: true,
    ascii: false,
};
const MONO: Look = Look {
    colour: false,
    ascii: false,
};

fn suffix(look: Look) -> &'static str {
    match (look.colour, look.ascii) {
        (true, false) => "",
        (false, false) => "-mono",
        (true, true) => "-ascii",
        (false, true) => "-mono-ascii",
    }
}

#[test]
fn golden_frames() {
    let mut errs = vec![];
    let mut check = |name: String, actual: String| {
        if let Err(e) = golden::check(&name, &actual) {
            errs.push(e);
        }
    };
    for (w, h) in [(80, 24), (120, 40)] {
        let mut reading = app(COLOUR, Keymap::Basic, None);
        check(format!("seeds-reading-{w}x{h}"), text(&mut reading, w, h));
        let mut empty = app(COLOUR, Keymap::Basic, Some(vec![]));
        check(format!("seeds-empty-{w}x{h}"), text(&mut empty, w, h));
        for look in [
            COLOUR,
            MONO,
            Look {
                colour: true,
                ascii: true,
            },
            Look {
                colour: false,
                ascii: true,
            },
        ] {
            let mut a = app(look, Keymap::Basic, Some(rows()));
            press(&mut a, KeyCode::Down);
            check(
                format!("seeds-rows-{w}x{h}{}", suffix(look)),
                text(&mut a, w, h),
            );
        }
        let mut help = app(COLOUR, Keymap::Basic, Some(rows()));
        press(&mut help, KeyCode::Char('?'));
        check(format!("help-seeds-{w}x{h}"), text(&mut help, w, h));
        let mut tab = app(COLOUR, Keymap::Basic, Some(rows()));
        press(&mut tab, KeyCode::Tab);
        check(format!("accounts-empty-{w}x{h}"), text(&mut tab, w, h));
    }
    let mut failed = app(COLOUR, Keymap::Basic, None);
    failed.msg(Msg::Seeds(Err("StoreUnavailable")));
    check("seeds-failed-80x24".into(), text(&mut failed, 80, 24));
    // the list scrolls to keep the selection on screen: the last row at 80 x 24
    let mut many = app(
        COLOUR,
        Keymap::Basic,
        Some(
            (0..30)
                .map(|i| {
                    info(
                        &format!("m{i:02}"),
                        &format!("seed {i:02}"),
                        false,
                        "verified",
                        &[],
                    )
                })
                .collect(),
        ),
    );
    press(&mut many, KeyCode::End);
    check("seeds-scrolled-80x24".into(), text(&mut many, 80, 24));
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

/// The states the footer tests walk: (name, app), under a map.
fn states(map: Keymap) -> Vec<(&'static str, App)> {
    let mut rows3 = app(COLOUR, map, Some(rows()));
    press(&mut rows3, KeyCode::Down);
    press(&mut rows3, KeyCode::Down);
    let mut out = vec![
        ("seeds-rows", rows3),
        ("seeds-empty", app(COLOUR, map, Some(vec![]))),
        (
            "seeds-one",
            app(
                COLOUR,
                map,
                Some(vec![info("s1", "only", true, "verified", &[])]),
            ),
        ),
    ];
    for (i, name) in ["accounts", "activity", "endpoints", "settings"]
        .into_iter()
        .enumerate()
    {
        let mut a = app(COLOUR, map, Some(rows()));
        for _ in 0..=i {
            press(&mut a, KeyCode::Tab);
        }
        out.push((name, a));
    }
    let mut help = app(COLOUR, map, Some(rows()));
    press(&mut help, KeyCode::Char('?'));
    out.push(("help", help));
    out
}

/// The footer's lines: those below the main block's bottom border.
fn footer_lines(frame: &str) -> Vec<String> {
    let lines: Vec<&str> = frame.split("\n-- styles").next().unwrap().lines().collect();
    let last = lines
        .iter()
        .rposition(|l| l.starts_with('└') || l.starts_with('+'))
        .unwrap();
    lines[last + 1..].iter().map(|l| l.to_string()).collect()
}

/// The key labels a footer lists: each entry's first word, split at `/` (the first entry is the mode); the key `/` itself
/// (plan T6: search on the seed list) is one label.
fn footer_keys(frame: &str) -> Vec<String> {
    let all = footer_lines(frame).join("  ");
    let mut entries = all.split("  ").filter(|e| !e.trim().is_empty());
    let mode = entries.next().unwrap();
    assert!(
        mode.starts_with('['),
        "the footer starts with the mode: {mode}"
    );
    entries
        .flat_map(|e| {
            let k = e.split_whitespace().next().unwrap();
            if k == "/" {
                return vec![k.to_string()];
            }
            k.split('/').map(str::to_string).collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn footer_goldens() {
    let mut errs = vec![];
    for map in [Keymap::Basic, Keymap::Vim] {
        let m = if map == Keymap::Basic { "basic" } else { "vim" };
        for (name, mut a) in states(map) {
            let f = footer_lines(&text(&mut a, 80, 24)).join("\n") + "\n";
            if let Err(e) = golden::check(&format!("footer-{name}-{m}-80x24"), &f) {
                errs.push(e);
            }
        }
    }
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

fn event(c: &Chord) -> Event {
    Event::Key(KeyEvent::new(c.0, c.1))
}

/// Every key the screen acts on is in its footer, and every key in its footer acts: a key acts when it changes the frame or
/// gives a command. Keys outside the map's table never act.
#[test]
fn footer_lists_the_keys() {
    let mut universe: Vec<Vec<Chord>> = [BASIC, VIM, FIELD, CONFIRM]
        .iter()
        .flat_map(|t| t.iter().map(|b| b.keys.to_vec()))
        .collect();
    for c in (' '..='~').chain(['é']) {
        universe.push(vec![Chord(KeyCode::Char(c), KeyModifiers::NONE)]);
        universe.push(vec![Chord(KeyCode::Char(c), KeyModifiers::ALT)]);
    }
    for c in 'a'..='z' {
        universe.push(vec![Chord(KeyCode::Char(c), KeyModifiers::CONTROL)]);
    }
    for n in 1..=12 {
        universe.push(vec![Chord(KeyCode::F(n), KeyModifiers::NONE)]);
    }
    for map in [Keymap::Basic, Keymap::Vim] {
        let bound: Vec<_> = table(map, Mode::Keys).collect();
        for (name, base) in states(map) {
            let mut base = base;
            let before = text(&mut base, 80, 24);
            let listed = footer_keys(&before);
            for seq in &universe {
                let mut a = base.clone();
                let mut cmds = vec![];
                for c in seq {
                    cmds.extend(a.input(&[event(c)], Instant::now()));
                }
                let acted = !cmds.is_empty() || text(&mut a, 80, 24) != before;
                match bound.iter().find(|b| b.keys == seq.as_slice()) {
                    Some(b) => assert_eq!(
                        acted,
                        listed.iter().any(|l| l == b.label),
                        "{map:?} {name}: key {} acts {acted}, footer {listed:?}",
                        b.label
                    ),
                    None => assert!(!acted, "{map:?} {name}: {seq:?} acts but is not bound"),
                }
            }
        }
    }
}

/// Every state is drawn with its word, in colour and monochrome; colour is only an extra on that word; monochrome draws no
/// colour at all.
#[test]
fn no_colour_only_meaning() {
    for m in Mark::ALL {
        for look in [COLOUR, MONO] {
            let mut a = App::new(vec![], look, Keymap::Basic);
            a.seeds.rows = vec![SeedRow {
                id: "s".into(),
                label: inert_label("x"),
                marks: vec![m],
            }];
            a.seeds.flow = Flow::Ready;
            let buf = draw(&mut a, 80, 24);
            let t = golden::frame(&buf);
            let (y, line) = t
                .lines()
                .enumerate()
                .find(|(_, l)| l.contains(m.word()))
                .unwrap_or_else(|| {
                    panic!(
                        "{look:?}: {:?} drawn without its word {:?}\n{t}",
                        m,
                        m.word()
                    )
                });
            let x = line[..line.find(m.word()).unwrap()].chars().count() as u16;
            let fg = buf[(x, y as u16)].fg;
            if look.colour {
                assert_ne!(fg, Color::Reset, "{m:?}: colour on");
            } else {
                assert_eq!(fg, Color::Reset, "{m:?}");
                assert!(t.ends_with("-- styles\n"), "monochrome draws a style:\n{t}");
            }
        }
    }
}

/// Below 80 x 24 only the message, and only `q` acts; 80 x 24 as the control.
#[test]
fn too_small() {
    for (w, h) in [(79, 24), (80, 23)] {
        for help in [false, true] {
            let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
            a.help = help;
            let t = text(&mut a, w, h);
            let body = t.split("\n-- styles").next().unwrap();
            let words: Vec<&str> = body.split_whitespace().collect();
            assert_eq!(words.join(" "), TOO_SMALL, "{w}x{h}: {body}");
            let before = a.clone();
            for c in [
                KeyCode::Char('?'),
                KeyCode::Tab,
                KeyCode::Down,
                KeyCode::Esc,
                KeyCode::Char('L'),
            ] {
                assert_eq!(press(&mut a, c), vec![]);
            }
            assert_eq!(
                (a.help, a.screen, &a.seeds),
                (before.help, before.screen, &before.seeds)
            );
            assert_eq!(
                press(&mut a, KeyCode::Char('q')),
                vec![Cmd::Exit(Exit::Quit)]
            );
        }
    }
    let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
    let t = text(&mut a, 80, 24);
    assert!(t.contains("[Seeds]") && !t.contains(TOO_SMALL));
    press(&mut a, KeyCode::Char('?'));
    assert!(a.help);
}

/// Without `SCAAS_TUI_BLESS=1` a differing or missing golden fails and nothing is written; with it, the golden is written.
#[test]
fn bless_is_explicit() {
    let d = tempfile::tempdir().unwrap();
    let g = d.path().join("g.txt");
    std::fs::write(&g, "old\n").unwrap();
    assert_eq!(
        golden::check_in(d.path(), "g", "old\n", None),
        Ok(()),
        "the control: equal passes"
    );
    for bless in [
        None,
        Some(""),
        Some("0"),
        Some("true"),
        Some("yes"),
        Some("1 "),
    ] {
        assert!(
            golden::check_in(d.path(), "g", "new\n", bless).is_err(),
            "{bless:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&g).unwrap(),
            "old\n",
            "{bless:?} rewrote it"
        );
        assert!(golden::check_in(d.path(), "none", "x\n", bless).is_err());
        assert!(!d.path().join("none.txt").exists());
    }
    assert_eq!(golden::check_in(d.path(), "g", "new\n", Some("1")), Ok(()));
    assert_eq!(std::fs::read_to_string(&g).unwrap(), "new\n");
}

/// The selection follows the row's id across a re-read; the SDK's seed events ask for a re-read, other events do not.
#[test]
fn seed_selection_by_id() {
    let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
    press(&mut a, KeyCode::Down);
    press(&mut a, KeyCode::Down);
    assert_eq!(a.seeds.selected.as_deref(), Some("s3"));
    let mut moved = rows();
    moved.reverse();
    moved.retain(|s| s.id != "s1");
    a.msg(Msg::Seeds(Ok(moved)));
    assert_eq!(a.seeds.selected.as_deref(), Some("s3"));
    a.msg(Msg::Seeds(Ok(vec![
        info("s9", "new", false, "verified", &[]),
        info("s8", "n", false, "verified", &[]),
    ])));
    assert_eq!(a.seeds.selected.as_deref(), Some("s9"));
    use scaas_sdk::Event as E;
    for e in [
        E::SeedLocked { seed: "s9".into() },
        E::KeystoreChanged { rev: 2 },
        E::Lagged { missed: 3 },
    ] {
        assert_eq!(a.event(&e), vec![Cmd::VaultSeeds], "{e:?}");
    }
    // plan T5 (second half): `StateChanged` re-reads the activity list (it asks for the seed list too); a balance change of
    // no open view asks for nothing
    let moved = E::BalanceChanged {
        account: "0x01".into(),
        chain: "c".into(),
        token: "0x02".into(),
    };
    assert_eq!(a.event(&moved), vec![]);
    assert_eq!(a.screen, scaas_tui::vm::Screen::Seeds);
    assert_eq!(
        a.msg(Msg::Seeds(Err("Internal"))),
        vec![Cmd::Exit(Exit::Internal)]
    );
}

/// `NO_COLOR` (any value) and `colour = false` turn colour off; a non-UTF-8 or unset locale draws ASCII.
#[test]
fn look_from_locale() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    };
    assert!(utf8_locale(env(&[("LANG", "en_US.UTF-8")])));
    assert!(utf8_locale(env(&[("LC_ALL", "C.utf8"), ("LANG", "C")])));
    assert!(!utf8_locale(env(&[
        ("LC_ALL", "C"),
        ("LANG", "en_US.UTF-8")
    ])));
    assert!(!utf8_locale(env(&[("LANG", "C")])));
    assert!(!utf8_locale(env(&[])));
    assert!(utf8_locale(env(&[("LC_ALL", ""), ("LANG", "vi_VN.UTF-8")])));
}

/// The Runner over a real `Sdk` (no chain profiles, a memory store): `vault seeds` comes back as a message.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn runner_reads_seeds() {
    let sdk = scaas_sdk::Sdk::open(scaas_sdk::SdkConfig {
        chain_profiles: vec![],
        store: scaas_sdk::vault::MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: scaas_sdk::RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: scaas_sdk::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let r = scaas_tui::runner::Runner::new(sdk, tx);
    let mut a = App::new(vec![], COLOUR, Keymap::Basic);
    for c in a.start() {
        r.run(c);
    }
    let m = rx.recv().await.unwrap();
    assert_eq!(m, Msg::Seeds(Ok(vec![])));
    a.msg(m);
    assert_eq!(a.seeds.flow, Flow::Ready);
}

/// The command palette (CLI-TUI-0018): `Ctrl-P`, and `:` under vim, list exactly the current screen's actions (itself aside) by
/// their CLI-style names; it is a text field (printable keys are its query, `q` quits nothing); Enter runs the chosen one,
/// Esc closes it. The control: a name not of the screen is not listed.
#[test]
fn palette_runs_screen_actions() {
    use scaas_tui::input::{Action, Mode};
    let ctrl_p = Event::Key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL));
    for (map, open) in [
        (Keymap::Basic, ctrl_p.clone()),
        (Keymap::Vim, ctrl_p.clone()),
        (Keymap::Vim, key(KeyCode::Char(':'))),
    ] {
        for (name, base) in states(map).into_iter().filter(|(n, _)| *n != "help") {
            let mut a = base;
            let listed = a.actions(false);
            assert!(listed.contains(&Action::Palette), "{name}: no palette");
            assert_eq!(a.input(std::slice::from_ref(&open), Instant::now()), vec![]);
            assert!(a.palette.is_some() && a.mode() == Mode::Field, "{name}");
            let want: Vec<Action> = listed
                .into_iter()
                .filter(|x| *x != Action::Palette)
                .collect();
            assert_eq!(a.palette_entries(), want, "{map:?} {name}");
            let t = text(&mut a, 80, 24);
            for x in want.iter().take(12) {
                assert!(t.contains(x.name()), "{name}: {} not drawn\n{t}", x.name());
            }
            if name == "seeds-rows" {
                assert!(!t.contains("wallet prepare-transfer"), "{t}");
            }
            press(&mut a, KeyCode::Esc);
            assert!(a.palette.is_none());
        }
    }
    // a text field: `q` and `L` are typed, never run; Enter runs the one entry the query keeps
    let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
    a.input(std::slice::from_ref(&ctrl_p), Instant::now());
    for c in "lock-all".chars() {
        assert_eq!(press(&mut a, KeyCode::Char(c)), vec![]);
    }
    assert_eq!(a.palette_entries(), vec![Action::LockAll]);
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("> lock-all") && t.contains("vault lock-all"),
        "{t}"
    );
    assert_eq!(
        press(&mut a, KeyCode::Enter),
        vec![Cmd::Overwrite, Cmd::VaultLockAll]
    );
    assert!(a.palette.is_none());
    // Tab chooses the next entry; Enter runs it
    let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
    a.input(std::slice::from_ref(&ctrl_p), Instant::now());
    for c in "vault".chars() {
        press(&mut a, KeyCode::Char(c));
    }
    let e = a.palette_entries();
    assert!(
        e.len() >= 3 && e.iter().all(|x| x.name().starts_with("vault")),
        "{e:?}"
    );
    press(&mut a, KeyCode::Tab);
    let chosen = e[1];
    let mut b = a.clone();
    b.palette = None;
    let direct = b.input(
        &[key(match chosen {
            Action::Lock => KeyCode::Char('x'),
            Action::Generate => KeyCode::Char('n'),
            Action::Import => KeyCode::Char('i'),
            Action::Hidden => KeyCode::Char('H'),
            Action::Remove => KeyCode::Char('d'),
            Action::LockAll => KeyCode::Char('L'),
            x => panic!("{x:?}"),
        })],
        Instant::now(),
    );
    assert_eq!(press(&mut a, KeyCode::Enter), direct, "{chosen:?}");
    assert_eq!(format!("{:?}", a.dialog), format!("{:?}", b.dialog));
    assert!(a.dialog.is_some(), "{chosen:?} opened nothing");
    // q in the palette is its query
    let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
    a.input(&[ctrl_p], Instant::now());
    assert_eq!(press(&mut a, KeyCode::Char('q')), vec![]);
    assert_eq!(a.palette.as_ref().unwrap().query, "q");
    assert!(a.palette_entries().iter().all(|x| x.name().contains('q')));
    let mut errs = vec![];
    if let Err(e) = golden::check("palette-seeds-80x24", &text(&mut a, 80, 24)) {
        errs.push(e);
    }
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

/// `/` on the seed list, as on the accounts list: the rows whose drawn (inert) label holds the query; Enter keeps the
/// filter, Esc clears it; the selection stays by id.
#[test]
fn seed_search_filters_inert_text() {
    let mut a = app(COLOUR, Keymap::Basic, Some(rows()));
    press(&mut a, KeyCode::Down);
    assert_eq!(a.seeds.selected.as_deref(), Some("s2"));
    assert_eq!(press(&mut a, KeyCode::Char('/')), vec![]);
    assert_eq!(a.mode(), scaas_tui::input::Mode::Field);
    for c in "sav".chars() {
        assert_eq!(press(&mut a, KeyCode::Char(c)), vec![]);
    }
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("search: sav") && t.contains("savings 2026") && !t.contains("daily"),
        "{t}"
    );
    assert_eq!(a.seeds.selected.as_deref(), Some("s2"));
    // the escape is what is drawn, so it is what is found
    press(&mut a, KeyCode::Esc);
    press(&mut a, KeyCode::Char('/'));
    for c in "\\u{202E}".chars() {
        press(&mut a, KeyCode::Char(c));
    }
    let t = text(&mut a, 80, 24);
    assert!(
        t.contains("pay\\u{202E}fdp") && !t.contains("savings"),
        "{t}"
    );
    assert_eq!(a.seeds.selected.as_deref(), Some("s5"));
    let mut errs = vec![];
    if let Err(e) = golden::check("seeds-search-80x24", &t) {
        errs.push(e);
    }
    // Enter keeps the filter; the list's keys act on the shown rows only; Esc clears it, the selection kept
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.mode(), scaas_tui::input::Mode::Keys);
    assert!(text(&mut a, 80, 24).contains("filter (Esc clears)"));
    press(&mut a, KeyCode::Down);
    assert_eq!(a.seeds.selected.as_deref(), Some("s5"));
    press(&mut a, KeyCode::Esc);
    let t = text(&mut a, 80, 24);
    assert!(t.contains("daily") && t.contains("savings"), "{t}");
    assert_eq!(a.seeds.selected.as_deref(), Some("s5"));
    assert!(a.seeds.search.query.is_empty());
    // no row, no search
    let mut e = app(COLOUR, Keymap::Basic, Some(vec![]));
    assert_eq!(press(&mut e, KeyCode::Char('/')), vec![]);
    assert_eq!(e.mode(), scaas_tui::input::Mode::Keys);
    assert!(errs.is_empty(), "{}", errs.join("\n\n"));
}

fn pinned(h: u16, note: usize, top: usize, keep: std::ops::Range<usize>) -> (String, usize) {
    use ratatui::text::Line;
    let lines = |w: &str, n: usize| (0..n).map(|i| Line::from(format!("{w} {i}."))).collect();
    let mut t = Terminal::new(TestBackend::new(40, h)).unwrap();
    let mut len = 0;
    t.draw(|f| {
        let (head, doc) = (vec![Line::from("LABEL")], lines("row", 30));
        len =
            scaas_tui::ui::layout::pinned(f, f.area(), head, lines("note", note), doc, top, keep).1;
    })
    .unwrap();
    let b = t.backend().buffer();
    let s = (0..h)
        .map(|y| (0..40).map(|x| b[(x, y)].symbol()).collect::<String>() + "\n")
        .collect();
    (s, len)
}

/// A note stays above the text that scrolls and takes half the view at most; what is cut of a longer one opens the text,
/// where a page key reaches it, and the selection is on the frame either way.
#[test]
fn a_long_note_leaves_the_text_its_half() {
    let (s, len) = pinned(14, 3, 0, 29..30);
    assert!(s.starts_with("LABEL") && s.contains("note 2."), "{s}");
    assert!(s.contains("row 29."), "{s}");
    assert_eq!(len, 30);
    let (s, len) = pinned(14, 40, 0, 29..30);
    assert!(s.starts_with("LABEL") && s.contains("note 0."), "{s}");
    assert!(s.contains(scaas_tui::ui::layout::CUT), "said as cut: {s}");
    assert!(s.contains("row 29."), "the selection: {s}");
    assert!(s.contains("row 23."), "half the view is the text's\n{s}");
    assert_eq!(len, 70);
    let all: String = (0..10).map(|k| pinned(14, 40, 7 * k, 0..0).0).collect();
    for i in 0..40 {
        assert!(all.contains(&format!("note {i}.")), "note {i}");
    }
}

/// B-6: where the view follows its selection only, the first row's frame opens with the note that was cut, so the page key the
/// cut names reaches it there too. The control: another row's frame ends with that row.
#[test]
fn a_cut_note_opens_over_the_first_row() {
    let (first, _) = pinned(14, 9, 0, 0..1);
    assert!(
        first.contains(scaas_tui::ui::layout::CUT),
        "the control: cut\n{first}"
    );
    assert_eq!(
        first.matches("note 0.").count(),
        2,
        "above and in the text\n{first}"
    );
    let (second, _) = pinned(14, 9, 0, 1..2);
    assert!(second.contains("row 1."), "{second}");
    for i in 0..9 {
        let n = format!("note {i}.");
        assert!(
            first.contains(&n) || second.contains(&n),
            "{n}\n{first}\n{second}"
        );
    }
}

/// A selection longer than the view shows its start; with no selection to follow the view goes anywhere.
#[test]
fn a_tall_row_starts_on_the_frame() {
    use scaas_tui::ui::layout::scroll;
    assert_eq!(scroll(100, 10, 0, 20..60), 20..30);
    assert_eq!(scroll(100, 10, 55, 20..60), 20..30);
    assert_eq!(scroll(100, 10, 50, 0..0), 50..60);
    assert_eq!(scroll(100, 10, 0, 20..25), 15..25, "a short one: its end");
}
