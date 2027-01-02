// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T15 headless (CLI-UPR-0002, CLI-UPR-0010, CLI-UPR-0016, CLI-UPR-0029): the picker, the hidden prompt, the
//! passphrase before the first secret, the lock that ends a user profile's session, and the event loop's calls over the SDK's
//! own store in a temporary directory.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "support/golden.rs"]
mod golden;
#[path = "support/user_profile.rs"]
mod support;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use scaas_sdk::user_profile::{
    ChainSettings, Endpoint, EndpointList, ProfileSettings, UserProfileInfo,
};
use scaas_sdk::Limits;
use scaas_tui::app::{App, Cmd, Exit, Msg};
use scaas_tui::config::Keymap;
use scaas_tui::input::secret::Sec;
use scaas_tui::ui::text::inert_label;
use scaas_tui::ui::Look;
use scaas_tui::user_profile::{made, open, protect, Ctl, Parts, Which};
use scaas_tui::vm::seeds::{Dialog, Form, Kind};
use scaas_tui::vm::user_profile::{Open, Picker, Want, HIDDEN};
use std::time::{Duration, Instant};
use support::{root, sec, PROFILE_PASS};

const LOOK: Look = Look {
    colour: true,
    ascii: false,
};
/// a hidden user profile's name: a canary, in no frame
const NAME: &str = "Zq8Hidden4Name";

fn key(c: KeyCode) -> Event {
    Event::Key(KeyEvent::new(c, KeyModifiers::NONE))
}

fn text(app: &mut App) -> String {
    sized(app, 80, 24)
}

fn sized(app: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    let mut d = None;
    t.draw(|f| d = Some(app.render(f))).unwrap();
    app.frame_done(d.unwrap(), Instant::now());
    let f = golden::frame(t.backend().buffer());
    f.split("\n-- styles").next().unwrap().to_string()
}

fn press(app: &mut App, c: KeyCode) -> Vec<Cmd> {
    app.input(&[key(c)], Instant::now())
}

fn typed(app: &mut App, s: &str) {
    let v: Vec<Event> = s.chars().map(|c| key(KeyCode::Char(c))).collect();
    app.input(&v, Instant::now());
}

fn info(id: &str, name: &str, protected: bool) -> UserProfileInfo {
    UserProfileInfo {
        id: id.into(),
        name: name.into(),
        protected,
        hidden: false,
    }
}

fn picker(want: Want) -> App {
    let mut app = App::new(vec![], LOOK, Keymap::Basic);
    app.alt_confirmed = true;
    app.user_profile.picking = true;
    app.user_profile.want = want;
    app
}

fn listed(app: &mut App, v: Vec<UserProfileInfo>) -> Vec<Cmd> {
    app.msg(Msg::UserProfiles(Ok(Picker::rows_of(v))))
}

fn kind(app: &App) -> Option<Kind> {
    match &app.dialog {
        Some(Dialog::Form(f)) => Some(f.kind),
        _ => None,
    }
}

fn names(v: &[Cmd]) -> Vec<&'static str> {
    v.iter().map(Cmd::name).collect()
}

/// One visible user profile opens by itself, a protected one after its passphrase; more than one waits for the choice; the
/// name on the command line picks, an unknown or a doubled one opens nothing and asks nothing.
#[test]
fn the_start_picks() {
    let two = || vec![info("a", "Work", false), info("b", "Home", true)];
    // before any answer, the picker only: no seed is read
    let mut app = picker(Want::One);
    assert_eq!(names(&app.start()), ["profile list"]);
    let c = listed(&mut app, vec![info("a", "default", false)]);
    assert!(
        matches!(&c[..], [Cmd::ProfileOpen { id, passphrase: None }] if id == "a"),
        "{c:?}"
    );
    let mut app = picker(Want::One);
    assert!(listed(&mut app, vec![info("a", "default", true)]).is_empty());
    assert_eq!(kind(&app), Some(Kind::ProfileOpen));
    // two: the choice; a move typed before the rows are read is not kept for them
    let mut app = picker(Want::One);
    press(&mut app, KeyCode::Down);
    assert!(listed(&mut app, two()).is_empty() && app.dialog.is_none());
    let t = text(&mut app);
    assert!(
        t.contains("> no passphrase  Work") && t.contains("  passphrase     Home"),
        "{t}"
    );
    press(&mut app, KeyCode::Down);
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    assert_eq!(kind(&app), Some(Kind::ProfileOpen));
    typed(&mut app, "pass one");
    let c = press(&mut app, KeyCode::Enter);
    assert!(
        matches!(&c[..], [Cmd::ProfileOpen { id, passphrase: Some(_) }] if id == "b"),
        "{c:?}"
    );
    // by name
    let mut app = picker(Want::Named("home".into()));
    listed(&mut app, two());
    assert_eq!(
        (app.user_profile.sel, kind(&app)),
        (1, Some(Kind::ProfileOpen))
    );
    for (rows, code) in [
        (two(), "ProfileUnknown"),
        (
            vec![info("a", "Gone", true), info("b", "gone", true)],
            "ProfileNameTaken",
        ),
    ] {
        let mut app = picker(Want::Named("Gone".into()));
        assert!(listed(&mut app, rows).is_empty() && app.dialog.is_none());
        assert_eq!(app.user_profile.note, Some(code));
        assert!(text(&mut app).contains(code));
    }
}

/// A hidden user profile: its name is a secret field, sent once, and drawn nowhere: not in the prompt, not once open.
#[test]
fn a_hidden_name_is_never_drawn() {
    let mut app = picker(Want::Hidden);
    listed(&mut app, vec![info("a", "default", false)]);
    assert_eq!(kind(&app), Some(Kind::ProfileHidden));
    // both fields are needed: Enter goes to the second, its Enter sends nothing and goes back to
    // the first
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    empty_of_secrets(&app, 0, "left empty");
    typed(&mut app, NAME);
    let mut seen = text(&mut app);
    press(&mut app, KeyCode::Tab);
    typed(&mut app, PROFILE_PASS);
    seen.push_str(&text(&mut app));
    let c = press(&mut app, KeyCode::Enter);
    let [Cmd::ProfileOpenHidden { name, passphrase }] = &c[..] else {
        panic!("{c:?}")
    };
    assert!(name.0.with(|b| b == NAME.as_bytes()));
    assert!(passphrase.0.with(|b| b == PROFILE_PASS.as_bytes()));
    seen.push_str(&format!("{c:?}"));
    app.msg(Msg::ProfileOpened(Ok(Box::new(Open::hidden()))));
    let open = text(&mut app);
    assert!(open.contains(HIDDEN), "{open}");
    seen.push_str(&open);
    assert!(
        !seen.contains(NAME) && !seen.contains(PROFILE_PASS),
        "{seen}"
    );
    // the control: a visible one is drawn by its name
    let mut app = picker(Want::One);
    let o = Open::new(&info("a", NAME, false));
    app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
    assert!(text(&mut app).contains(NAME));
}

/// A user profile without a passphrase asks one before the first secret, then goes on to what was asked.
#[test]
fn the_first_secret_asks_a_passphrase() {
    for (k, then) in [('n', Kind::Generate), ('i', Kind::Import)] {
        let mut app = picker(Want::One);
        let o = |p| Msg::ProfileOpened(Ok(Box::new(Open::new(&info("a", "default", p)))));
        app.msg(o(false));
        press(&mut app, KeyCode::Char(k));
        assert_eq!(kind(&app), Some(Kind::ProfileProtect));
        typed(&mut app, "one");
        press(&mut app, KeyCode::Tab);
        typed(&mut app, "two");
        assert!(press(&mut app, KeyCode::Enter).is_empty(), "they differ");
        // both cleared: the same one twice
        typed(&mut app, PROFILE_PASS);
        press(&mut app, KeyCode::Tab);
        typed(&mut app, PROFILE_PASS);
        let c = press(&mut app, KeyCode::Enter);
        assert!(
            matches!(&c[..], [Cmd::ProfileProtect { seeds: None, .. }]),
            "{c:?}"
        );
        let done = Open::new(&info("a", "default", true));
        app.msg(Msg::ProfileProtected(Ok(Box::new(done))));
        assert_eq!(kind(&app), Some(then));
        // a protected one goes there at once
        let mut app = picker(Want::One);
        app.msg(o(true));
        press(&mut app, KeyCode::Char(k));
        assert_eq!(kind(&app), Some(then));
    }
}

/// A migrated "default" opens on its passphrase form: the seeds it holds are shown, their count confirmed; Esc locks it.
#[test]
fn a_migrated_one_is_sealed_first() {
    let mut o = Open::new(&info("a", "default", false));
    o.migrated = Some((2, vec![inert_label("first"), inert_label("second")]));
    o.sealed_first = true;
    let mut app = picker(Want::One);
    let c = app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
    assert!(!names(&c).contains(&"vault seeds"), "{c:?}");
    assert_eq!(kind(&app), Some(Kind::ProfileProtect));
    let t = text(&mut app);
    for w in ["2 seed(s)", "first", "second"] {
        assert!(t.contains(w), "{w}: {t}");
    }
    let mut esc = app.clone();
    let c = press(&mut esc, KeyCode::Esc);
    assert!(names(&c).contains(&"profile lock"), "{c:?}");
    // the passphrase typed is not the confirm: the count of the seeds is
    let sent = |count: &str| {
        let mut app = app.clone();
        typed(&mut app, count);
        for _ in 0..2 {
            press(&mut app, KeyCode::Tab);
            typed(&mut app, PROFILE_PASS);
        }
        press(&mut app, KeyCode::Enter)
    };
    assert!(sent("").is_empty() && sent("3").is_empty());
    let c = sent("2");
    assert!(matches!(
        &c[..],
        [Cmd::ProfileProtect { seeds: Some(2), .. }]
    ));
}

/// The action locks the user profile from any screen, after the signed rows are sent, as a quit; not offered with none open.
#[test]
fn the_lock_waits_as_a_quit() {
    let mut app = picker(Want::One);
    listed(&mut app, vec![info("a", "A", true), info("b", "B", true)]);
    assert!(press(&mut app, KeyCode::Char('U')).is_empty());
    let o = Open::new(&info("a", "A", true));
    app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
    // the start's own resend is a write in flight: the lock waits for its answer too
    app.msg(Msg::Resumed(Ok(0)));
    let mut idle = app.clone();
    let c = press(&mut idle, KeyCode::Char('U'));
    assert!(matches!(&c[..], [Cmd::Exit(Exit::Switch)]), "{c:?}");
    app.activity
        .add("0xop".into(), "c".into(), "mtxPay".into(), None, None);
    let c = press(&mut app, KeyCode::Char('U'));
    assert!(!names(&c).contains(&"profile lock"), "{c:?}");
    assert!(app.quitting.is_some());
    assert!(text(&mut app).contains("Locking the user profile"));
}

fn parts() -> Parts {
    Parts {
        chain_profiles: vec![],
        limits: Limits::default(),
        handle: tokio::runtime::Handle::current(),
    }
}

fn pass(s: &str) -> Option<Sec> {
    Some(Sec(sec(s)))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(8 << 20)
        .enable_all()
        .build()
        .unwrap()
}

/// Over the SDK's store: the first run's "default" opens with no passphrase, is protected, then opens under it alone, once at
/// a time; its settings set the App's; a hidden one opens by its name and passphrase and is not listed.
#[test]
fn opened_over_the_store() {
    let d = tempfile::tempdir().unwrap();
    rt().block_on(async {
        let all = root(d.path()).await;
        let id = all.list().await.unwrap().remove(0).id;
        let w = |p: Option<Sec>| Which::Visible {
            id: id.clone(),
            passphrase: p,
        };
        let code = |r: Result<scaas_tui::user_profile::Opened, &'static str>| r.err();
        let o = open(all.clone(), parts(), w(None)).await.ok().unwrap();
        assert!(!o.open.protected && !o.open.sealed_first && o.sdk.is_some());
        // settings stored in the clear are not sealed with the passphrase, and the user is told
        let s = ProfileSettings {
            idle_lock_s: Some(60),
            ..ProfileSettings::default()
        };
        o.user_profile.set_settings(s, None).await.unwrap();
        let p = protect(
            o.user_profile,
            parts(),
            o.open,
            Sec(sec(PROFILE_PASS)),
            None,
        )
        .await
        .ok()
        .unwrap();
        assert!(p.open.protected && p.dropped && p.settings.idle_lock_s.is_none());
        let again = open(all.clone(), parts(), w(pass(PROFILE_PASS))).await;
        assert_eq!(code(again), Some("ProfileInUse"));
        let s = ProfileSettings {
            idle_lock_s: Some(60),
            clipboard: true,
            ..ProfileSettings::default()
        };
        let typed = Some(sec(PROFILE_PASS));
        p.user_profile.set_settings(s, typed).await.unwrap();
        drop(p.sdk);
        p.user_profile.lock().await;
        let wrong = open(all.clone(), parts(), w(pass("another passphrase 77"))).await;
        assert_eq!(code(wrong), Some("ProfileOpen"));
        let o = open(all.clone(), parts(), w(pass(PROFILE_PASS))).await;
        let o = o.ok().unwrap();
        let mut app = App::new(vec![], LOOK, Keymap::Basic);
        app.idle = scaas_tui::idle::Idle::new(300);
        scaas_tui::user_profile::apply(&mut app, &o, o.sdk.as_ref().unwrap(), &[], &[]);
        assert_eq!((app.idle.secs, app.settings.clipboard), (60, true));
        // CLI-UPR-0026: `tui.toml` only strengthens a protected one. (`tui.toml`, protected, the profile's lock and clipboard)
        // to the lock and the clipboard in force
        let mut o = o;
        let sdk = o.sdk.take().unwrap();
        let mut set = |toml: &str, protected: bool, idle: Option<u64>, clipboard: bool| {
            let tui = scaas_tui::config::parse_tui(toml).unwrap();
            let mut app = App::new(vec![], LOOK, Keymap::Basic);
            app.settings = scaas_tui::vm::settings::Settings::of(&tui, LOOK, sdk.limits());
            app.idle = scaas_tui::idle::Idle::new(app.settings.idle_secs);
            o.open.protected = protected;
            o.settings.idle_lock_s = idle;
            o.settings.clipboard = clipboard;
            scaas_tui::user_profile::apply(&mut app, &o, &sdk, &[], &[]);
            assert_eq!(app.idle.secs, app.settings.idle_secs, "{toml}");
            (app.idle.secs, app.settings.clipboard)
        };
        // the clipboard: on in the plain file and the sealed settings silent, off; control: on in the sealed settings
        assert_eq!(set("clipboard = true", true, None, false), (300, false));
        assert_eq!(set("clipboard = true", true, None, true), (300, true));
        assert_eq!(set("", true, None, true), (300, true));
        // the idle lock: the plain file shortens, never lengthens
        assert_eq!(set("idle_secs = 60", true, Some(120), false).0, 60);
        assert_eq!(set("idle_secs = 900", true, Some(120), false).0, 120);
        assert_eq!(set("idle_secs = 900", true, None, false).0, 300);
        // "off" is not a value of `tui.toml`: the default stands, and the user profile's lock is taken under it
        assert!(scaas_tui::config::parse_tui("idle_secs = 0").is_err());
        assert_eq!(set("", true, Some(120), false).0, 120);
        // the default, not named there, shortens no sealed lock; a named one does
        assert_eq!(set("", true, Some(600), false).0, 600);
        assert_eq!(set("idle_secs = 300", true, Some(600), false).0, 300);
        // an unprotected one: `tui.toml` holds, the other plain file's word is not taken
        assert_eq!(set("clipboard = true", false, Some(60), false), (300, true));
        assert_eq!(set("idle_secs = 900", false, Some(60), true), (900, false));
        // the chain profile a session starts on is an unprotected one's too, only one this build holds
        for (named, taken) in [("local", Some("local")), ("elsewhere", None)] {
            let mut app = App::new(vec![], LOOK, Keymap::Basic);
            app.accounts.chains = vec![scaas_tui::vm::accounts::Chain {
                key: "local".into(),
                index: false,
            }];
            o.open.protected = false;
            o.settings.default_chain = Some(named.into());
            scaas_tui::user_profile::apply(&mut app, &o, &sdk, &[], &[]);
            assert_eq!(app.accounts.chain.as_deref(), taken);
        }
        drop(sdk);
        o.user_profile.clone().lock().await;
        // hidden
        let h = all
            .create_hidden(sec(NAME), sec(PROFILE_PASS), support::kdf())
            .await
            .unwrap();
        h.lock().await;
        assert_eq!(all.list().await.unwrap().len(), 1);
        let hidden = |n: &str| Which::Hidden {
            name: Sec(sec(n)),
            passphrase: Sec(sec(PROFILE_PASS)),
        };
        assert_eq!(
            code(open(all.clone(), parts(), hidden("another")).await),
            Some("ProfileOpen")
        );
        let o = open(all.clone(), parts(), hidden(NAME)).await.ok().unwrap();
        assert_eq!(o.open.shown(false), HIDDEN);
        o.user_profile.lock().await;
    });
}

/// The chat's store is the user profile's: an answer to a session is there after a lock and a new open (a restart); the lock
/// closes the Matrix client, and the directory and the store of a locked one open nothing. An unprotected one has no chat.
#[cfg(all(feature = "pqchat", feature = "test-hooks"))]
#[test]
fn the_chat_lives_in_the_user_profile() {
    use scaas_tui::topics::conf;
    use scaas_tui::user_profile::chat_of;
    const UA: &str = "0x01310000000000000000000000000000000000000000000000000000000000aa";
    let d = tempfile::tempdir().unwrap();
    let s = pqchat_core::reads::SessionRef {
        chain: "c".into(),
        home: format!("0x{}", "11".repeat(20)),
        session_id: format!("0x{}", "22".repeat(32)),
    };
    rt().block_on(async {
        {
            let all = root(d.path()).await;
            let id = all.list().await.unwrap().remove(0).id;
            let p = all.open(id, None).await.unwrap();
            let sdk = p.sdk(support::sdk_config(vec![])).await.unwrap();
            assert!(chat_of(&p, &sdk, conf(&[])).is_none(), "unprotected");
            drop(sdk);
            p.lock().await;
        }
        let (p, sdk) = support::default_open(d.path(), vec![]).await;
        let (topics, matrix) = chat_of(&p, &sdk, conf(&[])).unwrap();
        topics
            .pq
            .accept(&s, pqchat_core::stores::ChainSpend::No)
            .await
            .unwrap();
        matrix
            .seed_session_for_test(UA, "http://127.0.0.1:9/", "@a:localhost", "DEVA", "tok")
            .await
            .unwrap();
        matrix
            .open(UA, None, Some(&topics.pq), |_| {})
            .await
            .unwrap();
        assert!(matrix.is_open());
        drop(sdk);
        p.lock().await;
        assert!(!matrix.is_open(), "the lock reaches the client");
        let locked = matrix.open(UA, None, Some(&topics.pq), |_| {}).await;
        assert_eq!(locked.err(), Some("ProfileLocked"));
        assert!(topics.pq.consent(&s.session_id).await.is_err());
        drop((topics, matrix));
        let (p, sdk) = support::default_open(d.path(), vec![]).await;
        let (topics, matrix) = chat_of(&p, &sdk, conf(&[])).unwrap();
        assert_eq!(
            topics.pq.consent(&s.session_id).await.unwrap(),
            Some(pqchat_core::consent::Consent::Accepted)
        );
        matrix
            .open(UA, None, Some(&topics.pq), |_| {})
            .await
            .unwrap();
        drop(sdk);
        p.lock().await;
    });
}

/// The Matrix data of the time before the user profile: named once after the first open, kept on `no` and on Esc, and only its
/// directory removed on `yes`; a link in it is removed, what it points at is not; a link in its place is never taken for it.
#[cfg(feature = "pqchat")]
#[test]
fn the_older_matrix_data_is_named_once() {
    use scaas_tui::matrix::{old_store, old_store_answer};
    let made = || {
        let d = tempfile::tempdir().unwrap();
        let old = d.path().join("data/tui-matrix");
        std::fs::create_dir_all(old.join("0xf0")).unwrap();
        std::fs::write(old.join("0xf0/store-key.sealed"), b"x").unwrap();
        std::fs::create_dir(d.path().join("outside")).unwrap();
        std::fs::write(d.path().join("outside/file"), b"x").unwrap();
        std::fs::write(d.path().join("data/beside"), b"x").unwrap();
        std::os::unix::fs::symlink(d.path().join("outside"), old.join("link")).unwrap();
        d
    };
    let d = made();
    let data = d.path().join("data");
    assert_eq!(old_store(&data), Some(false));
    // asked after the open, in words
    let asked = || {
        let mut app = picker(Want::One);
        app.settings.old_matrix = old_store(&data);
        let o = Open::new(&info("a", "A", true));
        app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
        app
    };
    let mut app = asked();
    assert_eq!(kind(&app), Some(Kind::OldMatrix));
    let t = text(&mut app);
    assert!(
        t.contains("tui-matrix") && t.contains("signed in until you sign it out"),
        "{t}"
    );
    // anything but yes or no answers nothing
    typed(&mut app, "y");
    assert!(press(&mut app, KeyCode::Enter).is_empty());
    assert_eq!(kind(&app), Some(Kind::OldMatrix));
    let answer = |w: &str| {
        let mut app = asked();
        typed(&mut app, w);
        let c = press(&mut app, KeyCode::Enter);
        assert_eq!(kind(&app), None);
        c
    };
    assert!(matches!(
        &answer("yes")[..],
        [Cmd::OldMatrix { remove: true }]
    ));
    assert!(matches!(
        &answer("no")[..],
        [Cmd::OldMatrix { remove: false }]
    ));
    let c = press(&mut asked(), KeyCode::Esc);
    assert!(
        matches!(&c[..], [Cmd::OldMatrix { remove: false }]),
        "{c:?}"
    );
    // no: every file kept, and it is not named again; the settings screen keeps the line and the offer
    old_store_answer(&data, false).unwrap();
    assert!(data.join("tui-matrix/0xf0/store-key.sealed").exists());
    assert_eq!(old_store(&data), Some(true));
    let mut app = asked();
    assert_eq!(kind(&app), None);
    app.screen = scaas_tui::vm::Screen::Settings;
    let t = text(&mut app);
    assert!(t.contains("older Matrix data"), "{t}");
    press(&mut app, KeyCode::Enter);
    assert_eq!(kind(&app), Some(Kind::OldMatrix));
    old_store_answer(&data, false).unwrap();
    // yes: that directory and nothing else
    let d = made();
    let data = d.path().join("data");
    old_store_answer(&data, true).unwrap();
    assert!(!data.join("tui-matrix").exists() && old_store(&data).is_none());
    assert!(data.join("beside").exists() && d.path().join("outside/file").exists());
    // a link in its place
    std::os::unix::fs::symlink(d.path().join("outside"), data.join("tui-matrix")).unwrap();
    assert!(old_store(&data).is_none() && old_store_answer(&data, true).is_err());
    assert!(d.path().join("outside/file").exists());
}

/// `Ctrl-Y`, each press past the settle time of the one before (two nearer ones count as one).
fn confirmed(app: &mut App) -> Vec<Cmd> {
    let y = Event::Key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL));
    static PRESSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = PRESSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    app.input(&[y], Instant::now() + Duration::from_secs(9 * n))
}

fn fill(app: &mut App, values: &[&str]) -> Vec<Cmd> {
    let mut c = vec![];
    for (i, v) in values.iter().enumerate() {
        typed(app, v);
        let next = i + 1 < values.len();
        c = press(app, if next { KeyCode::Tab } else { KeyCode::Enter });
    }
    c
}

/// Plan S9a: a create of either kind and an export are reviewed before their call; the hidden name is in no frame and no
/// command's text; what is typed twice must agree; Esc goes back to the form.
#[test]
fn a_create_and_an_export_are_reviewed() {
    const OTHER: &str = "Bq3Another7Word";
    let mut app = picker(Want::Pick);
    listed(&mut app, vec![info("a", "Work", true)]);
    press(&mut app, KeyCode::Char('N'));
    assert_eq!(kind(&app), Some(Kind::ProfileCreate));
    assert!(press(&mut app, KeyCode::Enter).is_empty(), "no name");
    assert_eq!(kind(&app), Some(Kind::ProfileCreate));
    assert!(fill(&mut app, &["Home"]).is_empty());
    assert!(confirmed(&mut app).is_empty(), "before its first frame");
    let t = text(&mut app);
    assert!(
        t.contains("name  Home") && t.contains("no passphrase yet"),
        "{t}"
    );
    let c = confirmed(&mut app);
    assert!(
        matches!(&c[..], [Cmd::ProfileCreate { name }] if name == "Home"),
        "{c:?}"
    );
    assert!(confirmed(&mut app).is_empty(), "once");
    // refused: the form again, its name kept
    app.msg(Msg::ProfileMade(Err("ProfileNameTaken")));
    let t = text(&mut app);
    assert!(t.contains("ProfileNameTaken") && t.contains("Home"), "{t}");
    fill(&mut app, &[""]);
    text(&mut app);
    assert_eq!(confirmed(&mut app).len(), 1);
    let rows = Picker::rows_of(vec![info("a", "Work", true), info("b", "Home", false)]);
    app.msg(Msg::ProfileMade(Ok(rows)));
    let t = text(&mut app);
    assert!(
        app.dialog.is_none() && t.contains("no passphrase  Home"),
        "{t}"
    );
    // a hidden one
    press(&mut app, KeyCode::Char('A'));
    // drawn while the name stands in its field: two that differ are cleared
    typed(&mut app, NAME);
    let mut seen = text(&mut app);
    fill(&mut app, &["", OTHER, PROFILE_PASS, PROFILE_PASS]);
    assert_eq!(
        kind(&app),
        Some(Kind::ProfileCreateHidden),
        "the names differ"
    );
    seen.push_str(&text(&mut app));
    assert!(
        !seen.contains(NAME),
        "a hidden name or a passphrase drawn: {seen}"
    );
    fill(&mut app, &[NAME, NAME, PROFILE_PASS, PROFILE_PASS]);
    seen.push_str(&text(&mut app));
    assert!(seen.contains("not deniable"), "{seen}");
    let c = confirmed(&mut app);
    let [Cmd::ProfileCreateHidden { name, passphrase }] = &c[..] else {
        panic!("{c:?}")
    };
    assert!(name.0.with(|b| b == NAME.as_bytes()));
    assert!(passphrase.0.with(|b| b == PROFILE_PASS.as_bytes()));
    seen.push_str(&format!("{c:?}{app:?}"));
    for (o, drawn) in [
        (Open::hidden(), false),
        (Open::new(&info("a", NAME, true)), true),
    ] {
        let mut app = picker(Want::One);
        app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
        press(&mut app, KeyCode::Char('E'));
        typed(&mut app, NAME);
        // the control: a name that is no secret is drawn as it is typed
        let t = text(&mut app);
        assert_eq!(t.contains(NAME), drawn, "{t}");
        fill(&mut app, &["", PROFILE_PASS, OTHER, OTHER, "out.scaas"]);
        let t = text(&mut app);
        // the file is named whole: where it goes is read before the confirm (S9A-7)
        let here = std::env::current_dir().unwrap().join("out.scaas");
        let here = here.to_str().unwrap().to_string();
        let flat = |t: &str| t.split(['\n', ' ', '│']).collect::<String>();
        assert!(flat(&t).contains(&format!("newfile{}", flat(&here))), "{t}");
        // the control: a visible one is named
        assert_eq!(t.contains(NAME), drawn, "{t}");
        if !drawn {
            seen.push_str(&t);
        }
        let c = confirmed(&mut app);
        let [Cmd::ProfileExport { name, file, .. }] = &c[..] else {
            panic!("{c:?}")
        };
        assert!(name.0.with(|b| b == NAME.as_bytes()) && *file == here);
    }
    assert!(
        !seen.contains(NAME) && !seen.contains(PROFILE_PASS) && !seen.contains(OTHER),
        "a hidden name or a passphrase drawn: {seen}"
    );
    // an unprotected one offers no export
    let mut app = picker(Want::One);
    app.msg(Msg::ProfileOpened(Ok(Box::new(Open::new(&info(
        "a", "A", false,
    ))))));
    press(&mut app, KeyCode::Char('E'));
    assert!(app.dialog.is_none());
}

/// The open form holds no secret and takes keys at field `first`.
fn empty_of_secrets(app: &App, first: usize, path: &str) {
    let Some(Dialog::Form(f)) = &app.dialog else {
        panic!("{path}: no form")
    };
    let held = f.fields.iter().filter(|x| x.secret && !x.is_empty());
    assert_eq!(held.count(), 0, "{path}: a secret field still holds");
    assert_eq!((f.focus, f.busy), (first, false), "{path}");
}

fn holds(s: &Sec, want: &str) -> bool {
    s.0.with(|b| b == want.as_bytes())
}

/// S9A-1: a secret field looks the same full or empty, so a form that takes keys again holds no secret: after a refusal that
/// follows the review, after Esc from it, after two entries that differ, after a field left empty. What is typed next is
/// what the call carries, alone; a plain field stays.
#[test]
fn a_form_that_comes_back_holds_no_secret() {
    const WEAK: &str = "123456";
    for path in ["refused", "esc", "differ", "empty"] {
        let mut app = picker(Want::Pick);
        listed(&mut app, vec![]);
        press(&mut app, KeyCode::Char('A'));
        let second = match path {
            "differ" => "654321",
            "empty" => "",
            _ => WEAK,
        };
        fill(&mut app, &["old name", "old name", WEAK, second]);
        text(&mut app);
        match path {
            "refused" => {
                assert_eq!(confirmed(&mut app).len(), 1);
                app.msg(Msg::ProfileOpened(Err("ProfilePassphraseWeak")));
            }
            "esc" => assert!(press(&mut app, KeyCode::Esc).is_empty()),
            _ => {}
        }
        empty_of_secrets(&app, 0, path);
        fill(&mut app, &[NAME, NAME, PROFILE_PASS, PROFILE_PASS]);
        text(&mut app);
        let c = confirmed(&mut app);
        let [Cmd::ProfileCreateHidden { name, passphrase }] = &c[..] else {
            panic!("{path}: {c:?}")
        };
        assert!(
            holds(name, NAME) && holds(passphrase, PROFILE_PASS),
            "{path}: what was typed before is in the call"
        );
        // an export: its visible name and its file stay, the three passphrases go
        let mut app = picker(Want::One);
        let o = Open::new(&info("a", "Work", true));
        app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
        press(&mut app, KeyCode::Char('E'));
        fill(&mut app, &["Work", "wrong", WEAK, second, "out.scaas"]);
        text(&mut app);
        match path {
            "refused" => {
                assert_eq!(confirmed(&mut app).len(), 1);
                app.msg(Msg::ProfileExported(Err("ProfileOpen")));
            }
            "esc" => assert!(press(&mut app, KeyCode::Esc).is_empty()),
            _ => {}
        }
        empty_of_secrets(&app, 1, path);
        fill(&mut app, &[PROFILE_PASS, NAME, NAME, ""]);
        text(&mut app);
        let c = confirmed(&mut app);
        let [Cmd::ProfileExport {
            name,
            passphrase,
            file_passphrase,
            file,
        }] = &c[..]
        else {
            panic!("{path}: {c:?}")
        };
        assert!(
            holds(passphrase, PROFILE_PASS) && holds(file_passphrase, NAME),
            "{path}: what was typed before is in the call"
        );
        assert!(holds(name, "Work") && file.ends_with("out.scaas"), "{path}");
    }
}

/// Plan S9a over the SDK's store: an export, opened under another root. The review of its import is read to its end before the
/// confirm works, longer than the view; with no setting confirmed the new one keeps only what strengthens (the control: one
/// node confirmed is kept, and that one only).
#[test]
fn an_import_keeps_what_is_confirmed() {
    const FILE_PASS: &str = "Cx5File8Passphrase2";
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("out.scaas");
    let file = file.to_str().unwrap().to_string();
    rt().block_on(async {
        let (p, sdk) = support::default_open(&d.path().join("one"), vec![]).await;
        let nodes = (0..20).map(|i| Endpoint {
            list: EndpointList::Rpc,
            label: format!("node{i}"),
            url: format!("https://n{i}.example/"),
            first: false,
        });
        let mut nodes: Vec<Endpoint> = nodes.collect();
        // S9A-2: a label that reads as another host, over plain http
        nodes[1].label = "n1, host rpc.good.example".into();
        nodes[1].url = "http://n1.example/".into();
        let chain = ChainSettings {
            endpoints: nodes,
            strict_majority: true,
            ..ChainSettings::default()
        };
        let s = ProfileSettings {
            idle_lock_s: Some(3600),
            clipboard: true,
            chains: [("local".to_string(), chain)].into(),
            ..ProfileSettings::default()
        };
        p.set_settings(s, Some(sec(PROFILE_PASS))).await.unwrap();
        let export = Cmd::ProfileExport {
            name: Sec(sec("default")),
            passphrase: Sec(sec(PROFILE_PASS)),
            file_passphrase: Sec(sec(FILE_PASS)),
            file: file.clone(),
        };
        let all = root(&d.path().join("two")).await;
        let none = made(all.clone(), None, export.clone()).await;
        assert!(none.is_none() && !std::path::Path::new(&file).exists());
        // S9A-7: each refusal in words of its own; nothing is written
        use scaas_tui::user_profile::{FILE_EXISTS, NO_FILE, WRONG_NAME, WRONG_PASSPHRASE};
        for (name, pass, want) in [
            ("default", "another passphrase 77", WRONG_PASSPHRASE),
            ("other", PROFILE_PASS, WRONG_NAME),
        ] {
            let c = Cmd::ProfileExport {
                name: Sec(sec(name)),
                passphrase: Sec(sec(pass)),
                file_passphrase: Sec(sec(FILE_PASS)),
                file: file.clone(),
            };
            let Some(Ctl::Exported(r)) = made(all.clone(), Some(p.clone()), c).await else {
                panic!("no answer")
            };
            assert_eq!(r, Err(want));
            assert!(!std::path::Path::new(&file).exists());
        }
        let c = Cmd::ProfilePreview {
            file: file.clone(),
            passphrase: Sec(sec(FILE_PASS)),
        };
        let gone = made(all.clone(), None, c).await;
        assert!(matches!(gone, Some(Ctl::Previewed(Err(NO_FILE)))));
        let done = made(all.clone(), Some(p.clone()), export.clone()).await;
        assert!(matches!(done, Some(Ctl::Exported(Ok(())))));
        // never over a file that exists
        let again = made(all.clone(), Some(p.clone()), export).await;
        assert!(matches!(again, Some(Ctl::Exported(Err(FILE_EXISTS)))));
        drop(sdk);
        p.lock().await;
        for (answers, name) in [(0, "None"), (1, "One")] {
            let mut app = picker(Want::Pick);
            listed(&mut app, vec![]);
            press(&mut app, KeyCode::Char('I'));
            let mut c = fill(&mut app, &[&file, FILE_PASS]);
            assert_eq!(names(&c), ["profile import-preview"]);
            let Some(Ctl::Previewed(r)) = made(all.clone(), None, c.remove(0)).await else {
                panic!("no preview")
            };
            app.msg(Msg::ProfilePreviewed(r));
            assert_eq!(kind(&app), Some(Kind::ProfileChoices));
            let t = sized(&mut app, 200, 60);
            for w in [
                r#"the node at host n0.example, for "local", labelled "node0""#,
                r#"the node at host n1.example over plain http (others can read and change it), for "local", labelled "n1, host rpc.good.example""#,
            ] {
                assert!(t.contains(w), "{w}: {t}");
            }
            // the last setting's field is scrolled to beside its words
            let mut v: Vec<&str> = vec![""; 22];
            if answers == 1 {
                v[7] = "yes";
            }
            v.extend([name, PROFILE_PASS, PROFILE_PASS]);
            let last = v.pop().unwrap();
            for w in v {
                typed(&mut app, w);
                press(&mut app, KeyCode::Tab);
            }
            typed(&mut app, last);
            let t = text(&mut app);
            assert!(
                t.contains("the clipboard on") && t.contains("> again"),
                "{t}"
            );
            // S9A-9: two that differ are typed again, both
            typed(&mut app, "x");
            assert!(press(&mut app, KeyCode::Enter).is_empty());
            empty_of_secrets(&app, 23, "differ");
            fill(&mut app, &[PROFILE_PASS, PROFILE_PASS]);
            let mut doc = text(&mut app);
            assert!(
                !doc.contains("Ctrl-Y: do it"),
                "longer than the view: {doc}"
            );
            assert!(confirmed(&mut app).is_empty(), "its end is not read");
            for _ in 0..40 {
                press(&mut app, KeyCode::Down);
                doc.push_str(&text(&mut app));
            }
            for w in [
                "most of its nodes must agree",
                "name here",
                "Left out:",
                "node19",
                "Ctrl-Y: do it",
            ] {
                assert!(doc.contains(w), "{w}: {doc}");
            }
            assert_eq!(doc.contains("Kept on your word:"), answers == 1, "{doc}");
            let mut c = confirmed(&mut app);
            assert_eq!(names(&c), ["profile import"], "{doc}");
            if answers == 1 {
                // S9A-1: refused, its passphrases typed again and no answer: the answers stand
                app.msg(Msg::ProfileMade(Err("ProfilePassphraseWeak")));
                empty_of_secrets(&app, 23, "import");
                fill(&mut app, &[PROFILE_PASS, PROFILE_PASS]);
                for _ in 0..40 {
                    text(&mut app);
                    press(&mut app, KeyCode::Down);
                }
                text(&mut app);
                c = confirmed(&mut app);
                let [Cmd::ProfileImport { passphrase, .. }] = &c[..] else {
                    panic!("{c:?}")
                };
                assert!(holds(passphrase, PROFILE_PASS), "the import's passphrase");
            }
            let Some(Ctl::Made(r)) = made(all.clone(), None, c.remove(0)).await else {
                panic!("no answer")
            };
            app.msg(Msg::ProfileMade(r));
            let t = text(&mut app);
            assert!(t.contains(&format!("passphrase     {name}")), "{t}");
            let id = all.list().await.unwrap();
            let id = id.into_iter().find(|i| i.name == name).unwrap().id;
            let w = Which::Visible {
                id,
                passphrase: pass(PROFILE_PASS),
            };
            let o = open(all.clone(), parts(), w).await.ok().unwrap();
            let kept = &o.settings.chains["local"];
            assert!(kept.strict_majority);
            let labels: Vec<&str> = kept.endpoints.iter().map(|e| e.label.as_str()).collect();
            let want: &[&str] = if answers == 1 { &["node7"] } else { &[] };
            assert_eq!(labels, want, "a setting kept without its confirm");
            assert_eq!(
                (o.settings.idle_lock_s, o.settings.clipboard),
                (None, false)
            );
            drop(o.sdk);
            o.user_profile.lock().await;
        }
    });
}

/// S9A-7: a path with a line break (a pasted one) is refused on the form, said, nothing sent; the control: without it, sent.
#[test]
fn a_path_holds_no_line_break() {
    for (path, sent) in [("a\nb.scaas", false), ("ab.scaas", true)] {
        let mut app = picker(Want::Pick);
        listed(&mut app, vec![]);
        press(&mut app, KeyCode::Char('I'));
        app.input(&[Event::Paste(path.into())], Instant::now());
        press(&mut app, KeyCode::Tab);
        typed(&mut app, PROFILE_PASS);
        assert_eq!(press(&mut app, KeyCode::Enter).len(), usize::from(sent));
        let t = text(&mut app);
        assert_eq!(t.contains("no line break"), !sent, "{t}");
        let mut app = picker(Want::One);
        let o = Open::new(&info("a", "Work", true));
        app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
        press(&mut app, KeyCode::Char('E'));
        fill(&mut app, &["Work", PROFILE_PASS, NAME, NAME]);
        app.input(&[Event::Paste(path.into())], Instant::now());
        press(&mut app, KeyCode::Enter);
        assert_eq!(matches!(app.dialog, Some(Dialog::Local(_))), sent);
    }
}

/// S9A-3: an answer that comes after its dialog closed (the idle lock, a suspend) closes no other and is said where the
/// list's own line is; while a call is not answered the picker starts no second one. The control: with its dialog open, the
/// answer closes it or is said on it.
#[test]
fn a_late_answer_touches_no_other_dialog() {
    let rows = || Picker::rows_of(vec![info("a", "Work", true)]);
    for closed in [false, true] {
        for ok in [false, true] {
            // a create
            let mut app = picker(Want::Pick);
            listed(&mut app, vec![]);
            press(&mut app, KeyCode::Char('N'));
            fill(&mut app, &["Work"]);
            text(&mut app);
            assert_eq!(confirmed(&mut app).len(), 1);
            if closed {
                app.dialog = None;
                assert!(text(&mut app).contains("waiting for the SDK"));
                for k in ['N', 'A', 'I'] {
                    press(&mut app, KeyCode::Char(k));
                    assert!(app.dialog.is_none(), "{k}: a second call");
                }
                // whatever else stands there by then
                app.dialog = Some(Dialog::Form(Form::profile_import()));
                typed(&mut app, "typed");
            }
            app.msg(Msg::ProfileMade(match ok {
                true => Ok(rows()),
                false => Err("ProfileNameTaken"),
            }));
            let note = app.user_profile.note;
            match (closed, ok) {
                (true, _) => {
                    let Some(Dialog::Form(f)) = &app.dialog else {
                        panic!("closed by another's answer")
                    };
                    assert_eq!((f.kind, f.note), (Kind::ProfileImport, None));
                    assert_eq!(f.fields[0].text_value(), "typed");
                    assert_eq!(note == Some("ProfileNameTaken"), !ok, "{note:?}");
                }
                (false, true) => assert!(app.dialog.is_none() && note.is_some()),
                (false, false) => {
                    assert_eq!(kind(&app), Some(Kind::ProfileCreate));
                    assert_eq!(note, None);
                }
            }
            assert_eq!(
                app.user_profile.rows.as_ref().unwrap().len(),
                usize::from(ok)
            );
            assert!(!app.user_profile.busy);
            // an export, over the seeds
            let mut app = picker(Want::One);
            let o = Open::new(&info("a", "Work", true));
            app.msg(Msg::ProfileOpened(Ok(Box::new(o))));
            press(&mut app, KeyCode::Char('E'));
            fill(&mut app, &["Work", PROFILE_PASS, NAME, NAME, "out.scaas"]);
            text(&mut app);
            assert_eq!(confirmed(&mut app).len(), 1);
            if closed {
                app.dialog = None;
                press(&mut app, KeyCode::Char('E'));
                assert!(app.dialog.is_none(), "a second export");
                app.dialog = Some(Dialog::Form(Form::generate()));
            }
            app.msg(Msg::ProfileExported(match ok {
                true => Ok(()),
                false => Err("ProfileIo"),
            }));
            let t = format!("{:?}", app.seeds.note);
            let want = match (closed, ok) {
                (true, _) => Some(Kind::Generate),
                (false, true) => None,
                (false, false) => Some(Kind::ProfileExport),
            };
            assert_eq!(kind(&app), want);
            assert_eq!(t.contains("ProfileIo"), closed && !ok, "{t}");
            assert_eq!(t.contains("is exported"), ok, "{t}");
        }
    }
    // a passphrase set late: what was opened since stays
    for closed in [false, true] {
        let mut app = picker(Want::One);
        let o = |p| Box::new(Open::new(&info("a", "Work", p)));
        app.msg(Msg::ProfileOpened(Ok(o(false))));
        press(&mut app, KeyCode::Char('n'));
        fill(&mut app, &[PROFILE_PASS, PROFILE_PASS]);
        if closed {
            app.dialog = Some(Dialog::Form(Form::unlock("s1")));
        }
        app.msg(Msg::ProfileProtected(Ok(o(true))));
        let want = if closed { Kind::Unlock } else { Kind::Generate };
        assert_eq!(kind(&app), Some(want));
        assert!(app.user_profile.open.as_ref().unwrap().protected);
    }
}

/// S9A-9: a hidden user profile's file: its name is not drawn, and the other name given to it is typed unseen.
#[test]
fn the_import_of_a_hidden_one_draws_no_name() {
    const FILE_PASS: &str = "Cx5File8Passphrase2";
    const OTHER: &str = "Bq3Another7Word";
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("h.scaas").to_str().unwrap().to_string();
    rt().block_on(async {
        let one = root(&d.path().join("one")).await;
        let h = one
            .create_hidden(sec(NAME), sec(PROFILE_PASS), support::kdf())
            .await
            .unwrap();
        let export = Cmd::ProfileExport {
            name: Sec(sec(NAME)),
            passphrase: Sec(sec(PROFILE_PASS)),
            file_passphrase: Sec(sec(FILE_PASS)),
            file: file.clone(),
        };
        let done = made(one.clone(), Some(h.clone()), export).await;
        assert!(matches!(done, Some(Ctl::Exported(Ok(())))));
        h.lock().await;
        let all = root(&d.path().join("two")).await;
        let mut app = picker(Want::Pick);
        listed(&mut app, vec![]);
        press(&mut app, KeyCode::Char('I'));
        let mut c = fill(&mut app, &[&file, FILE_PASS]);
        let Some(Ctl::Previewed(r)) = made(all.clone(), None, c.remove(0)).await else {
            panic!("no preview")
        };
        app.msg(Msg::ProfilePreviewed(r));
        let mut seen = text(&mut app);
        typed(&mut app, OTHER);
        seen.push_str(&text(&mut app));
        assert!(
            seen.contains("(empty)") && seen.contains("(filled)"),
            "{seen}"
        );
        fill(&mut app, &["", PROFILE_PASS, PROFILE_PASS]);
        let doc = sized(&mut app, 120, 60);
        assert!(
            doc.contains(HIDDEN) && doc.contains("another one, not drawn"),
            "{doc}"
        );
        seen.push_str(&doc);
        let mut c = confirmed(&mut app);
        seen.push_str(&format!("{c:?}{app:?}"));
        let Some(Ctl::Made(r)) = made(all.clone(), None, c.remove(0)).await else {
            panic!("no answer")
        };
        app.msg(Msg::ProfileMade(r));
        seen.push_str(&text(&mut app));
        for s in [NAME, OTHER, PROFILE_PASS, FILE_PASS] {
            assert!(!seen.contains(s), "drawn: {seen}");
        }
        // it opens by the new name alone
        for (name, opens) in [(NAME, false), (OTHER, true)] {
            let w = Which::Hidden {
                name: Sec(sec(name)),
                passphrase: Sec(sec(PROFILE_PASS)),
            };
            let o = open(all.clone(), parts(), w).await;
            assert_eq!(o.is_ok(), opens, "{name}");
            if let Ok(o) = o {
                drop(o.sdk);
                o.user_profile.lock().await;
            }
        }
    });
}

/// S9A-5, a measurement (`--ignored --nocapture`): one frame of an import that asks of 18,000 settings, the focus on its last
/// field, and one of its review.
#[test]
#[ignore = "a measurement, run by hand"]
fn one_frame_of_many_settings() {
    const FILE_PASS: &str = "Cx5File8Passphrase2";
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("out.scaas").to_str().unwrap().to_string();
    rt().block_on(async {
        let (p, sdk) = support::default_open(&d.path().join("one"), vec![]).await;
        // two settings each: the endpoint and its first mark
        let nodes = (0..9_000).map(|i| Endpoint {
            list: EndpointList::Rpc,
            label: format!("n{i}"),
            url: format!("https://n{i}.example/"),
            first: true,
        });
        let chain = ChainSettings {
            endpoints: nodes.collect(),
            ..ChainSettings::default()
        };
        let s = ProfileSettings {
            chains: [("local".to_string(), chain)].into(),
            ..ProfileSettings::default()
        };
        p.set_settings(s, Some(sec(PROFILE_PASS))).await.unwrap();
        let all = root(&d.path().join("two")).await;
        let export = Cmd::ProfileExport {
            name: Sec(sec("default")),
            passphrase: Sec(sec(PROFILE_PASS)),
            file_passphrase: Sec(sec(FILE_PASS)),
            file: file.clone(),
        };
        let done = made(all.clone(), Some(p.clone()), export).await;
        assert!(matches!(done, Some(Ctl::Exported(Ok(())))));
        drop(sdk);
        p.lock().await;
        let mut app = picker(Want::Pick);
        listed(&mut app, vec![]);
        press(&mut app, KeyCode::Char('I'));
        let mut c = fill(&mut app, &[&file, FILE_PASS]);
        let Some(Ctl::Previewed(r)) = made(all.clone(), None, c.remove(0)).await else {
            panic!("no preview")
        };
        app.msg(Msg::ProfilePreviewed(r));
        let Some(Dialog::Form(f)) = &mut app.dialog else {
            panic!("no form")
        };
        assert!(f.fields.len() > 18_000);
        f.focus = f.fields.len() - 1;
        let at = Instant::now();
        let t = text(&mut app);
        println!("form: {:?}", at.elapsed());
        assert!(t.contains("> again"), "{t}");
        typed(&mut app, PROFILE_PASS);
        press(&mut app, KeyCode::BackTab);
        typed(&mut app, PROFILE_PASS);
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.dialog, Some(Dialog::Local(_))));
        let at = Instant::now();
        text(&mut app);
        println!("review: {:?}", at.elapsed());
    });
}

/// What an open came to is on the frame whatever user profile is selected.
#[test]
fn a_picker_note_is_on_the_frame() {
    let mut app = picker(Want::Pick);
    listed(
        &mut app,
        (0..40)
            .map(|n| info(&format!("p{n}"), &format!("name {n}"), true))
            .collect(),
    );
    app.user_profile.note = Some("PassphraseWrong");
    let s = text(&mut app);
    assert!(
        s.contains("name 0 ") && s.contains("PassphraseWrong"),
        "{s}"
    );
    // a page key moves the selection and keeps the note
    for (k, at) in [
        (KeyCode::PageDown, "> passphrase     name 39"),
        (KeyCode::PageUp, "> passphrase     name 0 "),
    ] {
        for _ in 0..4 {
            app.input(&[key(k)], Instant::now());
            text(&mut app);
        }
        let s = text(&mut app);
        assert!(s.contains("PassphraseWrong"), "{k:?}\n{s}");
        assert_eq!(s.contains("name 0 "), k == KeyCode::PageUp, "{k:?}\n{s}");
        assert!(s.contains(at), "{k:?}\n{s}");
    }
}
