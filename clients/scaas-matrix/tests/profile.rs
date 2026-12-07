// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! CLI-MTX-0002 to CLI-MTX-0004 without a server: one client per profile directory (a second open refused, the directory free
//! again after `close`, a transport handle dead after it), the store key and the sealed records on no file of the directory,
//! a wrong key and a missing session refused by name, a login over an existing store refused and `wipe` under the lock, and
//! the homeserver URL rule at the entry point, and what `close` waits for (calls in flight, matrix-sdk's setup task, the
//! store's files) before the lock goes. The session record is sealed into the store as `login_password` seals it
//! (`testing::seed_session`, feature `testing`); `restore` needs no network (a loopback fake answers where a test needs one).
use scaas_matrix::{testing, Login, MatrixClient, MatrixError, Options, StoreKey};
use std::path::{Path, PathBuf};
use std::time::Duration;

const KEY: [u8; 32] = [0x5a; 32];
const TOKEN: &str = "syt_token-not-a-secret-but-findable";
const USER: &str = "@alice-profile-test:localhost";
const HS: &str = "http://127.0.0.1:9/";
const SHOWN: Options = Options { hidden: false };

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "scaas-matrix-profile-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A profile directory holding a session record as `login_password` seals it.
async fn seeded(name: &str) -> PathBuf {
    seeded_at(name, HS).await
}

/// The same, the session's homeserver at `hs`.
async fn seeded_at(name: &str, hs: &str) -> PathBuf {
    let d = dir(name);
    std::fs::create_dir_all(&d).unwrap();
    testing::seed_session(&d, &mut KEY.clone(), hs, USER, "DEVICEA", TOKEN)
        .await
        .unwrap();
    d
}

/// A homeserver on loopback: `/versions` answered; a request whose line holds `hold` handed to the receiver unanswered (its
/// connection: dropping it fails that call); every other request refused (`M_UNRECOGNIZED`); each answer after `delay`.
fn fake_server(
    delay: Duration,
    hold: &'static str,
) -> (String, std::sync::mpsc::Receiver<std::net::TcpStream>) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut head = vec![];
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
                    match s.read(&mut b) {
                        Ok(1) => head.push(b[0]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&head)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let versions = line.contains("/_matrix/client/versions");
                if !versions && line.contains(hold) {
                    let _ = tx.send(s);
                    return;
                }
                std::thread::sleep(delay);
                let (status, body) = if versions {
                    ("200 OK", r#"{"versions":["v1.11"]}"#)
                } else {
                    (
                        "404 Not Found",
                        r#"{"errcode":"M_UNRECOGNIZED","error":"no"}"#,
                    )
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (url, rx)
}

/// Every file under `d`, canonical (a file or directory SQLite removed meanwhile is skipped).
fn files(d: &Path) -> Vec<PathBuf> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let mut out = vec![];
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        let rd = match std::fs::read_dir(&p) {
            Ok(rd) => rd,
            Err(e) if gone(&e) => continue,
            Err(e) => panic!("{}: {e}", p.display()),
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                match std::fs::canonicalize(&p) {
                    Ok(c) => out.push(c),
                    Err(e) if gone(&e) => {}
                    Err(e) => panic!("{}: {e}", p.display()),
                }
            }
        }
    }
    out
}

/// The files under `d` this process holds open (Linux lists them in `/proc/self/fd`): what a store still in use leaves.
#[cfg(target_os = "linux")]
fn in_use(d: &Path) -> Vec<PathBuf> {
    let d = std::fs::canonicalize(d).unwrap();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .filter(|t| t.starts_with(&d))
        .collect()
}

fn key() -> StoreKey {
    StoreKey::from_bytes(&mut KEY.clone())
}

fn err<T>(r: Result<T, MatrixError>) -> MatrixError {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

/// Every file under `d` that holds `needle` (a file that cannot be read fails the test, one removed meanwhile is skipped).
fn holders(d: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                // a journal file SQLite removed meanwhile holds nothing any more; any other read failure fails the test
                let b = match std::fs::read(&p) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => panic!("{}: {e}", p.display()),
                };
                if b.windows(needle.len()).any(|w| w == needle) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// The forms nothing on disk may hold: the key (bytes, hex, base64), the token, the Matrix id, the homeserver, a room id.
fn secrets() -> Vec<Vec<u8>> {
    let hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
    vec![
        KEY.to_vec(),
        hex.into_bytes(),
        b"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo".to_vec(),
        TOKEN.as_bytes().to_vec(),
        USER.as_bytes().to_vec(),
        b"127.0.0.1:9".to_vec(),
        b"held-room-id".to_vec(),
    ]
}

fn clean(d: &Path) {
    for f in secrets() {
        assert_eq!(
            holders(d, &f),
            Vec::<PathBuf>::new(),
            "{:?}",
            String::from_utf8_lossy(&f)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_per_profile_directory() {
    let d = seeded("busy").await;
    let a = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    assert_eq!(a.user_id().as_deref(), Some(USER));
    assert_eq!(
        err(MatrixClient::restore(&d, key(), SHOWN).await),
        MatrixError::MatrixProfileBusy
    );
    assert_eq!(MatrixClient::wipe(&d), Err(MatrixError::MatrixProfileBusy));
    let t = a.transport();
    a.close().await;
    // a transport handle kept past close is dead, and holds neither the client nor the lock
    assert!(t.create_room().await.is_err());
    assert_eq!(t.user_id(), "");
    assert_eq!(a.user_id(), None);
    assert_eq!(a.next_update().await, None);
    // a closed handle's logout deletes nothing (another client may hold the directory by now)
    assert_eq!(a.logout().await, Err(MatrixError::MatrixSession));
    assert!(d.join("store").exists());
    let b = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    assert_eq!(b.device_id().as_deref(), Some("DEVICEA"));
    b.close().await;
    drop(t);
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn no_secret_on_any_file() {
    let d = seeded("key").await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    c.set_public_receipts(false).await.unwrap();
    c.transport()
        .bound("!held-room-id:localhost")
        .await
        .unwrap();
    // while the client is open (journal files included), then once it is closed
    clean(&d);
    c.close().await;
    clean(&d);
    // positive control: a planted copy in each form is found
    for f in secrets() {
        std::fs::write(d.join("planted"), &f).unwrap();
        assert_eq!(holders(&d, &f), vec![d.join("planted")]);
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_key_and_missing_session_refused() {
    let d = seeded("wrong").await;
    let wrong = StoreKey::from_bytes(&mut [0x5b; 32]);
    assert_eq!(
        err(MatrixClient::restore(&d, wrong, SHOWN).await),
        MatrixError::MatrixStore
    );
    // the refused open left the directory free
    MatrixClient::restore(&d, key(), SHOWN)
        .await
        .unwrap()
        .close()
        .await;
    std::fs::remove_dir_all(&d).unwrap();
    // no store at all
    let n = dir("none");
    assert_eq!(
        err(MatrixClient::restore(&n, key(), SHOWN).await),
        MatrixError::MatrixStore
    );
    let _ = std::fs::remove_dir_all(&n);
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_persist_with_private_defaults() {
    let d = seeded("settings").await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    assert_eq!(c.settings(), scaas_matrix::Settings::default());
    assert!(!c.settings().public_receipts && !c.settings().typing);
    c.set_typing(true).await.unwrap();
    c.close().await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    assert!(c.settings().typing && !c.settings().public_receipts);
    c.close().await;
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn marks_persist_and_refuse_a_non_room() {
    let d = seeded("marks").await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    let t = c.transport();
    // a hold needs the homeserver's answer on whether the room is joined: none here, so no hold (fail closed)
    assert!(t.hold_invite("!pending:localhost", true).await.is_err());
    assert_eq!(c.kind("!pending:localhost"), scaas_matrix::RoomKind::Matrix);
    assert!(t.bound("not a room id").await.is_err());
    t.bound("!bound:localhost").await.unwrap();
    c.close().await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    assert_eq!(c.kind("!bound:localhost"), scaas_matrix::RoomKind::PqChat);
    assert_eq!(c.kind("!other:localhost"), scaas_matrix::RoomKind::Matrix);
    c.close().await;
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_over_a_store_is_refused_and_wipe_clears_it() {
    let d = seeded("over").await;
    let l = Login {
        homeserver: "http://127.0.0.1:9",
        user: "alice",
        password: "pw",
        device_name: "dev",
    };
    assert_eq!(
        err(MatrixClient::login_password(&d, Some(key()), SHOWN, l).await),
        MatrixError::MatrixSession
    );
    MatrixClient::wipe(&d).unwrap();
    assert!(!d.join("store").exists());
    assert_eq!(
        err(MatrixClient::restore(&d, key(), SHOWN).await),
        MatrixError::MatrixStore
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn every_sync_says_presence_offline() {
    let s = format!(
        "{:?}",
        scaas_matrix::sync_settings(std::time::Duration::from_secs(30))
    );
    assert!(s.contains(r#"set_presence: "offline""#), "{s}");
    // the control: matrix-sdk's own default sets no presence, so the field is the crate's
    let d = format!("{:?}", matrix_sdk::config::SyncSettings::new());
    assert!(!d.contains("set_presence"), "{d}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_refuses_plain_http_off_loopback() {
    let d = dir("http");
    let login = |hs| Login {
        homeserver: hs,
        user: "alice",
        password: "pw",
        device_name: "dev",
    };
    for hs in [
        "http://localhost:8008",
        "http://10.0.0.1:8008",
        "http://matrix.example",
    ] {
        let r = MatrixClient::login_password(&d, Some(key()), SHOWN, login(hs)).await;
        assert_eq!(err(r), MatrixError::EndpointScheme, "{hs}");
    }
    // the control: a loopback URL passes the rule and fails only at the login itself (nothing listens on port 9), leaving
    // no store behind
    let r = MatrixClient::login_password(&d, Some(key()), SHOWN, login("http://127.0.0.1:9")).await;
    assert_eq!(err(r), MatrixError::MatrixLogin);
    assert!(!d.join("store").exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// CLI-UPR-0029, CLI-PQC-0020 (plan W2): two user profiles, two directories and two store keys (each profile's `matrix_store()`):
/// both clients open at once, each with its own session and device; neither key opens the other's store; every file they
/// made is in one of the two directories (D-7: a file beside both, a shared store, is seen).
#[tokio::test(flavor = "multi_thread")]
async fn two_profiles_two_stores_no_shared_file() {
    const KEY_B: [u8; 32] = [0x6b; 32];
    let root = dir("two");
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let before = files(&root);
    let (a, b) = (root.join("a"), root.join("b"));
    for (d, k, user, device) in [
        (&a, KEY, USER, "DEVICEA"),
        (&b, KEY_B, "@bob-profile-test:localhost", "DEVICEB"),
    ] {
        std::fs::create_dir_all(d).unwrap();
        testing::seed_session(d, &mut k.clone(), HS, user, device, "syt_t")
            .await
            .unwrap();
    }
    let key_b = || StoreKey::from_bytes(&mut KEY_B.clone());
    let ca = MatrixClient::restore(&a, key(), SHOWN).await.unwrap();
    let cb = MatrixClient::restore(&b, key_b(), SHOWN).await.unwrap();
    assert_eq!(ca.device_id().as_deref(), Some("DEVICEA"));
    assert_eq!(cb.device_id().as_deref(), Some("DEVICEB"));
    assert_eq!(cb.user_id().as_deref(), Some("@bob-profile-test:localhost"));
    ca.close().await;
    cb.close().await;
    assert_eq!(
        err(MatrixClient::restore(&a, key_b(), SHOWN).await),
        MatrixError::MatrixStore
    );
    assert_eq!(
        err(MatrixClient::restore(&b, key(), SHOWN).await),
        MatrixError::MatrixStore
    );
    let stray = |now: Vec<PathBuf>| -> Vec<PathBuf> {
        now.into_iter()
            .filter(|f| !before.contains(f) && !f.starts_with(&a) && !f.starts_with(&b))
            .collect()
    };
    let now = files(&root);
    assert!(now.iter().any(|f| f.starts_with(a.join("store"))));
    assert!(now.iter().any(|f| f.starts_with(b.join("store"))));
    assert_eq!(stray(now), Vec::<PathBuf>::new());
    // positive control: a file beside the two directories is found
    std::fs::write(root.join("shared"), b"x").unwrap();
    assert_eq!(stray(files(&root)), vec![root.join("shared")]);
    std::fs::remove_dir_all(&root).unwrap();
}

/// D-1 (CLI-MTX-0002): when `close` returns no file of the store is open in this process: the next client, or `wipe`, meets
/// a closed store. The homeserver answers late, so
/// matrix-sdk's setup task still runs at `close`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn close_leaves_no_store_file_in_use() {
    let (hs, _held) = fake_server(Duration::from_millis(200), "/joined_rooms");
    let d = seeded_at("in-use", &hs).await;
    let store = d.join("store");
    // 40 rounds: matrix-sdk-sqlite's last close on a blocking thread is a narrow window
    for _ in 0..40 {
        let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
        // positive control: an open client's files are seen
        assert!(!in_use(&store).is_empty());
        c.close().await;
        assert_eq!(in_use(&store), Vec::<PathBuf>::new());
        // a refused restore, too, returns once its probe store let go
        let wrong = StoreKey::from_bytes(&mut [0x5b; 32]);
        assert_eq!(
            err(MatrixClient::restore(&d, wrong, SHOWN).await),
            MatrixError::MatrixStore
        );
        assert_eq!(in_use(&store), Vec::<PathBuf>::new());
    }
    MatrixClient::wipe(&d).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
}

/// D-1, A-8 (CLI-MTX-0002): `close` waits for the store's files, not only for `pause`: a file of the store held open past
/// `pause` (`testing::hold_store_file`, let go after 300 ms) is let go before `close` returns, whatever the close timing of
/// matrix-sdk-sqlite.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn close_waits_for_a_store_file_held_past_pause() {
    let (hs, _held) = fake_server(Duration::ZERO, "/joined_rooms");
    let d = seeded_at("held-file", &hs).await;
    let store = d.join("store");
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    testing::hold_store_file(&d, Duration::from_millis(300));
    let t = std::time::Instant::now();
    c.close().await;
    assert_eq!(in_use(&store), Vec::<PathBuf>::new());
    // positive control: the held file was there to wait for
    assert!(t.elapsed() >= Duration::from_millis(300));
    MatrixClient::wipe(&d).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
}

/// D-1 (CLI-MTX-0002): `close` waits for a call in flight (a transport request the homeserver holds unanswered) before it
/// closes the stores and frees the lock: the directory stays busy until the call ends, then `close` returns.
#[tokio::test(flavor = "multi_thread")]
async fn close_waits_for_a_call_in_flight() {
    let (hs, held) = fake_server(Duration::ZERO, "/joined_rooms");
    let d = seeded_at("in-flight", &hs).await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    let t = c.transport();
    let call = tokio::spawn(async move { t.joined("!r:localhost").await });
    let held = tokio::task::spawn_blocking(move || held.recv().unwrap())
        .await
        .unwrap();
    let close = c.close();
    tokio::pin!(close);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut close)
            .await
            .is_err(),
        "close returned with a call in flight"
    );
    assert_eq!(
        err(MatrixClient::restore(&d, key(), SHOWN).await),
        MatrixError::MatrixProfileBusy
    );
    drop(held);
    close.await;
    assert!(call.await.unwrap().is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

/// D-3 (CLI-MTX-0003): when `close` returns matrix-sdk's client is gone, with its stores' ciphers and the Olm account,
/// though its setup task was still waiting for the homeserver (each answer 200 ms late); while `close` waits for it the
/// directory stays locked (D-1).
#[tokio::test(flavor = "multi_thread")]
async fn close_drops_the_client() {
    let (hs, _held) = fake_server(Duration::from_millis(200), "/joined_rooms");
    let d = seeded_at("dropped", &hs).await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    let t = c.transport();
    // positive control: an open client is seen
    assert!(testing::client_alive(&c));
    let close = c.close();
    tokio::pin!(close);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut close)
            .await
            .is_err(),
        "close did not wait for the setup task"
    );
    assert_eq!(MatrixClient::wipe(&d), Err(MatrixError::MatrixProfileBusy));
    close.await;
    assert!(!testing::client_alive(&c));
    drop(t);
    std::fs::remove_dir_all(&d).unwrap();
}

/// D-2 (CLI-MTX-0002, CLI-MTX-0004): `logout` straight after `restore` closes the client, then deletes the stores: every round
/// `Ok(false)` (nothing listens at the homeserver) and no store left.
#[tokio::test(flavor = "multi_thread")]
async fn logout_right_after_restore_deletes_the_store() {
    let d = dir("logout");
    for _ in 0..100 {
        std::fs::create_dir_all(&d).unwrap();
        testing::seed_session(&d, &mut KEY.clone(), HS, USER, "DEVICEA", TOKEN)
            .await
            .unwrap();
        let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
        assert_eq!(c.logout().await, Ok(false));
        assert!(!d.join("store").exists());
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// D-2 (CLI-MTX-0004): a failed login whose cleanup cannot delete the store says so (`MatrixStore`) in place of the login's
/// own error; the control: the same login with the deletion allowed fails `MatrixLogin` and leaves no store.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_login_reports_a_store_it_could_not_delete() {
    let d = dir("login-wipe");
    let l = || Login {
        homeserver: "http://127.0.0.1:9",
        user: "alice",
        password: "pw",
        device_name: "dev",
    };
    testing::refuse_wipe(Some(&d));
    let r = MatrixClient::login_password(&d, Some(key()), SHOWN, l()).await;
    testing::refuse_wipe(None);
    assert_eq!(err(r), MatrixError::MatrixStore);
    assert!(d.join("store").exists());
    MatrixClient::wipe(&d).unwrap();
    assert_eq!(
        err(MatrixClient::login_password(&d, Some(key()), SHOWN, l()).await),
        MatrixError::MatrixLogin
    );
    assert!(!d.join("store").exists());
    // the store was closed before it was deleted: none of its files (deleted or not) is still open
    #[cfg(target_os = "linux")]
    assert_eq!(in_use(&d), Vec::<PathBuf>::new());
    let _ = std::fs::remove_dir_all(&d);
}

/// D-1, D-3 (CLI-MTX-0002, CLI-MTX-0003): matrix-sdk's setup task still waiting for the homeserver past `close`'s bound (5 s)
/// goes on alone, but the stores are closed under it: when `close` returns no file of the store is open.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_setup_task_past_its_bound_holds_no_store_file() {
    let (hs, held) = fake_server(Duration::ZERO, "/_matrix/");
    let d = seeded_at("past-bound", &hs).await;
    let c = MatrixClient::restore(&d, key(), SHOWN).await.unwrap();
    c.close().await;
    assert_eq!(in_use(&d.join("store")), Vec::<PathBuf>::new());
    drop(held);
    std::fs::remove_dir_all(&d).unwrap();
}
