// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's Matrix client (plan T14 part B1, CLI-TUI-0031; owner rulings 2026-11-27 G1-G7; feature `pqchat`): the one
//! `scaas-matrix` client of this process (G6: this repository's crate, never scaas-app's), opened for a UA row of an unlocked
//! seed from the profile's sealed session, or by a password login; then `pqchat-core` attached to its transport and told of
//! the bound rooms. The crate's defaults are kept: private read receipts, no typing notice, presence offline, no pusher (the
//! TUI never turns one on). The client is closed (and `pqchat-core` detached first) at the seed's lock, at the lock
//! of every seed (not the idle lock, Q-UP6) and at exit. Matrix errors cross as their codes. No Matrix logic here: every call is the crate's. UNAUDITED.

use crate::input::secret::Sec;
use crate::vm::chat::{Session, DEVICE};
use pqchat_core::session::Me;
use pqchat_core::PqChat;
use scaas_matrix::{Login, MatrixClient, MatrixError, Options, RoomFilter, RoomRow, StoreKey};
use scaas_sdk::user_profile::MatrixStore;
use scaas_sdk::SdkError;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

type R<T> = Result<T, &'static str>;

/// A Matrix error's code; the crate's `Internal` is renamed so that it never reads as the TUI's own `Internal` (which locks
/// every seed and exits, CLI-TUI-0010): a Matrix fault ends the chat, not the session.
pub fn c(e: MatrixError) -> &'static str {
    match e {
        MatrixError::Internal => "MatrixInternal",
        e => e.code(),
    }
}

/// The Matrix stores of the time before the user profile, a directory a UA, in the data directory. Nothing opens them now.
const OLD: &str = "tui-matrix";
/// Their marker once the user was asked and kept them.
const KEPT: &str = "kept";

/// `None`: `data` holds none. Else whether the user was asked and kept them. A link in their place is never taken for them.
pub fn old_store(data: &Path) -> Option<bool> {
    let d = data.join(OLD);
    let there = std::fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir());
    there.then(|| std::fs::symlink_metadata(d.join(KEPT)).is_ok())
}

/// The user's answer: the directory removed (`std`'s removal unlinks a link in it and never follows one), or marked kept.
pub fn old_store_answer(data: &Path, remove: bool) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let d = data.join(OLD);
    if !std::fs::symlink_metadata(&d)?.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    if remove {
        return std::fs::remove_dir_all(d);
    }
    let mut new = std::fs::File::options();
    new.write(true).create_new(true).mode(0o600);
    match new.open(d.join(KEPT)) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

/// What an open reports: the Matrix user, the PqChat rooms `pqchat-core` told the transport of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub user: String,
    pub bound: usize,
}

/// The Matrix client of this process and where its stores live: the open user profile's Matrix store, a directory a UA under
/// one key (CLI-UPR-0029).
pub struct Matrix {
    store: Arc<dyn Fn() -> Result<MatrixStore, SdkError> + Send + Sync>,
    client: Mutex<Option<Arc<MatrixClient>>>,
    pump: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// one open or close at a time
    turn: tokio::sync::Mutex<()>,
    /// a close or a newer open: the open running (or waiting for its turn) ends with nothing open
    stop: tokio::sync::Notify,
}

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Matrix {
    /// The Matrix client holder over the open user profile's Matrix store: `UserProfile::matrix_store`, which blocks.
    pub fn new(
        store: impl Fn() -> Result<MatrixStore, SdkError> + Send + Sync + 'static,
    ) -> Matrix {
        Matrix {
            store: Arc::new(store),
            client: Mutex::new(None),
            pump: Mutex::new(None),
            turn: Default::default(),
            stop: Default::default(),
        }
    }

    /// `ua`'s directory in the user profile's Matrix store (made `0700`), and the store's key.
    async fn store(&self, ua: &str) -> R<(PathBuf, StoreKey)> {
        use std::os::unix::fs::DirBuilderExt;
        let (get, ua) = (self.store.clone(), ua.to_ascii_lowercase());
        tokio::task::spawn_blocking(move || {
            let mut s = get().map_err(|e| e.code())?;
            let dir = s.dir.join(ua);
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|_| "MatrixStore")?;
            Ok((dir, StoreKey::from_bytes(&mut s.key)))
        })
        .await
        .map_err(|_| "MatrixInternal")?
    }

    pub fn client(&self) -> R<Arc<MatrixClient>> {
        lk(&self.client).clone().ok_or("MatrixSession")
    }

    /// The UA's client opened: from its sealed session, or (`login` given) by the password when no session opens. Then the
    /// sync started (presence offline), `pqchat-core` attached to its transport and told of its bound rooms, and each update
    /// sent through `updates`. A [`Matrix::close`] (a lock) or a newer open while it runs ends it: `MatrixSession`, nothing
    /// left open.
    pub async fn open(
        &self,
        ua: &str,
        login: Option<(String, String, Sec)>,
        pq: Option<&PqChat>,
        updates: impl Fn(scaas_matrix::Update) + Send + 'static,
    ) -> R<Opened> {
        self.stop.notify_waiters();
        let stopped = self.stop.notified();
        tokio::pin!(stopped);
        // counted from here on, before its turn comes
        stopped.as_mut().enable();
        let r = tokio::select! {
            biased;
            _ = &mut stopped => None,
            r = async {
                let _turn = self.turn.lock().await;
                self.open_now(ua, login, pq, updates).await
            } => Some(r),
        };
        match r {
            Some(r) => r,
            None => {
                let _turn = self.turn.lock().await;
                self.shut(pq).await;
                Err("MatrixSession")
            }
        }
    }

    async fn open_now(
        &self,
        ua: &str,
        login: Option<(String, String, Sec)>,
        pq: Option<&PqChat>,
        updates: impl Fn(scaas_matrix::Update) + Send + 'static,
    ) -> R<Opened> {
        self.shut(pq).await;
        let (dir, key) = self.store(ua).await?;
        let opts = Options { hidden: false };
        let restored = MatrixClient::restore(&dir, key, opts).await;
        let client = match (restored, login) {
            (Ok(m), _) => m,
            (Err(e), None) => return Err(c(e)),
            // no session in the store (or none at all): a fresh login; a store with a session that would not open is wiped
            // first only when it holds no session (a wrong key is never wiped over)
            (Err(e), Some((homeserver, user, password))) => {
                if e == MatrixError::MatrixSession {
                    MatrixClient::wipe(&dir).map_err(c)?;
                } else if e != MatrixError::MatrixStore || dir.join("store").exists() {
                    return Err(c(e));
                }
                let pw = password
                    .0
                    .with(|b| zeroize::Zeroizing::new(String::from_utf8_lossy(b).into_owned()));
                let login = Login {
                    homeserver: &homeserver,
                    user: &user,
                    password: &pw,
                    device_name: DEVICE,
                };
                let (dir, key) = self.store(ua).await?;
                MatrixClient::login_password(&dir, Some(key), opts, login)
                    .await
                    .map_err(c)?
            }
        };
        let client = Arc::new(client);
        client.start_sync();
        let user = client.user_id().unwrap_or_default();
        *lk(&self.client) = Some(client.clone());
        // CLI-PQC-0005: pqchat-core attaches to this client's transport, then learns which rooms it binds
        let bound = match pq {
            Some(pq) => {
                pq.attach_matrix(client.transport());
                pq.tell_bound_rooms().await.map_err(|e| e.code())?
            }
            None => 0,
        };
        let pump = client.clone();
        *lk(&self.pump) = Some(tokio::spawn(async move {
            while let Some(u) = pump.next_update().await {
                updates(u);
            }
        }));
        Ok(Opened { user, bound })
    }

    /// The client closed: an open still running ended, `pqchat-core` detached first, the sync and the update pump stopped,
    /// the profile directory free.
    pub async fn close(&self, pq: Option<&PqChat>) {
        self.stop.notify_waiters();
        let _turn = self.turn.lock().await;
        self.shut(pq).await;
    }

    async fn shut(&self, pq: Option<&PqChat>) {
        if let Some(pq) = pq {
            pq.detach_matrix();
        }
        let pump = lk(&self.pump).take();
        if let Some(h) = pump {
            h.abort();
        }
        let client = lk(&self.client).take();
        if let Some(m) = client {
            m.close().await;
        }
    }

    pub fn is_open(&self) -> bool {
        lk(&self.client).is_some()
    }

    /// The Matrix rooms (G1: `RoomFilter::Matrix` only; PqChat rooms never listed as rooms).
    pub async fn rooms(&self) -> R<Vec<RoomRow>> {
        Ok(self.client()?.rooms(RoomFilter::Matrix).await)
    }
}

/// `me`'s PqChat sessions found from contract state (`pqchat-core`'s recovery: the factory's instances, each one's
/// `sessionsOf`), each with its consent on this device; a declined one not listed (plan B2). Nothing is opened, joined or
/// written (CLI-PQC-0008). Many chain reads: asked for at the view's open, by the user and after an answer, never by a room's
/// event. No `pqchat-core`: none.
pub async fn sessions(pq: Option<&PqChat>, me: &Me) -> R<Vec<Session>> {
    let Some(pq) = pq else {
        return Ok(vec![]);
    };
    let found = pq.sessions(me).await.map_err(|e| e.code())?;
    Ok(found
        .into_iter()
        .filter(|f| f.consent != pqchat_core::consent::Consent::Declined)
        .map(|f| Session {
            session: f.s.session_id,
            from: String::new(),
            chain: f.s.chain,
            home: f.s.home,
            accepted: f.consent == pqchat_core::consent::Consent::Accepted,
            tree: f.tree,
        })
        .collect())
}

/// The holder's open client, or `MatrixSession` (none open) / `MatrixUnavailable` (no holder).
pub fn client(m: &Option<Arc<Matrix>>) -> R<Arc<MatrixClient>> {
    m.as_ref().ok_or("MatrixUnavailable")?.client()
}

/// A verification action on `flow` (`View`: none, the step read), then its step and its emoji once both sides hold them.
pub async fn sas(
    m: &MatrixClient,
    flow: &scaas_matrix::Flow,
    op: crate::vm::chat::ChatOp,
) -> R<crate::vm::chat::SasRead> {
    use crate::vm::chat::ChatOp as O;
    match op {
        O::SasAccept => m.accept(flow).await,
        O::SasStart => m.start_sas(flow).await,
        O::SasMatch => m.confirm(flow).await,
        O::SasMismatch => m.mismatch(flow).await,
        O::SasCancel => m.cancel(flow).await,
        _ => Ok(()),
    }
    .map_err(c)?;
    let step = m.step(flow).await.map_err(c)?;
    let emoji = m.sas_emoji(flow).await.map_err(c)?;
    Ok((step, emoji))
}

/// Test hook (feature `test-hooks`, never a release): a sealed session written into `ua`'s profile directory as a password
/// login seals it (`scaas-matrix`'s `testing::seed_session`), under the user profile's store key, so a test opens a client offline.
#[cfg(feature = "test-hooks")]
impl Matrix {
    pub async fn seed_session_for_test(
        &self,
        ua: &str,
        homeserver: &str,
        user: &str,
        device: &str,
        token: &str,
    ) -> R<()> {
        let (dir, _) = self.store(ua).await?;
        let mut raw = (self.store)().map_err(|e| e.code())?.key;
        scaas_matrix::testing::seed_session(&dir, &mut raw, homeserver, user, device, token)
            .await
            .map_err(c)
    }
}
