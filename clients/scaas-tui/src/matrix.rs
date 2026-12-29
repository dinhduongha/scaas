// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's Matrix client (plan T14 part B1, CLI-TUI-0031; owner rulings 2026-11-27 G1-G7; feature `pqchat`): the one
//! `scaas-matrix` client of this process (G6: this repository's crate, never scaas-app's), opened for a UA row of an unlocked
//! seed from the profile's sealed session, or by a password login; then `pqchat-core` attached to its transport and told of
//! the bound rooms. The crate's defaults are kept: private read receipts, no typing notice, presence offline, no pusher (the
//! TUI never turns one on). The client is closed (and `pqchat-core` detached first) at the seed's lock, at every lock and at
//! exit. Matrix errors cross as their codes. No Matrix logic here: every call is the crate's. UNAUDITED.

use crate::input::secret::Sec;
use crate::vm::chat::{Session, DEVICE};
use pqchat_core::PqChat;
use scaas_matrix::{Login, MatrixClient, MatrixError, Options, RoomFilter, RoomRow, StoreKey};
use scaas_sdk::app_core::{AppCore, AppDesc, AppKeyUsage, AppNonce};
use scaas_sdk::op::KeyRef;
use scaas_sdk::Sdk;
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

/// The temporary store key's scope (its own app id and label prefix; T15 removes it with the function below).
const APP_ID: &str = "0x73636161732d747569206d61747269782073746f7265206b6579202874656d70";
const LABEL: &str = "scaas-tui/v1/matrix-store/";
/// The sealed item's name in a UA's Matrix directory.
const SEALED: &str = "store-key.sealed";

/// What an open reports: the Matrix user, the PqChat rooms `pqchat-core` told the transport of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub user: String,
    pub bound: usize,
}

/// The Matrix client of this process and where its profiles live.
pub struct Matrix {
    core: Arc<AppCore>,
    base: PathBuf,
    client: Mutex<Option<Arc<MatrixClient>>>,
    pump: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// the UA whose client is open (its key and UA): whose PqChat sessions the list shows (plan B2)
    me: Mutex<Option<pqchat_core::session::Me>>,
}

fn lk<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The Matrix store key, TEMPORARY (owner G7): 32 random bytes kept as a sealed item in the TUI's data directory, sealed by
/// the SDK under a key derived from the UA's app root (`AppCore::app_root_key`, `derive`, `seal` / `open`), so it opens only
/// with the seed unlocked. T15 replaces this one function with the user profile's sealed item (CLI-UPR, CLI-MTX-0003); nothing
/// else in the TUI knows where the key comes from.
pub fn matrix_store_key_temporary(core: &AppCore, account: &KeyRef, dir: &Path) -> R<StoreKey> {
    let mut raw = store_key_raw(core, account, dir)?;
    Ok(StoreKey::from_bytes(&mut raw))
}

/// The temporary store key's 32 bytes (read from its sealed item, or made and sealed on the first open).
fn store_key_raw(core: &AppCore, account: &KeyRef, dir: &Path) -> R<zeroize::Zeroizing<[u8; 32]>> {
    let KeyRef::Ua { seed, .. } = account else {
        return Err("Argument");
    };
    let sdk = |e: scaas_sdk::SdkError| e.code();
    let root = core.app_root_key(account.clone()).map_err(sdk)?;
    let k = core
        .derive(
            vec![root],
            vec![],
            format!("{LABEL}key").into_bytes(),
            vec![],
            AppKeyUsage::Data,
            false,
        )
        .map_err(sdk)?;
    let aad = LABEL.as_bytes().to_vec();
    let file = dir.join(SEALED);
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    match std::fs::read(&file) {
        Ok(ct) => {
            let pt = core.open(k, AppNonce::Random, aad, ct).map_err(sdk)?;
            pt.with(|b| {
                (b.len() == 32)
                    .then(|| raw.copy_from_slice(b))
                    .ok_or("MatrixStore")
            })?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let fresh = zeroize::Zeroizing::new(core.random_bytes(seed, 32).map_err(sdk)?);
            if fresh.len() != 32 {
                return Err("MatrixStore");
            }
            raw.copy_from_slice(&fresh);
            let ct = core
                .seal(k, AppNonce::Random, aad, fresh.to_vec())
                .map_err(sdk)?;
            write_private(dir, &file, &ct)?;
        }
        Err(_) => return Err("MatrixStore"),
    }
    Ok(raw)
}

/// `bytes` written to `file` (mode 0600 in a 0700 directory), whole or not at all.
fn write_private(dir: &Path, file: &Path, bytes: &[u8]) -> R<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let bad = |_| "MatrixStore";
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(bad)?;
    let tmp = dir.join(format!("{SEALED}.new"));
    let mut f = std::fs::File::options()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(bad)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(bad)?;
    std::fs::rename(&tmp, file).map_err(bad)
}

impl Matrix {
    /// The Matrix client holder over `sdk`; each UA's profile directory under `base`.
    pub fn new(sdk: &Arc<Sdk>, base: PathBuf) -> R<Matrix> {
        let core = AppCore::new(
            sdk.clone(),
            AppDesc {
                app_id: Some(APP_ID.into()),
                name: "scaas-tui Matrix store key (temporary)".into(),
                class: None,
                labels: vec![LABEL.into()],
            },
        )
        .map_err(|e| e.code())?;
        Ok(Matrix {
            core,
            base,
            client: Mutex::new(None),
            pump: Mutex::new(None),
            me: Mutex::new(None),
        })
    }

    /// A UA's Matrix profile directory.
    pub fn dir(&self, ua: &str) -> PathBuf {
        self.base.join(ua.to_ascii_lowercase())
    }

    pub fn client(&self) -> R<Arc<MatrixClient>> {
        lk(&self.client).clone().ok_or("MatrixSession")
    }

    /// The UA's client opened: from its sealed session, or (`login` given) by the password when no session opens. Then the
    /// sync started (presence offline), `pqchat-core` attached to its transport and told of its bound rooms, and each update
    /// sent through `updates`.
    pub async fn open(
        &self,
        account: &KeyRef,
        ua: &str,
        login: Option<(String, String, Sec)>,
        pq: Option<&PqChat>,
        updates: impl Fn(scaas_matrix::Update) + Send + 'static,
    ) -> R<Opened> {
        self.close(pq).await;
        let dir = self.dir(ua);
        let key = || matrix_store_key_temporary(&self.core, account, &dir);
        let opts = Options { hidden: false };
        let restored = MatrixClient::restore(&dir, key()?, opts).await;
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
                MatrixClient::login_password(&dir, Some(key()?), opts, login)
                    .await
                    .map_err(c)?
            }
        };
        let client = Arc::new(client);
        client.start_sync();
        let user = client.user_id().unwrap_or_default();
        *lk(&self.client) = Some(client.clone());
        *lk(&self.me) = Some(pqchat_core::session::Me {
            key: account.clone(),
            ua: ua.into(),
        });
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

    /// The client closed: `pqchat-core` detached first, the sync and the update pump stopped, the profile directory free.
    pub async fn close(&self, pq: Option<&PqChat>) {
        if let Some(pq) = pq {
            pq.detach_matrix();
        }
        let pump = lk(&self.pump).take();
        if let Some(h) = pump {
            h.abort();
        }
        *lk(&self.me) = None;
        let client = lk(&self.client).take();
        if let Some(m) = client {
            m.close().await;
        }
    }

    pub fn is_open(&self) -> bool {
        lk(&self.client).is_some()
    }

    /// The open UA's PqChat sessions found from contract state (`pqchat-core`'s recovery: the factory's instances, each
    /// one's `sessionsOf`), each with its consent on this device: the pending ones listed before the Matrix invites, a
    /// declined one not listed (plan B2). Nothing is opened, joined or written (CLI-PQC-0008). No `pqchat-core`: none.
    pub async fn pending_preview(&self, pq: Option<&PqChat>) -> R<Vec<Session>> {
        let me = lk(&self.me).clone();
        let (Some(pq), Some(me)) = (pq, me) else {
            return Ok(vec![]);
        };
        let found = pq.sessions(&me).await.map_err(|e| e.code())?;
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

    /// The Matrix rooms (G1: `RoomFilter::Matrix` only; PqChat rooms never listed as rooms).
    pub async fn rooms(&self) -> R<Vec<RoomRow>> {
        Ok(self.client()?.rooms(RoomFilter::Matrix).await)
    }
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
/// login seals it (`scaas-matrix`'s `testing::seed_session`), under this TUI's store key, so a test opens a client offline.
#[cfg(feature = "test-hooks")]
impl Matrix {
    pub async fn seed_session_for_test(
        &self,
        account: &KeyRef,
        ua: &str,
        homeserver: &str,
        user: &str,
        device: &str,
        token: &str,
    ) -> R<()> {
        let dir = self.dir(ua);
        let mut raw = store_key_raw(&self.core, account, &dir)?;
        scaas_matrix::testing::seed_session(&dir, &mut raw, homeserver, user, device, token)
            .await
            .map_err(c)
    }
}
