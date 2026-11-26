// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner: executes the App's commands against the SDK, each call spawned on the runtime, its result sent back as a
//! [`Msg`] (one per command); the event loop never awaits an SDK call (spec §3). It holds the SDK objects the App names by id:
//! a new seed's `SeedBackup`, until its check passed; a prepared operation's `Prepared`, which `op quote` and `op submit` take
//! as it is (nothing rebuilt; plan T5). UNAUDITED.

use crate::app::{Cmd, Msg};
use crate::input::secret::Sec;
use crate::vm::review::Shown;
use scaas_rpc::{FailureKind, RpcError};
use scaas_sdk::op::Prepared;
use scaas_sdk::vault::{
    ConfirmRemove, ConfirmRemoveUnbacked, Generate, ImportWords, Remove, SeedBackup, Unlock,
};
use scaas_sdk::{Sdk, SdkError};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::mpsc::UnboundedSender;

type Backups = Arc<Mutex<HashMap<String, Arc<SeedBackup>>>>;
// ponytail: one entry per prepared value until its submit returns an id; a review left unsubmitted stays (it holds no
// secret and nothing signed); drop them on lock if the count matters
type Prepareds = Arc<Mutex<HashMap<String, Arc<Prepared>>>>;

pub struct Runner {
    sdk: Arc<Sdk>,
    tx: UnboundedSender<Msg>,
    backups: Backups,
    prepared: Prepareds,
    /// the test hooks' count of operation commands run (prepare, submit)
    #[cfg(feature = "test-hooks")]
    pub ops: Arc<std::sync::atomic::AtomicUsize>,
}

/// What an error says beyond its code (spec §7, §11): a node's own refusal, the endpoints a read's list named as failed.
type Said = (Option<(String, Option<String>)>, Vec<(usize, FailureKind)>);

fn said(e: &SdkError) -> Option<Said> {
    let SdkError::Rpc(e) = e else { return None };
    match e {
        RpcError::NodeRefused { code, detail, .. } => {
            Some((Some((code.clone(), detail.clone())), vec![]))
        }
        RpcError::EndpointAllFailed { last: Some(f), .. } => {
            Some((None, vec![(f.endpoint, f.kind)]))
        }
        RpcError::EndpointNoMajority { failures, .. } => Some((
            None,
            failures.iter().map(|f| (f.endpoint, f.kind)).collect(),
        )),
        _ => None,
    }
}

/// A prepared value kept, and what it shows.
fn keep(m: &Prepareds, r: Result<Arc<Prepared>, &'static str>) -> Result<Shown, &'static str> {
    let p = r?;
    let shown = Shown {
        id: p.id(),
        chain: p.chain(),
        entry: p.entry(),
        fields: p.review(),
        signer: p.signer(),
        expires_at: p.expires_at(),
        opaque: p.opaque(),
    };
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(shown.id.clone(), p);
    Ok(shown)
}

fn held(m: &Prepareds, id: &str) -> Result<Arc<Prepared>, &'static str> {
    m.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(id)
        .cloned()
        .ok_or("PreparedUnknown")
}

fn backup(b: &Backups, seed: &str) -> Result<Arc<SeedBackup>, &'static str> {
    b.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(seed)
        .cloned()
        .ok_or("Argument")
}

impl Runner {
    pub fn new(sdk: Arc<Sdk>, tx: UnboundedSender<Msg>) -> Runner {
        Runner {
            sdk,
            tx,
            backups: Arc::default(),
            prepared: Arc::default(),
            #[cfg(feature = "test-hooks")]
            ops: Arc::default(),
        }
    }

    /// A command other than the event loop's own ([`Cmd::local`]), spawned; its result comes back as one `Msg`.
    pub fn run(&self, c: Cmd) {
        if c.local() {
            return;
        }
        #[cfg(feature = "test-hooks")]
        if matches!(
            c,
            Cmd::WalletPrepareTransfer { .. }
                | Cmd::WalletPreparePay { .. }
                | Cmd::WalletPrepareCancelNonce { .. }
                | Cmd::OpSubmit { .. }
                | Cmd::OpResend { .. }
        ) {
            let n = self.ops.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if let Some(f) = std::env::var_os("SCAAS_TUI_TEST_OPS") {
                let _ = std::fs::write(f, format!("ops={n}\n"));
            }
        }
        let (tx, backups, prepared) =
            (self.tx.clone(), self.backups.clone(), self.prepared.clone());
        let op = self.sdk.op();
        let v = self.sdk.vault();
        let (acc, w) = (self.sdk.account(), self.sdk.wallet());
        // a read's endpoint failures name endpoints of this chain's RPC list
        let chain = match &c {
            Cmd::AccountMarks { chain, .. }
            | Cmd::WalletTokens { chain, .. }
            | Cmd::WalletBalances { chain, .. }
            | Cmd::WalletHistory { chain, .. } => Some(chain.clone()),
            _ => None,
        };
        tokio::spawn(async move {
            let mut seen = None;
            let mut code = |e: SdkError| {
                if let Some(x) = said(&e) {
                    seen = Some(x);
                }
                e.code()
            };
            let m = match c {
                Cmd::Exit(_) | Cmd::Overwrite | Cmd::Purge | Cmd::Copy(_) => return,
                Cmd::VaultSeeds => Msg::Seeds(v.seeds().await.map_err(&mut code)),
                // the SDK's `SeedLocked` events bring the list up to date
                Cmd::VaultLockAll => {
                    v.lock_all().await;
                    Msg::Locked
                }
                Cmd::VaultLock { seed } => {
                    v.lock(seed).await;
                    Msg::Locked
                }
                Cmd::VaultUnlock { seed, passphrase } => {
                    let r = v
                        .unlock(seed.clone(), Unlock::Passphrase(passphrase.0))
                        .await;
                    Msg::Unlocked(seed, r.map_err(&mut code))
                }
                Cmd::VaultOpenHidden {
                    seed,
                    passphrase,
                    bip39,
                } => {
                    let r = v
                        .open_hidden(seed.clone(), Unlock::Passphrase(passphrase.0), bip39.0)
                        .await;
                    Msg::Hidden(seed, r.map(|s| s.id).map_err(&mut code))
                }
                Cmd::VaultGenerate { label, passphrase } => {
                    let req = Generate {
                        label,
                        vault_passphrase: passphrase.0,
                    };
                    Msg::Generated(match v.generate(req).await {
                        Ok(n) => {
                            backups
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(n.info.id.clone(), n.backup);
                            Ok(n.info)
                        }
                        Err(e) => Err(code(e)),
                    })
                }
                Cmd::VaultImportWords {
                    label,
                    words,
                    passphrase,
                } => {
                    let req = ImportWords {
                        label,
                        words: words.0,
                        vault_passphrase: passphrase.0,
                    };
                    Msg::Imported(v.import_words(req).await.map_err(&mut code))
                }
                Cmd::VaultWordInList { field, word } => {
                    Msg::WordInList(field, v.word_in_list(word.0))
                }
                Cmd::VaultConfirmBackup { seed } => {
                    let r = v.confirm_backup(seed.clone()).await.map_err(&mut code);
                    if r.is_ok() {
                        backups
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&seed);
                    }
                    Msg::Confirmed(r)
                }
                Cmd::VaultRemove { seed, unbacked } => {
                    let req = Remove {
                        seed,
                        confirm: ConfirmRemove {},
                        unbacked: unbacked.then_some(ConfirmRemoveUnbacked {}),
                    };
                    Msg::Removed(v.remove(req).await.map_err(&mut code))
                }
                Cmd::BackupReveal { seed } => {
                    let r = backup(&backups, &seed)
                        .and_then(|b| b.reveal().map_err(&mut code))
                        .map(Sec);
                    Msg::Revealed(seed, r)
                }
                Cmd::BackupChallenge { seed } => {
                    let r = backup(&backups, &seed).and_then(|b| b.challenge().map_err(&mut code));
                    Msg::Challenge(seed, r)
                }
                Cmd::BackupVerify { seed, answers } => {
                    let r = backup(&backups, &seed)
                        .and_then(|b| b.verify(answers.0).map_err(&mut code));
                    Msg::Verified(seed, r)
                }
                Cmd::AccountAccounts { seed } => Msg::Accounts {
                    r: acc.accounts(seed.clone()).await.map_err(&mut code),
                    seed,
                    chain: None,
                },
                Cmd::AccountMarks { seed, chain } => Msg::Accounts {
                    r: acc
                        .marks(seed.clone(), chain.clone())
                        .await
                        .map_err(&mut code),
                    seed,
                    chain: Some(chain),
                },
                Cmd::WalletTokens { chain, with_index } => Msg::Tokens {
                    r: w.tokens(chain.clone(), with_index).await.map_err(&mut code),
                    chain,
                },
                Cmd::WalletBalances { id, chain } => Msg::Balances {
                    r: w.balances(id.clone(), chain.clone())
                        .await
                        .map_err(&mut code),
                    id,
                    chain,
                },
                Cmd::WalletPrepareTransfer { seed, req } => Msg::Prepared {
                    r: keep(&prepared, w.prepare_transfer(*req).await.map_err(&mut code)),
                    seed,
                },
                Cmd::WalletPreparePay { seed, req } => Msg::Prepared {
                    r: keep(&prepared, w.prepare_pay(*req).await.map_err(&mut code)),
                    seed,
                },
                Cmd::WalletPrepareCancelNonce { seed, req } => Msg::Prepared {
                    r: keep(
                        &prepared,
                        w.prepare_cancel_nonce(*req).await.map_err(&mut code),
                    ),
                    seed,
                },
                Cmd::OpResume => Msg::Resumed(op.resume().await.map_err(&mut code)),
                Cmd::OpState { op: id } => Msg::OpRead {
                    r: op.state(id.clone()).await.map_err(&mut code),
                    op: id,
                },
                // the first page's operations only (`ops`): one item of the logs is the least `limit`
                Cmd::WalletHistory { account, chain } => Msg::History {
                    r: w.history(account.clone(), chain.clone(), None, 1)
                        .await
                        .map(|p| p.ops)
                        .map_err(&mut code),
                    account,
                    chain,
                },
                Cmd::OpResend { op: id, quote } => Msg::Resent {
                    r: op.resend(id.clone(), *quote).await.map_err(&mut code),
                    op: id,
                },
                Cmd::OpQuote { id, path, serial } => {
                    let r = match held(&prepared, &id) {
                        Ok(p) => op.quote(p, path).await.map_err(&mut code),
                        Err(c) => Err(c),
                    };
                    Msg::Quoted { id, serial, r }
                }
                Cmd::OpSubmit { id, quote } => {
                    let (chain, entry, r) = match held(&prepared, &id) {
                        Ok(p) => (
                            p.chain(),
                            p.entry(),
                            op.submit(p, *quote).await.map_err(&mut code),
                        ),
                        Err(c) => (String::new(), String::new(), Err(c)),
                    };
                    if r.is_ok() {
                        prepared
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&id);
                    }
                    Msg::Submitted {
                        id,
                        chain,
                        entry,
                        r,
                    }
                }
            };
            if let Some((node, failed)) = seen {
                let _ = tx.send(Msg::Seen {
                    chain,
                    node,
                    failed,
                });
            }
            let _ = tx.send(m);
        });
    }

    /// Every seed locked (before any exit, at `SIGTSTP`).
    pub async fn lock_all(&self) {
        self.sdk.vault().lock_all().await;
    }

    /// How many seeds are unlocked now (the test hooks' report).
    pub async fn unlocked(&self) -> usize {
        let seeds = self.sdk.vault().seeds().await.unwrap_or_default();
        seeds.iter().filter(|s| s.unlocked).count()
    }

    /// A result sent back to the App (a test hook's fake `Internal` comes this way).
    pub fn reply(&self, m: Msg) {
        let _ = self.tx.send(m);
    }
}
