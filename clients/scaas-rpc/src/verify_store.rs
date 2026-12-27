// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Two adapters of [`crate::verify::Mailbox`] (VS-0036): `Memory`, a process's own (tests), and `Dir`, rows as files in one directory
//! that local processes share (feature `verify-dir`, never on wasm32). Each reads a row within its bound and its nesting before it
//! parses it, and keeps its bytes as they came. UNAUDITED.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::FailureKind;
use crate::verify::{
    encoding, nested_within, request_head, result_head, whole, Encoding, Mailbox, StoreFuture,
    StoreReply, VerifyStore, DEPTH, FRAMING, REQUEST_DEPTH, RESULT_MAX,
};

type W = [u8; 32];

/// Unix seconds.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// What a store admits, whatever keeps it.
#[derive(Clone)]
pub struct StoreLimits {
    /// the most bytes of a request row in each encoding (VS-0005's row bound at the served `sig_max`)
    pub request_json: usize,
    pub request_abi: usize,
    /// how far ahead a request row's `expiresAt` may lie: at or above the deployment's `request_max_secs`
    pub request_max_secs: u64,
    pub clock: Clock,
}

impl StoreLimits {
    /// A request row's verifier and expiry.
    fn request(&self, row: &[u8], as_: Encoding) -> Result<(W, u64), FailureKind> {
        let max = match as_ {
            Encoding::Json => self.request_json,
            Encoding::Abi => self.request_abi,
        };
        bounded(row, as_, max, REQUEST_DEPTH)?;
        let (verifier, until) = request_head(row, as_).ok_or(FailureKind::AnswerMalformed)?;
        let now = (self.clock)();
        let live = until > now && until <= now.saturating_add(self.request_max_secs);
        live.then_some((verifier, until))
            .ok_or(FailureKind::RowExpiry)
    }

    /// A result row's writer, request and expiry.
    fn result(&self, row: &[u8], as_: Encoding) -> Result<(W, W, u64), FailureKind> {
        bounded(row, as_, RESULT_MAX + FRAMING, DEPTH)?;
        let head = result_head(row, as_).ok_or(FailureKind::AnswerMalformed)?;
        let live = head.2 > (self.clock)();
        live.then_some(head).ok_or(FailureKind::RowExpiry)
    }
}

/// The bound and the nesting, before anything is parsed.
fn bounded(row: &[u8], as_: Encoding, max: usize, depth: usize) -> Result<(), FailureKind> {
    if row.len() > max {
        return Err(FailureKind::AnswerTooLarge);
    }
    if encoding(row) != as_ {
        return Err(FailureKind::AnswerMalformed);
    }
    match as_ {
        Encoding::Json => nested_within(row, depth),
        Encoding::Abi => Ok(()),
    }
}

/// `items` as a JSON array, one chunk each.
fn array(items: Vec<Vec<u8>>) -> StoreReply {
    let first = |i: usize| if i == 0 { b"[" } else { b"," };
    let end = if items.is_empty() { "[]" } else { "]" };
    let items = items.into_iter().enumerate();
    let mut chunks: Vec<_> = items
        .map(|(i, b)| Ok([&first(i)[..], &b].concat()))
        .collect();
    chunks.push(Ok(end.into()));
    Box::pin(futures::stream::iter(chunks))
}

/// A listing, the rows that expire first before the others: what is over a reader's `list_max` waits for them.
fn listing(mut rows: Vec<(u64, W)>) -> StoreReply {
    rows.sort_unstable();
    let row = |(until, id): (u64, W)| {
        format!(r#"{{"rowId":"0x{}","expiresAt":"{until}"}}"#, hex(&id)).into_bytes()
    };
    array(rows.into_iter().map(row).collect())
}

fn hex(b: &W) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

type Kept = (Vec<u8>, Encoding);

#[derive(Default)]
struct Shelves {
    /// a row's id: its expiry, its verifier, itself
    requests: BTreeMap<W, (u64, W, Kept)>,
    /// `(writer, requestId)`: each row with its expiry
    results: BTreeMap<(W, W), Vec<(u64, Kept)>>,
}

/// Who a handle is.
#[derive(Clone, Copy)]
enum Access {
    /// the store has no credentials
    Open,
    Stranger,
    Signer(W),
}

/// The store of one process. Its clones are handles on the same rows.
#[derive(Clone)]
pub struct Memory {
    limits: StoreLimits,
    shelves: Arc<Mutex<Shelves>>,
    access: Access,
}

impl Memory {
    /// A store without credentials: it cannot tell its writers apart, so it keeps every result row put under a key.
    pub fn new(limits: StoreLimits) -> Self {
        Self {
            limits,
            shelves: Arc::default(),
            access: Access::Open,
        }
    }

    /// A store with credentials, as a stranger holds it.
    pub fn with_credentials(limits: StoreLimits) -> Self {
        Self {
            access: Access::Stranger,
            ..Self::new(limits)
        }
    }

    /// The same store in the hands of the signer `ua`.
    pub fn signer(&self, ua: W) -> Self {
        Self {
            access: Access::Signer(ua),
            ..self.clone()
        }
    }

    /// The rows still live.
    fn live(&self) -> MutexGuard<'_, Shelves> {
        let now = (self.limits.clock)();
        // a poisoned lock is a panic of another handle between two whole writes: the rows are whole
        let mut s = self.shelves.lock().unwrap_or_else(|e| e.into_inner());
        s.requests.retain(|_, r| r.0 > now);
        s.results.retain(|_, rows| {
            rows.retain(|r| r.0 > now);
            !rows.is_empty()
        });
        s
    }

    fn may(&self, ua: Option<&W>) -> Result<(), FailureKind> {
        match self.access {
            Access::Open => Ok(()),
            Access::Signer(own) if ua.is_none_or(|ua| *ua == own) => Ok(()),
            _ => Err(FailureKind::NoCredential),
        }
    }
}

impl VerifyStore for Memory {
    fn put_request<'a>(&'a self, row: &'a [u8], as_: Encoding) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let (verifier, until) = self.limits.request(row, as_)?;
            let kept = (until, verifier, (row.to_vec(), as_));
            self.live().requests.insert(scaas_ua::keccak256(row), kept);
            Ok(())
        })
    }

    fn results<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply> {
        Box::pin(async move {
            let s = self.live();
            let rows = s.results.get(&(*writer, *id));
            Ok(match rows.map(Vec::as_slice) {
                None => array(vec![]),
                Some([(_, (row, _))]) => whole(row.clone()),
                // a collection reply is JSON: a row of the other encoding has no form in it
                Some(rows) => {
                    let json = rows.iter().filter(|r| r.1 .1 == Encoding::Json);
                    array(json.map(|r| r.1 .0.clone()).collect())
                }
            })
        })
    }
}

impl Mailbox for Memory {
    fn list_requests<'a>(&'a self, verifier: &'a W) -> StoreFuture<'a, StoreReply> {
        Box::pin(async move {
            let s = self.live();
            let own = s.requests.iter().filter(|(_, r)| r.1 == *verifier);
            Ok(listing(own.map(|(id, r)| (r.0, *id)).collect()))
        })
    }

    fn request<'a>(&'a self, row_id: &'a W) -> StoreFuture<'a, Option<(StoreReply, Encoding)>> {
        Box::pin(async move {
            let row = self.live().requests.get(row_id).map(|r| r.2.clone());
            Ok(row.map(|(b, as_)| (whole(b), as_)))
        })
    }

    fn delete_request<'a>(&'a self, row_id: &'a W) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let mut s = self.live();
            self.may(s.requests.get(row_id).map(|r| &r.1))?;
            s.requests.remove(row_id);
            Ok(())
        })
    }

    fn put_result<'a>(&'a self, row: &'a [u8], as_: Encoding) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let (writer, id, until) = self.limits.result(row, as_)?;
            self.may(Some(&writer))?;
            let mut s = self.live();
            let rows = s.results.entry((writer, id)).or_default();
            let there = match self.access {
                Access::Open => rows.iter().any(|r| r.1 .0 == row),
                _ => !rows.is_empty(),
            };
            if !there {
                rows.push((until, (row.to_vec(), as_)));
            }
            Ok(())
        })
    }

    fn delete_result<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.may(Some(writer))?;
            self.live().results.remove(&(*writer, *id));
            Ok(())
        })
    }
}

#[cfg(all(feature = "verify-dir", not(target_arch = "wasm32")))]
pub use dir::Dir;

#[cfg(all(feature = "verify-dir", not(target_arch = "wasm32")))]
mod dir {
    use super::*;
    use std::fs::{self, File};
    use std::io::{ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// How long a file a process was writing when it stopped is kept.
    const UNFINISHED: u64 = 3_600;
    /// Such a file's name begins with it.
    const PART: &str = "part.";

    /// Rows as files in one directory that the processes of one machine share. It has no credentials of its own: who may write,
    /// replace or delete a row is what the directory's permissions say, so it is for processes that trust each other. It can delete,
    /// and deletes what has expired. A row is `<verifier>-<rowId>` under `requests` or `<writer>-<requestId>` under `results`, its
    /// file's modification time its `expiresAt`.
    // ponytail: every call reads the directory's names and blocks its thread on the disk; a store of many thousand rows is a database's
    pub struct Dir {
        limits: StoreLimits,
        requests: PathBuf,
        results: PathBuf,
    }

    fn disk(_: std::io::Error) -> FailureKind {
        FailureKind::Transport
    }

    fn at(until: u64) -> Result<SystemTime, FailureKind> {
        let t = UNIX_EPOCH.checked_add(Duration::from_secs(until));
        t.ok_or(FailureKind::RowExpiry)
    }

    /// `<a>-<b>`, the two words of a row's name.
    fn words(name: &str) -> Option<(W, W)> {
        let word = |s: &str| -> Option<W> {
            let low = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
            if s.len() != 64 || !s.as_bytes().iter().all(low) {
                return None;
            }
            let byte = |i: usize| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok();
            let bytes: Option<Vec<u8>> = (0..32).map(byte).collect();
            bytes?.try_into().ok()
        };
        let (a, b) = name.split_once('-')?;
        Some((word(a)?, word(b)?))
    }

    struct Row {
        path: PathBuf,
        name: (W, W),
        until: u64,
    }

    impl Dir {
        pub fn open(root: &Path, limits: StoreLimits) -> std::io::Result<Self> {
            let [requests, results] = ["requests", "results"].map(|d| root.join(d));
            fs::create_dir_all(&requests)?;
            fs::create_dir_all(&results)?;
            Ok(Self {
                limits,
                requests,
                results,
            })
        }

        /// The live rows of `dir`; what has expired is deleted.
        fn live(&self, dir: &Path) -> Result<Vec<Row>, FailureKind> {
            let now = (self.limits.clock)();
            let mut rows = vec![];
            for f in fs::read_dir(dir).map_err(disk)? {
                let f = f.map_err(disk)?;
                // a file another process deletes meanwhile is no row; nor is what is no file
                let Ok(m) = f.metadata() else { continue };
                if !m.is_file() {
                    continue;
                }
                let until = m.modified().map_err(disk)?;
                let until = until.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
                let file = f.file_name();
                let file = file.to_str().unwrap_or_default();
                let name = words(file);
                let kept = match name {
                    Some(_) => until,
                    None if file.starts_with(PART) => until.saturating_add(UNFINISHED),
                    // not this store's file
                    None => continue,
                };
                if kept <= now {
                    let _ = fs::remove_file(f.path());
                } else if let Some(name) = name {
                    rows.push(Row {
                        path: f.path(),
                        name,
                        until,
                    });
                }
            }
            Ok(rows)
        }

        /// The row's bytes, whole or not at all: nothing where the name is taken, whoever took it.
        fn create(
            &self,
            dir: &Path,
            name: (&W, &W),
            until: u64,
            row: &[u8],
        ) -> Result<(), FailureKind> {
            static MADE: AtomicU64 = AtomicU64::new(0);
            let until = at(until)?;
            self.live(dir)?;
            let n = MADE.fetch_add(1, Ordering::Relaxed);
            let part = dir.join(format!("{PART}{}.{n}", std::process::id()));
            let written = File::create(&part).and_then(|mut f| {
                f.write_all(row)?;
                f.set_modified(until)?;
                f.sync_all()?;
                let there =
                    fs::hard_link(&part, dir.join(format!("{}-{}", hex(name.0), hex(name.1))));
                there.or_else(|e| match e.kind() {
                    ErrorKind::AlreadyExists => Ok(()),
                    _ => Err(e),
                })
            });
            let _ = fs::remove_file(&part);
            written.map_err(disk)
        }

        /// A file's bytes, no more than `max`.
        fn read(&self, path: &Path, max: usize) -> Result<Option<Vec<u8>>, FailureKind> {
            let f = match File::open(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                f => f.map_err(disk)?,
            };
            let mut b = vec![];
            f.take(max as u64 + 1).read_to_end(&mut b).map_err(disk)?;
            if b.len() > max {
                return Err(FailureKind::AnswerTooLarge);
            }
            Ok(Some(b))
        }

        fn delete(&self, dir: &Path, own: impl Fn(&(W, W)) -> bool) -> Result<(), FailureKind> {
            for r in self.live(dir)?.into_iter().filter(|r| own(&r.name)) {
                match fs::remove_file(&r.path) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return Err(disk(e)),
                    _ => {}
                }
            }
            Ok(())
        }
    }

    impl VerifyStore for Dir {
        fn put_request<'a>(&'a self, row: &'a [u8], as_: Encoding) -> StoreFuture<'a, ()> {
            Box::pin(async move {
                let (verifier, until) = self.limits.request(row, as_)?;
                let id = scaas_ua::keccak256(row);
                self.create(&self.requests, (&verifier, &id), until, row)
            })
        }

        fn results<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply> {
            Box::pin(async move {
                let rows = self.live(&self.results)?;
                let Some(r) = rows.iter().find(|r| r.name == (*writer, *id)) else {
                    return Ok(array(vec![]));
                };
                let row = self.read(&r.path, RESULT_MAX + FRAMING)?;
                Ok(row.map_or_else(|| array(vec![]), whole))
            })
        }
    }

    impl Mailbox for Dir {
        fn list_requests<'a>(&'a self, verifier: &'a W) -> StoreFuture<'a, StoreReply> {
            Box::pin(async move {
                let rows = self.live(&self.requests)?;
                let own = rows.iter().filter(|r| r.name.0 == *verifier);
                Ok(listing(own.map(|r| (r.until, r.name.1)).collect()))
            })
        }

        fn request<'a>(&'a self, row_id: &'a W) -> StoreFuture<'a, Option<(StoreReply, Encoding)>> {
            Box::pin(async move {
                let rows = self.live(&self.requests)?;
                let Some(r) = rows.iter().find(|r| r.name.1 == *row_id) else {
                    return Ok(None);
                };
                let max = self.limits.request_json.max(self.limits.request_abi);
                let row = self.read(&r.path, max)?;
                // its first byte tells the encoding, which `put_request` held it to
                Ok(row.map(|b| {
                    let as_ = encoding(&b);
                    (whole(b), as_)
                }))
            })
        }

        fn delete_request<'a>(&'a self, row_id: &'a W) -> StoreFuture<'a, ()> {
            Box::pin(async move { self.delete(&self.requests, |n| n.1 == *row_id) })
        }

        fn put_result<'a>(&'a self, row: &'a [u8], as_: Encoding) -> StoreFuture<'a, ()> {
            Box::pin(async move {
                let (writer, id, until) = self.limits.result(row, as_)?;
                self.create(&self.results, (&writer, &id), until, row)
            })
        }

        fn delete_result<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, ()> {
            Box::pin(async move { self.delete(&self.results, |n| *n == (*writer, *id)) })
        }
    }
}
