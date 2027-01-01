// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! VS-0036: what every adapter of [`Mailbox`] guarantees, run on each one there is, and what a reader takes of a store that lies. A
//! later adapter is one more [`Backend`] here.
#![cfg(feature = "verify-dir")]

use scaas_rpc::verify::{
    listed, request_row, results, Encoding, ListedRow, Mailbox, StoreFuture, StoreReply,
    VerifyStore, RESULT_MAX,
};
use scaas_rpc::verify_store::{Dir, Memory, StoreLimits};
use scaas_rpc::FailureKind;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

type W = [u8; 32];

const NOW: u64 = 1_800_000_000;
const WINDOW: u64 = 600;
const ROW_MAX: usize = 4_096;
const VERIFIER: W = [0xa1; 32];
const OTHER: W = [0xb2; 32];
const ID: W = [0x1d; 32];

fn hex(b: &[u8]) -> String {
    b.iter().fold("0x".into(), |s, b| format!("{s}{b:02x}"))
}

// ------------------------------------------------------------------ the adapters

/// A store under test, in the hands of the signer [`VERIFIER`], and its clock.
struct Backend {
    name: &'static str,
    store: Box<dyn Mailbox>,
    now: Arc<AtomicU64>,
    dir: Option<PathBuf>,
}

impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.dir.as_ref().map(std::fs::remove_dir_all);
    }
}

fn limits(now: &Arc<AtomicU64>) -> StoreLimits {
    let now = now.clone();
    StoreLimits {
        request_json: ROW_MAX,
        request_abi: ROW_MAX / 2,
        request_max_secs: WINDOW,
        clock: Arc::new(move || now.load(SeqCst)),
    }
}

fn fresh_dir() -> PathBuf {
    static MADE: AtomicU64 = AtomicU64::new(0);
    let name = format!(
        "verify-store-{}-{}",
        std::process::id(),
        MADE.fetch_add(1, SeqCst)
    );
    std::env::temp_dir().join(name)
}

fn backends() -> Vec<Backend> {
    let clocks = [(); 3].map(|()| Arc::new(AtomicU64::new(NOW)));
    let dir = fresh_dir();
    let [a, b, c] = clocks;
    vec![
        Backend {
            name: "memory",
            store: Box::new(Memory::new(limits(&a))),
            now: a,
            dir: None,
        },
        Backend {
            name: "memory with credentials",
            store: Box::new(Memory::with_credentials(limits(&b)).signer(VERIFIER)),
            now: b,
            dir: None,
        },
        Backend {
            name: "dir",
            store: Box::new(Dir::open(&dir, limits(&c)).unwrap()),
            now: c,
            dir: Some(dir),
        },
    ]
}

// ------------------------------------------------------------------ rows

fn request_json(verifier: W, until: u64, salt: u32) -> Vec<u8> {
    let r = json!({"v": 1, "verifier": hex(&verifier), "expiresAt": until.to_string(), "request": {"salt": salt}});
    r.to_string().into_bytes()
}

fn n(x: u64) -> W {
    let mut b = [0; 32];
    b[24..].copy_from_slice(&x.to_be_bytes());
    b
}

fn request_abi(verifier: W, until: u64) -> Vec<u8> {
    [n(32), n(1), verifier, n(until), n(128), n(0)].concat()
}

/// A refusal row of `writer` for `id`, `detail` telling two of one key apart.
fn result_json(writer: W, id: W, until: u64, detail: &str) -> Vec<u8> {
    let refusal = json!({"error": "BUSY", "code": "BUSY", "detail": detail});
    let result = json!({"v": 1, "requestId": hex(&id), "writer": hex(&writer), "outcome": "refusal", "refusal": refusal});
    let r = json!({"v": 1, "requestId": hex(&id), "writer": hex(&writer), "expiresAt": until.to_string(), "result": result});
    r.to_string().into_bytes()
}

fn result_abi(writer: W, id: W, until: u64) -> Vec<u8> {
    [n(32), n(1), id, writer, n(until), n(160), n(0)].concat()
}

fn id_of(row: &[u8]) -> W {
    scaas_ua::keccak256(row)
}

async fn read(s: &dyn Mailbox, id: &W) -> Option<(Vec<u8>, Encoding)> {
    request_row(s, id, |_| ROW_MAX).await.unwrap()
}

/// A reply's bytes, whole.
async fn raw(s: &dyn Mailbox, writer: &W, id: &W) -> Vec<u8> {
    use futures::StreamExt;
    let mut reply = s.results(writer, id).await.unwrap();
    let mut all = vec![];
    while let Some(c) = reply.next().await {
        all.extend(c.unwrap());
    }
    all
}

// ------------------------------------------------------------------ what every adapter guarantees

#[tokio::test]
async fn bytes_and_content_type_kept() {
    for b in backends() {
        let s = &*b.store;
        // bytes a serializer would write otherwise
        let spaced = [
            b" ".to_vec(),
            request_json(VERIFIER, NOW + 60, 1),
            b"\n".to_vec(),
        ]
        .concat();
        let abi = request_abi(VERIFIER, NOW + 120);
        for (row, as_) in [(&spaced, Encoding::Json), (&abi, Encoding::Abi)] {
            s.put_request(row, as_).await.unwrap();
            let kept = read(s, &id_of(row)).await;
            assert_eq!(kept, Some((row.clone(), as_)), "{}", b.name);
        }
        let want = [(&spaced, NOW + 60), (&abi, NOW + 120)].map(|(r, expires_at)| ListedRow {
            row_id: id_of(r),
            expires_at,
        });
        assert_eq!(listed(s, &VERIFIER, 9).await.unwrap(), want, "{}", b.name);
        assert_eq!(listed(s, &OTHER, 9).await.unwrap(), []);
        assert_eq!(read(s, &OTHER).await, None);
        for (id, row, as_) in [
            (ID, result_json(VERIFIER, ID, NOW + 60, "a"), Encoding::Json),
            (OTHER, result_abi(VERIFIER, OTHER, NOW + 60), Encoding::Abi),
        ] {
            s.put_result(&row, as_).await.unwrap();
            assert_eq!(raw(s, &VERIFIER, &id).await, row, "{}", b.name);
        }
    }
}

/// The first stays and the call is well: a writer that stopped before it marked its destination puts its row again.
#[tokio::test]
async fn put_result_is_create_if_absent() {
    for b in backends().split_off(1) {
        let s = &*b.store;
        let first = result_json(VERIFIER, ID, NOW + 60, "first");
        s.put_result(&first, Encoding::Json).await.unwrap();
        let again = result_json(VERIFIER, ID, NOW + 90, "again");
        s.put_result(&again, Encoding::Json).await.unwrap();
        assert_eq!(raw(s, &VERIFIER, &ID).await, first, "{}", b.name);
        s.delete_result(&VERIFIER, &ID).await.unwrap();
        assert_eq!(raw(s, &VERIFIER, &ID).await, b"[]", "{}", b.name);
        s.put_result(&again, Encoding::Json).await.unwrap();
        assert_eq!(raw(s, &VERIFIER, &ID).await, again, "{}", b.name);
    }
}

#[tokio::test]
async fn expired_row_refused_never_listed_never_returned() {
    for b in backends() {
        let s = &*b.store;
        let (row, later) = (
            request_json(VERIFIER, NOW + 60, 1),
            request_json(VERIFIER, NOW + 120, 1),
        );
        let result = result_json(VERIFIER, ID, NOW + 60, "a");
        s.put_request(&row, Encoding::Json).await.unwrap();
        s.put_request(&later, Encoding::Json).await.unwrap();
        s.put_result(&result, Encoding::Json).await.unwrap();
        b.now.store(NOW + 59, SeqCst);
        assert_eq!(listed(s, &VERIFIER, 9).await.unwrap().len(), 2);
        assert!(read(s, &id_of(&row)).await.is_some());
        assert_eq!(raw(s, &VERIFIER, &ID).await, result);
        b.now.store(NOW + 60, SeqCst);
        let left = listed(s, &VERIFIER, 9).await.unwrap();
        assert_eq!(left.len(), 1, "{}", b.name);
        assert_eq!(left[0].row_id, id_of(&later));
        assert_eq!(read(s, &id_of(&row)).await, None, "{}", b.name);
        assert_eq!(raw(s, &VERIFIER, &ID).await, b"[]", "{}", b.name);
        let refused = [
            s.put_request(&row, Encoding::Json).await,
            s.put_result(&result, Encoding::Json).await,
        ];
        assert_eq!(refused, [Err(FailureKind::RowExpiry); 2], "{}", b.name);
    }
}

#[tokio::test]
async fn request_row_a_year_ahead_refused_at_put() {
    for b in backends() {
        let s = &*b.store;
        for until in [NOW + 31_536_000, NOW + WINDOW + 1, u64::MAX] {
            for (row, as_) in [
                (request_json(VERIFIER, until, 1), Encoding::Json),
                (request_abi(VERIFIER, until), Encoding::Abi),
            ] {
                let put = s.put_request(&row, as_).await;
                assert_eq!(put, Err(FailureKind::RowExpiry), "{}", b.name);
            }
        }
        assert_eq!(listed(s, &VERIFIER, 9).await.unwrap(), []);
        let row = request_json(VERIFIER, NOW + WINDOW, 1);
        s.put_request(&row, Encoding::Json).await.unwrap();
    }
}

/// A row over its bound, nested deeper than a request can be, of the other encoding or without its fields; the control is each at its
/// bound.
#[tokio::test]
async fn row_over_its_bound_refused_before_parsing() {
    for b in backends() {
        let s = &*b.store;
        let filled = |mut row: Vec<u8>, len: usize| {
            row.resize(len, b' ');
            row
        };
        let request = |len| filled(request_json(VERIFIER, NOW + 60, 1), len);
        let result = |len| filled(result_json(VERIFIER, ID, NOW + 60, "a"), len);
        s.put_request(&request(ROW_MAX), Encoding::Json)
            .await
            .unwrap();
        s.put_result(&result(RESULT_MAX + 1_024), Encoding::Json)
            .await
            .unwrap();
        // over the bound what follows is no JSON, and it is not looked at
        let broken = |mut row: Vec<u8>| {
            row.push(b'}');
            row
        };
        let long = [
            s.put_request(&broken(request(ROW_MAX)), Encoding::Json)
                .await,
            s.put_request(
                &filled(request_abi(VERIFIER, NOW + 60), ROW_MAX / 2 + 1),
                Encoding::Abi,
            )
            .await,
            s.put_result(&broken(result(RESULT_MAX + 1_024)), Encoding::Json)
                .await,
        ];
        assert_eq!(long, [Err(FailureKind::AnswerTooLarge); 3], "{}", b.name);
        let nested = |deep: usize| {
            let inner = format!("{}{}", "[".repeat(deep - 1), "]".repeat(deep - 1));
            let row = String::from_utf8(request_json(VERIFIER, NOW + 60, 7)).unwrap();
            row.replace(r#"{"salt":7}"#, &inner).into_bytes()
        };
        s.put_request(&nested(7), Encoding::Json).await.unwrap();
        let deep = s.put_request(&nested(8), Encoding::Json).await;
        assert_eq!(deep, Err(FailureKind::AnswerTooDeep), "{}", b.name);
        let malformed = [
            s.put_request(&request_json(VERIFIER, NOW + 60, 2), Encoding::Abi)
                .await,
            s.put_request(&request_abi(VERIFIER, NOW + 60), Encoding::Json)
                .await,
            s.put_request(b"{\"v\": 1}", Encoding::Json).await,
            s.put_result(&result_abi(VERIFIER, ID, NOW + 60)[..150], Encoding::Abi)
                .await,
        ];
        assert_eq!(
            malformed,
            [Err(FailureKind::AnswerMalformed); 4],
            "{}",
            b.name
        );
    }
}

/// `list_max + 1` rows: the reader takes `list_max`, those that expire first; a deleted one lets the last in.
#[tokio::test]
async fn list_max_plus_one_rows_read_one_at_a_time_list_max_returned() {
    for b in backends() {
        let s = &*b.store;
        let rows: Vec<_> = (0..4)
            .map(|i| request_json(VERIFIER, NOW + 60 * (4 - i), i as u32))
            .collect();
        for r in &rows {
            s.put_request(r, Encoding::Json).await.unwrap();
        }
        let ids = |l: Vec<ListedRow>| l.into_iter().map(|r| r.row_id).collect::<Vec<_>>();
        let first = ids(listed(s, &VERIFIER, 3).await.unwrap());
        let want: Vec<_> = rows.iter().rev().map(|r| id_of(r)).collect();
        assert_eq!(first, want[..3], "{}", b.name);
        s.delete_request(&want[0]).await.unwrap();
        s.delete_request(&want[0]).await.unwrap();
        assert_eq!(ids(listed(s, &VERIFIER, 3).await.unwrap()), want[1..]);
    }
}

/// Two handles on one directory are one store, as two processes hold it; a file that is no row changes nothing.
#[tokio::test]
async fn a_directory_is_shared() {
    let now = Arc::new(AtomicU64::new(NOW));
    let dir = fresh_dir();
    let [a, b] = [(); 2].map(|()| Dir::open(&dir, limits(&now)).unwrap());
    std::fs::write(dir.join("requests/notes.txt"), "x").unwrap();
    // a write that a process left unfinished more than an hour ago goes
    let left = std::fs::File::create(dir.join("requests/part.1.0")).unwrap();
    let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(NOW - 3_601);
    left.set_modified(long_ago).unwrap();
    std::fs::create_dir(dir.join("results/more")).unwrap();
    let row = request_json(VERIFIER, NOW + 60, 1);
    a.put_request(&row, Encoding::Json).await.unwrap();
    assert_eq!(listed(&b, &VERIFIER, 9).await.unwrap().len(), 1);
    let result = result_json(VERIFIER, ID, NOW + 60, "b");
    b.put_result(&result, Encoding::Json).await.unwrap();
    assert_eq!(raw(&a, &VERIFIER, &ID).await, result);
    // nothing half written is left
    let files = |d: &str| std::fs::read_dir(dir.join(d)).unwrap().count();
    assert_eq!((files("requests"), files("results")), (2, 2));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A file under any name a write could take, a published row's second link among them, is never written to: two processes of one
/// number in two containers, or one stopped between its link and its cleaning up.
#[tokio::test]
async fn a_write_touches_no_file_that_stands() {
    let now = Arc::new(AtomicU64::new(NOW));
    let dir = fresh_dir();
    let a = Dir::open(&dir, limits(&now)).unwrap();
    let first = result_json(VERIFIER, ID, NOW + 60, "first");
    a.put_result(&first, Encoding::Json).await.unwrap();
    let results = dir.join("results");
    let row = std::fs::read_dir(&results).unwrap().next().unwrap();
    let row = row.unwrap().path();
    for n in 0..1_000 {
        let part = format!("part.{}.{n}", std::process::id());
        std::fs::hard_link(&row, results.join(part)).unwrap();
    }
    let second = result_json(VERIFIER, OTHER, NOW + 60, "second");
    a.put_result(&second, Encoding::Json).await.unwrap();
    assert_eq!(raw(&a, &VERIFIER, &ID).await, first);
    assert_eq!(raw(&a, &VERIFIER, &OTHER).await, second);
    std::fs::remove_dir_all(&dir).unwrap();
}

// ------------------------------------------------------------------ credentials

fn with_credentials() -> (Memory, Memory, Memory) {
    let stranger = Memory::with_credentials(limits(&Arc::new(AtomicU64::new(NOW))));
    let (own, another) = (stranger.signer(VERIFIER), stranger.signer(OTHER));
    (stranger, own, another)
}

#[tokio::test]
async fn put_request_by_a_stranger_accepted() {
    let (stranger, own, _) = with_credentials();
    let row = request_json(VERIFIER, NOW + 60, 1);
    stranger.put_request(&row, Encoding::Json).await.unwrap();
    assert_eq!(listed(&own, &VERIFIER, 9).await.unwrap().len(), 1);
}

#[tokio::test]
async fn list_get_and_results_read_without_a_credential() {
    let (stranger, own, _) = with_credentials();
    let row = request_json(VERIFIER, NOW + 60, 1);
    own.put_request(&row, Encoding::Json).await.unwrap();
    let result = result_json(VERIFIER, ID, NOW + 60, "a");
    own.put_result(&result, Encoding::Json).await.unwrap();
    assert_eq!(listed(&stranger, &VERIFIER, 9).await.unwrap().len(), 1);
    assert!(read(&stranger, &id_of(&row)).await.is_some());
    assert_eq!(raw(&stranger, &VERIFIER, &ID).await, result);
}

const REFUSED: Result<(), FailureKind> = Err(FailureKind::NoCredential);

#[tokio::test]
async fn delete_request_without_the_credential_refused() {
    let (stranger, own, another) = with_credentials();
    let row = request_json(VERIFIER, NOW + 60, 1);
    own.put_request(&row, Encoding::Json).await.unwrap();
    for s in [&stranger, &another] {
        assert_eq!(s.delete_request(&id_of(&row)).await, REFUSED);
    }
    assert!(read(&stranger, &id_of(&row)).await.is_some());
    own.delete_request(&id_of(&row)).await.unwrap();
    assert_eq!(read(&stranger, &id_of(&row)).await, None);
}

#[tokio::test]
async fn put_result_without_the_credential_refused() {
    let (stranger, own, another) = with_credentials();
    let result = result_json(VERIFIER, ID, NOW + 60, "a");
    for s in [&stranger, &another] {
        assert_eq!(s.put_result(&result, Encoding::Json).await, REFUSED);
    }
    assert_eq!(raw(&stranger, &VERIFIER, &ID).await, b"[]");
    own.put_result(&result, Encoding::Json).await.unwrap();
    assert_eq!(raw(&stranger, &VERIFIER, &ID).await, result);
}

#[tokio::test]
async fn delete_result_without_the_credential_refused() {
    let (stranger, own, another) = with_credentials();
    let result = result_json(VERIFIER, ID, NOW + 60, "a");
    own.put_result(&result, Encoding::Json).await.unwrap();
    for s in [&stranger, &another] {
        assert_eq!(s.delete_result(&VERIFIER, &ID).await, REFUSED);
    }
    assert_eq!(raw(&stranger, &VERIFIER, &ID).await, result);
    own.delete_result(&VERIFIER, &ID).await.unwrap();
    assert_eq!(raw(&stranger, &VERIFIER, &ID).await, b"[]");
}

/// Without credentials a store cannot tell the writer's row from another's: it returns both, and the reader takes what it can check.
#[tokio::test]
async fn get_result_returns_every_row_of_a_backend_without_writer_auth() {
    let s = Memory::new(limits(&Arc::new(AtomicU64::new(NOW))));
    for detail in ["junk", "the writer's", "junk"] {
        let row = result_json(VERIFIER, ID, NOW + 60, detail);
        s.put_result(&row, Encoding::Json).await.unwrap();
    }
    assert_eq!(results(&s, &VERIFIER, &ID, 9).await.unwrap().len(), 2);
    assert_eq!(results(&s, &VERIFIER, &ID, 1).await.unwrap().len(), 1);
}

/// VS-0036: no row is left out for its encoding: a reply of several has the JSON row as it was put and the ABI row as its hex.
#[tokio::test]
async fn rows_of_both_encodings_come_back_in_one_reply() {
    let (a, b) = (
        result_json(VERIFIER, ID, NOW + 60, "a"),
        result_abi(VERIFIER, ID, NOW + 60),
    );
    for s in backends() {
        for (row, as_) in [(&a, Encoding::Json), (&b, Encoding::Abi)] {
            s.store.put_result(row, as_).await.unwrap();
        }
        let got = raw(&*s.store, &VERIFIER, &ID).await;
        if s.name == "memory" {
            let both = [b"[", &a[..], b",\"", hex(&b).as_bytes(), b"\"]"].concat();
            assert_eq!(got, both);
        } else {
            // one row a key: the first, as it was put
            assert_eq!(got, a, "{}", s.name);
        }
    }
}

// ------------------------------------------------------------------ a store that lies

/// Any reply, for every call; how much of it was taken.
struct Liar {
    reply: Vec<Vec<u8>>,
    taken: Arc<AtomicUsize>,
}

impl Liar {
    fn new(reply: Vec<Vec<u8>>) -> Self {
        Self {
            reply,
            taken: Arc::default(),
        }
    }
    fn stream(&self) -> StoreReply {
        let taken = self.taken.clone();
        Box::pin(futures::stream::iter(self.reply.clone().into_iter().map(
            move |c| {
                taken.fetch_add(c.len(), SeqCst);
                Ok(c)
            },
        )))
    }
    async fn listed(reply: String, list_max: usize) -> usize {
        let s = Liar::new(vec![reply.into_bytes()]);
        listed(&s, &VERIFIER, list_max).await.unwrap().len()
    }
}

impl VerifyStore for Liar {
    fn put_request<'a>(&'a self, _: &'a [u8], _: Encoding) -> StoreFuture<'a, ()> {
        unreachable!()
    }
    fn results<'a>(&'a self, _: &'a W, _: &'a W) -> StoreFuture<'a, StoreReply> {
        Box::pin(async { Ok(self.stream()) })
    }
}

impl Mailbox for Liar {
    fn list_requests<'a>(&'a self, _: &'a W) -> StoreFuture<'a, StoreReply> {
        Box::pin(async { Ok(self.stream()) })
    }
    fn request<'a>(&'a self, _: &'a W) -> StoreFuture<'a, Option<(StoreReply, Encoding)>> {
        Box::pin(async { Ok(Some((self.stream(), Encoding::Json))) })
    }
    fn delete_request<'a>(&'a self, _: &'a W) -> StoreFuture<'a, ()> {
        unreachable!()
    }
    fn put_result<'a>(&'a self, _: &'a [u8], _: Encoding) -> StoreFuture<'a, ()> {
        unreachable!()
    }
    fn delete_result<'a>(&'a self, _: &'a W, _: &'a W) -> StoreFuture<'a, ()> {
        unreachable!()
    }
}

/// An element of a listing, `pad` spaces inside it.
fn element(pad: usize) -> String {
    let id = hex(&ID);
    format!(
        r#"{{"rowId":"{id}",{}"expiresAt":"1800000060"}}"#,
        " ".repeat(pad)
    )
}

#[tokio::test]
async fn element_of_160_b_accepted_one_more_byte_of_interior_whitespace_refused() {
    let pad = 160 - element(0).len();
    assert_eq!(element(pad).len(), 160);
    assert_eq!(Liar::listed(format!("[{}]", element(pad)), 9).await, 1);
    assert_eq!(Liar::listed(format!("[{}]", element(pad + 1)), 9).await, 0);
    // the reading ends there: what follows is not read
    let two = format!("[{},{}]", element(pad + 1), element(0));
    assert_eq!(Liar::listed(two, 9).await, 0);
    // an element with another field, or none of its own, is passed over
    let odd = format!(
        r#"[{{"rowId":"0x01","expiresAt":"1"}},{{"a":1}},{}]"#,
        element(0)
    );
    assert_eq!(Liar::listed(odd, 9).await, 1);
}

/// The reply's bound: `list_max` elements and 1 KiB, the framing and the whitespace counted.
#[tokio::test]
async fn list_reply_at_exactly_its_bound_read_one_byte_over_refused() {
    let bound = 2 * 160 + 1_024;
    let reply = |len: usize| {
        let (a, b) = (element(0), element(0));
        let spaces = len - a.len() - b.len() - 2;
        format!("[{a},{}{b}", " ".repeat(spaces))
    };
    assert_eq!(reply(bound).len(), bound);
    assert_eq!(Liar::listed(reply(bound), 2).await, 2);
    assert_eq!(Liar::listed(reply(bound + 1), 2).await, 1);
}

#[tokio::test]
async fn leading_whitespace_past_the_reply_bound_refused_before_any_element() {
    let spaced = |bound: usize, b: String| format!("{}[{b}]", " ".repeat(bound - 1 - b.len()));
    let bound = 160 + 1_024;
    assert_eq!(Liar::listed(spaced(bound, element(0)), 1).await, 1);
    assert_eq!(Liar::listed(spaced(bound + 1, element(0)), 1).await, 0);
    let row = String::from_utf8(result_json(VERIFIER, ID, NOW + 60, "a")).unwrap();
    let bound = 2 * (RESULT_MAX + 1_024) + 4 + 1_024;
    for (len, rows) in [(bound, 1), (bound + 1, 0)] {
        let s = Liar::new(vec![spaced(len, row.clone()).into_bytes()]);
        let got = results(&s, &VERIFIER, &ID, 1).await.unwrap();
        assert_eq!(got.len(), rows);
    }
}

/// A reply without an end is left where its bound is, for each of the three calls that read one.
#[tokio::test]
async fn a_reply_is_never_held_whole() {
    let endless = |c: &str| Liar::new(vec![c.repeat(1_024).into_bytes(); 1_024]);
    let taken = |s: &Liar| s.taken.load(SeqCst);
    let s = endless(" ");
    assert_eq!(listed(&s, &VERIFIER, 2).await.unwrap(), []);
    assert!(taken(&s) <= 2 * 160 + 1_024 + 1_024, "{}", taken(&s));
    let s = endless("7");
    assert_eq!(results(&s, &VERIFIER, &ID, 2).await.unwrap(), []);
    assert!(taken(&s) <= RESULT_MAX + 1_024 + 1_024, "{}", taken(&s));
    let s = endless("7");
    let read = request_row(&s, &ID, |_| ROW_MAX).await;
    assert_eq!(read, Err(FailureKind::AnswerTooLarge));
    assert!(taken(&s) <= ROW_MAX + 1_024, "{}", taken(&s));
}

#[tokio::test]
async fn a_row_of_another_id_is_refused() {
    let row = request_json(VERIFIER, NOW + 60, 1);
    let s = Liar::new(vec![row[..9].to_vec(), row[9..].to_vec()]);
    assert_eq!(read(&s, &id_of(&row)).await, Some((row, Encoding::Json)));
    let other = request_row(&s, &ID, |_| ROW_MAX).await;
    assert_eq!(other, Err(FailureKind::AnswerMalformed));
}

/// The five calls stand beside `VerifyStore`, not in it: what the SDK and its tests hold needs its two calls alone, and a signer's
/// handle serves a client as it is.
#[tokio::test]
async fn built_verify_store_implementations_compile_unchanged() {
    let now = Arc::new(AtomicU64::new(NOW));
    let own: Arc<dyn Mailbox> = Arc::new(Memory::new(limits(&now)));
    let client: Arc<dyn VerifyStore> = own;
    assert_eq!(results(&*client, &VERIFIER, &ID, 1).await.unwrap(), []);
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut found = 0;
    for file in [
        "scaas-rpc/tests/pqz_verify.rs",
        "scaas-sdk/src/confidential/pqz_pool/verifier_tests.rs",
        "scaas-sdk/src/op/committed_tests.rs",
    ] {
        let text = std::fs::read_to_string(format!("{root}/{file}")).unwrap();
        for (at, _) in text.match_indices("impl VerifyStore for ") {
            let indent = text[..at].chars().rev().take_while(|c| *c == ' ').count();
            let end = format!("\n{}}}", " ".repeat(indent));
            let body = text[at..].split(&end).next().unwrap();
            let calls: Vec<_> = body
                .match_indices("fn ")
                .map(|(i, _)| body[i + 3..].split(['<', '(']).next().unwrap())
                .collect();
            assert_eq!(calls, ["put_request", "results"], "{file}");
            found += 1;
        }
    }
    assert_eq!(found, 5);
}
