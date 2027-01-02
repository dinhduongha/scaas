// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Task 21 (PQP-0097, PQP-0101 "Reading a result", PQP-0102 (c); VWF-0012): the lean routes and a store over
//! `smartcontracts/vectors/pqz/verdict_wire.json`'s `lean` rows. UNAUDITED.
#[path = "../../scaas-sdk/tests/common/fake_verifier.rs"]
mod fake_verifier;

use fake_verifier::lean;
use scaas_rpc::verify::*;
use scaas_rpc::{Class, Endpoint, FailureKind, NodeList, Policy, RpcError};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

fn unhex(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().strip_prefix("0x").unwrap();
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn word(v: &Value) -> [u8; 32] {
    unhex(v).try_into().unwrap()
}

fn client(url: &str) -> Result<VerifyClient, RpcError> {
    let e = Endpoint::new(url, Class::Named, None, None).unwrap();
    VerifyClient::new(NodeList::new(vec![e], Policy::Failover, 5_000, 5_000, 10_000).unwrap())
}

/// One endpoint answering `(status, body)` to everything, and the path, the content type and the body of what it saw.
async fn one(status: u16, body: Vec<u8>) -> (VerifyClient, Seen) {
    let seen: Seen = Default::default();
    let s = seen.clone();
    let app = axum::Router::new().fallback(
        move |uri: axum::http::Uri, h: axum::http::HeaderMap, b: axum::body::Bytes| {
            let ctype = h.get("content-type").map_or("", |c| c.to_str().unwrap());
            s.lock()
                .unwrap()
                .push((uri.path().into(), ctype.into(), b.to_vec()));
            let location = [("location", "/v1/elsewhere")];
            let body = body.clone();
            async move {
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    location,
                    body,
                )
            }
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (client(&url).unwrap(), seen)
}

/// The outcome a lean answer row states by its values.
fn stated(r: &Value) -> PqzResult {
    let v = &lean()["verdict"];
    let n = |k: &str| v[k].as_str().unwrap().parse::<u64>().unwrap();
    let verdict = PqzVerdictFields {
        token: unhex(&v["token"]).try_into().unwrap(),
        chain_id: n("chainId"),
        proof_system_id: word(&v["proofSystemId"]),
        statement_hash: word(&v["statementHash"]),
        proof_hash: word(&v["proofHash"]),
        epoch: n("pqzVerifierEpoch") as u32,
        valid_until: n("validUntil"),
    };
    let x = &r["values"];
    let outcome = if let Some(code) = x["code"].as_str() {
        PqzOutcome::Refusal { code: code.into() }
    } else if let Some(i) = x["index"].as_str() {
        PqzOutcome::Part {
            verdict,
            index: i.parse().unwrap(),
            sig: unhex(&x["sig"]),
        }
    } else {
        PqzOutcome::Verdict {
            verdict,
            key_data: unhex(&x["keyData"]),
            signature: unhex(&x["signature"]),
        }
    };
    PqzResult {
        request_id: word(&r["requestId"]),
        writer: word(&r["writer"]),
        outcome,
        kept: x["kept"]
            .as_bool()
            .map(|kept| match x["keptReason"].as_str() {
                None if kept => PqzKept::Kept,
                Some(why) if !kept => PqzKept::NotKept(why.into()),
                _ => panic!("{x}"),
            }),
    }
}

#[test]
fn lean_counts_asserted() {
    let l = lean();
    let n = |k: &str| l[k].as_array().unwrap().len();
    assert_eq!((n("requests"), n("answers"), n("errorBodies")), (26, 7, 47));
}

/// Each request row leaves byte for byte, in both encodings where the row has both, under its content type.
#[tokio::test]
async fn lean_request_equals_a_request_row() {
    let answer = lean()["answers"][0]["text"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let (c, seen) = one(200, answer).await;
    let mut abi = 0;
    for r in lean()["requests"].as_array().unwrap() {
        let body = serde_json::to_vec(&r["body"]).unwrap();
        c.post(0, &body, Encoding::Json).await.unwrap();
        let sent = seen.lock().unwrap().pop().unwrap();
        assert_eq!(
            sent,
            ("/v1/pqz-verify".into(), "application/json".into(), body)
        );
        if r.get("abi").is_some() {
            let body = unhex(&r["abi"]);
            c.post(0, &body, Encoding::Abi).await.unwrap();
            let sent = seen.lock().unwrap().pop().unwrap();
            assert_eq!(
                sent,
                (
                    "/v1/pqz-verify".into(),
                    "application/x-scaas-pqzv-abi".into(),
                    body
                )
            );
            abi += 1;
        }
    }
    assert_eq!(abi, 26);
}

#[tokio::test]
async fn lean_answer_rows_read_to_their_values() {
    for r in lean()["answers"].as_array().unwrap() {
        for body in [
            r["text"].as_str().unwrap().as_bytes().to_vec(),
            unhex(&r["abi"]),
        ] {
            assert_eq!(read_result(&body).unwrap(), stated(r), "{}", r["name"]);
            let (c, seen) = one(200, body).await;
            let id = word(&r["requestId"]);
            assert_eq!(
                c.fetch(0, &id).await.unwrap(),
                VerifyAnswer::Final(Box::new(stated(r)))
            );
            let route = format!("/v1/pqz-verify/{}", r["requestId"].as_str().unwrap());
            assert_eq!(seen.lock().unwrap()[0].0, route);
        }
    }
    let p = &lean()["pending"];
    let (c, _) = one(
        p["status"].as_u64().unwrap() as u16,
        serde_json::to_vec(&p["body"]).unwrap(),
    )
    .await;
    assert_eq!(c.fetch(0, &[0; 32]).await.unwrap(), VerifyAnswer::Pending);
    for r in lean()["errorBodies"].as_array().unwrap() {
        let (status, code) = (
            r["status"].as_u64().unwrap() as u16,
            r["error"].as_str().unwrap(),
        );
        assert_eq!(r["keys"], json!(["error", "code", "detail"]));
        let body = json!({"error": code, "code": code, "detail": "why"});
        let (c, _) = one(status, serde_json::to_vec(&body).unwrap()).await;
        let code = code.to_owned();
        assert_eq!(
            c.post(0, b"{}", Encoding::Json).await.unwrap(),
            VerifyAnswer::Refused { status, code }
        );
    }
}

/// The service's refusal is its whole error body, one name twice (VS-0010, VS-0020); a proxy's JSON is a transport fault, which goes
/// to the next endpoint.
#[tokio::test]
async fn an_error_body_not_the_services_is_a_transport_fault() {
    let of = |v: Value| async move {
        let (c, _) = one(502, serde_json::to_vec(&v).unwrap()).await;
        c.post(0, b"{}", Encoding::Json).await
    };
    let own = json!({"error": "BUSY", "code": "BUSY", "detail": "why"});
    assert!(of(own).await.is_ok(), "the control");
    for v in [
        json!({"error": "bad gateway"}),
        json!({"error": "BUSY", "code": "BAD_REQUEST", "detail": "why"}),
        json!({"error": "BUSY", "code": "BUSY", "detail": "why", "trace": "1"}),
        json!({"error": "BUSY", "code": "BUSY"}),
    ] {
        assert!(of(v.clone()).await.is_err(), "{v}");
    }
}

/// A result whose fields are not its outcome's, in either encoding, is not read (VS-0010).
#[test]
fn a_result_that_is_not_canonical_is_not_read() {
    let rows = lean()["answers"].as_array().unwrap().clone();
    let text = |i: usize| serde_json::from_str::<Value>(rows[i]["text"].as_str().unwrap()).unwrap();
    let read = |v: &Value| read_result(&serde_json::to_vec(v).unwrap());
    assert!(
        read(&text(0)).is_ok() && read(&text(2)).is_ok(),
        "the control"
    );
    for change in [
        |v: &mut Value| v["part"] = json!({"index": 0, "members": [], "sig": "0x"}),
        |v: &mut Value| v["v"] = 2.into(),
        |v: &mut Value| v["extra"] = 1.into(),
        |v: &mut Value| v["pqzVerdict"]["validUntil"] = 1_800_000_420.into(),
        |v: &mut Value| v["pqzVerdictSig"]["members"] = json!([{"index": 0}]),
        |v: &mut Value| v["outcome"] = "part".into(),
        |v: &mut Value| v["kept"] = false.into(),
        |v: &mut Value| v["keptReason"] = "PROOF_STORE_FULL".into(),
    ] {
        let mut v = text(0);
        change(&mut v);
        assert_eq!(read(&v), Err(FailureKind::AnswerMalformed), "{v}");
    }
    // a reason is a name, 1 to 64 characters of A-Z, 0-9 and _
    let i = rows
        .iter()
        .position(|r| r["values"]["keptReason"] == "PROOF_STORE_FULL")
        .unwrap();
    let long = "A".repeat(64);
    for why in ["A", "PROOF_9", &long] {
        let mut v = text(i);
        v["keptReason"] = why.into();
        let kept = read(&v).unwrap().kept;
        assert_eq!(kept, Some(PqzKept::NotKept(why.into())), "{why}");
    }
    let long = "A".repeat(65);
    for why in ["", "a", "PROOF STORE", "É", "A\n", "A\u{202e}", &long] {
        let mut v = text(i);
        v["keptReason"] = why.into();
        assert_eq!(read(&v), Err(FailureKind::AnswerMalformed), "{why:?}");
    }
    let abi = unhex(&rows[i]["abi"]);
    let name = b"PROOF_STORE_FULL";
    let at = abi.windows(name.len()).position(|w| w == name).unwrap();
    for (why, want) in [
        (name, true),
        (b"PROOF_STORE_9999", true),
        (b"PROOF STORE FULL", false),
        (b"proof_store_full", false),
        (b"PROOF_STORE_FUL\n", false),
    ] {
        let mut abi = abi.clone();
        abi[at..at + name.len()].copy_from_slice(why);
        assert_eq!(read_result(&abi).is_ok(), want, "{why:?}");
    }
    let abi = unhex(&rows[0]["abi"]);
    assert!(read_result(&abi).is_ok());
    // the outcome byte a part's over a verdict's fields; a trailing word
    let mut other = abi.clone();
    other[32 * 4 + 31] = 2;
    assert!(read_result(&other).is_err());
    assert!(read_result(&[abi, vec![0; 32]].concat()).is_err());
}

type Chunks = Vec<Result<Vec<u8>, FailureKind>>;

struct Shelf {
    chunk: Vec<u8>,
    times: usize,
    read: Arc<Mutex<usize>>,
    put: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl VerifyStore for Shelf {
    fn put_request<'a>(&'a self, row: &'a [u8], _: Encoding) -> StoreFuture<'a, ()> {
        self.put.lock().unwrap().push(row.to_vec());
        Box::pin(async { Ok(()) })
    }
    fn results<'a>(&'a self, _: &'a [u8; 32], _: &'a [u8; 32]) -> StoreFuture<'a, StoreReply> {
        let (chunk, times, read) = (self.chunk.clone(), self.times, self.read.clone());
        Box::pin(async move {
            let s = futures::stream::iter((0..times).map(move |_| {
                *read.lock().unwrap() += chunk.len();
                Ok(chunk.clone())
            }));
            Ok(Box::pin(s) as StoreReply)
        })
    }
}

fn shelf(chunk: Vec<u8>, times: usize) -> Shelf {
    Shelf {
        chunk,
        times,
        read: Default::default(),
        put: Default::default(),
    }
}

fn row(result: Value) -> Value {
    json!({"v": 1, "requestId": result["requestId"], "writer": result["writer"], "expiresAt": "1800003600", "result": result})
}

fn part() -> (Value, [u8; 32], [u8; 32]) {
    let r = &lean()["answers"][2];
    let v: Value = serde_json::from_str(r["text"].as_str().unwrap()).unwrap();
    (v, word(&r["writer"]), word(&r["requestId"]))
}

/// A part whose signature makes its JSON exactly `len` bytes.
fn part_of(len: usize) -> Value {
    let (mut v, ..) = part();
    v["part"]["sig"] = "0x".into();
    let empty = v.to_string().len();
    v["part"]["sig"] = format!("0x{}", "ab".repeat((len - empty) / 2)).into();
    // the last odd byte: a longer index
    if v.to_string().len() != len {
        v["part"]["index"] = 13.into();
    }
    assert_eq!(v.to_string().len(), len);
    v
}

#[tokio::test]
async fn store_200mb_body_dropped_after_65kib() {
    let (v, w, id) = part();
    let s = shelf(vec![b'7'; 4_096], 200 << 20 >> 12);
    assert_eq!(results(&s, &w, &id, 16).await.unwrap(), []);
    let read = *s.read.lock().unwrap();
    assert!(read <= RESULT_MAX + 1_024 + 4_096, "{read}");
    // the control: one row in the same chunks
    let whole = row(v).to_string().into_bytes();
    let got = results(&shelf(whole, 1), &w, &id, 16).await.unwrap();
    assert_eq!(got, [stated(&lean()["answers"][2])]);
}

#[tokio::test]
async fn result_of_64kib_accepted() {
    let (_, w, id) = part();
    let v = part_of(RESULT_MAX);
    assert!(read_result(v.to_string().as_bytes()).is_ok());
    let (c, _) = one(200, v.to_string().into_bytes()).await;
    assert!(matches!(
        c.fetch(0, &id).await.unwrap(),
        VerifyAnswer::Final(_)
    ));
    let s = shelf(row(v).to_string().into_bytes(), 1);
    assert_eq!(results(&s, &w, &id, 1).await.unwrap().len(), 1);
    let over = part_of(RESULT_MAX + 1);
    assert_eq!(
        read_result(over.to_string().as_bytes()),
        Err(FailureKind::AnswerTooLarge)
    );
}

#[tokio::test]
async fn json_seven_deep_dropped_before_materialising() {
    // `x` nests under the object itself: six levels are read as far as the parser, the seventh never reaches it
    let deep = |n: usize| {
        let body = format!(r#"{{"x": {}{}}}"#, "[".repeat(n - 1), "]".repeat(n - 1));
        read_result(body.as_bytes())
    };
    assert_eq!(deep(6), Err(FailureKind::AnswerMalformed));
    assert_eq!(deep(7), Err(FailureKind::AnswerTooDeep));
}

/// Junk rows beside the writer's: each element on its own, whatever the chunks cut; no more of them than `list_max`.
#[tokio::test]
async fn collection_reply_read_element_by_element() {
    let (v, w, id) = part();
    let want = stated(&lean()["answers"][2]);
    let mut other = row(v.clone());
    other["writer"] = format!("0x{}", "ee".repeat(32)).into();
    let deep: Value = serde_json::from_str("[[[[[[[1]]]]]]]").unwrap();
    let junk = [
        json!({"v": 1}),
        other,
        deep,
        json!({"s": "a ] } , \\ \" ["}),
    ];
    let all: Vec<_> = junk.iter().cloned().chain([row(v)]).collect();
    let text = serde_json::to_string_pretty(&all).unwrap();
    for cut in [1, 7, 4_096] {
        let chunks: Vec<_> = text
            .as_bytes()
            .chunks(cut)
            .map(|c| Ok(c.to_vec()))
            .collect();
        struct Cut(Mutex<Option<Chunks>>);
        impl VerifyStore for Cut {
            fn put_request<'a>(&'a self, _: &'a [u8], _: Encoding) -> StoreFuture<'a, ()> {
                unreachable!()
            }
            fn results<'a>(
                &'a self,
                _: &'a [u8; 32],
                _: &'a [u8; 32],
            ) -> StoreFuture<'a, StoreReply> {
                let c = self.0.lock().unwrap().take().unwrap();
                Box::pin(async { Ok(Box::pin(futures::stream::iter(c)) as StoreReply) })
            }
        }
        let s = |c| Cut(Mutex::new(Some(c)));
        assert_eq!(
            results(&s(chunks.clone()), &w, &id, 5).await.unwrap(),
            std::slice::from_ref(&want)
        );
        assert_eq!(
            results(&s(chunks), &w, &id, 4).await.unwrap(),
            [],
            "the fifth waits"
        );
    }
    // one row on its own, of another request
    let mut wrong = id;
    wrong[0] ^= 1;
    let one = row(part().0).to_string().into_bytes();
    assert_eq!(
        results(&shelf(one, 1), &w, &wrong, 5).await.unwrap(),
        [],
        "another request's"
    );
}

/// VS-0034's row in ABI: `(v, requestId, writer, expiresAt, result)` over the third answer row's own bytes.
fn abi_row(v: u64, by: [u8; 32]) -> Vec<u8> {
    let n = |x: u64| {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&x.to_be_bytes());
        b
    };
    let head = [n(32), n(v), part().2, by, n(1_800_003_600), n(160)].concat();
    [head, unhex(&lean()["answers"][2]["abi"])[32..].to_vec()].concat()
}

/// VS-0081: a row's result that says its proof is kept, or why not, is read with it, in both encodings.
#[tokio::test]
async fn a_row_says_whether_its_proof_is_kept() {
    let lean = lean();
    let held = lean["answers"].as_array().unwrap().iter();
    let held = held.filter(|r| !r["values"]["kept"].is_null());
    let mut read = 0;
    for r in held {
        let (w, id) = (word(&r["writer"]), word(&r["requestId"]));
        let v: Value = serde_json::from_str(r["text"].as_str().unwrap()).unwrap();
        let n = |x: u64| {
            let mut b = [0u8; 32];
            b[24..].copy_from_slice(&x.to_be_bytes());
            b
        };
        let head = [n(32), n(1), id, w, n(1_800_003_600), n(160)].concat();
        let abi = [head, unhex(&r["abi"])[32..].to_vec()].concat();
        for b in [row(v).to_string().into_bytes(), abi] {
            let got = results(&shelf(b, 1), &w, &id, 1).await.unwrap();
            assert_eq!(got, [stated(r)], "{}", r["name"]);
            read += 1;
        }
    }
    assert_eq!(read, 6);
}

/// VS-0036: in a reply of several an ABI row is a JSON string of its bytes in lowercase hex, read as the row on its own is; any other
/// string is passed over alone.
#[tokio::test]
async fn an_abi_row_among_several_is_read() {
    let r = &lean()["answers"][2];
    let (v, w, id) = part();
    let text = String::from_utf8(element(&abi_row(1, w), Encoding::Abi)).unwrap();
    let json = row(v).to_string();
    let read = |s: String, list_max: usize| {
        let s = shelf(s.into_bytes(), 1);
        async move { results(&s, &w, &id, list_max).await.unwrap() }
    };
    assert_eq!(read(format!("[{text}]"), 5).await, [stated(r)]);
    let both = format!("[{json},\n{text}, {text}]");
    assert_eq!(
        read(both.clone(), 5).await,
        [stated(r), stated(r), stated(r)]
    );
    assert_eq!(read(both, 2).await.len(), 2, "the third waits");
    let upper = format!("\"0x{}\"", text[3..text.len() - 1].to_uppercase());
    let hex_of = |b: &[u8]| String::from_utf8(element(b, Encoding::Abi)).unwrap();
    for other in [
        upper,
        text.replacen("0x", "", 1),
        text.replacen("0x0", "0x", 1),
        text.replacen("0x0", "0x\\u0030", 1),
        text.replacen("0x", "0x ", 1),
        hex_of(json.as_bytes()),
        hex_of(&abi_row(1, [0xee; 32])),
        "\"\"".into(),
    ] {
        let rows = read(format!("[{other},{json}]"), 5).await;
        assert_eq!(rows, [stated(r)], "{}", &other[..other.len().min(12)]);
    }
    assert_eq!(read(text, 5).await, [], "a row on its own is its bytes");
}

/// VS-0036: a string is read to twice a result row's bound and 4 B, any other element to the row's bound; over it the reading ends.
#[tokio::test]
async fn an_element_is_read_to_the_bound_of_its_kind() {
    let (v, w, id) = part();
    let row = row(v).to_string();
    let max = RESULT_MAX + 1_024;
    let text = |n: usize| format!("\"{}\"", "a".repeat(n - 2));
    let object = |n: usize| format!("{{\"a\":\"{}\"}}", "a".repeat(n - 8));
    for (junk, rows) in [
        (text(2 * max + 4), 1),
        (text(2 * max + 5), 0),
        (object(max), 1),
        (object(max + 1), 0),
    ] {
        let s = shelf(format!("[{junk},{row}]").into_bytes(), 1);
        let got = results(&s, &w, &id, 5).await.unwrap().len();
        assert_eq!(got, rows, "{} B", junk.len());
    }
}

/// One word changed is no row.
#[tokio::test]
async fn an_abi_row_is_read() {
    let r = &lean()["answers"][2];
    let (_, w, id) = part();
    let row = abi_row;
    let read = |b: Vec<u8>| async move { results(&shelf(b, 1), &w, &id, 5).await.unwrap() };
    assert_eq!(read(row(1, w)).await, [stated(r)]);
    assert_eq!(read(row(2, w)).await, [], "another version");
    assert_eq!(read(row(1, [0xee; 32])).await, [], "another writer");
}

/// A close nothing opened ends the reading; an element that is no object is passed over alone, the row after it read.
#[tokio::test]
async fn an_unmatched_close_ends_the_reading_and_a_scalar_is_passed_over() {
    let (v, w, id) = part();
    let row = row(v).to_string();
    let read = |s: String| {
        let s = shelf(s.into_bytes(), 1);
        async move { results(&s, &w, &id, 5).await.unwrap().len() }
    };
    for (text, rows) in [
        (format!("[{row}]"), 1),
        ("[}".into(), 0),
        (format!("[}},{row}]"), 0),
        (format!("[{row}}},{row}]"), 1),
        (format!("[1,{row}]"), 1),
        (format!(r#"["a, b",null,{row}]"#), 1),
    ] {
        assert_eq!(read(text.clone()).await, rows, "{}", &text[..4]);
    }
}

#[tokio::test]
async fn http_url_refused() {
    for (url, ok) in [
        ("http://verifier.example", false),
        ("http://192.0.2.7:8080", false),
        ("https://verifier.example", true),
        ("http://127.0.0.1:1", true),
    ] {
        match client(url) {
            Ok(_) => assert!(ok, "{url}"),
            Err(e) => assert!(!ok && e.code() == "EndpointScheme", "{url}: {e:?}"),
        }
    }
}

#[tokio::test]
async fn redirect_not_followed() {
    let (c, seen) = one(307, b"{}".to_vec()).await;
    assert!(c.post(0, b"{}", Encoding::Json).await.is_err());
    assert_eq!(seen.lock().unwrap().len(), 1, "the elsewhere never asked");
}

#[tokio::test]
async fn disclosure_request_never_put_on_a_store() {
    let s = shelf(vec![], 0);
    let e = put(&s, "verifyTransferAmount", b"{}", Encoding::Json)
        .await
        .unwrap_err();
    assert_eq!(e.code(), "Argument");
    assert!(s.put.lock().unwrap().is_empty());
    put(&s, "mtxPoolDepositComplete", b"{}", Encoding::Json)
        .await
        .unwrap();
    assert_eq!(s.put.lock().unwrap().len(), 1);
}
