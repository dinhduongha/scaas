// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The rows of `smartcontracts/vectors/qr/` (CLI-QR-0008), each way, and every refusal beside its control; the bounds at their limit
//! and one past it. The chain keys are the vectors' own table, never one of this file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use scaas_qr::*;
use serde_json::Value;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local!(static TAKEN: Cell<usize> = const { Cell::new(0) });
/// Counts the bytes a thread asks for: a refusal before the allocation is the property, not the refusal alone.
struct Counting;
// SAFETY: every call goes to the system allocator as it came
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = TAKEN.try_with(|t| t.set(t.get() + l.size()));
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
}
#[global_allocator]
static COUNTING: Counting = Counting;

fn taken<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = TAKEN.with(Cell::get);
    let r = f();
    (r, TAKEN.with(Cell::get) - before)
}

fn file(name: &str) -> Value {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/qr/"
    );
    serde_json::from_slice(&std::fs::read(format!("{dir}{name}")).unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    let h = s.strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn word(v: &Value) -> Option<[u8; 32]> {
    v.as_str().map(|s| unhex(s).try_into().unwrap())
}
fn uint<T: std::str::FromStr>(v: &Value) -> Option<T>
where
    T::Err: std::fmt::Debug,
{
    v.as_str().map(|s| s.parse().unwrap())
}
fn text(v: &Value) -> Option<String> {
    v.as_str().map(String::from)
}
fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap())
}

fn keys() -> ChainKeys {
    let rows = file("chain_keys.json")["rows"].as_array().unwrap().clone();
    let row = |r: &Value| ChainKey {
        key: text(&r["key"]).unwrap(),
        pair: ChainPair {
            chain_uid: word(&r["chain_uid"]).unwrap(),
            chain_id: uint(&r["chain_id"]),
        },
    };
    ChainKeys::new(rows.iter().map(row).collect()).unwrap()
}

/// A row's payload from its named fields.
fn payload(r: &Value) -> Payload {
    let q = &r["request"];
    let has = |k: &str| q.get(k).is_some();
    let row = |t: &Value| TokenAmount {
        token: text(&t["token"]).unwrap(),
        amount: text(&t["amount"]).unwrap(),
    };
    let request = PayRequest {
        chain: ChainPair {
            chain_uid: word(&q["chain_uid"]).unwrap(),
            chain_id: uint(&q["chain_id"]),
        },
        payment: match q["payment"].as_str().unwrap() {
            "public" => Payment::Public,
            "amount-hidden" => Payment::AmountHidden,
            _ => Payment::Anonymous,
        },
        to: word(&q["to"]).unwrap(),
        token: text(&q["token"]),
        amount: text(&q["amount"]),
        payer: word(&q["payer"]),
        token_policy: match q["token_policy"].as_str() {
            None => TokenPolicy::Exact,
            Some("free") => TokenPolicy::Free,
            _ => TokenPolicy::Listed(q["tokens"].as_array().unwrap().iter().map(row).collect()),
        },
        tax_rate_ppm: uint(&q["tax_rate_ppm"]),
        tax_amount: text(&q["tax_amount"]),
        meta: has("meta").then(|| Meta {
            salt: word(&q["meta"]["salt"]).unwrap(),
            pay_no: word(&q["meta"]["pay_no"]).unwrap(),
            save: q["meta"]["save"].as_bool().unwrap(),
            schema: uint(&q["meta"]["schema"]).unwrap(),
            body: bytes(&q["meta"]["body"]),
        }),
        valid_until: uint(&q["valid_until"]),
        relayer: text(&q["relayer"]),
        pool: has("pool").then(|| {
            let p = &q["pool"];
            Pool {
                family: uint(&p["family"]).unwrap(),
                kem_version: uint(&p["kemVersion"]).unwrap(),
                kem_pk_hash: word(&p["kemPkHash"]).unwrap(),
                kem_pk: bytes(&p["kemPk"]),
                k: uint(&p["k"]).unwrap(),
                a_k: bytes(&p["a_k"]),
                bundle: p.get("bundle").map(|b| Bundle {
                    scope: uint(&b["scope"]).unwrap(),
                    version: uint(&b["version"]).unwrap(),
                    pqz_key_hash: word(&b["pqzKeyHash"]).unwrap(),
                    open_kem_hash: word(&b["openKemHash"]),
                }),
            }
        }),
    };
    Payload {
        request,
        signature: r.get("signature").map(|s| PayeeSignature {
            digest: word(&s["digest"]).unwrap(),
            sig: UaSig {
                key_data: bytes(&s["sig"]["keyData"]),
                signature: bytes(&s["sig"]["signature"]),
                members: vec![],
            },
        }),
        payout: r.get("payout").map(|p| PayoutKeys {
            pqz_key: bytes(&p["pool.bundle.pqzKey"]),
            open_kem: p.get("pool.bundle.openKem").map(bytes),
        }),
    }
}

fn hexes(v: &Value) -> Vec<Vec<u8>> {
    v.as_array().unwrap().iter().map(bytes).collect()
}

#[test]
fn every_row_both_ways() {
    let (f, keys) = (file("pay_request.json"), keys());
    let rows = f["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 39, "the generator's rows");
    for r in rows {
        let (id, p, parts) = (&r["id"], payload(r), hexes(&r["parts"]));
        assert!(p.parts(DATA).unwrap() == parts, "{id}: its parts");
        assert!(Payload::from_parts(&parts) == Ok(p.clone()), "{id}: back");
        let mut turned = parts.clone();
        turned.reverse();
        turned.push(parts[0].clone());
        assert!(
            Payload::from_parts(&turned) == Ok(p.clone()),
            "{id}: any order, one twice"
        );
        let line = r["text"].as_str().unwrap();
        assert_eq!(p.to_text(DATA).unwrap(), line, "{id}: its text");
        let crlf = line.replace('\n', "\r\n") + "\n";
        assert!(
            Payload::from_text(&crlf) == Ok(p.clone()),
            "{id}: CR, empty"
        );
        assert!(
            Payload::from_paste(line, &keys) == Ok(p.clone()),
            "{id}: pasted"
        );
        match r["readable"].as_str() {
            Some(l) => {
                assert_eq!(p.readable(&keys).unwrap(), l, "{id}");
                assert!(Payload::from_readable(l, &keys) == Ok(p.clone()), "{id}");
                assert!(Payload::from_paste(l, &keys) == Ok(p), "{id}");
            }
            None => {
                let name = p.readable(&keys).unwrap_err().name();
                assert_eq!(name, r["readable_refused"], "{id}");
            }
        }
    }
    let s = &f["smaller"];
    let of = rows.iter().find(|r| r["id"] == s["of"]).unwrap();
    assert!(payload(of).parts(DATA_LEAST).unwrap() == hexes(&s["parts"]));
    assert!(Payload::from_parts(&hexes(&s["parts"])) == Ok(payload(of)));
}

#[test]
fn every_refusal_beside_its_control() {
    let (f, keys) = (file("negative.json"), keys());
    let good = file("pay_request.json");
    let rows = f["rows"].as_array().unwrap();
    assert!(rows.len() >= 100, "{} rows", rows.len());
    for r in rows {
        let of = good["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == r["of"])
            .unwrap();
        let read = |r: &Value| {
            if let Some(t) = r["text"].as_str().filter(|_| r["parts"].is_null()) {
                return Payload::from_text(t);
            }
            match r["readable"].as_str().filter(|_| r["parts"].is_null()) {
                Some(l) => Payload::from_readable(l, &keys),
                None => Payload::from_parts(&hexes(&r["parts"])),
            }
        };
        assert!(read(of).is_ok(), "{}: its control", r["of"]);
        let got = read(r).err().map(|e| e.name());
        assert_eq!(got, r["refused"].as_str(), "{}", r["id"]);
    }
}

/// A payload of another table's chain has no readable form, and a table with a key or a pair twice is none.
#[test]
fn the_table_of_chain_keys() {
    let row = |key: &str, uid: u8, id| ChainKey {
        key: key.into(),
        pair: ChainPair {
            chain_uid: [uid; 32],
            chain_id: id,
        },
    };
    assert!(ChainKeys::new(vec![row("a", 1, Some(1)), row("b", 1, Some(2))]).is_ok());
    for bad in [
        vec![row("a", 1, None), row("a", 2, None)],
        vec![row("a", 1, None), row("b", 1, None)],
        vec![row("A", 1, None)],
        vec![row("", 1, None)],
    ] {
        assert_eq!(ChainKeys::new(bad), Err(QrError::Malformed));
    }
    let f = file("pay_request.json");
    let r = f["rows"].as_array().unwrap();
    let r = r.iter().find(|r| r["readable"].is_string()).unwrap();
    let other = ChainKeys::new(vec![row("a", 1, None)]).unwrap();
    assert_eq!(payload(r).readable(&other), Err(QrError::ChainUnknown));
    let l = r["readable"].as_str().unwrap();
    assert!(Payload::from_readable(l, &other) == Err(QrError::ChainUnknown));
}

/// Each bound at its limit and one past it, and nothing of a refused length allocated.
#[test]
fn bounds_before_the_allocation() {
    // a part: 2,953 bytes are read (and are no map), one more is not
    let at = |n: usize| [b"SQ\x01".to_vec(), vec![0; n - 3]].concat();
    let one = |b: Vec<u8>| Payload::from_parts(&[b]).err();
    assert_eq!(one(at(PART)), Some(QrError::Malformed));
    assert_eq!(one(at(PART + 1)), Some(QrError::TooLarge));
    // a line, a file, its lines
    let line = |n: usize| "scaas:".to_string() + &"A".repeat(n - 6);
    assert_eq!(part_from_uri(&line(LINE)).unwrap().len(), PART);
    assert_eq!(part_from_uri(&line(LINE + 1)), Err(QrError::TooLarge));
    let text = |s: &str| Payload::from_text(s).err();
    assert_eq!(text(&"\n".repeat(FILE)), Some(QrError::Malformed));
    assert_eq!(text(&"\n".repeat(FILE + 1)), Some(QrError::TooLarge));
    let f = file("pay_request.json");
    let good = f["rows"][0]["text"].as_str().unwrap();
    assert!(Payload::from_text(&good.repeat(LINES)).is_ok());
    assert_eq!(text(&good.repeat(LINES + 1)), Some(QrError::TooLarge));
    // a declared length or count is refused on what is there, before any room is made for it
    let head = |b: &[u8]| [b"SQ\x01", b].concat();
    let long = head(b"\xa1\x61a\x5b\x00\x00\x00\x00\xff\xff\xff\xff");
    let wide = head(b"\xa1\x61a\x9b\x00\x00\x00\x00\xff\xff\xff\xff");
    let map = head(b"\xbb\x00\x00\x00\x00\xff\xff\xff\xff");
    let deep = head(&[&b"\xa1\x61a"[..], &[0x81; 2_900]].concat());
    // nine levels are read and a tenth is not: the map, then its arrays
    let nested = |arrays: usize| head(&[&b"\xa1\x61a"[..], &vec![0x81; arrays], b"\x00"].concat());
    assert_ne!(one(nested(8)), Some(QrError::Depth));
    assert_eq!(one(nested(9)), Some(QrError::Depth));
    for (bad, why) in [
        (long, QrError::Malformed),
        (wide, QrError::TooLarge),
        (map, QrError::TooLarge),
        (deep, QrError::Depth),
    ] {
        let (got, used) = taken(|| one(bad.clone()));
        assert_eq!(got, Some(why));
        assert!(used < 8_192, "{used} bytes for a refused part");
    }
    let huge = " ".repeat(64 << 20);
    let (got, used) = taken(|| text(&huge));
    assert_eq!((got, used), (Some(QrError::TooLarge), 0));
    // the control: the counter sees a payload that is read
    assert!(taken(|| Payload::from_text(good)).1 > 200);
}

/// A signature past its parts, and a part size out of its range, are refused on export too.
#[test]
fn export_holds_the_same_bounds() {
    let f = file("pay_request.json");
    let r = f["rows"].as_array().unwrap();
    let r = r.iter().find(|r| r["signature"].is_object()).unwrap();
    let mut p = payload(r);
    assert_eq!(p.parts(DATA + 1), Err(QrError::TooLarge));
    assert_eq!(p.parts(DATA_LEAST - 1), Err(QrError::TooLarge));
    let sig = p.signature.as_mut().unwrap();
    sig.sig.signature = vec![7; 16 * DATA - 100];
    sig.sig.key_data = vec![];
    let parts = p.parts(DATA).unwrap();
    assert_eq!(parts.len(), 17);
    assert!(parts.iter().all(|x| x.len() <= PART), "every part fits");
    assert!(Payload::from_parts(&parts) == Ok(p.clone()));
    assert_eq!(p.parts(DATA_LEAST), Err(QrError::TooLarge));
    p.signature.as_mut().unwrap().sig.signature = vec![7; 16 * DATA];
    assert_eq!(p.parts(DATA), Err(QrError::TooLarge));
}

/// Nested member signatures keep their order and their empty lists.
#[test]
fn members_come_back_as_they_were() {
    let f = file("pay_request.json");
    let r = f["rows"].as_array().unwrap();
    let mut p = payload(r.iter().find(|r| r["signature"].is_object()).unwrap());
    let member = |index, n: u8| Member {
        index,
        sig: vec![n; 64],
        members: (0..n)
            .map(|i| NestedMember {
                index: i.into(),
                sig: vec![i; 3],
            })
            .collect(),
    };
    let sig = &mut p.signature.as_mut().unwrap().sig;
    (sig.key_data, sig.signature) = (vec![], vec![]);
    sig.members = vec![member(u16::MAX, 2), member(0, 0)];
    let parts = p.parts(DATA).unwrap();
    assert!(Payload::from_parts(&parts) == Ok(p));
}
