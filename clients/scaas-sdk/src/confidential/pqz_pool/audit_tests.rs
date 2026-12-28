// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 33: each unread case under its own name, the export's round trip. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

fn evidence(key: u8, tx: u8) -> Evidence {
    Evidence {
        nullifier_key: [key; 32],
        at: Some(Locator {
            block: 9,
            block_hash: [1; 32],
            tx: [tx; 32],
            call: 0,
        }),
        op: json!({}),
        proof: "0x01".into(),
    }
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

/// PFS-0031's four cases: which items are verified at all, and which one a report may be made of.
#[test]
fn each_item_is_taken_as_its_source_and_its_hash_say() {
    use std::cell::Cell;
    const KEY: W = [4; 32];
    const STATEMENT: W = [0x57; 32];
    let own = evidence(4, 5);
    let hash = scaas_ua::keccak256(&[1]);
    let other = Evidence {
        proof: "0x02".into(),
        ..own.clone()
    };
    let runs = Cell::new(0);
    // the proofs that verify
    let go = |items: &[(&Evidence, Source)], good: &[&str]| {
        runs.set(0);
        let items = items.iter().map(|(e, f)| ((*e).clone(), f.clone()));
        let open = |e: &Evidence| {
            runs.set(runs.get() + 1);
            let ok = good.contains(&&e.proof[..]);
            ok.then_some(7).ok_or(SdkError::Argument)
        };
        read_link((&KEY, &hash), items.collect(), open, |_| Ok(STATEMENT)).unwrap()
    };
    let unread = |u| (Link::Unread(u), None);
    let no = |replacement| Link::Read { no: 7, replacement };
    let landing = |v: &[(W, W)]| Source::Landing(v.to_vec());
    let verdict = landing(&[(STATEMENT, hash)]);
    assert_eq!(go(&[], &[]), unread(Unread::HistoryUnavailable));
    // the landed proof, from anywhere
    for from in [Source::Given, landing(&[])] {
        let got = go(&[(&own, from)], &["0x01"]);
        assert_eq!((got, runs.get()), ((no(false), Some(own.clone())), 1));
    }
    // the hash is equal and it does not verify: nobody is blamed without the landed verdict's own statement
    let bare = [
        Source::Given,
        landing(&[]),
        landing(&[([0x58; 32], hash)]),
        landing(&[(STATEMENT, [9; 32])]),
    ];
    for from in bare {
        assert_eq!(go(&[(&own, from.clone())], &[]), unread(Unread::Mismatched));
        assert_eq!(runs.get(), 1, "{from:?}");
    }
    let (statement, refused) = (STATEMENT, Some(own.clone()));
    let refused = (
        Link::Unread(Unread::LandedProofRefused { statement }),
        refused,
    );
    assert_eq!(go(&[(&own, verdict.clone())], &[]), refused);
    // another proof where the landed one is asked for: no verification, though it would pass, and the next source is tried
    let items = [(&other, verdict.clone())];
    assert_eq!(go(&items, &["0x01", "0x02"]), unread(Unread::Mismatched));
    assert_eq!(runs.get(), 0);
    let items = [(&other, verdict.clone()), (&own, verdict.clone())];
    assert_eq!(go(&items, &["0x01", "0x02"]).0, no(false));
    // the same proof given on purpose: verified, and shown as what it is; one that does not verify blames nobody
    let items = [(&other, Source::Given)];
    assert_eq!(go(&items, &["0x02"]), (no(true), Some(other.clone())));
    assert_eq!(go(&items, &[]), unread(Unread::Mismatched));
    assert_eq!(runs.get(), 1);
    // another link's item
    let items = [(&evidence(3, 5), Source::Given)];
    assert_eq!(go(&items, &["0x01"]), unread(Unread::Mismatched));
    assert_eq!(runs.get(), 0);
    // this device's fault is no verdict
    let fault = |_: &Evidence| Err(SdkError::Internal);
    let items = vec![(own.clone(), verdict)];
    let got = read_link((&KEY, &hash), items, fault, |_| Ok(STATEMENT));
    assert_eq!(code(got), "Internal");
}

#[test]
fn export_import_round_trip() {
    // one read from its transaction, one with no landing place
    let l = [
        evidence(1, 1),
        Evidence {
            at: None,
            ..evidence(2, 1)
        },
    ];
    let b = export(&l).unwrap();
    assert_eq!(import(&b).unwrap(), l);
    let twice = export(&[evidence(1, 1), evidence(1, 2)]).unwrap();
    assert_eq!(code(import(&twice)), "Argument");
    // the form before the link's own field, and one this SDK does not know: by name, whatever it holds
    let at = json!({"chainUid": vec![0; 32], "block": 9, "blockHash": vec![1; 32], "tx": vec![1; 32], "call": 0,
        "nullifierKey": vec![1; 32]});
    let old = json!({"v": 1, "links": [{"at": at, "op": {}, "proof": "0x01"}]});
    assert_eq!(
        code(import(old.to_string().as_bytes())),
        "AuditExportVersion"
    );
    let mut v: Value = serde_json::from_slice(&b).unwrap();
    v["v"] = 3.into();
    let v = v.to_string();
    assert_eq!(code(import(v.as_bytes())), "AuditExportVersion");
    // an item of the old form under the new version
    let old = json!({"v": 2, "links": old["links"]}).to_string();
    assert_eq!(code(import(old.as_bytes())), "Argument");
    assert_eq!(code(import(&b[1..])), "Argument");
}
