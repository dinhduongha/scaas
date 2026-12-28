// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 33: each unread case under its own name, the export's round trip. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::fixture::token;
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

#[test]
fn each_unread_case_is_shown_as_what_it_is() {
    let words = json!({"token": token().json(), "nullifierKey": crate::text::hex(&[4; 32])});
    let go = |e: Option<&Evidence>, landed: Option<&Locator>| {
        read(&PqzPoolHandles::default(), &[2; 32], &words, 1, e, landed).unwrap()
    };
    let (own, other) = (evidence(4, 5), evidence(4, 6));
    let unread = Link::Unread;
    assert_eq!(go(None, None), unread(Unread::HistoryUnavailable));
    assert_eq!(
        go(Some(&other), own.at.as_ref()),
        unread(Unread::Mismatched)
    );
    assert_eq!(go(Some(&evidence(3, 5)), None), unread(Unread::Mismatched));
    let refused = unread(Unread::LandedProofRefused);
    assert_eq!(go(Some(&own), own.at.as_ref()), refused);
    // an export alone, not shown to be the landed one: nobody is blamed
    assert_eq!(go(Some(&own), None), unread(Unread::Mismatched));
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
