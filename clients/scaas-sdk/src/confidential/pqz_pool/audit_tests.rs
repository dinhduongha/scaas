// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 33: each unread case under its own name, the export's round trip. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::fixture::{token, CHAIN};
use super::*;

fn evidence(key: u8, tx: u8) -> Evidence {
    Evidence {
        at: Locator {
            chain_uid: CHAIN,
            block: 9,
            block_hash: [1; 32],
            tx: [tx; 32],
            call: 0,
            nullifier_key: [key; 32],
        },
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
        let ask = |b: &Value| number(&free("poolLinkRead", b, &PqzPoolHandles::default())?);
        read(ask, &[2; 32], &words, 1, e, landed).unwrap()
    };
    let (own, other) = (evidence(4, 5), evidence(4, 6));
    let unread = Link::Unread;
    assert_eq!(go(None, None), unread(Unread::HistoryUnavailable));
    assert_eq!(go(Some(&other), Some(&own.at)), unread(Unread::Mismatched));
    assert_eq!(go(Some(&evidence(3, 5)), None), unread(Unread::Mismatched));
    let refused = unread(Unread::LandedProofRefused);
    assert_eq!(go(Some(&own), Some(&own.at)), refused);
    // an export alone, not shown to be the landed one: nobody is blamed
    assert_eq!(go(Some(&own), None), unread(Unread::Mismatched));
}

#[test]
fn export_import_round_trip() {
    let l = [evidence(1, 1), evidence(2, 1)];
    let b = export(&l).unwrap();
    assert_eq!(import(&b).unwrap(), l);
    let twice = export(&[evidence(1, 1), evidence(1, 2)]).unwrap();
    assert_eq!(code(import(&twice)), "Argument");
    let mut v: Value = serde_json::from_slice(&b).unwrap();
    v["v"] = 2.into();
    assert_eq!(code(import(v.to_string().as_bytes())), "Argument");
    assert_eq!(code(import(&b[1..])), "Argument");
}
