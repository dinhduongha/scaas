// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 32: the handoff's every refusal beside the one that matches, one change each. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::fixture::{CHAIN, TOKEN};
use super::*;
use crate::text::hex;
use serde_json::json;

const ME: W = [0x5a; 32];

fn handoff() -> Handoff {
    let op = json!({"chainUid": hex(&CHAIN), "token": hex(&TOKEN), "depositor": hex(&ME), "depositNo": 7,
        "leafIndex": 3, "nullifier": {"w0": hex(&[1; 32]), "w1": hex(&[2; 32])}, "payout": 1,
        "amount": "1000000", "keyVersion": 0, "salt": hex(&[3; 16]), "openingsHash": hex(&[0; 32]),
        "validUntilBlock": 900});
    Handoff {
        op,
        proof: "0x0102".into(),
    }
}
fn judge() -> Judge {
    Judge {
        pool: (CHAIN, TOKEN),
        signer: ME,
        value: 1_000_000,
        record: Some((ME, 2)),
        next_index: 4,
        spent: false,
        block: 900,
        proof_max: 2,
    }
}

#[test]
fn a_handoff_is_held_to_state_and_the_confirmed_terms() {
    handoff().check(&judge()).unwrap();
    assert_eq!(format!("{:?}", handoff()), "Handoff");
    let no = |what: &str, h: &Handoff, j: &Judge| {
        let e = h.check(j).err().map(|e| e.code());
        assert_eq!(e, Some("HandoffMismatch"), "{what}");
    };
    type Edit = (&'static str, Value);
    let ops: [Edit; 9] = [
        ("chainUid", hex(&[8; 32]).into()),
        ("token", hex(&[8; 20]).into()),
        ("depositor", hex(&[8; 32]).into()),
        ("leafIndex", 4.into()),
        ("payout", 2.into()),
        ("amount", "999999".into()),
        ("validUntilBlock", 899.into()),
        ("amount", Value::Null),
        ("extra", 1.into()),
    ];
    for (k, v) in ops {
        let mut h = handoff();
        h.op[k] = v;
        no(k, &h, &judge());
    }
    let mut h = handoff();
    h.op.as_object_mut().unwrap().remove("salt");
    no("a field missing", &h, &judge());
    for p in ["0x", "0x010203", "zz"] {
        let mut h = handoff();
        h.proof = p.into();
        no(p, &h, &judge());
    }
    type Turn = (&'static str, fn(&mut Judge));
    let turns: [Turn; 5] = [
        ("another's deposit", |j| j.record = Some(([1; 32], 2))),
        ("in the sink", |j| j.record = Some((ME, 1))),
        ("no deposit", |j| j.record = None),
        ("spent", |j| j.spent = true),
        ("another value confirmed", |j| j.value = 1),
    ];
    for (what, f) in turns {
        let mut j = judge();
        f(&mut j);
        no(what, &handoff(), &j);
    }
}

#[test]
fn a_ragequit_ends_by_its_nullifier_and_salt() {
    let nf = [[1u8; 32], [2; 32]].concat();
    let want = Ends::Ragequit {
        key: scaas_ua::keccak256(&nf),
        salt: [3; 16],
    };
    assert_eq!(ends(&handoff().op).unwrap(), want);
}

/// PQP-0032: the nullifier is its 64 bytes: a longer or shorter text of the same number is another record's key, never signed.
#[test]
fn a_handoff_names_its_nullifier_in_whole() {
    let h = handoff();
    let made = PqzAnonRagequitHandoff::of(&h.op, &h.proof.clone().into()).unwrap();
    assert_eq!(made.parts().unwrap().op, h.op);
    let digits = made.nullifier[2..].to_owned();
    for (what, text) in [
        (
            "65 bytes",
            format!("0x{}00{}", &digits[..64], &digits[64..]),
        ),
        ("63 bytes", format!("0x{}", &digits[..126])),
        ("none", "0x".into()),
    ] {
        let other = PqzAnonRagequitHandoff {
            nullifier: text,
            ..made.clone()
        };
        let e = other.parts().err().map(|e| e.code());
        assert_eq!(e, Some("HandoffMismatch"), "{what}");
    }
}
