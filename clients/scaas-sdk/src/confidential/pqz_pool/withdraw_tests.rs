// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 30's rules on the committed requests and structs. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::fixture::{arr, row, token, vectors, SET};
use super::super::ops::Spent;
use super::*;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

#[test]
fn a_form_commits_to_its_continuations() {
    assert_eq!(Form::of(false, 2).unwrap(), Form::Public);
    assert_eq!(Form::of(true, 1).unwrap(), Form::Merged);
    assert_eq!(Form::of(true, 2).unwrap(), Form::TwoStep);
    for (h, f) in [(false, 0), (true, 0), (true, 3)] {
        assert_eq!(code(Form::of(h, f)), "Argument");
    }
    let owed = |f: Form, l| f.owed(l).into_iter().map(|x| x.1).collect::<Vec<_>>();
    use Priced::{Link, StepB};
    assert_eq!(owed(Form::Public, false), []);
    assert_eq!(owed(Form::Public, true), [Link]);
    assert_eq!(owed(Form::Merged, true), []);
    assert_eq!(owed(Form::TwoStep, false), [StepB]);
    assert_eq!(owed(Form::TwoStep, true), [StepB, Link]);
    use Priced::{StepA, Withdraw, WithdrawHidden};
    let first = [Form::Public, Form::Merged, Form::TwoStep].map(Form::first);
    assert_eq!(first, [Withdraw, WithdrawHidden, StepA]);
    assert!(!Form::Merged.reads_association(true));
    assert!(Form::TwoStep.reads_association(true));
    assert!(!Form::TwoStep.reads_association(false));
}

#[test]
fn a_hidden_payout_asks_a_bundle_and_the_held_key() {
    let all = vectors(&format!("pqz-pool/{SET}/requests.json"));
    let f = |n: &str| row(&all["requests"], n)["fields"].clone();
    let (t, with) = (token(), f("genuine/hidden-payout"));
    let b = &with["bundle"];
    let key = unhex(b["pqzKey"].as_str().unwrap()).unwrap();
    let scope: [u8; 1] = arr(&b["scope"]);
    let a = |held| Account {
        scope: scope[0],
        opening: b.get("openKem").is_some() && scope[0] == 3,
        held,
    };
    let go = |r: &Value, held| code(hidden_payee(&t, r, &a(held)));
    assert_eq!(go(&with, None), "ok");
    assert_eq!(go(&with, Some(&key)), "ok");
    let mut other = key.clone();
    other[0] ^= 1;
    assert_eq!(go(&with, Some(&other)), "PayoutBundleMismatch");
    let note = f("genuine/note-only");
    assert_eq!(go(&note, None), "PayoutBundleRequired");
    for r in [&note, &with] {
        let mut x = r.clone();
        x["token"] = crate::text::hex(&[9; 20]).into();
        assert_eq!(go(&x, None), "AnonRequestForeign");
        let mut x = r.clone();
        x["kemPkHash"] = crate::text::hex(&[9; 32]).into();
        assert_eq!(go(&x, None), "KemHashMismatch");
    }
}

#[test]
fn a_first_spend_ends_by_the_struct_it_proved() {
    let all = vectors(&format!("pqz-pool/{SET}/typed.json"));
    let of = |n: &str| {
        let mut r = all["ctx"].as_array().unwrap().iter();
        r.find(|r| r["struct"] == n).unwrap()["value"].clone()
    };
    for (form, name) in [
        (Form::Public, "PqzPoolWithdraw"),
        (Form::Merged, "PqzPoolWithdrawHidden"),
        (Form::TwoStep, "PqzPoolWithdrawStepA"),
    ] {
        let op = of(name);
        let nf = [&op["nullifier"]["w0"], &op["nullifier"]["w1"]];
        let nf = nf.map(arr::<32>).concat();
        let twin = ends((form, true), &op).unwrap();
        // with a second auditor its own event (SAU-0039); a public payout has none of it
        let of_twin = match form {
            Form::TwoStep => 7,
            _ => 9,
        };
        assert!(
            form == Form::Public
                || matches!(twin, Ends::FirstSpend { event, .. } if event == of_twin)
        );
        let got = ends((form, false), &op).unwrap();
        // as a message holds it, its words decimal
        let mut said = op.clone();
        for w in ["w0", "w1"] {
            let n = alloy::primitives::U256::from_be_bytes(arr::<32>(&op["nullifier"][w]));
            said["nullifier"][w] = n.to_string().into();
        }
        assert_eq!(field(&said, "nullifier").unwrap(), nf, "{name}");
        let Ends::FirstSpend {
            key,
            event,
            salt,
            w,
            recipient,
            change,
            ..
        } = got
        else {
            panic!("{name}")
        };
        assert_eq!(key, scaas_ua::keccak256(&nf), "{name}");
        assert_eq!(event, if form == Form::TwoStep { 3 } else { 1 });
        assert_eq!((salt, recipient), (arr(&op["salt"]), arr(&op["recipient"])));
        assert_eq!(change[..32], arr::<32>(&op["changeLeaf"]["w0"]));
        // the amount shows only where the record shows it
        assert_eq!(w > 0, form == Form::Public, "{name}");
    }
}

#[test]
fn a_landed_spend_owes_until_its_own_entries_are_there() {
    let see = |events: &[u8], link| {
        let s = events.iter().map(|e| Spent {
            key: [1; 32],
            event: *e,
            salt: [0; 16],
            w: 0,
            fee: 0,
            recipient: None,
            change: vec![],
        });
        let f = Final {
            spends: s.collect(),
            ..Final::default()
        };
        assert_eq!(obligations(&f, &[2; 32], link), [], "another note's");
        obligations(&f, &[1; 32], link)
    };
    assert_eq!(see(&[], true), []);
    assert_eq!(see(&[1], false), []);
    assert_eq!(see(&[1], true), [Tx::Link]);
    assert_eq!(see(&[3], true), [Tx::StepB, Tx::Link]);
    assert_eq!(see(&[3, 4], true), [Tx::StepB]);
    assert_eq!(see(&[3, 5], true), [Tx::Link]);
    assert_eq!(see(&[3, 4, 6], true), []);
    assert_eq!(see(&[2], true), []);
}

#[test]
fn an_offchain_first_spend_names_its_relayer() {
    assert_eq!(code(bound_relayer(true, &[0; 20])), "Argument");
    assert_eq!(code(bound_relayer(true, &[1; 20])), "ok");
    assert_eq!(code(bound_relayer(false, &[0; 20])), "ok");
}
