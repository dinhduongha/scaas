// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The issuer's exclusion and the ASP's root through the binary (ZAP-0077's rows, ZAP-0025, ZAP-0075; Zether pool L6 Task 10): each
//! form of the exclusion shown and asked by the path its kind has, and a path gone stale reviewed again. UNAUDITED.
use super::pool_world::{chain_derived, excluded, labels, named_asp, pool, siblings};
use super::receive_tests::Live;
use super::registry_world::*;
use super::view_key_tests::between;
use super::zether_world::{be, hex, map_slot, put};
use super::*;
use serde_json::json;

pub const ROUTER: &str = "0x5ca00000000000000000000000000000000000a7";

/// A `CHAIN_DERIVED` pool on a chain with a router (where `router`), the seed's UA registered: its token.
pub fn issuer(tag: &str, router: bool) -> (World, String) {
    let w = World::with(tag, |p| {
        p["gas_opt_in"] = json!(["reference"]);
        if router {
            p["router"] = json!(ROUTER);
        }
    });
    let token = pool(&w, "lineage_bundle", "final");
    chain_derived(&w, &token, 0);
    put(
        &w.chain,
        World::REGISTRY,
        &map_slot(&ua(P256), &be(0)),
        &be(P256.into()),
    );
    let mut c = w.chain.lock().unwrap();
    c.domains.insert(
        ROUTER.into(),
        ("SCaaS GovernanceRouter".into(), fake_chain::uid()),
    );
    c.native_balance = u64::MAX / 2;
    drop(c);
    (w, token)
}

pub fn native(w: &World) -> Value {
    json!({"Native": {"seed": w.seed, "network": "evm", "index": 0}})
}

fn p256(w: &World, index: u32) -> Value {
    json!({"Ua": {"seed": w.seed, "kind": P256, "account": 0, "index": index}})
}

fn case(n: u8) -> String {
    hex(&[n; 32])
}

fn exclusion(w: &World, key: Value, token: &str, label: &str) -> Value {
    let until = w.chain.lock().unwrap().timestamp + 600;
    json!({"key": key, "chain": "local", "token": token, "label": label, "reference": case(0xc5), "batch": "7",
        "envelope": {"valid_until": until, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null}})
}

pub fn words(call: &str, r: &Value) -> Vec<String> {
    let mut a = vec!["admin".to_string(), call.into()];
    a.extend(as_flags(r));
    a
}

fn relay(w: &World) -> String {
    json!({"SelfRelay": {"payer": native(w)}}).to_string()
}

/// `call` of `r` by the path `path`, answered `answer`.
pub fn run_on(w: &World, path: &str, call: &str, r: &Value, answer: &str) -> Output {
    let a = words(call, r);
    let options = ["--unlock", &w.seed, "--passphrase-fd", "4", "--path", path];
    w.by(
        &options,
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        answer,
    )
}

fn exclude(w: &World, r: &Value, answer: &str) -> Output {
    run_on(w, &relay(w), "zether-anon-exclude", r, answer)
}

fn row(review: &Value, name: &str) -> String {
    let all = review.as_array().unwrap();
    let f = all.iter().find(|f| f["name"] == name);
    f.unwrap_or_else(|| panic!("no row {name}: {review}"))["value"]
        .as_str()
        .unwrap()
        .into()
}

fn sent(w: &World) -> Vec<String> {
    w.chain.lock().unwrap().sent.clone()
}

/// What a transaction carries of the path `s`.
fn carries(raw: &str, s: &[String]) -> bool {
    raw.contains(&s.iter().map(|x| &x[2..]).collect::<String>())
}

/// Another exclusion while the question stands makes the path stale: the attempt ends by the SDK's name with nothing signed or sent.
/// The command run again is another review of the new path under the same `ref`, and asks again.
#[test]
fn a_stale_exclusion_is_reviewed_and_asked_again() {
    let (w, token) = issuer("ex-stale", true);
    let r = exclusion(&w, p256(&w, 0), &token, &hex(&labels(&w, &token)[1]));
    let first = siblings(&w, &token, 1);
    let mut shown = Value::Null;
    let a = words("zether-anon-exclude", &r);
    let act = |v: &Value| {
        shown = v["review"].clone();
        excluded(&w, &token, 0);
    };
    let path = relay(&w);
    let o = between(
        &w,
        &["--path", &path],
        &a.iter().map(String::as_str).collect::<Vec<_>>(),
        act,
        "y\n",
    );
    assert_eq!(code(&o), "PreparedStale", "{}", err(&o));
    assert!(sent(&w).is_empty(), "sent on a path nobody was shown");
    assert_eq!(
        lines(&o).len(),
        1,
        "one question, no second attempt of the CLI's own"
    );
    let next = siblings(&w, &token, 1);
    assert_ne!(first, next);
    let held = |review: &Value, s: &[String]| {
        let t = review.to_string();
        s.iter().all(|x| t.contains(&x[2..]))
    };
    assert!(held(&shown, &first), "the path is shown");
    let o = exclude(&w, &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let again = lines(&o)[0]["review"].clone();
    assert!(held(&again, &next) && !held(&again, &first));
    for n in ["ref", "label"] {
        assert_eq!(row(&again, n), row(&shown, n), "{n}");
    }
    assert_eq!(row(&again, "ref"), case(0xc5));
    assert!(row(&again, "effect").contains("permanent"));
    assert!(sent(&w).is_empty());
    let o = exclude(&w, &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let raw = sent(&w);
    assert_eq!(raw.len(), 1);
    assert!(carries(&raw[0], &next));
}

/// A native holder's exclusion is its own transaction: its rows and its quote are shown, and it is sent on `y` alone.
#[test]
fn a_native_holders_exclusion_is_its_own_transaction() {
    let (w, token) = issuer("ex-native", false);
    let label = hex(&labels(&w, &token)[2]);
    let r = exclusion(&w, native(&w), &token, &label);
    let o = exclude(&w, &r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let v = lines(&o)[0].clone();
    assert_eq!(
        (row(&v["review"], "label"), row(&v["review"], "ref")),
        (label, case(0xc5))
    );
    assert!(row(&v["review"], "effect").contains("permanent"));
    assert_eq!(v["quote"]["to"], token);
    assert!(sent(&w).is_empty());
    let o = exclude(&w, &r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    assert!(lines(&o)[1]["tx"].is_string());
    let raw = sent(&w);
    assert_eq!(raw.len(), 1, "{:?}", lines(&o));
    assert!(carries(&raw[0], &siblings(&w, &token, 2)), "another path");
}

/// What an exclusion cannot be is refused by the SDK's name before anything is asked.
#[test]
fn an_exclusion_is_refused_by_name() {
    let (w, token) = issuer("ex-refused", true);
    let good = exclusion(&w, p256(&w, 0), &token, &hex(&labels(&w, &token)[1]));
    let with = |at: &str, v: Value| {
        let mut r = good.clone();
        *r.pointer_mut(at).unwrap() = v;
        r
    };
    excluded(&w, &token, 0);
    let bad = [
        with("/reference", json!(case(0))),
        with("/envelope/fee", json!("1")),
        with("/label", json!(case(9))),
        with("/label", json!(hex(&labels(&w, &token)[0]))),
        with("/key/Ua/kind", json!(0x0141)),
    ];
    for r in &bad {
        let o = exclude(&w, r, "y\n");
        assert_eq!(
            (code(&o), out(&o)),
            ("Argument".into(), String::new()),
            "{r}"
        );
    }
    assert_eq!(code(&exclude(&w, &good, "n\n")), "NotConfirmed", "control");
    named_asp(&w, &token);
    assert_eq!(
        code(&exclude(&w, &good, "y\n")),
        "Argument",
        "a pool under another mode"
    );
    assert!(sent(&w).is_empty());
    let (w, token) = issuer("ex-no-router", false);
    let r = exclusion(&w, p256(&w, 0), &token, &hex(&labels(&w, &token)[1]));
    assert_eq!(code(&exclude(&w, &r, "y\n")), "SubmitPathNone");
}

/// The registry's answers for a 2-of-3 `msig` of the seed's p256 keys 0 to 2, each slot enabled and accepted: its UA, and the
/// wallet's index of each slot's key.
fn msig(w: &World) -> (String, Vec<u32>) {
    use scaas_ua::ua_portable::{MsigMember, MsigStructure};
    let mut keys: Vec<([u8; 32], u32)> = (0..3)
        .map(|i| (wallet().ua_key(P256, 0, i).unwrap().ua().unwrap(), i))
        .collect();
    keys.sort();
    let member = |k: &([u8; 32], u32)| MsigMember {
        kind: P256,
        id: k.0,
        weight: 1,
    };
    let s = MsigStructure {
        threshold: 2,
        members: keys.iter().map(member).collect(),
    };
    let kd = s.key_data();
    let id = hex(&scaas_ua::derive_ua(0x0120, &kd, false).unwrap());
    let n = |x: u64| format!("{x:064x}");
    let mut data = hex(&kd)[2..].to_string();
    data.push_str(&"0".repeat(data.len().next_multiple_of(64) - data.len()));
    let slots: String = s
        .members
        .iter()
        .map(|m| format!("{}{}{}", n(P256.into()), &hex(&m.id)[2..], n(1)))
        .collect();
    let mut c = w.chain.lock().unwrap();
    for (view, out) in [
        (
            "registrationOf(bytes32)",
            format!("{}{}{}{data}", n(0x120), n(0x40), n(kd.len() as u64)),
        ),
        (
            "msigOf(bytes32)",
            format!("{}{}{}{}{slots}", n(0x20), n(2), n(0x40), n(3)),
        ),
        ("msigStateOf(bytes32)", format!("{}{}{}", n(0), n(7), n(7))),
        ("isRegistered(bytes32)", n(1)),
        ("memberSigHashOf(bytes32,uint256)", "ab".repeat(32)),
    ] {
        let sel = &hex(&scaas_ua::keccak256(view.as_bytes()))[..10];
        c.answers.push((
            World::REGISTRY.into(),
            format!("{sel}{}", &id[2..]),
            format!("0x{out}"),
        ));
    }
    (id, keys.into_iter().map(|k| k.1).collect())
}

/// An `msig` that holds the role signs by its members through `op member-sign`, each asked on its own; a member twice or a set short
/// of the threshold is `UAPoP`, nothing sent.
#[test]
fn an_msigs_exclusion_is_signed_by_its_members() {
    let (w, token) = issuer("iss-msig", true);
    let (id, keys) = msig(&w);
    let label = hex(&labels(&w, &token)[0]);
    let slot = |i: usize| json!({"Member": {"index": i, "key": p256(&w, keys[i])}});
    let prepare = |name: &str, slots: Value| {
        let r = exclusion(
            &w,
            json!({"Msig": {"ua": id, "slots": slots}}),
            &token,
            &label,
        );
        let mut a = vec!["--as".to_string(), name.into()];
        a.extend(words("zether-anon-exclude", &r));
        json!(a)
    };
    let quote = |of: &str| {
        json!([
            "--as",
            "q",
            "op",
            "quote-with-gas",
            "--prepared",
            of,
            "--path",
            relay(&w),
            "--gas",
            "3000000"
        ])
    };
    let submit = |of: &str| json!(["op", "submit", "--prepared", of, "--quote", "q"]);
    let sign = json!(["op", "member-sign", "--prepared", "a"]);
    let o = registration_tests::typed(&w, &[prepare("a", json!([slot(0)])), sign.clone()], "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let o = registration_tests::typed(&w, &[prepare("a", json!([slot(0)])), sign], "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let v = lines(&o);
    assert_eq!(row(&v[1]["review"], "label"), label);
    let signed = json!({"Signed": {"index": 0, "member": v[2]["signature"]}});
    // before any is sent: a sent one ends its batch
    for slots in [json!([signed, slot(0)]), json!([signed])] {
        let all = [prepare("c", slots.clone()), quote("c"), submit("c")];
        let o = registration_tests::typed(&w, &all, "y\n");
        assert_eq!(code(&o), "UAPoP", "{slots}: {}", err(&o));
        // the prepare's line, the quote's and the review `op submit` asks with: it is the step refused
        let v = lines(&o);
        assert_eq!(v.len(), 3, "{v:?}");
        assert_eq!(row(&v[2]["review"], "label"), label);
        assert!(sent(&w).is_empty(), "{slots}");
    }
    let mut live = Live::new(&w);
    live.say(prepare("b", json!([signed, slot(2)])), 1);
    live.say(quote("b"), 1);
    let v = live.say(submit("b"), 2);
    assert!(v[1]["op"].is_string(), "{}", v[1]);
    assert_eq!(sent(&w).len(), 1);
}

/// The ASP's root: the token, the root and its number shown, posted to the gateway that lists the entry on `y` alone; a pool under
/// another mode, a native key and post 0 are `Argument`, a chain whose gateways do not list it `SubmitPathNone`.
#[test]
fn an_asp_root_is_shown_and_asked() {
    let (w, token) = issuer("asp-root", false);
    let root = hex(&be(77));
    let r = json!({"key": p256(&w, 0), "chain": "local", "token": token, "root": root, "seq": 1, "valid_until_block": 1u64 << 40});
    let post =
        |r: &Value, answer: &str| run_on(&w, "Gateway", "zether-anon-set-asp-root", r, answer);
    assert_eq!(code(&post(&r, "y\n")), "SubmitPathNone");
    w.chain.lock().unwrap().gw_info["chains"][0]["pool_tokens"] = json!([{"token": token, "design": "zether",
        "relayer": hex(&[0; 32]), "fee_min": {}, "fee0_entries": ["mtxPoolSetAspRoot"]}]);
    assert_eq!(
        code(&post(&r, "y\n")),
        "Argument",
        "a pool under another mode"
    );
    named_asp(&w, &token);
    for (k, v) in [("key", native(&w)), ("seq", json!(0))] {
        let mut bad = r.clone();
        bad[k] = v;
        assert_eq!(code(&post(&bad, "y\n")), "Argument", "{k}");
    }
    let posted = || w.chain.lock().unwrap().bodies.clone();
    let o = post(&r, "n\n");
    assert_eq!(code(&o), "NotConfirmed", "{}", err(&o));
    let v = lines(&o)[0]["review"].clone();
    assert_eq!(
        (row(&v, "root"), row(&v, "seq"), row(&v, "contract")),
        (root.clone(), "1".into(), token.clone())
    );
    assert!(posted().is_empty());
    let o = post(&r, "y\n");
    assert_eq!(code(&o), "Ok", "{}", err(&o));
    let b = posted();
    assert!(b.len() == 1 && b[0].contains(&root[2..]), "{b:?}");
    assert!(sent(&w).is_empty());
}
