// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 4: the configuration is a filter, and step 2 of VS-0018 refuses by it with no chain read (VS-0004, VS-0019).
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use std::sync::atomic::Ordering::SeqCst;

use lean::*;
use pqz_ffi::stmt::{self, Form};
use scaas_pqz_verifier::lean::ENTRIES;
use scaas_pqz_verifier::Config;
use serde_json::{json, Value};
use world::*;

fn service() -> Lean {
    Lean::new(world(&transfer(), &[]), all_valid(), &CONFIG)
}

async fn code(s: &Lean, q: &Value) -> Result<(), &'static str> {
    s.ask(q).await
}

/// `q` reaches the chain and passes; with `change` it is `want`, and the chain is asked nothing.
async fn refused_after(q: Value, change: impl Fn(&mut Value), want: &str) {
    let s = service();
    assert_eq!(code(&s, &q).await, Ok(()), "control");
    assert!(s.asked() > 0, "control: the chain is asked");
    let (mut q, s) = (q, service());
    change(&mut q);
    assert_eq!(code(&s, &q).await, Err(want));
    assert_eq!(s.asked(), 0, "{want} after a chain read");
}

fn payment() -> Value {
    asking(SINGLE, &transfer(), b"proof")
}

async fn refused(field: &str, v: Value, want: &str) {
    refused_after(payment(), |q| q[field] = v.clone(), want).await
}

fn at(t: u64) -> Value {
    json!(t.to_string())
}

#[tokio::test]
async fn another_version_is_bad_request() {
    refused("v", json!(2), "BAD_REQUEST").await;
}

#[tokio::test]
async fn chain_mismatch() {
    refused("chainId", json!(CHAIN_ID + 1), "CHAIN_MISMATCH").await;
}

#[tokio::test]
async fn not_this_verifier_single() {
    refused("verifier", json!(A), "NOT_THIS_VERIFIER").await;
}

#[tokio::test]
async fn expires_at_not_a_multiple_of_60() {
    refused("expiresAt", at(NOW + 301), "REQUEST_EXPIRED").await;
}

#[tokio::test]
async fn expires_at_now() {
    refused("expiresAt", at(NOW), "REQUEST_EXPIRED").await;
}

#[tokio::test]
async fn expires_at_one_second_past_the_cap() {
    let mut q = payment();
    q["expiresAt"] = at(NOW + 600);
    let s = service();
    assert_eq!(code(&s, &q).await, Ok(()), "600 s ahead");
    let s = service();
    s.now.store(NOW - 1, SeqCst);
    assert_eq!(code(&s, &q).await, Err("REQUEST_EXPIRED"), "601 s ahead");
    assert_eq!(s.asked(), 0);
}

#[tokio::test]
async fn valid_until_at_now() {
    refused("verdictValidUntil", at(NOW), "VALID_UNTIL_RANGE").await;
}

#[tokio::test]
async fn valid_until_one_past_the_cap() {
    let mut q = payment();
    q["verdictValidUntil"] = at(NOW + 1200);
    let past = |q: &mut Value| q["verdictValidUntil"] = at(NOW + 1201);
    refused_after(q, past, "VALID_UNTIL_RANGE").await;
}

#[tokio::test]
async fn known_entry_not_served() {
    let st = blank(Form::Burn.stmt_len(), stmt::PQZL_ID);
    let s = service();
    let burn = asking("mtxUnshield", &st, b"");
    assert_eq!(code(&s, &burn).await, Ok(()), "control: served");
    let without = CONFIG.replace(r#""mtxUnshield", "#, "");
    let s = Lean::new(world(&st, &[]), all_valid(), &without);
    assert_eq!(code(&s, &burn).await, Err("OP_NOT_SERVED"));
    // the pool's entries are not in this configuration
    for e in ENTRIES.iter().filter(|e| e.starts_with("mtxPool")) {
        assert_eq!(
            code(&s, &asking(e, &st, b"")).await,
            Err("OP_NOT_SERVED"),
            "{e}"
        );
    }
    assert_eq!(s.asked(), 0);
}

#[tokio::test]
async fn debit_carrying_pool_auth_is_bad_request() {
    let moved = |q: &mut Value| {
        q["poolAuth"] = q["pqzAuth"].take();
        q.as_object_mut().unwrap().remove("pqzAuth");
    };
    refused_after(payment(), moved, "BAD_REQUEST").await;
}

/// One byte more, which no form of any entry has.
#[tokio::test]
async fn statement_length() {
    let mut st = transfer();
    st.push(0);
    refused("statement", json!(hx(&st)), "STATEMENT_LENGTH").await;
}

#[tokio::test]
async fn proof_too_large() {
    // a payment's proof system is PQZL, known at step 3; before the token is, the larger of the two bounds holds
    let of = |n: usize| asking(SINGLE, &transfer(), &vec![0; n]);
    let max = stmt::MAX_PROOF_PQZL.max(stmt::MAX_PROOF_PQZH);
    let more = |q: &mut Value| *q = of(max + 1);
    refused_after(of(stmt::MAX_PROOF_PQZL), more, "PROOF_TOO_LARGE").await;
}

/// Each entry takes the lengths of its own op and no other's.
#[tokio::test]
async fn an_entry_takes_its_own_lengths() {
    let forms = |l: &[Form]| l.iter().map(|f| f.stmt_len()).collect::<Vec<_>>();
    let multi = stmt::built_legs(&stmt::PQZL_ID).iter();
    let multi = multi.flat_map(|&m| [stmt::multi_len(m, false), stmt::multi_len(m, true)]);
    let single = [
        Form::Transfer,
        Form::Transfer0,
        Form::TransferSplit,
        Form::TransferSplit0,
    ];
    let second = |op: u8| {
        let of = stmt::aud2::AUD2_FORMS.iter().filter(|f| f.op == op);
        of.map(|f| f.stmt).collect::<Vec<_>>()
    };
    let all = [
        (
            vec![SINGLE, "mtxConfidentialTransferSingleCompact"],
            forms(&single),
        ),
        (
            vec!["mtxConfidentialTransfer", "mtxConfidentialTransferCompact"],
            multi.collect(),
        ),
        (
            vec!["mtxUnshield", "mtxUnshieldUnwrap"],
            forms(&[Form::Burn]),
        ),
        (vec!["verifyTransferAmount"], forms(&[Form::DiscloseSender])),
        (
            vec![TAX],
            stmt::tax::TAX_FORMS.iter().map(|f| f.4).collect(),
        ),
        (vec![TRANSFER_2], second(18)),
        (vec![TAX_2], second(19)),
        (vec![DISCLOSE_2], forms(&[Form::DiscloseAuditor2])),
    ];
    let s = service();
    for (entries, own) in &all {
        for n in all.iter().flat_map(|x| &x.1) {
            for e in entries {
                let id = if *e == TAX {
                    stmt::tax::PQZL_TAX_ID
                } else if [TRANSFER_2, TAX_2].contains(e) {
                    stmt::aud2::PQZL_AUD2_ID
                } else {
                    stmt::PQZL_ID
                };
                let r = s
                    .svc
                    .admit(&decoded(&asking(e, &blank(*n, id), b"")).unwrap());
                let want = if own.contains(n) {
                    None
                } else {
                    Some("STATEMENT_LENGTH")
                };
                assert_eq!(r.err().map(|e| e.error), want, "{e}: {n} B");
            }
        }
    }
}

// ------------------------------------------------------------------ the taxed payment's lengths and ids (VS-0003)

#[tokio::test]
async fn taxed_length_with_pqzl_id_in_word_1_is_statement_proof_system() {
    let (st, proof) = tax_vector("S0F1A1");
    let other = blank(st.len(), stmt::PQZL_ID);
    let change = |q: &mut Value| q["statement"] = json!(hx(&other));
    refused_after(asking(TAX, &st, &proof), change, "STATEMENT_PROOF_SYSTEM").await;
}

#[tokio::test]
async fn whole_op_1_statement_under_the_taxed_entry_is_statement_length() {
    let (st, proof) = tax_vector("S0F1A1");
    let (whole, _) = vector("TRANSFER", None);
    let change = |q: &mut Value| q["statement"] = json!(hx(&whole));
    refused_after(asking(TAX, &st, &proof), change, "STATEMENT_LENGTH").await;
}

#[tokio::test]
async fn transfer_with_a_tax_id_in_word_1_is_statement_proof_system() {
    for id in [stmt::tax::PQZL_TAX_ID, stmt::tax::PQZL_TAX_SPLIT_ID] {
        let st = blank(transfer().len(), id);
        refused("statement", json!(hx(&st)), "STATEMENT_PROOF_SYSTEM").await;
    }
}

// ------------------------------------------------------------------ the configuration (VS-0019)

/// `CONFIG` without its key `k`.
fn without(k: &str) -> String {
    let keep = |l: &&str| !l.starts_with(&format!("{k} ="));
    let t: Vec<&str> = CONFIG.lines().filter(keep).collect();
    assert_eq!(t.len() + 1, CONFIG.lines().count(), "{k}");
    t.join("\n")
}

fn starts(config: &str) -> Result<Config, String> {
    Config::parse(config).map_err(|e| e.to_string())
}

#[test]
fn config_without_valid_max_secs_does_not_start() {
    assert!(starts(&CONFIG).is_ok());
    for k in [
        "valid_max_secs",
        "sig_max",
        "record_store",
        "key_claims_max",
        "list_max",
    ] {
        let e = starts(&without(k)).unwrap_err();
        assert!(e.contains(k), "{e}");
    }
}

#[test]
fn config_defaults_are_the_specs() {
    let c = starts(&CONFIG).unwrap();
    let got = (c.request_max_secs, c.sync_wait_ms, c.result_keep_secs);
    assert_eq!(got, (600, 2_000, 86_400));
}

#[test]
fn config_unknown_key_refused() {
    let e = starts(&format!("valid_max_sec = 60\n{}", *CONFIG)).unwrap_err();
    assert!(e.contains("valid_max_sec"), "{e}");
}

#[test]
fn config_out_of_range_refused() {
    for (k, good, bad) in [
        ("valid_max_secs", vec!["60", "3600"], vec!["59", "3601"]),
        ("request_max_secs", vec!["60"], vec!["59"]),
        ("sig_max", vec!["7856"], vec!["7855"]),
        ("key_claims_max", vec!["1"], vec!["0"]),
        ("list_max", vec!["1"], vec!["0"]),
    ] {
        let with = |v: &str| {
            let rest = if k == "request_max_secs" {
                CONFIG.clone()
            } else {
                without(k)
            };
            starts(&format!("{k} = {v}\n{rest}"))
        };
        for v in good {
            assert!(with(v).is_ok(), "{k} = {v}");
        }
        for v in bad {
            assert!(with(v).unwrap_err().contains(k), "{k} = {v}");
        }
    }
    // an entry of no name, none at all
    for v in [r#"["mtxNothing"]"#, "[]"] {
        assert!(entries(v).unwrap_err().contains("entries"), "{v}");
    }
}

fn entries(v: &str) -> Result<Config, String> {
    let at = CONFIG.find("entries = ").unwrap();
    let end = at + CONFIG[at..].find("]\n").unwrap() + 1;
    starts(&format!("{}entries = {v}{}", &CONFIG[..at], &CONFIG[end..]))
}

#[test]
fn pool_entries_are_served_where_the_set_has_a_pool() {
    let pool = ENTRIES.iter().filter(|e| e.starts_with("mtxPool"));
    let served: Vec<bool> = pool
        .map(|e| entries(&json!([e]).to_string()).is_ok())
        .collect();
    assert_eq!(served, [stmt::pool::HAS_POOL; 13]);
}

#[test]
fn example_config_parses_and_holds_no_secret() {
    let text = include_str!("../pqz-verifier.example.toml");
    // the operator's own chain, registry and release stand as zeros
    let own = text
        .replace("0x0000", "0x5ca5")
        .replace("n2304-kmax4096", stmt::SET);
    let c = starts(&own).unwrap();
    assert_eq!(c.entries.len(), 8);
    let t: toml::Table = text.parse().unwrap();
    for (k, v) in &t {
        let secret = [
            "password",
            "mnemonic",
            "secret",
            "credential",
            "token",
            "seed",
        ];
        let named = secret.iter().any(|s| k.contains(s)) && v.is_str();
        let name = |v: &str| v.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
        assert!(
            !named || (k.ends_with("_env") && name(v.as_str().unwrap())),
            "{k}"
        );
        let long = v.as_str().is_some_and(|v| v.len() >= 64);
        assert!(!long || k == "chain_uid", "{k}: 32 bytes in the example");
    }
}
