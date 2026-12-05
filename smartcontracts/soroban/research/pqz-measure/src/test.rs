// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The measurement: the built wasm (env PQZ_MEASURE_WASM, from `stellar contract build`) registered in a testutils Env,
//! each call metered by the host's budget (Protocol 30 cost model) with the limits lifted, so a call over a limit still
//! gives its figure. One line per case: `case | cpu_insns | mem_bytes | x of tx_max_instructions | x of tx_memory_limit`.
//! The vectors are the set's committed ones (smartcontracts/vectors/pqz[/<set>]); pqzl native checks each verdict first.
extern crate std;

use crate::PqzMeasureClient;
use ml_dsa::{Keypair as _, MlDsa44, MlDsa65, MlDsa87, Seed, SigningKey};
use serde_json::Value;
use soroban_sdk::{Bytes, BytesN, Env};
use std::{format, println, string::String, vec::Vec};

/// InvocationResourceLimits::mainnet() of soroban-sdk 30.0.0 (= the quickstart's `--limits testnet`, runs/ of the T0 spike)
const TX_MAX_INSNS: u64 = 400_000_000;
const TX_MEM_LIMIT: u64 = 41_943_040;

fn vectors() -> std::path::PathBuf {
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../vectors/pqz");
    if pqzl::SET == "n2048-kmax1024" {
        base
    } else {
        base.join(pqzl::SET)
    }
}

fn json(f: &str) -> Value {
    let p = vectors().join(f);
    serde_json::from_str(
        &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .unwrap()
}

fn hex(s: &Value) -> Vec<u8> {
    let s = s.as_str().expect("hex").as_bytes();
    s.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// (statement under the PQZL id, proof) of a form
fn row(stmt_file: &str, form: &str) -> (u8, Vec<u8>, Vec<u8>) {
    let s = json(stmt_file);
    let r = s["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["form"] == form)
        .unwrap();
    let mut st = hex(&r["stmt"]);
    st[32..64].copy_from_slice(&pqzl::PROOF_SYSTEM_ID);
    let p = json("proof_pqzl.json");
    let r = p["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["form"] == form && r.get("case").is_none())
        .unwrap();
    (r["op"].as_u64().unwrap() as u8, st, hex(&r["proof"]))
}

fn setup() -> (Env, PqzMeasureClient<'static>) {
    let wasm = std::fs::read(
        std::env::var("PQZ_MEASURE_WASM").expect("PQZ_MEASURE_WASM: the built contract"),
    )
    .unwrap();
    println!("wasm {} B (max contract size 131072 B)", wasm.len());
    let env = Env::default();
    env.cost_estimate().disable_resource_limits();
    let id = env.register(wasm.as_slice(), ());
    let c = PqzMeasureClient::new(&env, &id);
    (env, c)
}

fn measure<R>(env: &Env, name: &str, f: impl FnOnce() -> R) -> R {
    env.cost_estimate().budget().reset_unlimited();
    let r = f();
    let b = env.cost_estimate().budget();
    let (cpu, mem) = (b.cpu_instruction_cost(), b.memory_bytes_cost());
    println!(
        "{} | {name} | {cpu} | {mem} | {:.2} | {:.2}",
        pqzl::SET,
        cpu as f64 / TX_MAX_INSNS as f64,
        mem as f64 / TX_MEM_LIMIT as f64
    );
    if std::env::var("PQZ_MEASURE_BUDGET").is_ok_and(|v| name.contains(&v)) {
        println!("{b}");
    }
    r
}

fn b(env: &Env, x: &[u8]) -> Bytes {
    Bytes::from_slice(env, x)
}

/// one case per test (wasmi runs a verify for about a minute: `cargo test <name>` keeps each run short)
fn case(form: &str, f: &str, fast: bool, reps: u32) {
    let (env, c) = setup();
    let (op, st, pf) = row(f, form);
    assert!(
        pqzl::Ctx::new().verify_fast(op, &st, &pf),
        "{form}: native verify_fast"
    );
    println!(
        "{} | {form} sizes | stmt {} B | proof {} B",
        pqzl::SET,
        st.len(),
        pf.len()
    );
    let (s, p) = (b(&env, &st), b(&env, &pf));
    let n = measure(&env, &format!("{form} copy only"), || c.copy(&s, &p));
    assert_eq!(n as usize, st.len() + pf.len());
    let name = format!(
        "{form} {} x{reps}",
        if fast {
            "verify_fast"
        } else {
            "verify (generic)"
        }
    );
    assert!(measure(&env, &name, || c.verify(
        &(op as u32),
        &s,
        &p,
        &fast,
        &reps
    )));
}

#[test]
fn transfer() {
    case("TRANSFER", "statement_transfer.json", true, 1);
}

#[test]
fn transfer_x2() {
    case("TRANSFER", "statement_transfer.json", true, 2);
}

#[test]
fn burn() {
    case("BURN", "statement_burn.json", true, 1);
}

#[test]
fn register() {
    case("REGISTER", "statement_register.json", true, 1);
}

/// negative.json "TRANSFER: proof middle byte bit 3 flipped" (reason verify): must refuse
#[test]
fn negative() {
    let (env, c) = setup();
    let n = json("negative.json");
    let r = n["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "pqzl" && r["name"] == "TRANSFER: proof middle byte bit 3 flipped")
        .unwrap();
    let (op, st, mut pf) = row("statement_transfer.json", "TRANSFER");
    let e = &r["edits"][0]["proof_flip"];
    pf[e[0].as_u64().unwrap() as usize] ^= 1 << e[1].as_u64().unwrap();
    assert!(
        !pqzl::Ctx::new().verify_fast(op, &st, &pf),
        "negative: native"
    );
    let (s, p) = (b(&env, &st), b(&env, &pf));
    let name: String = format!("NEGATIVE {} verify_fast", r["name"].as_str().unwrap());
    assert!(
        !measure(&env, &name, || c.verify(&(op as u32), &s, &p, &true, &1)),
        "negative: wasm"
    );
}

#[test]
fn mldsa_host() {
    let (env, c) = setup();
    let msg = [7u8; 32];
    macro_rules! one {
        ($p:ty, $f:ident, $tf:ident, $n:literal) => {{
            let k = SigningKey::<$p>::from_seed(&Seed::from([9u8; 32]));
            let pk = k.verifying_key().encode();
            let sig = k
                .expanded_key()
                .sign_deterministic(&msg, &[])
                .unwrap()
                .encode();
            let pk = BytesN::from_array(&env, &pk.as_slice().try_into().unwrap());
            let sig = BytesN::from_array(&env, &sig.as_slice().try_into().unwrap());
            measure(&env, $n, || c.$f(&pk, &b(&env, &msg), &sig));
            let mut bad = sig.to_array();
            bad[5] ^= 1;
            assert!(
                c.$tf(&pk, &b(&env, &msg), &BytesN::from_array(&env, &bad))
                    .is_err(),
                "{}: bad signature",
                $n
            );
        }};
    }
    one!(MlDsa44, mldsa44, try_mldsa44, "ML-DSA-44 host verify");
    one!(MlDsa65, mldsa65, try_mldsa65, "ML-DSA-65 host verify");
    one!(MlDsa87, mldsa87, try_mldsa87, "ML-DSA-87 host verify");
}
