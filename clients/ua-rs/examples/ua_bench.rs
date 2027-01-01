// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ua-rs-sign T17: the reference bench, through ua-rs's public API in a release build with no test feature: PQZ `R_TX` prove
//! (`proveTransfer` with the auditor, the release words path; PQZL, and PQZH where the set has it), scrypt at `N = 2^17` (opening
//! a seed vault), Falcon-1024 and SLH-DSA keygen per handle; then, one `op` line each (`scripts/bench/meter.rs`), the PQZ
//! pool's deposits and the UA signatures' sign and verify. One JSON line per item; the first line names machine, load, commit,
//! profile and set: no figure is quoted without it. The command: `runs/2026-11-07-ua-rs-sign-t17.md`.
//!
//! `ua_bench [prove runs, default 21] [other runs, default 21]`. `heap_peak_mib`: the process's Rust heap during the item (this
//! binary's counting allocator; stacks and C allocations not counted); `heap_added_mib`: the part above what was live when the
//! item started; `vm_hwm_mib`: the kernel's high-water mark so far (Linux, Android), the whole process since its start, so it
//! reads for the first item only. Every prove's words come from `tests/pqz_chain` (a token's storage as the contract writes it);
//! the last proof of each system is checked after its item: an `R_TX` statement, valid through pqz-ffi's precompile. UNAUDITED.
use pqz_ffi::pool::hash::{self as ph, PoolMatrix, PoolSet};
use pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS;
use pqz_ffi::stmt::{self as st, Form, Stmt, Word, PQZH_ID, PQZL_ID};
use scaas_ua::facade::pqz::{pqz_set, Mode, Verification};
use scaas_ua::facade::pqz_pool::{
    deposit_lines, PqzPoolCompleteArgs, PqzPoolDomain, PqzPoolModes, PqzPoolPublicArgs,
    PqzPoolSigner, PqzPoolStep1Args, PqzPoolStep1Shown, PqzPoolStep1Terms, PqzPoolToken,
};
use scaas_ua::verify::verify;
use scaas_ua::wallet::{Expect, Unlock, Wallet};
use scaas_ua::{derive_ua, keccak256, purpose_tag, ua_message};
use serde_json::{json, Value};

#[path = "../../../scripts/bench/meter.rs"]
mod meter;
#[path = "../tests/pqz_chain/mod.rs"]
mod pqz_chain;
use pqz_chain::{h, hx, merge, Chain, CHAIN_ID, REG, TOKEN, UID};

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PIN: &str = "bench passphrase 1";
const FROM: Word = [0xA1; 32];
const TO: Word = [0xB0; 32];
const AUDITOR: Word = [0xA3; 32];
const MLDSA65: u16 = 0x0131;

/// The value after `key:` on the first line of `file` that starts with `key`.
fn proc_line(file: &str, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(file).ok()?;
    let line = text.lines().find(|l| l.starts_with(key))?;
    Some(line.split_once(':')?.1.trim().to_owned())
}

/// `n` runs of `f(i)`: one JSON line. CTR-PQZ-0018's budgets are p95, so the line has it beside p50.
fn item(name: &str, n: usize, f: impl FnMut(usize)) {
    let (s, ()) = meter::run(n, f);
    let round = |x: f64| (x * 10.0).round() / 10.0;
    let hwm = proc_line("/proc/self/status", "VmHWM")
        .and_then(|s| s.split(' ').next()?.parse::<f64>().ok())
        .map(|kb| round(kb / 1024.0));
    println!(
        "{}",
        json!({"item": name, "n": s.n, "first_ms": round(s.first), "p50_ms": round(s.p50), "p95_ms": round(s.p95), "max_ms": round(s.max),
            "heap_peak_mib": round(s.heap_peak), "heap_added_mib": round(s.heap_added), "vm_hwm_mib": hwm})
    );
}

fn r_tx(w: &Wallet, name: &str, id: &Word, n: usize) {
    let (from, to, auditor) = (
        w.pqz_key(0, 0).unwrap(),
        w.pqz_key(1, 0).unwrap(),
        w.pqz_key(2, 0).unwrap(),
    );
    let mut c = Chain::new();
    c.register(FROM, &from.pk());
    c.register(TO, &to.pk());
    c.register(AUDITOR, &auditor.pk());
    c.auditor = Some(AUDITOR);
    c.shield(&FROM, 1000);
    let extra = json!({"psid": hx(id), "toUA": hx(&TO), "pkT": hx(&to.pk()), "pkA": hx(&auditor.pk()), "amount": 1, "mode": "BUNDLE"});
    let req = merge(merge(c.own(&FROM, 16), c.debit_fields()), extra).to_string();
    let mut last = String::new();
    item(name, n, |_| {
        last = from.call("proveTransfer", req.as_bytes()).unwrap()
    });
    let p: Value = serde_json::from_str(&last).unwrap();
    let (stmt, proof) = (h(&p["stmt"]), h(&p["proof"]));
    let Stmt::Debit(d) = st::parse(1, &stmt).unwrap() else {
        panic!("{name}: not a debit")
    };
    assert_eq!(d.form, Form::Transfer, "{name}: R_TX, with the auditor");
    assert_eq!(
        pqz_ffi::precompile(&st::input(1, &stmt, &proof)),
        Ok(pqz_ffi::VALID),
        "{name}: the proof verifies"
    );
}

/// The PQZ pool's deposits as the wallet makes them: step 1 (op 1 to the sink) with its signature, step 2 (op 8) from the
/// landed entry, and the public deposit, which has no proof. The withdrawals, the payout and the taxed forms have no prover in
/// `ua-rs`'s facade yet; `pqz-core/research/prove-cost` times their proofs.
fn pool(w: &Wallet, n: usize) {
    let Some(set) = PoolSet::from_name(st::SET) else {
        return;
    };
    let token = PqzPoolToken {
        chain_uid: UID,
        token: TOKEN,
        set,
        matrix: PoolMatrix::Mds,
        pool_psid: PQZH_POOL_ID_MDS,
    };
    let domain = PqzPoolDomain {
        contract: TOKEN,
        chain_id: CHAIN_ID,
        chain_uid: UID,
    };
    let modes = PqzPoolModes {
        creator: false,
        named_asp: false,
        reads_agreed: true,
    };
    let (k, key) = (w.ua_key(MLDSA65, 0, 0).unwrap(), w.pqz_key(0, 0).unwrap());
    let ua = derive_ua(MLDSA65, &k.key_data(), false).unwrap();
    let spend = w.pqz_pool_spend(ua).unwrap();
    let mut c = Chain::new();
    c.register(ua, &key.pk());
    c.register(keccak256(b"scaas.pqz.pool.sink.v1"), &pk_pool(set));
    c.shield(&ua, 5_000_000_000_000);
    let terms = PqzPoolStep1Terms {
        pool: domain,
        registry: REG,
        depositor: ua,
        amount: 1_234_567_890_123,
        fee: 7,
        beneficiary: [0xBE; 32],
        shield_in: 0,
        auditor: false,
        mode: Mode::Bundle,
        verification: Verification::Precompile,
        envelope: [0; 32],
        valid_until_block: 900,
    };
    let shown = PqzPoolStep1Shown {
        terms,
        payee: None,
        lines: deposit_lines(modes, false, true, false, None, None, None),
    };
    let account = c.own(&ua, 16);
    let args = PqzPoolStep1Args {
        token: &token,
        modes,
        key: (&key).into(),
        accept: None,
        auditor: None,
        account: &account,
        terms,
        auditor_key: None,
        payee: None,
    };
    let by = PqzPoolSigner::Ua(&k);
    let (s, d) = meter::run(n, |_| {
        let made = spend.prove_and_sign_hidden_deposit(&args, &shown, Some(&by));
        made.expect("step 1")
    });
    let verify = |op: u8, stmt: &[u8], proof: &[u8]| {
        let input = st::input(op, stmt, proof);
        meter::run(n, |_| {
            assert_eq!(pqz_ffi::precompile(&input), Ok(pqz_ffi::VALID), "op {op}")
        })
        .0
    };
    let sizes =
        |stmt: &[u8], proof: &[u8]| [("proof_bytes", proof.len()), ("stmt_bytes", stmt.len())];
    let v = verify(1, &d.stmt, &d.proof);
    let op = "pool hidden deposit, step 1: prove and sign";
    meter::line(op, Some(&s), Some(&v), &sizes(&d.stmt, &d.proof));

    c.own_tag = d.own_tag;
    let er = c.settle1(&d.stmt, (!d.memo.is_empty()).then_some(&d.memo[..]));
    let credit = c.entry(&er, &ua);
    let args = PqzPoolCompleteArgs {
        token: &token,
        domain: &domain,
        creator: false,
        key: (&key).into(),
        deposit_no: 41,
        commitment: &d.commitment,
        creator_memo: None,
        credit: &credit,
        valid_until_block: 950,
    };
    let (s, d) = meter::run(n, |_| spend.prove_deposit_complete(&args).expect("step 2"));
    pqz_ffi::precompile(&[15, 0, 0, 0, 0]).expect("the pool's circuits");
    let v = verify(8, &d.stmt, &d.proof);
    let op = "pool hidden deposit, step 2: prove the completion";
    meter::line(op, Some(&s), Some(&v), &sizes(&d.stmt, &d.proof));

    let args = PqzPoolPublicArgs {
        token: &token,
        domain: &domain,
        modes,
        denomination: 1_000_000,
        payee: None,
        batch: "2",
        nonce: "9",
        valid_until_block: 900,
    };
    let shown = Expect::PqzPoolPublicDeposit {
        token: TOKEN,
        chain_id: CHAIN_ID,
        chain_uid: UID,
        depositor: ua,
        denomination: 1_000_000,
        creator: false,
        payee: None,
        batch: "2".into(),
        nonce: "9".into(),
        valid_until_block: 900,
    };
    let lines = deposit_lines(modes, false, false, false, None, None, None);
    let (s, _) = meter::run(n, |_| {
        let made = spend.seal_and_sign_public_deposit(&args, &shown, &lines, Some(&by));
        made.expect("a public deposit")
    });
    meter::line(
        "pool public deposit: seal and sign, no proof",
        Some(&s),
        None,
        &[],
    );
}

/// `pk_pool` (PQP-0005): `expand(keccak256(abi.encode(<tag>, chainUid, keccak256(set))))`, as `tests/pqz_pool_deposit.rs`.
fn pk_pool(set: PoolSet) -> Vec<u8> {
    let q = ph::constants(set, PoolMatrix::Mds).q;
    let mask = u64::MAX >> q.leading_zeros();
    let (offset, len) = (st::u64_word(0x60), st::u64_word(22));
    let mut tag = [0u8; 32];
    tag[..22].copy_from_slice(b"SCAAS-PQZ-POOL-SINK-V1");
    let name = keccak256(set.name().as_bytes());
    let seed = keccak256(&[offset, UID, name, len, tag].concat());
    let mut out = Vec::new();
    for ctr in 0u64.. {
        let h = keccak256(&[&seed[..], &ctr.to_be_bytes()].concat());
        for w in h.as_chunks::<8>().0 {
            let w = u64::from_be_bytes(*w) & mask;
            if w < q && out.len() < st::PK_BYTES {
                out.extend(w.to_be_bytes());
            }
        }
        if out.len() == st::PK_BYTES {
            break;
        }
    }
    out
}

/// Sign (the wallet's key, its first use outside the clock) and verify (`verify`, the registry verifiers' Rust mirror) of
/// every single-key kind, then the verify alone of the group kinds, from their known answers.
fn signatures(w: &Wallet, n: usize) {
    let (purpose, digest) = (purpose_tag("metatx").unwrap(), [0x5A; 32]);
    for (kind, name) in [
        (0x0101u16, "P-256"),
        (0x0102, "Ed25519"),
        (0x0103, "BIP-340 Schnorr secp256k1"),
        (0x0104, "Schnorr BN254"),
        (0x0105, "Schnorr BLS12-381"),
        (0x0106, "BLS12-381 minimal signature"),
        (0x0107, "BLS BN254 minimal signature"),
        (0x0108, "ECDSA secp256k1"),
        (0x0130, "ML-DSA-44"),
        (0x0131, "ML-DSA-65"),
        (0x0134, "ML-DSA-87"),
        (0x0132, "FN-DSA-512"),
        (0x0135, "FN-DSA-1024"),
        (0x0133, "SLH-DSA-128s"),
    ] {
        let key = w.ua_key(kind, 0, 0).unwrap();
        let data = key.key_data();
        key.sign_ua(&purpose, &digest).unwrap();
        let (s, sig) = meter::run(n, |_| key.sign_ua(&purpose, &digest).unwrap());
        let m = ua_message(kind, &purpose, &digest).unwrap();
        let (v, ()) = meter::run(n, |_| {
            assert!(verify(kind, &data, &m, &sig, false, false), "{name}")
        });
        let numbers = [
            ("sig_bytes", sig.len()),
            ("key_bytes", data.len()),
            ("kind", kind as usize),
        ];
        meter::line(&format!("signature {name}"), Some(&s), Some(&v), &numbers);
    }
    let file = "../../smartcontracts/vectors/ua/groups.json";
    let rows: Value = serde_json::from_str(&std::fs::read_to_string(file).expect(file)).unwrap();
    for r in rows["groups"].as_array().unwrap() {
        let (name, x) = (r["name"].as_str().unwrap(), &r["sigs"][0]);
        // the group's size changes its signing, not its one signature
        if name.ends_with("n=3") {
            let (kind, vk) = (r["kind"].as_u64().unwrap() as u16, h(&r["vk"]));
            let (m, sig): (Word, _) = (h(&x["message"]).try_into().unwrap(), h(&x["sig"]));
            let (v, ()) = meter::run(n, |_| assert!(verify(kind, &vk, &m, &sig, false, false)));
            let numbers = [("sig_bytes", sig.len()), ("key_bytes", vk.len())];
            let op = format!("group signature {name}");
            meter::line(&op, None, Some(&v), &numbers);
        }
    }
    for x in rows["blsMulti"]["signatures"].as_array().unwrap() {
        let name = x["name"].as_str().unwrap();
        if x["verify"] == true && ["n5t3 k = t", "n16t8 k = 8", "n64t1 k = 32"].contains(&name) {
            let (d, sig) = (h(&x["keyData"]), h(&x["signature"]));
            let m: Word = h(&x["uaMsg"]).try_into().unwrap();
            let (v, ()) = meter::run(n, |_| assert!(verify(0x0121, &d, &m, &sig, false, false)));
            let numbers = [("sig_bytes", sig.len()), ("key_bytes", d.len())];
            let op = format!("group signature bls12381-multi {name}");
            meter::line(&op, None, Some(&v), &numbers);
        }
    }
}

fn main() {
    let (prove_runs, other_runs) = (meter::count(1, 21), meter::count(2, 21));
    println!(
        "{}",
        json!({"machine": proc_line("/proc/cpuinfo", "model name"), "mem_total": proc_line("/proc/meminfo", "MemTotal"),
            "cpus": std::thread::available_parallelism().map_or(0, |c| c.get()), "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "loadavg": std::fs::read_to_string("/proc/loadavg").ok().map(|s| s.trim().to_owned()),
            "commit": option_env!("SCAAS_BENCH_COMMIT").unwrap_or("unknown"), "profile": "release", "set": pqz_set().name})
    );
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    r_tx(&w, "pqz_r_tx_prove_pqzl", &PQZL_ID, prove_runs);
    if pqz_ffi::PQZH {
        r_tx(&w, "pqz_r_tx_prove_pqzh", &PQZH_ID, prove_runs);
    }
    let vault = w.seal_vault(PIN, None).unwrap();
    assert!(
        !vault.needs_rewrap(),
        "a new envelope is N = 2^17, r = 8, p = 1"
    );
    item("scrypt_n17_open_vault", other_runs, |_| {
        drop(Wallet::open_vault(&vault, Unlock::VaultPassphrase(PIN), "").unwrap())
    });
    // a new index every run: `ua_key` caches a handle's secret by kind, account and index
    for (name, kind) in [
        ("falcon1024_keygen_per_handle", 0x0135u16),
        ("slhdsa128s_keygen_per_handle", 0x0133),
    ] {
        item(name, other_runs, |i| {
            drop(w.ua_key(kind, 0, i as u32).unwrap())
        });
    }
    pool(&w, prove_runs);
    signatures(&w, other_runs);
}
