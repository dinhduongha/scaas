// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ua-rs-sign T15i (ARCH-POS-0013 "never a decryption oracle"; spec no-decryption-oracle §1, §4.12, §5): the oracle harness.
//! PQZ encryption is IND-CPA, not CCA: a query with `u` the unit polynomial at polynomial `j` and `v_i = ⌈Δ/2⌉ + off` decrypts
//! at window `w` to `M_i = [s_j[16w + i] ≤ off]`, so 8·K queries (off 0 and −1, four windows, K polynomials) recover `s`
//! exactly (research `pqz-threshold-decrypt-prove` §12.1, N3b; the Python reference `pqz_threshold_c1.py` on `ua-mtx-merge`).
//! - Positive control (feature `vectors`): the queries through the test-only raw `dec` recover the handle's `s`.
//! - Negative: every command of the build other than the `vectors`-only raw forms refuses each query in every bare shape (a
//!   ciphertext, `T`, `p`, a statement, `u` / `v`, alone or added to a real words request) with `Argument`, before the key is
//!   used (feature `vectors`: the key-use counter); a release build has no `dec` at all.
//! - Residual control (§4.12): the same queries laid out as consistent fabricated raw words (a credit blob holding the crafted
//!   `u ‖ v`) ARE decrypted by `balance` and recover `s` at window 0: whether words are chain state is the reading layer's
//!   duty (R1–R7), never visible to the library. Asserted so the residual stays visible.
//! - Path (B) (T20d10, C-PP-9; spec §4.14): the residual's fabricated words, laid out wherever a value enters the proof path
//!   (a credit, a migration credit, the own `v_f`, a quorum's credit), are each refused (no credit without a verified P, no own
//!   `v_f` without its tag) and `balanceProven` never answers without them; the proof-path spec's negatives each refused alone.
//! - A group's cosigner (CLI-SGN-0089): the crafted queries as the sink leg of a step 1 statement under the holder's own key are
//!   each `PolicyRefused` by the re-encryption, one status, and no ciphertext is decrypted.
//! - Zether (a separate scheme, no key recovery, the same rule): every command refuses a bare `(C, D)` in the raw commands'
//!   shapes, the key unused; the raw `decrypt` takes the same shape under `vectors`.
//!
//! The same negatives run in one binding through the C ABI (`clients/ua-py`, `Pqz.test_no_oracle`,
//! `Pqz.test_no_oracle_proof_path`). UNAUDITED.
#![allow(non_snake_case)]
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_link.rs"]
mod pool_link;
mod pqz_chain;
use pqz_chain::*;
use pqz_ffi::stmt::{DELTA, K_MAX, PK_BYTES, Q};
use scaas_ua::facade::pqz::{AllowSecretExport, PqzCmd, PqzKey, COMMANDS};
use scaas_ua::facade::pqz_pack::{B, PKP, VP};
use scaas_ua::wallet::{Error, Wallet};
use serde_json::{json, Value};

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
/// The holder's UA on the simulated chain.
const A: [u8; 32] = [0xA1; 32];
/// Polynomials of 64 coefficients in `s` (`N = 64·K`).
const K: usize = PK_BYTES / 512;

fn unlock() {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
}

fn key_uses() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::pqz::vectors_key_uses();
    #[cfg(not(feature = "vectors"))]
    0
}

/// The holder's handle and its secret `s` (the leaf exported with the marker, `pqzl::keygen`).
fn holder() -> (Wallet, PqzKey, Vec<i8>) {
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let k = w.pqz_key(0, 0).unwrap();
    let leaf = w.export_pqz_leaf_raw(0, 0, AllowSecretExport).unwrap();
    let s = pqz_ffi::pqzl::keygen(&leaf).unwrap().s.to_vec();
    assert_eq!(s.len(), 64 * K);
    (w, k, s)
}

/// The crafted query `(u, v)`: `u` the unit polynomial at polynomial `j`, the 16 `v` coefficients `⌈Δ/2⌉ + off` (mod q).
fn query(j: usize, off: i64) -> (Vec<u8>, Vec<u8>) {
    let mut u = vec![0u64; 64 * K];
    u[64 * j] = 1;
    let v = ((DELTA.unsigned_abs() as i64 + 1) / 2 + off).rem_euclid(Q as i64) as u64;
    let be = |x: &[u64]| x.iter().flat_map(|c| c.to_be_bytes()).collect::<Vec<u8>>();
    (be(&u), be(&[v; 16]))
}

/// Runs the 8·K (or, `windows` = 1, the 2·K) queries through `ask(u, v, w) → the decrypted value`; the recovered
/// coefficients at `64 j + 16 w + i` (`None` where no window asked) and the number of queries.
fn recover(
    windows: usize,
    mut ask: impl FnMut(&[u8], &[u8], usize) -> u64,
) -> (Vec<Option<i8>>, usize) {
    let (mut rec, mut n) = (vec![None; 64 * K], 0);
    for j in 0..K {
        for w in 0..windows {
            let mut m = [0u64; 2];
            for (x, off) in m.iter_mut().zip([0, -1]) {
                let (u, v) = query(j, off);
                *x = ask(&u, &v, w);
                n += 1;
            }
            for i in 0..16 {
                let bit = |x: u64| {
                    let d = (x >> (4 * i)) & 15;
                    assert!(d <= 1, "a digit of a crafted query is 0 or 1");
                    d == 1
                };
                // M_i = [s ≤ off]: off −1 → s = −1; off 0 → s ∈ {−1, 0}; else s = 1
                rec[64 * j + 16 * w + i] = Some(if bit(m[1]) {
                    -1
                } else if bit(m[0]) {
                    0
                } else {
                    1
                });
            }
        }
    }
    (rec, n)
}

fn call(k: &PqzKey, cmd: &str, v: &Value) -> Result<Value, Error> {
    k.call(cmd, v.to_string().as_bytes())
        .map(|s| serde_json::from_str(&s).unwrap())
}

/// Positive control: through the `vectors`-only raw `dec`, the 8·K queries recover `s` exactly (the oracle the release build
/// must not have). A harness that cannot recover `s` here could not show anything below.
#[cfg(feature = "vectors")]
#[test]
fn positive_control_raw_dec_recovers_s() {
    let (_w, k, s) = holder();
    let (rec, n) = recover(4, |u, v, w| {
        let ct = format!("0x{}{}", hex::encode(u), hex::encode(v));
        call(&k, "dec", &json!({"ct": ct, "window": w})).unwrap()["value"]
            .as_u64()
            .unwrap()
    });
    assert_eq!(n, 8 * K, "8·K queries");
    assert_eq!(
        rec.iter().map(|x| x.unwrap()).collect::<Vec<_>>(),
        s,
        "the raw dec is a key-recovery oracle"
    );
}

/// The bare shapes a crafted query can take: a ciphertext (with and without a window), `T` (with `p`), a statement, `u` / `v`.
fn shapes(u: &[u8], v: &[u8], w: usize) -> Vec<Value> {
    let ct = format!("0x{}{}", hex::encode(u), hex::encode(v));
    vec![
        json!({"ct": ct}),
        json!({"ct": ct, "window": w}),
        json!({"T": ct}),
        json!({"T": ct, "p": 1}),
        json!({"stmt": ct}),
        json!({"u": format!("0x{}", hex::encode(u)), "v": format!("0x{}", hex::encode(v))}),
    ]
}

/// The commands of this build a caller may reach in production: all of `COMMANDS` but the `vectors`-only raw forms.
fn production() -> Vec<&'static str> {
    let raw = |c: &str| c == "dec" || c.starts_with("raw");
    let p: Vec<&str> = COMMANDS.iter().copied().filter(|c| !raw(c)).collect();
    if !cfg!(feature = "vectors") {
        assert_eq!(p.len(), COMMANDS.len(), "a release build has no raw form");
    }
    p
}

/// Negative: every production command refuses each of the 8·K queries in each bare shape with one status, the key unused; a
/// release build has no `dec` (an unknown command, the same status).
#[test]
fn production_refuses_every_crafted_query_before_the_key() {
    let (_w, k, _) = holder();
    let cmds = production();
    assert!(
        cmds.contains(&"balance")
            && cmds.contains(&"proveTransfer")
            && cmds.contains(&"proveDisclose")
    );
    assert_eq!(COMMANDS.contains(&"dec"), cfg!(feature = "vectors"));
    let before = key_uses();
    let mut n = 0;
    for j in 0..K {
        for w in 0..4 {
            for off in [0, -1] {
                let (u, v) = query(j, off);
                for s in shapes(&u, &v, w) {
                    let b = s.to_string();
                    for c in &cmds {
                        assert_eq!(
                            k.call(c, b.as_bytes()).err(),
                            Some(Error::Argument),
                            "{c} {s:.60}"
                        );
                    }
                    if !cfg!(feature = "vectors") {
                        assert_eq!(
                            k.call("dec", b.as_bytes()).err(),
                            Some(Error::Argument),
                            "dec: absent"
                        );
                    }
                }
                n += 1;
            }
        }
    }
    assert_eq!(n, 8 * K);
    assert_eq!(key_uses(), before, "no query reached the key");
}

/// Negative: a crafted query added to a real words request (the holder's own account: `balance` answers it, each debit's
/// request parses) in any bare field is refused before the key: the allow-list holds no field a ciphertext, `T` or `p` could
/// ride in.
#[test]
fn a_crafted_query_beside_real_words_is_refused() {
    let (_w, k, _) = holder();
    let mut c = Chain::new();
    c.register(A, &k.pk());
    c.shield(&A, 1234);
    let words = c.own(&A, 16);
    assert_eq!(
        call(&k, "balance", &c.bal(&A)).unwrap()["value"],
        1234,
        "the words alone"
    );
    let debit = merge(words.clone(), c.debit_fields());
    // an old entry of the holder's (an op 1 blob, structurally valid, with 3h's tail: zero tag, the receiver at version 0, its origin, n = 1):
    // `proveDiscloseSender`'s words
    let blob = [
        vec![0x5a; 16],
        vec![0u8; PKP + VP],
        [0xB0; 32].to_vec(),
        vec![0u8; VP],
        vec![0u8; 32 + 8],
        of_balance(&A, 0),
        vec![1],
    ]
    .concat();
    let ptr = c.put(blob);
    let er = entry_ref(&A, 0);
    c.entries.insert(
        er,
        Ent {
            ptr,
            from: A,
            ctr: 0,
            memo: vec![],
        },
    );
    // another UA and key than the holder's (group 3g: no payment to itself at the current version, a statement's keys distinct)
    let pk = format!(
        "0x{}",
        hex::encode(&pqz_ffi::pqzl::keygen(&[7; 32]).unwrap().pk[..])
    );
    let reqs = [
        ("balance", c.bal(&A)),
        ("proveRefresh", debit.clone()),
        (
            "proveBurn",
            merge(
                debit.clone(),
                json!({"amount": 1, "recipient": hx(&[0x0B; 32])}),
            ),
        ),
        (
            "proveTransfer",
            merge(
                debit.clone(),
                json!({"toUA": hx(&[0xB0; 32]), "pkT": pk, "amount": 1, "mode": "BUNDLE"}),
            ),
        ),
        (
            "proveTransferMulti",
            merge(
                debit,
                json!({"legs": [{"pk": pk, "ua": hx(&[0xB0; 32]), "amount": 1}], "mode": "BUNDLE"}),
            ),
        ),
        ("proveDiscloseSender", c.sender_leg(&er, 0, &A)),
    ];
    let before = key_uses();
    let (u, v) = query(0, 0);
    for (cmd, r) in &reqs {
        assert!(
            PqzCmd::from_json(cmd, r.to_string().as_bytes()).is_ok(),
            "{cmd}: the request alone parses"
        );
        // T15l (Fable P2-1): the old op 4 form rode a statement and its amount; beside real words both are refused by the
        // allow-list (the right reason: the words alone parse, so no field is missing), never by a later compare
        let guess = [
            json!({"amount": 1234}),
            json!({"amount": 1234, "stmt": format!("0x{}", hex::encode(&u))}),
        ];
        let extra = if *cmd == "proveDiscloseSender" || *cmd == "balance" {
            &guess[..]
        } else {
            &[]
        };
        for s in shapes(&u, &v, 0).into_iter().chain(extra.iter().cloned()) {
            let m = merge(r.clone(), s.clone());
            assert_eq!(
                PqzCmd::from_json(cmd, m.to_string().as_bytes()).err(),
                Some(Error::Argument),
                "{cmd} {s:.60}"
            );
            assert_eq!(
                call(&k, cmd, &m).err(),
                Some(Error::Argument),
                "{cmd} {s:.60}"
            );
        }
    }
    // the taxed payment takes the refresh's words under the refresh's allow-list
    let (read, pay) = taxed(
        scaas_ua::facade::pqz::TokenKeyClass::Registry,
        UID,
        REG,
        TOKEN,
    );
    let cache = &mut scaas_ua::facade::pqz::KeyCache::default();
    let mode = scaas_ua::facade::pqz::Mode::Bundle;
    let mut payment = |r: &Value| {
        k.prove_tax_payment(r.to_string().as_bytes(), &read, &pay, mode, cache)
            .map(|_| ())
    };
    for s in shapes(&u, &v, 0) {
        let e = payment(&merge(reqs[1].1.clone(), s));
        let argument = scaas_ua::pqz3k::Refused::Wallet(Error::Argument);
        assert_eq!(e, Err(scaas_ua::facade::pqz::TaxError::Sender(argument)));
    }
    assert_eq!(key_uses(), before, "the key unused");
    assert!(payment(&reqs[1].1).is_ok(), "the words alone");
}

/// Residual control (spec §4.12): the queries as consistent fabricated raw words (a pending credit whose blob holds the crafted
/// `u ‖ v`, the holder's own key record) are decrypted by `balance` and recover `s` at window 0 (2·K queries). The library
/// cannot tell chain state from such words; R1–R7 bind the layer that reads the chain. If this ever fails, the residual moved:
/// update spec §4.12 and this test together.
#[test]
fn residual_control_fabricated_words_are_decrypted() {
    let (_w, k, s) = holder();
    let uses = key_uses();
    let (rec, n) = recover(1, |u, v, _| {
        let mut c = Chain::new();
        c.register(A, &k.pk());
        let ptr = c.put([vec![0u8; 16], pack(u), pack(v)].concat());
        c.credit(&A, ptr, 16, 16 + PKP);
        call(&k, "balance", &c.bal(&A)).unwrap()["value"]
            .as_u64()
            .unwrap()
    });
    assert_eq!(n, 2 * K);
    for (i, r) in rec.iter().enumerate() {
        assert_eq!(
            *r,
            if i % 64 < 16 { Some(s[i]) } else { None },
            "coefficient {i}"
        );
    }
    if cfg!(feature = "vectors") {
        assert_eq!(
            key_uses(),
            uses + n,
            "each fabricated request reached the key"
        );
    }
}

/// Zether: every command refuses a bare `(C, D)` in the raw commands' shapes (`ct`, `pending`, `acc` + `balance`), the key
/// unused; under `vectors` the raw `decrypt` takes the first shape (the control that the shape is the raw one).
#[test]
fn zether_refuses_a_bare_ciphertext() {
    use scaas_ua::facade::zether::COMMANDS as ZC;
    unlock();
    let p = format!(
        "{}/../zether-prover/vectors/r33_keys.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    let w = Wallet::from_mnemonic(
        r["mnemonic"].as_str().unwrap(),
        r["passphrase"].as_str().unwrap(),
    )
    .unwrap();
    let k = w.zether_key(60, 0, 7).unwrap();
    let ct: Value = serde_json::from_str(
        &k.call(
            "encrypt",
            json!({"Y": format!("0x{}", hex::encode(k.y())), "amount": 5})
                .to_string()
                .as_bytes(),
        )
        .unwrap(),
    )
    .unwrap();
    let raw = |c: &str| c.starts_with("decrypt") || c.starts_with("raw");
    let shapes = [
        json!({"ct": ct, "tableBits": 18, "boundBits": 20}),
        json!({"pending": ct}),
        json!({"acc": ct, "balance": 5}),
    ];
    let before = scaas_ua_zether_key_uses();
    for c in ZC.iter().filter(|c| !raw(c)) {
        for s in &shapes {
            assert_eq!(
                k.call(c, s.to_string().as_bytes()).err(),
                Some(Error::Argument),
                "{c} {s}"
            );
        }
    }
    assert_eq!(scaas_ua_zether_key_uses(), before, "the key unused");
    if cfg!(feature = "vectors") {
        assert_eq!(
            serde_json::from_str::<Value>(
                &k.call("decrypt", shapes[0].to_string().as_bytes()).unwrap()
            )
            .unwrap()["amount"],
            "5"
        );
    } else {
        assert!(
            !ZC.iter().any(|c| raw(c)),
            "a release build has no raw Zether form"
        );
    }
}

fn scaas_ua_zether_key_uses() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::zether::vectors_key_uses();
    #[cfg(not(feature = "vectors"))]
    0
}

// ---------------------------------------------------------------------------------------------------------------------------
// T20d10 (C-PP-9; no-oracle spec §4.14, §5): the harness through the proof path (B).
// ---------------------------------------------------------------------------------------------------------------------------

/// The sender of the proof-path world.
const S: [u8; 32] = [0x5E; 32];

/// A `provenAdd` credit and the blob addresses it names.
type Cred = (Value, Vec<[u8; 20]>);

fn verifies() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::facade::pqz::vectors_verifies();
    #[cfg(not(feature = "vectors"))]
    0
}

/// A LOG debit of `from` at version `v` on handle `kf`, its P noted, settled: op 1 of `amount` to `(to, pk_t)`, else a refresh.
fn debit(c: &mut Chain, kf: &PqzKey, from: &[u8; 32], v: u64, to: Option<(&[u8; 32], &[u8], u64)>) {
    let mut d = merge(c.own_at(from, v, 16), c.debit_fields());
    let (cmd, op) = match to {
        Some((ua, pk, amount)) => {
            let mode = scaas_ua::keccak256(
                &[
                    scaas_ua::keccak256(b"SCAAS-PQZ-DIRECT-MODE-V1"),
                    pqz_ffi::stmt::u64_word(1),
                ]
                .concat(),
            );
            d = merge(
                d,
                json!({"toUA": hx(ua), "pkT": hx(pk), "amount": amount, "mode": "BUNDLE", "envelopeBinding": hx(&mode)}),
            );
            ("proveTransfer", 1)
        }
        None => {
            d["envelopeBinding"] = json!(hx(&[0; 32]));
            ("proveRefresh", 2)
        }
    };
    let p = call(kf, cmd, &d).unwrap();
    let (stmt, proof) = (h(&p["stmt"]), h(&p["proof"]));
    c.proof_store = 1;
    c.own_tag = h(&p["ownTag"]).try_into().unwrap();
    c.note_proof(op, &stmt, &proof, json!({}));
    if op == 1 {
        c.settle1(&stmt, p.get("memo").map(h).as_deref());
    } else {
        c.settle_burn(&stmt);
    }
}

/// The proof-path world: the holder `A` at version 1 (current) with a credit from `S` by P (index 0, 300) and the migration of
/// version 0's 50 (index 1); version 0 keeps its own `v_f` (0) with its tag; `S` has a pending version 1. The wallet (the handles live
/// with it), the chain, `A`'s handles of versions 0 and 1.
fn proof_world() -> (Wallet, Chain, PqzKey, PqzKey) {
    let (w, k0, _) = holder();
    let k1 = w.pqz_key_version(0, 0, 1).unwrap();
    let ks = w.pqz_key(1, 0).unwrap();
    let mut c = Chain::new();
    c.register(A, &k0.pk());
    c.register(S, &ks.pk());
    c.shield(&A, 50);
    c.shield(&S, 1000);
    c.add_version(A, &k1.pk(), true);
    debit(&mut c, &ks, &S, 0, Some((&A, &k1.pk(), 300)));
    debit(&mut c, &k0, &A, 0, Some((&A, &k1.pk(), 50)));
    c.add_version(S, &w.pqz_key_version(1, 0, 1).unwrap().pk(), false);
    (w, c, k0, k1)
}

/// The slot `i` of `(ua, v)`: its op blob and the leg's `(uOff, vOff)`.
fn slot(c: &Chain, ua: &[u8; 32], v: u64, i: u64) -> ([u8; 20], usize, usize) {
    let w = c.accts[&(*ua, v)].pending[&i];
    (
        w[..20].try_into().unwrap(),
        u16::from_be_bytes([w[20], w[21]]) as usize,
        u16::from_be_bytes([w[22], w[23]]) as usize,
    )
}

/// `blob`'s stored ciphertext at `(uOff, vOff)` replaced by `(u, v)` (64-bit lanes): fabricated words; the old code returned.
fn lay(c: &mut Chain, blob: [u8; 20], at: (usize, usize), u: &[u8], v: &[u8]) -> Vec<u8> {
    let code = c.blobs.get_mut(&blob).unwrap();
    let old = code.clone();
    code[1 + at.0..1 + at.0 + PKP].copy_from_slice(&pack(u));
    code[1 + at.1..1 + at.1 + VP].copy_from_slice(&pack(v));
    old
}

/// Path (B) (plan T20d10): the residual control's fabricated words no longer reach the key. The 8·K queries are 2·K
/// ciphertexts (path (B) takes no window: a `window` field is refused by the allow-list, the bare shapes above), each laid out
/// as fabricated words, all else true chain state, in the four places a value enters path (B): the holder's credit (its leg in
/// the sender's real op blob, with the debit's real P), the migration credit from the holder's older version, the holder's own
/// `v_f` under its real tag, a quorum's credit (`checkProven`, no handle). 8·K attempts, each refused: a credit by its P
/// (feature `vectors`: one verification each, failed), the migration by re-encryption, the own `v_f` by its tag, the quorum's
/// credit by its P; `balanceProven` refuses the session that lacks the credit, the key unused. Before them the bare shapes:
/// alone to `checkProven` (no handle, so not in `COMMANDS`) and beside the true words of every path (B) request. Positive control
/// first: the true words through the same calls give the value, the quorum its parts.
#[test]
fn proof_path_refuses_the_fabricated_words_attack() {
    let (_w, mut c, k0, k1) = proof_world();
    let open = |c: &Chain, v: u64| {
        merge(
            c.proven_open(&A, v),
            json!({"psid": hx(&pqz_ffi::stmt::PQZL_ID)}),
        )
    };
    let o = call(&k1, "provenOpen", &open(&c, 1)).unwrap();
    assert_eq!(o["need"], json!([0, 1]));
    let quorum = |c: &Chain, cs: &[Cred]| {
        scaas_ua::facade::pqz::check_proven(
            c.check_request(&A, 1, &k1.pk(), None, cs)
                .to_string()
                .as_bytes(),
        )
    };
    let truth = [c.proven_credit(&A, 1, 0), c.proven_credit(&A, 1, 1)];
    assert!(quorum(&c, &truth).is_ok(), "the quorum's control");
    assert!(
        call(&k0, "provenOpen", &open(&c, 0)).is_ok(),
        "the own v_f's control"
    );
    // a crafted query in a bare shape, alone (`checkProven`: no handle) or beside the true words of each path (B) request: refused
    // by the allow-list, the session kept
    let (u, v) = query(0, 0);
    let sid = json!({"session": o["session"]});
    let reqs = [
        ("provenOpen", open(&c, 1)),
        ("provenAdd", c.add_request(&o["session"], &truth)),
        ("balanceProven", sid.clone()),
        ("provenCancel", sid),
    ];
    let check = |r: &Value| scaas_ua::facade::pqz::check_proven(r.to_string().as_bytes()).err();
    for s in shapes(&u, &v, 0) {
        assert_eq!(check(&s), Some(Error::Argument), "checkProven {s:.60}");
        assert_eq!(
            check(&merge(
                c.check_request(&A, 1, &k1.pk(), None, &truth),
                s.clone()
            )),
            Some(Error::Argument),
            "checkProven {s:.60}"
        );
        for (cmd, r) in &reqs {
            assert_eq!(
                call(&k1, cmd, &merge(r.clone(), s.clone())).err(),
                Some(Error::Argument),
                "{cmd} {s:.60}"
            );
        }
    }
    let (credit, migration) = (slot(&c, &A, 1, 0), slot(&c, &A, 1, 1));
    let own = c.accts[&(A, 0)].clone();
    let mut n = 0;
    for j in 0..K {
        for off in [0, -1] {
            let (u, v) = query(j, off);
            let uses = key_uses();
            // the holder's credit and the migration, in the open session
            for (i, (blob, uo, vo)) in [(0, credit), (1, migration)] {
                let old = lay(&mut c, blob, (uo, vo), &u, &v);
                let ver = verifies();
                let r = call(
                    &k1,
                    "provenAdd",
                    &c.add_request(&o["session"], &[c.proven_credit(&A, 1, i)]),
                )
                .unwrap();
                assert_eq!(
                    r,
                    json!({"accepted": [], "refused": [i]}),
                    "slot {i}: query ({j}, {off})"
                );
                if i == 0 && cfg!(feature = "vectors") {
                    assert_eq!(verifies(), ver + 1, "refused by its P");
                }
                assert_eq!(
                    call(&k1, "balanceProven", &json!({"session": o["session"]})).err(),
                    Some(Error::Argument)
                );
                // the quorum's credit
                if i == 0 {
                    assert_eq!(
                        quorum(&c, &[c.proven_credit(&A, 1, 0), truth[1].clone()]).err(),
                        Some(Error::Argument),
                        "quorum ({j}, {off})"
                    );
                }
                c.blobs.insert(blob, old);
                n += 1 + (i == 0) as usize;
            }
            // the own v_f (version 0's accBlob) under its real tag
            let old = lay(
                &mut c,
                own.acc_blob,
                (own.acc_u as usize, own.acc_v as usize),
                &u,
                &v,
            );
            assert_eq!(
                call(&k0, "provenOpen", &open(&c, 0)).err(),
                Some(Error::Argument),
                "own ({j}, {off})"
            );
            c.blobs.insert(own.acc_blob, old);
            n += 1;
            assert_eq!(key_uses(), uses, "the key unused");
        }
    }
    assert_eq!(n, 8 * K);
    // the session was kept: the true credits pass, the value is the holder's
    let r = call(&k1, "provenAdd", &c.add_request(&o["session"], &truth)).unwrap();
    assert_eq!(r, json!({"accepted": [0, 1], "refused": []}));
    assert_eq!(
        call(&k1, "balanceProven", &json!({"session": o["session"]})).unwrap()["value"],
        350
    );
}

/// The proof-path spec's negatives (C-PP-9), each refused alone over [`proof_world`] (the key unused, the session kept), then
/// the true words accepted. Here: a forged `T` (the sender's window word), a key of another historical version, a swapped leg
/// (the holder's slot naming the sender's own `v_f`), more than `K_MAX` parts (the account's units), a non-canonical
/// coefficient (`c + q`, the same value mod q, at the default set; `2^B − 1` where q leaves no room), a forged `ownTag`, P of
/// another debit. The same classes at more places:
/// `facade_pqz_proof` (`credit_negatives_refused_alone`, `op7_leg_paired_with_its_own_group`, `session_rules_and_open_negatives`,
/// `bounds_refused_before_any_proof_is_checked`, `quorum_check_before_a_partial`); through one binding: ua-py
/// `Pqz.test_no_oracle_proof_path`.
#[test]
fn proof_path_negatives() {
    let (_w, mut c, k0, k1) = proof_world();
    let psid = json!({"psid": hx(&pqz_ffi::stmt::PQZL_ID)});
    let o = call(
        &k1,
        "provenOpen",
        &merge(c.proven_open(&A, 1), psid.clone()),
    )
    .unwrap();
    let (c0, c1) = (c.proven_credit(&A, 1, 0), c.proven_credit(&A, 1, 1));
    let set = |x: &Cred, f: &dyn Fn(&mut Value)| {
        let mut x = x.clone();
        f(&mut x.0);
        x
    };
    // a key of another version of S (pending version 1) in place of version 0's
    let mut other_key = set(&c0, &|x| {
        x["keyRecords"][0]["word"] = json!(hx(&c.key_record_at(&S, 1)))
    });
    other_key.1.push(c.keys[&(S, 1)]);
    // a coefficient of the leg stored at or above q: the first of `u ‖ v_t` with `c + q < 2^B` as `c + q` (the same value mod q),
    // where none fits (q close to 2^B: every set but the default) `v_t`'s first as `2^B − 1`
    let (blob, uo, vo) = slot(&c, &A, 1, 0);
    let code = c.blobs[&blob].clone();
    let mut nc = code.clone();
    let fit = [(uo, PKP), (vo, VP)].into_iter().find_map(|(at, n)| {
        let lanes = unpack_lanes(&code[1 + at..1 + at + n]);
        lanes
            .iter()
            .position(|x| (x + Q) >> B == 0)
            .map(|i| (at, n, lanes, i, true))
    });
    let (at, n, mut lanes, i, same) =
        fit.unwrap_or_else(|| (vo, VP, unpack_lanes(&code[1 + vo..1 + vo + VP]), 0, false));
    lanes[i] = if same { lanes[i] + Q } else { (1 << B) - 1 };
    assert!(lanes[i] >= Q && lanes[i] >> B == 0);
    let lanes: Vec<u8> = lanes.iter().flat_map(|x| x.to_be_bytes()).collect();
    nc[1 + at..1 + at + n].copy_from_slice(&scaas_ua::facade::pqz_pack::pack(&lanes).unwrap());
    if pqz_ffi::stmt::SET == "n2304-kmax4096" {
        assert!(same, "the default set: the same value mod q");
    }
    let cases: Vec<(&str, Cred, Option<Vec<u8>>)> = vec![
        (
            "a forged T (the sender's window word)",
            set(&c0, &|x| {
                let mut e = h(&x["senderPending"][0]["word"]);
                e[19] ^= 1;
                x["senderPending"][0]["word"] = json!(hx(&e));
            }),
            None,
        ),
        ("a key of another historical version", other_key, None),
        (
            "P of another debit",
            set(&c0, &|x| x["proof"] = c1.0["proof"].clone()),
            None,
        ),
        ("a non-canonical coefficient", c0.clone(), Some(nc)),
    ];
    for (what, x, forged) in cases {
        if let Some(f) = forged {
            c.blobs.insert(blob, f);
        }
        let (uses, ver) = (key_uses(), verifies());
        let r = call(
            &k1,
            "provenAdd",
            &c.add_request(&o["session"], std::slice::from_ref(&x)),
        )
        .unwrap();
        assert_eq!(r, json!({"accepted": [], "refused": [0]}), "{what}");
        assert_eq!(key_uses(), uses, "{what}: the key unused");
        if what == "a non-canonical coefficient" && cfg!(feature = "vectors") {
            // the facade's own check, not the precompile's decode of the rebuilt statement
            assert_eq!(verifies(), ver, "{what}: refused before its P");
        }
        c.blobs.insert(blob, code.clone());
    }
    // the session kept: the true words pass, the value is the holder's
    let r = call(
        &k1,
        "provenAdd",
        &c.add_request(&o["session"], &[c0.clone(), c1]),
    )
    .unwrap();
    assert_eq!(r, json!({"accepted": [0, 1], "refused": []}));
    assert_eq!(
        call(&k1, "balanceProven", &json!({"session": o["session"]})).unwrap()["value"],
        350
    );
    // a swapped leg: the holder's slot names the sender's own v_f (another owner's leg of the same blob)
    let mut swapped = merge(c.proven_open(&A, 1), psid.clone());
    let mut e = h(&swapped["pending"][0]["word"]);
    let own_v = c.accts[&(S, 0)].acc_v as u16;
    e[22..24].copy_from_slice(&own_v.to_be_bytes());
    swapped["pending"][0]["word"] = json!(hx(&e));
    let s = call(&k1, "provenOpen", &swapped).unwrap();
    let r = call(
        &k1,
        "provenAdd",
        &c.add_request(&s["session"], std::slice::from_ref(&c0)),
    )
    .unwrap();
    assert_eq!(r["refused"], json!([0]), "a swapped leg");
    // more than K_MAX parts: the account's units at K_MAX (no window: the bound alone refuses it, not the window's length)
    let mut wide = merge(c.proven_open(&A, 1), psid.clone());
    let mut s1 = h(&wide["account"][1]);
    s1[4..8].copy_from_slice(&(K_MAX as u32).to_be_bytes());
    wide["account"][1] = json!(hx(&s1));
    wide["pending"] = json!([]);
    assert_eq!(
        call(&k1, "provenOpen", &wide).err(),
        Some(Error::Argument),
        "more than K_MAX parts"
    );
    // a forged ownTag (version 0's accBlob, one bit of its tag)
    let ok = merge(c.proven_open(&A, 0), psid.clone());
    let acc = c.accts[&(A, 0)].acc_blob;
    let mut code = c.blobs[&acc].clone();
    // `ownTag ‖ kv ‖ origin(41) ‖ n`: a payment's blob has its origin (PFS-0003)
    let t = code.len() - 1 - 41 - 32 - 8 * *code.last().unwrap() as usize;
    assert_eq!(
        t,
        1 + c.accts[&(A, 0)].acc_v as usize + VP,
        "P(v_f) ends below the tag"
    );
    let after = t + 32 + 8 * *code.last().unwrap() as usize;
    assert_eq!(
        code[after..after + 32],
        A,
        "the origin after the tag and the versions"
    );
    code[t] ^= 1;
    let mut forged = ok.clone();
    for b in forged["blobs"].as_array_mut().unwrap() {
        if b["address"] == hx(&acc) {
            b["code"] = json!(hx(&code));
        }
    }
    let uses = key_uses();
    assert_eq!(
        call(&k0, "provenOpen", &forged).err(),
        Some(Error::Argument),
        "a forged ownTag"
    );
    assert_eq!(key_uses(), uses);
    assert!(call(&k0, "provenOpen", &ok).is_ok(), "the true tag");
}

fn unpack_lanes(stored: &[u8]) -> Vec<u64> {
    scaas_ua::facade::pqz_pack::unpack(stored)
        .unwrap()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .collect()
}

/// A recipient's keys out of its verified scoped record on chain `cu`: `w`'s own second account.
fn reader(w: &Wallet, cu: [u8; 32]) -> scaas_ua::pqz3k::ReaderKeys {
    use scaas_ua::pqz3k::{self, ReaderKeys, ReaderRecord, Reads, Scope};
    let key = w.ua_key(0x0131, 1, 0).unwrap();
    let ua = scaas_ua::derive_ua(0x0131, &key.key_data(), false).unwrap();
    let h = w
        .pqz_scoped_key(&Scope {
            account: 1,
            index: 0,
            ua,
            kind: 0x0130,
            chain_uid: cu,
            token: None,
            version: 0,
        })
        .unwrap();
    let (pk, kem) = (h.pk(), h.open_kem_pk());
    let record = scaas_ua::ua_portable::ScopedKeyRecord {
        scope: [0; 20],
        chain_uid: cu,
        version: 0,
        pqz_key: &pk,
        pqz_pop_hash: [7; 32],
        open_kem: &kem,
        valid_until_block: 1,
    };
    let digest = pqz3k::scoped_key_record_digest(
        &ua,
        2,
        &cu,
        &[0; 20],
        0,
        &scaas_ua::key_hash_of(0x0142, &pk).unwrap().unwrap(),
        &[7; 32],
        &scaas_ua::keccak256(&kem),
        1,
    );
    let purpose = pqz3k::purpose_pqz_scoped_key();
    let sig = scaas_ua::wallet::ua_sig(&key, None, &purpose, &digest).unwrap();
    ReaderKeys::verified(&ReaderRecord {
        ua,
        kind: 0x0131,
        key_data: &key.key_data(),
        record: &record,
        sig: &sig.signature,
        members: &|_| None,
        at: &|_, _| None,
        accepted: None,
        reads: Reads {
            block: 1,
            finalized: false,
            strict_majority: false,
        },
    })
    .unwrap()
}

/// The query as a taxed payment's main blob (PTX-0034), whole: the payee's and the tax account's credit is a skip, the sender's
/// read of it is refused by its `ownTag`, on a token with the opening and on one without; no PQZ secret is used.
fn taxed_blob_query(
    h: &scaas_ua::pqz3k::PqzKeyHandle,
    raw: &PqzKey,
    cu: [u8; 32],
    token: [u8; 20],
    pu: &[u8],
    pv: &[u8],
    reads: scaas_ua::pqz3k::Reads,
) {
    use scaas_ua::facade::pqz::{ReferenceKeys, SentAt, TaxedBlob};
    use scaas_ua::pqz3k::{Checked, LegKeys, Refused, TaxCredit, VersionedKeys};
    const OTHER: [u8; 32] = [0x72; 32];
    let rec = TaxedBlob {
        part: 1,
        pool: false,
        fee_shared: false,
        opening: true,
        auditor_on: false,
        fee_leg: false,
        envelope0: false,
        envelope1: false,
        sealed_ref: false,
        tax_class: 1,
        auditor_epoch: 0,
        auditor_ua: [0; 32],
        other: [0; 20],
    };
    let code = |opening: bool, payee: [u8; 32], tax: [u8; 32]| {
        let on = |b: &[u8]| if opening { b.to_vec() } else { vec![] };
        [
            &[0u8][..],
            &[0x5a; 16],
            pu,
            pv,
            &payee,
            pv,
            &tax,
            &[0; 32],
            &on(pu),
            pv,
            &on(&[0x33; 2 * scaas_ua::pqz3k::OPENING]),
            &[0; 32 + 16],
            &of_balance(&A, 0),
            &[2],
        ]
        .concat()
    };
    let (pk, kem_pk) = (h.pk(), h.open_kem_pk());
    let loads = h.secret_loads();
    for (payee, tax, v_off) in [(A, OTHER, 16 + PKP), (OTHER, A, 48 + PKP + VP)] {
        let mut slot = [0u8; 32];
        slot[21] = 16;
        slot[22..24].copy_from_slice(&(v_off as u16).to_be_bytes());
        let c = TaxCredit {
            token,
            index: 0,
            slot,
            code: &code(true, payee, tax),
            record: &rec,
            other: Some(VersionedKeys {
                version: 0,
                keys: LegKeys {
                    pk: &pk,
                    kem_pk: &kem_pk,
                },
            }),
            auditor: None,
            reads,
        };
        let c = h.check_tax(&c).unwrap();
        assert!(matches!(c.outcome, Checked::Skip(_)));
        assert!(c.other.is_none() && c.reference.is_none());
    }
    let sent = |code, record| SentAt {
        chain_uid: cu,
        token,
        from_ua: A,
        send_counter: 0,
        code,
        record,
        fee_payee: None,
        sealed_memo: Some(&[0; 82]),
        reference: ReferenceKeys::Group {
            pk_payee: &pk,
            pk_tax: &pk,
        },
    };
    let main = code(true, A, OTHER);
    assert_eq!(
        h.read_sent_tax(&sent(&main, &rec)),
        Err(Refused::Wallet(Error::Argument))
    );
    assert_eq!(h.secret_loads(), loads);
    let plain = TaxedBlob {
        opening: false,
        ..rec
    };
    let (short, uses) = (code(false, A, OTHER), key_uses());
    assert_eq!(
        raw.read_sent_tax(&sent(&short, &plain)),
        Err(Error::Argument)
    );
    assert_eq!(key_uses(), uses);
}

/// A build read of `class` on `(chain_uid, registry, token)` that a taxed payment of 0 and 0 passes: what is refused beside it is
/// the debit's.
fn taxed(
    class: scaas_ua::facade::pqz::TokenKeyClass,
    chain_uid: [u8; 32],
    registry: [u8; 20],
    token: [u8; 20],
) -> (
    scaas_ua::facade::pqz::BuildRead<'static>,
    scaas_ua::facade::pqz::TaxPayment,
) {
    use scaas_ua::facade::pqz::{
        AuditorRead, BuildRead, KeyRecord, PartyRead, PayReference, Served, TaxPayment, TermsRead,
    };
    use scaas_ua::tax::{StatedTax, TaxClass, TaxWords};
    let party = |b: u8| PartyRead {
        ua: [b; 32],
        record: Some(KeyRecord {
            kind: 0x0131,
            version: 0,
            ptr: [b; 20],
            pop_hash: [0; 32],
            proven: true,
        }),
        key: Some(pqz_ffi::pqzl::keygen(&[b; 32]).unwrap().pk.to_vec()),
        proof: None,
        open_kem: Some(pqz_ffi::opening::open_kem_pk(&[b; 96]).to_vec()),
    };
    let words = TaxWords {
        rate_lo: 0,
        floor: 0,
        rate_hi: 1_000_000,
        cap: 0,
    };
    let read = BuildRead {
        served: Served::NamedOrDefault,
        chain_uid,
        registry,
        token,
        class,
        tax_account: Some([0x72; 32]),
        auditor: Some(AuditorRead::Off),
        terms: Some(TermsRead {
            classes: vec![TaxClass {
                id: 1,
                retired: false,
                words,
            }],
            min_amt: 0,
            fee_rate_lo: 0,
            fee_floor: 0,
        }),
        parties: vec![party(0x71), party(0x72)],
        payment_kem: vec![],
    };
    let pay = TaxPayment {
        payee: [0x71; 32],
        net: 0,
        tax: 0,
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: None,
        audited: false,
        reference: PayReference::None,
    };
    (read, pay)
}

/// T21 O5 (b) (ARCH-POS-0013 on the three-key handle, spec §14.18): the 2·K crafted queries, laid out wherever a ciphertext enters
/// `pqz3k::PqzKeyHandle` (a class-2 handle of the holder's wallet): as the debit's own part with a tag that is not the holder's,
/// as an unaccepted window entry, and as a credit through `check` (an opening op 1 blob holding the query as `u ‖ v_t` at the op 1
/// offsets, a junk opening), to every call of the handle that decrypts a `T`. Each is refused (`OwnTag`, `Window`) or a skip, and the PQZ seed is never used. A release build has
/// no entry that hands the seed to caller code (owner decision (a)): the debit opens inside the handle, on the gated parts only.
/// Positive control (`vectors`: the tag needs the seed): an honest own ciphertext under its true tag opens to its amount, and
/// the crafted query under the holder's tag of another counter is still `OwnTag`.
#[test]
fn three_key_handle_refuses_the_crafted_query() {
    use scaas_ua::facade::pqz::Mode;
    use scaas_ua::facade::pqz_pack::{pack, PKP};
    use scaas_ua::pqz3k::{
        Checked, Credit, Debit, DebitTerms, Own, Reads, Refused, Scope, WindowEntry,
    };
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let (cu, token) = ([0xC1u8; 32], [0x70u8; 20]);
    let h = w
        .pqz_scoped_key(&Scope {
            account: 0,
            index: 0,
            ua: A,
            kind: 0x0130,
            chain_uid: cu,
            token: None,
            version: 0,
        })
        .unwrap();
    let to = reader(&w, cu);
    let raw = w.pqz_key(0, 0).unwrap();
    let terms = DebitTerms {
        chain_id: 1,
        registry: [0x4e; 20],
        send_counter: 1,
        p_last: 0,
        beneficiary_ua: [0; 32],
        confidential_fee: 0,
        verifier_fee: 0,
        valid_until_block: 1,
        envelope_binding: [0; 32],
    };
    let (read, pay) = taxed(
        scaas_ua::facade::pqz::TokenKeyClass::OffchainShared,
        cu,
        terms.registry,
        token,
    );
    let tax_payment = |d: &Debit| {
        let cache = &mut scaas_ua::facade::pqz::KeyCache::default();
        match h.prove_tax_payment(d, &terms, &read, &pay, Mode::Bundle, cache) {
            Err(scaas_ua::facade::pqz::TaxError::Sender(e)) => Some(e),
            Err(e) => panic!("the payment itself passes: {e:?}"),
            Ok(_) => None,
        }
    };
    let every = |d: &Debit| {
        [
            tax_payment(d),
            h.open_debit(d).err(),
            h.prove_transfer(d, &terms, &to, None, 0, Mode::Bundle)
                .err(),
            h.prove_burn(d, &terms, 0, A, None).err(),
            h.prove_refresh(d, &terms).err(),
        ]
    };
    let mut slot = [0u8; 32]; // a credit at the op 1 offsets (16, 16 + P(u)), unmarked
    slot[21] = 16;
    slot[22..24].copy_from_slice(&((16 + PKP) as u16).to_be_bytes());
    let reads = Reads {
        block: 1,
        finalized: true,
        strict_majority: true,
    };
    let mut n = 0;
    for j in 0..K {
        for off in [0, -1] {
            let (u, v) = query(j, off);
            let (pu, pv) = (pack(&u).unwrap(), pack(&v).unwrap());
            let own = |own_tag| Debit {
                token,
                last_debit: 1,
                own: Some(Own {
                    pu: &pu,
                    pvf: &pv,
                    own_tag,
                    by_proof: None,
                }),
                window: &[],
                shield_in: 0,
            };
            assert_eq!(
                every(&own([0; 32])),
                [Some(Refused::OwnTag); 5],
                "a zero tag"
            );
            let code = [
                &[0u8][..],
                &[0x5a; 16],
                &pu,
                &pv,
                &A,
                &pu,
                &pv,
                &[0x33; scaas_ua::pqz3k::OPENING],
                &[0; 32],
                &0u64.to_be_bytes(),
                &of_balance(&A, 0),
                &[1],
            ]
            .concat();
            let win = [WindowEntry {
                token,
                index: 0,
                slot,
                code: Some(&code),
                accepted: None,
            }];
            let d = Debit {
                token,
                last_debit: 0,
                own: None,
                window: &win,
                shield_in: 0,
            };
            assert_eq!(
                every(&d),
                [Some(Refused::Window); 5],
                "an unaccepted window entry"
            );
            let c = Credit {
                token,
                index: 0,
                slot,
                code: &code,
                auditor: None,
                reads,
            };
            assert!(
                matches!(h.check(&c), Ok(Checked::Skip(_))),
                "a credit holding the query is a skip, never a decryption"
            );
            taxed_blob_query(&h, &raw, cu, token, &pu, &pv, reads);
            n += 1;
        }
    }
    assert_eq!(n, 2 * K);
    assert_eq!(h.secret_loads(), 0, "no query reached the seed");
    #[cfg(feature = "vectors")]
    {
        use scaas_ua::wallet::{hkdf_sha256, hmac_sha256};
        let seed32 = h.with_secret_keygen(|s| *s).unwrap();
        // the counter as the 32-byte statement word (owner 2026-12-02)
        let tag = |pu: &[u8], pvf: &[u8], ctr: u64| {
            let k = hkdf_sha256(&seed32, &[], b"PQZ/owntag/v1", 32).unwrap();
            hmac_sha256(
                &k,
                &[
                    &cu[..],
                    &token,
                    &A,
                    &[[0u8; 24].as_slice(), &ctr.to_be_bytes()].concat(),
                    &scaas_ua::keccak256(&[pu, pvf].concat()),
                ]
                .concat(),
            )
        };
        let (u, v) = query(0, 0);
        let (pu, pv) = (pack(&u).unwrap(), pack(&v).unwrap());
        let d = Debit {
            token,
            last_debit: 1,
            own: Some(Own {
                pu: &pu,
                pvf: &pv,
                own_tag: tag(&pu, &pv, 1),
                by_proof: None,
            }),
            window: &[],
            shield_in: 0,
        };
        assert_eq!(
            every(&d),
            [Some(Refused::OwnTag); 5],
            "the holder's tag of another counter"
        );
        let pk: Box<[u8; PK_BYTES]> = h.pk().into_boxed_slice().try_into().unwrap();
        let mut dg = [0u8; 16];
        dg[0] = 9;
        let e = pqz_ffi::pqzl::enc(&[&pk], &[dg], &[0x44; 32]).unwrap();
        let (pu, pv) = (pack(&e.u[..]).unwrap(), pack(&e.vs[0]).unwrap());
        let d = Debit {
            token,
            last_debit: 1,
            own: Some(Own {
                pu: &pu,
                pvf: &pv,
                own_tag: tag(&pu, &pv, 0),
                by_proof: None,
            }),
            window: &[],
            shield_in: 0,
        };
        assert_eq!(
            h.open_debit(&d).map(|o| o.balance),
            Ok(9),
            "control: the holder's own ciphertext under its true tag decrypts"
        );
        assert_eq!(h.secret_loads(), 1);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// zether-pool L3 Task 10 (ZAP-0074; RFP-0009): the pool handle's decrypting calls. A KEM decapsulation is outside
// ARCH-POS-0013 (its Change of 2026-11-13), and what it opens is never returned beyond the public outputs; still, every
// input the caller shapes is refused with one code (`Argument`) before the handle's secret is used, and a sealed entry is
// opened only under the handle's own key.

fn pool_key_uses() -> usize {
    #[cfg(feature = "vectors")]
    return scaas_ua::wallet::vectors_pool_key_uses();
    #[cfg(not(feature = "vectors"))]
    0
}

#[test]
fn zether_pool_refuses_shaped_inputs_before_the_key() {
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let h = w
        .zether_pool_spend([0xA1; 32], [0x24; 32], [0x5f; 20])
        .unwrap();
    let leaf = [0x22; 32];
    let (mut ct, sn) = (vec![0u8; 1600], vec![0u8; 93]);
    ct[1568] = 9; // a full-order X25519 point: the decapsulation runs
    let before = pool_key_uses();
    for (name, ct, sn, leaf) in [
        ("kemCt short", &ct[..1599], &sn[..], leaf),
        (
            "kemCt long",
            &[ct.clone(), vec![0]].concat()[..],
            &sn[..],
            leaf,
        ),
        ("sealedNote short", &ct[..], &sn[..92], leaf),
        (
            "sealedNote long",
            &ct[..],
            &[sn.clone(), vec![0]].concat()[..],
            leaf,
        ),
        ("leaf >= r", &ct[..], &sn[..], [0xff; 32]),
    ] {
        assert_eq!(
            h.open_delivery(1, 0, &leaf, ct, sn).unwrap_err(),
            Error::Argument,
            "{name}"
        );
    }
    let entry = "x".repeat(scaas_ua::wallet::POOL_ENTRY_LEN);
    for (name, entries, next) in [
        ("entry long", vec![format!("{entry} ")], Some(1)),
        ("entries without a leaf count", vec![entry.clone()], None),
        (
            "one entry more",
            vec![entry; scaas_ua::wallet::POOL_KEPT_MAX + 1],
            Some(1),
        ),
    ] {
        assert_eq!(
            h.kept_read(&[0], &entries, 0, &[], next).unwrap_err(),
            Error::Argument,
            "{name}"
        );
    }
    assert_eq!(pool_key_uses(), before, "the key unused");
    // control: a well-shaped delivery that does not open uses the key once and is one refusal
    assert_eq!(
        h.open_delivery(1, 0, &leaf, &ct, &sn).unwrap_err(),
        Error::Aead
    );
    #[cfg(feature = "vectors")]
    assert_eq!(pool_key_uses(), before + 1, "the control used the key");
}

// zether-pool L3 Task 21: `poolScan` and `poolImport` refuse every input the caller shapes with one code before the key; a
// delivery record that does not open is no refusal of the scan (it is skipped, nothing returned from it).
#[test]
fn zether_pool_scan_and_import_refuse_shaped_inputs_before_the_key() {
    use scaas_ua::wallet::{DeliveryRecord, PoolPages, POOL_KNOWN_VERSIONS_MAX};
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let (c, t) = ([0x24; 32], [0x5f; 20]);
    let h = w.zether_pool_spend([0xA1; 32], c, t).unwrap();
    let leaves = [[0x22u8; 32]];
    let mut ct = vec![0u8; 1600];
    ct[1568] = 9; // a full-order X25519 point: the decapsulation runs
    let code = [&[0u8, 1][..], &ct, &[0u8; 93]].concat();
    let long = [code.clone(), vec![0; 50]].concat();
    let d_ok = [DeliveryRecord {
        leaf_index: 0,
        code: &code,
    }];
    let d_long = [DeliveryRecord {
        leaf_index: 0,
        code: &long,
    }];
    let big = [[0xffu8; 32]];
    let mk =
        |l: &[[u8; 32]], d: &[DeliveryRecord<'_>], next: u64, f: &mut dyn FnMut(&PoolPages<'_>)| {
            f(&PoolPages {
                start: 0,
                leaves: l,
                next_index: next,
                deliveries: d,
            })
        };
    let entry = "x".repeat(scaas_ua::wallet::POOL_ENTRY_LEN);
    let before = pool_key_uses();
    let versions = vec![1u64; POOL_KNOWN_VERSIONS_MAX + 1];
    /// (name, versions, leaves, records, leaf count, entries)
    type Case<'a> = (
        &'a str,
        &'a [u64],
        &'a [[u8; 32]],
        &'a [DeliveryRecord<'a>],
        u64,
        Vec<String>,
    );
    let cases: [Case<'_>; 5] = [
        (
            "versions over the bound",
            &versions,
            &leaves,
            &d_ok,
            1,
            vec![],
        ),
        (
            "a record's code over its bound",
            &[1],
            &leaves,
            &d_long,
            1,
            vec![],
        ),
        ("leaf >= r", &[1], &big, &d_ok, 1, vec![]),
        ("pages past the leaf count", &[1], &leaves, &d_ok, 0, vec![]),
        (
            "entry long",
            &[1],
            &leaves,
            &d_ok,
            1,
            vec![format!("{entry} ")],
        ),
    ];
    for (name, v, l, d, next, kept) in cases {
        mk(l, d, next, &mut |pp| {
            assert_eq!(
                h.pool_scan(v, false, pp, &kept).unwrap_err(),
                Error::Argument,
                "{name}"
            );
        });
    }
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let resend = json!({"chainUid": hx(&c), "token": hx(&t), "leafIndex": hx(&0u64.to_be_bytes()),
        "kemVersion": hx(&1u64.to_be_bytes()), "kemCt": hx(&ct), "sealedNote": hx(&[0u8; 93])});
    let mut short = resend.clone();
    short["sealedNote"] = json!(hx(&[0u8; 92]));
    let mut foreign = resend.clone();
    foreign["chainUid"] = json!(hx(&[0x25; 32]));
    let mut outside = resend.clone();
    outside["leafIndex"] = json!(hx(&1u64.to_be_bytes()));
    for (name, r) in [
        ("sealedNote short", &short),
        ("another pool", &foreign),
        ("outside the pages", &outside),
    ] {
        mk(&leaves, &[], 1, &mut |pp| {
            assert_eq!(
                h.pool_import(r, false, pp, &[]).unwrap_err(),
                Error::Argument,
                "{name}"
            );
        });
    }
    assert_eq!(pool_key_uses(), before, "the key unused");
    // controls: a well-shaped record that does not open is skipped (the key used once), a well-shaped resend that does
    // not open is one refusal after the key
    mk(&leaves, &d_ok, 1, &mut |pp| {
        assert!(h.pool_scan(&[1], false, pp, &[]).unwrap().notes.is_empty());
        assert_eq!(
            h.pool_import(&resend, false, pp, &[]).unwrap_err(),
            Error::Aead
        );
    });
    #[cfg(feature = "vectors")]
    assert_eq!(pool_key_uses(), before + 2, "the controls used the key");
}

// zether-pool L3 Task 23: `zetherPoolLinkRead` takes no record bytes: a bare link or copy (no location, no words) is one
// refusal before the auditor handle's key (the words rows: `zether_pool_link_read.rs`).
#[test]
fn zether_pool_link_read_refuses_a_bare_ciphertext() {
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let k = w.zether_key(60, 0, 7).unwrap();
    let pt = format!("0x{}", hex::encode([0u8; 128]));
    let before = scaas_ua_zether_key_uses();
    for s in [
        json!({"cA": pt, "dA": pt, "cCp": pt, "keyEpoch": 0}),
        json!({"cWa": pt, "dWa": pt, "keyEpoch": 0, "tableBits": 18, "boundBits": 20}),
        json!({"linkRecord": pt, "record": pt}),
        json!({}),
        json!([pt, pt]),
    ] {
        assert_eq!(
            k.pool_link_read(&s, &[[0u8; 32]]).unwrap_err(),
            Error::Argument,
            "{s}"
        );
    }
    assert_eq!(scaas_ua_zether_key_uses(), before, "the key unused");
}

// ---------------------------------------------------------------------------------------------------------------------------
// pqz-pool L3 Task 8 (PQP-0081; RFP-0009): the PQZ pool's delivery open takes a location and raw words, refuses every input
// the caller shapes before the KEM key, and answers a delivery that does not open with the same code.

#[cfg(feature = "vectors")]
fn pqz_pool_kem_uses() -> usize {
    scaas_ua::facade::pqz_pool::vectors_pqz_pool_kem_uses()
}

#[cfg(feature = "vectors")] // the open has no product door (PQP-0115)
#[test]
fn pqz_pool_open_refuses_shaped_inputs_before_the_key() {
    use scaas_ua::facade::pqz_pool::{PqzPoolDeliveryAt, POOL_NO_DEPOSIT};
    if pqz_ffi::pool::hash::PoolSet::from_name(pqz_ffi::stmt::SET).is_none() {
        return; // no pool in this build: `PqzSetMismatch` (tests/pqz_pool_delivery.rs)
    }
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let h = w.pqz_pool_spend(A).unwrap();
    let mut ct = vec![0u8; 1600];
    ct[1568] = 9; // a full-order X25519 point: the decapsulation runs
    let good = PqzPoolDeliveryAt {
        chain_uid: [0x24; 32],
        token: [0x5f; 20],
        deposit_no: 7,
        kem_version: 1,
        kem_ct: ct,
        sealed_note: vec![0; 133],
        commitment: Some([1; 8]),
        leaf: Some([2; 8]),
    };
    let with = |f: &dyn Fn(&mut PqzPoolDeliveryAt)| {
        let mut d = good.clone();
        f(&mut d);
        d
    };
    let before = pqz_pool_kem_uses();
    for (name, d) in [
        ("kemCt short", with(&|d| d.kem_ct.truncate(1599))),
        ("kemCt long", with(&|d| d.kem_ct.push(0))),
        ("sealedNote short", with(&|d| d.sealed_note.truncate(132))),
        ("sealedNote long", with(&|d| d.sealed_note.push(0))),
        (
            "commitment word >= q",
            with(&|d| d.commitment = Some([1, 1, 1, 1, 1, 1, 1, Q])),
        ),
        ("no commitment", with(&|d| d.commitment = None)),
        (
            "no leaf",
            with(&|d| (d.deposit_no, d.leaf) = (POOL_NO_DEPOSIT, None)),
        ),
    ] {
        assert_eq!(
            h.vectors_open_delivery(&d).unwrap_err(),
            Error::Argument,
            "{name}"
        );
    }
    assert_eq!(pqz_pool_kem_uses(), before, "the key unused");
    // control: a well-shaped delivery that does not open uses the key once and is the same refusal
    assert_eq!(h.vectors_open_delivery(&good).unwrap_err(), Error::Argument);
    assert_eq!(pqz_pool_kem_uses(), before + 1, "the control used the key");
}

/// CLI-SGN-0089, ARCH-POS-0013: `hidden_deposit_amount` takes a statement a proposer chose. The 2·K crafted ciphertexts as its sink
/// leg, all else a step 1's of the holder's key: each reaches the re-encryption and is the one refusal; the key decrypts none.
#[cfg(feature = "vectors")]
#[test]
fn a_cosigners_amount_answers_no_crafted_query() {
    use pqz_ffi::stmt::{self as st, HEADER_BYTES};
    use scaas_ua::facade::pqz::vectors_decrypts;
    use scaas_ua::facade::pqz_pool::{hidden_deposit_amount, vectors_pqz_pool_sink_key};
    if pqz_ffi::pool::hash::PoolSet::from_name(st::SET).is_none() {
        return;
    }
    let (_w, k, s) = holder();
    let uid = [0xC1; 32];
    let mut stmt = vec![0u8; st::Form::Transfer0.stmt_len()];
    let mut word = |i: usize, w: &[u8; 32]| stmt[32 * i..32 * i + 32].copy_from_slice(w);
    word(st::H_OPTAG, &st::Form::Transfer0.op_tag());
    word(st::H_ID, &st::PQZL_ID);
    word(st::H_CHAIN_ID, &st::u64_word(1));
    word(st::H_FROM, &A);
    word(st::H_TO, &scaas_ua::pqz_pool_sink());
    word(st::H_SEND_COUNTER, &st::u64_word(1));
    word(st::H_CHAIN_UID, &uid);
    stmt[HEADER_BYTES..HEADER_BYTES + PK_BYTES].copy_from_slice(&k.pk());
    let to = HEADER_BYTES + PK_BYTES;
    stmt[to..to + PK_BYTES].copy_from_slice(&vectors_pqz_pool_sink_key(&uid).unwrap());
    let u_at = to + PK_BYTES + st::CT_BYTES;
    let (keys, decrypts) = (key_uses(), vectors_decrypts());
    // a statement whose receiver is not the sink, under the sink's key: no step 1, refused before the key (A-3)
    let mut to_ua = stmt.clone();
    to_ua[32 * st::H_TO..32 * st::H_TO + 32].copy_from_slice(&A);
    assert_eq!(
        hidden_deposit_amount(&to_ua, &k).err(),
        Some(Error::Argument),
        "to a UA"
    );
    assert_eq!(key_uses(), keys, "to a UA: the key unused");
    let polys = s.len() / 64;
    for (j, off) in (0..polys).flat_map(|j| [(j, 0), (j, -1)]) {
        let (u, v) = query(j, off);
        stmt[u_at..u_at + u.len()].copy_from_slice(&u);
        stmt[u_at + PK_BYTES..u_at + PK_BYTES + v.len()].copy_from_slice(&v);
        let got = hidden_deposit_amount(&stmt, &k).err();
        assert_eq!(got, Some(Error::PolicyRefused), "query {j}, {off}");
    }
    assert_eq!(key_uses() - keys, 2 * polys, "each reached the comparison");
    assert_eq!(vectors_decrypts(), decrypts, "nothing decrypted");
}

/// pqz-pool L3 Task 16 (PQP-0112, ARCH-POS-0013): `poolScan` takes crafted words; each shape it can see is `Argument` before the
/// payment KEM key; a well-shaped record that is not this UA's uses the key and gives no note, the same as any other.
#[cfg(feature = "vectors")]
#[test]
fn scan_refusal_before_key() {
    use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
    use scaas_ua::facade::pqz_pool::{PqzPoolDeliveryWords, PqzPoolPages, PqzPoolToken};
    let Some(set) = PoolSet::from_name(pqz_ffi::stmt::SET) else {
        return; // no pool in this build
    };
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let h = w.pqz_pool_spend(A).unwrap();
    let t = PqzPoolToken {
        chain_uid: [0x24; 32],
        token: [0x5f; 20],
        set,
        matrix: PoolMatrix::Mds,
        pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
    };
    let mut ct = vec![0u8; 1600];
    ct[1568] = 9; // a full-order X25519 point: the decapsulation runs
    let rec = PqzPoolDeliveryWords {
        leaf_index: 0,
        deposit_no: u64::MAX,
        kem_scheme: 1,
        kem_ct: ct,
        sealed_note: vec![0; 133],
        creator_memo: vec![],
    };
    let versions = [(
        1,
        scaas_ua::keccak256(&h.payment_kem_key(1).unwrap().kem_pk()),
    )];
    let leaves = [(0u32, [2u64; 8])];
    let pages = |r: &[PqzPoolDeliveryWords]| -> Result<usize, Error> {
        let p = PqzPoolPages {
            token: &t,
            creator: false,
            opening: false,
            reads_agreed: true,
            next_index: Some(1),
            deposit_count: Some(1),
            delivery_count: r.len() as u64,
            first_delivery: 0,
            deliveries: r,
            leaves: &leaves,
            deposits: &[],
            sinks: &[],
            versions: &versions,
            kept: &[],
        };
        h.pool_scan(&p).map(|s| s.notes.len())
    };
    let with = |f: &dyn Fn(&mut PqzPoolDeliveryWords)| {
        let mut r = rec.clone();
        f(&mut r);
        vec![r]
    };
    let before = pqz_pool_kem_uses();
    for (name, r) in [
        ("kemCt short", with(&|r| r.kem_ct.truncate(1599))),
        ("sealedNote long", with(&|r| r.sealed_note.push(0))),
        (
            "creatorMemo of another length",
            with(&|r| r.creator_memo = vec![0; 80]),
        ),
        ("scheme 2", with(&|r| r.kem_scheme = 2)),
        ("scheme 0 with fields", with(&|r| r.kem_scheme = 0)),
    ] {
        assert_eq!(pages(&r).unwrap_err(), Error::Argument, "{name}");
    }
    assert_eq!(pqz_pool_kem_uses(), before, "the key unused");
    assert_eq!(
        pages(core::slice::from_ref(&rec)),
        Ok(0),
        "control: not this UA's, no note"
    );
    assert_eq!(pqz_pool_kem_uses(), before + 1, "the control used the key");
}

/// PQP-0092's import (pqz-pool L3 Task 18): a resend of another pool or of another length, one beside a delivery record, and one
/// whose anchor word is not given are refused before the payment KEM key; a well-shaped one that is not this UA's uses it once.
#[cfg(feature = "vectors")]
#[test]
fn import_refusal_before_key() {
    use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
    use scaas_ua::facade::pqz_pool::{
        PqzPoolDeliveryWords, PqzPoolPages, PqzPoolResend, PqzPoolToken,
    };
    let Some(set) = PoolSet::from_name(pqz_ffi::stmt::SET) else {
        return; // no pool in this build
    };
    unlock();
    let w = Wallet::from_mnemonic(WORDS, "").unwrap();
    let h = w.pqz_pool_spend(A).unwrap();
    let t = PqzPoolToken {
        chain_uid: [0x24; 32],
        token: [0x5f; 20],
        set,
        matrix: PoolMatrix::Mds,
        pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
    };
    let mut ct = vec![0u8; 1600];
    ct[1568] = 9; // a full-order X25519 point: the decapsulation runs
    let hx = |b: &[u8]| format!("0x{}", hex::encode(b));
    let good = json!({"chainUid": hx(&t.chain_uid), "token": hx(&t.token), "depositNo": hx(&[0xff; 8]),
        "leafIndex": hx(&[0; 4]), "kemVersion": hx(&1u64.to_be_bytes()), "kemCt": hx(&ct),
        "sealedNote": hx(&[0; 133])});
    let with = |k: &str, b: &[u8]| {
        let mut r = good.clone();
        r[k] = json!(hx(b));
        r
    };
    let rec = [PqzPoolDeliveryWords {
        leaf_index: 0,
        deposit_no: u64::MAX,
        kem_scheme: 0,
        kem_ct: vec![],
        sealed_note: vec![],
        creator_memo: vec![],
    }];
    let leaf = [(0u32, [2u64; 8])];
    let run =
        |r: &serde_json::Value, records: &[PqzPoolDeliveryWords], leaves: &[(u32, [u64; 8])]| {
            let p = PqzPoolPages {
                token: &t,
                creator: false,
                opening: false,
                reads_agreed: true,
                next_index: Some(1),
                deposit_count: Some(1),
                delivery_count: records.len() as u64,
                first_delivery: 0,
                deliveries: records,
                leaves,
                deposits: &[],
                sinks: &[],
                versions: &[],
                kept: &[],
            };
            PqzPoolResend::read(r)
                .and_then(|r| h.pool_import(&r, &p))
                .err()
        };
    let before = pqz_pool_kem_uses();
    for (name, r, records, leaves) in [
        ("kemCt short", with("kemCt", &ct[1..]), &[][..], &leaf[..]),
        ("sealedNote long", with("sealedNote", &[0; 134]), &[], &leaf),
        ("another chain", with("chainUid", &[0x25; 32]), &[], &leaf),
        ("another token", with("token", &[0x60; 20]), &[], &leaf),
        ("a record beside it", good.clone(), &rec, &leaf),
        ("no leaf word", good.clone(), &[], &[]),
        ("no deposit record", with("depositNo", &[0; 8]), &[], &leaf),
    ] {
        assert_eq!(run(&r, records, leaves), Some(Error::Argument), "{name}");
    }
    assert_eq!(pqz_pool_kem_uses(), before, "the key unused");
    assert_eq!(
        run(&good, &[], &leaf),
        Some(Error::Argument),
        "not this UA's"
    );
    assert_eq!(pqz_pool_kem_uses(), before + 1, "the control used the key");
}

// pqz-pool L3 Task 19 (PQP-0036, PQP-0112): `poolLinkRead` on an `OFFCHAIN` token uses the auditor's key only on a ciphertext whose
// op-14 proof this process verified over the statement rebuilt from the record's words; on a `PRECOMPILE` token it reads the words.
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
mod pool_link_read {
    use super::pool_link::{auditor, key_record, Page, Spender, AUD, DOMAIN, NO, VERSION};
    use super::*;
    use scaas_ua::pqz3k::PqzKeyHandle;

    fn read(
        k: &PqzKeyHandle,
        s: &Spender,
        p: &Page,
        op: &Value,
        proof: &[u8],
    ) -> Result<u32, Error> {
        k.pool_link_read(&AUD, &p.view(&s.t), &DOMAIN, op, proof)
    }

    /// The oracle's own queries in the record's place: no proof, and the landed link's proof beside them.
    #[test]
    fn link_crafted_uv_no_proof_refused() {
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let rec = s.withdraw();
        let b = s.link(&rec, &k.pk(), 0xAB);
        let page = Page::of(&rec, &b, true);
        for off in [0, -1] {
            let (u, v) = query(1, off);
            let bad = page.with_ct(&u, &v);
            for proof in [&[][..], &b.proof] {
                assert_eq!(
                    read(&k, &s, &bad, &b.op, proof),
                    Err(Error::Argument),
                    "a crafted (u, v), proof of {} bytes",
                    proof.len()
                );
                // a decrypted crafted pair may answer the same error: the key's use tells
                assert_eq!(k.secret_loads(), 0, "a crafted (u, v) reached the key");
            }
        }
        assert_eq!(
            read(&k, &s, &page, &b.op, &[]),
            Err(Error::Argument),
            "the landed pair without a proof"
        );
        assert_eq!(k.secret_loads(), 0, "the key unused");
        assert_eq!(read(&k, &s, &page, &b.op, &b.proof), Ok(NO), "control");
        assert_eq!(k.secret_loads(), 1, "the control used the key");
    }

    #[test]
    fn link_proof_of_another_link_refused() {
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let (a, b) = (s.withdraw(), s.withdraw());
        let (la, lb) = (s.link(&a, &k.pk(), 0xAB), s.link(&b, &k.pk(), 0xAB));
        let page = Page::of(&a, &la, true);
        for op in [&la.op, &lb.op] {
            assert_eq!(
                read(&k, &s, &page, op, &lb.proof),
                Err(Error::Argument),
                "another link's proof"
            );
        }
        assert_eq!(k.secret_loads(), 0, "the key unused");
        assert_eq!(
            read(&k, &s, &Page::of(&b, &lb, true), &lb.op, &lb.proof),
            Ok(NO),
            "control: that proof with its own link"
        );
    }

    /// A link proved to another auditor's key (the replaced one, at an equal version): valid, and not this handle's.
    #[test]
    fn link_valid_proof_under_other_auditor_key_refused() {
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let w = Wallet::from_mnemonic(
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
            "",
        )
        .unwrap();
        let other = auditor(&w, AUD, VERSION);
        let rec = s.withdraw();
        let b = s.link(&rec, &other.pk(), 0xAB);
        let page = Page::of(&rec, &b, true);
        assert_eq!(
            read(&k, &s, &page, &b.op, &b.proof),
            Err(Error::Argument),
            "another auditor key"
        );
        assert_eq!(k.secret_loads(), 0, "the key unused");
        assert_eq!(
            read(&other, &s, &page, &b.op, &b.proof),
            Ok(NO),
            "control: that key's own handle"
        );
    }

    #[test]
    fn link_landed_pair_read() {
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let rec = s.withdraw();
        let b = s.link(&rec, &k.pk(), 0xAB);
        let page = Page::of(&rec, &b, true);
        assert_eq!(read(&k, &s, &page, &b.op, &b.proof), Ok(NO));
        assert_eq!(k.secret_loads(), 1);
    }

    /// PQP-0036: any proof that verifies against the state's words shows the stored ciphertext well formed, with any `ctx`.
    #[test]
    fn link_valid_proof_other_ctx_than_landed() {
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let rec = s.withdraw();
        let (landed, again) = (s.link(&rec, &k.pk(), 0xAB), s.link(&rec, &k.pk(), 0xAC));
        assert_eq!((&landed.u, &landed.v), (&again.u, &again.v));
        assert_ne!(landed.op["relayer"], again.op["relayer"]);
        let page = Page::of(&rec, &landed, true);
        assert_eq!(read(&k, &s, &page, &again.op, &again.proof), Ok(NO));
        assert_eq!(
            read(&k, &s, &page, &landed.op, &again.proof),
            Err(Error::Argument),
            "a proof beside the other ctx"
        );
    }

    #[test]
    fn link_precompile_token_reads_words() {
        let s = Spender::new();
        let k = s.w.pqz_key(4, 0).unwrap();
        let rec = s.withdraw();
        let b = s.link(&rec, &k.pk(), 0xAB);
        let page = Page::of(&rec, &b, false);
        let key = key_record(&k.pk(), VERSION);
        let before = key_uses();
        let no = |what: &str, p: &Page, r: scaas_ua::facade::pqz_pool::PqzPoolKeyRecord| {
            assert_eq!(
                k.pool_link_read(&AUD, &p.view(&s.t), &r),
                Err(Error::Argument),
                "{what}"
            );
        };
        no(
            "an OFFCHAIN token's words without a proof",
            &Page::of(&rec, &b, true),
            key,
        );
        no(
            "another key version",
            &page,
            key_record(&k.pk(), VERSION + 1),
        );
        let foreign = s.w.pqz_key(5, 0).unwrap();
        no(
            "another key's record",
            &page,
            key_record(&foreign.pk(), VERSION),
        );
        let mut wide = page.clone();
        wide.code[1..17].fill(0xff);
        no("a coefficient of q or more", &wide, key);
        assert_eq!(key_uses(), before, "the key unused");
        assert_eq!(
            k.pool_link_read(&AUD, &page.view(&s.t), &key),
            Ok(NO),
            "control"
        );
        #[cfg(feature = "vectors")]
        assert_eq!(key_uses(), before + 1, "the control used the key");
    }

    /// The facade's own seam (feature `vectors`): what this thread's verifier fails at is the fault, never `Argument`.
    #[cfg(feature = "vectors")]
    fn faulted(f: scaas_ua::facade::pqz_pool::PqzPoolVerifierFault) {
        use scaas_ua::facade::pqz_pool::vectors_pqz_pool_verifier;
        let s = Spender::new();
        let k = auditor(&s.w, AUD, VERSION);
        let rec = s.withdraw();
        let b = s.link(&rec, &k.pk(), 0xAB);
        let page = Page::of(&rec, &b, true);
        vectors_pqz_pool_verifier(Some(f));
        for proof in [&b.proof[..], &[]] {
            assert_eq!(
                read(&k, &s, &page, &b.op, proof),
                Err(Error::InternalFault),
                "{f:?}: no verdict"
            );
        }
        assert_eq!(k.secret_loads(), 0, "the key unused");
        vectors_pqz_pool_verifier(None);
        assert_eq!(read(&k, &s, &page, &b.op, &b.proof), Ok(NO), "control");
    }
    #[cfg(feature = "vectors")]
    #[test]
    fn link_local_verifier_fault_is_not_a_refusal() {
        faulted(scaas_ua::facade::pqz_pool::PqzPoolVerifierFault::Verify);
    }
    #[cfg(feature = "vectors")]
    #[test]
    fn link_before_the_verifier_is_ready_is_a_fault() {
        faulted(scaas_ua::facade::pqz_pool::PqzPoolVerifierFault::NotReady);
    }
    #[cfg(feature = "vectors")]
    #[test]
    fn link_after_a_failed_selftest_is_a_fault() {
        faulted(scaas_ua::facade::pqz_pool::PqzPoolVerifierFault::SelfTest);
    }
}
