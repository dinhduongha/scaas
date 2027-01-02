// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 6: steps 3 and 4 of VS-0018. One block of one node named by its hash, the token, the entry's party and its signature
//! (VS-0003, VS-0006, ARCH-POS-0015). No case here reaches a proof check: the runner panics.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use lean::*;
use pqz_ffi::stmt::{self, Form};
use scaas_pqz_verifier::abi::ERRORS;
use scaas_pqz_verifier::lean::{body_limit, read, Encoding, SIG_MAX_LEAST};
use serde_json::{json, Value};
use world::*;

const REF: B256 = B256::repeat_byte(0xee);
const MISMATCH: Result<(), &str> = Err("SUBJECT_MISMATCH");
const SIG: Result<(), &str> = Err("SUBJECT_SIG_INVALID");
const DOWN: Result<(), &str> = Err("RPC_UNAVAILABLE");

fn over(w: World) -> Lean {
    Lean::new(w, no_proof(), &CONFIG)
}

fn strict(w: World) -> Lean {
    Lean::new(World { nodes: 3, ..w }, no_proof(), &strict_config())
}

/// A transfer's request by `A`.
fn payment() -> (Value, Vec<u8>) {
    let mut st = transfer();
    st[160..192].copy_from_slice(&A[..]);
    (asking(SINGLE, &st, b"proof"), st)
}

fn nodes(l: &Lean) -> HashSet<usize> {
    l.world().seen.iter().map(|s| s.0).collect()
}

// ------------------------------------------------------------------ the subject's signature

#[tokio::test]
async fn admitted_then_only_the_proof_changed_is_subject_sig_invalid() {
    let (q, st) = payment();
    let l = over(world(&st, &[]));
    assert_eq!(l.ask(&q).await, Ok(()));
    let mut other = q.clone();
    other["proof"] = json!("0x01");
    assert_eq!(l.ask(&other).await, SIG);
    // another subject than the sender, signed by itself
    assert_eq!(l.ask(&by(q, B)).await, MISMATCH);
}

/// VS-0080: a single transfer's `pqzAuth` signed over op byte 7.
#[tokio::test]
async fn signed_over_another_op_byte_is_subject_sig_invalid() {
    let (mut q, st) = payment();
    let mut multi = q.clone();
    multi["op"]["entry"] = json!("mtxConfidentialTransfer");
    let digest = debit_digest(&multi);
    q["pqzAuth"]["signature"] = json!(seal(A, keccak256(ZETHER_AUTH), digest));
    assert_eq!(over(world(&st, &[])).ask(&q).await, SIG);
}

/// The digest of a payment holds the auditor's three words (VS-0003's Change of 2026-12-25).
#[tokio::test]
async fn another_auditor_word_is_subject_sig_invalid() {
    let (q, st) = payment();
    for (field, v) in [
        ("auditorUA", json!(D)),
        ("auditorKeyVersion", json!("5")),
        ("auditorCheck", json!(1)),
    ] {
        let mut x = q.clone();
        assert_ne!(x["op"][field], v);
        x["op"][field] = v;
        assert_eq!(over(world(&st, &[])).ask(&x).await, SIG, "{field}");
    }
}

#[tokio::test]
async fn uaverifygas_answer_is_rpc_unavailable() {
    let (q, st) = payment();
    let mut w = world(&st, &[]);
    (w.nodes, w.starved) = (2, HashSet::from([0, 1]));
    assert_eq!(over(w).ask(&q).await, DOWN);
    // of the first node alone: the next one is asked
    let mut w = world(&st, &[]);
    (w.nodes, w.starved) = (2, HashSet::from([0]));
    let l = over(w);
    assert_eq!(l.ask(&q).await, Ok(()));
    assert_eq!(nodes(&l), HashSet::from([0, 1]));
}

/// R28-6.
#[tokio::test]
async fn strict_majority_one_accepts_two_reject_is_subject_sig_invalid() {
    let (q, st) = payment();
    let l = strict(world(&st, &[]));
    l.world().rejects = HashSet::from([1, 2]);
    assert_eq!(l.ask(&q).await, SIG);
    // two accept, one rejects
    let l = strict(world(&st, &[]));
    l.world().rejects = HashSet::from([2]);
    assert_eq!(l.ask(&q).await, Ok(()));
}

// ------------------------------------------------------------------ one block of one node

/// The fake refuses a read by number (`Lean::new`), so every read here names a hash.
#[tokio::test]
async fn every_read_of_a_run_is_at_one_block_of_one_node() {
    let (q, st) = payment();
    let mut w = world(&st, &[]);
    w.nodes = 2;
    let l = over(w);
    assert_eq!(l.ask(&q).await, Ok(()));
    let seen = l.world().seen.clone();
    assert!(seen.len() >= 4, "{seen:?}");
    assert!(seen.iter().all(|&s| s == (0, 100)), "{seen:?}");
    // node 0 stops after two answers: the run starts over at node 1's block
    let l = over(World {
        nodes: 2,
        down: HashMap::from([(0, 2)]),
        ..world(&st, &[])
    });
    assert_eq!(l.ask(&q).await, Ok(()));
    let seen = l.world().seen.clone();
    assert_eq!(seen[..3], [(0, 100); 3]);
    assert!(seen[3..].iter().all(|&s| s == (1, 101)) && seen.len() >= 7);
}

#[tokio::test]
async fn node_that_changes_fork_under_one_number_gives_no_mixed_run() {
    let (q, st) = payment();
    let forking = |nodes: usize| World {
        nodes,
        fork_after: Some(1),
        ..world(&st, &[])
    };
    let l = over(forking(1));
    assert_eq!(l.ask(&q).await, DOWN, "alone: no answer rather than a mix");
    assert_eq!(l.world().seen.len(), 2);
    let l = over(forking(2));
    assert_eq!(l.ask(&q).await, Ok(()));
    let seen = l.world().seen.clone();
    assert!(seen[2..].iter().all(|&s| s == (1, 101)), "{seen:?}");
    // under agreement the two others stand
    let l = strict(forking(3));
    assert_eq!(l.ask(&q).await, Ok(()));
    let mixed = |s: &&(usize, u64)| s.0 == 0 && s.1 >> 32 != 0;
    assert_eq!(l.world().seen.iter().filter(mixed).count(), 0);
}

// ------------------------------------------------------------------ a revert: the request's own, or the node's

/// A view that takes no word of the request and reverts, and any answer that does not decode: the node's failure.
#[tokio::test]
async fn a_view_of_no_request_word_that_reverts_fails_over() {
    let (q, st) = payment();
    for sel in [
        T::pqzVerifyConfigCall::SELECTOR,
        T::proofSystemIdCall::SELECTOR,
    ] {
        for garbled in [false, true] {
            let with = |on: Vec<usize>| {
                let mut w = world(&st, &[]);
                w.nodes = 2;
                let m = if garbled {
                    &mut w.garbles
                } else {
                    &mut w.reverts
                };
                m.insert(sel, on);
                over(w)
            };
            assert_eq!(with(vec![0]).ask(&q).await, Ok(()), "{sel:?} {garbled}");
            assert_eq!(with(vec![0, 1]).ask(&q).await, DOWN, "{sel:?} {garbled}");
        }
    }
}

/// A view that takes a word of the request, or that the request's entry alone asks for: its revert is a refusal by name, final on
/// one node of three.
#[tokio::test]
async fn a_view_of_a_request_word_that_reverts_is_refused_on_one_node() {
    let (dst, dp) = vector("DISCLOSE-RECEIVER", None);
    let (ast, ap) = vector("DISCLOSE-AUDITOR", None);
    let (tst, tp) = tax_vector("S0F1A1");
    let entry = |st: &[u8]| World {
        blob: blob(false, true, &[C, D]),
        ..world(st, &[])
    };
    // of a kind with the taxed payment, whose entry is another op's (`part` 0)
    let taxed_kind = World {
        record: Some(Default::default()),
        ..entry(&dst)
    };
    let receiver = disclosure(&dst, &dp, 0, 1, 2, C);
    let auditor = disclosure(&ast, &ap, 0, 2, 3, AUD);
    let taxed = asking_op(&tax_op(&tst, false), &tst, &tp);
    let taxed_token = || tax_world(&tst, false);
    let cases = [
        (
            &receiver,
            taxed_kind,
            X::taxedEntryCall::SELECTOR,
            "SUBJECT_MISMATCH",
        ),
        (
            &receiver,
            entry(&dst),
            T::pqzEntryBlobCall::SELECTOR,
            "SUBJECT_MISMATCH",
        ),
        (
            &auditor,
            entry(&ast),
            T::auditorUAOfCall::SELECTOR,
            "SUBJECT_MISMATCH",
        ),
        (
            &taxed,
            taxed_token(),
            X::proofSystemIdTaxCall::SELECTOR,
            "PROOF_SYSTEM",
        ),
        (
            &taxed,
            taxed_token(),
            R::requireAuthorizedCall::SELECTOR,
            "SUBJECT_SIG_INVALID",
        ),
    ];
    for (q, w, sel, code) in cases {
        let l = over(World { nodes: 3, ..w });
        assert_eq!(l.ask(q).await, Ok(()), "control: {code}");
        l.world().reverts.insert(sel, vec![0, 1, 2]);
        let known = [&keccak256("UnknownEntry(bytes32)")[..4], &[0; 32]].concat();
        for data in [vec![], known] {
            l.world().seen.clear();
            l.world().revert_data = data;
            assert_eq!(l.ask(q).await, Err(code));
            assert_eq!(nodes(&l), HashSet::from([0]), "{code}: one node");
        }
        // data of no error of the contracts is no answer of theirs; the registry's refusal of a signature has no such rule
        l.world().revert_data = hex!("baadf00d").into();
        let sig = code == "SUBJECT_SIG_INVALID";
        assert_eq!(l.ask(q).await, if sig { SIG } else { DOWN }, "{code}");
    }
}

/// `kind()`, which says whether the token has `taxedEntry`, takes no word of the request: its revert is the node's failure, whatever
/// its data, and never the subject's fault.
#[tokio::test]
async fn a_kind_that_reverts_fails_over() {
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    let q = disclosure(&st, &proof, 0, 1, 2, C);
    for on in [vec![], vec![0], vec![0, 1]] {
        let mut w = World {
            nodes: 2,
            blob: blob(false, true, &[C, D]),
            ..world(&st, &[])
        };
        let want = if on.len() < 2 { Ok(()) } else { DOWN };
        w.reverts.insert(T::kindCall::SELECTOR, on);
        assert_eq!(over(w).ask(&q).await, want);
    }
}

/// `abi::ERRORS` is the interfaces' own list and the pool's, from their sources: every file of the pool, so that a new error is seen.
#[test]
fn errors_are_the_contracts() {
    let files = [
        "pqz/IPqzToken",
        "pqz/IPqzTaxedPayment",
        "pqz/IPqzSecondAuditor",
        "ua/IUARegistry",
        "ua/UAKinds",
    ];
    let src = format!("{DIR}../../evm/src");
    let pool = std::fs::read_dir(format!("{src}/pqz/pool")).unwrap();
    let pool = pool.map(|f| f.unwrap().path());
    let files = files.map(|f| format!("{src}/{f}.sol").into());
    let src: Vec<String> = files
        .into_iter()
        .chain(pool)
        .map(|f| std::fs::read_to_string(f).unwrap())
        .collect();
    assert!(src.len() > 5 + 12);
    let mut theirs: HashSet<String> = src
        .iter()
        .flat_map(|s| s.lines())
        .filter_map(|l| l.trim().strip_prefix("error ")?.split_once(");"))
        .filter_map(|(e, _)| e.split_once('('))
        .map(|(name, args)| {
            let ty = |a: &str| a.split_whitespace().next().map(str::to_owned);
            format!(
                "{name}({})",
                args.split(',').filter_map(ty).collect::<Vec<_>>().join(",")
            )
        })
        .collect();
    // no word of a call gives these: the gas; a hash the node did not answer; a length and a relation the code itself fixes
    for not_the_calls in [
        "UAVerifyGas()",
        "PoolMerkleHashFailed()",
        "PoolSpongeLength(uint256)",
        "UnknownRelation(uint8)",
        // a creation's word (`PqzStateLib.init`) and `setProofStore`'s, neither of which the service calls (CTR-PQZ-0082)
        "PqzProofCarryInvalid(uint8)",
        "ProofStoreNeedsProof()",
        // `PqzCore.offchainProofHash`, reached from the landing entries alone: the service reads the statement views, which take
        // no proof and no verdict
        "PqzProofMissing()",
    ] {
        assert!(theirs.remove(not_the_calls), "{not_the_calls}");
    }
    theirs.extend(["Error(string)", "Panic(uint256)"].map(String::from));
    let ours: HashSet<String> = ERRORS.split_whitespace().map(String::from).collect();
    assert!(ours.len() > 100);
    assert_eq!(ours, theirs);
}

// ------------------------------------------------------------------ the token (step 3)

#[tokio::test]
async fn foreign_registry() {
    let (q, st) = payment();
    let change = |f: fn(&mut World)| {
        let mut w = world(&st, &[]);
        f(&mut w);
        over(w)
    };
    let l = change(|w| w.named.0 = ROGUE);
    assert_eq!(l.ask(&q).await, Err("FOREIGN_REGISTRY"));
    let l = change(|w| w.named.1 = B256::ZERO);
    assert_eq!(l.ask(&q).await, Err("FOREIGN_CHAIN_UID"));
}

#[tokio::test]
async fn unknown_release() {
    let (mut q, st) = payment();
    let l = over(World {
        release: ROGUE,
        ..world(&st, &[])
    });
    assert_eq!(l.ask(&q).await, Err("UNKNOWN_RELEASE"));
    q["token"] = json!(RELEASE);
    assert_eq!(l.ask(&q).await, Err("NOT_A_TOKEN"));
}

/// VS-0005: the bound of the entry's own proof system, once the token is known.
#[tokio::test]
async fn proof_over_the_entrys_own_bound_is_proof_too_large_at_step_3() {
    let (_, st) = payment();
    let of = |n: usize| asking(SINGLE, &st, &vec![0; n]);
    let l = over(world(&st, &[]));
    assert_eq!(l.ask(&of(stmt::MAX_PROOF_PQZL)).await, Ok(()));
    let l = over(world(&st, &[]));
    let r = l.ask(&of(stmt::MAX_PROOF_PQZL + 1)).await;
    assert_eq!(r, Err("PROOF_TOO_LARGE"));
}

/// One set per build (the plan's open point 6): this set's burn passes both steps, the others' are refused before any read.
#[tokio::test]
async fn burn_of_each_sets_length_passes_step_2_other_set_refused_at_step_3() {
    let own = Form::Burn.stmt_len();
    let l = over(world(&blank(own, stmt::PQZL_ID), &[]));
    let burn = |n: usize| asking("mtxUnshield", &blank(n, stmt::PQZL_ID), b"");
    assert_eq!(l.ask(&burn(own)).await, Ok(()));
    let asked = l.asked();
    // the smallest set's burn is as long as three keys and more: one key's length off is another set's shape
    for n in [own - PK, own + PK] {
        assert_eq!(l.ask(&burn(n)).await, Err("STATEMENT_LENGTH"));
    }
    assert_eq!(l.asked(), asked);
}

/// What the token itself refuses is not checked here: its mode, its verifier and its epoch (VS-0018).
#[tokio::test]
async fn mode_verifier_and_epoch_are_the_tokens() {
    let (q, st) = payment();
    let l = over(World {
        mode: 0,
        verifier: D,
        epoch: EPOCH + 9,
        ..world(&st, &[])
    });
    assert_eq!(l.ask(&q).await, Ok(()));
}

// ------------------------------------------------------------------ a disclosure's subject

/// The entry reference of `from`'s first debit on the token (`PqzCore.entryRefOf`; held to landed entries in `src/checks.rs`).
fn first_entry_of(from: B256) -> B256 {
    let tag = keccak256("SCAAS-PQZ-ENTRY-V1");
    let id = U256::from(CHAIN_ID);
    keccak256((tag, id, CHAIN_UID, TOKEN, from, U256::ZERO).abi_encode())
}

fn sender_asks(st: &[u8], kind: u8, counter: &str) -> Value {
    let mut q = disclosure(st, b"proof", 0, kind, 1, A);
    q["op"]["args"]["entryRef"] = json!(first_entry_of(A));
    q["op"]["args"]["senderCounter"] = json!(counter);
    by(q, A)
}

fn disclosed(form: &str) -> Vec<u8> {
    vector(form, None).0
}

#[tokio::test]
async fn kind_0_by_the_entrys_sender() {
    let st = disclosed("DISCLOSE-SENDER");
    let l = over(world(&st, &[]));
    assert_eq!(l.ask(&sender_asks(&st, 0, "0")).await, Ok(()));
    // the sender's entry, asked by another
    assert_eq!(l.ask(&by(sender_asks(&st, 0, "0"), B)).await, MISMATCH);
}

#[tokio::test]
async fn role_1_with_a_wrong_sender_counter_is_subject_mismatch() {
    let st = disclosed("DISCLOSE-SENDER");
    let l = over(world(&st, &[]));
    assert_eq!(l.ask(&sender_asks(&st, 0, "1")).await, MISMATCH);
}

#[tokio::test]
async fn kind_1_by_the_legs_receiver() {
    let st = disclosed("DISCLOSE-RECEIVER");
    for aud in [false, true] {
        let l = over(World {
            blob: blob(false, aud, &[C, D]),
            ..world(&st, &[])
        });
        for (leg, owner, other) in [(0, C, D), (1, D, C)] {
            let q = disclosure(&st, b"proof", leg, 1, 2, owner);
            assert_eq!(l.ask(&q).await, Ok(()), "leg {leg}");
            assert_eq!(l.ask(&by(q, other)).await, MISMATCH, "leg {leg}");
        }
        // a leg the entry lacks, an entry that is not there
        assert_eq!(l.ask(&disclosure(&st, b"", 2, 1, 2, D)).await, MISMATCH);
        l.world().blob.clear();
        assert_eq!(l.ask(&disclosure(&st, b"", 0, 1, 2, C)).await, MISMATCH);
    }
}

/// One `auditorUAOf` answer for both entries: the copies decide (R25-10).
#[tokio::test]
async fn role_3_audited_accepted_opt_out_is_subject_mismatch() {
    let st = disclosed("DISCLOSE-AUDITOR");
    let q = disclosure(&st, b"proof", 0, 2, 3, AUD);
    for (aud, want) in [(true, Ok(())), (false, MISMATCH)] {
        let l = over(World {
            blob: blob(false, aud, &[C, D]),
            ..world(&st, &[])
        });
        assert_eq!(l.ask(&q).await, want, "copies: {aud}");
    }
}

/// The auditor of the entry's epoch, not the token's current one.
#[tokio::test]
async fn pre_rotation_entry_takes_its_own_auditor() {
    let st = disclosed("DISCLOSE-AUDITOR");
    let l = over(World {
        blob: blob(false, true, &[C]),
        auditor: B,
        auditor_of: HashMap::from([(REF, AUD)]),
        ..world(&st, &[])
    });
    let ask = |ua: B256| disclosure(&st, b"proof", 0, 2, 3, ua);
    assert_eq!(l.ask(&ask(AUD)).await, Ok(()));
    assert_eq!(l.ask(&ask(B)).await, MISMATCH);
}

/// On a token without the opening each kind has one role; the entry has every party, and each would pass in its own role.
#[tokio::test]
async fn the_role_fits_the_kind() {
    let party = |role: u8| [A, C, AUD][usize::from(role) - 1];
    for kind in 0..3u8 {
        let form = ["DISCLOSE-SENDER", "DISCLOSE-RECEIVER", "DISCLOSE-AUDITOR"][usize::from(kind)];
        let st = disclosed(form);
        for role in 1..=3u8 {
            let l = over(World {
                blob: blob(false, true, &[C, D]),
                ..world(&st, &[])
            });
            let mut q = sender_asks(&st, kind, "0");
            q["op"]["args"]["subjectRole"] = json!(role);
            let want = if role == kind + 1 { Ok(()) } else { MISMATCH };
            let r = l.ask(&by(q, party(role))).await;
            assert_eq!(r, want, "kind {kind} role {role}");
        }
    }
}

/// An opening token has the one kind `SENDER_S`, and each of the three may prove it (CTR-PQZ-0037's Change); its blob carries
/// `P(u_f)` and the sealed openings.
#[tokio::test]
async fn an_opening_token_takes_kind_0_from_any_role() {
    let mut st = disclosed("DISCLOSE-SENDER");
    st[32..64].copy_from_slice(&stmt::PQZL_SPLIT_ID);
    let token = |aud: bool| {
        over(World {
            blob: blob(true, aud, &[C]),
            opening: true,
            own: true,
            psid: stmt::PQZL_SPLIT_ID.into(),
            ..world(&st, &[])
        })
    };
    assert_eq!(token(true).ask(&sender_asks(&st, 0, "0")).await, Ok(()));
    let ask = |kind: u8, role: u8, ua: B256| disclosure(&st, b"proof", 0, kind, role, ua);
    for aud in [false, true] {
        assert_eq!(token(aud).ask(&ask(0, 2, C)).await, Ok(()), "{aud}");
    }
    assert_eq!(token(true).ask(&ask(0, 3, AUD)).await, Ok(()));
    assert_eq!(token(false).ask(&ask(0, 3, AUD)).await, MISMATCH);
    // another kind fits no role there
    assert_eq!(token(true).ask(&ask(1, 2, C)).await, MISMATCH);
    assert_eq!(token(true).ask(&ask(2, 3, AUD)).await, MISMATCH);
}

/// `requestSig` binds the routing: the same request to another end of its life is another request.
#[tokio::test]
async fn request_sig_binds_the_request() {
    let st = disclosed("DISCLOSE-SENDER");
    let l = over(world(&st, &[]));
    let q = sender_asks(&st, 0, "0");
    let mut other = q.clone();
    other["expiresAt"] = json!((NOW + 240).to_string());
    assert_eq!(l.ask(&other).await, SIG);
    // and a debit's does not (VS-0064)
    let (mut q, st) = payment();
    q["expiresAt"] = json!((NOW + 240).to_string());
    assert_eq!(over(world(&st, &[])).ask(&q).await, Ok(()));
}

// ------------------------------------------------------------------ the taxed payment (VS-0003's Change of 2026-12-22)

fn relabel(st: &[u8], id: [u8; 32]) -> Vec<u8> {
    let mut st = st.to_vec();
    st[32..64].copy_from_slice(&id);
    st
}

#[tokio::test]
async fn tax_request_admission() {
    for (case, opening) in [("S0F0A0", false), ("S0F1A1", false), ("S1F1A1", true)] {
        let (st, proof) = tax_vector(case);
        let q = asking_op(&tax_op(&st, opening), &st, &proof);
        let l = over(tax_world(&st, opening));
        assert_eq!(l.ask(&q).await, Ok(()), "{case}");
        let from = st_word(&st, stmt::H_FROM);
        let sealed = |purpose: &str, digest: B256| {
            let mut q = q.clone();
            q["pqzAuth"]["signature"] = json!(seal(from, keccak256(purpose), digest));
            q
        };
        // `PqzAuth` under its own purpose; the right struct under the other purpose; the body from byte 640
        let x = sealed(ZETHER_AUTH, debit_digest(&q));
        assert_eq!(l.ask(&x).await, SIG, "{case}: as PqzAuth");
        let x = sealed(ZETHER_AUTH, tax_digest(&q, 1_024, 1));
        assert_eq!(l.ask(&x).await, SIG, "{case}: the other purpose");
        let x = sealed(TAX_AUTH, debit_digest(&q));
        assert_eq!(l.ask(&x).await, SIG, "{case}: PqzAuth's digest");
        let x = sealed(TAX_AUTH, tax_digest(&q, 640, 1));
        assert_eq!(l.ask(&x).await, SIG, "{case}: the body from byte 640");
        // after signing: one block word, the class
        let mut words = st.clone();
        words[32 * 24 + 31] ^= 1;
        let mut x = q.clone();
        x["statement"] = json!(hx(&words));
        assert_eq!(l.ask(&x).await, SIG, "{case}: a block word");
        let mut x = q.clone();
        x["op"]["args"]["taxClass"] = json!(2);
        assert_eq!(l.ask(&x).await, SIG, "{case}: the class");
        // word 1 alone is the other tax id, against the pinned token
        let other = if opening {
            stmt::tax::PQZL_TAX_ID
        } else {
            stmt::tax::PQZL_TAX_SPLIT_ID
        };
        let bad = relabel(&st, other);
        let x = asking_op(&tax_op(&bad, opening), &bad, &proof);
        assert_eq!(l.ask(&x).await, Err("PROOF_SYSTEM"), "{case}: word 1");
        // the whole statement of the other class of token: its length first
        let l = over(tax_world(&st, !opening));
        assert_eq!(l.ask(&q).await, Err("STATEMENT_LENGTH"), "{case}");
        // a field the struct does not name
        let mut x = q.clone();
        x["op"]["args"]["sellerSig"] = json!("0x");
        assert_eq!(l.ask(&x).await, Err("BAD_REQUEST"), "{case}");
    }
}

/// The token's own tax-id view is read: a release that answers another id is refused.
#[tokio::test]
async fn tax_id_is_read_from_the_token() {
    let (st, proof) = tax_vector("S0F1A1");
    let q = asking_op(&tax_op(&st, false), &st, &proof);
    let l = over(World {
        tax_psid: Some(stmt::PQZL_ID.into()),
        ..tax_world(&st, false)
    });
    assert_eq!(l.ask(&q).await, Err("PROOF_SYSTEM"));
}

/// An `msig`'s `UASig` of 16 × 16 leaves of `leaf` bytes, each the signature the fake takes, padded.
fn msig(q: &mut Value) {
    let (_, purpose, digest) = authentication(q);
    let leaf = json!(seal(word(&q["subject"]), purpose, digest));
    let inner = |i: usize| json!({"index": i, "sig": leaf});
    let member = |i: usize| json!({"index": i, "sig": "0x", "members": (0..16).map(inner).collect::<Vec<_>>()});
    let members: Vec<Value> = (0..16).map(member).collect();
    q["pqzAuth"] = json!({"keyData": "0x", "signature": "0x", "members": members});
}

#[tokio::test]
async fn tax_request_largest() {
    let (st, _) = tax_vector("S1F1A1");
    let mut q = asking_op(&tax_op(&st, true), &st, &vec![7; stmt::MAX_PROOF_PQZL]);
    msig(&mut q);
    let l = over(tax_world(&st, true));
    let limit = body_limit(Encoding::Json, SIG_MAX_LEAST);
    let text = q.to_string();
    let r = read(text.as_bytes(), Encoding::Json, SIG_MAX_LEAST).unwrap();
    l.svc.run(&r, Encoding::Json).await.unwrap();
    let padded = |n: usize| text.clone() + &" ".repeat(n - text.len());
    let size = |b: &[u8], e| read(b, e, SIG_MAX_LEAST).err().map(|e| e.error);
    assert_eq!(size(padded(limit).as_bytes(), Encoding::Json), None);
    let over_it = padded(limit + 1);
    assert_eq!(
        size(over_it.as_bytes(), Encoding::Json),
        Some("BODY_TOO_LARGE")
    );
    let mut abi = r.abi();
    let again = read(&abi, Encoding::Abi, SIG_MAX_LEAST).unwrap();
    l.svc.run(&again, Encoding::Abi).await.unwrap();
    assert_eq!(again.id, r.id);
    abi.resize(body_limit(Encoding::Abi, SIG_MAX_LEAST) + 1, 0);
    assert_eq!(size(&abi, Encoding::Abi), Some("BODY_TOO_LARGE"));
    let args: PqzPayWithTaxArgs =
        serde_json::from_value(tax_op(&st, true)["args"].clone()).unwrap();
    let n = args.abi_encode().len();
    assert!(stmt::SET != "n2304-kmax4096" || n > 64_432, "{n} B");
}

/// The mailbox half of `tax_request_auth_both_transports` is Task 11's.
#[tokio::test]
async fn tax_request_auth_on_the_direct_route() {
    let (st, proof) = tax_vector("S0F1A1");
    let single = asking_op(&tax_op(&st, false), &st, &proof);
    let mut q = single.clone();
    msig(&mut q);
    let l = over(tax_world(&st, false));
    for q in [&single, &q] {
        assert_eq!(l.ask(q).await, Ok(()));
        let abi = decoded(q).unwrap().abi();
        let r = read(&abi, Encoding::Abi, SIG_MAX_LEAST).unwrap();
        l.svc.run(&r, Encoding::Json).await.unwrap();
    }
    // one leaf of 256 that signs nothing
    let mut x = q.clone();
    x["pqzAuth"]["members"][15]["members"][15]["sig"] = json!("0x01");
    assert_eq!(l.ask(&x).await, SIG);
    let mut x = q.clone();
    x["pqzAuth"]["members"][0]["members"][0]["members"] = json!([{"index": 0, "sig": "0x"}]);
    assert_eq!(l.ask(&x).await, Err("JSON_TOO_DEEP"));
}

/// The tax spec's §6.2: one `auditorUAOf` answer, an audited and an opt-out taxed entry, with and without the opening. The record's
/// auditor is the landing's, whoever `auditorUAOf` names.
#[tokio::test]
async fn tax_disclose_auditor_by_record() {
    for (opening, kind) in [(false, 2), (true, 0)] {
        let st = disclosed(if opening {
            "DISCLOSE-SENDER"
        } else {
            "DISCLOSE-AUDITOR"
        });
        for (aud, want) in [(true, Ok(())), (false, MISMATCH)] {
            let l = over(disclosing(&st, tax_entry(opening, true, aud), AUD));
            let q = disclosure(&st, b"proof", 0, kind, 3, AUD);
            assert_eq!(l.ask(&q).await, want, "{opening} {aud}");
            l.world().auditor = B;
            assert_eq!(l.ask(&q).await, want, "{opening} {aud}: by the record");
            assert_eq!(l.ask(&by(q, B)).await, MISMATCH);
        }
    }
}

/// Role 2 of a taxed entry: each leg's owner from the record and its blobs, never as `_legOf` reads.
#[tokio::test]
async fn taxed_leg_by_its_owner() {
    for (opening, aud) in [(false, false), (false, true), (true, false), (true, true)] {
        let kind = u8::from(!opening);
        let st = disclosed(if opening {
            "DISCLOSE-SENDER"
        } else {
            "DISCLOSE-RECEIVER"
        });
        let l = over(disclosing(&st, tax_entry(opening, true, aud), C));
        for (leg, owner) in LEGS.into_iter().enumerate() {
            let q = disclosure(&st, b"proof", leg as u64, kind, 2, owner);
            assert_eq!(l.ask(&q).await, Ok(()), "{opening} {aud} leg {leg}");
            let other = LEGS[(leg + 1) % 3];
            assert_eq!(l.ask(&by(q, other)).await, MISMATCH);
        }
    }
}

/// A pool payout whose fee leg shares the group (`feeShared`): it stands in the main blob after the other two, and `other` is zero.
#[tokio::test]
async fn shared_fee_leg_by_its_owner() {
    let st = disclosed("DISCLOSE-RECEIVER");
    for aud in [false, true] {
        let (mut r, main, _) = tax_entry(false, true, aud);
        (r.pool, r.feeShared, r.other) = (true, true, Address::ZERO);
        // the tax account's leg again, to the fee payee
        let tax = main.windows(32).position(|w| w == LEGS[1].as_slice());
        let end = tax.unwrap() + 32;
        let payee = main.windows(32).position(|w| w == LEGS[0].as_slice());
        let leg = end - 32 - payee.unwrap();
        let mut fee = main[end - leg..end].to_vec();
        fee[leg - 32..].copy_from_slice(LEGS[2].as_slice());
        let main = [&main[..end], &fee, &main[end..]].concat();
        let l = over(disclosing(&st, (r, main, vec![]), C));
        for (leg, owner) in LEGS.into_iter().enumerate() {
            let q = disclosure(&st, b"proof", leg as u64, 1, 2, owner);
            assert_eq!(l.ask(&q).await, Ok(()), "{aud} leg {leg}");
            let other = LEGS[(leg + 1) % 3];
            assert_eq!(l.ask(&by(q, other)).await, MISMATCH);
        }
    }
}

#[tokio::test]
async fn taxed_leg_the_record_lacks_is_subject_mismatch() {
    let st = disclosed("DISCLOSE-RECEIVER");
    // the fee blob stays where it was: the record alone says that there is no leg 2
    let mut entry = tax_entry(false, true, true);
    entry.0.feeLeg = false;
    let l = over(disclosing(&st, entry, C));
    let ask = |leg: u64, owner: B256| disclosure(&st, b"proof", leg, 1, 2, owner);
    assert_eq!(l.ask(&ask(1, D)).await, Ok(()), "control");
    assert_eq!(l.ask(&ask(2, LEGS[2])).await, MISMATCH);
    assert_eq!(l.ask(&ask(3, LEGS[2])).await, MISMATCH);
}

/// A token of a kind without the taxed payment answers `taxedEntry` by a revert without data: its entries are the built ones.
#[tokio::test]
async fn a_token_without_the_taxed_payment_keeps_the_built_entries() {
    let st = disclosed("DISCLOSE-RECEIVER");
    let l = over(World {
        blob: blob(false, false, &[C]),
        ..world(&st, &[])
    });
    assert!(l.world().record.is_none());
    let q = disclosure(&st, b"proof", 0, 1, 2, C);
    assert_eq!(l.ask(&q).await, Ok(()));
    // an entry of another op on a taxed token
    l.world().record = Some(TaxedBlobView::default());
    assert_eq!(l.ask(&q).await, Ok(()));
}
