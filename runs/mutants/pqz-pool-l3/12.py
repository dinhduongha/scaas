# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (PQP-0112 "the salt", PQP-0064; controller call 13): each mutant killed by its named test of
# tests/pqz_pool_payout.rs, run alone, with that test's own failure text. `salt-from-caller-in-release` runs in the default
# cell (without feature vectors): the rule is that build's.
_P = f"{UA}/src/facade/pqz_pool/prove.rs"
_DER = f"{UA}/src/facade/pqz_pool/derive.rs"
# the one sealer, moved out of prove.rs by the opening debits
_SEAL = f"{UA}/src/facade/pqz_sealer.rs"


def _t12(name):
    return ua_test(f"--features vectors --test pqz_pool_payout -- --exact v::{name}")




def _t12lib(name, features="--features vectors ", module="pqz_pool::prove"):
    return ua_test(f"{features}--lib -- --exact facade::{module}::tests::{name}")


_READ = ua_test("--test pqz_pool_payout -- --exact half_given_readers_refused")
_RNG = _t12("salt_refused_when_randomness_fails_or_is_zero")
_PROVE = _t12("prove_refused_when_randomness_fails_or_is_zero")

TASKS["12"] = [
    # Step 5's four
    (
        "salt-from-caller-in-release",
        [(_P, 'const CALLER_SALT: bool = cfg!(feature = "vectors");', "const CALLER_SALT: bool = true;")],
        ua_test("--test pqz_pool_payout -- --exact caller_salt_refused_outside_vectors"),
        "a caller's salt",
    ),
    (
        "seed-out-omits-auditor-key",
        [(_DER, "            pk_a_hash: crate::keccak256(pk_a),\n", "            pk_a_hash: crate::keccak256(&pk_a[..0]),\n")],
        _t12("auditor_only_rotation_new_seed_new_randomness"),
        "the rotation to (4, 5) takes a new seed",
    ),
    (
        "payout-sealed-unguarded",
        [
            (
                _P,
                "            let open = |role| seal_leg(&seed_out, role, &c, &[0; PK_BYTES], &[0; 128]);\n",
                "            let open = |role| {\n"
                "                let p = if role == Role::Auditor { c.auditor.unwrap() } else { c.to };\n"
                "                pqz_ffi::opening::seal(role, &c, &p, &leg).ok_or(Error::InternalFault)\n"
                "            };\n",
            )
        ],
        _t12("first_build_sealed_through_seal_leg"),
        "another amount under a sealed seed",
    ),
    (
        "seed-out-one-label",
        # re-anchored by key-refresh Task 2 (payout_seeds takes the op), then by Task 14 (the op holds its salt and amount)
        [(_P, "            matches!(op, PayoutOp::Ragequit { .. }),\n", "            false,\n")],
        _t12("withdraw_and_ragequit_labels_differ"),
        "one label for both",
    ),
    # controller call 13
    (
        "prove-ignores-randomness-failure",
        [(_P, "    let rnd = draw::<32>()?;\n", "    let rnd = draw::<32>().unwrap_or_default();\n")],
        _PROVE,
        "Fails: no proof",
    ),
    # the further checks
    (
        "prove-l0-randomness-error-argument",
        [(_P, '        ProveError::Pqzh("OS randomness") => Error::Rng,\n', '        ProveError::Pqzh("OS randomness") => Error::Argument,\n')],
        _PROVE,
        "L0's OS randomness",
    ),
    (
        "draw-ignores-failure",
        [(_P, "    source(&mut b[..]).map_err(|()| Error::Rng)?;\n", "    let _ = source(&mut b[..]);\n")],
        _RNG,
        "Fails Withdraw: no salt",
    ),
    (
        "draw-accepts-all-zero",
        [(_P, "    if b.iter().fold(0, |a, x| a | x) == 0 {\n", "    if false {\n")],
        _RNG,
        "LeavesZero Withdraw: no salt",
    ),
    (
        "salt-fixed",
        [(_P, "        None => Ok(*draw()?),\n", "        None => draw::<16>().map(|_| [9; 16]),\n")],
        _t12("two_builds_two_salts"),
        "a rebuild draws a fresh salt",
    ),
    (
        "step-b-draws-a-salt",
        [(_P, "            PayoutOp::StepB(r) => (r.salt(), r.amount()),\n", "            PayoutOp::StepB(r) => (fresh_salt(None).unwrap_or([1; 16]), r.amount()),\n")],
        _t12("two_builds_two_salts"),
        "a step B's salt is its record's",
    ),
    (
        "step-b-zero-salt-taken",
        [(f"{UA}/src/facade/pqz_pool/withdraw.rs", "        if salt == [0; 16] {\n", "        if salt == [0; 16] && amount == u64::MAX {\n")],
        _t12("step_b_without_a_record_salt_refused"),
        "a zero record salt",
    ),
    (
        "seed-out-omits-auditor-version",
        [(_DER, "            pk_a_hash: crate::keccak256(pk_a),\n            kv_a,\n", "            pk_a_hash: crate::keccak256(pk_a),\n            kv_a: kv_a * 0,\n")],
        _t12("auditor_only_rotation_new_seed_new_randomness"),
        "the rotation to (4, 5) takes a new seed",
    ),
    (
        "seed-out-no-auditor-zero-hash",
        [(_DER, "            pk_a_hash: crate::keccak256(pk_a),\n", "            pk_a_hash: auditor.map_or([0; 32], |a| crate::keccak256(a.0)),\n")],
        _t12("no_auditor_copy_uses_empty_key_and_version_0"),
        "empty key, 0",
    ),
    (
        "seed-out-omits-recipient-version",
        [(_DER, "            kv_r: to.1,\n", "            kv_r: to.1 * 0,\n")],
        _t12("recovery_rebuilds_the_same_leg_seed"),
        "another recipient version",
    ),
    (
        "payout-half-auditor-dropped",
        [(_P, "            _ => return Err(Error::Argument),\n        };\n        if auditor\n", "            _ => None,\n        };\n        if auditor\n")],
        _READ,
        "no auditor",
    ),
    (
        "payout-openings-for-one-reader",
        [(_P, "            .is_some_and(|a| a.open_kem.is_some() != to.open_kem.is_some())\n", "            .is_some_and(|_| false)\n")],
        _READ,
        "openings without openKem",
    ),
    (
        "payout-stray-auditor-opening",
        [(_P, "            (None, None, None) if open_kem.is_none() => None,\n", "            (None, None, None) => None,\n")],
        _READ,
        "an auditor's opening key and no auditor",
    ),
    (
        "payout-kem-refusal-one-code",
        [(_P, "            kem_pk_check(k)?;\n", "            kem_pk_check(k).map_err(|_| Error::Argument)?;\n")],
        _t12("payout_refuses_equal_and_malformed_keys"),
        "of scheme 2",
    ),
    # review round 1: I-1 (the order), I-2 (three states, three errors), M-1, M-2
    # survived at f7b191869 with the retry as its test (since key-refresh Task 2 the retry under the right key is another
    # seed, and seal_leg records an entry only after a successful seal); back with Task 14's encryption counter, which sees
    # the encryption spent before the seal refuses the malformed key
    (
        "payout-keys-refused-by-the-seal",
        [
            (_P, "            kem_pk_check(k)?;\n", "            let _ = k;\n"),
            (_SEAL, "        SealError::NodeFault | SealError::Refused => Error::InternalFault,\n", "        SealError::NodeFault => Error::InternalFault,\n        SealError::Refused => Error::KemCheck,\n"),
        ],
        _t12("a_refused_opening_key_blocks_no_retry"),
        "no encryption spent on a malformed opening key",
    ),
    (
        "sealer-full-as-reuse",
        [(_SEAL, "        SealError::Full => Error::PqzSealerUnusable,\n", "        SealError::Full => Error::PqzSeedReused,\n")],
        _t12lib("sealer_refusals_are_told_apart", module="pqz_sealer"),
        "Full",
    ),
    (
        "sealer-reuse-as-argument",
        [(_SEAL, "        SealError::SeedReused => Error::PqzSeedReused,\n", "        SealError::SeedReused => Error::Argument,\n")],
        _t12lib("sealer_refusals_are_told_apart", module="pqz_sealer"),
        "SeedReused",
    ),
    (
        "sealer-fault-as-kemcheck",
        [(_SEAL, "        SealError::NodeFault | SealError::Refused => Error::InternalFault,\n", "        SealError::NodeFault => Error::InternalFault,\n        SealError::Refused => Error::KemCheck,\n")],
        _t12lib("sealer_refusals_are_told_apart", module="pqz_sealer"),
        "Refused",
    ),
    (
        "sealer-poison-ignored",
        [(_SEAL, "    m.lock().map_err(|_| Error::PqzSealerUnusable)\n", "    Ok(m.lock().unwrap_or_else(|e| e.into_inner()))\n")],
        _t12lib("a_poisoned_sealer_is_unusable", module="pqz_sealer"),
        "right: Some(PqzSealerUnusable)",
    ),
    (
        "fresh-salt-takes-a-given-one",
        [(_P, "        Some(s) if CALLER_SALT => Ok(s),\n", "        Some(s) if CALLER_SALT || s != [0; 16] => Ok(s),\n")],
        _t12lib("a_given_salt_is_refused_outside_vectors", ""),
        "a given salt",
    ),
    (
        "prover-fault-as-argument",
        [(_P, '        ProveError::Pqzh("OS randomness") => Error::Rng,\n        _ => Error::InternalFault,\n', '        ProveError::Pqzh("OS randomness") => Error::Rng,\n        _ => Error::Argument,\n')],
        _t12lib("prover_errors_are_told_apart"),
        "proof length",
    ),
]

# key-refresh Task 2 (PQP-0064's Change of 2026-12-23): a step B's seed names the auditor's UA and both opening keys
_STEPB = _t12("step_b_seed_names_the_auditor_and_the_opening_keys")
TASKS["12"] += [
    ("stepb-auditor-ua-left-out", [(_P, "            auditor: keys.auditor.as_ref().map_or([0; 32], |a| a.ua),\n", "            auditor: [0; 32],\n")], _STEPB, "another auditor UA, equal keys: a new seed"),
    ("stepb-recipient-opening-left-out", [(_P, "            open_r_hash: open_hash(Some(&keys.to)),\n", "            open_r_hash: open_hash(None),\n")], _STEPB, "the recipient's opening key: a new seed"),
    ("stepb-auditor-opening-left-out", [(_P, "            open_a_hash: open_hash(keys.auditor.as_ref()),\n", "            open_a_hash: open_hash(None),\n")], _STEPB, "the auditor's opening key: a new seed"),
    ("stepb-opening-hashes-swapped", [(_DER, "                    step_b.as_ref().map_or(&[][..], |s| &s.open_r_hash),\n                    step_b.as_ref().map_or(&[][..], |s| &s.open_a_hash),\n", "                    step_b.as_ref().map_or(&[][..], |s| &s.open_a_hash),\n                    step_b.as_ref().map_or(&[][..], |s| &s.open_r_hash),\n")], _t12("seed_out_rows"), "SCAAS-PQZ-POOL-OUT-V1"),
    ("merged-seed-given-the-step-b-inputs", [(_P, "        let step_b = matches!(op, PayoutOp::StepB(_)).then(|| StepBKeys {\n", "        let step_b = (!matches!(op, PayoutOp::Ragequit { .. })).then(|| StepBKeys {\n")], _STEPB, "the merged form"),
]
