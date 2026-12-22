# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12 (PQP-0112 "the salt", PQP-0064; controller call 13): each mutant killed by its named test of
# tests/pqz_pool_payout.rs, run alone, with that test's own failure text. `salt-from-caller-in-release` runs in the default
# cell (without feature vectors): the rule is that build's.
_P = f"{UA}/src/facade/pqz_pool/prove.rs"
_DER = f"{UA}/src/facade/pqz_pool/derive.rs"


def _t12(name):
    return ua_test(f"--features vectors --test pqz_pool_payout -- --exact v::{name}")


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
                "                sealer\n                    .seal_leg(&seed_out, role, &c, &[0; PK_BYTES], &[0; 128])\n",
                "                let _ = &mut sealer;\n"
                "                let p = if role == Role::Auditor { c.auditor.unwrap() } else { c.to };\n"
                "                pqz_ffi::opening::seal(role, &c, &p, &leg)\n"
                "                    .ok_or(SealError::Refused)\n",
            )
        ],
        _t12("first_build_sealed_through_seal_leg"),
        "another amount under a sealed seed",
    ),
    (
        "seed-out-one-label",
        [(_P, "self.payout_seeds(t, op == PayoutOp::Ragequit, nf, salt, keys)?;", "self.payout_seeds(t, false, nf, salt, keys)?;")],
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
        [(_P, "        ) => Error::Rng,\n        _ => Error::Argument,", "        ) => Error::Argument,\n        _ => Error::Argument,")],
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
        [(_P, "            PayoutOp::StepB { record_salt } => record_salt,\n", "            PayoutOp::StepB { .. } => fresh_salt(None)?,\n")],
        _t12("two_builds_two_salts"),
        "a step B's salt is its record's",
    ),
    (
        "step-b-zero-salt-taken",
        [(_P, "            PayoutOp::StepB { record_salt } if record_salt == [0; 16] => {\n", "            PayoutOp::StepB { record_salt } if record_salt == [0; 16] && t.token == [0; 20] => {\n")],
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
        [(_P, "                        SealError::Refused => Error::KemCheck,\n", "                        SealError::Refused => Error::Argument,\n")],
        _t12("payout_refuses_equal_and_malformed_keys"),
        "of scheme 2",
    ),
]
