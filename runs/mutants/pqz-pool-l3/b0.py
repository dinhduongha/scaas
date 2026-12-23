# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Part B's B0, item 7 (Codex part A rows, verified in STATUS-A.md; coordinator 2026-12-23): refusals before a signature and
# the leg check's limits, each mutant killed by its named test, run alone, with that test's own failure text.
_DEP = f"{UA}/src/facade/pqz_pool/deposit.rs"
_TYP = f"{UA}/src/facade/pqz_pool/typed.rs"
_LG = f"{UA}/src/facade/pqz/leg.rs"
_S1 = f"{UA}/src/facade/pqz/step1.rs"
_PZ = f"{UA}/src/facade/pqz.rs"


def _tb(test, target="pqz_pool_deposit"):
    return ua_test(f"--features vectors --test {target} -- --exact {test}")


_LEGT = _tb("a_leg_is_checked_or_refused_or_a_fault", "facade_pqz")

TASKS["b0"] = [
    # B-2: an attested empty proof
    ("cosign-empty-proof", [(_DEP, "    some_proof(proof)?;\n    shown.terms.checked()?;\n", "    shown.terms.checked()?;\n")], _tb("cosign_hidden_deposit_over_the_attestation"), "an attested empty proof"),
    # B-3: the sink as step 1's beneficiary, at the builder and at a cosigner
    ("builder-sink-beneficiary", [(_DEP, "        shown_is(shown.terms == *t)?;\n        t.checked()?;\n", "        shown_is(shown.terms == *t)?;\n")], _tb("step1_refusal_before_key"), "the sink as the beneficiary"),
    ("cosigner-sink-beneficiary", [(_DEP, "    some_proof(proof)?;\n    shown.terms.checked()?;\n", "    some_proof(proof)?;\n")], _tb("cosign_hidden_deposit_over_the_attestation"), "the sink as the beneficiary"),
    # B-1 (and F5): the statement's own header, not only the words the shown terms replace
    ("cosign-header-unread", [(_DEP, "    shown_is(\n        pqz_auth_typed_data(&d.contract, d.chain_id, &d.chain_uid, &auth)?.digest()? == digest,\n    )?;\n", "")], _tb("cosign_hidden_deposit_over_the_attestation"), "a header word changed: fee"),
    # B-4: payout 1 of 0
    ("ragequit-public-zero", [(_TYP, "payout: PqzPoolRagequitPayout::Public { value: 0 },", "payout: PqzPoolRagequitPayout::Public { value: u64::MAX },")], _tb("sign_ragequit_public_zero_refused", "pqz_pool_typed"), "0: refused, nothing signed"),
    # A-1: the counter word whole (CTR-PQZ-0019), at the leg and at step 1
    ("leg-counter-low-bytes", [(_LG, "seed_enc(seed32, uid, l.token, from, l.send_counter, l.salt)", "seed_enc(seed32, uid, l.token, from, &u64_word(lo_u64(l.send_counter, 0, 8)?), l.salt)")], _LEGT, "op 1: sendCounter + 2^64 changed"),
    ("step1-counter-low-bytes", [(_S1, "            send_counter: w(st::H_SEND_COUNTER)?,\n", "            send_counter: &u64_word(lo_u64(w(st::H_SEND_COUNTER)?, 0, 8)?),\n")], _tb("a_cosigner_with_the_key_checks_the_amount"), "the counter + 2^64"),
    # A-2: a `v` cut at its end
    ("leg-v-length-unchecked", [(_PZ, "        want.ct_eq(v) & Choice::from(u8::from(v.len() == v0.len())),\n", "        want.ct_eq(v),\n")], _LEGT, "op 1: v cut at its end changed"),
    # A-3: step 1's receiver word is the sink
    ("step1-receiver-word-unchecked", [(_S1, "        if pk_t != pk_pool || *w(st::H_TO)? != crate::pqz_pool_sink() {\n", "        if pk_t != pk_pool {\n")], ua_test("--features vectors --test no_oracle -- --exact a_cosigners_amount_answers_no_crafted_query"), "to a UA"),
]
