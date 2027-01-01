# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Ruling A9 (2026-12-23), since PQP-0142: a key or a relation the token does not read is refused by name before anything is signed.
_FU = f"{UA}/src/facade/pqz/step1.rs"
_FH = f"{UA}/src/facade/pqz/holder.rs"


def _un(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


_CROSS = ua_test("--features vectors --test pqz3k -- --exact handle::pool::another_keys_token_is_refused_before_a_use")

TASKS["unserved"] = [
    ("opening-unnamed", [(_FH, "            (Self::OwnKey(k), TokenKeyClass::OffchainToken { opening: false }) => {\n", "            (Self::OwnKey(k), TokenKeyClass::OffchainToken { .. }) => {\n")], _CROSS, "step 2"),
    ("opening-unnamed-at-step2", [(_FU, "        relation(class, &id)?;\n        let (chain_uid, token)", "        let (chain_uid, token)")], _un("complete_other_set_psid"), "PqzSetMismatch"),
    ("opening-cosigned", [(f"{UA}/src/facade/pqz_pool/deposit.rs", "    step1_system(&word(&auth, \"psid\")?)?;\n", "")], _un("cosign_hidden_deposit_over_the_attestation"), "another relation's"),
    ("scoped-unnamed", [(_FH, "            (Self::Registry(_), TokenKeyClass::Registry) => true,\n", "            (Self::Registry(_) | Self::OwnKey(_), TokenKeyClass::Registry) => true,\n")], _CROSS, "step 1"),
]
