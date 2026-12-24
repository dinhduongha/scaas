# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Ruling A9 (2026-12-23): what op 1 does not serve yet is refused by name before anything is signed.
_FU = f"{UA}/src/facade/pqz/step1.rs"


def _un(name):
    return ua_test(f"--features vectors --test pqz_pool_deposit -- --exact {name}")


TASKS["unserved"] = [
    ("opening-unnamed", [(_FU, "    if *id == PQZL_SPLIT_ID {\n", "    if *id == PQZL_SPLIT_ID && *id == [0; 32] {\n")], _un("step1_carries_no_opening_to"), "an opening token"),
    ("opening-unnamed-at-step2", [(_FU, "        let id = step1_system(&f.word(\"psid\")?)?;\n", "        let id = system(&f.word(\"psid\")?)?;\n")], _un("complete_other_set_psid"), "PqzOpeningUnsupported"),
    ("opening-cosigned", [(f"{UA}/src/facade/pqz_pool/deposit.rs", "    step1_system(&word(&auth, \"psid\")?)?;\n", "")], _un("cosign_hidden_deposit_over_the_attestation"), "an opening token's"),
    ("scoped-unnamed", [(_FU, "    if offchain {\n        Error::PqzScopedKeyUnsupported\n", "    if offchain && !offchain {\n        Error::PqzScopedKeyUnsupported\n")], _un("a_scoped_key_is_refused_by_name"), "step 1, OFFCHAIN: true"),
]
