# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 18 (PQP-0092 "Importing a replacement opening", PQP-0112, P-4): the checks of poolImport that guard money or the key, each
# killed by its named test, run alone (feature vectors), with that test's own failure text. The entry's recheck is Task 16's
# rule, one function: its mutants are 16.py's.
_R18 = f"{UA}/src/facade/pqz_pool/read.rs"


def _t18(name, target="pqz_pool_import"):
    return ua_test(f"--features vectors --test {target} -- --exact {name}")


TASKS["18"] = [
    (
        "import-skips-leaf-check",
        [(_R18, "        Ok(if leaf == *word {\n", "        Ok(if true {\n")],
        _t18("sealed::wrong_amount_refused"),
        "another amount",
    ),
    (
        "import-position-from-the-record-only",
        [(_R18, "accept(n, id, r.leaf_index, r.kem_version, POOL_ENTRY_IMPORTED)", "accept(n, id, PENDING, r.kem_version, POOL_ENTRY_IMPORTED)")],
        _t18("wrong_position_refused"),
        "another leaf of the same deposit",
    ),
    (
        "import-key-before-the-pool-check",
        [(_R18, "                if (r.chain_uid, r.token) != (p.token.chain_uid, p.token.token)\n                    || !p", "                if !p")],
        _t18("import_refusal_before_key", "no_oracle"),
        "the key unused",
    ),
    (
        "import-keys-by-leaf-index",
        [(_R18, "    if deposit_no == POOL_NO_DEPOSIT {\n", "    if true {\n")],
        _t18("sealed::two_pending_replacements_completed_in_reverse_order"),
        "on an `Err` value: Argument",
    ),
]
