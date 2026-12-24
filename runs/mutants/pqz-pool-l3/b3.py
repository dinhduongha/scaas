# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Part B's B3 (custody, both pools; Codex row 6 of the first STATUS.md): the member confirms the decoded record before it
# attests; each mutant killed by its named test, run alone, with that test's own failure text.
TASKS["b3"] = [
    ("pqz-decoded-unconfirmed", [(f"{UA}/src/facade/pqz_pool/custody.rs", "        if fields != *confirmed {\n", "        if fields != *confirmed && confirmed.is_null() {\n")], ua_test("--features vectors --test pqz_pool_custody -- --exact attest_refused_on_a_changed_decoded_field"), "A/public/X: /"),
    ("zether-decoded-unconfirmed", [(f"{UA}/src/wallet/pool/custody.rs", "        if shown != *confirmed {\n", "        if shown != *confirmed && confirmed.is_null() {\n")], ua_test("--features vectors --test zether_pool_custody -- --exact attesting_rows"), "\"role1/own\": /"),
]
