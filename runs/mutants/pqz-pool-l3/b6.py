# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Part B's B6 (owner ruling 2026-12-23): a published request's address compared with the signing wallet's own seed's;
# each mutant killed by its named test, run alone, with that test's own failure text.
_ISS = f"{UA}/src/wallet/pool/issue.rs"
TASKS["b6"] = [
    ("statement-left-out", [(_ISS, "        if shown.not_own_seed != not_own_seed(own.as_deref(), &r.a_k) {\n", "        if shown.not_own_seed != not_own_seed(own.as_deref(), &r.a_k) && false {\n")], ua_test("--features vectors --test zether_pool_issue -- --exact a_published_address_not_the_signing_wallets_own"), "a statement shown when none is due"),
    ("no-seed-as-equal", [(_ISS, "        None => Some(NotOwnSeed::NoSeed),\n", "        None => None,\n")], ua_test("--lib -- --exact wallet::issue::tests::not_own_seed_tells_differs_from_no_seed"), "no seed to compare with"),
]
