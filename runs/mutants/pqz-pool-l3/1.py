# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 1 (PQP-0090's seed derivations and the key chain): each mutant killed by its named test of
# tests/pqz_pool_seeds.rs (feature vectors), run alone, with that test's own failure text.
_DRV = f"{UA}/src/facade/pqz_pool/derive.rs"


def _t(name):
    return ua_test(f"--features vectors --test pqz_pool_seeds -- --exact v::{name}")


TASKS["1"] = [
    (
        "nk-from-poolseed",
        [(_DRV, "            Line::Nk => Branch::Fvk,", "            Line::Nk => Branch::Pool,")],
        _t("branch_of_every_row"),
        'branch_of_every_row: "nk" is not on Fvk',
    ),
    (
        "rhow-from-fvkseed",
        [(_DRV, "            Line::RhoW(_) => Branch::Pool,", "            Line::RhoW(_) => Branch::Fvk,")],
        _t("branch_of_every_row"),
        'branch_of_every_row: "rhoW" is not on Pool',
    ),
    (
        "w-keeps-q",
        [(_DRV, "            if n < 8 && w < q {", "            if n < 8 && w <= q {")],
        _t("w_rejects_words_at_q"),
        "w_rejects_words_at_q: n2304-kmax4096",
    ),
    (
        "poolseed-omits-ua",
        [
            (
                _DRV,
                "    hkdf_sha256(bip39, SEED_SALT, &[SEED_INFO, ua].concat(), 32)",
                "    let _ = ua;\n    hkdf_sha256(bip39, SEED_SALT, SEED_INFO, 32)",
            )
        ],
        _t("two_uas_share_nothing"),
        "two_uas_share_nothing: a value of UA 1 is UA 2's",
    ),
    (
        "dk-from-ivkseed-root",
        [(_DRV, "            Line::Dk { version, .. } => Branch::IvkV(*version),", "            Line::Dk { .. } => Branch::Ivk,")],
        _t("one_k_two_versions_two_addresses"),
        "one_k_two_versions_two_addresses: n2304-kmax4096 k = 1",
    ),
    (
        "chain-args-swapped",
        [
            (
                _DRV,
                "    h::tcompress(set, m, h::TAG_IVK, &NO_DOM, ak, nk, &mut o).map_err(hash_err)?;",
                "    h::tcompress(set, m, h::TAG_IVK, &NO_DOM, nk, ak, &mut o).map_err(hash_err)?;",
            )
        ],
        _t("chain_matches_notes"),
        "chain_matches_notes: n2304-kmax4096 o",
    ),
]
