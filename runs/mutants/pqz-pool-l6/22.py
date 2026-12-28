# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 22: the ASP list's bytes, in the SDK's reader. A position named twice and a word that is not below `q` are refused by the tree
# call of `scaas-ua` the reader makes, so their mutants take from the reader what that call would refuse.
_F = "clients/scaas-sdk/src/confidential/pqz_pool/asp.rs"
_T = sdk_test(
    "--lib pqz_pool::rows_tests::rows_asp_file",
    "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks",
)
_SORT = "    records.sort_unstable();\n"

TASKS["22"] = [
    (
        "asp-list-duplicate-position-accepted",
        [(_F, _SORT, _SORT + "    records.dedup_by_key(|(p, _)| *p);\n")],
        _T,
        "position/twice",
    ),
    (
        "asp-list-partial-record-accepted",
        [
            (_F, "bytes.is_empty() || !bytes.len().is_multiple_of(RECORD)", "bytes.is_empty()"),
            (_F, "        .chunks(RECORD)\n", "        .chunks_exact(RECORD)\n"),
        ],
        _T,
        "length/partial-record",
    ),
    (
        "asp-list-label-not-reduced-accepted",
        [
            (
                _F,
                _SORT,
                "    let q = 61_275_424_977_257_u64;\n"
                "    for (_, l) in &mut records {\n"
                "        for w in l.0.chunks_mut(8) {\n"
                "            let n = w.iter().fold(0, |n, b| n << 8 | u64::from(*b));\n"
                "            w.copy_from_slice(&(n % q).to_be_bytes());\n"
                "        }\n"
                "    }\n" + _SORT,
            )
        ],
        _T,
        "label/word-q",
    ),
    ("asp-list-order-required", [(_F, _SORT, "    if !records.is_sorted() {\n        return None;\n    }\n")], _T, "another-order"),
]
