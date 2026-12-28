# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A3 (PFS-0001 to 0004, 0007, 0008, 0009): the readers of the credit index and of a stored blob's origin."""

UA = "clients/ua-rs"
PQZ3K = f"{UA}/src/pqz3k.rs"
PATH = f"{UA}/src/facade/pqz_path.rs"
ZSTATE = "clients/zether-prover/src/state.rs"
CK = "clients/clientkeys"
SELLER = "clients/scaas-sdk/src/confidential/zether_received.rs"
ZETHER_SDK = "vault,account,wallet,zether,zether-anon"

TASKS["A3"] = [
    (
        "the-origin-after-the-count",
        [
            (
                PATH,
                "    let (n, d) = d.split_last().ok_or(Error::Argument)?;\n    let n = usize::from(*n);\n",
                "    let n = d.last().ok_or(Error::Argument)?;\n    let n = usize::from(*n);\n",
            )
        ],
        ua("--lib", "tail_rows_are_the_contracts"),
        "tail_rows_are_the_contracts",
    ),
    (
        "the-built-layout-accepted",
        [
            (
                PATH,
                """            .map(|(d, o)| (d, Some(o)))
            .ok_or(Error::Argument)?,""",
                """            .map_or((d, None), |(d, o)| (d, Some(o))),""",
            )
        ],
        ua("--lib", "tail_rows_are_the_contracts"),
        "tail_rows_are_the_contracts",
    ),
    (
        "the-kind-ignored",
        [
            (PQZ3K, "            1 => {\n", "            0 | 1 | 3.. => {\n"),
            (PQZ3K, "            _ => None,\n        }\n    }\n}\n\n/// An", "        }\n    }\n}\n\n/// An"),
        ],
        ua("--lib", "tail_refusals"),
        "an unknown origin",
    ),
    (
        "the-kind-ignored-js",
        [(f"{CK}/src/evm.js", "if (kind === 1 && end >= 40)", "if (kind !== 2 && end >= 40)")],
        node("test/pqz-three-keys.test.js"),
        "Missing expected exception",
    ),
    (
        "a-shields-amount-with-its-length",
        [(PQZ3K, "amount: be(&slot[12..20])", "amount: be(&slot[14..22])")],
        ua("--test pqz3k", "client_rows"),
        "client_rows",
    ),
    (
        "a-shields-amount-with-its-length-js",
        [(f"{CK}/src/pqzopen.js", "amount: (e >> 96n) & M64", "amount: (e >> 80n) & M64")],
        node("test/pqz-three-keys.test.js"),
        "Expected values to be strictly deep-equal",
    ),
    (
        "the-entry-hash-without-the-length",
        [
            (
                PQZ3K,
                "    s[24] &= 0x7f;\n    s\n",
                "    s[24] &= 0x7f;\n    if slot_trivial(slot) {\n        s[20..22].fill(0);\n    }\n    s\n",
            )
        ],
        ua("--test pqz3k", "client_rows"),
        "client_rows",
    ),
    (
        "a-credit-of-neither-record-is-a-transfer",
        [
            (
                ZSTATE,
                "    match (record[1] != [0; 32], n[31] != 0) {\n        (true, false) => {",
                "    match (record[1] != [0; 32], n[31] != 0) {\n        (_, false) => {",
            )
        ],
        zp("state", "received_credit_refuses_one_change"),
        "received_credit_refuses_one_change",
    ),
    (
        "a-spend-beside-a-record",
        [
            (
                ZSTATE,
                "        (true, false) => {\n            let taxes",
                "        (true, _) => {\n            let taxes",
            )
        ],
        zp("state", "received_credit_refuses_one_change"),
        "received_credit_refuses_one_change",
    ),
    (
        "an-auditors-entry-without-its-record",
        [(ZSTATE, "    let tax = if to_pool {", "    let tax = if to_pool || words == [[0; 32]; 3] {")],
        zp("state", "auditor_read_needs_the_origin_of_a_transfer"),
        "no record",
    ),
    (
        "a-payout-hides-the-credits-after-it",
        [(SELLER, "                (false, true) => spend_at(pool, at, token, &named, &nullifier.1).await?,\n", "")],
        sdk(ZETHER_SDK, "zether_received_from_the_pool_beside_a_lying_node"),
        "zether_received_from_the_pool_beside_a_lying_node",
    ),
]
