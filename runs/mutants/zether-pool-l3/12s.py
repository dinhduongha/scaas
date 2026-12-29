# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 12's published record, its `seq` (ZAP-0053 "One seed for both", ZAP-0054's order; the gap the PQZ pool's L3
# round reported, verified by the Zether pool's L4 round): the wallet signs a record only at the token's current
# `paymentRequestCount` the caller read. Killed by tests/zether_pool_issue.rs.
TASKS["12s"] = [
    (
        "sign-seq-unchecked",
        [
            (
                f"{UA}/src/wallet/pool/issue.rs",
                "        if r.seq != count {\n            return Err(Error::Argument);\n        }\n        self.sign(",
                "        let _ = count;\n        self.sign(",
            )
        ],
        ua_test("--features zether --test zether_pool_issue published_record_signed_only_at_the_current_count"),
        "seq 3 at count 2",
    ),
]
