# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# A resend before the wallet's first scan (ZAP-0077): no checkpoint is no damage.
TASKS["resend"] = [
    (
        "resend-without-a-checkpoint-as-damage",
        [
            (
                "clients/scaas-sdk/src/confidential/pool_notes.rs",
                "            Some(c) => kept_pages(&items, &items.names()?, [c.next, c.spend, c.deposit]).await?,\n"
                "            None => None,\n",
                "            Some(c) => kept_pages(&items, &items.names()?, [c.next, c.spend, c.deposit]).await?,\n"
                "            None => return Err(SdkError::VaultFormat),\n",
            )
        ],
        sdk_test("--lib confidential::pool_notes::tests::resend_before_any_scan_is_refused_by_name", POOL),
        "VaultFormat",
    ),
]
