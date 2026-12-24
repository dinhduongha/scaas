# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 7's follow-up (controller call 298, ZAP-0053 "Role 1 binds the payee"): its one mutant, killed by
# tests/zether_pool_typed.rs custody_role1_rows_carry_the_deposit_record. The rows' other guards are killed in Tasks 11,
# 12 and 13 (plan Task 7 Step 5).
TASKS["7"] = [
    (
        "cus-role1-digest-left-as-the-deposit-digest",
        [
            (
                f"{UA}/src/facade/zether_pool/typed.rs",
                "    let td = pool_custody(PoolFamily::Zether, msig, member, 1, &record)?;",
                "    let td = pool_custody(PoolFamily::Zether, msig, member, 1, &deposit.digest()?)?;",
            )
        ],
        ua_test("--no-default-features --features wallet,zether,mlock --test zether_pool_typed"),
        "custody_role1_rows_carry_the_deposit_record",
    ),
]
