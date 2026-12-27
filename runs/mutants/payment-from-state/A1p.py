# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task A1p (PFS-0007): the nullifier of a pool payout in the credit index, the deposit in a ragequit's record."""

SPEND = f"{EVM}/src/zether/pool/ZetherPoolSpendLib.sol"
PTAX = f"{EVM}/src/zether/pool/ZetherPoolTaxLib.sol"
POOL_T = f"{EVM}/test/zether/pool".removeprefix(f"{EVM}/")
RQ = f"{POOL_T}/PoolRagequit.t.sol"
TAXED = forge(f"{POOL_T}/PoolWithdrawTax.t.sol", "test_creditIndex_poolPaymentNamesItsNullifier")
NAMED = forge(RQ, "test_record_namesItsDeposit")
NF = "the credit's nullifier"
WORD_OF_RQ = "(uint256(d.depositIndex) << 168)"

TASKS["A1p"] = [
    (
        "no-word-hidden-withdraw",
        [
            (
                SPEND,
                (
                    "        ZetherLib._creditRef(\n            z, ZetherTypes.UA.wrap(w.recipient), abi.encode(credit.cW), "
                    "abi.encode(credit.dW), w.nullifier\n        );"
                ),
                "        ZetherLib._credit(z, ZetherTypes.UA.wrap(w.recipient), abi.encode(credit.cW), abi.encode(credit.dW));",
            )
        ],
        forge(f"{POOL_T}/PoolWithdrawHidden.t.sol", "test_acceptedPerAuditorMode"),
        NF,
    ),
    (
        "no-word-ragequit",
        [
            (
                SPEND,
                'ZetherLib._creditRef(z, ZetherTypes.UA.wrap(d.depositor), ZetherLib._ver().g1MulBase(amount), "", nullifier);',
                'ZetherLib._credit(z, ZetherTypes.UA.wrap(d.depositor), ZetherLib._ver().g1MulBase(amount), "");',
            )
        ],
        forge(RQ, "test_bothSources"),
        NF,
    ),
    (
        "no-word-public-amount",
        [
            (
                SPEND,
                (
                    "            ZetherLib._creditRef(\n                z, ZetherTypes.UA.wrap(w.recipient), "
                    'ZetherLib._ver().g1MulBase(w.amount), "", w.nullifier\n            );'
                ),
                '            ZetherLib._credit(z, ZetherTypes.UA.wrap(w.recipient), ZetherLib._ver().g1MulBase(w.amount), "");',
            )
        ],
        forge(f"{POOL_T}/PoolWithdraw.t.sol", "test_bothLegsAccepted"),
        NF,
    ),
    (
        "no-word-taxed-payment",
        [
            (
                PTAX,
                "ZetherLib._creditRef(ZetherLib.$(), ZetherTypes.UA.wrap(ua), abi.encode(c.c), dW, nf);",
                "ZetherLib._credit(ZetherLib.$(), ZetherTypes.UA.wrap(ua), abi.encode(c.c), dW);",
            )
        ],
        TAXED,
        "the payment's nullifier",
    ),
    (
        "the-tax-leg-at-the-payees-seq",
        [
            (
                PTAX,
                (
                    "            _creditLeg(p.payee, credit.net, dW, p.nullifier), _creditLeg(p.taxAccount, credit.tax, dW, p.nullifier)\n"
                    "        );"
                ),
                (
                    "            _creditLeg(p.payee, credit.net, dW, p.nullifier), _creditLeg(p.taxAccount, credit.tax, dW, 0)\n"
                    "        );\n"
                    "        ZetherLib.ZetherStorage storage zs = ZetherLib.$();\n"
                    "        zs.creditRefs[ZetherTypes.UA.wrap(p.taxAccount)][zs.acct[ZetherTypes.UA.wrap(p.payee)].pendingSeq] =\n"
                    "            p.nullifier;"
                ),
            )
        ],
        TAXED,
        "the payment's nullifier",
    ),
    (
        "a-ragequit-without-its-deposit",
        [(SPEND, f" | {WORD_OF_RQ}", "")],
        NAMED,
        "the deposit's place",
    ),
    (
        "the-leaf-index-for-the-deposits",
        [(SPEND, WORD_OF_RQ, "(uint256(d.leafIndex) << 168)")],
        NAMED,
        "the deposit's place",
    ),
    (
        "the-deposit-in-the-change-index",
        [(SPEND, WORD_OF_RQ, "(uint256(d.depositIndex) << 8)")],
        NAMED,
        "the deposit's place",
    ),
    (
        "zero-nullifier-ragequit",
        [(SPEND, "        if (nullifier == 0) revert IZetherPool.NullifierZero();\n", "")],
        forge(RQ, "test_nullifierZero_refused"),
        "next call did not revert as expected",
    ),
    (
        "zero-nullifier-withdraw",
        [(SPEND, "        if (nullifier == 0) revert IZetherPool.NullifierZero(); // PFS-0007\n", "")],
        forge(f"{POOL_T}/PoolWithdraw.t.sol", "test_nullifierZero_refused"),
        "!= expected error",
    ),
    (
        "zero-nullifier-taxed-payment",
        [(PTAX, "        if (p.nullifier == 0) revert IZetherPool.NullifierZero(); // PFS-0007\n", "")],
        forge(f"{POOL_T}/PoolWithdrawTax.t.sol", "test_checksInOrder"),
        "!= expected error",
    ),
]
