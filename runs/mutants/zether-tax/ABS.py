# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The auditor by sender, the Zether contract (docs/superpowers/plans/2026-12-24-auditor-by-sender.md, Task 2): the list check,
the flag, its side, the levels, an entry not in force, the direct binding; a relayed flag, the pool's shared auditor alone."""

AUD = f"{EVM}/src/zether/ZetherAuditorLib.sol"
ZLIB = f"{EVM}/src/zether/ZetherLib.sol"
ZTAX = f"{EVM}/src/zether/ZetherTaxLib.sol"
LIST = "test/zether/ZetherAuditorList.t.sol"
NOT_READ = "a list or assignment word read"

TASKS["ABS"] = [
    (
        "list-check-dropped",  # an entry disabled after signing: its key is still stored
        [(AUD, "if (!_enabled(s, auditorUA)) revert IConfidentialToken.AuditorNotListed(auditorUA);", "")],
        forge(LIST, "test_disabledBeforeTheLanding"),
        "[FAIL",
    ),
    (
        "sender-flag-read-as-0",
        [(ZLIB, "if (auditorCheck == ZetherAuditorLib.CHECK_SENDER) ZetherAuditorLib", "if (false) ZetherAuditorLib")],
        forge(LIST, "test_flag1_senderAtEachLevel"),
        "[FAIL",
    ),
    (
        "taxed-other-side-checked",
        [
            (
                ZTAX,
                "auditorCheck == ZetherAuditorLib.CHECK_SENDER ? pp",
                "auditorCheck != ZetherAuditorLib.CHECK_SENDER ? pp",
            )
        ],
        forge("test/zether/ZetherTax.t.sol", "test_auditorCheck_sides"),
        "[FAIL",
    ),
    (
        "own-level-skipped",
        [(AUD, "if (_enabled(s, a)) return (LEVEL_OWN, a);", "")],
        forge(LIST, "test_auditorOf_order"),
        "[FAIL",
    ),
    (
        "disabled-entry-in-force",
        [(AUD, "return l.enabled && block.timestamp >= l.eta;", "return block.timestamp >= l.eta;")],
        forge(LIST, "test_auditorOf_order"),
        "[FAIL",
    ),
    (
        "direct-binding-without-the-flag",
        [(ZLIB, "abi.encode(TAG_AUDITOR, auditorUA, auditorCheck)", "abi.encode(TAG_AUDITOR, auditorUA, uint8(0))")],
        forge(LIST, "test_direct_bindingWord"),
        "[FAIL",
    ),
    (
        "relayed-single-flag-0",  # K-2
        [
            (
                ZLIB,
                "mtxConfidentialTransferSingle, (t, auditorUA, auditorCheck, proof)",
                "mtxConfidentialTransferSingle, (t, auditorUA, 0, proof)",
            )
        ],
        forge(LIST, "test_relayed_flag1_single"),
        "[FAIL",
    ),
    (
        "relayed-multi-flag-0",
        [(ZLIB, "_multiOp(compact, t, auditorUA, auditorCheck, proof)", "_multiOp(compact, t, auditorUA, 0, proof)")],
        forge(LIST, "test_relayed_flag1_multi"),
        "[FAIL",
    ),
    (
        "relayed-compact-flag-0",
        [
            (
                ZLIB,
                "_multiOp(compact, t, auditorUA, auditorCheck, proof)",
                "_multiOp(compact, t, auditorUA, compact ? 0 : auditorCheck, proof)",
            )
        ],
        forge(LIST, "test_relayed_flag1_compact"),
        "[FAIL",
    ),
    (
        "flag2-first-leg-skipped",  # K-3
        [
            (
                ZLIB,
                "for (uint256 j; j < t.legs.length; ++j) {\n                    ZetherAuditorLib.requireAssigned(",
                "for (uint256 j = 1; j < t.legs.length; ++j) {\n                    ZetherAuditorLib.requireAssigned(",
            )
        ],
        forge(LIST, "test_multi_flag2_firstLeg"),
        "[FAIL",
    ),
    (
        "statement-views-off-the-list",  # X-4
        [
            (
                f"{EVM}/src/zether/ZetherStatements.sol",
                "if (!enabled || block.timestamp < eta) revert IConfidentialToken.AuditorNotListed(auditorUA);",
                "",
            )
        ],
        forge(LIST, "test_statementViews_unlisted_refused"),
        "[FAIL",
    ),
    (
        "setter-on-the-relay-list",  # F6
        [
            (
                f"{EVM}/src/zether/NormalZetherTokenCore.sol",
                "return _isZetherOp(sel) ||",
                "return _isZetherOp(sel) || sel == 0x6e12ed78 ||",
            )
        ],
        forge(LIST, "test_authority_noSetterByRelay"),
        "[FAIL",
    ),
    (
        "transfer-typehash-without-the-flag",  # ZT2-02
        [
            (
                ZLIB,
                '"UAZetherTransfer(bytes32 from,ZetherMulti args,bytes32 auditorUA,uint8 auditorCheck,',
                '"UAZetherTransfer(bytes32 from,ZetherMulti args,bytes32 auditorUA,',
            )
        ],
        forge("test/zether/pool/PoolTyped.t.sol", "test_nestedTransferIsUAZetherTransferHash"),
        "[FAIL",
    ),
    # ABS-0009 (ZT2-03): an assignment read that changes no answer, so the test's own assertion is what falls
    (
        "pool-hidden-deposit-reads-an-assignment",
        [
            (
                ZLIB,
                "pp = prepareMulti(c, acct(s.acct[from], c.p), t, mode, leg);",
                "pp = prepareMulti(c, acct(s.acct[from], c.p), t, mode, leg); if (leg.on && s.uaAuditors[ZetherTypes.UA.unwrap(from)] == bytes32(uint256(1))) revert();",
            )
        ],
        forge("test/zether/pool/PoolDepositHidden.t.sol", "test_listAndAssignments_notRead"),
        NOT_READ,
    ),
    (
        "pool-public-deposit-reads-an-assignment",
        [
            (
                f"{EVM}/src/zether/pool/ZetherPoolLib.sol",
                "if (nonce != l.poolNonce[depositor]) revert IZetherPool.PoolNonce();",
                "if (nonce != l.poolNonce[depositor]) revert IZetherPool.PoolNonce(); if (z.uaAuditors[depositor] == bytes32(uint256(1))) revert();",
            )
        ],
        forge("test/zether/pool/PoolWithdrawHidden.t.sol", "test_listAndAssignments_notRead"),
        NOT_READ,
    ),
    (
        "pool-hidden-withdraw-reads-an-assignment",
        [
            (
                f"{EVM}/src/zether/pool/ZetherPoolSpendLib.sol",
                "st.recipient = recipient;",
                "st.recipient = recipient; if (z.uaAuditors[recipient] == bytes32(uint256(1))) revert();",
            )
        ],
        forge("test/zether/pool/PoolWithdrawHidden.t.sol", "test_listAndAssignments_notRead"),
        NOT_READ,
    ),
    (
        "pool-ragequit-reads-an-assignment",
        [
            (
                f"{EVM}/src/zether/pool/ZetherPoolSpendLib.sol",
                "if (l.deposits[label].source == 0) revert IZetherPool.LabelUnknown();",
                "if (l.deposits[label].source == 0) revert IZetherPool.LabelUnknown(); if (ZetherLib.$().uaGroups[depositor] == 1) revert();",
            )
        ],
        forge("test/zether/pool/PoolRagequit.t.sol", "test_listAndAssignments_notRead"),
        NOT_READ,
    ),
    (
        "pool-taxed-payment-reads-an-assignment",
        [
            (
                f"{EVM}/src/zether/pool/ZetherPoolTaxLib.sol",
                "if (p.feePayee != 0) s.yFee = _key(p.feePayee);",
                "if (p.feePayee != 0) s.yFee = _key(p.feePayee); if (z.uaAuditors[p.payee] == bytes32(uint256(1))) revert();",
            )
        ],
        forge("test/zether/pool/PoolWithdrawTax.t.sol", "test_listAndAssignments_notRead"),
        NOT_READ,
    ),
]
