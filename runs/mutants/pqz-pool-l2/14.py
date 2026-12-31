# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 14's mutants (plan 2026-12-05-pqz-anonymity-l2): the merged hidden withdraw (PQP-0027), the hidden payout credit
(op 1's layout, PQP-0035's auditor copy), the packed wire form's decoder (PQP-0027, PQP-0061) and the node's plain row
(PQP-0124). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

WD = "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol"
ST = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
T = "test/pqz/pool/PqzPoolWithdrawHidden.t.sol"

FORM = "        if (l.withdrawForm != 1) revert IPqzPool.PoolWithdrawForm(l.withdrawForm);\n"
KV = "        if (v != kv) revert IPqzToken.StaleKeyVersion(to, kv, v);\n"
PARTY = "            if (to == aud) revert IPqzToken.AuditorAsParty(to);\n"  # `aud`: Task 15's parameter
OPENINGS = "        if (openingsHash != (open ? "
# the ragequit reads the same letter (Task 17): the anchor takes the two lines the merged form alone has after it
AUD_ST = (
    "        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;\n"
    "        address reg = ChainEnvCode.registry();\n        b = "
)
REF = 'ref = keccak256(abi.encode("SCAAS-PQZ-POOL-ENTRY-V1", ChainEnvCode.chainUid(), address(this), nf));'
# Task 15 put the same record line into spendStepB: the anchor takes spendHidden's credit call before it
RECORD = (
    "w.salt, out, w.nullifier, c.auditorEpoch);\n"
    "        (s.outBlob, s.auditorEpoch) = (c.entryPtr[ref].blob, c.entryAuditorMeta[ref].epoch);"
)
FROM_POOL = "        _fromPool(w.feeRecipient, w.fee);\n    }\n\n    /// @notice PQP-0061: the merged hidden"
DELIVERY = "        PqzPoolDepositLib.requireDelivery(w.delivery);\n"
VERIFY = (
    "        _keepSpendProof(\n            w.nullifier,\n"
    "            _poolVerify(PqzPoolStmtLib.OP_WITHDRAW_HIDDEN, PqzPoolStmtLib.withdrawHidden(w, out), proof, pqzVerdict)\n        );\n"
)
LENGTH = "        if (f.length != k * PqzCt.GROUP) revert IPqzToken.BadPayload(f.length);\n"
EXPAND = "        PqzCt.expandAt(p, k);\n"
LOOP = "for { let e := add(p, shl(5, k)) } lt(p, e)"
C1 = "    /// `C1`'s words (PQP-0008, PQP-0033)"
# the decoder without its canonical check, for one field's call site
UNCHECKED = (
    "    function _unchecked(bytes calldata f, uint256 k) internal pure returns (bytes memory c) {\n"
    "        if (f.length != k * PqzCt.GROUP) revert IPqzToken.BadPayload(f.length);\n"
    "        c = new bytes(32 * k);\n"
    "        uint256 p;\n"
    '        assembly ("memory-safe") {\n'
    "            p := add(c, 32)\n"
    "            calldatacopy(p, f.offset, f.length)\n"
    "        }\n"
    "        PqzCt.expandAt(p, k);\n"
    "    }\n\n"
)
BLOB = "bytes memory b = bytes.concat(salt, out.u, out.vRecipient, out.vAuditor, to);"
TREE_IMPORT = 'import {PqzPoolTree} from "./PqzPoolTree.sol";\n'
VIEW = (
    "_poolWithdrawHiddenStatementBody(PqzPoolWithdrawHidden calldata, PqzPoolOutput calldata)\n"
    "        internal\n        view\n        returns (bytes memory)\n    {\n        _poolOn();\n"
    "        _lib(address(PqzPoolStmtLib), PqzPoolStmtLib.withdrawHidden.selector);\n"
)


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


def unchecked(field):
    """`packed-canonical-dropped-<field>`: that field's call site reads it through the decoder without the `< q` check."""
    part = {
        "u": "unpack(out.u, PqzCt.PK / 32)",
        "vRecipient": "unpack(out.vRecipient, vk)",
        "vAuditor": "unpack(out.vAuditor, a ? vk : 0)",
    }[field]
    # the merged form's line (Task 15's stepB has the same calls after `s = bytes.concat(s, `; the ragequit the same line,
    # so the anchor runs to the next function's comment)
    old = (
        "        b = bytes.concat(b, unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0));"
        "\n    }\n\n    /// @notice PQP-0028, core §7.3: step A's"
    )
    return m(
        f"packed-canonical-dropped-{field}",
        [(ST, old, old.replace(part, part.replace("unpack(", "_unchecked("))), (ST, C1, UNCHECKED + C1)],
        "test_packed_cases",
    )


MUTANTS = [
    m("hid-form-unchecked", (WD, FORM, ""), "test_form2Token_refused"),
    m("hid-keyversion-unchecked", (WD, KV, ""), "test_credit_StaleKeyVersion"),
    m("hid-auditor-as-party-unchecked", (WD, PARTY, ""), "test_credit_AuditorAsParty"),
    m(
        "hid-openingshash-unchecked",
        (WD, OPENINGS, "        if (open && openingsHash != (open ? "),
        "test_openingsHash_mismatch",
    ),
    m(
        "hid-auditor-copy-optional-dropped",  # the copy only under FULL: OPTIONAL takes no vAuditor
        (ST, AUD_ST, AUD_ST.replace("!= ZetherTypes.AuditorMode.NONE", "== ZetherTypes.AuditorMode.FULL")),
        "test_vAuditor_presentIffAuditorMode",
    ),
    m("hid-entryref-omits-nf", (WD, REF, REF.replace(", nf));", "));")), "test_entryPtr_andEntryRef"),
    m(
        "hid-record-omits-epoch",
        (WD, RECORD, RECORD.replace("c.entryAuditorMeta[ref].epoch);", "0);")),
        "test_nullifierRecord_auditorEpoch",
    ),
    m(
        "hid-pays-amount-publicly",  # one unit of the payout paid publicly beside the credit
        (
            LAYER,
            FROM_POOL,
            FROM_POOL.replace(
                "        _fromPool(w.feeRecipient, w.fee);\n",
                "        _fromPool(w.feeRecipient, w.fee);\n        _fromPool(w.recipient, 1);\n",
            ),
        ),
        "test_onlyFeeLeavesShieldPool",
    ),
    m(
        "hid-delivery-after-proof",
        [(LAYER, DELIVERY + VERIFY, VERIFY + DELIVERY)],
        "test_malformedDelivery_noVerifierCall",
    ),
    unchecked("u"),
    unchecked("vRecipient"),
    unchecked("vAuditor"),
    m("packed-expand-wrong-width", (ST, EXPAND, ""), "test_statement_rows"),  # the fields read as 64-bit lanes
    m("packed-length-unchecked", (ST, LENGTH, ""), "test_packed_cases"),
    m(
        "packed-canonical-first-coefficient-only",  # only the first word (coefficients 0..3) checked
        (ST, LOOP, "for { let e := add(p, 32) } lt(p, e)"),
        "test_packed_cases",
    ),
    m(
        "hid-blob-repacked",  # the blob written from the expanded words, packed again
        [
            (WD, TREE_IMPORT, TREE_IMPORT + 'import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";\n'),
            (WD, BLOB, BLOB.replace("out.u,", "PqzCt.packMem(PqzPoolStmtLib.unpack(out.u, PqzCt.PK / 32)),")),
        ],
        "test_blob_writeAsReceived_gas",
    ),
    m(
        "view-hidden-skips-decoder",
        (
            LAYER,
            VIEW,
            VIEW.replace("Hidden calldata,", "Hidden calldata w,")
            .replace("Output calldata)", "Output calldata out)")
            .replace(
                "_lib(address(PqzPoolStmtLib), PqzPoolStmtLib.withdrawHidden.selector);",
                "return bytes.concat(abi.encode(w.root), out.u, out.vRecipient, out.vAuditor);",
            ),
        ),
        "test_packed_cases",
    ),
    (
        "node-withdraw-hidden-row-missing",
        [
            (
                TYPED,
                '    ("mtxPoolWithdrawHidden", P, "PqzPoolWithdrawHidden w,PqzPoolOutput out,bytes proof,PqzSignedVerdict pqzVerdict"),\n',
                "",
            )
        ],
        node("guard::tests::allow_lists_equal_the_selector_audit_both_directions"),
        "allow_lists_equal_the_selector_audit_both_directions",
    ),
]
