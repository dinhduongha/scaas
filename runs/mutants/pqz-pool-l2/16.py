# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 16's mutants (plan 2026-12-05-pqz-anonymity-l2): the auditor link (PQP-0036, PQP-0029), its packed ciphertext
(PQP-0027, PQP-0061). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`link-zero-commit-allowed` is this task's own (controller call T16-2): the former link-field rule, which let a link token
take a zero `linkCommit` with a positive `feeL`."""

WD = "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol"
ST = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
T = "test/pqz/pool/PqzPoolLink.t.sol"

PAYS = (
    "        if (link) return;\n        _fromPool(w.recipient, w.amount);\n        _fromPool(w.feeRecipient, w.fee);\n"
)
GATE = "        if (l.config.auditorLink && !l.links[k].linked) revert IPqzPool.PoolLinkPending();\n"
LINKED = "        (r.blob, r.keyVersion, r.linked) = (SSTORE2.write(bytes.concat(link.u, link.v)), kv, true);\n"
HASH = "        if (keccak256(abi.encode(link)) != o.linkHash) revert IPqzToken.BadPayload(0);\n"
TOTAL = "        PqzCore.$().totalShielded -= uint256(s.w) + s.fee + r.feeL;\n"
AUD = "        (, address ka,) = PqzCore._keyOf(ChainEnvCode.registry(), PqzCore.auditorAt(r.auditorEpoch));\n"
U_SITE = "            unpack(k.u, PqzCt.PK / 32),\n"
V_SITE = "            unpack(k.v, PqzCt.V / 32)\n"
C1 = "    /// `C1`'s words (PQP-0008, PQP-0033)"
# the decoder without its canonical check, for one field's call site (Task 14's `packed-canonical-dropped-<field>`)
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
VIEW = (
    "_poolLinkStatementBody(PqzPoolLinkOpen calldata, PqzPoolLink calldata)\n"
    "        internal\n        view\n        returns (bytes memory)\n    {\n        _poolOn();\n"
    "        _lib(address(PqzPoolStmtLib), PqzPoolStmtLib.link.selector);\n"
)
DEST = "l.config.auditorLink ? 1 : w.amount"
FIELDS = "        if (l.config.auditorLink ? zero : (!zero || feeL != 0)) revert IPqzPool.PoolFieldForMode();\n"
CORE_IMPORT = 'import {PqzCore} from "../PqzCore.sol";\n'
TREE_IMPORT = 'import {PqzPoolTree} from "./PqzPoolTree.sol";\n'


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "link-withdraw-pays-fee-early",
        (
            LAYER,
            PAYS,
            "        _fromPool(w.feeRecipient, w.fee);\n"
            "        if (link) return;\n"
            "        _fromPool(w.recipient, w.amount);\n",
        ),
        "test_linkedWithdraw_paysNothingBeforeLink",
    ),
    m("link-stepB-not-gated", (WD, GATE, ""), "test_stepB_beforeLink_refused"),
    m("link-linked-not-set", (WD, LINKED, LINKED.replace("kv, true)", "kv, false)")), "test_link_twice"),
    m("link-hash-unchecked", (LAYER, HASH, ""), "test_link_lengths_andLinkHash"),
    m(
        "link-ciphertext-event-only",  # the ciphertext not stored (an event would be all that carries it)
        (WD, LINKED, LINKED.replace("SSTORE2.write(bytes.concat(link.u, link.v))", "address(0)")),
        "test_link_storesCiphertext_andKeyVersion",
    ),
    m(
        "link-auditor-current-epoch",
        (ST, AUD, AUD.replace("PqzCore.auditorAt(r.auditorEpoch)", "PqzCore.$().auditorUA")),
        "test_link_auditorEpochFixedAtWithdraw",
    ),
    m("link-totalShielded-omits-feeL", (WD, TOTAL, TOTAL.replace(" + r.feeL", "")), "test_link_pays_public"),
    m(
        "link-canonical-dropped-u",
        [(ST, U_SITE, U_SITE.replace("unpack(", "_unchecked(")), (ST, C1, UNCHECKED + C1)],
        "test_packed_cases",
    ),
    m(
        "link-canonical-dropped-v",
        [(ST, V_SITE, V_SITE.replace("unpack(", "_unchecked(")), (ST, C1, UNCHECKED + C1)],
        "test_packed_cases",
    ),
    m(
        "link-hash-over-expanded-form",
        [
            (
                LAYER,
                HASH,
                HASH.replace(
                    "abi.encode(link)",
                    "abi.encode(PqzPoolStmtLib.unpack(link.u, PqzCt.PK / 32), PqzPoolStmtLib.unpack(link.v, PqzCt.V / 32))",
                ),
            ),
            (LAYER, CORE_IMPORT, CORE_IMPORT + 'import {PqzCt} from "../PqzCt.sol";\n'),
        ],
        "test_linkHash_overPackedFields",
    ),
    m(
        "link-blob-repacked",
        [
            (
                WD,
                LINKED,
                LINKED.replace(
                    "bytes.concat(link.u, link.v)",
                    "bytes.concat(PqzCt.packMem(PqzPoolStmtLib.unpack(link.u, PqzCt.PK / 32)), link.v)",
                ),
            ),
            (WD, TREE_IMPORT, TREE_IMPORT + 'import {PqzPoolStmtLib} from "./PqzPoolStmtLib.sol";\n'),
        ],
        "test_link_writeAsReceived_gas",
    ),
    m(
        "view-link-skips-decoder",
        (
            LAYER,
            VIEW,
            VIEW.replace("Open calldata,", "Open calldata o,")
            .replace("Link calldata)", "Link calldata link)")
            .replace(
                "_lib(address(PqzPoolStmtLib), PqzPoolStmtLib.link.selector);",
                "return bytes.concat(abi.encode(o.nullifier), link.u, link.v);",
            ),
        ),
        "test_packed_cases",
    ),
    m(
        "link-zero-recipient-amount-gated",
        (WD, DEST, "w.amount"),
        "test_linkedWithdraw_zeroRecipient_refused_fee",
    ),
    m(
        "link-zero-recipient-amount-gated-feeL",
        (WD, DEST, "w.amount"),
        "test_linkedWithdraw_zeroRecipient_refused_feeL",
    ),
    m(
        "link-auditor-history-only",
        (ST, AUD, AUD.replace("PqzCore.auditorAt(r.auditorEpoch)", "PqzCore.$().auditorUAs[r.auditorEpoch]")),
        "test_link_epochAuditor_rows",
    ),
    m(
        "link-zero-commit-allowed",
        (
            WD,
            FIELDS,
            "        if ((zero && feeL == 0) == l.config.auditorLink) revert IPqzPool.PoolFieldForMode();\n",
        ),
        "test_linkToken_zeroLinkCommit_refused",
    ),
]
