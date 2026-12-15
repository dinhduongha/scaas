# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 22's mutants (PQP-0124): the relay paths and allow-lists of the pool's entries, both ways. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`relay-exclude-ua-allowed` lists `poolExclude` on kind 12's generic pipeline (`_mtxRule` and `_uaAllowed`);
`audit-row-missing` deletes kind 12's `poolExclude` row from its `selector_audit/` file; `node-pool-row-missing` deletes the
node's plain `mtxPoolLink` row (typed.rs); `node-pool-row-wrong-class` reads kind 4's `mtxPoolRagequit` as PERMISSIONLESS
in the audit file the node reads; `exclude-declared-on-plain-kind` declares `poolExclude` on kind 4's face (the generated
file in the lane, as gen_faces.py would write an entries.json row for kind 4)."""

CORE = "smartcontracts/evm/src/pqz/NormalPqzTokenCore.sol"
LAYER = "smartcontracts/evm/src/pqz/PqzLayer.sol"
REG = "smartcontracts/evm/src/regulated/NormalPqzRegulatedTokenCore.sol"
FACE = "smartcontracts/evm/src/pqz/NormalPqzToken.sol"
AUD = "smartcontracts/evm/test/vectors/selector_audit/"
GUARD = "scaas-node/src/guard.rs"
T = "test/pqz/pool/PqzPoolRelay.t.sol"
EXCL = "bytes4(0x034cfbb0)"  # poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)
RQ = '   "sig": "mtxPoolRagequit((bytes32,address,bytes32,uint64,uint32,(uint256,uint256),uint8,uint64,uint64,bytes16,bytes32,uint64),(bytes,bytes,bytes,(bytes,bytes32,bytes),(bytes,bytes32,bytes)),bytes,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]),((address,uint256,bytes32,bytes32,bytes32,uint32,uint64),(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[])))'


def m(name, edits, test):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "relay-withdraw-on-mtxselectors",
        [
            (
                CORE,
                "        s = new bytes4[](12);\n        c = new uint8[](12);\n        a = new uint8[](12);\n",
                "        s = new bytes4[](13);\n        c = new uint8[](13);\n        a = new uint8[](13);\n",
            ),
            (
                CORE,
                "        (s[11], c[11]) = (IPqzPool.mtxPoolDepositHidden.selector, FEE_CLASS_ABSOLUTE); // PQP-0020\n",
                "        (s[11], c[11]) = (IPqzPool.mtxPoolDepositHidden.selector, FEE_CLASS_ABSOLUTE); // PQP-0020\n"
                "        (s[12], c[12]) = (IPqzPool.mtxPoolWithdraw.selector, FEE_CLASS_ABSOLUTE);\n",
            ),
        ],
        "test_onlyStep1DirectOverload_onMtxSelectors",
    ),
    m(
        "relay-pool-selector-batchable",
        (LAYER, "        return !_isPqzOp(sel) && !_isPoolEntry(sel);\n", "        return !_isPqzOp(sel);\n"),
        "test_noPoolSelector_batchable",
    ),
    m(
        "relay-exclude-ua-allowed",
        [
            (
                REG,
                "returns (MtxRule memory) {\n        return super._mtxRule(sel);\n",
                f"returns (MtxRule memory) {{\n        if (sel == {EXCL}) return MtxRule(1, 0, 0);\n"
                "        return super._mtxRule(sel);\n",
            ),
            (
                REG,
                "        return super._uaAllowed(sel);\n",
                f"        return sel == {EXCL} || super._uaAllowed(sel);\n",
            ),
        ],
        "test_poolExclude_onNoList",
    ),
    m(
        "audit-row-missing",
        (
            AUD + "NormalPqzRegulatedToken.json",
            '  {\n   "sig": "poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)",\n   "class": "BIT(5)",\n'
            '   "error": "MissingRole(uint8,bytes32)"\n  },\n',
            "",
        ),
        "test_table_matchesSelectorAudit_bothWays",
    ),
    (
        "node-pool-row-missing",
        [
            (
                TYPED,
                '    ("mtxPoolLink", P, "PqzPoolLinkOpen l,PqzPoolLink link,bytes proof,PqzSignedVerdict pqzVerdict"),\n',
                "",
            )
        ],
        node("guard::tests::allow_lists_equal_the_selector_audit_both_directions"),
        "allow_lists_equal_the_selector_audit_both_directions",
    ),
    (
        "node-pool-row-wrong-class",
        [
            (
                AUD + "NormalPqzToken.json",
                RQ + '",\n   "class": "SIGNED",\n',
                RQ + '",\n   "class": "PERMISSIONLESS(no poolAuth)",\n',
            )
        ],
        node("guard::tests::pool_entries_equal_pqp124_table"),
        "pool_entries_equal_pqp124_table",
    ),
    m(
        "exclude-declared-on-plain-kind",
        (
            FACE,
            "    function poolDeliveryCount() external view returns (uint64 _p0) {\n",
            "    function poolExclude(uint64, bytes32, PqzPoolDigest[] calldata, bytes32) external {\n"
            "        _forward(_MO);\n    }\n\n"
            "    function poolDeliveryCount() external view returns (uint64 _p0) {\n",
        ),
        "test_everyEntryDeclaredOnItsKinds",
    ),
]
