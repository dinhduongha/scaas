# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 10's mutants (plan 2026-12-05-pqz-anonymity-l2): the hidden deposit's step 1 (PQP-0020), the sink's reserved
id (PQP-0005), the twin's signed struct, the op-1 mock of the forge positives (coordinator 2026-12-14:
`step1-op1-mock-wildcard`) and the `ua-rs` row of `UAPqzPoolDepositHidden`. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

CORE = "smartcontracts/evm/src/pqz/PqzCore.sol"
DEP = "smartcontracts/evm/src/pqz/pool/PqzPoolDepositLib.sol"
STMT = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
BASE = "smartcontracts/evm/test/pqz/pool/PqzPoolStep1Base.sol"
T = "test/pqz/pool/PqzPoolDepositHidden.t.sol"
R = "test/pqz/pool/PqzPoolReserved.t.sol"
UARS_PQZ = "clients/ua-rs/src/wallet/entries/pqz.rs"
UARS_ROUTER = "clients/ua-rs/src/wallet/entries/router.rs"
UARS_MOD = "clients/ua-rs/src/wallet/entries/mod.rs"

UARS_ROW = (
    '    ("UAPqzPoolDepositHidden", "mtxPoolDepositHidden", P, "bytes32 from,PqzTransferArgs args,PqzPoolDigest '
    'commitment,PqzPoolDelivery delivery,bytes proof,bytes accHint,E", "E args commitment delivery proof '
    'pqzAuth:UASig accHint @ verdict"),\n'
)
OP1_TYPE = (
    "UAPqzTransferSingle(bytes32 from,PqzTransferArgs args,bytes proof,bytes accHint,uint256 batch,uint256 nonce,"
    "uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzOpening(bytes mlkemCt,"
    "bytes32 x25519Eph,bytes sealedSeed)PqzTransferArgs(uint64 p,uint256 validUntilBlock,uint256 shieldIn,"
    "bytes32 fromUA,uint64 keyVersion,bytes32 toUA,bytes32 beneficiaryUA,bytes16 salt,bytes32 ownTag,bytes u,"
    "bytes vTo,bytes vFrom,bytes vAuditor,bytes uFrom,bytes sealedMemo,PqzOpening openingTo,PqzOpening openingAuditor)"
)


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


def u(name, edits, test):
    """A `ua-rs` mutant: the one test of tests/entries.rs, through scripts/capped."""
    cmd = f'cd clients/ua-rs && "$CAPPED" cargo test -j 2 --test entries -- {test} --exact'
    return (name, edits, cmd, test)


MUTANTS = [
    m(
        "step1-memohash-unfolded",
        (DEP, "        o.memoHash = PqzPoolStmtLib.foldMemoHash(o.memoHash, commitment, delivery);\n", ""),
        "test_foldedMemoHash_rows",
    ),
    m(
        "step1-fold-skips-delivery",
        (STMT, "commitment, keccak256(abi.encode(delivery))));", "commitment, bytes32(0)));"),
        "test_foldedMemoHash_rows",
    ),
    m(
        "step1-sink-not-required",
        (DEP, "        if (t.toUA != POOL_SINK) revert IPqzPool.PoolSinkRequired();\n", ""),
        "test_toNotSink_reverts",
    ),
    m(
        "step1-writes-pending-slot",
        (
            DEP,
            "        _record(o, ref, ptr, commitment);\n",
            "        _record(o, ref, ptr, commitment);\n        PqzCore._credit(o.to, 0, ptr, uf, vf, ref);\n",
        ),
        "test_lands_recordsAndEvent",
    ),
    m(
        "step1-no-reserve",
        (DEP, "        l.notes.reservedLeaves += 1;\n", ""),
        "test_treeFull",
    ),
    m(
        "op1-accepts-sink-receiver",
        (
            CORE,
            "        if (o.to == POOL_SINK) revert IPqzPool.PoolSinkReserved(); // PQP-0005: only step 1 pays the sink\n",
            "",
        ),
        "test_op1_toSink_refused",
        R,
    ),
    m(
        "op7-accepts-sink-leg",
        (CORE, "            if (ua == POOL_SINK) revert IPqzPool.PoolSinkReserved(); // PQP-0005\n", ""),
        "test_op7_legToSink_refused",
        R,
    ),
    m(
        "step1-empty-opening-everywhere",
        (
            CORE,
            "        return t.toUA == POOL_SINK;\n",
            "        return t.toUA == POOL_SINK || t.openingTo.mlkemCt.length == 0;\n",
        ),
        "test_openingToken_emptyOpeningTo_refusedOutsidePool",
    ),
    m(
        "twin-accepts-transfer-single-auth",
        [
            (LAYER, "_namedCallUA(PqzPoolTyped.DEPOSIT_HIDDEN_TYPEHASH,", f'_namedCallUA(keccak256("{OP1_TYPE}"),'),
            (
                LAYER,
                "            PqzPoolTyped.hashDigest(commitment),\n            PqzPoolTyped.hashDelivery(delivery),\n",
                "",
            ),
        ],
        "test_twin_authOverUAPqzTransferSingle_refused",
    ),
    m(
        "step1-delivery-unchecked",
        (DEP, "        requireDelivery(delivery);\n", ""),
        "test_deliveryMalformed_table",
    ),
    m(
        "step1-op1-mock-wildcard",
        (
            BASE,
            "vm.mockCall(PQZ, abi.encodePacked(uint8(1), uint32(st.length), st, proof), abi.encode(uint256(1)));",
            "vm.mockCall(PQZ, abi.encodePacked(uint8(1)), abi.encode(uint256(1)));",
        ),
        "test_op1Mock_otherProofByte_rejected",
    ),
    u(
        "uars-step1-row-no-node",
        [
            (UARS_PQZ, UARS_ROW, ""),
            (
                UARS_ROUTER,
                "pub(super) const NO_NODE_ROW: &[Def] = &[\n",
                "pub(super) const NO_NODE_ROW: &[Def] = &[\n" + UARS_ROW.replace(", P, ", ', &["pqz"], '),
            ),
        ],
        "entries_pqz",
    ),
    u(
        "uars-step1-canon-keeps-relayer",
        [
            (
                UARS_MOD,
                "    let mut vals = take(&r.fields, &msg)?;\n    canon(&r.fields, &mut vals)?;\n",
                '    let mut vals = take(&r.fields, &msg)?;\n    if r.name != "UAPqzPoolDepositHidden" {\n'
                "        canon(&r.fields, &mut vals)?;\n    }\n",
            )
        ],
        "entries_pqz",
    ),
]
