# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 17's mutants (plan 2026-12-05-pqz-anonymity-l2): the ragequit, both payouts, the cooperative exit (PQP-0030;
PQP-0061's decoder; the core §7.6 statement). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in
scope. UNAUDITED tooling.

`rq-poolauth-check-dropped` runs twice (controller call T17-5): once killed by the digest test, once by the cooperative
exit's lineage test, the two tests the plan names for it."""

EXIT = "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol"
ST = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
T = "test/pqz/pool/PqzPoolRagequit.t.sol"

AUTH = (
    "        if (r.payout == 2) _regReceiver(r.depositor);\n"
    "        _poolAuth(e.registry, r.depositor, digest, poolAuth);\n"
)
CHECK = "PqzPoolExitLib.check(r, out, e.domainSeparator, keccak256(proof))"
PAY = "        if (r.payout == 1) _fromPool(r.depositor, r.amount);\n"
RECORD = "        (s.kind, s.w, s.salt) = (2, r.amount, r.salt);\n"
EPOCH = "(s.outBlob, s.auditorEpoch) = (c.entryPtr[ref].blob, c.entryAuditorMeta[ref].epoch);"
LEAF = "abi.encode(l.notes.leaves[r.leafIndex], _label(l, r.depositNo, hash), r.nullifier)"
RQ_TAIL = (
    '        if (pub) return bytes.concat(b, abi.encodePacked(r.amount));\n'
    '        PqzCore.PqzStorage storage s = PqzCore.$();\n'
    '        bool a = s.auditorMode != ZetherTypes.AuditorMode.NONE;\n'
    '        address reg = ChainEnvCode.registry();\n'
    '        (address kd,) = PqzCore._keyAtOf(reg, d, r.keyVersion);\n'
    '        b = bytes.concat(b, _sinkKey(kd));\n'
    '        if (a) {\n'
    '            (, address ka,) = PqzCore._keyOf(reg, s.auditorUA);\n'
    '            b = bytes.concat(b, _sinkKey(ka));\n'
    '        }\n'
    '        uint256 vk = PqzCt.V / 32;\n'
    '        b = bytes.concat(b, unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0));\n'
)
OUT = "unpack(out.u, PqzCt.PK / 32), unpack(out.vRecipient, vk), unpack(out.vAuditor, a ? vk : 0)"
VIEW = (
    "        _poolOn();\n"
    "        return PqzPoolStmtLib.ragequit(r, out, _poolHash(PqzPoolStore.layout().config.hashMatrix));\n"
)


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("rq-poolauth-check-dropped", (LAYER, AUTH, "        if (r.payout == 2) _regReceiver(r.depositor);\n"),
      "test_authOverProofHash_required"),
    m("rq-poolauth-check-dropped-coop", (LAYER, AUTH, "        if (r.payout == 2) _regReceiver(r.depositor);\n"),
      "test_cooperativeExit_lineage"),
    m("rq-auth-omits-proofHash", (LAYER, CHECK, CHECK.replace("keccak256(proof)", "bytes32(0)")),
      "test_authOverProofHash_required"),
    m("rq-depositor-from-calldata-unchecked",
      (EXIT, "        if (d.depositor != r.depositor) revert IPqzPool.PoolNotDepositor();\n", ""), "test_otherDepositor"),
    m("rq-leaf-from-calldata", (ST, LEAF, LEAF.replace("l.notes.leaves[r.leafIndex]", "r.nullifier")),
      "test_statement_usesStoredLeaf"),
    m("rq-refuses-under-pause", (LAYER, "        bytes32 digest = " + CHECK, "        _poolPaused();\n        bytes32 digest = " + CHECK),
      "test_openUnderPause_bothPayouts"),
    m("rq-public-pays-recipient-field",
      (LAYER, PAY, PAY.replace("_fromPool(r.depositor,", "_fromPool(bytes32(uint256(uint160(msg.sender))),")),
      "test_public_paysDepositorsLedgerBalance"),
    m("rq-nullifier-not-recorded", (EXIT, RECORD, "        (s.w, s.salt) = (r.amount, r.salt);\n"), "test_nullifierSpent"),
    m("rq-out-decoder-skipped", (ST, RQ_TAIL, RQ_TAIL.replace(OUT, "out.u, out.vRecipient, out.vAuditor")),
      "test_packed_cases"),
    m("view-ragequit-skips-decoder",
      (LAYER, VIEW, "        _poolOn();\n        return bytes.concat(abi.encode(r.nullifier), out.u, out.vRecipient, out.vAuditor);\n"),
      "test_packed_cases"),
    m("rq-record-omits-epoch", (EXIT, EPOCH, EPOCH.replace("c.entryAuditorMeta[ref].epoch", "0")),
      "test_hidden_record_auditorEpoch"),
]
