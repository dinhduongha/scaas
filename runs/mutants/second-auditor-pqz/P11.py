# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""Task P11: the pool's payouts with a second auditor. P11c: the checks before the proof; P11s: `ctx`, the statements, the ids and the
proof; P11e: what the landings write; P11h: the token's hooks and payments."""

_L11 = f"{_PQZ}/pool/PqzPoolSecondAuditorLib.sol"
_Y11 = f"{_PQZ}/pool/PqzPoolLayer.sol"
_T11 = "test/pqz/pool/PqzPoolSecondAuditor.t.sol"


def _l11(old, new):
    return [(_L11, old, new)]


def _y11(old, new):
    return [(_Y11, old, new)]


def _m11(name, change, test, says=None):
    """A mutant killed by `test`, whose failure names `says` (the test itself by default)."""
    return (name, change, forge(_T11, test), says or test)


# one step's own part of a text both steps have
_NAMES11 = "        PqzSecondAuditorLib.notParty(secondAuditorUA, to);\n"
_READERS11 = "        PqzSecondAuditorLib.notParty(p.secondAuditorUA, p.to);\n"

TASKS["P11c"] = [
    _m11(
        "step-a-c-not-required",
        _l11("        if (secondAuditorUA == 0) revert IPqzSecondAuditor.SecondAuditorRequired();\n", ""),
        "test_c_stepA",
    ),
    _m11(
        "step-a-c-without-a-key",
        _l11(
            "        if (!PqzCore._usable(proven, key)) revert IPqzSecondAuditor.SecondAuditorKeyMissing(secondAuditorUA);\n",
            "        (proven, key);\n",
        ),
        "test_c_stepA",
    ),
    _m11("step-a-c-is-the-payee", _l11(_NAMES11, ""), "test_c_stepA"),
    _m11(
        "step-a-c-is-the-auditor",
        _l11("        if (p.aud) PqzSecondAuditorLib.notParty(secondAuditorUA, p.auditorUA);\n", ""),
        "test_c_stepA",
    ),
    _m11(
        "step-a-payee-is-the-auditor",
        _l11("        if (to == p.auditorUA) revert IPqzToken.AuditorAsParty(to);\n", ""),
        "test_c_stepA",
    ),
    _m11("c-is-the-payee", _l11(_READERS11, ""), "test_c_merged"),
    _m11(
        "c-is-the-auditor",
        _l11("        if (p.aud) PqzSecondAuditorLib.notParty(p.secondAuditorUA, p.auditorUA);\n", ""),
        "test_c_merged",
    ),
    _m11(
        "payees-version-not-compared",
        _l11("        if (v != p.kv) revert IPqzToken.StaleKeyVersion(p.to, p.kv, v);\n", "        v;\n"),
        "test_between_keysMoved",
    ),
    _m11(
        "payees-and-auditors-key-bytes",
        _l11("            if (kr.codehash == ka.codehash) revert IPqzToken.KeyReused(p.auditorUA);\n", ""),
        "test_c_stepB",
    ),
    _m11(
        "cs-and-auditors-key-bytes",
        _l11("            if (kc.codehash == ka.codehash) revert IPqzToken.KeyReused(p.secondAuditorUA);\n", ""),
        "test_c_stepB",
    ),
    _m11(
        "cs-and-payees-key-bytes",
        _l11("        if (kc.codehash == kr.codehash) revert IPqzToken.KeyReused(p.secondAuditorUA);\n", ""),
        "test_c_stepB",
    ),
    _m11(
        "zero-u",
        _l11("        if (PqzCt.isZero(out.u)) revert IPqzToken.ZeroU();\n", ""),
        "test_fields_refused",
    ),
    _m11(
        "openings-hash-over-two",
        _l11(
            "keccak256(abi.encode(out.openingTo, out.openingAuditor, openingSecondAuditor))",
            "keccak256(abi.encode(out.openingTo, out.openingAuditor))",
        ),
        "test_openings",
        "PoolFieldForMode",
    ),
    _m11(
        "cs-opening-not-asked-for",
        _l11("        PqzCore._opening(openingSecondAuditor, open);\n", ""),
        "test_fields_refused",
    ),
    _m11(
        "openings-hash-not-compared",
        _l11("        if (openingsHash != h) revert IPqzPool.PoolFieldForMode();\n", "        (openingsHash, h);\n"),
        "test_openings",
    ),
    _m11(
        "step-b-takes-a-built-step-a",
        _l11(
            "        if (l.spends[k].kind != KIND_STEP_A) revert IPqzPool.PoolStepAUnknown();\n",
            "        if (l.spends[k].kind != 3 && l.spends[k].kind != KIND_STEP_A) revert IPqzPool.PoolStepAUnknown();\n",
        ),
        "test_kindsApart",
    ),
    _m11(
        "step-b-twice",
        _l11("        if (r.a.consumed) revert IPqzPool.PoolStepAConsumed();\n", ""),
        "test_kindsApart",
    ),
    _m11(
        "step-b-before-the-link",
        _l11("        if (l.config.auditorLink && !l.links[k].linked) revert IPqzPool.PoolLinkPending();\n", ""),
        "test_link",
    ),
    _m11(
        "any-relayer",
        _l11("        if (relayer != address(0) && msg.sender != relayer) revert IPqzPool.PoolNotRelayer();\n", ""),
        "test_commonChecks",
    ),
]

TASKS["P11s"] = [
    _m11(
        "c-not-in-step-as-ctx",
        _l11("ctxOfWithdrawStepA(w, a.secondAuditorUA, a.payId)", "ctxOfWithdrawStepA(w, bytes32(0), a.payId)"),
        "test_addedWords_boundByTheProof",
    ),
    _m11(
        "reference-not-in-step-as-ctx",
        _l11("ctxOfWithdrawStepA(w, a.secondAuditorUA, a.payId)", "ctxOfWithdrawStepA(w, a.secondAuditorUA, bytes32(0))"),
        "test_addedWords_boundByTheProof",
    ),
    _m11(
        "step-a-keeps-the-twins-ctx",
        _l11("            mstore(add(s, 192), ctx)\n", "            pop(ctx)\n"),
        "test_proofOfTheTwin_refused",
    ),
    _m11(
        "cs-version-not-in-step-bs-ctx",
        _l11("ctxOfWithdrawStepB(b, a.secondAuditorKeyVersion)", "ctxOfWithdrawStepB(b, 7)"),
        "test_steps_precompile",
        "step B's statement",
    ),
    _m11(
        "merged-ctx-without-c",
        _l11(
            "ctxOfWithdrawHidden(w, a.secondAuditorUA, a.secondAuditorKeyVersion, a.payId)",
            "ctxOfWithdrawHidden(w, bytes32(0), a.secondAuditorKeyVersion, a.payId)",
        ),
        "test_addedWords_boundByTheProof",
    ),
    _m11(
        "cs-key-not-in-the-statement",
        _l11(
            "        (k,) = PqzCore._keyAtOf(reg, p.secondAuditorUA, p.secondAuditorKeyVersion);\n",
            "        (k,) = PqzCore._keyAtOf(reg, p.to, p.kv);\n",
        ),
        "test_steps_precompile",
        "step B's statement",
    ),
    _m11(
        "auditor-of-today-at-step-b",
        _l11("        _auditor(p, r.a.auditorEpoch);\n", "        _auditor(p, PqzCore.$().auditorEpoch);\n"),
        "test_between_auditorReplaced",
    ),
    _m11(
        "verdict-of-the-built-id-at-step-b",
        _l11("bytes32 ph = _verify(x, psid(),", "bytes32 ph = _verify(x, PqzPoolStore.layout().psid,"),
        "test_verdict_idOfTheForm",
    ),
    _m11(
        "verdict-of-the-new-id-at-step-a",
        _y11(
            "        bytes32 ph = _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, st, proof, pqzVerdict);\n        PqzPoolSecondAuditorLib.",
            "        bytes32 id = PqzPoolStore.layout().psid;\n        PqzPoolStore.layout().psid = PqzPoolSecondAuditorLib.psid();\n        bytes32 ph = _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, st, proof, pqzVerdict);\n        PqzPoolStore.layout().psid = id;\n        PqzPoolSecondAuditorLib.",
        ),
        "test_verdict_idOfTheForm",
    ),
    _m11(
        "step-as-proof-not-checked",
        _y11(
            "        bytes32 ph = _poolVerify(PqzPoolStmtLib.OP_WITHDRAW, st, proof, pqzVerdict);\n        PqzPoolSecondAuditorLib.",
            "        bytes32 ph = keccak256(proof);\n        (st, pqzVerdict);\n        PqzPoolSecondAuditorLib.",
        ),
        "test_stepA_wrongProof_refused",
    ),
    _m11(
        "step-as-proof-over-the-twins-ctx",
        _y11(
            "bytes memory st = PqzPoolSecondAuditorLib.poolStepASecondAuditorStatement(w, a);",
            "bytes memory st = PqzPoolStmtLib.stepA(w);",
        ),
        "test_stepA_wrongProof_refused",
    ),
    _m11(
        "step-as-hash-not-the-checked-proofs",
        _y11("PqzPoolSecondAuditorLib.spendStepA(w, a, ph, ", "PqzPoolSecondAuditorLib.spendStepA(w, a, keccak256(st), "),
        "test_stepA_wrongProof_refused",
    ),
    _m11(
        "step-as-proof-under-step-bs-op",
        _y11(
            "_poolVerify(PqzPoolStmtLib.OP_WITHDRAW, st, proof, pqzVerdict);\n        PqzPoolSecondAuditorLib.",
            "_poolVerify(PqzPoolStmtLib.OP_NOTE_OUT, st, proof, pqzVerdict);\n        PqzPoolSecondAuditorLib.",
        ),
        "test_steps_precompile",
    ),
    _m11(
        "one-id-for-both-matrices",
        _l11("PqzSet.PQZH_POOL_AUD2_ID_MDS : PqzSet.PQZH_POOL_AUD2_ID_P2;", "PqzSet.PQZH_POOL_AUD2_ID_MDS : PqzSet.PQZH_POOL_AUD2_ID_MDS;"),
        "test_steps_noAuditor",
        "step B's statement",
    ),
    _m11(
        "refused-proof-lands",
        _l11(
            "        if (!PqzCore.verdict(PqzCore.$().pqz, input)) revert IPqzToken.ProofRejected();\n",
            "        PqzCore.verdict(PqzCore.$().pqz, input);\n",
        ),
        "test_addedWords_boundByTheProof",
    ),
    _m11(
        "proof-hash-of-another-place",
        _l11("ph := keccak256(add(add(input, 32), at), proof.length)", "ph := keccak256(add(input, 32), proof.length)"),
        "test_merged_everyShapeLands",
        "CTR-PQZ-0083",
    ),
    _m11(
        "statement-length-without-the-memo",
        _l11("HEAD_BYTES + 192 + (_creator() ? 32 : 0) + 8", "HEAD_BYTES + 192 + 8"),
        "test_merged_everyShapeLands",
    ),
    _m11(
        "empty-proof-on-a-proof-token",
        _l11(
            "            ph = PqzCore.offchainProofHash(proof, pqzVerdict);\n",
            "            ph = proof.length != 0 ? keccak256(proof) : pqzVerdict.pqzVerdict.proofHash;\n",
        ),
        "test_proofHash_carriedOrNot",
    ),
]

TASKS["P11e"] = [
    _m11(
        "step-a-writes-kind-3",
        _l11("KIND_STEP_A = 4;", "KIND_STEP_A = 3;"),
        "test_steps_precompile",
        "the nullifier record",
    ),
    _m11(
        "merged-writes-kind-1",
        _l11("KIND_WITHDRAW_HIDDEN = 5;", "KIND_WITHDRAW_HIDDEN = 1;"),
        "test_merged_everyShapeLands",
        "the nullifier record",
    ),
    _m11(
        "recipient-not-in-the-nullifier-record",
        _l11("(s.recipient, s.feeRecipient) = (w.recipient, w.feeRecipient);", "s.feeRecipient = w.feeRecipient;"),
        "test_link",
    ),
    _m11(
        "fee-recipient-not-in-the-nullifier-record",
        _l11("(s.recipient, s.feeRecipient) = (w.recipient, w.feeRecipient);", "s.recipient = w.recipient;"),
        "test_link",
    ),
    _m11(
        "recipient-written-without-the-link",
        _l11(
            "        if (l.config.auditorLink) {\n",
            "        s.recipient = w.recipient;\n        if (l.config.auditorLink) {\n",
        ),
        "test_slots_byStep",
        "step A",
    ),
    _m11(
        "reference-dropped-between-the-steps",
        _l11("        r.entryRef = ref;\n        PqzSecondAuditorStore.storePayId(ref, a.payId);\n", "        r.entryRef = ref;\n"),
        "test_steps_precompile",
        "the reference alone",
    ),
    _m11(
        "entry-ref-not-written",
        _l11("        r.entryRef = ref;\n", ""),
        "test_steps_precompile",
        "C and the reference",
    ),
    _m11(
        "entry-ref-for-a-reference-of-0",
        _l11("        if (a.payId == 0) return;\n", ""),
        "test_slots_byStep",
        "step A",
    ),
    _m11(
        "step-a-writes-cs-list",
        _l11(
            "        r.secondAuditorUA = a.secondAuditorUA;\n",
            "        r.secondAuditorUA = a.secondAuditorUA;\n"
            "        PqzSecondAuditorStore.land(_refOf(w.nullifier), a.secondAuditorUA, true, 1, 4, address(0));\n",
        ),
        "test_steps_precompile",
        "no payment for C yet",
    ),
    _m11(
        "merged-reference-not-kept",
        _l11("        PqzSecondAuditorStore.storePayId(ref, a.payId);\n        _log(k, EVENT_WITHDRAW_HIDDEN);\n", "        ref;\n        _log(k, EVENT_WITHDRAW_HIDDEN);\n"),
        "test_merged_everyShapeLands",
        "the reference",
    ),
    _m11(
        "cs-copy-not-in-the-blob",
        _l11("bytes.concat(b, out.vAuditor, vSecondAuditor, p.to);", "bytes.concat(b, out.vAuditor, out.vRecipient, p.to);"),
        "test_steps_precompile",
        "the blob",
    ),
    _m11(
        "cs-opening-not-in-the-blob",
        _l11("            PqzCore._opening(openingSecondAuditor, true),\n", "            PqzCore._opening(out.openingTo, true),\n"),
        "test_steps_opening",
        "the blob",
    ),
    _m11(
        "cs-version-not-in-the-blob",
        _l11("        kv[kv.length - 1] = p.secondAuditorKeyVersion;\n", "        kv[kv.length - 1] = 77;\n"),
        "test_steps_precompile",
        "the blob",
    ),
    _m11(
        "built-pointer-written",
        _l11("        c.secondAuditorPtrs[ref].blob = ptr;\n", "        c.secondAuditorPtrs[ref].blob = c.entryPtr[ref].blob = ptr;\n"),
        "test_steps_precompile",
        "no built reader has it",
    ),
    _m11(
        "out-blob-not-written",
        _l11("(s.outBlob, s.auditorEpoch) = (ptr,", "(s.outBlob, s.auditorEpoch) = (address(0),"),
        "test_steps_precompile",
        "the auditor's way in",
    ),
    _m11(
        "record-not-consumed",
        _l11("(r.consumed, r.proofHash) = (true, proofHash);", "(r.consumed, r.proofHash) = (false, proofHash);"),
        "test_steps_precompile",
    ),
    _m11(
        "step-bs-hash-not-kept",
        _l11("(r.consumed, r.proofHash) = (true, proofHash);", "(r.consumed, r.proofHash) = (true, r.proofHash);"),
        "test_steps_precompile",
        "step B's, in the record it consumed",
    ),
    _m11(
        "fee-b-stays-shielded",
        _l11("        PqzCore.$().totalShielded -= feeB;\n", ""),
        "test_steps_precompile",
    ),
    _m11(
        "merged-fee-stays-shielded",
        _l11("        PqzCore.$().totalShielded -= w.fee;\n        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);\n        emit IPqzPool.PoolWithdrawHidden", "        PqzPoolDepositLib._deliver(w.delivery, ci, type(uint64).max);\n        emit IPqzPool.PoolWithdrawHidden"),
        "test_merged_everyShapeLands",
        "the fee alone leaves",
    ),
    _m11(
        "creators-memo-not-kept",
        _l11("        s.vMemo = [uint64(vMemo.w0 >> 192), uint64(vMemo.w0 >> 128)];\n", ""),
        "test_merged_everyShapeLands",
    ),
]

TASKS["P11h"] = [
    _m11(
        "merged-open-under-pause",
        _y11(
            "        _poolPaused();\n        _libAnswer(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.checkHidden.selector);\n",
            "        _libAnswer(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.checkHidden.selector);\n",
        ),
        "test_hooks",
    ),
    _m11(
        "step-a-open-under-pause",
        _y11(
            "        _poolPaused();\n        PqzPoolSecondAuditorLib.checkStepA(w, a);\n",
            "        PqzPoolSecondAuditorLib.checkStepA(w, a);\n",
        ),
        "test_hooks",
    ),
    _m11(
        "merged-payee-not-checked",
        _y11(
            "PqzPoolSecondAuditorLib.checkHidden.selector);\n        _regReceiver(w.recipient);\n",
            "PqzPoolSecondAuditorLib.checkHidden.selector);\n",
        ),
        "test_hooks",
    ),
    _m11(
        "merged-fee-recipient-not-checked",
        _y11(
            "        _regFeeTo(w.feeRecipient, w.fee);\n        _poolFinish(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.finishHidden.selector);\n",
            "        _poolFinish(address(PqzPoolSecondAuditorLib), PqzPoolSecondAuditorLib.finishHidden.selector);\n",
        ),
        "test_hooks",
    ),
    _m11(
        "step-a-payee-not-checked",
        _y11(
            "PqzPoolSecondAuditorLib.checkStepA(w, a);\n        _regReceiver(w.recipient);\n",
            "PqzPoolSecondAuditorLib.checkStepA(w, a);\n",
        ),
        "test_hooks",
    ),
    _m11(
        "step-a-fee-recipient-not-checked",
        _y11(
            "        if (!link) _regFeeTo(w.feeRecipient, w.fee);\n        PqzPoolDepositLib.requireDelivery(w.delivery);\n        bytes memory st = PqzPoolSecondAuditorLib.",
            "        PqzPoolDepositLib.requireDelivery(w.delivery);\n        bytes memory st = PqzPoolSecondAuditorLib.",
        ),
        "test_hooks",
    ),
    _m11(
        "step-b-payee-not-checked",
        _y11(
            "        bool r = _deferred(to, true, b.feeRecipient, feeB);\n        _poolFinish",
            "        bool r = _deferred(to, false, b.feeRecipient, feeB);\n        _poolFinish",
        ),
        "test_stepB_deferred",
    ),
    _m11(
        "merged-fee-not-paid",
        _y11(
            "PqzPoolSecondAuditorLib.finishHidden.selector);\n        _fromPool(w.feeRecipient, w.fee);\n",
            "PqzPoolSecondAuditorLib.finishHidden.selector);\n",
        ),
        "test_merged_everyShapeLands",
    ),
    _m11(
        "step-a-entry-in-a-batch",
        [
            (
                f"{_PQZ}/PqzLayer.sol",
                "            || sel == IPqzSecondAuditor.mtxPoolWithdrawStepASecondAuditor.selector\n",
                "",
            )
        ],
        "test_batch_refused",
    ),
]

_KIND4 = "PqzPoolSecondAuditorKind4Test"
_KIND5 = "PqzPoolSecondAuditorKind5Test"


def _m11k(name, path, old, new, contract, test):
    """A mutant of code the plain kinds alone run, killed on `contract`'s token."""
    return (name, [(path, old, new)], f"{forge(_T11, test)} --match-contract '^{contract}$'", test)


# P11k: kinds 4 and 5. Their entries' checks are the library's and the layer's, killed above on every kind; these are the bodies the
# regulated kinds override. The generated faces and modules hold no check of the entries, only the way to the layer's body.
_PLAIN_BATCH = "        return PqzLayer._batchable(sel);\n"
TASKS["P11k"] = [
    _m11k("batch-open-on-kind-4", f"{_PQZ}/NormalPqzTokenCore.sol", _PLAIN_BATCH, "        return sel != 0;\n", _KIND4, "test_batch_refused"),
    _m11k("batch-open-on-kind-5", f"{_PQZ}/WrappedPqzTokenCore.sol", _PLAIN_BATCH, "        return sel != 0;\n", _KIND5, "test_batch_refused"),
    _m11k(
        "plain-payee-refused",
        _Y11,
        "    function _regReceives(bytes32, bool) internal view virtual returns (bool) {\n        return true;\n",
        "    function _regReceives(bytes32, bool) internal view virtual returns (bool) {\n        return false;\n",
        _KIND4,
        "test_steps_precompile",
    ),
    _m11k(
        "plain-fee-recipient-refused",
        _Y11,
        "        return (false, true);\n",
        "        return (true, false);\n",
        _KIND5,
        "test_stepB_relayerAndFee",
    ),
    _m11k(
        "plain-token-paused",
        _Y11,
        "    function _poolPaused() internal view virtual {}\n",
        "    function _poolPaused() internal view virtual {\n        revert IPqzPool.PoolDisabled();\n    }\n",
        _KIND5,
        "test_merged_everyShapeLands",
    ),
]
