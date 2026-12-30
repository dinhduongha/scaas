# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 24's mutants (PQP-0060, PQP-0061 per entry; the opening-token rows of PQP-0028): the OFFCHAIN and opening-token
passes. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`offchain-ragequit-no-verdict-needed` and `offchain-link-verdict-skipped` skip the entry's verdict on an OFFCHAIN token;
`opening-payout-hash-unchecked-stepB` passes step B's openings' own hash for `openingsHash` on an opening token;
`offchain-step1-compares-poolPsid` checks op 1's verdict (step 1's) against the pool's id; `offchain-merged-form-accepted`
drops the merged entry's form check; `stepB-keyversion-from-stepA` is Task 15's (step B credits the recipient's current
version whatever it names), run again on the OFFCHAIN token."""

LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
WD = "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol"
CORE = "smartcontracts/evm/src/pqz/PqzCore.sol"
T_OFF = "test/pqz/pool/PqzPoolOffchain.t.sol"
T_OPEN = "test/pqz/pool/PqzPoolOpening.t.sol"
OFF = "if (PqzCore.$().pqzVerifyMode != PqzCore.OFFCHAIN) "
B_CREDIT = "        _creditChecks(to, b.recipientKeyVersion, aud, out, b.openingsHash);\n"
CORE_IMPORT = 'import {UAKinds} from "../ua/UAKinds.sol";\n'


def m(name, edits, path, test):
    """A forge mutant: its edits, the one test that kills it (in `path`), in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "offchain-ragequit-no-verdict-needed",
        (
            LAYER,
            "        if (offchain) _poolVerdict(PqzPoolStmtLib.OP_RAGEQUIT, st, ph, pqzVerdict);\n        else ",
            "        if (!offchain) ",
        ),
        T_OFF,
        "test_ragequit_needsVerdict",
    ),
    m(
        "offchain-link-verdict-skipped",
        (
            LAYER,
            "        bytes32 ph = _poolVerify(PqzPoolStmtLib.OP_LINK,",
            "        bytes32 ph;\n        " + OFF + "ph = _poolVerify(PqzPoolStmtLib.OP_LINK,",
        ),
        T_OFF,
        "test_mtxPoolLink_withoutVerdict_refused",
    ),
    m(
        "opening-payout-hash-unchecked-stepB",
        (
            WD,
            B_CREDIT,
            "        _creditChecks(to, b.recipientKeyVersion, aud, out, PqzCore.$().pqzOpening"
            " ? keccak256(abi.encode(out.openingTo, out.openingAuditor)) : b.openingsHash);\n",
        ),
        T_OPEN,
        "test_stepB_openingsHash_openingToken",
    ),
    m(
        "offchain-step1-compares-poolPsid",
        [
            (CORE, CORE_IMPORT, CORE_IMPORT + 'import {PqzPoolStore} from "./pool/PqzPoolStore.sol";\n'),
            (
                CORE,
                "        PqzPoolStmtLib.requireVerdict(sh, o.proofHash, pqzVerdict, $().psid, o.registry, o.domainSeparator);\n",
                "        PqzPoolStmtLib.requireVerdict(sh, o.proofHash, pqzVerdict, PqzPoolStore.layout().psid, o.registry, o.domainSeparator);\n",
            ),
        ],
        T_OFF,
        "test_step1_offchain_ownId",
    ),
    m(
        "offchain-merged-form-accepted",
        (WD, "        if (l.withdrawForm != 1) revert IPqzPool.PoolWithdrawForm(l.withdrawForm);\n", ""),
        T_OFF,
        "test_offchain_mergedEntry_refusedByForm",
    ),
    m(
        "stepB-keyversion-from-stepA",
        (
            WD,
            B_CREDIT,
            "        (, uint64 cur) = PqzCore._creditKey(ChainEnvCode.registry(), to);\n"
            "        _creditChecks(to, cur, aud, out, b.openingsHash);\n",
        ),
        T_OFF,
        "test_offchain_recipientRotatesBeforeStepALands",
    ),
]
