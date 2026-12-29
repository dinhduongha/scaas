# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Zether pool L2 plan's mutants (docs/superpowers/plans/2026-12-05-zether-anonymity-l2.md, Global Constraints):
one list per task, chosen by ZPL2_TASK=<n>; record runs/2026-12-05-zether-pool-l2-<n>-mutants.txt.
Usage: ZPL2_TASK=2 python3 runs/2026-12-05-zether-pool-l2-mutants.py check | run [name...]
ZPL2_TASK=all (Task 34 Step 1, the round's end): every task's list in turn (but ZPL2_SKIP's), each into its own record; the last line counts
the tasks whose run failed (a red baseline writes nothing for that task).
(`forge` on PATH; each command runs through scripts/capped from smartcontracts/evm). UNAUDITED tooling."""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main  # noqa: E402

LIB = "smartcontracts/evm/src/zether/ZetherLib.sol"
VER = "smartcontracts/evm/src/zether/ZetherVerifier.sol"


def forge(path, test):
    return f"cd smartcontracts/evm && ../../scripts/capped forge test --match-path '{path}' --match-test '{test}'"


T2 = "test/zether/pool/ZetherPoolStatement.t.sol"
POS = "smartcontracts/evm/src/zether/pool/PoseidonBls.sol"
T3 = "test/zether/pool/PoseidonBls.t.sol"
PLIB = "smartcontracts/evm/src/zether/pool/ZetherPoolLib.sol"
T4 = "test/zether/pool/ZetherPoolTree.t.sol"
T5 = "test/zether/pool/ZetherPoolDerive.t.sol"
PV = "smartcontracts/evm/src/zether/pool/ZetherPoolVerifier.sol"
T7 = "test/zether/pool/PoolPlonk.t.sol"
T8 = "test/zether/pool/PoolPlonkCp.t.sol"
T9 = "test/zether/pool/PoolKeys.t.sol"
T10 = "test/zether/pool/PoolSigma.t.sol"
T11 = "test/zether/pool/PoolProbe.t.sol"
KEYS = "clients/zether-prover/pool/src/keys.rs"
TREL = "test/zether/pool/PoolRelease.t.sol"
TLC = "test/v2/LinkClosure.t.sol"
SETUP = (
    "cd clients/zether-prover/pool && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked "
    "--offline --release -j2 --features test-hooks --test setup solidity_writer_roundtrip"
)
# the first round's constants of state words 1 and 2 (generated; regenerate both if the generator changes)
CEC = "smartcontracts/evm/src/factory/ChainEnvCode.sol"
T13 = "test/zether/pool/PoolEnvCap.t.sol"
GRZ = "smartcontracts/evm/test/gas/SdkGasRouterZetherPool.t.sol"
TINT = "smartcontracts/evm/test/zether/pool/PoolWithdrawIntegrated.t.sol"
TWH = "smartcontracts/evm/test/zether/pool/PoolWithdrawHidden.t.sol"
T14 = "test/zether/pool/PoolCreate.t.sol"
T15 = "test/zether/pool/PoolDelivery.t.sol"
T16 = "test/zether/pool/PoolTyped.t.sol"
T17 = "test/zether/pool/PoolDepositPublic.t.sol"
T18 = "test/zether/pool/PoolDepositHidden.t.sol"
PRE18 = "        ZetherLib.preTransfer(ZetherLib.acct(z.acct[from], z.p), t);\n"
# controller call 13's refused shape: the cheap checks by a copy in ZetherPoolLib, without the transfer's expiry
COPY18 = (
    "        ZetherLib.Acct memory a = ZetherLib.acct(z.acct[from], z.p);\n"
    "        if (t.accSeq != a.accSeq) revert IZetherToken.StaleAccSeq(a.accSeq, t.accSeq);\n"
    "        if (t.sendCounter != a.sendCounter) revert IZetherToken.StaleSendCounter(a.sendCounter, t.sendCounter);\n"
)
# the deposit's own (the ragequit's since Task 20 reads the same line): from the digests' call to the signature
AUTH18 = (
    "                ZetherPoolLib.depositHiddenDigests.selector,\n"
    "                abi.encode(_separator(ChainEnvCode.chainUid()))\n"
    "            ),\n"
    "            (bytes32, bytes32, bytes32)\n"
    "        );\n"
    "        IUARegistry(_registry()).requireAuthorized(depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);\n"
)
ZL = "smartcontracts/evm/src/zether/ZetherLayer.sol"
ZPL = "smartcontracts/evm/src/zether/pool/ZetherPoolLayer.sol"
T21 = "test/zether/pool/PoolAuditorLink.t.sol"
AL21 = "        _verifyAuditorLink(d, digest, abi.decode(z.auditorKey, (IZetherToken.G1)), epoch, b, m);\n"
T19 = "test/zether/pool/PoolWithdraw.t.sol"
T22 = "test/zether/pool/PoolWithdrawHidden.t.sol"
T23 = "test/zether/pool/PoolAsp.t.sol"
PUSH23 = "        (l.aspRoots[l.aspSeq % WINDOW], l.aspSeq) = (root, seq);\n"
T24 = "test/zether/pool/PoolExclude.t.sol"
USE24 = "        GovernanceUse.use(GovernanceBits.FREEZE, _holderOnChain(GovernanceBits.FREEZE, chainUid_), 0);\n"
T25 = "test/governance/GovRouterZetherPool.t.sol"
EXC25 = "        ZetherPoolLib.exclude(label, ref, siblings);\n"
T26 = "test/zether/pool/PoolViews.t.sol"
TSA = "test/governance/SelectorAudit.t.sol"
SPB26 = (
    "        returns (ZetherPoolTypes.ZetherPoolSpendRecord[] memory spends, uint64 spendCount)\n    {\n"
    "        if (n > MAX_PAGE) revert IOpenFactory.PageTooLarge(n);\n"
)
LBL26 = "            labels[i] = l.depositLabels[from + i];\n"
UA26 = "sel == IZetherToken.mtxRollOverSigned.selector"
AL26 = "    function poolAuditorLink(bytes32) external view returns (ZetherPoolTypes.ZetherPoolAuditorLinkRecord memory _p0) {\n"
EX26 = "    function poolExclude(bytes32, bytes32, bytes32[32] calldata, bytes32) external {\n        _forward(_MO);\n    }\n\n"
AUD26 = (
    '  {\n   "sig": "poolExclude(bytes32,bytes32,bytes32[32],bytes32)",\n   "class": "BIT(5)",\n'
    '   "error": "MissingRole(uint8,bytes32)"\n  },\n'
)
NZRA = "smartcontracts/evm/test/vectors/selector_audit/NormalZetherRegulatedToken.json"
SPL = "smartcontracts/evm/src/zether/pool/ZetherPoolSpendLib.sol"
T27 = "test/zether/pool/PoolInvariant.t.sol"
TINV = "smartcontracts/evm/" + T27
CONS27 = "assertEq(deposited, withdrawn + ragequitted + liveAll,"
CAT = "smartcontracts/evm/test/helpers/Catalogue.sol"
TWD = "test/zether/pool/PoolWithdraw.t.sol"
CHKS = '        _lib(address(ZetherPoolSpendLib), ZetherPoolSpendLib.withdrawChecks.selector, "");\n'
CATS = "    if (zth) l[n++] = address(ZetherPoolSpendLib); // controller call 32: module O's spends link it (the split by flow)\n"
RST24 = "        (l.assocRoots[0], l.assocWindow) = (root, 1);\n        ++l.assocEpoch;\n"
KEY22 = "        st.yRcpt = abi.decode(IUARegistry(ChainEnvCode.registry()).keyOf(recipient), (IZetherToken.G1));\n"
TOT22 = "        z.totalShielded -= w.fee;\n        ZetherLib._creditRef(\n            z, ZetherTypes.UA.wrap(w.recipient), abi.encode(credit.cW)"
REC22 = (
    "        if (z.disclosureMode == ZetherTypes.DisclosureMode.COMPACT) c.pointer = SSTORE2.write(rw);\n"
    "        else c.record = rw;\n"
)
NF19 = (
    "        l.nullifiers[w.nullifier] = ZetherPoolTypes.SPEND_WITHDRAW | (uint256(changeIndex) << 8)\n"
    "            | (uint256(w.amount) << 40) | (uint256(w.fee) << 104);\n"
)
SEP19 = "ZetherPoolLib.withdrawFinish.selector,\n            abi.encode(_separator(ChainEnvCode.chainUid()))"
CHK19 = '        _lib(address(ZetherPoolLib), ZetherPoolLib.withdrawChecks.selector, "");\n'
T20 = "test/zether/pool/PoolRagequit.t.sol"
AUTH20 = (
    "        IUARegistry(_registry()).requireAuthorized(depositor, ZetherPoolTypes.PURPOSE_ZETHER_POOL, signed, auth);\n"
    "        uint8 source"
)
OPEN20 = "        (label, leafIndex, nullifier, validUntilBlock, proof);\n"
TGRP = "test/modules/Groups.t.sol"
TMOD = "test/modules/Modules.t.sol"
CAT = "smartcontracts/evm/test/helpers/Catalogue.sol"
NZ = "smartcontracts/evm/src/zether/NormalZetherToken.sol"
NZM = "smartcontracts/evm/src/zether/NormalZetherTokenModules.sol"
ON = "    function poolOn() external view onlyDelegated returns (bool _p0) {\n        return _poolOnBody();\n    }\n\n"
ZC = "contract NormalZetherTokenZ is NormalZetherTokenCore {\n"


def cargo(crate, args):
    up = "../" * (crate.count("/") + 1)
    return f"cd {crate} && CARGO_INCREMENTAL=0 {up}scripts/capped cargo test --locked --offline -j2 {args}"


RC1 = "0x54dd837eccf180c92c2f53a3476e45a156ab69a403b6b9fdfd8dd970fddcdd9a"
RC2 = "0x64f56d735286c35f0e7d0a29680d49d54fb924adccf8962eeee225bf9423a85e"

# Task 17: the public deposit's admission hooks and the depositor's signature check, as ZetherLayer writes them
SND17 = "        _regSender(depositor);\n"
RCV17 = "        _regReceiver(depositor);\n"
REQ17 = (
    "        IUARegistry(_registry())\n"
    "            .requireAuthorized(\n"
    "                depositor,\n"
    "                ZetherPoolTypes.PURPOSE_ZETHER_POOL,\n"
    "                _depositPublicDigest(depositor, denomination, rightPair, salt, nonce, delivery, validUntilBlock),\n"
    "                auth\n"
    "            );\n"
)
HOOKS17 = SND17 + RCV17 + REQ17
AFTER17 = REQ17 + SND17 + RCV17
NOREC17 = SND17 + REQ17

# Task 35: ZetherLib's inner fee as built
T35 = "test/zether/ZetherFeeBeneficiary.t.sol"
# Task 31 Step 0: the release form of the entry generators (zether-pool-vectors release <entry>)
VEC = "clients/zether-prover/pool/src/bin/zether-pool-vectors.rs"


def pool_test(sel):
    return (
        "cd clients/zether-prover/pool && CARGO_INCREMENTAL=0 CAPPED_MEM=3G ../../../scripts/capped cargo test --locked "
        f"--offline --release -j2 --features test-hooks {sel}"
    )


REL31_INT = pool_test("--test release release_entry_refuses_another_string")
REL31_KEY = pool_test("--bin zether-pool-vectors release_rows_per_key")
DEP31 = "smartcontracts/evm/script/DeployBase.sol"
ZERO35 = "        if (ZetherTypes.UA.unwrap(beneficiary) == bytes32(0)) return 0;\n"
FEE35 = "    function _innerFee(Ctx memory c, ZetherTypes.UA beneficiary) private pure returns (uint256) {\n" + ZERO35


# Task 36: the pool group of the on-chain run (matrix.sh local, anvil only): one run of zetherpool + verifiers per command
ZPG = "smartcontracts/evm/script/onchain/ZetherPool.s.sol"
VFY = "smartcontracts/evm/script/onchain/verifiers.py"
ZPP = "smartcontracts/evm/script/ZetherPoolProofs.sol"
# the state writer's run (it lands real deposits at counters 0 to 4 and rebuilds each label from the stored word); its prover
# built by PREPARE
HISTORY18B = (
    "cd smartcontracts/evm && ZETHER_POOL_HISTORY=$PWD/../../clients/ua-rs/target/release/examples/zether_pool_history "
    "../../scripts/capped forge test --ffi --match-path test/zether/pool/PoolStateVectors.t.sol"
)
FAR18B = forge("test/zether/pool/PoolDepositHidden.t.sol", "test_counterFarFromTheDeposits")
PREPARE = {
    "18b": "cd clients/ua-rs && ../../scripts/capped cargo build --locked --release --example zether_pool_history "
    "--features zether,vectors,signers"
}
ONCHAIN36 = (
    'cd smartcontracts/evm && M=$(mktemp -d) && RPC_SCAAS_TESTNET=http://127.0.0.1:9 MATRIX_GROUPS="zetherpool verifiers" '
    'MATRIX_OUT=$M sh script/onchain/matrix.sh local; r=$?; cat $M/zetherpool-neg-local.log $M/matrix-local.log | '
    "grep -E '^BAD|^negatives|^verifiers:|^ok +zetherpool|FAIL|^local \\|'; grep -h 'script failed' $M/zetherpool-local.log; "
    "rm -rf $M; exit $r"
)

WZT = "smartcontracts/evm/src/zether/WrappedZetherToken.sol"
DBS = "smartcontracts/evm/script/DeployBase.sol"
POL = "clients/ua-rs/src/wallet/policy.rs"
ZJS = "clients/clientkeys/src/zether.js"
ZTJ = "smartcontracts/evm/test/vectors/sdk_gas/ZetherToken.json"

TASKS = {
    "2": [
        (
            "z2-tag-any-entry",
            [(LIB, ": (hashed ? OP_MULTI_HASH : OP_MULTI_BUNDLE)", ": (hashed ? ZetherTypes.OP_POOL_DEPOSIT_HASH : ZetherTypes.OP_POOL_DEPOSIT_BUNDLE)")],
            forge(T2, "test_plainEntriesRefusePoolStatement"),
            "test_plainEntriesRefusePoolStatement",
        ),
        (
            "z2-binding-zero",
            [(LIB, "(c.tag, c.binding) = (TAG_DIRECT, leg.statementDigest);", "(c.tag, c.binding) = (TAG_DIRECT, bytes32(0));")],
            forge(T2, "test_poolStatementEqualsVector"),
            "test_poolStatementEqualsVector",
        ),
        (
            "z2-floor-skip-always",
            [(LIB, "if ((!leg.on && pp.decoyFee < c.minDecoyFee)", "if ((false && pp.decoyFee < c.minDecoyFee)")],
            forge(T2, "test_decoyFloorStillAppliesToTransfers"),
            "test_decoyFloorStillAppliesToTransfers",
        ),
        (
            "z2-verifier-no-pool-tag",
            [(VER, "op != OP_MULTI_HASH && op != OP_MULTI_BUNDLE && op != ZetherTypes.OP_POOL_DEPOSIT_HASH", "op != OP_MULTI_HASH && op != OP_MULTI_BUNDLE")],
            forge(T2, "test_verifierAcceptsPoolTags"),
            "test_verifierAcceptsPoolTags",
        ),
        (
            "z2-sink-key-unchecked",
            [(LIB, "if (keccak256(abi.encode(legs[0].yTo)) != keccak256(sinkKey)) revert IZetherToken.PoolSinkKey();", "")],
            forge(T2, "test_poolLegRefusesOtherKey"),
            "test_poolLegRefusesOtherKey",
        ),
    ],
    "3": [
        (
            "pos-round-const-swap",
            [(POS, f"addmod(a, {RC1}, R)", f"addmod(a, {RC2}, R)"), (POS, f"addmod(b, {RC2}, R)", f"addmod(b, {RC1}, R)")],
            forge(T3, "test_permutationKat"),
            "test_permutationKat",
        ),
        (
            "pos-tag-dropped",
            [(POS, "let s0 := addmod(tag, ", "let s0 := addmod(0, ")],
            forge(T3, "test_hash2EqualsVectors"),
            "test_hash2EqualsVectors",
        ),
    ],
    "4": [
        (
            "tree-window-31",
            [(PLIB, "uint256 internal constant WINDOW = 30;", "uint256 internal constant WINDOW = 31;")],
            forge(T4, "test_windowKeepsThirty"),
            "test_windowKeepsThirty",
        ),
        (
            "tree-no-full-check",
            [(POS, "if (index >> DEPTH != 0) revert TreeFull();\n        next = frontier;", "next = frontier;")],
            forge(T4, "test_treeFullAtTwoPow32"),
            "test_treeFullAtTwoPow32",
        ),
        (
            "assoc-frontier-not-rewritten",
            [(PLIB, "if ((uint256(i) >> h) == ((last >> h) & ~uint256(1))) l.assocFrontier[h]", "if (false) l.assocFrontier[h]")],
            forge(T4, "test_assocZeroEqualsRebuiltTree"),
            "test_assocZeroEqualsRebuiltTree",
        ),
        (
            "assoc-frontier-always-rewritten",
            [(PLIB, "if ((uint256(i) >> h) == ((last >> h) & ~uint256(1))) l.assocFrontier[h]", "if (true) l.assocFrontier[h]")],
            forge(T4, "test_assocZeroEqualsRebuiltTree"),
            "test_assocZeroEqualsRebuiltTree",
        ),
        (
            "assoc-window-kept",
            [(PLIB, "(l.assocRoots[0], l.assocWindow) = (root, 1);", "(l.assocRoots[w % WINDOW], l.assocWindow) = (root, w + 1);")],
            forge(T4, "test_assocWindowRestarts"),
            "test_assocWindowRestarts",
        ),
    ],
    "5": [
        (
            "der-shift-32",
            [(PLIB, "ZetherPoolTypes.POOL_ID_TAG, chainUid, token))) >> 34;", "ZetherPoolTypes.POOL_ID_TAG, chainUid, token))) >> 32;")],
            forge(T5, "test_poolIdBelow222Bits"),
            "test_poolIdBelow222Bits",
        ),
        (
            "der-label-no-source",
            [(PLIB, "ZetherPoolTypes.LABEL_TAG, chainUid, token, depositor, source, nonce)", "ZetherPoolTypes.LABEL_TAG, chainUid, token, depositor, nonce)")],
            forge(T5, "test_labelBindsEachField"),
            "test_labelBindsEachField",
        ),
        (
            "der-msg-no-token",
            [(PLIB, "abi.encodePacked(chainUid, token)", "abi.encodePacked(chainUid)")],
            forge(T5, "test_deriveEqualsVector"),
            "test_deriveEqualsVector",
        ),
    ],
    # pv-skip-one-point-msm (plan) has no target here: no point of this verifier is used only in G1ADD (`open`, the
    # G1ADD operand, is an input of B's G1MSM; `shifted` goes through the one-point G1MSM); pv-identity-accepted
    # covers the one encoding EIP-2537 accepts and ZAP-36 refuses.
    "7": [
        (
            "pv-skip-pi-range",
            [(PV, "if (publicInputs[i] >= R) revert BadProof();", "")],
            forge(T7, "test_refusesAliasNullifier"),
            "test_refusesAliasNullifier",
        ),
        (
            "pv-skip-eval-range",
            [(PV, "if (st.e[i] >= R) revert BadProof();", "")],
            forge(T7, "test_refusesAliasPermNext"),
            "test_refusesAliasPermNext",
        ),
        (
            "pv-identity-accepted",
            [(PV, "if (_isIdentity(proof, o)) revert BadProof();", "")],
            forge(T7, "test_identityRefusedBeforePrecompiles"),
            "test_identityRefusedBeforePrecompiles",
        ),
        (
            "pv-empty-answer-as-zero",
            [(PV, "if (n != outLen) revert PrecompileMissing();", "")],
            forge(T7, "test_precompileEmptyAnswer"),
            "test_precompileEmptyAnswer",
        ),
        (
            "pv-skip-length",
            [(PV, "if (proof.length != PROOF_BYTES + 32 * st.cp) revert BadProof();", "")],
            forge(T7, "test_wrongLength"),
            "test_wrongLength",
        ),
        (
            "pv-header-usize",
            [(PV, "(uint256(domain) << 160) | (uint256(inputs) << 96)", "(uint256(uint32(domain)) << 192) | (uint256(uint32(inputs)) << 160)")],
            forge(T7, "test_transcriptHeaderEqualsVector"),
            "test_transcriptHeaderEqualsVector",
        ),
    ],
    "8": [
        (
            "cp-skip-absorb",
            [(PV, "for { let i := 0 } lt(i, cCp.length) { i := add(i, 1) } {", "for { let i := 0 } lt(i, 0) { i := add(i, 1) } {")],
            forge(T8, "test_betaPreimageEqualsVector"),
            "test_betaPreimageEqualsVector",
        ),
        (
            "cp-skip-eval-range",
            [(PV, "if (st.e[i] >= R) revert BadProof();", "if (i < 10 && st.e[i] >= R) revert BadProof();")],
            forge(T8, "test_refusesAliasCpEval"),
            "test_refusesAliasCpEval",
        ),
        (
            "cp-order-swapped",
            [(PV, "calldatacopy(d, add(cCp.offset, mul(k, 128)), 128)", "calldatacopy(d, add(cCp.offset, mul(sub(sub(cCp.length, 1), k), 128)), 128)")],
            forge(T8, "test_columnOrderMatters"),
            "test_columnOrderMatters",
        ),
        (
            "cp-count-unchecked",
            [(PV, "if (cp != cols || cp > MAX_CP", "if (cp > MAX_CP")],
            forge(T8, "test_wrongColumnCount"),
            "test_wrongColumnCount",
        ),
        (
            "cp-no-batch-term",
            [
                (PV, "_cols(m, cCp, c.v);", ""),
                (PV, "ev = addmod(ev, mulmod(vp[10 + k], st.e[10 + k], R), R);", ""),
            ],
            forge(T8, "test_refusesCpNotOpened"),
            "test_refusesCpNotOpened",
        ),
    ],
    "9": [
        (
            "key-trust-report",
            [(PLIB, "if (sha256(set.keyBytes(ids[i])) != set.POOL_KEY_DIGESTS(ids[i]))", "if (set.keyDigest(ids[i]) != set.POOL_KEY_DIGESTS(ids[i]))")],
            forge(T9, "test_libraryReportingReleaseDigestOverOtherBytes_refused"),
            "test_libraryReportingReleaseDigestOverOtherBytes_refused",
        ),
        (
            "key-id-no-assoc-bit",
            [(PLIB, "+ (l.associationMode != 0 ? 2 : 0)", "")],
            forge(T9, "test_circuitIdFormula"),
            "test_circuitIdFormula",
        ),
        (
            "key-check-three",
            [(PLIB, "for (uint256 i; i < 4; ++i) {", "for (uint256 i; i < 3; ++i) {")],
            forge(T9, "test_checkKeysEveryPosition"),
            "test_checkKeysEveryPosition",
        ),
    ],
    "10": [
        (
            "sig-drop-eq-deposit-1",
            [(PLIB, "if (!_eq2(_g(), s.zV, p.hPool, s.zS, s.a1, e, p.cOut)) revert IZetherPool.BadSigma();", "")],
            forge(T10, "test_depositRefusesEachEquation"),
            "test_depositRefusesEachEquation",
        ),
        (
            "sig-drop-eq-deposit-2",
            [(PLIB, "if (!_eqB(b, s.zV, s.zR0, s.zR1, s.a2, e, s.cCp)) revert IZetherPool.BadSigma();", "")],
            forge(T10, "test_depositRefusesEachEquation"),
            "test_depositRefusesEachEquation",
        ),
        (
            "sig-drop-eq-audit-1",
            [(PLIB, "if (!_eq2(_g(), l.zL, yA, l.zT, l.a2, e, l.cA)) revert IZetherPool.BadAuditorLink();", "")],
            forge(T10, "test_auditRefusesEachEquation"),
            "test_auditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-audit-2",
            [(PLIB, "if (!_eq1(_g(), l.zT, l.a1, e, l.dA)) revert IZetherPool.BadAuditorLink();", "")],
            forge(T10, "test_auditRefusesEachEquation"),
            "test_auditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-audit-3",
            [(PLIB, "if (!_eqB(b, l.zL, l.zR0, l.zR1, l.a3, e, l.cCp)) revert IZetherPool.BadAuditorLink();", "")],
            forge(T10, "test_auditRefusesEachEquation"),
            "test_auditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-credit-1",
            [(PLIB, "if (!_eq2(_g(), s.zW, w.yRcpt, s.zS, s.a2, e, c.cW)) revert IZetherPool.BadCreditSigma();", "")],
            forge(T10, "test_creditRefusesEachEquation"),
            "test_creditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-credit-2",
            [(PLIB, "if (!_eq1(_g(), s.zS, s.a1, e, c.dW)) revert IZetherPool.BadCreditSigma();", "")],
            forge(T10, "test_creditRefusesEachEquation"),
            "test_creditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-credit-3",
            [(PLIB, "if (copy && !_eq2(_g(), s.zW, w.yA, s.zT, s.a4, e, c.cWa)) revert IZetherPool.BadCreditSigma();", "")],
            forge(T10, "test_creditRefusesEachEquation"),
            "test_creditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-credit-4",
            [(PLIB, "if (copy && !_eq1(_g(), s.zT, s.a3, e, c.dWa)) revert IZetherPool.BadCreditSigma();", "")],
            forge(T10, "test_creditRefusesEachEquation"),
            "test_creditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-credit-5",
            [(PLIB, "if (!_eqB(b, s.zW, s.zR0, s.zR1, s.a5, e, c.cCpW)) revert IZetherPool.BadCreditSigma();", "")],
            forge(T10, "test_creditRefusesEachEquation"),
            "test_creditRefusesEachEquation",
        ),
        (
            "sig-drop-eq-pok-1",
            [(PLIB, "if (!_eqB(b, pok.zV, pok.zR0, pok.zR1, pok.a, e, cCp)) revert IZetherPool.BadOpeningPok();", "")],
            forge(T10, "test_pokRefusesEachEquation"),
            "test_pokRefusesEachEquation",
        ),
        (
            "sig-skip-scalar-range",
            [(PLIB, "if (s.zV >= R || s.zS >= R || s.zR0 >= R || s.zR1 >= R) revert IZetherPool.BadSigma();", "")],
            forge(T10, "test_depositRefusesScalarAboveR"),
            "test_depositRefusesScalarAboveR",
        ),
        (
            "pok-no-role",
            [(PLIB, "st = ZetherTranscript.absorb(st, \"role\", abi.encodePacked(role));", "")],
            forge(T10, "test_pokTranscriptEqualsVector"),
            "test_pokTranscriptEqualsVector",
        ),
        (
            "sig-identity-anywhere",
            [(PLIB, "if (_isO(s.cCp) || _isO(s.a1) || _isO(s.a2)) revert IZetherPool.BadSigma();", "")],
            forge(T10, "test_depositRefusesPointFixtures"),
            "test_depositRefusesPointFixtures",
        ),
        (
            "sig-stmt-reduced",
            [(PLIB, 'st = ZetherTranscript.absorb(st, "stmt", abi.encodePacked(stmt));', 'st = ZetherTranscript.absorb(st, "stmt", abi.encodePacked(uint256(stmt) % R));')],
            forge(T10, "test_depositTranscriptEqualsVector"),
            "test_depositTranscriptEqualsVector",
        ),
    ],
    "11": [
        (
            "probe-no-floor",
            [(PV, "if (gasleft() < _probeFloor()) revert IZetherPool.ProbeGasLow(gasleft());", "")],
            forge(T11, "test_probeUnderFloorReverts"),
            "test_probeUnderFloorReverts",
        ),
        (
            "probe-must-succeed-as-false",
            [(PV, "if (!ok) revert IZetherPool.ProbeGasLow(gasleft());", "if (!ok) return out;")],
            forge(T11, "test_mustSucceedFailureReverts"),
            "test_mustSucceedFailureReverts",
        ),
        (
            "probe-low-gas-return-false",
            [(PV, "if (gasleft() < _probeFloor()) revert IZetherPool.ProbeGasLow(gasleft());", "if (gasleft() < _probeFloor()) return false;")],
            forge(T11, "test_probeUnderFloorReverts"),
            "test_probeUnderFloorReverts",
        ),
        (
            "probe-floor-as-stipend",
            [(PV, "(ok, out) = at.staticcall(input);", "(ok, out) = at.staticcall{gas: _probeFloor()}(input);")],
            forge(T11, "test_noStipend"),
            "test_noStipend",
        ),
    ],
    # Task 9's key library writer (Rust), after L0 round 3
    "9rs": [
        (
            "sol-digest-not-written",
            [(KEYS, "hex::encode(r.digest)", "hex::encode([0u8; 32])")],
            SETUP,
            "solidity_writer_roundtrip",
        ),
        (
            "sol-part-drops-last",
            [(KEYS, "for r in &rows[*lo as usize..*hi as usize] {", "for r in &rows[*lo as usize..*hi as usize - 1] {")],
            SETUP,
            "solidity_writer_roundtrip",
        ),
    ],
    # Task 9 Step 7: the release set
    "9rel": [
        (
            "rel-digests-off-by-one",
            [(PV, "d := mload(add(add(t, 32), mul(circuitId, 32)))", "d := mload(add(add(t, 32), mul(add(circuitId, 1), 32)))")],
            forge(TREL, "test_releaseKeysEqualRows"),
            "test_releaseKeysEqualRows",
        ),
        (
            "rel-digests-unbounded",
            [(PV, "if (circuitId >= 19) revert ZetherPoolKeys.NoKey(circuitId);", "")],
            forge(TREL, "test_releaseKeysEqualRows"),
            "test_releaseKeysEqualRows",
        ),
        (
            "rel-transcript-zero",
            [(PV, "return RELEASE_TRANSCRIPT_SHA256;", "return 0;")],
            forge(TREL, "test_releaseTranscriptAndLabel"),
            "test_releaseTranscriptAndLabel",
        ),
        (
            "walk-no-key-tag-cut",
            [("smartcontracts/evm/" + TLC, 'end = _before(c, end, "SCAAS-ZETHER-POOL-KEY-PLONK-V1");', "")],
            forge(TLC, "test_libraryOpcodes"),
            "test_libraryOpcodes",
        ),
    ],
    # Task 13: the env's fifth dependency, cap 4 -> 5 (ZAP-9 "The slot"), every copy of the cap
    "13": [
        ("env-cap-six", [(CEC, "    uint256 internal constant MAX_DEPS = 5;", "    uint256 internal constant MAX_DEPS = 6;")], forge(T13, "test_envRefusesSix"), "test_envRefusesSix"),
        ("env-cap-init-four", [(CEC, "if (nd > MAX_DEPS || np > MAX_PARAMS", "if (nd > 4 || np > MAX_PARAMS")], forge(T13, "test_cloneOfFiveDepsInitializes"), "test_cloneOfFiveDepsInitializes"),
        ("env-zether-any-count", [(LIB, "if ((d.length != 4 && d.length != 5) || hedera ||", "if (hedera ||")], forge(T13, "test_validateEnvFourOrFive"), "test_validateEnvFourOrFive"),
        ("env-zether-pool-no-code", [(LIB, "if (d.length == 5 && !SigCheck.isContract(d[ENV_ZETHER_POOL])) revert IZetherToken.BadInit();", "")], forge(T13, "test_validateEnvFourOrFive"), "test_validateEnvFourOrFive"),
        ("env-uars-cap-four", [("clients/ua-rs/src/factory.rs", "const MAX_DEPS: usize = 5;", "const MAX_DEPS: usize = 4;")], cargo("clients/ua-rs", "--test factory chain_env_kat_rows"), "chain_env_kat_rows"),
        ("env-node-cap-four", [("scaas-node/src/typed.rs", "const ENV_MAX_DEPS: usize = 5;", "const ENV_MAX_DEPS: usize = 4;")], cargo("scaas-node", "--lib typed::tests::admin_decode_bounds"), "admin_decode_bounds"),
        ("env-ck-cap-four", [("clients/clientkeys/src/factory.js", "if (deps.length > 5 ||", "if (deps.length > 4 ||")], "cd clients/clientkeys && ../../scripts/capped node --test test/create3.test.js", "ChainEnv layout"),
        ("env-reader-cap-four", [("clients/zether-prover/src/bin/zether-read-balance.rs", "(deps <= 5 && params <= 2", "(deps <= 4 && params <= 2")], cargo("clients/zether-prover", "--bin zether-read-balance clone_registry_is_the_kat_layout"), "clone_registry_is_the_kat_layout"),
    ],
    "14": [
        ("init-default-on-regulated", [(PLIB, "if (z.mode == MODE_OFF || !plain || ", "if (z.mode == MODE_OFF || ")], forge(T14, "test_default_kinds10_11_off"), "test_default_kinds10_11_off"),
        ("init-probe-false-on-failed-call", [(PLIB, "if (!ok || r.length != 32) revert IZetherPool.ProbeGasLow(gasleft());", "if (!ok || r.length != 32) return false;")], forge(T14, "test_probeStarvedOrFailing_ProbeGasLow_bothModes"), "test_probeStarvedOrFailing_ProbeGasLow_bothModes"),
        ("init-custom-probe-false-as-off", [(PLIB, 'if (!_supported(set)) revert IZetherToken.VerifierUnsupportedOnThisChain(address(set), "");', "if (!_supported(set)) return;")], forge(T14, "test_custom_probeFalse_VerifierUnsupported"), "test_custom_probeFalse_VerifierUnsupported"),
        ("init-skip-key-check-on-default", [(PLIB, "        _checkKeys(set, [", "        if (z.mode == MODE_CUSTOM) _checkKeys(set, [")], forge(T14, "test_defaultBuildsAsCustom"), "test_defaultBuildsAsCustom"),
        ("init-chain-derived-plain-kind", [(PLIB, "(z.associationMode == CHAIN_DERIVED && plain)", "(z.associationMode == CHAIN_DERIVED && !plain && plain)")], forge(T14, "test_custom_refusal_chainDerivedPlainKind"), "test_custom_refusal_chainDerivedPlainKind"),
        ("init-chain-derived-lineage-accepted", [(PLIB, "if (z.associationMode == CHAIN_DERIVED && z.ragequitMode == 0) revert IFactoryToken.PoolConfigInvalid(3);", "")], forge(T14, "test_custom_refusal_chainDerivedLineage"), "test_custom_refusal_chainDerivedLineage"),
        ("init-denominations-nine", [(PLIB, "uint256 internal constant MAX_DENOMINATIONS = 8;", "uint256 internal constant MAX_DENOMINATIONS = 9;")], forge(T14, "test_custom_refusal_denominations"), "test_custom_refusal_denominations"),
        ("init-shared-env-five", [(CAT, "e.deps = new address[](4);\n    (e.deps[0], e.deps[1], e.deps[2], e.deps[3]) = (transfer, burn, innerProduct, disclosure);", "e.deps = new address[](5);\n    (e.deps[0], e.deps[1], e.deps[2], e.deps[3], e.deps[4]) = (transfer, burn, innerProduct, disclosure, transfer);")], forge(T14, "test_sharedZetherEnvHasFourDeps_poolOff"), "test_sharedZetherEnvHasFourDeps_poolOff"),
        # `poolOn`'s row in group Z on kind 2, the files as gen_faces.py writes them: the entry in `NormalZetherTokenZ`, the forwarder to `_MZ`
        ("grp-pool-row-in-z", [(NZM, ON, ""), (NZM, ZC, ZC + ON), (NZ, "returns (bool _p0) {\n        _forwardView(_MO);", "returns (bool _p0) {\n        _forwardView(_MZ);")], forge(TGRP, "test_g_poolEntriesRunInO"), "test_g_poolEntriesRunInO"),
        ("o-entry-not-delegated-only", [(NZM, "function poolOn() external view onlyDelegated returns", "function poolOn() external view returns")], forge(TMOD, "test_m_directCallRefused"), "test_m_directCallRefused"),
    ],
    "15": [
        ("del-empty-with-field-ok", [(PLIB, "        return d.kemScheme == 0 && d.kemCt.length == 0 && d.sealedNote.length == 0 && d.creatorMemo.length == 0;", "        return d.kemScheme == 0;")], forge(T15, "test_malformedForms"), "test_malformedForms"),
        ("del-length-unchecked", [(PLIB, "d.kemScheme != KEM_SCHEME_MLKEM || d.kemCt.length != KEM_CT_LEN || d.sealedNote.length != SEALED_NOTE_LEN", "d.kemScheme != KEM_SCHEME_MLKEM || d.kemCt.length != KEM_CT_LEN")], forge(T15, "test_malformedForms"), "test_malformedForms"),
        ("del-hash-of-empty-nonzero", [(PLIB, "        if (_deliveryEmpty(d)) return bytes32(0);\n        return keccak256(abi.encode(d));", "        return keccak256(abi.encode(d));")], forge(T15, "test_emptyFormHashIsZero"), "test_emptyFormHashIsZero"),
    ],
    "16": [
        ("typ-ctx-unreduced", [(PLIB, "        return uint256(statementDigest) % R;", "        return uint256(statementDigest);")], forge(T16, "test_ctxIsDigestModR"), "test_ctxIsDigestModR"),
        ("typ-link-hash-includes-responses", [(PLIB, "return on ? keccak256(abi.encode(link.cA, link.dA, link.cCp)) : bytes32(0);", "return on ? keccak256(abi.encode(link)) : bytes32(0);")], forge(T16, "test_digestsEqualVector"), "test_digestsEqualVector"),
        ("typ-chainuid-from-calldata", [(PLIB, "abi.encode(TH_RAGEQUIT_STATEMENT, d.chainUid, label, leafIndex", "abi.encode(TH_RAGEQUIT_STATEMENT, label, label, leafIndex")], forge(T16, "test_digestsEqualVector"), "test_digestsEqualVector"),
    ],
    "17": [
        ("dp-nonce-not-bumped", [(PLIB, "        ++l.poolNonce[depositor];\n", "")], forge(T17, "test_acceptedDeposit"), "test_acceptedDeposit"),
        ("dp-no-room-check", [(PLIB, "        if (denomination > room) revert IZetherToken.AmountOutOfRange(denomination, room);\n", "")], forge(T17, "test_roomExactAndOneOver"), "test_roomExactAndOneOver"),
        ("dp-total-not-raised", [(PLIB, "        ZetherLib.$().totalShielded += denomination;\n", "")], forge(T17, "test_roomExactAndOneOver"), "test_roomExactAndOneOver"),
        ("dp-admission-after-signature", [(ZL, HOOKS17, AFTER17)], forge(T17, "test_admissionBeforeSignature"), "test_admissionBeforeSignature"),
        ("dp-receiver-hook-skipped", [(ZL, HOOKS17, NOREC17)], forge(T17, "test_regReceiverOnDepositor"), "test_regReceiverOnDepositor"),
    ],
    # Task 18: the hidden deposit (ZAP-0015, ZAP-0016); Task 2's `z2-sink-credits-pending` is listed here (plan, Task 2 step 5)
    "18": [
        ("dh-skip-sigma", [(PLIB, "        _verifyDepositSigma(d, w.digest, p, b, s);\n", "")], forge(T18, "test_valueMismatchRefusedBySigma"), "test_valueMismatchRefusedBySigma"),
        ("dh-skip-pok", [(PLIB, "        _verifyOpeningPok(d, w.digest, 1, keccak256(depositProof), b, s.cCp, s.pok);\n", "")], forge(T18, "test_check10_BadOpeningPok"), "test_check10_BadOpeningPok"),
        ("dh-pok-on-other-point", [(PLIB, "keccak256(depositProof), b, s.cCp, s.pok);", "keccak256(depositProof), b, s.a1, s.pok);")], forge(T18, "test_check10_BadOpeningPok"), "test_check10_BadOpeningPok"),
        # D replaced by the signed digest once the signature is checked: the deposit proof's ctx (and the transfer's binding)
        ("dh-ctx-from-signed-digest", [(ZL, AUTH18, AUTH18 + "        digest = signed;\n")], forge(T18, "test_acceptedDeposit"), "test_acceptedDeposit"),
        ("dh-sink-key-unchecked", [(PLIB, "        if (keccak256(abi.encode(t.legs[0].yTo)) != keccak256(ZetherPoolStore.$().sinkKey)) {\n            revert IZetherToken.PoolSinkKey();\n        }\n", "")], forge(T18, "test_check2_PoolSinkKey"), "test_check2_PoolSinkKey"),
        ("dh-legs-two", [(PLIB, "        if (t.legs.length != 1) revert IZetherToken.PoolDepositLegs();", "        if (t.legs.length > 2) revert IZetherToken.PoolDepositLegs();")], forge(T18, "test_check2_PoolDepositLegs"), "test_check2_PoolDepositLegs"),
        ("dh-decoy-fee-allowed", [(PLIB, "        if (t.decoyFee != 0) revert IZetherPool.PoolDecoyFee();\n", "")], forge(T18, "test_check2_PoolDecoyFee"), "test_check2_PoolDecoyFee"),
        ("dh-verify-before-counters", [(PLIB, PRE18, "")], forge(T18, "test_staleCountersCostNoVerify"), "test_staleCountersCostNoVerify"),
        ("dh-own-counter-copy", [(PLIB, PRE18, COPY18)], forge(T18, "test_staleCountersCostNoVerify"), "test_staleCountersCostNoVerify"),
        ("z2-sink-credits-pending", [(LIB, "        if (!pool) _creditLegs(s, pp.to, t.legs, dOut);", "        _creditLegs(s, pp.to, t.legs, dOut);")], forge(T18, "test_sinkNeverCredited"), "test_sinkNeverCredited"),
    ],
    # Task 18's follow-up (ZAP-0010, "Sender counter"): the deposit record's `sendCounter`
    "18b": [
        (
            # the account's counter after the transfer's increment
            "dc-counter-incremented",
            [(PLIB, "ZetherPoolTypes.SOURCE_HIDDEN, t.sendCounter);", "ZetherPoolTypes.SOURCE_HIDDEN, t.sendCounter + 1);")],
            forge(T18, "test_acceptedDeposit"),
            "the signed counter, before the increment",
        ),
        (
            # a counter on a public deposit (a constant: reading the account's nonce there is too deep for the stack)
            "dc-public-counter-set",
            [(PLIB, "ZetherPoolTypes.SOURCE_PUBLIC, 0);", "ZetherPoolTypes.SOURCE_PUBLIC, 1);")],
            forge("test/zether/pool/PoolDepositPublic.t.sol", "test_acceptedDeposit"),
            "no sender counter on a public deposit",
        ),
        (
            "dc-view-without-counter",
            [(PLIB, "d.excluded, d.sendCounter, d.excludeRef);", "d.excluded, 0, d.excludeRef);")],
            FAR18B,
            "the keyed view's counter",
        ),
        (
            "dc-page-without-counter",
            [(PLIB, "            records[i] = poolDeposit(labels[i]);\n",
              "            records[i] = poolDeposit(labels[i]);\n            records[i].sendCounter = 0;\n")],
            FAR18B,
            "the page's counter",
        ),
        (
            "dc-counter-cut-to-8-bits",
            [(PLIB, "ZetherPoolTypes.SOURCE_HIDDEN, t.sendCounter);", "ZetherPoolTypes.SOURCE_HIDDEN, uint8(t.sendCounter));")],
            FAR18B,
            "the stored counter",
        ),
        (
            "dc-counter-cut-to-32-bits",
            [(PLIB, "ZetherPoolTypes.SOURCE_HIDDEN, t.sendCounter);", "ZetherPoolTypes.SOURCE_HIDDEN, uint32(t.sendCounter));")],
            FAR18B,
            "the stored counter",
        ),
        (
            # a counter taken from the deposits, not the signed one (a scan of the sender's own ran out of memory compiling)
            "dc-deposit-count-as-counter",
            [(PLIB, "ZetherPoolTypes.SOURCE_HIDDEN, t.sendCounter);", "ZetherPoolTypes.SOURCE_HIDDEN, uint64(l.depositLabels.length));")],
            FAR18B,
            "the stored counter",
        ),
        (
            "dc-exclusion-clears-counter",
            [(PLIB, "        (d.excluded, d.excludeRef) = (true, ref);\n", "        (d.excluded, d.excludeRef, d.sendCounter) = (true, ref, 0);\n")],
            forge(T18, "test_exclusionKeepsTheCounter"),
            "only `excluded` moved",
        ),
        (
            # never stored: only a later deposit of one sender shows it (the state writer's histories)
            "dc-counter-not-stored",
            [(PLIB, "ZetherPoolTypes.SOURCE_HIDDEN, t.sendCounter);", "ZetherPoolTypes.SOURCE_HIDDEN, 0);")],
            HISTORY18B,
            "the label from the stored counter",
        ),
    ],
    # Task 19: the public-amount withdraw (ZAP-0019 to ZAP-0021, ZAP-0047); run before Task 21 (controller call 21's
    # change: mutants per task)
    "19": [
        ("wd-nullifier-not-written", [(PLIB, NF19, "")], forge(T19, "test_aliasNullifierCannotDoubleSpend"), "test_aliasNullifierCannotDoubleSpend"),
        ("wd-nf-range-skipped", [(PLIB, "if (uint256(nullifier) >= R || uint256(changeLeaf) >= R || uint256(word) >= R)", "if (uint256(changeLeaf) >= R || uint256(word) >= R)")], forge(T19, "test_aliasNullifierCannotDoubleSpend"), "test_aliasNullifierCannotDoubleSpend"),
        ("wd-fee-not-subtracted", [(PLIB, "z.totalShielded -= uint256(w.amount) + w.fee;", "z.totalShielded -= uint256(w.amount);")], forge(T19, "test_bothLegsAccepted"), "test_bothLegsAccepted"),
        ("wd-payee-shield-pool-ok", [(ZL, "return a == MetaTxLib.pad(MetaTxLib.SHIELD_POOL) || a == MetaTxLib.pad(MetaTxLib.UA_POOL);", "return a == MetaTxLib.pad(MetaTxLib.UA_POOL);")], forge(T19, "test_payeeVectors"), "test_payeeVectors"),
        ("wd-zero-change-not-inserted", [(PLIB, "<< 104);\n        l.spends[l.spendCount++] = w.nullifier;\n        _insert(w.changeLeaf);\n", "<< 104);\n        l.spends[l.spendCount++] = w.nullifier;\n")], forge(T19, "test_zeroChangeInserted"), "test_zeroChangeInserted"),
        ("wd-ctx-without-chainuid", [(ZL, SEP19, SEP19.replace("ChainEnvCode.chainUid()", "bytes32(0)"))], forge(T19, "test_foreignChainUid"), "test_foreignChainUid"),
        ("wd-verify-before-root-scan", [(ZL, CHK19, ""), (ZL, "        if (pub) _fromPool(", CHK19 + "        if (pub) _fromPool(")], forge(T19, "test_staleRootCostsNoVerify"), "test_staleRootCostsNoVerify"),
        ("wd-regfeeto-skipped", [(ZL, "        if (pub) _regReceiver(w.recipient);\n        _regFeeTo(w.relayer, w.fee);\n", "        if (pub) _regReceiver(w.recipient);\n")], forge(T19, "test_frozenRelayerRefused"), "test_frozenRelayerRefused"),
    ],
    # Task 20: the ragequit (ZAP-0022, ZAP-0023); run before Task 21 (controller call 21's change). The plan's
    # `rq-leaf-from-calldata` has no literal form (the entry takes no leaf): its nearest, the leaf at the record's own
    # `leafIndex`, is `rq-leaf-from-record` (controller call 22)
    "20": [
        ("rq-pause-checked", [(ZL, OPEN20, OPEN20 + "        _regPoolPause();\n")], forge(T20, "test_openUnderPause"), "test_openUnderPause"),
        ("rq-freeze-hook-applied", [(ZL, AUTH20, "        _regSender(depositor);\n" + AUTH20)], forge(T20, "test_frozenDepositorRagequits"), "test_frozenDepositorRagequits"),
        ("rq-leaf-from-record", [(PLIB, "uint256(l.leaves[leafIndex]),", "uint256(l.leaves[l.deposits[label].leafIndex]),")], forge(T20, "test_changeNoteRagequit"), "test_changeNoteRagequit"),
        ("rq-payout-to-sender", [(ZL, "_fromPool(ZetherTypes.UA.wrap(depositor), amount);", "_fromPool(ZetherTypes.UA.wrap(MetaTxLib.pad(msg.sender)), amount);")], forge(T20, "test_cooperativeRagequit"), "test_cooperativeRagequit"),
        ("rq-public-total-not-lowered", [(PLIB, "            z.totalShielded -= amount;\n", "")], forge(T20, "test_bothSources"), "test_bothSources"),
        ("rq-any-signer", [(ZL, AUTH20, "        uint8 source")], forge(T20, "test_onlyRecordedDepositorSigns"), "test_onlyRecordedDepositorSigns"),
    ],
    # Task 21: the auditor link on the withdraw (ZAP-0013's link record, ZAP-0020 (6) and (8)); the epoch's mutant passes
    # a constant epoch, killed by the rows' key coming back under a later epoch
    "21": [
        ("al-skip-sigma", [(PLIB, AL21, "")], forge(T21, "test_valueMismatch_BadAuditorLink"), "test_valueMismatch_BadAuditorLink"),
        ("al-skip-pok", [(PLIB, "        _verifyOpeningPok(d, digest, 3, keccak256(proof), b, m.cCp, m.pok);\n", "")], forge(T21, "test_linkPok_BadOpeningPok"), "test_linkPok_BadOpeningPok"),
        ("al-epoch-not-absorbed", [(PLIB, AL21, AL21.replace("epoch, b, m);", "1, b, m);"))], forge(T21, "test_linkUnderCurrentKeyOnly"), "test_linkUnderCurrentKeyOnly"),
        ("al-record-not-stored", [(PLIB, "        l.auditorLinks[nf] = ZetherPoolStore.AuditorLink(", "        if (false) l.auditorLinks[nf] = ZetherPoolStore.AuditorLink(")], forge(T21, "test_acceptedLinkedWithdraw"), "test_acceptedLinkedWithdraw"),
    ],
    # Task 22: the hidden-amount withdraw (ZAP-0061 to ZAP-0063); the entry carries no key, so the plan's
    # `wh-key-from-calldata` reads a key other than the registry's (the token's auditor key, row 6's forgery; controller
    # call 25)
    "22": [
        ("wh-skip-credit-sigma", [(PLIB, "        _verifyCreditSigma(d, digest, st, b, c, s);\n", "")], forge(T22, "test_valueMismatch_BadCreditSigma"), "test_valueMismatch_BadCreditSigma"),
        ("wh-key-from-calldata", [(PLIB, KEY22, KEY22.replace("IUARegistry(ChainEnvCode.registry()).keyOf(recipient)", "z.auditorKey"))], forge(T22, "test_recipientKeyFromRegistry"), "test_recipientKeyFromRegistry"),
        ("wh-copy-rule-optional-half", [(PLIB, ": a != b) {", ": false) {")], forge(T22, "test_auditorCopyRules"), "test_auditorCopyRules"),
        ("wh-credit-record-not-stored", [(PLIB, REC22, "")], forge(T22, "test_acceptedPerAuditorMode"), "test_acceptedPerAuditorMode"),
        ("wh-memo-not-stored", [(PLIB, "        l.withdrawMemos[w.nullifier] = w.wMemo;\n", "        if (false) l.withdrawMemos[w.nullifier] = w.wMemo;\n")], forge(T22, "test_acceptedPerAuditorMode"), "test_acceptedPerAuditorMode"),
        ("wh-total-lowered-by-credit", [(PLIB, TOT22, TOT22.replace("-= w.fee;", "-= uint256(w.fee) + 1;"))], forge(T22, "test_acceptedPerAuditorMode"), "test_acceptedPerAuditorMode"),
    ],
    # Task 23: the ASP root (ZAP-0026) and its window (ZAP-0012); `asp-window-unbounded` keeps every root after the 30th
    # out of the ring, so the first 30 stay known for ever (controller call 26)
    "23": [
        ("asp-seq-unchecked", [(PLIB, "if (seq != l.aspSeq + 1) revert", "if (false) revert")], forge(T23, "test_setAspRootChecks"), "test_setAspRootChecks"),
        ("asp-zero-root-ok", [(PLIB, "if (root == 0 || uint256(root) >= R)", "if (uint256(root) >= R)")], forge(T23, "test_setAspRootChecks"), "test_setAspRootChecks"),
        ("asp-window-unbounded", [(PLIB, PUSH23, "        if (l.aspSeq < WINDOW) l.aspRoots[l.aspSeq] = root;\n        l.aspSeq = seq;\n")], forge(T23, "test_rootLeavesWindowAfterThirty"), "test_rootLeavesWindowAfterThirty"),
        ("asp-unwritten-known", [(PLIB, "_inWindow(l.aspRoots, l.aspSeq, aspRoot)", "_inWindow(l.aspRoots, WINDOW, aspRoot)")], forge(T23, "test_unwrittenSlotNeverKnown"), "test_unwrittenSlotNeverKnown"),
    ],
    # Task 24: `poolExclude` (ZAP-0025): `freeze`'s pair, the window restart, the label kept, open under `PAUSE`; the
    # plan's `ex-debit-kept-on-revert` is not expressible in the EVM (recorded, not counted; controller call 27)
    "24": [
        ("ex-holder-check-only", [(ZL, USE24, "        _holderOnChain(GovernanceBits.FREEZE, chainUid_);\n")], forge(T24, "test_authority_FeatureNotSet"), "test_authority_FeatureNotSet"),
        ("ex-use-check-only", [(ZL, USE24, USE24.replace("_holderOnChain(GovernanceBits.FREEZE, chainUid_)", "_govSubject()"))], forge(T24, "test_authority_siblingChainWord"), "test_authority_siblingChainWord"),
        ("ex-window-not-restarted", [(PLIB, RST24, "        l.assocRoots[l.assocWindow % WINDOW] = root;\n        ++l.assocWindow;\n")], forge(T24, "test_excludedLabelCannotWithdraw"), "test_excludedLabelCannotWithdraw"),
        ("ex-label-removed-from-list", [(PLIB, "        (d.excluded, d.excludeRef) = (true, ref);\n", "        (d.excluded, d.excludeRef) = (true, ref);\n        l.depositLabels[d.depositIndex] = 0;\n")], forge(T24, "test_readerRebuildsTreeFromPages"), "test_readerRebuildsTreeFromPages"),
        ("ex-pause-checked", [(ZL, USE24, USE24 + "        _regPoolPause();\n")], forge(T24, "test_openUnderPause"), "test_openUnderPause"),
    ],
    # Task 25: the token against the merged router (tests only; mutants on the token): the swap is read by the fresh op
    # (the decode test reads the row's label and ref through the ABI and the token's word check, which a swap inside the
    # token does not change; controller call 28)
    "25": [
        ("ex-params-swapped", [(ZL, EXC25, EXC25.replace("(label, ref,", "(ref, label,"))], forge(T25, "test_relayedVectorDigestAndDecode|test_relayedFreshOpLandsOnRealToken"), "test_relayedFreshOpLandsOnRealToken"),
        ("ex-holder-check-only", [(ZL, USE24, "        _holderOnChain(GovernanceBits.FREEZE, chainUid_);\n")], forge(T25, "test_relayedAuthoritySet"), "test_relayedAuthoritySet"),
    ],
    # Task 26: the ordered pages, the relay table and the ABI (ZAP-0066, ZAP-0084); the plan's `abi-exclude-on-plain-face`
    # is the generated face's stub (a JSON row alone changes no bytecode until the generator runs; controller call 29)
    "26": [
        ("vw-page-skips-excluded", [(PLIB, LBL26, "            labels[i] = l.deposits[l.depositLabels[from + i]].excluded ? bytes32(0) : l.depositLabels[from + i];\n")], forge(T26, "test_pagesInOrder"), "test_pagesInOrder"),
        ("vw-spends-without-credit", [(PLIB, "            spends[i].credit = poolCredit(nf);\n", "")], forge(T26, "test_recoveryNeedsNoKeyedRead"), "test_recoveryNeedsNoKeyedRead"),
        ("vw-page-clamped", [(PLIB, SPB26, SPB26.replace("revert IOpenFactory.PageTooLarge(n);", "n = uint32(MAX_PAGE);"))], forge(T26, "test_pageBound"), "test_pageBound"),
        ("sel-pool-entry-on-mtx-list", [(ZL, UA26, UA26 + " || sel == IZetherPool.mtxPoolWithdraw.selector")], forge(T26, "test_noPoolSelectorOnAllowLists"), "test_noPoolSelectorOnAllowLists"),
        ("abi-exclude-on-plain-face", [(NZ, AL26, EX26 + AL26)], forge(T26, "test_plainFaces_haveNoPoolExclude|test_everyEntryDeclaredOnItsKinds"), "test_plainFaces_haveNoPoolExclude"),
        ("sel-audit-row-dropped", [(NZRA, AUD26, "")], forge(TSA, "test_zetherPoolRowsAsZap0084|test_everySelectorIsClassified"), "test_zetherPoolRowsAsZap0084"),
    ],
    # controller call 32: the split by flow (ZetherPoolSpendLib); a spend entry sent to the wrong library, the library
    # dropped from the kinds' link closure
    "split": [
        ("split-spend-wrong-lib", [(ZL, CHKS, CHKS.replace("_lib(address(ZetherPoolSpendLib)", "_lib(address(ZetherPoolLib)"))], forge(TWD, "test_bothLegsAccepted"), "test_bothLegsAccepted"),
        ("split-closure-dropped", [(CAT, CATS, ""), (CAT, "(zth ? 4 : 0)", "(zth ? 3 : 0)")], forge(TLC, "test_envLibsEqualLinkClosure|test_linkClosureWithRegulatedLib"), "test_envLibsEqualLinkClosure"),
    ],
    # Task 27: the pool ledger's invariants (ZAP-0014); three mutants of earlier tasks run again, killed by the shield
    # pool's backing, and the handler's own check without the live notes
    "27": [
        ("wd-fee-not-subtracted", [(PLIB, "z.totalShielded -= uint256(w.amount) + w.fee;", "z.totalShielded -= uint256(w.amount);")], forge(T27, "invariant_shieldPoolBacksTotal"), "invariant_shieldPoolBacksTotal"),
        ("rq-public-total-not-lowered", [(PLIB, "            z.totalShielded -= amount;\n", "")], forge(T27, "invariant_shieldPoolBacksTotal"), "invariant_shieldPoolBacksTotal"),
        ("dp-total-not-raised", [(PLIB, "        ZetherLib.$().totalShielded += denomination;\n", "")], forge(T27, "invariant_shieldPoolBacksTotal"), "invariant_shieldPoolBacksTotal"),
        ("inv-live-notes-left-out", [(TINV, CONS27, CONS27.replace(" + liveAll,", ","))], forge(T27, "invariant_poolConserves"), "invariant_poolConserves"),
    ],
    # Task 35: the inner fee's beneficiary under an unshield's recipient rule (CTR-ZTH-0005's Change of 2026-12-08)
    # Task 31: Step 0's release form of the entry generators; the deploy's two (Steps 1-4)
    "31": [
        (
            "rel-entries-test-string",
            [(VEC, "            srs: powers.srs().map_err(|e| format!(\"{e:?}\"))?,\n            label: \"release\",",
              "            srs: Keys::test()?.srs,\n            label: \"release\",")],
            REL31_INT,
            "not its release key",
        ),
        (
            "rel-transcript-unpinned",
            [(VEC, "    if digest != setup::POOL_TRANSCRIPT_SHA256 {\n        return Err(format!(\"NOT_RELEASE",
              "    if false {\n        return Err(format!(\"NOT_RELEASE")],
            REL31_INT,
            "a changed transcript accepted",
        ),
        (
            "rel-keys-unchecked",
            [(VEC, "    if on_disk != keys_file.as_bytes() {\n        return Err(\"MISMATCH keys-release.json\".into());",
              "    if on_disk.is_empty() && false {\n        return Err(\"MISMATCH keys-release.json\".into());")],
            REL31_INT,
            "the plain release accepted a changed key row",
        ),
        (
            "rel-used-key-unchecked",
            [(VEC, "        self.checked(id)?;\n", "")],
            REL31_INT,
            "a changed key row accepted",
        ),
        (
            "rel-first-key-only",
            [
                (VEC, "            e.insert(k.pair(id)?);\n        }\n        let (pk, vk) = &keyset[&id];\n        let mut tree = Tree::new();\n        let leaves",
                 "            e.insert(k.pair(file.ids[0])?);\n        }\n        let (pk, vk) = &keyset[&id];\n        let mut tree = Tree::new();\n        let leaves"),
                (VEC, "            e.insert(k.pair(id)?);\n        }\n        let (pk, vk) = &keyset[&id];\n        let mut token",
                 "            e.insert(k.pair(16)?);\n        }\n        let (pk, vk) = &keyset[&id];\n        let mut token"),
            ],
            REL31_KEY,
            "withdraws key 4:",
        ),
        (
            "dep-skip-digest-pin",
            [(DEP31, "        _checkPoolRelease(IZetherPoolVerifier(pool));\n", "")],
            forge("test/zether/ZetherDeploy.t.sol", "test_deployRefusesTestKeyPoolSet"),
            "next call did not revert",
        ),
        (
            "dep-skip-fit-check",
            [(DEP31, "            if (txGas > txGasCap || txGas + state > block_) {", "            if (false) {")],
            forge("test/zether/ZetherDeploy.t.sol", "test_gasRowsFit"),
            "next call did not revert",
        ),
    ],
    # Task 32: the pool's SDK gas rows; the relayed exclusion's row (its measurement's target left at Part S's stub: the
    # stub's call sits on EIP-7976's calldata floor, which the row's measurement refuses before its pin)
    "32": [
        (
            "gas-row-calldata-unsubtracted",
            [("smartcontracts/evm/test/gas/SdkGasConfZetherPool.sol", "    regular = g.gasTotalUsed - 15_000 - c;", "    regular = g.gasTotalUsed - 15_000;")],
            forge("test/zether/pool/PoolRagequit.t.sol", "test_sdkGas_ragequit"),
            "zether_mtxPoolRagequit_fresh_public_regular",
        ),
        (
            "gas-row-state-dropped",
            [("smartcontracts/evm/test/gas/SdkGasConfZetherPool.sol", "    state = uint256(int256(g.gasStateUsed));", "    state = 0;")],
            forge("test/zether/pool/PoolAsp.t.sol", "test_sdkGas_aspRoot"),
            "zether_mtxPoolSetAspRoot_fresh_first_state",
        ),
        (
            "gas-relayed-exclude-stub-target",
            [
                (GRZ, 'import {sgReadKey} from "./SdkGasOps.sol";\n', 'import {sgReadKey} from "./SdkGasOps.sol";\nimport {PoolExcludeGasStub} from "../governance/PoolExcludeStub.sol";\n'),
                (GRZ, "        bytes memory cd = _call(xtok);\n", "        bytes memory cd = _call(address(new PoolExcludeGasStub()));\n"),
                (GRZ, "(bytes32[32] memory sib,) = _tree(_leavesOf(t, 100), 0);", "(bytes32[32] memory sib,) = _tree(_leavesOf(xtok, 100), 0);"),
                (GRZ, "(bytes32 label, bytes32 u) = (_labelOf(t, 0), EnvKit.codeUidOf(t));", "(bytes32 label, bytes32 u) = (_labelOf(xtok, 0), EnvKit.codeUidOf(t));"),
            ],
            forge("test/gas/SdkGasRouterZetherPool.t.sol", "test_gas_relayedZetherPoolExclude_realToken"),
            "the calldata floor bound the total",
        ),
        # ZAP-0048's integrated maximum and worst-case root scan: the row measured under the last-slot key is the slot-2 one
        (
            "gas-integrated-root-not-last",
            [(TINT, '_gasRow("zether_mtxPoolWithdrawHidden_fresh_integrated_last_slot", 0, 29);', '_gasRow("zether_mtxPoolWithdrawHidden_fresh_integrated_last_slot", 1, 29);')],
            forge("test/zether/pool/PoolWithdrawIntegrated.t.sol", "test_sdkGas_integrated"),
            "the row's note root at the slot",
        ),
        # Codex R2-5's two pending states: the public-amount credit before the pendC-only row dropped; row 2's hidden credit
        # before the fully populated row dropped
        (
            "gas-pendc-only-not-set",
            [(TWH, "        NormalZetherToken(htok[2]).mtxShield(ZetherTypes.UA.unwrap(alice.ua), 1);\n", "")],
            forge("test/zether/pool/PoolWithdrawHidden.t.sol", "test_sdkGas_withdrawHiddenPending"),
            "pendC before the credit",
        ),
        (
            "gas-pending-full-not-set",
            [(TWH, "        _send(_hrow(3));\n        _pendingIs(htok[2], true, true);\n", "        _pendingIs(htok[2], true, true);\n")],
            forge("test/zether/pool/PoolWithdrawHidden.t.sol", "test_sdkGas_withdrawHiddenPending"),
            "pendC before the credit",
        ),
    ],
    "35": [
        (
            "fee-beneficiary-zether-check-restored",
            [(LIB, FEE35, FEE35.replace("private pure", "private view").replace(ZERO35, ZERO35 + "        _requireRegistered(c, beneficiary);\n"))],
            forge(T35, "test_paid_nativeId_everyEntry"),
            "AccountNotRegistered",
        ),
        (
            "fee-beneficiary-payee-check-dropped",
            [(ZL, "        if (beneficiary != 0) _requireRecipient(beneficiary);\n", "        beneficiary;\n")],
            forge(T35, "test_refused_shieldPool_everyEntry|test_refused_unregisteredDerivedUa_everyEntry"),
            "the fee to it is refused",
        ),
        (
            "fee-zero-beneficiary-pays",
            [(LIB, ZERO35, ZERO35.replace("return 0;", "return c.fee;"))],
            forge(T35, "test_zeroBeneficiary_paysNothing_everyEntry"),
            "zero beneficiary refused",
        ),
        (
            "inv-fee-to-native-id-refused",
            [(LIB, FEE35, FEE35.replace("private pure", "private view").replace(ZERO35, ZERO35 + "        _requireRegistered(c, beneficiary);\n"))],
            forge(T27, "test_handlerReachesTheHiddenDeposit"),
            "the fee to a native id",
        ),
    ],
    "36": [
        (
            "op-group-not-scheduled",
            [("smartcontracts/evm/script/onchain/sched.py", '    "zetherpool",  # zether-pool L2 Task 36', '    # "zetherpool",  # zether-pool L2 Task 36')],
            "python3 -I smartcontracts/evm/script/onchain/sched.py self-test",
            "GROUP_UNKNOWN: 'zetherpool' is not a matrix group",
        ),
        (
            "op-neg-expects-other",
            [(ZPG, "            abi.encodeWithSelector(IZetherPool.UnknownRoot.selector),\n",
              "            abi.encodeWithSelector(IZetherPool.NullifierSpent.selector),\n")],
            ONCHAIN36,
            "BAD negative negative withdraw: an unknown root",
        ),
        (
            "op-verifiers-pool-unflipped",
            [(VFY, "            pr = proof[:-1] + bytes([proof[-1] ^ 1]) if flip else proof\n", "            pr = proof\n")],
            ONCHAIN36,
            "BAD zether-pool ZetherPoolVerifier.verify circuit 0 flipped",
        ),
        (
            # label 0 excluded by the issuer, not through the router: the same state, the router's entry never called
            "op-relayed-exclude-dropped",
            [(ZPG, "        (bool ok,) = gr.call(_routerExclude(l[0]));\n",
              "        (bool ok,) = address(fw).call(_fwExclude(pt, l[0], _uidOf(pt)));\n")],
            ONCHAIN36.replace(
                "rm -rf $M; exit $r",
                "python3 -I script/onchain/coverage.py note --net local | grep mtxZetherPoolExclude; rm -rf $M; exit $r",
            ),
            "NO REASON RECORDED",
        ),
        (
            # P's withdraw proved for another token: refused where the script compares `ctx` with the library's, before the
            # call the plan expected to fail (`BadProof`)
            "op-fixture-other-token",
            [(ZPP, '_f("circuitId", vm.toString(w.circuitId)), _f("token", _qs(vm.toString(w.t))));',
              '_f("circuitId", vm.toString(w.circuitId)), _f("token", _qs(vm.toString(address(uint160(w.t) ^ 1)))));')],
            ONCHAIN36,
            "ctx is not the library's",
        ),
    ],
    # Task 36, the slices of tokens L (the auditor link), A (NAMED_ASP) and D (CHAIN_DERIVED, the exclusions)
    "36lad": [
        (
            "op-link-off",
            [(ZPG, "(ys[AUD_USER], 2, true)", "(ys[AUD_USER], 2, false)")],
            ONCHAIN36,
            "L: the linked withdraw",
        ),
        (
            "op-link-neg-expects-other",
            [(ZPG, "            abi.encodeWithSelector(IZetherPool.AuditorLinkRequired.selector),\n",
              "            abi.encodeWithSelector(IZetherPoolVerifier.BadProof.selector),\n")],
            ONCHAIN36,
            "BAD negative negative withdraw: no link on a link-on token",
        ),
        (
            "op-asp-root-unposted",
            [(ZPG, "        IZetherPool(pt).mtxPoolSetAspRoot(root, 1, vub, auth);\n", "")],
            ONCHAIN36,
            "poolAspRoots: the posted root",
        ),
        (
            "op-d-grant-two-uses",
            [(ZPG, "(g.max, g.maxUses) = (type(uint128).max, 1);", "(g.max, g.maxUses) = (type(uint128).max, 2);")],
            ONCHAIN36,
            "BAD negative negative relayed exclusion",
        ),
        (
            "op-d-router-other-signer",
            [(ZPG, "vm.sign(pk_, _routerDigest(", "vm.sign(PAYER_PK, _routerDigest(")],
            ONCHAIN36,
            "D: the relayed exclusion",
        ),
    ],
    # Task 36, the slice of token P's hidden side (ZetherPool.s.sol `_hiddenSide`, ZetherPoolProofs.sol `_proveAny`)
    "36p": [
        (
            # the proved withdraw sent to bob instead (the prover refuses a key that is not the recipient's)
            "op-hidden-credit-other-recipient",
            [(ZPG, '        (ok,) = pt.call(_withdrawData(c));\n        require(ok, "the hidden withdraw");',
              '        c.h.recipient = uas[1];\n        (ok,) = pt.call(_withdrawData(c));\n        require(ok, "the hidden withdraw");')],
            ONCHAIN36,
            "script failed: the hidden withdraw",
        ),
        (
            "op-hidden-neg-expects-other",
            [(ZPG, '            abi.encodeWithSelector(IZetherPool.NullifierSpent.selector),\n            "negative hidden withdraw',
              '            abi.encodeWithSelector(IZetherPoolVerifier.BadProof.selector),\n            "negative hidden withdraw')],
            ONCHAIN36,
            "BAD negative negative hidden withdraw: a replay",
        ),
    ],
    # review fix round 1 (scratchpad FIX-BRIEF): one mutant per P2 fix, each killed by its own red test
    "r1": [
        (
            "s1-set-asp-root-raw-forward",
            [(WZT, "    function mtxPoolSetAspRoot(bytes32, uint64, uint64, IUARegistry.UASig calldata) external {\n        _forward(_MO);\n",
              "    function mtxPoolSetAspRoot(bytes32, uint64, uint64, IUARegistry.UASig calldata) external {\n        _forwardRaw(_MO);\n")],
            forge(T23, "^test_setAspRootReentryRefused\\("),
            "next call did not revert as expected",
        ),
        (
            "s4-fit-without-overhead",
            [(DBS, "            uint256 txGas = regular + overhead;\n", "            uint256 txGas = regular;\n")],
            forge("test/zether/ZetherDeploy.t.sol", "^test_gasRowsFit\\("),
            "next call did not revert as expected",
        ),
        (
            "s8-order3-143-bytes",
            [(PV, 'hex"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";', 'hex"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";')],
            forge(T11, "^test_probeRefusesAMsmWithoutTheSubgroupCheck\\("),
            "a G1MSM refusal call taken",
        ),
        (
            "e2-no-nested-bound",
            [(PLIB, "        if (\n            (t.sealedMemo.length | delivery.kemCt.length | delivery.sealedNote.length | delivery.creatorMemo.length)\n"
                    "                    >> 64 != 0\n        ) {\n            revert IZetherPool.DeliveryMalformed();\n        }\n", "")],
            forge(T18, "^test_reLaidDeliveryFieldIntoTheTailRefused\\("),
            "the calldata bound, before any digest or signature check",
        ),
        (
            # the refusal is `pool_struct`'s since zether-pool L3 Task 16 (every key, the router's exclusion beside the four)
            "s6-native-signs-pool-structs",
            [(POL, '        "ZetherPoolDepositPublic"\n            | "ZetherPoolDepositHidden"\n            | "ZetherPoolRagequit"\n'
                   '            | "ZetherPoolAspRoot"\n            | "UAZetherPoolExclude"\n',
              '        "UAZetherPoolExclude"\n')],
            "cd clients/ua-rs && ../../scripts/capped cargo test --locked --offline -j2 --test sign_scaas native_key_refuses_the_pool_structs",
            "on an `Ok` value",
        ),
        (
            "s7-clientkeys-purpose-missing",
            [(ZJS, '  "zether-pool",\n', '  "zether-pool-x",\n')],
            "cd clients/clientkeys && ../../scripts/capped node --test --test-name-pattern 'zether-pool' test/zether.test.js",
            "a Zether UA does not sign purpose zether-pool",
        ),
        # s7-prover-purpose-missing is gone: zether-pool L3 Task 16 (R3-4) turned its rule round, the prover's `uaSig` refuses
        # `zether-pool` now; the opposite mutant guards that in runs/mutants/zether-pool-l3/16.py
        (
            # re-review R1-2: the relay E-2 names, on row 6 (the signed memo ends with the separator's first byte)
            "r12-relay-no-nested-bound",
            [(PLIB, "        if (\n            (t.sealedMemo.length | delivery.kemCt.length | delivery.sealedNote.length | delivery.creatorMemo.length)\n"
                    "                    >> 64 != 0\n        ) {\n            revert IZetherPool.DeliveryMalformed();\n        }\n", "")],
            forge(T18, "^test_reLaidMemoEndingInTheSeparatorByteRefused\\("),
            "accepted one byte short",
        ),
        (
            # re-review R1-3: a smaller row with long calldata outgrows the largest-entry row on the deploy's sums
            "r13-long-calldata-row",
            [(ZTJ, '  "zether_mtxPoolDepositPublic_fresh_all_first_calldata": 772,\n',
              '  "zether_mtxPoolDepositPublic_fresh_all_first_calldata": 230000,\n')],
            forge("test/zether/ZetherDeploy.t.sol", "^test_poolGasFitRowsAreTheLargest\\("),
            "zether_mtxPoolDepositPublic_fresh_all_first: transaction gas",
        ),
    ],
}


_SHARED = (
    "_tailWord _ctx _withdrawCtxDigest _keyBases _set _withdrawId _withdrawHiddenCtxDigest _isO _verifyCreditSigma "
    "_verifyOpeningPok _dom _ragequitStatement _ragequitSigned _ragequitId _rootKnown _deliveryEmpty _checkDelivery "
    "_inWindow _verifyAuditorLink _insert _storeDelivery"
).split()


def _spent(t):
    import re

    t = re.sub(r"(?<![\w.])(" + "|".join(_SHARED) + r")\(", r"ZetherPoolLib.\1(", t)
    # the library's constants too (a moved edit's new text naming `WINDOW` does not compile in ZetherPoolSpendLib)
    return re.sub(r"(?<![\w.])WINDOW\b", "ZetherPoolLib.WINDOW", t)


def _hooked(x):
    """A pool body's text as `ZetherPoolLayer` has it (second auditor, step A): the token's functions by their hooks; the subject
    without the chain word's check, which no hook gives, as the check on the token's own word."""
    x = x.replace("_govSubject()", "_holderOnChain(GovernanceBits.FREEZE, ChainEnvCode.chainUid())")
    return re.sub(
        r"(?<![\w.])_(holderOnChain|separator|registry|reg[A-Z]\w*|requireBeneficiary|withdrawPayees|relayerPayee|poolMove|fromPool|env|lib)\(",
        lambda m: "_zp" + m[1][0].upper() + m[1][1:] + "(",
        x,
    )


def _follow(lists):
    for ms in lists.values():
        for k, (name, edits, *rest) in enumerate(ms):
            out = []
            for f, o, n in edits:
                if f == PLIB and o not in Path(PLIB).read_text() and _spent(o) in Path(SPL).read_text():
                    f, o, n = SPL, _spent(o), _spent(n)
                elif f == ZL and "ZetherPoolLib.withdraw" not in Path(ZL).read_text():
                    # both texts: an edit whose anchor stayed may still insert a pre-split line (wd-verify-before-root-scan)
                    for a, b in (("_lib(address(ZetherPoolLib), ZetherPoolLib.", "_lib(address(ZetherPoolSpendLib), ZetherPoolSpendLib."),
                                 ("ZetherPoolLib.withdraw", "ZetherPoolSpendLib.withdraw")):
                        o, n = o.replace(a, b), n.replace(a, b)
                if f == ZL and o not in Path(ZL).read_text() and _hooked(o) in Path(ZPL).read_text():
                    f, o, n = ZPL, _hooked(o), _hooked(n)
                out.append((f, o, n))
            ms[k] = (name, out, *rest)


_follow(TASKS)

def _all(mode):
    import mutants_lib as L

    if mode == "check":
        bad = [b for t, ms in TASKS.items() for b in L.check(ms)]
        print("\n".join(bad) or f"{sum(map(len, TASKS.values()))} mutants load in {len(TASKS)} tasks")
        return 1 if bad else 0
    failed = []
    # ZPL2_SKIP: tasks whose records were run on this same commit already (named in the sweep's summary)
    skip = os.environ.get("ZPL2_SKIP", "").split()
    for t, ms in TASKS.items():
        if t in skip:
            print(f"[mutants] all: task {t} skipped (ZPL2_SKIP: its record is of this commit)", flush=True)
            continue
        print(f"[mutants] all: task {t} ({len(ms)} mutants)", flush=True)
        if L.run(t, ms, None, "2026-12-05-zether-pool-l2") != 0:
            failed.append(t)
    print(f"[mutants] all: {len(TASKS)} tasks, failed: {' '.join(failed) or 'none'}")
    return 1 if failed else 0


if __name__ == "__main__":
    task = os.environ.get("ZPL2_TASK", "")
    if task == "all":
        sys.exit(_all(sys.argv[1] if len(sys.argv) > 1 else "check"))
    if task not in TASKS:
        sys.exit(f"ZPL2_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-05-zether-pool-l2")
