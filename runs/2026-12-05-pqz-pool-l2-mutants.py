#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L2 plan's mutant runner (docs/superpowers/plans/2026-12-05-pqz-anonymity-l2.md, Global Constraints): one list
per task, selected by POOL_TASK=<n>, on runs/mutants_lib.py (scripts/mutant_guard.py: a deadline per mutant, the restore on
every exit, a dirty target refused; ARCH-POS-23). Each mutant names the test that must kill it and that test's name as the
text its failing output must hold, so `killed elsewhere` counts as a survivor. A forge mutant runs in the mutants lane
(smartcontracts/evm/script/pqz/at-set.sh mutants), its forge through scripts/capped (`$CAPPED`, set here from the work tree,
so no machine path is written into the record); a node mutant runs its one test through scripts/capped.

  POOL_TASK=2 python3 runs/2026-12-05-pqz-pool-l2-mutants.py check | run [name...]

Record: runs/2026-12-05-pqz-pool-l2-<task>-mutants.txt; the full output in the git-ignored .log beside it. UNAUDITED tooling."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutants_lib as L  # noqa: E402

os.environ.setdefault("CAPPED", str(L.ROOT / "scripts" / "capped"))
os.environ.setdefault("CARGO_INCREMENTAL", "0")

RTR = "smartcontracts/evm/src/governance/GovernanceRouter.sol"
PIPE = "smartcontracts/evm/src/metatx/MtxPipelineLib.sol"
TYPED = "scaas-node/src/typed.rs"


def forge(path, test, d):
    """One forge test in the mutants lane, its compile set the test's directory."""
    return (
        f"smartcontracts/evm/script/pqz/at-set.sh mutants env FOUNDRY_TEST=test/{d} FOUNDRY_OUT=out/t-{d} "
        f'FOUNDRY_CACHE_PATH=cache/t-{d} "$CAPPED" forge test --match-path {path} --match-test {test}'
    )


def node(test):
    return f'cd scaas-node && "$CAPPED" cargo test -j 2 --lib -- {test} --exact'


GRPE = "test/governance/GovRouterPoolExclude.t.sol"
T2 = [
    (
        "router-path-hash-skips-member",
        [(RTR, "for (uint256 i; i < path.length; ++i) {\n            h[i]", "for (uint256 i = 1; i < path.length; ++i) {\n            h[i]")],
        forge(GRPE, "test_pqzExclude_forwardsNamedArgs", "governance"),
        "test_pqzExclude_forwardsNamedArgs",
    ),
    (
        "router-siblings-hash-of-31",
        [
            (
                RTR,
                "abi.encode(label, ref, keccak256(abi.encodePacked(siblings)), chainUid)",
                "abi.encode(label, ref, keccak256(_first31(siblings)), chainUid)",
            ),
            (
                RTR,
                "    // ------------------------------------------------------------------ the lists (round 3s",
                "    function _first31(bytes32[32] calldata s) private pure returns (bytes memory b) {\n"
                "        for (uint256 i; i < 31; ++i) b = bytes.concat(b, s[i]);\n    }\n\n"
                "    // ------------------------------------------------------------------ the lists (round 3s",
            ),
        ],
        forge(GRPE, "test_zetherExclude_forwardsNamedArgs", "governance"),
        "test_zetherExclude_forwardsNamedArgs",
    ),
    (
        "router-chainword-unsigned",
        [
            (
                RTR,
                "abi.encode(depositNo, ref, keccak256(abi.encodePacked(h)), chainUid)",
                "abi.encode(depositNo, ref, keccak256(abi.encodePacked(h)), CHAIN_UID)",
            )
        ],
        forge(GRPE, "test_exclude_siblingChainWord_refused", "governance"),
        "test_exclude_siblingChainWord_refused",
    ),
    (
        "router-forwards-other-selector",
        [(RTR, "abi.encodeWithSelector(T.POOL_EXCLUDE_PQZ_SELECTOR,", "abi.encodeWithSelector(T.POOL_EXCLUDE_ZETHER_SELECTOR,")],
        forge(GRPE, "test_pqzExclude_forwardsNamedArgs", "governance"),
        "test_pqzExclude_forwardsNamedArgs",
    ),
    (
        "router-relayer-in-digest",
        [
            (
                PIPE,
                "                    e.mode,\n                    _canon(e.mode, MetaTxLib.MODE_RESTRICT_RELAYER, e.relayer),",
                "                    e.mode,\n                    e.relayer,",
            )
        ],
        forge(GRPE, "test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm", "governance"),
        "test_relayedDigest_nonZeroRelayerAndFeeRecipient_equalsZeroedForm",
    ),
    (
        "guard-path-31-accepted",
        [(TYPED, "matches!(a.len(), 0 | POOL_PATH_LEN)", "matches!(a.len(), 0 | 31 | POOL_PATH_LEN)")],
        node("guard::tests::pool_exclude_path_is_empty_or_32"),
        "pool_exclude_path_is_empty_or_32",
    ),
    (
        "guard-path-33-accepted",
        [(TYPED, "matches!(a.len(), 0 | POOL_PATH_LEN)", "matches!(a.len(), 0 | POOL_PATH_LEN | 33)")],
        node("guard::tests::pool_exclude_path_is_empty_or_32"),
        "pool_exclude_path_is_empty_or_32",
    ),
    (
        "guard-siblings-31-accepted",
        [(TYPED, "        if a.len() != k {\n", "        if a.len() != k && a.len() + 1 != k {\n")],
        node("guard::tests::pool_exclude_siblings_are_32"),
        "pool_exclude_siblings_are_32",
    ),
]

IFT = "smartcontracts/evm/src/factory/IFactoryToken.sol"
MTB = "smartcontracts/evm/src/metatx/MetaTokenBase.sol"
PCF = "test/v2/PoolConfigField.t.sol"
T3 = [
    (
        "cfg-fields-swapped",
        [(IFT, "        PqzPoolConfig pqzPool;\n        ZetherPoolConfig zetherPool;\n", "        ZetherPoolConfig zetherPool;\n        PqzPoolConfig pqzPool;\n")],
        forge(PCF, "test_fieldOrder", "v2"),
        "test_fieldOrder",
    ),
    (
        "cfg-other-kind-unchecked",
        [(MTB, "                    || c.pqzOpening\n                    || !poolsEmpty(c))", "                    || c.pqzOpening\n                    || (poolsEmpty(c) && false))")],
        forge(PCF, "test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts", "v2"),
        "test_poolField_nonEmpty_onKindsWithoutThatDesign_reverts",
    ),
    (
        "cfg-zether-field-read-on-pqz",
        [(IFT, "(c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool), c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool))", "(c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool), uint8(0), zetherPoolFirstSet(c.zetherPool))")],
        forge(PCF, "test_zetherPool_mode2_onPqzKind_reverts", "v2"),
        "test_zetherPool_mode2_onPqzKind_reverts",
    ),
    (
        "cfg-pqz-field-read-on-zether",
        [(IFT, "(c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool), c.pqzPool.mode, pqzPoolFirstSet(c.pqzPool))", "(c.zetherPool.mode, zetherPoolFirstSet(c.zetherPool), uint8(0), pqzPoolFirstSet(c.pqzPool))")],
        forge(PCF, "test_pqzPool_mode2_onZetherKind_reverts", "v2"),
        "test_pqzPool_mode2_onZetherKind_reverts",
    ),
    (
        "cfg-custom-accepted-off-pqz",
        [(IFT, "    if (ownMode == 1) revert", "    if (ownMode == 1 && !pqz) revert")],
        forge(PCF, "test_ownField_custom_refusedBeforePoolRelease", "v2"),
        "test_ownField_custom_refusedBeforePoolRelease",
    ),
    (
        "cfg-custom-accepted-off-zether",
        [(IFT, "    if (ownMode == 1) revert", "    if (ownMode == 1 && pqz) revert")],
        forge(PCF, "test_ownField_custom_refusedBeforePoolRelease", "v2"),
        "test_ownField_custom_refusedBeforePoolRelease",
    ),
    (
        "cfg-mode-bound-dropped",
        [(IFT, "    if (ownMode > 2) revert IFactoryToken.PoolConfigInvalid(1);\n", "")],
        forge(PCF, "test_ownField_mode3_reverts", "v2"),
        "test_ownField_mode3_reverts",
    ),
    (
        "cfg-first-nonzero-skips-last-field",
        [(IFT, "    if (p.maxFee != 0) return 9;\n", "")],
        forge(PCF, "test_ownField_defaultOrOff_nonZeroField_reverts", "v2"),
        "test_ownField_defaultOrOff_nonZeroField_reverts",
    ),
    (
        "node-mode-defaults-to-zero",
        [
            (
                TYPED,
                "                o.get(n)\n                    .ok_or_else(|| anyhow!(\"BAD_PAYLOAD: {p}: missing\"))?,\n                &p,",
                "                o.get(n)\n                    .or_else(|| (n == \"mode\").then(|| &*Box::leak(Box::new(serde_json::json!(0)))))\n"
                "                    .ok_or_else(|| anyhow!(\"BAD_PAYLOAD: {p}: missing\"))?,\n                &p,",
            )
        ],
        node("typed::tests::token_config_without_mode_is_refused"),
        "token_config_without_mode_is_refused",
    ),
]

ROOM = "test/ua/UARegistryRoom.t.sol"
FACE = "smartcontracts/evm/src/ua/UARegistry.sol"
PAY = "smartcontracts/evm/src/ua/UARegistryPayLib.sol"
# Task 25-0 (the room): aux-decode-drops-field waits for 25c, where the field and AuxLib's decode of it arrive; at 25-0 the
# decode the byte identity guards is the moved bodies' (paylib-body-drops-field)
T25_0 = [
    (
        "paylib-body-drops-field",
        [(PAY, "            m.z = bytes32(UAStore.word(d, o + (t + 1) * size));\n", "")],
        forge(ROOM, "test_registrationOf_bytesEqualPreSplit", "ua"),
        "test_registrationOf_bytesEqualPreSplit",
    ),
    (
        "paylib-forwarder-wrong-lib",
        [(FACE, "_libView(address(UARegistryPayLib), UARegistryPayLib.keyOf.selector, 0);", "_libView(address(UARegistryAuxLib), UARegistryPayLib.keyOf.selector, 0);")],
        forge(ROOM, "test_everySelector_unchanged", "ua"),
        "test_everySelector_unchanged",
    ),
    (
        "paylib-code-unchecked",
        [(FACE, " || address(UARegistryPayLib).code.length == 0", "")],
        forge(ROOM, "test_payLib_missingCode_refused", "ua"),
        "test_payLib_missingCode_refused",
    ),
]

UAPK = "smartcontracts/evm/src/ua/UAPayKem.sol"
PK = "test/ua/PaymentKem.t.sol"
SDKREG = "test/gas/SdkGasRegistry.t.sol"
SDKGAS = "smartcontracts/evm/test/vectors/sdk_gas.json"
LATEST = "        return list.length == 0 ? 0 : uint64(list[list.length - 1]);\n"
HIGHEST = (
    "        uint256 m;\n        for (uint256 i; i < list.length; ++i) {\n            if (list[i] > m) m = list[i];\n"
    "        }\n        return uint64(m);\n"
)
FAM = "        if ((UAKinds.PAYMENT_KEM_FAMILIES >> f) & 1 == 0) revert IUARegistry.PaymentKemFamily(f);\n"

T25A = [
    (
        "pk-version-reusable",
        [(UAPK, "        if (UAStore.layout().payKemHash[ua][f][version] != 0) revert IUARegistry.UAKemVersion(ua, version);\n", "")],
        forge(PK, "test_versions_outOfOrder_sparse_writeOnce", "ua"),
        "test_versions_outOfOrder_sparse_writeOnce",
    ),
    (
        "pk-family-zero-ok",
        [(UAPK, FAM, FAM.replace("if (", "if (f != 0 && "))],
        forge(PK, "test_family0_and_unlisted_refused", "ua"),
        "test_family0_and_unlisted_refused",
    ),
    (
        "pk-family-unlisted-ok",
        [(UAPK, FAM, "        if (f == 0) revert IUARegistry.PaymentKemFamily(f);\n")],
        forge(PK, "test_family0_and_unlisted_refused", "ua"),
        "test_family0_and_unlisted_refused",
    ),
    (
        "pk-sig-not-stored",
        [(UAPK, "SSTORE2.writeChunks(bytes.concat(kemPk, sig))", "SSTORE2.writeChunks(kemPk)")],
        forge(PK, "test_msigSignature_40KB_storedAndReadWhole", "ua"),
        "test_msigSignature_40KB_storedAndReadWhole",
    ),
    (
        "pk-latest-is-highest",
        [(PAY, LATEST, HIGHEST)],
        forge(PK, "test_latest_isLastPublished_notHighest", "ua"),
        "test_latest_isLastPublished_notHighest",
    ),
    (
        "pk-purpose-chat",
        [(PAY, "UAKinds.PURPOSE_PAYMENT_KEM, rd, sig", "UAKinds.PURPOSE_KEM, rd, sig")],
        forge(PK, "test_writeChecks_inOrder", "ua"),
        "test_writeChecks_inOrder",
    ),
    (
        "pk-families-share-versions",
        [
            (UAPK, "UAStore.layout().payKemHash[ua][f][version] != 0", "UAStore.layout().payKemHash[ua][0][version] != 0"),
            (UAPK, "s.payKemHash[ua][f][version] = h;", "s.payKemHash[ua][0][version] = h;"),
        ],
        forge(PK, "test_perFamilyVersions_independent", "ua"),
        "test_perFamilyVersions_independent",
    ),
    (
        "pk-msig-members-unchecked",
        [(PAY, "            if (sig.members.length == 0) revert IUARegistry.UAUnauthorized(ua);\n", "")],
        forge(PK, "test_classicalMsig_refused", "ua"),
        "test_classicalMsig_refused",
    ),
    (
        "gas-row-family1-missing",
        [(SDKGAS, '  "payment-kem-family1_setPaymentKemKey_fresh_mldsa87": 10491389,\n', "")],
        forge(SDKREG, "test_gas_setPaymentKemKey_family1", "gas"),
        "test_gas_setPaymentKemKey_family1",
    ),
]

KINDS = "smartcontracts/evm/src/ua/UAKinds.sol"
PR = "test/ua/PaymentRequest.t.sol"
PRH = "                UA_PAYMENT_REQUEST_RECORD_TYPEHASH, ua, family, chainUid, token, seq, kemVersion, k, keccak256(aK)\n"

T25B = [
    (
        "pr-seq-unchecked",
        [(UAPK, "        if (seq != s.payReq[ua][f][token].length) revert IUARegistry.UAPaymentRequestSeq(seq);\n", "")],
        forge(PR, "test_requestChecks_inOrder", "ua"),
        "test_requestChecks_inOrder",
    ),
    (
        "pr-chain-unchecked",
        [
            (
                UAPK,
                "        if (chainUid != IUARegistry(address(this)).chainUid()) revert IUARegistry.UAPaymentRequestChain(chainUid);\n",
                "",
            )
        ],
        forge(PR, "test_requestChecks_inOrder", "ua"),
        "test_requestChecks_inOrder",
    ),
    (
        "pr-length-any",
        [(UAPK, "if (aK.length != (f == 1 ? 32 : 64))", "if (aK.length != 32 && aK.length != 64)")],
        forge(PR, "test_aK_32BytesFamily1_64BytesFamily2", "ua"),
        "test_aK_32BytesFamily1_64BytesFamily2",
    ),
    (
        "pr-digest-field-swapped",
        [(KINDS, PRH, PRH.replace("token, seq, kemVersion, k,", "token, k, kemVersion, seq,"))],
        forge(PR, "test_requestDigest_rows", "ua"),
        "test_requestDigest_rows",
    ),
    (
        "pr-digest-omits-family",
        [(KINDS, PRH, PRH.replace("ua, family, chainUid", "ua, chainUid"))],
        forge(PR, "test_requestDigest_rows", "ua"),
        "test_requestDigest_rows",
    ),
    (
        "gas-row-request-family1-missing",
        [(SDKGAS, '  "payment-request-family1_setPaymentRequest_fresh_mldsa87": 7815058,\n', "")],
        forge(SDKREG, "test_gas_setPaymentRequest_family1", "gas"),
        "test_gas_setPaymentRequest_family1",
    ),
]

# Task 25c: the payment KEM entries at registration (ZAP-54); aux-decode-drops-field's killer is
# test_registrationOf_oldFieldsEqualPreSplit from this commit on (the plan's 25-0 note)
REG = "smartcontracts/evm/src/ua/UARegistryRegLib.sol"
AUX = "smartcontracts/evm/src/ua/UARegistryAuxLib.sol"
PKR = "test/ua/PaymentKemRegister.t.sol"
T25C = [
    (
        "rk-entries-inside-pop",
        [
            (
                REG,
                "UAKinds.registrationHash(record, attrs.pqzPopHash));",
                "UAKinds.registrationHash(record, attrs.paymentKems.length == 0 ? attrs.pqzPopHash : bytes32(uint256(1))));",
            )
        ],
        forge(PKR, "test_entriesOutsidePop", "ua"),
        "test_entriesOutsidePop",
    ),
    (
        "rk-registrationof-returns-entries",
        [
            (
                AUX,
                "        if (kind == 0) return (kind, keyData, attrs, pop, pqzPop);\n",
                "        attrs.paymentKems = new bytes32[](1);\n        if (kind == 0) return (kind, keyData, attrs, pop, pqzPop);\n",
            )
        ],
        forge(PKR, "test_registrationOf_returnsEntriesEmpty", "ua"),
        "test_registrationOf_returnsEntriesEmpty",
    ),
    (
        "rk-two-per-family",
        [(REG, "            if ((seen >> f) & 1 != 0) revert IUARegistry.PaymentKemFamily(f);\n", "")],
        forge(PKR, "test_badEntry_revertsWholeRegistration", "ua"),
        "test_badEntry_revertsWholeRegistration",
    ),
    (
        "rk-refusal-does-not-revert-registration",
        [(REG, "        if (!abi.decode(ok, (bool))) revert IUARegistry.UAUnauthorized(ua);", "        if (!abi.decode(ok, (bool))) return;")],
        forge(PKR, "test_badEntry_revertsWholeRegistration", "ua"),
        "test_badEntry_revertsWholeRegistration",
    ),
    (
        "aux-decode-drops-field",
        [
            (
                AUX,
                "(attrs.pqzKey, attrs.pqzPopHash) = (SSTORE2.read(k.ptr), UAStore.layout().pqzPopHash[ua][0]);",
                "attrs.pqzPopHash = UAStore.layout().pqzPopHash[ua][0];",
            )
        ],
        forge(ROOM, "test_registrationOf_oldFieldsEqualPreSplit", "ua"),
        "test_registrationOf_oldFieldsEqualPreSplit",
    ),
]

TASKS = {"2": T2, "3": T3, "25-0": T25_0, "25a": T25A, "25b": T25B, "25c": T25C}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        raise SystemExit(f"POOL_TASK: one of {sorted(TASKS)}")
    L.main(task, TASKS[task], prefix="2026-12-05-pqz-pool-l2")
