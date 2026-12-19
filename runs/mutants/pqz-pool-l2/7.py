# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 7's mutants (plan 2026-12-05-pqz-anonymity-l2): what `initialize` fixes on a pool token (PQP-0003, PQP-0005):
the sink key's check, its seed and the env's sink slot, `π`, `poolPsid`, the empty roots, the withdraw form,
`poolAssocStep()`'s read (controller call 12); the PQZ kinds' `validateEnv`. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

INIT = "smartcontracts/evm/src/pqz/pool/PqzPoolInitLib.sol"
STORE = "smartcontracts/evm/src/pqz/pool/PqzPoolStore.sol"
STATE = "smartcontracts/evm/src/pqz/PqzStateLib.sol"
T = "test/pqz/pool/PqzPoolInit.t.sol"
CHECK = "if (!PqzPoolStore.sinkMatches(uid, ptr)) revert IPqzPool.PoolSinkKeyMismatch();"
MERGED = "p.associationMode == 0 && !p.auditorLink && p.hashMatrix == 0 && !offchain && PqzSet.POOL_MERGED_WITHDRAW"
WORD = "if and(ok, eq(returndatasize(), 0x20)) { w := mload(0) }"  # `_word`: both reads of `_assocStep`
FLAG_SET = "n2560-kmax16384"  # the pool set whose POOL_MERGED_WITHDRAW is false


def init(name, old, new, test, path=INIT):
    return (name, [(path, old, new)], forge(T, test, "pqz/pool"), test)


def at_set(name, old, new, test, s, path=INIT):
    """At another set's lane (the work tree's mutated sources copied in; at-set.sh installs that set's PqzSet.sol)."""
    return (
        name,
        [(path, old, new)],
        f"smartcontracts/evm/script/pqz/at-set.sh {s} test --match-path {T} --match-test {test}",
        test,
    )


MUTANTS = [
    # the plan's list
    init("sink-check-dropped", CHECK, "PqzPoolStore.sinkMatches(uid, ptr);", "test_init_pointerOtherBytes_reverts"),
    init(
        "sink-seed-uses-set-digest",
        "chainUid, keccak256(bytes(PqzSet.NAME))));",
        "chainUid, PqzSet.SET_DIGEST));",
        "test_sinkSeedAndKey_rows",
        STORE,
    ),
    init(
        "sink-codesize-only",
        'return ptr.codehash == keccak256(bytes.concat(hex"00", sinkKey(sinkSeed(chainUid))));',
        "return ptr.code.length == 1 + 8 * PqzSet.N && chainUid != 0;",
        "test_init_pointerOtherChainsKey_reverts",
        STORE,
    ),
    init("form-ignores-link", MERGED, MERGED.replace("!p.auditorLink && ", ""), "test_withdrawForm_table"),
    init("form-ignores-matrix", MERGED, MERGED.replace("p.hashMatrix == 0 && ", ""), "test_withdrawForm_table"),
    init("form-ignores-offchain", MERGED, MERGED.replace(" && !offchain", ""), "test_withdrawForm_table"),
    init("form-ignores-assoc", MERGED, MERGED.replace("p.associationMode == 0 && ", ""), "test_withdrawForm_table"),
    at_set(
        "form-ignores-merged-flag",
        "&& PqzSet.POOL_MERGED_WITHDRAW;",
        ";",
        "test_withdrawForm_readsFlagNotName",
        FLAG_SET,
    ),
    init("assocstep-constant-1", "uint8 step = _assocStep(registry);", "uint8 step = 1;", "test_assocStep_readRows"),
    init(
        "assocstep-no-verifier-reads-1",
        "if (v == 0 || v >> 160 != 0) return 2;",
        "if (v == 0 || v >> 160 != 0) return 1;",
        "test_assocStep_readRows",
    ),
    init(
        "assocstep-failed-call-reads-1",
        WORD,
        WORD + "\n            if iszero(ok) { w := 1 }",
        "test_assocStep_readRows",
    ),
    init(
        "assocstep-zero-word-reads-1",
        WORD,
        WORD.replace("mload(0) }", "mload(0) if iszero(w) { w := 1 } }"),
        "test_assocStep_readRows",
    ),
    init(
        "assocstep-read-when-not-chain-derived",
        "if (p.associationMode == CHAIN_DERIVED) {",
        "if (true) {",
        "test_assocStep_zero_whenNotChainDerived_noRegistryRead",
    ),
    init(
        "sink-index-unguarded",
        "address ptr = ChainEnvCode.dep(ENV_PQZ_POOL_SINK);",
        "address ptr = ChainEnvCode.decode().deps[ENV_PQZ_POOL_SINK];",
        "test_poolOn_oneDepEnv_reverts",
    ),
    # the rest of what initialize fixes, and the env rule
    init("pi-not-stored", "l.pi[i] = uint64(pi[i]);", "l.pi[i] = 0;", "test_init_acceptsMatchingPointer"),
    init(
        "psid-ignores-matrix",
        "l.psid = p.hashMatrix == 0 ? PqzSet.PQZH_POOL_ID_MDS : PqzSet.PQZH_POOL_ID_P2;",
        "l.psid = PqzSet.PQZH_POOL_ID_MDS;",
        "test_poolPsid_followsHashMatrix",
    ),
    init("notes-root-not-pushed", "_pushEmpty(l.notes, p.hashMatrix);", "", "test_emptyRoots_pushed"),
    init(
        "assoc-root-not-pushed",
        "if (p.associationMode == CHAIN_DERIVED) _pushEmpty(l.assoc, p.hashMatrix);",
        "",
        "test_assocStep_readRows",
    ),
    init(
        "cauchy-step2-accepted",
        "if (step == 2 && p.hashMatrix == 0) revert",
        "if (false) revert",
        "test_chainDerived_cauchy_whereStep2_reverts",
    ),
    init(
        "pointer-read-when-off",
        "if (on) _build(l, p, offchain);",
        "_build(l, p, offchain);",
        "test_poolOff_readsNoPointer",
    ),
    init(
        "validateenv-three-deps",
        "d.length == 0 || d.length > 2 || hedera",
        "d.length == 0 || d.length > 3 || hedera",
        "test_validateEnv_oneOrTwoDeps",
        STATE,
    ),
]
