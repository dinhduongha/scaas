# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's fixes to the deployment (G-1 to G-5, G-9). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

S = "smartcontracts/evm/script/"
DB, SEND, WORDS, CLOSURE = (
    S + "DeployBase.sol",
    S + "DeploySend.s.sol",
    S + "pqz/PqzChainWords.sol",
    S + "PqzClosure.sol",
)
WL, KEYS, TAIL = S + "onchain/WrapLimits.s.sol", S + "onchain/PqzKeys.s.sol", S + "release_tail.py"
PINS = "smartcontracts/evm/test/vectors/pqz-pool-gas/n2304-kmax4096.json"
REL, GAS, ONCHAIN = (
    "test/pqz/pool/PqzPoolRelease.t.sol",
    "test/pqz/pool/PqzPoolGas.t.sol",
    "test/v2/OnchainClosure.t.sol",
)
READS, REFUSES, SENDS, HARNESS, FIT, COVER = (
    "test_deployReadsTheNodesPrecompile",
    "test_deployRefusesTheNodesRefusals",
    "test_deploySend_readsTheNodesPrecompile",
    "test_continuation_refusesAHarnessFactory",
    "test_deployChecksTheCreationFit",
    "test_rows_cover_PQP0120",
)


def m(name, f, old, new, test, path=REL, d="pqz/pool"):
    return (name, [(f, old, new)], forge(path, test, d), test)


def p(name, f, old, new, cmd, expect):
    return (name, [(f, old, new)], f"python3 -I {S}{cmd}", expect)


MUTANTS = [
    # G-1: the node's words in the script's EVM, and nothing loosened
    m("g1-deploy-asks-no-node", DB, "            if (deps[0] != address(0)) _pqzFromNode();", "           ", READS),
    m("g1-send-asks-no-node", SEND, "        _pqzFromNode();\n", "", SENDS),
    m("g1-stub-burns-nothing", WORDS, "        while (g - gasleft() < w.used) {}\n", "", READS),
    m("g1-stub-any-op", WORDS, "(op != 6 && op != 15) || ", "", READS),
    m("g1-stub-any-length", WORDS, "msg.data.length != 5 || ", "", READS),
    m("g1-stub-any-tail", WORDS, " || bytes5(msg.data) != bytes5(uint40(op) << 32)", "", READS),
    m("g1-failed-call-answered", WORDS, "            if iszero(mload(w)) { revert(0, 0) }\n", "", REFUSES),
    m("g1-any-length-a-word", WORDS, "mul(eq(mload(add(w, 0x20)), 0x20), 0x20)", "0x20", REFUSES),
    m(
        "g1-failed-rpc-no-precompile",
        WORDS,
        "if (r.length == 256) (w[0]",
        "if (r.length != 256) return;\n        (w[0]",
        REFUSES,
    ),
    # G-2, G-3
    m("g2-harness-factory-continued", DB, "!PqzSet.HAS_POOL || b.deps.length == 2,", "true,", HARNESS),
    m("g3-fit-unchecked", DB, "            _checkPqzCreationFit();\n", "", FIT),
    m(
        "g3-row-of-kind13-dropped",
        DB,
        '"pqz_pool_createToken_fresh_k12", "pqz_pool_createToken_fresh_k13"',
        '"pqz_pool_createToken_fresh_k12", "pqz_pool_createToken_fresh_k12"',
        FIT,
    ),
    # G-4: the table's completeness
    m("g4-creation-row-missing", PINS, '"pqz_pool_createToken_fresh_k5_tx"', '"x_k5_tx"', COVER, GAS),
    m(
        "g4-twin-row-missing",
        PINS,
        '"pqz_pool_mtxPoolDepositHidden_UAEnvelope_k4_offchain_mds_all_A0C1L0U1_tx"',
        '"x_twin_tx"',
        COVER,
        GAS,
    ),
    # G-9: the harnesses' closure, the bundle's harness in the publishers' inventory
    m(
        "g9-wraplimits-old-closure",
        WL,
        "withRegulatedLib(pqzLibs(true)) : pqzLibs(true)",
        "pqzLibs(true) : pqzLibs(true)",
        "test_wrapLimits_pinsTheReleaseClosure",
        ONCHAIN,
        "v2",
    ),
    m(
        "g9-keys-not-underlying",
        KEYS,
        "pqzLibs(k_ == 5 || k_ == 13)",
        "pqzLibs(k_ == 5)",
        "test_pqzKeys_pinsTheReleaseClosure",
        ONCHAIN,
        "v2",
    ),
    m(
        "g9-closure-drops-a-pool-library",
        CLOSURE,
        "    l[n + 11] = address(PqzPoolViewLib);",
        "    l[n + 11] = address(PqzPoolExitLib);",
        "test_pqzKeys_pinsTheReleaseClosure",
        ONCHAIN,
        "v2",
    ),
    p(
        "g9-bundle-unchecked",
        "docker/e2e.py",
        "        E.PG.harness_env(env[3])",
        "        pass",
        "test_publishers.py",
        "docker/e2e.py",
    ),
    # G-5: the release's constructor arguments from its own call
    p("g5-init-code-as-implargs", TAIL, "word(4 * 32)", "word(3 * 32)", "pqz/test_e2e_linked.py", "test_release_tail"),
    p(
        "g5-no-factory",
        TAIL,
        'int(factory, 16).to_bytes(32, "big")',
        "bytes(32)",
        "pqz/test_e2e_linked.py",
        "test_release_tail",
    ),
    p("g5-any-call", TAIL, "if h[:8] != SELECTOR:", "if False:", "pqz/test_e2e_linked.py", "test_release_tail"),
    p("g5-cut-short", TAIL, "if len(args) != n:", "if False:", "pqz/test_e2e_linked.py", "test_release_tail"),
]
