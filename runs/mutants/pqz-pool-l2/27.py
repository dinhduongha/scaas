# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 27's mutants (PWR-0016, the publish order in the repository's harnesses; PQP-0004's release pin): the guard
(`script/pqz/PublishGuard.sol`, `DeployBase`'s use of it, `script/pqz/e2e.py`'s loop), the env-shape check of the on-chain
run's publishers, the inventory of every publisher, `mldsa_on_pqz.py`'s order and the release closure. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`guard-entered-without-pool` also sets the lane's `PqzSet.HAS_POOL` to false, the set without a pool, where its test
runs (as 24b's `publish-entered-without-pool`). `publisher-off-the-list` and `publisher-rust-off-the-list` add a line
naming the call to a file on no list (a script, a Rust file under a client's `src/`)."""

G = "smartcontracts/evm/script/pqz/PublishGuard.sol"
DB = "smartcontracts/evm/script/DeployBase.sol"
CLOSURE = "smartcontracts/evm/script/PqzClosure.sol"
SET = "smartcontracts/evm/src/pqz/PqzSet.sol"
E2E = "smartcontracts/evm/script/pqz/e2e.py"
PQ = "smartcontracts/evm/script/onchain/pq.py"
KEYS = "smartcontracts/evm/script/onchain/PqzKeys.s.sol"
MON = "smartcontracts/evm/script/onchain/mldsa_on_pqz.py"
T = "test/pqz/pool/PqzPoolRelease.t.sol"
INV = "python3 -I smartcontracts/evm/script/test_publishers.py"
E2ET = "python3 -I smartcontracts/evm/script/pqz/test_e2e_linked.py"
MONT = "python3 -I smartcontracts/evm/script/onchain/test_mldsa_on.py"


def m(name, edits, test, path=T, d="pqz/pool"):
    """A forge mutant: its edits, the one test that kills it."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, d), test)


def p(name, edits, cmd, expect):
    """A Python mutant: its edits, the stdlib test that kills it, the test's name in the failing output."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, cmd, expect)


OP6 = "            if (!_word(r, PqzSet.SELFTEST)) return ENV_VERIFIER_NO_PRECOMPILE;\n"
OP15_READ = (
    '            (ok, r) = PqzSafety.PQZ.staticcall(hex"0f00000000");\n            if (!ok) return PRECOMPILE_UNREAD;\n'
)
KIND5 = "        if (kind == 5 && verifier != address(0) && !keyOnLine(e.registry)) return KIND5_NO_PROVEN_KEY;\n"
ORDER = "    registry_pqz_key(pq, sd)\n    continuation(sd)\n    kinds_ok((5,))\n    confidential(pq, sd, sr)\n"

MUTANTS = [
    m(
        "deploy-sink-unchecked",
        (
            DB,
            "        require(\n            PublishGuard.sinkOk(ptr, uid),",
            "        require(\n            true || PublishGuard.sinkOk(ptr, uid),",
        ),
        "test_deployHelper_refusesWrongPointer",
    ),
    m(
        "deploy-publish-before-schedule",
        (G, "            if (!_word(r, PqzSet.POOL_SELFTEST)) return SCHEDULE_NOT_IN_FORCE;\n", ""),
        "test_publishOrder_refusedBeforeSchedule",
    ),
    m(
        "deploy-publish-no-precompile-pointer-only",
        (
            G,
            OP6,
            "            if (!_word(r, PqzSet.SELFTEST)) {\n"
            '                return sinkOk(e.deps[ENV_PQZ_POOL_SINK], chainUid) ? "" : SINK_POINTER;\n'
            "            }\n",
        ),
        "test_publishOrder_envVerifierNoPrecompile_refused",
    ),
    m(
        "deploy-precompile-unread-read-as-absent",
        (G, OP15_READ, OP15_READ.replace("return PRECOMPILE_UNREAD", "return ENV_VERIFIER_NO_PRECOMPILE")),
        "test_publishOrder_precompileUnread_refused",
    ),
    m(
        "deploy-guard-approval-only",
        (DB, "string memory refusal = PublishGuard.check(ks[i], f.chainUid(), e);", 'string memory refusal = "";'),
        "test_publishOrder_everyPath",
    ),
    m(
        "deploy-precompile-asked-everywhere",
        (G, "        if (verifier != address(0)) {\n", "        if (true) {\n"),
        "test_publishOrder_envNoVerifier_pointerOnly",
    ),
    m("deploy-kind5-key-unchecked", (G, KIND5, ""), "test_publishOrder_kind5_needsProvenKey"),
    m(
        "deploy-kind5-key-own-list-only",
        (G, "            reg = g.predecessor();\n", "            break;\n"),
        "test_publishOrder_kind5_keyOnTheLine",
    ),
    m(
        "guard-entered-without-pool",
        [
            (SET, "    bool internal constant HAS_POOL = true;\n", "    bool internal constant HAS_POOL = false;\n"),
            (G, "        return PqzSet.HAS_POOL && (kind == 4", "        return (kind == 4"),
        ],
        "test_publishOrder_noPoolSet_published",
    ),
    m(
        "harness-env-accepts-verifier",
        (
            G,
            "require(deps.length == 1 && deps[0] == address(0), HARNESS_ENV);",
            "require(deps.length == 1, HARNESS_ENV);",
        ),
        "test_harnessEnv_shape",
    ),
    m(
        "closure-omits-hash-lib",
        (
            CLOSURE,
            "    (l[n + 7], l[n + 8]) = (address(PqzPoolHashMds), address(PqzPoolHashP2));",
            "    (l[n + 7], l[n + 8]) = (address(PqzPoolHashMds), address(PqzPoolHashMds));",
        ),
        "test_closure_poolRelease_kinds_4_5_12_13",
        "test/v2/LinkClosure.t.sol",
        "v2",
    ),
    p(
        "e2e-kind5-before-registration",
        (E2E, "        if kind == 5 and first_key and", "        if kind == 13 and first_key and"),
        E2ET,
        "test_e2e_registers_before_kind5",
    ),
    p(
        "harness-env-unchecked",
        (PQ, "    E.PG.harness_env(deps)", "    pass"),
        INV,
        "test_publishers_inventory",
    ),
    p(
        "publisher-off-the-list",
        (
            "smartcontracts/evm/script/deploybook.py",
            "import json\n",
            "import json  # a kind 4 release: send(fac, cd('deployTokenImplementation(uint8)', 4))\n",
        ),
        INV,
        "test_publishers_inventory",
    ),
    p(
        "harness-helper-imported-only",
        (KEYS, "        PublishGuard.harnessEnv(env.deps);", "        env.deps;"),
        INV,
        "test_publishers_inventory",
    ),
    p(
        "publisher-rust-off-the-list",
        (
            "clients/scaas-sdk/src/lib.rs",
            "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n",
            "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n// approve_token_release, signed here\n",
        ),
        INV,
        "test_publishers_inventory",
    ),
    p(
        "mldsa-on-kind5-asked-first",
        (MON, "    kinds_ok((4, 12, 13))\n", "    kinds_ok()\n"),
        MONT,
        "test_pqzkeys_kind5_after_registration",
    ),
    p(
        "mldsa-on-key-after-kind5",
        (
            MON,
            ORDER,
            "    continuation(sd)\n    kinds_ok((5,))\n    confidential(pq, sd, sr)\n    registry_pqz_key(pq, sd)\n",
        ),
        MONT,
        "test_pqzkeys_kind5_after_registration",
    ),
]
