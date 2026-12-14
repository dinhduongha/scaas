# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 9's mutants (plan 2026-12-05-pqz-anonymity-l2): the two verification paths of a pool proof (PQP-0060, PQP-0061),
the opTags (PQP-0041) and the id op 1's verdict keeps. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers
in scope. UNAUDITED tooling."""

CORE = "smartcontracts/evm/src/pqz/PqzCore.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
STMT = "smartcontracts/evm/src/pqz/pool/PqzPoolStmtLib.sol"
T = "test/pqz/pool/PqzPoolVerify.t.sol"


FIX = "pqz-core/pqzh/ligero/src/pool/fixture.rs"


def m(name, old, new, test, path):
    return (name, [(path, old, new)], forge(T, test, "pqz/pool"), test)


def r(name, old, new, test):
    """A fixture.rs mutant: the one test of tests/pool_fixture.rs at the default set, through scripts/capped."""
    cmd = (
        'cd pqz-core/pqzh/ligero && "$CAPPED" cargo test --release --offline -j2 --features '
        f"set-n2304-kmax4096,test-hooks --test pool_fixture -- {test} --exact"
    )
    return (name, [(FIX, old, new)], cmd, test)


MUTANTS = [
    m(
        "verify-answer-nonzero-accepted",
        "ok := eq(mload(0), 1)",
        "ok := iszero(iszero(mload(0)))",
        "test_precompile_nonWordAnswer_reverts",
        CORE,
    ),
    m(
        "verdict-id-is-pqzl",
        "                PqzPoolStore.layout().psid,\n",
        "                s.psid,\n",
        "test_offchain_verdictWithPqzlId_reverts",
        LAYER,
    ),
    m(
        "verdict-skips-proof-hash",
        "                keccak256(proof),\n",
        "                pqzVerdict.pqzVerdict.proofHash,\n",
        "test_offchain_proofHashBound",
        LAYER,
    ),
    m(
        "offchain-also-calls-precompile",
        "            );\n            return;\n        }",
        "            );\n        }",
        "test_offchain_neverCallsPrecompile",
        LAYER,
    ),
    m(
        "optag-ignores-U",
        "if (rel == NOTE_OUT) return u ? NOTE_OUT_U1 : NOTE_OUT_U0;",
        "if (rel == NOTE_OUT) return NOTE_OUT_U0;",
        "test_opTags_rows",
        STMT,
    ),
    m(
        "precompile-token-reads-verdict",
        "if (s.pqzVerifyMode == PqzCore.OFFCHAIN) {",
        "if (s.pqzVerifyMode == PqzCore.OFFCHAIN || pqzVerdict.pqzVerdict.token != address(0)) {",
        "test_precompileToken_nonEmptyVerdict_ignoredAsOp1Does",
        LAYER,
    ),
    # controller call 4: one constant changed, the test recomputes each from its preimage
    m(
        "optag-constant-changed",
        "NOTE_IN_C1 = 0xbe148c8c0182e5ba65803f6a869a1e5127f538459e8c973174af9fe0849f78ae;",
        "NOTE_IN_C1 = 0xbe148c8c0182e5ba65803f6a869a1e5127f538459e8c973174af9fe0849f78af;",
        "test_opTags_rows",
        STMT,
    ),
    # beyond the plan's list: op 1's verdict must keep the token's own id (PQP-0061's other direction)
    m(
        "op1-verdict-any-id",
        "requireVerdict(sh, ph, pqzVerdict, $().psid, o.registry, o.domainSeparator);",
        "requireVerdict(sh, ph, pqzVerdict, pqzVerdict.pqzVerdict.proofSystemId, o.registry, o.domainSeparator);",
        "test_op1Verdict_withPoolId_reverts",
        CORE,
    ),
    m(
        "header-token-constant",
        "opTag, PqzPoolStore.layout().psid, block.chainid, address(this), ChainEnvCode.chainUid(), ctx",
        "opTag, PqzPoolStore.layout().psid, block.chainid, address(0x1111111111111111111111111111111111111111), ChainEnvCode.chainUid(), ctx",
        "test_header_liveWords",
        STMT,
    ),
    # controller Q1 (2026-12-14): the honest builders take the token's values (pqzh-ligero, feature test-hooks)
    r(
        "fixture-header-token-l0",
        "        token: at.token,\n",
        "        token: [0x11; 20],\n",
        "honest_at_takes_the_tokens_values",
    ),
    r(
        "fixture-pi-l0",
        "            pi: h::pool_dom(&chain_uid, &token),\n",
        "            pi: pi(),\n",
        "honest_at_takes_the_tokens_values",
    ),
]
