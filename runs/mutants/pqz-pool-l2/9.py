# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 9's mutants (plan 2026-12-05-pqz-anonymity-l2): the two verification paths of a pool proof (PQP-0060, PQP-0061),
the opTags (PQP-0041), the id op 1's verdict keeps, the fixture builders (Q1) and the stage `entries` (Step 3b). Loaded
by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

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


GEN = "pqz-core/ffi/src/bin/pqz-pool-vectors.rs"


def e(name, old, new, test):
    """A stage `entries` mutant (Step 3b): the one test of pqz-ffi's tests/pool_entries.rs at the default set."""
    cmd = (
        'cd pqz-core/ffi && "$CAPPED" cargo test --release --offline -j2 --no-default-features --features '
        f"pqzl-rust,set-n2304-kmax4096,prove,test-hooks,pqzh --test pool_entries -- {test} --exact"
    )
    return (name, [(GEN, old, new)], cmd, test)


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
        "ph, pqzVerdict, _poolPsidOf(op), e.registry",
        "ph, pqzVerdict, PqzCore.$().psid, e.registry",
        "test_offchain_verdictWithPqzlId_reverts",
        LAYER,
    ),
    m(
        "verdict-skips-proof-hash",
        "keccak256(statement), ph, pqzVerdict,",
        "keccak256(statement), pqzVerdict.pqzVerdict.proofHash, pqzVerdict,",
        "test_offchain_proofHashBound",
        LAYER,
    ),
    m(
        "offchain-also-calls-precompile",
        "            _poolVerdict(op, statement, ph, pqzVerdict);\n        } else {",
        "            _poolVerdict(op, statement, ph, pqzVerdict);\n            _poolPrecompile(op, statement, proof);\n        } else {",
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
        "if (PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN) {\n            ph =",
        "if (PqzCore.$().pqzVerifyMode == PqzCore.OFFCHAIN || pqzVerdict.pqzVerdict.token != address(0)) {\n            ph =",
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
        "requireVerdict(sh, o.proofHash, pqzVerdict, $().psid, o.registry, o.domainSeparator);",
        "requireVerdict(sh, o.proofHash, pqzVerdict, pqzVerdict.pqzVerdict.proofSystemId, o.registry, o.domainSeparator);",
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
    # Step 3b: the stage `entries` (pqz-ffi, feature test-hooks)
    e(
        "entries-ignores-fixture-token",
        "    let at0 = At::of(cid, t.addr, fx.chain_uid);\n",
        "    let at0 = At::of(cid, [0x11; 20], fx.chain_uid);\n",
        "entries_two_tokens_two_statements",
    ),
    e(
        "entries-schema-unchecked",
        "    schema_check(&fix, &sch)?;\n",
        "    let _ = (&fix, &sch);\n",
        "entries_refuses_schema_violation",
    ),
    # Step 3c: the op 13 calls the stage records
    e(
        "entries-merkle-call-dropped",
        "            return if rec {\n                self.path_call(i, &ZERO8, &self.root(), calls).map(|_| ())\n"
        "            } else {\n                Ok(())\n            };\n",
        "            return Ok(());\n",
        "entries_records_merkle_calls",
    ),
    e(
        "entries-merkle-root-not-chained",
        "                self.front[t] = dec8(&out[64..]);\n",
        "                let _ = t;\n",
        "entries_merkle_calls_chain",
    ),
    e(
        "entries-assoc-leaf-constant-pi",
        "        h::sponge(m, h::TAG_ASP, &t.pi, &label)\n",
        "        h::sponge(m, h::TAG_ASP, &pqzh_ligero::pool::fixture::pi(), &label)\n",
        "entries_assoc_leaf_takes_token_pi",
    ),
    # slim rows (controller 2026-12-14, item 4): the poolAssocStep 2 token's step-2 association PATH
    e(
        "entries-step2-assoc-path-dropped",
        "                asp.path_put(dep_no as u32, asp_leaf(dep_no), &mut calls, rec)?;\n",
        "                asp.insert(asp_leaf(dep_no))?;\n",
        "entries_records_merkle_calls",
    ),
]
