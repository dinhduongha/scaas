# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's last fix round (Codex R3 rows R3-1 to R3-8; the Fable round's rows A to G). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

S = "smartcontracts/evm/script/"
VA = S + "pqz/verifier_admission.py"
RQ = S + "onchain/ragequitfit.py"
RQT = "onchain/ragequitfit.py self-test"
RC, RCT = S + "onchain/ragequitfit_chain.py", "onchain/ragequitfit_chain.py self-test"


def p(name, f, old, new, cmd, expect):
    return (name, [(f, old, new)], f"python3 -I {S}{cmd}", expect)


def fm(name, f, old, new, path, test, d="pqz/pool"):
    return (name, [(f, old, new)], forge(path, test, d), test)


MUTANTS = [
    # R3-2: the holder enumeration over the verifier kinds only (the first list), and a band one gas off
    p(
        "r3-2-holders-are-verifier-kinds",
        VA,
        "        by[(cap, 192 + (sig + 31) // 32 * 32)].append(n)\n",
        "        if n in kinds(precompile):\n            by[(cap, 192 + (sig + 31) // 32 * 32)].append(n)\n",
        "pqz/verifier_admission.py --self-test",
        "AssertionError",
    ),
    p(
        "r3-2-band-edge-off-by-one",
        VA,
        "            lo, hi = (mid, hi) if line(k, mid, extra) <= CAP else (lo, mid)",
        "            lo, hi = (mid, hi) if line(k, mid, extra) < CAP else (lo, mid)",
        "pqz/verifier_admission.py --self-test",
        "AssertionError",
    ),
    # R3-4 to R3-7: the validator's evidence (ragequitfit.py's self-test)
    p("r3-4-receipt-over-offer", RQ, '    if x["gasUsed"] > x["offer"]:', "    if False:", RQT, "GAS_OVER_OFFER"),
    p(
        "r3-5-no-row-binding",
        RQ,
        "            bound_to(row, x, res)\n        except ValueError as e:\n            return f\"FAIL {e}\", {}\n        if x[\"to\"]",
        "            pass\n        except ValueError as e:\n            return f\"FAIL {e}\", {}\n        if x[\"to\"]",
        RQT,
        "GAS_OTHER_ROW",
    ),
    p(
        "r3-5-msig-w-unread",
        RQ,
        'if row["kind"] == "msig" and not (x["auth"] <= x.get("w", -1) <= row["w"]):',
        "if False:",
        RQT,
        "an msig landing",
    ),
    p(
        "r3-5-duplicate-tx-allowed",
        RQ,
        '    for k in ("token", "tx"):\n        if x.get(k)',
        '    for k in ("token",):\n        if x.get(k)',
        RQT,
        "one landing transaction under two rows",
    ),
    p(
        "r3-6-control-unordered",
        RQ,
        '    return "REFUSED_CAP" if before and v ==',
        '    return "REFUSED_CAP" if v ==',
        RQT,
        "a refusal saved before its control landed",
    ),
    p(
        "r3-6-estimate-unchecked",
        RQ,
        '    for k in ("estimate", "token", "bind"):',
        '    for k in ("token", "bind"):',
        RQT,
        "a refusal without its estimate",
    ),
    p(
        "r3-7-any-out-of-gas-text",
        RQ,
        "    return gas >= cap + ROOM and (err == STARVED or node_oog(err))",
        '    return gas >= cap + ROOM and (err == STARVED or bool(re.search(r"out of gas", err, re.I)))',
        RQT,
        "not the node's out-of-gas answer",
    ),
    # R3-5: the chain driver's resume and its state file
    p("r3-5-resume-trusts-the-landing", RC, '    if x.get("tx") and not mined(', '    if False and not mined(', RCT,
      "a resumed run"),
    p("r3-5-rows-of-any-deploy", RC, '        elif x.get("deployTag") != tag(dep):', "        elif False:", RCT,
      "a row of another deploy"),
    # G-1: the continuation's broadcast flags
    p("g-1-broadcast-simulates", S + "onchain/mldsa_on_pqz.py", '"--broadcast", "--slow", "--skip-simulation", "--sender"',
      '"--broadcast", "--sender"', "onchain/test_mldsa_on.py", "continuation (G-1)"),
    # G-3: the pool tests' inputs select contract-evm
    ("g-3-schedule-selects-docs-only", [(".github/ci_changes.py", '-engine-pqz.json": ["contract-evm"]', '-engine-pqz.json": []')],
     "python3 .github/ci_changes.py", "AssertionError"),
    ("g-3-router-row-selects-sdk-only", [(".github/ci_changes.py",
      '    + ["clients/scaas-sdk/gas/reference/GovernanceRouter.json"]\n', "")], "python3 .github/ci_changes.py",
     "AssertionError"),
    # G-4: a prover of another set's directory
    p("g-4-prover-of-any-set", S + "onchain/pqzpool.py", '        raise Refused(f"PQZ_PROVE_OTHER_SET:',
      '        pass  # f"PQZ_PROVE_OTHER_SET:', "onchain/pqzpool.py self-test", "refused at another set"),
    # F-1: the permutation's own check of compress's right input (word 11), a NonCanonical row
    fm("f-1-right-input-unchecked", "smartcontracts/evm/src/pqz/pool/PqzPoolPermMds.sol",
       "            if iszero(lt(mload(add(s, 0x160)), q)) { mstore(0, shl(224, 0x7ba9e47a)) revert(0, 4) }\n", "",
       "test/pqz/pool/PqzPoolHashLib.t.sol", "test_hashInput_laneQ_reverts"),
    # R3-1: a coherent regeneration with a smaller margin (margin and REST both 1,000 lower)
    ("r3-1-margin-and-rest-lower", [("smartcontracts/evm/src/pqz/PqzSet.sol", "PQZ_VERIFIER_REST_MARGIN_GAS = 50_000;",
      "PQZ_VERIFIER_REST_MARGIN_GAS = 49_000;"), ("smartcontracts/evm/src/pqz/PqzSet.sol",
      "PQZ_VERIFIER_REST_GAS = 10_168_000;", "PQZ_VERIFIER_REST_GAS = 10_167_000;")],
     forge("test/pqz/pool/PqzPoolRest.t.sol", "test_offchainRest_holdsTheChainGap", "pqz/pool"),
     "test_offchainRest_holdsTheChainGap"),
    # C-1: a pool row fetched like a debit; C-2: the pool's errors undecoded
    ("c-1-pool-row-fetched", [("scaas-node/src/pqz.rs", '        let own = if row.entry.starts_with("mtxPool") {',
      '        let own = if false {')], node("submit::tests::pool_entry_verdict_is_the_jobs_own"),
     "pool_entry_verdict_is_the_jobs_own"),
    ("c-2-pool-errors-undecoded", [("scaas-node/src/abi.rs", "IPqzPool::IPqzPoolErrors::abi_decode(data)",
      "IPqzPool::IPqzPoolErrors::abi_decode(&data[..0])")], node("abi::tests::pool_refusals_decode_by_name"),
     "pool_refusals_decode_by_name"),
    # A-1: a stale path accepted; a deposit under PAUSE (the sender check gone)
    fm("a-1-stale-path-accepted", "smartcontracts/evm/src/pqz/pool/PqzPoolTree.sol",
       "        if (got.w0 != r.w0 || got.w1 != r.w1) revert PoolPathMismatch();", "",
       "test/pqz/pool/PqzPoolExclude.t.sol", "test_exclude_depositAheadMismatches"),
    fm("a-1-deposit-under-pause", "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol",
       "        if (!_regReceives(ua, false)) revert IPqzPool.PoolNotAdmitted(ua);\n        _regSender(ua);\n",
       "        if (!_regReceives(ua, false)) revert IPqzPool.PoolNotAdmitted(ua);\n",
       "test/pqz/pool/PqzPoolExclude.t.sol", "test_exclude_underPause_depositRefused"),
    # A-2: the view's rootCount not the window's
    fm("a-2-view-count-not-the-window", "smartcontracts/evm/src/pqz/pool/PqzPoolViewLib.sol",
       "return (l.assoc.roots, l.assoc.rootCount, l.assocEpoch);",
       "return (l.assoc.roots, l.assoc.rootCount + 1, l.assocEpoch);",
       "test/pqz/pool/PqzPoolExclude.t.sol", "test_assocRootsView_afterExclusion"),
    # A-3: an expired entry refused by another name
    fm("a-3-expiry-another-name", "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol",
       "if (block.number > validUntilBlock) revert IPqzPool.PoolExpired();",
       "if (block.number > validUntilBlock) revert IPqzPool.PoolDisabled();",
       "test/pqz/pool/PqzPoolWithdrawHidden.t.sol", "test_view_repeatsNoEntryCheck"),
    # E-1: step A's nullifier check gone; the public withdraw's and the ragequit's narrowed to their own kind
    fm("e-1-stepA-unchecked", "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol",
       "        _aspRoot(l, w.aspRoot);\n        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();\n        PqzCore._creditKey",
       "        _aspRoot(l, w.aspRoot);\n        PqzCore._creditKey",
       "test/pqz/pool/PqzPoolTwoStep.t.sol", "test_stepA_nullifierSpent_everyOrder"),
    fm("e-1-withdraw-own-kind-only", "smartcontracts/evm/src/pqz/pool/PqzPoolWithdrawLib.sol",
       "        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();\n    }",
       "        if (l.spends[PqzPoolDigestLib.nfKey(w.nullifier)].kind == 1) revert IPqzPool.NullifierSpent();\n    }",
       "test/pqz/pool/PqzPoolTwoStep.t.sol", "test_stepA_nullifierSpent_everyOrder"),
    fm("e-1-ragequit-own-kind-only", "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol",
       "if (l.spends[PqzPoolDigestLib.nfKey(r.nullifier)].kind != 0) revert IPqzPool.NullifierSpent();",
       "if (l.spends[PqzPoolDigestLib.nfKey(r.nullifier)].kind == 2) revert IPqzPool.NullifierSpent();",
       "test/pqz/pool/PqzPoolTwoStep.t.sol", "test_stepA_nullifierSpent_everyOrder"),
    # D-2: the schedule check passes anything; op 9's rows left out of the test's copy
    fm("d-2-schedule-check-off", "smartcontracts/evm/test/pqz/pool/PqzPoolPrecompile.sol", "return scheduled[keccak256(abi.encodePacked(uint8(input[0]), len, id))];",
       "return true;", "test/pqz/pool/PqzPoolGas.t.sol", "test_scheduledRows_missRefused"),
    fm("d-2-op9-row-unchecked", "smartcontracts/evm/test/pqz/pool/PqzPoolPrecompile.sol", "scheduled[keccak256(abi.encodePacked(op, len, id))] = true;",
       "scheduled[keccak256(abi.encodePacked(op, len, id))] = op != 9;", "test/pqz/pool/PqzPoolGas.t.sol",
       "test_gas_k4_precompile_mds_all_A0C1L0U1"),  # its mtxPoolWithdraw calls op 9 (A0C0L0U0's step A is a refusal)
    # D-4: the association APPEND before the note's
    ("d-4-assoc-before-note", [("smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol", "        PqzPoolDepositLib.depositPublic(\n",
      "        _assoc(0);\n        PqzPoolDepositLib.depositPublic(\n"), ("smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol",
      "        );\n        _assoc(0);\n    }", "        );\n    }")],
     forge("test/pqz/pool/PqzPoolAssoc.t.sol", "test_op13Order_isTheRows", "pqz/pool"), "test_op13Order_isTheRows"),
    # D-1: the two-leg work under its measured pin
    ("d-1-two-leg-work-under-the-pin", [("pqz-core/nethermind/pool_ceilings.py", '("WITHDRAW-HIDDEN", 2): 1_135_000',
      '("WITHDRAW-HIDDEN", 2): 1_110_000')], "cd pqz-core/nethermind && python3 -m unittest test_pool_ceilings",
     "FAILED"),
    # G-2: env 1 published again on a continuation; a differing env 1 kept
    fm("g-2-env-republished", "smartcontracts/evm/script/DeployBase.sol", "if (f.latestTokenEnvVersion(kind) == 0) {",
       "if (true) {", "test/pqz/pool/PqzPoolRelease.t.sol", "test_continuation_envLandedReleaseNot"),
    fm("g-2-env-unchecked", "smartcontracts/evm/script/DeployBase.sol",
       "keccak256(abi.encode(f.tokenEnvOf(kind, 1))) == keccak256(abi.encode(env)),", "true,",
       "test/pqz/pool/PqzPoolRelease.t.sol", "test_continuation_envLandedReleaseNot"),
    # B-1: the verifier bound's copies of the registry's terms move apart from the registry's
    fm("b-1-member-gas-copy", "smartcontracts/evm/src/pqz/PqzCore.sol", "uint256 internal constant MSIG_MEMBER_GAS = 45_000;",
       "uint256 internal constant MSIG_MEMBER_GAS = 44_000;", "test/pqz/pool/PqzVerifierBoundCopies.t.sol",
       "test_registryTerms_areTheRegistrys"),
    fm("b-1-sig-table-copy", "smartcontracts/evm/src/pqz/PqzCore.sol", "else if (k == UAKinds.MLDSA65) b = 3_309;",
       "else if (k == UAKinds.MLDSA65) b = 3_200;", "test/pqz/pool/PqzVerifierBoundCopies.t.sol",
       "test_sigSize_isTheRegistrysTable"),
    # F1-4: P2's permutation check on the right input's lane 3 (side 4 of the F-1 test)
    fm("f1-4-p2-right-input-unchecked", "smartcontracts/evm/src/pqz/pool/PqzPoolPermP2.sol",
       "            if iszero(lt(mload(add(s, 0x160)), q)) { mstore(0, shl(224, 0x7ba9e47a)) revert(0, 4) }\n", "",
       "test/pqz/pool/PqzPoolHashLib.t.sol", "test_hashInput_laneQ_reverts"),
    # F1-1: the pool entry's own-verdict refusal back in the transport class (503) at the door
    ("f1-1-pool-refusal-503", [("scaas-node/src/gateway.rs",
      "if r.starts_with(crate::pqz::POOL_OWN_VERDICT)\n", "if r.starts_with(\"F1-1 mutant\")\n")],
     node("gateway::tests::pqz_fee_mismatch_is_422"), "pqz_fee_mismatch_is_422"),
    # F1-5: a landing judged without its receipt's target
    p("f1-5-target-unchecked", RQ, '        if x["to"] != x["token"].lower():', "        if False:", RQT, "GAS_OTHER_TARGET"),
]
