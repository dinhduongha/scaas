# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Zether anonymity spike (plan docs/superpowers/plans/2026-11-30-zether-anonymity-spike.md, Z2c): one mutant per
guard of the withdraw circuit, the pool harness and the verifier, each killed by its named test, through scripts/capped,
on scripts/mutant_guard.py via runs/mutants_lib.py (ARCH-POS-23). `forge` is the pinned Foundry 1.9.0 first in PATH.
ZANON_PART=rs|sol python3 runs/2026-11-30-zether-anonymity-mutants.py check | run [name...]
(one part per call keeps each run under ten minutes; each part writes its own -mutants.txt). The Z2c records are
`-z2c-{rs,sol}-mutants.txt`; the review's fix round writes `-fix-{rs,sol}-mutants.txt` (ZANON_TASK names another
record, for a run split into batches)."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mutants_lib import main


def rs(test):
    return (
        "cd clients/zether-prover/research/anonymity && CARGO_INCREMENTAL=0 ../../../../scripts/capped cargo test "
        f"--locked --offline -j2 --test withdraw -- --exact {test}"
    )


def sol(test):
    # forge exits 0 when no test matches: the run must show its one test ran, else rc 3
    return (
        "cd smartcontracts/evm && T=$(mktemp -d) && FOUNDRY_SRC=test/research/zether-anonymity "
        "FOUNDRY_TEST=test/research/zether-anonymity FOUNDRY_OUT=$T/out FOUNDRY_CACHE_PATH=$T/cache "
        f"../../scripts/capped forge test --match-test '{test}' > $T/o 2>&1; rc=$?; cat $T/o; "
        "grep -q 'Ran 1 test for' $T/o || rc=3; rm -rf $T; exit $rc"
    )


C = "clients/zether-prover/research/anonymity/src/circuit.rs"
S = "clients/zether-prover/research/anonymity/src/spike.rs"
TR = "clients/zether-prover/research/anonymity/src/transcript.rs"
P = "smartcontracts/evm/test/research/zether-anonymity/ZetherPoolSpike.sol"
V = "smartcontracts/evm/test/research/zether-anonymity/PlonkVerifierBls.sol"
FX_RECIPIENT = "address(0x1111111111111111111111111111111111111111)"
FX_RELAYER = "address(0x2222222222222222222222222222222222222222)"
MUTANTS = [
    (
        "circuit: the nullifier's nk a free variable",
        [
            (
                C,
                "    let nf_c = ph.hash2(&mut c, TAG_NF, nk, index)?;\n",
                "    let nk2 = c.create_variable(wit.cheat.nk_nf.unwrap_or(wit.nk))?;\n"
                "    let nf_c = ph.hash2(&mut c, TAG_NF, nk2, index)?;\n",
            )
        ],
        rs("nullifier_from_another_nk_refused"),
        "nullifier_from_another_nk_refused",
    ),
    (
        "circuit: the nullifier's index a free variable",
        [
            (
                C,
                "    let nf_c = ph.hash2(&mut c, TAG_NF, nk, index)?;\n",
                "    let i2 = c.create_variable(wit.cheat.index_nf.unwrap_or(Fr::from(wit.index())))?;\n"
                "    let nf_c = ph.hash2(&mut c, TAG_NF, nk, i2)?;\n",
            )
        ],
        rs("nullifier_from_another_index_refused"),
        "nullifier_from_another_index_refused",
    ),
    (
        "circuit: the owner a free variable, not hash2(OWNER, nk, 0)",
        [
            (
                C,
                "    let a = ph.hash2(&mut c, TAG_OWNER, nk, zero)?;\n",
                "    let a = c.create_variable(wit.cheat.owner.unwrap_or(owner(wit.nk)))?;\n",
            )
        ],
        rs("owner_not_from_nk_refused"),
        "owner_not_from_nk_refused",
    ),
    (
        "circuit: the path bit without its boolean gate",
        [
            (
                C,
                "        let b: Variable = c.create_boolean_variable(wit.bits[h])?.into();\n",
                "        let b: Variable = c.create_variable(match wit.cheat.bit0 {\n"
                "            Some(x) if h == 0 => x,\n"
                "            _ => Fr::from(wit.bits[h]),\n"
                "        })?;\n",
            )
        ],
        rs("path_bit_not_boolean_refused"),
        "path_bit_not_boolean_refused",
    ),
    (
        "circuit: the change note's label a free variable",
        [
            (
                C,
                "    let cl = leaf_gadget(&mut c, &ph, change, label, a, rho2)?;\n",
                "    let label2 = c.create_variable(wit.cheat.label2.unwrap_or(wit.label))?;\n"
                "    let cl = leaf_gadget(&mut c, &ph, change, label2, a, rho2)?;\n",
            )
        ],
        rs("change_label_changed_refused"),
        "change_label_changed_refused",
    ),
    (
        "circuit: no fee range check",
        [(C, "    c.enforce_in_range(fee, RANGE_BITS)?;\n", "")],
        rs("fee_out_of_range_refused"),
        "fee_out_of_range_refused",
    ),
    (
        "circuit: no amount range check",
        [(C, "    c.enforce_in_range(w, RANGE_BITS)?;\n", "")],
        rs("amount_out_of_range_refused"),
        "amount_out_of_range_refused",
    ),
    (
        "circuit: the change note's owner free (in-pool transfer)",
        [
            (
                C,
                "    let cl = leaf_gadget(&mut c, &ph, change, label, a, rho2)?;\n",
                "    let owner2 = c.create_variable(wit.cheat.owner2.unwrap_or(owner(wit.nk)))?;\n"
                "    let cl = leaf_gadget(&mut c, &ph, change, label, owner2, rho2)?;\n",
            )
        ],
        rs("change_note_for_another_owner_refused"),
        "change_note_for_another_owner_refused",
    ),
    (
        "circuit: the nullifier from rho, not the position (native and circuit)",
        [
            (C, "    let nf_c = ph.hash2(&mut c, TAG_NF, nk, index)?;\n", "    let nf_c = ph.hash2(&mut c, TAG_NF, nk, rho)?;\n"),
            (C, "            nullifier(self.nk, self.index()),\n", "            hash2(TAG_NF, self.nk, self.rho),\n"),
        ],
        rs("nullifier_bound_to_position"),
        "nullifier_bound_to_position",
    ),
    # the first form, `domain_size as u32` into h[8..12], is equivalent (the same bytes as the u64 below 2^32;
    # fix-rs-2 record): this one is the 32-bit layout, 4 + 4 + 4 bytes
    (
        "transcript: the header at the 32-bit layout (4 + 4 + 4 bytes)",
        [
            (
                TR,
                "    h[4..12].copy_from_slice(&domain_size.to_be_bytes());\n"
                "    h[12..20].copy_from_slice(&num_inputs.to_be_bytes());\n",
                "    h[4..8].copy_from_slice(&(domain_size as u32).to_be_bytes());\n"
                "    h[8..12].copy_from_slice(&(num_inputs as u32).to_be_bytes());\n",
            )
        ],
        rs("pool_transcript_pins_widths_and_equals_jellyfish"),
        "pool_transcript_pins_widths_and_equals_jellyfish",
    ),
    (
        "prover: the blinding seed fixed without the feature",
        [(S, '    if cfg!(feature = "fixed-seed") {\n', "    if true {\n")],
        rs("prover_seed_is_fresh"),
        "prover_seed_is_fresh",
    ),
    (
        "circuit: no root equality",
        [(C, "    c.enforce_equal(cur, root)?;\n", "")],
        rs("wrong_path_unsatisfiable"),
        "wrong_path_unsatisfiable",
    ),
    (
        "circuit: no nullifier equality",
        [(C, "    c.enforce_equal(nf_c, nf)?;\n", "")],
        rs("nullifier_changed_unsatisfiable"),
        "nullifier_changed_unsatisfiable",
    ),
    (
        "circuit: no change-leaf equality",
        [(C, "    c.enforce_equal(cl, change_leaf)?;\n", "")],
        rs("change_leaf_changed_unsatisfiable"),
        "change_leaf_changed_unsatisfiable",
    ),
    (
        "circuit: no change range check",
        [(C, "    c.enforce_in_range(change, RANGE_BITS)?;\n", "")],
        rs("overspend_unsatisfiable"),
        "overspend_unsatisfiable",
    ),
    (
        "pool: no root window",
        [(P, "        if (!knownRoot(root)) revert UnknownRoot();\n", "")],
        sol("test_rejectsUnknownRoot"),
        "test_rejectsUnknownRoot",
    ),
    (
        "pool: a window of 31 roots",
        [(P, "ROOTS = 30;", "ROOTS = 31;")],
        sol("test_rejectsStaleRoot"),
        "test_rejectsStaleRoot",
    ),
    (
        "pool: the nullifier set not read",
        [(P, "        if (spent[nullifier]) revert NullifierSpent();\n", "")],
        sol("test_rejectsSecondProofOfSpentNote"),
        "test_rejectsSecondProofOfSpentNote",
    ),
    (
        "pool: a window of 29 roots",
        [(P, "ROOTS = 30;", "ROOTS = 29;")],
        sol("test_acceptsRootAtWindowEdge"),
        "test_acceptsRootAtWindowEdge",
    ),
    (
        "pool: no tree-full check (A-13)",
        [(P, "        if (idx >> DEPTH != 0) revert TreeFull();\n", "")],
        sol("test_rejectsInsertIntoFullTree"),
        "test_rejectsInsertIntoFullTree",
    ),
    (
        "pool: the nullifier not stored",
        [(P, "        spent[nullifier] = true;\n", "")],
        sol("test_rejectsReusedNullifier"),
        "test_rejectsReusedNullifier",
    ),
    (
        "pool: recipient not in ctx",
        [(P, "ctxOf(recipient, w, relayer, fee)]", f"ctxOf({FX_RECIPIENT}, w, relayer, fee)]")],
        sol("test_rejectsRecipientChanged"),
        "test_rejectsRecipientChanged",
    ),
    (
        "pool: relayer not in ctx",
        [(P, "ctxOf(recipient, w, relayer, fee)]", f"ctxOf(recipient, w, {FX_RELAYER}, fee)]")],
        sol("test_rejectsRelayerChanged"),
        "test_rejectsRelayerChanged",
    ),
    (
        "verifier: no pairing check",
        [(V, "        return _pairing(a, negB);\n", "        return _pairing(a, negB) || true;\n")],
        sol("test_rejectsSwappedOpenings"),
        "test_rejectsSwappedOpenings",
    ),
    (
        "verifier: q_hash[3]'s term w3 instead of w3^5",
        [(V, "            _pow5(e[3]),\n", "            e[3],\n")],
        sol("test_positiveControl"),
        "test_positiveControl",
    ),
    (
        "verifier: q_ecc's term without w4",
        [(V, "            mulmod(mulmod(w01, w23, R), e[4], R)\n", "            mulmod(w01, w23, R)\n")],
        sol("test_positiveControl"),
        "test_positiveControl",
    ),
    (
        "verifier: public inputs >= r accepted (F-1)",
        [(V, "            if (pi[i] >= R) return false;\n", "")],
        sol("test_rejectsNullifierAliasPlusR"),
        "test_rejectsNullifierAliasPlusR",
    ),
    (
        "verifier: evaluations >= r accepted",
        [(V, "            if (st.e[i] >= R) return false;\n", "")],
        sol("test_rejectsScalarNotBelowR"),
        "test_rejectsScalarNotBelowR",
    ),
    (
        "verifier: one public input (nf) dropped from PI(zeta)",
        [
            (
                V,
                "            st.pi = addmod(st.pi, mulmod(li, pi[i], R), R);\n",
                "            if (i != 1) st.pi = addmod(st.pi, mulmod(li, pi[i], R), R);\n",
            )
        ],
        sol("test_positiveControl"),
        "test_positiveControl",
    ),
    (
        "verifier: the pairing result read as <= 1",
        [(V, "        return uint256(bytes32(r)) == 1;\n", "        return uint256(bytes32(r)) <= 1;\n")],
        sol("test_rejectsSwappedOpenings"),
        "test_rejectsSwappedOpenings",
    ),
    (
        "verifier: precompile calls forward all the gas left (A-2)",
        [(V, "            ok := staticcall(gasCap, addr,", "            ok := staticcall(gas(), addr,")],
        sol("test_malformedProofGasBounded"),
        "test_malformedProofGasBounded",
    ),
    (
        "verifier: a short precompile answer read as zeros (A-10)",
        [(V, "        if (n != outLen) revert PrecompileMissing();\n", "")],
        sol("test_missingPrecompileNamed"),
        "test_missingPrecompileNamed",
    ),
    (
        "verifier: the proof length unchecked",
        [(V, "        if (proof.length != PROOF_BYTES) return false;\n", "")],
        sol("test_rejectsShortProof"),
        "test_rejectsShortProof",
    ),
]

if __name__ == "__main__":
    part = os.environ.get("ZANON_PART", "rs")
    main(
        os.environ.get("ZANON_TASK", f"fix-{part}"),
        [m for m in MUTANTS if m[1][0][0].endswith(".rs") == (part == "rs")],
        prefix="2026-11-30-zether-anonymity",
    )
