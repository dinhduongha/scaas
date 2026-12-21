# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the L2 review's fixes to the chain drivers (F-4, G-6, G-7, G-8, G-10), each killed by an offline test
(no chain, no build). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py. UNAUDITED tooling."""

S = "smartcontracts/evm/script/"
E2E, POOL, PQZPOOL, RF, PV = (
    S + "pqz/e2e.py",
    S + "pqz/pool_e2e.py",
    S + "onchain/pqzpool.py",
    S + "onchain/ragequitfit.py",
    S + "pq_verifiers.py",
)
LINKED = f"python3 -I {S}pqz/test_e2e_linked.py"


def d(name, f, old, new, case):
    return (name, [(f, old, new)], f"python3 -I {S}pqz/test_pool_e2e.py {case}", case)


def e(name, f, old, new, case):
    return (name, [(f, old, new)], LINKED, case)


BYTES, PINNED, ONE = (
    "test_release_bytes_at_the_point_of_use",
    "test_pin_release_is_the_sets_build",
    "test_one_artifact_directory",
)
MUTANTS = [
    # G-6: one artifact directory, the release's bytes where they are used
    e(
        "g6-import-time-directory",
        PV,
        "# DeployBase._pqKind / _pqName",
        'E.OUT_DIR = os.environ.get("FOUNDRY_OUT", "out")\n# DeployBase._pqKind / _pqName',
        ONE,
    ),
    e("g6-script-ignores-its-directory", PV, 'E.OUT_DIR = os.environ.get("FOUNDRY_OUT", "out")', "pass", ONE),
    e("g6-module-unchecked", E2E, "            require_pinned(mn, ms[-1], D.libs)\n", "", BYTES),
    e("g6-library-unchecked", E2E, "                require_pinned(ln, la, D.libs)\n", "                pass\n", BYTES),
    e("g6-face-unchecked", E2E, "        require_pinned(name, at, D.libs)\n", "", BYTES),
    e("g6-length-unchecked", E2E, "    if len(want) != len(got):", "    if False:", BYTES),
    e("g6-immutables-compared", E2E, "        want[z] = got[z] = bytes(p", "        _ = bytes(p", BYTES),
    e("g6-link-skipped", E2E, "skip += [p] if libs is None else []", "skip += [p]", BYTES),
    e("g6-mismatch-goes-on", E2E, '        raise SystemExit(f"RELEASE_CODE_MISMATCH', '        print(f"', BYTES),
    e("g6-another-sets-build", E2E, 's["keccak256"] != want', 's["keccak256"] == ""', PINNED),
    e("g6-default-profile-pinned", E2E, "    bad = release_faces(out)\n    if bad:\n        raise", "    bad = []\n    if bad:\n        raise", PINNED),
    # re-anchored (Codex R3-8): the face and its libraries are now checked in one loop
    d("g6-reused-face-unchecked", POOL, 'for n, a in [(name, rel["implementation"]), *at.items()]:\n            E.require_pinned',
      "for n, a in [*at.items()]:\n            E.require_pinned", "a_reused_release_is_this_build"),
    d("g6-reused-module-unchecked", POOL, 'for n, a in [(name, rel["implementation"]), *at.items()]:\n            E.require_pinned',
      'for n, a in [(name, rel["implementation"])]:\n            E.require_pinned', "a_reused_release_is_this_build"),
    # G-7
    d("g7-larger-is-regular", RF, "return near[0] if len(near) == 1 else (None, None)", "return max(sides) if len(near) == 1 else (None, None)", "gas_split_from_the_trace"),
    d("g7-unknown-as-regular", RF, "return under[0] if len(under) == 1 else (None, None)", "return under[0] if len(under) == 1 else under[0]", "gas_split_from_the_trace"),
    d("g7-not-alone", RF, ' or len(block["transactions"]) != 1:', ":", "gas_split_from_the_trace"),
    # G-8
    d("g8-failed-is-done", POOL, "    if rows():\n", "    if rows() or True:\n", "resume_replays_what_did_not_pass"),
    d("g8-aborted-row-goes-on", POOL, "                return False\n            self.after(r)", "                continue\n            self.after(r)", "rows_run_in_the_stages_order"),
    d("g8-failed-check-passes", POOL, "        return len(E.FAILS) == n0\n", "        return True\n", "rows_run_in_the_stages_order"),
    d("f7-ids-order", POOL, '(rows[k] for k in self.tk["order"])', "rows", "rows_run_in_the_stages_order"),
    # G-10
    d("g10-any-refusal", POOL, "            ok = got == E.named_error(want)\n", "            ok = True\n", "named_refusals_only"),
    d("g10-any-hex", E2E, 're.search(r\'"data":\\s*"(?:Reverted )?0x([0-9a-fA-F]{8,})\'', "re.search(r'([0-9a-fA-F]{8,})'", "named_refusals_only"),
    d("g10-field-unread", POOL, "3 if args is a2 else 4)", "4)", "named_refusals_only"),
    ("g10-group-any-field", [(PQZPOOL, "d == _E.named_error(want), ", "d[:8] == _E.named_error(want)[:8], ")],
     f"python3 -I {S}onchain/pqzpool.py self-test", "another field of the verdict"),
    # F-4, F-6
    d("f4-nodes-statement-goes-on", POOL, "        if got != st:\n            raise", "        if False:\n            raise", "a_nodes_statement_is_never_used"),
    d("f4-mode-not-folded", PQZPOOL, "E.keccak256(binding + E.W(BUNDLE))", "E.keccak256(binding)", "a_nodes_statement_is_never_used"),
    d("f4-other-encryption-goes-on", POOL, '    if u + b"".join(vs) != out:', "    if False:", "step1_witness_pays_the_fee"),
    d("f4-amounts-logged", POOL, '= the statement\'s out")', '= the statement\'s out (v {v:,}, rest {rest:,})")', "step1_witness_pays_the_fee"),
    d("f6-witness-without-the-fee", POOL, ' - int.from_bytes(st[256:288], "big")', "", "step1_witness_pays_the_fee"),
]
