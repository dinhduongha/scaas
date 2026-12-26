# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 30's mutants (POOL_TASK=30) and controller call 28's erin rule: one change at a time, each killed by the
self-test its row names (ragequitfit.py, ragequitfit_chain.py, e2e.py, test_pool_e2e.py, test_pq_verifiers.py), through scripts/mutant_guard.py (ARCH-POS-0023).
From smartcontracts/evm, after `forge build` of the release artifacts (EVM_OUT, default out/release) and
pqz-core/ffi's `pqz_prove`:
  python3 -I runs/2026-12-13-pqz-pool-l2-ragequit-fit-mutants.py [name ...]
Prints `name | outcome | the failing check`; rc 1 when one survives. UNAUDITED."""

import os
import sys
from pathlib import Path

EVM = Path(__file__).resolve().parents[1]
ROOT = EVM.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as g  # noqa: E402

F = EVM / "script/onchain/ragequitfit.py"
C = EVM / "script/onchain/ragequitfit_chain.py"
E2E = EVM / "script/pqz/e2e.py"
P = EVM / "script/pqz/pool_e2e.py"
T = EVM / "script/pqz/test_pool_e2e.py"
PV = EVM / "script/pq_verifiers.py"
VT = EVM / "script/test_pq_verifiers.py"
Q = EVM / "script/onchain/pq.py"
Z = EVM / "script/onchain/pqzpool.py"
M = EVM / "script/onchain/mldsa_on.py"
PC = ROOT / "pqz-core/nethermind/pool_ceilings.py"
CT = ROOT / "pqz-core/nethermind/test_pool_ceilings.py"
LT = EVM / "script/pqz/test_e2e_linked.py"
CMD = {VT: [str(VT)], F: [str(F), "self-test"], C: [str(C), "self-test"], E2E: [str(E2E), "--self-test"], T: [str(T)],
       Z: [str(Z), "self-test"], CT: [str(CT)], LT: [str(LT)]}
MUTANTS = [
    (F, "fit-row-list-by-hand", ' for d in x["depositorKinds"]]',
     ' for d in x["depositorKinds"] if d["kind"] in ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")]'),
    (F, "fit-auth-any-ua", '    want = SEL_AUTH + ua.removeprefix("0x")', "    want = SEL_AUTH"),
    (F, "fit-gap-without-length-charge", "    return d, 16 * d + charge(mx) - charge(proof_len)", "    return d, 16 * d"),
    (F, "fit-msig-no-debit-bound", " and w + w // 63 + 5_000 + debit + 16 * a <= tx_cap\n", "\n"),
    (F, "fit-msig-classical-holder", "    return (any(caps[m][2] for m in ms) and w <= budget", "    return (w <= budget"),
    (F, "fit-engine-without-base", '"pqz": base["pqz"] + pool["pqz"]', '"pqz": pool["pqz"]'),
    (C, "chain-control-after-unfit", '(r["variant"], r["expected"] == "unfit", ', '(r["variant"], r["expected"] != "unfit", '),
    (C, "chain-shape-auditor-dropped", '    return cfg, 2 if flags[7] == "1" else 0', "    return cfg, 0"),
    (C, "chain-one-key-part", "            for part in range(E.ML_PARTS.get(kind, 0) if kind in E.ML_CACHED else 0):",
     "            for part in range(1 if kind in E.ML_CACHED else 0):"),
    (C, "chain-offchain-proves-key", "        if proof is None or not self.proven:", "        if proof is None:"),
    (F, "fit-msig-without-p256", '"secp256k1", "p256", "bls12381-minsig")', '"secp256k1", "bls12381-minsig")'),
    (F, "fit-deployed-kind-skipped", "        if not (0x0100 <= v <= 0x0119 or v == 0x0121 or pq):", "        if not (0x0100 <= v <= 0x0119 or pq):"),
    (F, "fit-msig-any-cap", '        cap = const.get("CAP_" + k) if pq else caps.get(k)', '        cap = const.get("CAP_" + k) if pq else caps.get(k) and 400_000'),
    (C, "chain-msig-row-unchecked", "        if (w, ms) != R.msig_row(K.SET, cap=lim[1]):", "        if False:"),
    (C, "chain-pop-signed-as-signature", 'scheme("sign", name, seed=s, msg=m, pop=pop)', 'scheme("sign", name, seed=s, msg=m, pop=False)'),
    (C, "e2e-falcon-signs-hash", None, None),
    (E2E, "erin-budget-only", "    return w <= budget and w + w // 63 + 5_000 + debit + 16 * a <= tx_cap and debit + 64 * a <= tx_cap",
     "    return w <= budget"),
    (E2E, "erin-no-budget", "    return w <= budget and w + w // 63", "    return w + w // 63"),
    (E2E, "erin-signer-ignores-members", '    if not any(m.kind in ML_CACHED for m in getattr(u, "members", [u])):',
     "    if u.kind not in ML_CACHED:"),
    # the re-review's rows R1-4, R1-5, R1-11, R1-12
    (T, "pool-split-cap-literal", None, None),
    # R1-2, R1-3, R1-6, R1-7, R1-9
    (T, "reuse-latest-release", None, None),
    (T, "reuse-latest-env", None, None),
    (T, "reuse-libraries-unchecked", None, None),
    (T, "reuse-env-length-unchecked", None, None),
    (T, "create-version-literal", None, None),
    (VT, "verifiers-rpc-not-restored", None, None),
    (T, "pool-empty-group-runs-the-stage", None, None),
    (T, "neg-e2e-substring", None, None),
    (T, "neg-pq-substring", None, None),
    (T, "neg-mldsa-substring", None, None),
    (T, "neg-any-arguments", None, None),
    (T, "neg-verdict-any-field", None, None),
    (C, "chain-report-any-configurations", "    if have != sorted(CONFIGS) and not partial:", "    if False:"),
    (C, "chain-partial-certifies", "    return 3 if partial else rc", "    return rc"),
    (C, "chain-report-missing-ok", '        rc |= bool(rep["missing"] or rep["findings"])', '        rc |= bool(rep["findings"])'),
    # re-review R2-4, R2-5: one validator over whole evidence
    (F, "fit-any-revert-is-cap", 'bool(re.search(r"out of gas", err, re.I))', "bool(err)"),
    (F, "fit-call-at-cap-is-cap", "    return gas >= cap + ROOM and ", "    return gas >= cap and "),
    (F, "fit-cap-literal", "    return gas >= cap + ROOM and ", "    return gas >= CAP + ROOM and "),
    (F, "fit-control-not-required", 'return "REFUSED_CAP" if v == "LANDED" and', 'return "REFUSED_CAP" if True or'),
    (F, "fit-control-by-verdict", "    v, m = judge(c, by, res, cap) if c and", '    v, m = (res[c["name"]].get("verdict"), {"state": 1}) if c and'),
    (F, "fit-refusal-spent-unread", '    if x.get("spent") is not False:', "    if False:"),
    (F, "fit-landing-unspent-ok", '        if x.get("spent") is not True:', "        if False:"),
    (F, "fit-another-set-ok", '    if x.get("set") != row["set"]:', "    if False:"),
    (F, "fit-verdict-read-back", '    x = res[row["name"]]\n    if x.get("fail"):', '    x = res[row["name"]]\n    if x.get("verdict"):\n        return x["verdict"], {}\n    if x.get("fail"):'),
    (F, "fit-evidence-missing-ok", "        if not x.get(k):\n", "        if False:\n"),
    (F, "fit-calldata-unchecked", '    if not 4 * n <= x["dataGas"] <= 16 * n:', "    if False:"),
    (F, "fit-frames-unordered-ok", '    if not x["verify"] <= x["auth"] <= x["top"]:', "    if False:"),
    (F, "fit-other-call-ok", '    if more < 0 if row["kind"] == "msig" else more !=', '    if False if row["kind"] == "msig" else False and more !='),
    (F, "fit-unknown-split-ok", "    if std is None:\n        raise ValueError(\"GAS_SPLIT_UNKNOWN", "    if False:\n        raise ValueError(\"GAS_SPLIT_UNKNOWN"),
    (F, "fit-over-cap-at-max-ok", '        if m["atMax"] > cap:', "        if False:"),
    (F, "fit-over-bound-ok", '            if check > row["bound"]:', "            if False:"),
    (F, "fit-over-record-ok", "            if whole_cap(row, x, m) > rec:", "            if False:"),
    (F, "fit-coverage-skips-missing", '"missing": [n for n in by if n not in res]', '"missing": []'),
    (F, "fit-coverage-any-verdict", '"ok": sum(x in PASS for x in v.values())', '"ok": len(v)'),
    (F, "fit-split-ignores-cap", "    under = [x for x in sides if x[0] <= cap]", "    under = sides"),
    (F, "fit-split-both-over-cap-ok", "    if not under:\n", "    if False:\n"),
    (F, "fit-split-trace-unread", "    if not near:\n", "    if not near and len(under) == 1:\n        return under[0]\n    if not near:\n"),
    (F, "fit-split-room-ignored", "<= TOL + max(0, x[1] - room)]", "<= TOL + x[1]]"),
    (F, "fit-split-floor-unchecked", "        if not total - floor - TOL <= std <= floor + TOL:", "        if False:"),
    (F, "fit-split-floor-is-standard", "        std = min(std, floor)\n", "        std = floor\n"),
    (F, "fit-split-impossible-ok", "    if not floor <= blk <= total <= 2 * blk:", "    if False:"),
    (F, "fit-split-no-floor", "    fl = floor_of(len(data))\n", "    fl = 0\n"),
    (F, "fit-failed-tx-ok", '    if int(receipt["status"], 16) != 1:', "    if False:"),
    (F, "fit-not-alone-ok", '    if int(receipt["transactionIndex"], 16) != 0 or len(block["transactions"]) != 1:', "    if False:"),
    (F, "fit-other-block-ok", '    if block["transactions"] != [receipt["transactionHash"]] or block["hash"] != receipt["blockHash"]:', "    if False:"),
    (F, "fit-other-trace-ok", "    if top is None or top[\"action\"]", "    if top is None or False and top[\"action\"]"),
    (F, "fit-frame-unmeasured-zero", "    if g is None:\n        raise", "    if g is None:\n        return 0\n    if False:\n        raise"),
    (F, "fit-no-auth-frame-ok", "    if not reg:\n", "    if not reg:\n        return x | {\"auth\": 1, \"verify\": 1}\n    if False:\n"),
    (F, "fit-verifier-frames-some", "    if sorted(to(f) for f in outer) != vs:", "    if not outer:"),
    (F, "fit-nested-verifier-counted", " if not any(a[:n] in under for n in range(len(a)))]", "]"),
    (F, "fit-frame-over-parent-ok", "    if chain != sorted(chain, reverse=True):", "    if False:"),
    # R2-7: the last step of `landed_unfit`, and the record's measured work
    (F, "fit-landed-unfit-always-explained", ' if full > row["limit"] - SLACK else ', " if True else "),
    (F, "fit-landed-unfit-cap-ignored", "    return m[\"stdMax\"] + row[\"bound\"] - x", "    return m[\"stdMax\"] + 0 * row[\"bound\"] - 0 * x"),
    (F, "fit-unused-cap-over-the-floor", '    full = max(whole_cap(row, x, m), m["floorMax"])', '    full = whole_cap(row, x, m | {"stdMax": max(m["stdMax"], m["floorMax"])})'),
    (F, "fit-slack-dropped", 'row["limit"] - SLACK else', 'row["limit"] else'),
    (CT, "ceilings-work-of-the-spike", None, None),
    (CT, "ceilings-auditor-copy-unmeasured", None, None),
    (CT, "ceilings-overhead-zero", None, None),
    (CT, "ceilings-margin-moved", None, None),
    # R2-10: the other entries' work measured on the forge pins
    (CT, "entry-work-of-the-spike", None, None),
    (CT, "entry-work-over-rounded", None, None),
    (CT, "entry-hidden-two-legs-unmeasured", None, None),
    # R2-12: the debit bound's line 1 holds PQZ_DEBIT_RETENTION_GAS
    (CT, "registrable-without-retention", None, None),
    (F, "msig-fits-without-retention", "+ debit + retention + 16 * a", "+ debit + 16 * a"),
    # R2-6: a saved state is one run's
    (C, "chain-first-line-wins", '            res[x["name"]] = x\n', '            res.setdefault(x["name"], x)\n'),
    (C, "chain-resume-skips-failed", '        if v in R.PASS:\n', '        if r["name"] in res:\n'),
    (C, "chain-second-deploy-ok", "            if dep:\n", "            if False:\n"),
    (C, "chain-row-before-deploy-ok", "        elif not dep:\n", "        elif False:\n"),
    (C, "chain-cut-off-line-skipped", "            raise bad(\"not a whole line of JSON\") from None", "            continue"),
    (C, "chain-deploy-incomplete-ok", "            if lost:\n", "            if False:\n"),
    (C, "chain-resume-state-unread", "        P.same_state(a.state, dep, ident", "        (lambda *x: 0)(a.state, dep, ident"),
    (C, "chain-resume-rows-unread", "rows=rows_of(set_, config))", "rows=[])"),
    (C, "chain-report-other-rows-ok", ' or dep["rows"] != rows_of(set_, dep["config"]):', ":"),
    (T, "state-no-genesis", None, None),
    (T, "state-no-code", None, None),
    (T, "state-no-release", None, None),
    (T, "state-shared-keys-only", None, None),
    (T, "state-last-unread", None, None),
    (T, "state-last-block-unread", None, None),
    (T, "state-empty-is-fresh", None, None),
    (T, "state-any-plan", None, None),
    (T, "state-release-without-libraries", None, None),
    # R2-8, R2-9
    (T, "pcall-cap-literal", None, None),
    (T, "pcall-floor-of-2-24", None, None),
    (T, "precompile-rows-cap-literal", None, None),
    (T, "refusal-selector-only", None, None),
    (T, "refusal-arguments-uncounted", None, None),
    (Z, "pqzpool-arguments-dropped", "    return bool(d and want) and d == _E.named_error(want),", "    return bool(d and want) and d[:8] == _E.named_error(want)[:8],"),
    (Z, "pqzpool-error-without-arguments", '("FeatureNotSet(uint8)", 5),  # FREEZE', '"FeatureNotSet(uint8)",'),
    (Z, "pqzpool-probe-names-nothing", "    return bool(d and want) and d == _E.named_error(want),", "    return bool(d) and d == _E.named_error(want),"),
    (C, "chain-diagnostic-is-a-revert", '    d = E.revert_data(m)\n', '    d = (__import__("re").search(r"0x([0-9a-fA-F]{8,})", m) or [0, None])[1]\n'),
    # R2-11: the release build through every driver
    (LT, "artifacts-reset-on-import", None, None),
    (LT, "artifacts-reset-in-run", None, None),
    (LT, "face-unpinned", None, None),
    (LT, "face-any-length", None, None),
    # 2026-12-20: a refunded receipt (the final run's poolExclude) taken only under EIP-3529's cap
    (F, "fit-refund-uncapped", " and blk - total <= blk // REFUND_QUOTIENT):", "):"),
]  # fmt: skip
# a change that another file's self-test sees: (file changed, old, new)
ELSEWHERE = {"e2e-falcon-signs-hash": (E2E, "signer.seed, m if signer.kind in FALCON else kc(TAG[signer.kind], m))",
                                       "signer.seed, kc(TAG[signer.kind], m))"),
             "pool-split-cap-literal": (P, "        cap = tx_cap(self.reg)\n", "        cap = 1 << 24\n"),
             "reuse-latest-release": (P, 'ab.view(fac, "releaseOf", kind, VERSION)',
                                      'ab.view(fac, "releaseOf", kind, ab.view(fac, "latestVersion", kind))'),
             "reuse-latest-env": (P, '"tokenEnvOf", kind, rel["envVersion"])',
                                  '"tokenEnvOf", kind, ab.view(fac, "latestTokenEnvVersion", kind))'),
             "reuse-libraries-unchecked": (P, "*at.items()]:", "*list(at.items())[-len(mods) :]]:"),
             "reuse-env-length-unchecked": (P, "        if len(libs) != len(names):", "        if False:"),
             "create-version-literal": (P, "        VERSION,\n", "        1,\n"),
             "verifiers-rpc-not-restored": (PV, "        E.rpc = held\n", "        pass\n"),
             "pool-empty-group-runs-the-stage": (P, "    if not run:  # ", "    if False:  # "),
             "neg-e2e-substring": (E2E, "    check(refused_with(got, want), f", "    check(want.lower() in got.lower(), f"),
             "neg-pq-substring": (Q, "    ok = E.refused_with(got, want)", "    ok = want.lower() in got.lower()"),
             "neg-mldsa-substring": (M, "    ok = E.refused_with(got, want)", "    ok = want.lower() in got.lower()"),
             "neg-any-arguments": (E2E, "(d == w or (len(w) == 8 and d.startswith(w)))", "d.startswith(w[:8])"),
             "ceilings-work-of-the-spike": (PC, '("RAGEQUIT-HID", 1): 960_000', '("RAGEQUIT-HID", 1): 200_000'),
             "ceilings-auditor-copy-unmeasured": (PC, '("RAGEQUIT-HID", 2): 1_145_000', '("RAGEQUIT-HID", 2): 960_000'),
             "ceilings-overhead-zero": (PC, "\nAUTH_OVERHEAD = 22_000", "\nAUTH_OVERHEAD = 0"),
             "ceilings-margin-moved": (PC, "LIMIT = CAP - 1_000_000", "LIMIT = CAP - 900_000"),
             "registrable-without-retention": (PC, ' - t["debit_retention_gas"]', ""),
             "entry-work-of-the-spike": (PC, '("WITHDRAW-HIDDEN", 1): 875_000', '("WITHDRAW-HIDDEN", 1): 100_000'),
             "entry-work-over-rounded": (PC, '("LINK", 1): 835_000', '("LINK", 1): 845_000'),
             "entry-hidden-two-legs-unmeasured": (PC, '("WITHDRAW-HIDDEN", 2): 1_065_000',
                                                  '("WITHDRAW-HIDDEN", 2): 875_000'),
             "state-no-genesis": (P, "vals = (chain, genesis, ", "vals = (chain, 0, "),
             "state-no-code": (P, "code_hash(reg), code_hash(fac), SET, rel)", "0, 0, SET, rel)"),
             "state-no-release": (P, "code_hash(fac), SET, rel)", "code_hash(fac), SET, 0)"),
             "state-shared-keys-only": (P, "        if k not in saved or k not in now or saved[k] != now[k]:",
                                        "        if k in saved and k in now and saved[k] != now[k]:"),
             "state-last-unread": (P, '    if not rc or rc["blockHash"] != last["block"]:', "    if False:"),
             "state-last-block-unread": (P, '    if not rc or rc["blockHash"] != last["block"]:', "    if not rc:"),
             "state-empty-is-fresh": (P, '    if st is not None:\n        same_state(', '    if st:\n        same_state('),
             "state-any-plan": (P, "tokens=names, rows=planned)", "tokens=names, rows=names)"),
             "state-release-without-libraries": (P, 'for n, a in [(name, rel["implementation"]), *at.items()]}}',
                                                 'for n, a in [(name, rel["implementation"])]}}'),
             "pcall-cap-literal": (P, '"data": "0x" + inp.hex(), "gas": hex(cap)}', '"data": "0x" + inp.hex(), "gas": hex(1 << 24)}'),
             "pcall-floor-of-2-24": (P, "        if floor_of(len(inp)) <= cap:", "        if 21_000 + 64 * len(inp) <= 1 << 24:"),
             "precompile-rows-cap-literal": (P, "        precompile_rows(tx_cap(reg))", "        precompile_rows(1 << 24)"),
             "refusal-selector-only": (P, 'E.revert_data(str(e)) == E.named_error(named(r["refusal"])),',
                                       'E.refused_with(str(e), E.named_error(named(r["refusal"]))[:8]),'),
             "refusal-arguments-uncounted": (P, "    if len(args) != len([t for", "    if False and len(args) != len([t for"),
             "artifacts-reset-on-import": (PV, "import forkcheck as F  # noqa: E402\n",
                                           'import forkcheck as F  # noqa: E402\n\nE.OUT_DIR = os.environ.get("FOUNDRY_OUT", "out")\n'),
             "artifacts-reset-in-run": (PV, "def run(nodes, key, agree=False, env=os.environ):\n",
                                        'def run(nodes, key, agree=False, env=os.environ):\n    E.OUT_DIR = env.get("FOUNDRY_OUT", "out")\n'),
             "face-unpinned": (E2E, "        require_pinned(name, at, D.libs)\n", "\n"),
             "face-any-length": (E2E, '        return f"{len(got):,} B of code, the validated build\'s {len(want):,} B"',
                                 '        return ""'),
             "neg-verdict-any-field": (Z, '("PqzVerdictMismatch(uint8)", 2),', '"PqzVerdictMismatch(uint8)",')}  # fmt: skip


def main():
    g.takes(names=[o for o in sys.argv[1:] if any(o in m[1] for m in MUTANTS)])
    g.refuse_dirty([F, C, E2E, P, PV, Q, Z, M, PC], ROOT)
    only = sys.argv[1:]
    todo = [m for m in MUTANTS if not only or any(o in m[1] for o in only)]
    survived = 0
    env = {"EVM_OUT": "out/release"} | os.environ
    dl = {f: g.limit([sys.executable, "-I", *CMD[f]], cwd=EVM, env=env) for f in {m[0] for m in todo}}
    for test, name, old, new in todo:
        f, old, new = ELSEWHERE.get(name, (test, old, new))
        src = f.read_bytes()
        if src.decode().count(old) != 1:
            print(f"[mutants] refused: {name}: the anchor is not unique", flush=True)
            raise SystemExit(2)
        saved = {f: src}
        try:
            f.write_text(src.decode().replace(old, new))
            r = g.run([sys.executable, "-I", *CMD[test]], dl[test], cwd=EVM, env=env, capture_output=True, text=True)
        finally:
            g.restore(saved)
        res = g.outcome(r, "killed" if r.returncode != 0 else "SURVIVED")
        survived += res == "SURVIVED"
        fails = [ln[6:] for ln in (r.stdout or "").splitlines() if ln.startswith("FAIL  ")]
        print(f"{name} | {res} | {'; '.join(fails)[:200] or (r.stderr or '')[-200:].strip()}", flush=True)
    print(f"[mutants] {len(todo)} mutants, {len(todo) - survived} killed, {survived} survived", flush=True)
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
