# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 30's mutants (POOL_TASK=30) and controller call 28's erin rule: one change at a time, each killed by the
self-test its row names (ragequitfit.py, ragequitfit_chain.py, e2e.py, test_pool_e2e.py), through scripts/mutant_guard.py (ARCH-POS-0023).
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
CMD = {F: [str(F), "self-test"], C: [str(C), "self-test"], E2E: [str(E2E), "--self-test"], T: [str(T)]}
MUTANTS = [
    (F, "fit-any-revert-is-cap", '    return bool(e) and not e.startswith("0x") and bool(CAP_REFUSAL.search(e))',
     "    return bool(e)"),
    (F, "fit-accepted-unfit-ok", '        return "ACCEPTED_UNDER_BOUND"  # ', '        return "LANDED"  # '),
    (F, "fit-control-not-required", '    return "REFUSED_CAP" if control_landed else "NO_CONTROL"',
     '    return "REFUSED_CAP"'),
    (F, "fit-gas-from-estimate", '    tot, mx = int(receipt["gasUsed"], 16), int(block["gasUsed"], 16)',
     '    tot, mx = int(receipt.get("gasEstimate", receipt["gasUsed"]), 16), int(block["gasUsed"], 16)'),
    (F, "fit-row-list-by-hand", ' for d in x["depositorKinds"]]',
     ' for d in x["depositorKinds"] if d["kind"] in ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")]'),
    (F, "fit-call-at-cap-is-cap", '        return ans.get("gas", 0) >= cap + ROOM and ', '        return ans.get("gas", 0) >= cap and '),
    (F, "fit-auth-any-ua", '    want = SEL_AUTH + ua.removeprefix("0x")', "    want = SEL_AUTH"),
    (F, "fit-gap-without-length-charge", "    return d, 16 * d + charge(mx) - charge(proof_len)", "    return d, 16 * d"),
    (F, "fit-no-calldata-floor", "    return max(regular + g, 15_000 + 64 * (calldata + d))", "    return regular + g"),
    (F, "fit-msig-no-debit-bound", " and w + w // 63 + 5_000 + debit + 16 * a <= tx_cap\n", "\n"),
    (F, "fit-msig-classical-holder", "    return (any(caps[m][2] for m in ms) and w <= budget", "    return (w <= budget"),
    (F, "fit-coverage-skips-missing", '"missing": [r["name"] for r in rs if r["name"] not in res]', '"missing": []'),
    (F, "fit-coverage-no-max-length", '        if x.get("atMax") is not None and x["atMax"] > cap:', "        if False:"),
    (F, "fit-engine-without-base", '"pqz": base["pqz"] + pool["pqz"]', '"pqz": pool["pqz"]'),
    (C, "chain-control-after-unfit", '(r["variant"], r["expected"] == "unfit", ', '(r["variant"], r["expected"] != "unfit", '),
    (C, "chain-shape-auditor-dropped", '    return cfg, 2 if flags[7] == "1" else 0', "    return cfg, 0"),
    (C, "chain-one-key-part", "            for part in range(E.ML_PARTS.get(kind, 0) if kind in E.ML_CACHED else 0):",
     "            for part in range(1 if kind in E.ML_CACHED else 0):"),
    (C, "chain-offchain-proves-key", "        if proof is None or not self.proven:", "        if proof is None:"),
    (C, "chain-first-line-wins", '                res[x["name"]] = x\n', '                res.setdefault(x["name"], x)\n'),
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
    (F, "fit-split-ignores-cap", "    under = [x for x in sides if x[0] <= cap]", "    under = sides"),
    (F, "fit-split-no-floor", " + used(top), 15_000 + 64 * len(cd))", " + used(top), 0)"),
    (F, "fit-no-auth-frame-ok", '        raise ValueError("GAS_NO_AUTH_FRAME: no requireAuthorized of the depositor in the trace")',
     "        return regular, state, None, None"),
    (F, "fit-no-verifier-frame-ok", "    if not outer:", "    if False:"),
    (F, "fit-nested-verifier-counted", " if not any(a[:n] in under for n in range(len(a)))]", "]"),
    (F, "fit-verify-over-auth-ok", "    if verify > auth:", "    if False:"),
    (F, "fit-landed-unfit-always-explained", ' - check <= row["limit"]:', " - check <= 0:"),
    (F, "fit-landed-unfit-cap-ignored", 'x["atMax"] + row["bound"] - check <=', 'x["atMax"] <='),
    (F, "fit-cap-literal", '        return ans.get("gas", 0) >= cap + ROOM', '        return ans.get("gas", 0) >= CAP + ROOM'),
    (T, "pool-split-cap-literal", None, None),
]  # fmt: skip
# a change that another file's self-test sees: (file changed, old, new)
ELSEWHERE = {"e2e-falcon-signs-hash": (E2E, "signer.seed, m if signer.kind in FALCON else kc(TAG[signer.kind], m))",
                                       "signer.seed, kc(TAG[signer.kind], m))"),
             "pool-split-cap-literal": (P, "split(rc, b, tr, tx_cap(self.reg))", "split(rc, b, tr, 1 << 24)")}  # fmt: skip


def main():
    g.refuse_dirty([F, C, E2E, P], ROOT)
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
