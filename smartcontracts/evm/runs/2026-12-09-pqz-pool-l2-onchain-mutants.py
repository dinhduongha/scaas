# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 29's mutants (POOL_TASK=29): one change at a time in script/onchain/pqzpool.py or sched.py, through
scripts/mutant_guard.py (ARCH-POS-0023). The chain mutants run pqzpool.py's precompile phase on a copy already up
(PQZPOOL_RPC, the copy's signer) over an earlier deploy (PQZPOOL_REUSE=<registry>,<factory>), with only the token groups
the mutant reaches (PQZPOOL_ONLY), in place of a whole `matrix.sh local` per mutant (the runs note says so). From
smartcontracts/evm:
  PQZPOOL_RPC=... PQZPOOL_REUSE=... PQ_TEST_PROFILE_JSON=... python3 -I runs/2026-12-09-pqz-pool-l2-onchain-mutants.py [name ...]
Prints `name | outcome | why`; rc 1 when one survives. UNAUDITED."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

EVM = Path(__file__).resolve().parents[1]
ROOT = EVM.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import mutant_guard as g  # noqa: E402

DRV = EVM / "script/onchain/pqzpool.py"
SCHED = EVM / "script/onchain/sched.py"
FIX_OLD = '[(n, k, t, U_["alice"].ua) for n, k, t in staged]'
FIX_NEW = (
    '[(n, k, next((x for m, _, x in staged if m.startswith("C-")), t) if n.startswith("D-") else t, U_["alice"].ua)'
    " for n, k, t in staged]"
)
# (name, file, old, new, token groups, kill: "rc" = the run fails, "note" = the note lists the row without a reason)
MUTANTS = [
    ("onchain-relayed-exclude-dropped", DRV, "            P.Rows.e_mtxPqzPoolExclude(self, r)\n",
     "            pass\n", "L", "note"),
    ("onchain-neg-expects-other", DRV, '"PoolDenomination", denomination=P.DENOMS[0])',
     '"PoolDisabled", denomination=P.DENOMS[0])', "D", "rc"),
    ("onchain-fixture-other-token", DRV, FIX_OLD, FIX_NEW, "D C", "rc"),
    ("onchain-group-not-scheduled", SCHED, '    "pqzpool",  # pqz-pool L2 Task 29', '    # "pqzpool",  # pqz-pool L2 Task 29',
     None, "self-test"),
]  # fmt: skip


def chain(only, out):
    env = dict(os.environ, PQZPOOL_ONLY=only, MATRIX_OUT=out, DEPLOY_NAME="local-pqzpool-testnet")
    env["DEPLOY_SALT"] = "0x" + os.urandom(32).hex()
    return [str(ROOT / "scripts/capped"), sys.executable, "-I", str(DRV), "--net", "local", "--rpc",
            os.environ["PQZPOOL_RPC"], "--phase", "precompile", "--reuse", os.environ["PQZPOOL_REUSE"]], env  # fmt: skip


def note(out):
    r = subprocess.run([sys.executable, "-I", str(EVM / "script/onchain/coverage.py"), "--out", out, "note", "--net",
                        "local"], cwd=EVM, capture_output=True, text=True)  # fmt: skip
    return [ln for ln in r.stdout.splitlines() if "mtxPqzPoolExclude(" in ln]


def main():
    g.takes(names=[o for o in sys.argv[1:] if any(o in m[0] for m in MUTANTS)])
    g.refuse_dirty([DRV, SCHED], ROOT)
    only = sys.argv[1:]
    todo = [m for m in MUTANTS if not only or any(o in m[0] for o in only)]
    survived = 0
    for name, f, old, new, groups, kill in todo:
        src = f.read_bytes()
        if src.decode().count(old) != 1:
            print(f"[mutants] refused: {name}: the anchor is not unique", flush=True)
            raise SystemExit(2)
        with tempfile.TemporaryDirectory() as out:
            if kill == "self-test":
                cmd, env = [sys.executable, "-I", str(SCHED), "self-test"], None
            else:
                cmd, env = chain(groups, out)
                (Path(out) / "coverage.json").write_bytes(
                    (EVM / "runs/2026-12-09-pqz-pool-l2-onchain-entries/coverage.json").read_bytes()
                )
            dl = g.deadline(600 if kill == "self-test" else 3600)
            saved = {f: src}
            try:
                f.write_text(src.decode().replace(old, new))
                r = g.run(cmd, dl, cwd=EVM, env=env, capture_output=True, text=True)
                rows = note(out) if kill == "note" else []
            finally:
                g.restore(saved)
            fails = [ln for ln in (r.stdout or "").splitlines() if ln.startswith("FAIL")]
            if kill == "note":
                dead = any("NO REASON RECORDED" in ln for ln in rows)
                why = (rows[0] if rows else "no mtxPqzPoolExclude row in the note") + f"; run rc {r.returncode}"
            else:
                dead = r.returncode != 0
                why = (fails[0] if fails else (r.stderr or r.stdout or "")[-200:].strip())[:220]
            res = g.outcome(r, "killed" if dead else "SURVIVED")
            survived += res == "SURVIVED"
            print(f"{name} | {res} | {why}", flush=True)
    print(f"[mutants] {len(todo)} mutants, {len(todo) - survived} killed, {survived} survived", flush=True)
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
