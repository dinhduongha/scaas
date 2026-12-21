#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Group `pqzpublicwraps` of the on-chain run: the kind 5 public wraps (CTR-TOK-0032) on the local Nethermind copy, by
`script/pqz/public_wraps_e2e.py` imported unchanged (its own e2e.py deploy with the kind 5 release behind the publish
guard; test 13's reference creation; the value path on the d = 2 public wrap: wrap, shield, the pool deposit, a
stranger's `rescue(U)` moving 0, the pool withdraw, the unshield, `unwrap` in full), every transaction recorded as `pq.py`
records e2e.py's (imported first: its Sender and Deployer wrapped), book `deployments/onchain-<net>-pqzpublicwraps.json`.
The copy runs the pool schedule from genesis (matrix.sh's COPY_ENGINE), so `PW_POOL_AT` is 0 and the schedule rows are
not this run's. After pq, pqoff and pqzpool (one chain, one deployer nonce line).
  python3 -I script/onchain/pqzpublicwraps.py --net local --rpc http://<copy signer>:8545
Env: as pqzpool.py (EVM_OUT the release build, POOL_VECTORS, PQZ_PROVE). Test keys 0x…01-0x…03 and e2e's test seeds only.
UNAUDITED."""

import argparse
import hashlib
import os
import sys
import time

GROUP = "pqzpublicwraps"
# a fresh deploy salt (as pqzpool's phases: the copy holds pq's, pqoff's and pqzpool's e2e deploys already), set before
# e2e.py is imported (it reads DEPLOY_SALT then)
os.environ["DEPLOY_SALT"] = "0x" + hashlib.sha256(f"scaas.onchain.{GROUP}.{time.time_ns()}".encode()).hexdigest()
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pq as Q  # noqa: E402  (e2e.py's sends recorded, the book writer)
import pqzpool  # noqa: E402  (the builds' checks, the copy's test profile)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", required=True)
    ap.add_argument("--rpc", required=True)
    a = ap.parse_args()
    pqzpool.builds()
    if a.net == "local" and not os.environ.get("PQ_TEST_PROFILE_JSON"):
        os.environ["PQ_TEST_PROFILE_JSON"] = pqzpool.profile(a.rpc)
    os.environ.setdefault("PW_POOL_AT", "0")
    sys.path.insert(0, os.path.join(Q.EVM, "script/pqz"))
    import public_wraps_e2e as W  # noqa: E402  (after pq: its send hook wraps pq's recorder)

    Q.NET, Q.GROUP = a.net, GROUP
    os.makedirs(Q.OUTD, exist_ok=True)
    E = Q.E
    E.RPC = a.rpc
    E.PROOF_PATH_ONLY = True
    E.proof_path = W.flow
    W.POOL_AT[0] = int(os.environ["PW_POOL_AT"])
    rc = 0
    try:
        E.run(*(int(k, 0) for k in (os.environ.get("ONCHAIN_PQ_KEYS") or "1,2,3").split(",")))
    except SystemExit as e:
        rc = e.code or 0
    except Exception as e:  # noqa: BLE001
        import traceback

        E.check(False, f"aborted: {type(e).__name__}: {e}\n{traceback.format_exc()}")
    Q.write(Q.REC, Q.DEP)
    with open(os.path.join(Q.OUTD, f"{GROUP}-{a.net}.log"), "w") as f:
        f.write("\n".join(E.LOG) + f"\n\nresult: {len(E.FAILS)} failure(s)\n")
    bad = sum(1 for r in Q.REC if r["status"] == 0)
    print(f"[{GROUP}] {len(Q.REC)} records, {bad} failed, {len(E.FAILS)} FAIL lines; e2e rc {rc}", flush=True)
    return 1 if rc or bad or E.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
