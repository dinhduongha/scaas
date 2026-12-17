#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 30 (owner 2026-12-13): the ragequit's fit per depositor kind on a real chain. The rows are read from
pqz-core/nethermind/pool-ceilings.json (each ragequit shape's `depositorKinds` and `msig`) and priced by the set's
schedule of the record (pqz-core/nethermind/runs/2026-12-13-t13-pool-<set>-engine-pqz.json, op 12 by id and stmtLen);
no list of shapes or kinds is kept here. A hidden row is `unfit` where its figure is below op 12's scheduled price (an
msig: its figure before the authorization minus w), else `fit`; a public row is `fit` (it must land, PQP-0053: the public
ragequit fits for every admitted kind), `overFigure` where its figure is below the price (the n2304-kmax4096 msig band
the owner accepted: over its 7825-margin figure, under 2^24).

The verdicts (classify):
  LANDED                 an expected-fit row's call landed (a control, a public ragequit)
  REFUSED_CAP            an unfit row refused by the node for the cap (tx_gas_cap.CAP_REFUSAL's words, or `out of gas` at
                         the 2^24 cap), after its control (the same call by a depositor of a fitting kind) landed
  NO_CONTROL             an unfit row refused while its control did not land: counts for nothing
  ACCEPTED_UNDER_BOUND   an unfit row the chain accepted: recorded with its real gas and reported, never relabelled ok
  FAIL <error>           any other refusal (ProofRejected(), AuthRejected(), an unfunded sender), by name
Gas columns (gas): the receipt (the transaction alone in its block: receipt gasUsed = regular + state, the block's
gasUsed = their max, EIP-8037) and the trace (the registry's capped verify frame = the authorization); never the
estimate.

    ragequitfit.py self-test
    ragequitfit.py rows --set <set>            the rows and their expectation, per configuration
UNAUDITED."""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.normpath(os.path.join(HERE, "../.."))
ROOT = os.path.normpath(os.path.join(EVM, "../.."))
NM = os.path.join(ROOT, "pqz-core/nethermind")
CEILINGS = os.path.join(NM, "pool-ceilings.json")
CAP = 1 << 24
sys.path.insert(0, os.path.join(EVM, "script"))
from tx_gas_cap import CAP_REFUSAL  # noqa: E402  (the clients' words for a gas above the per-transaction cap)


def schedule(set_):
    return os.path.join(NM, f"runs/2026-12-13-t13-pool-{set_}-engine-pqz.json")


def prices(path):
    """op 12's price per (id, stmtLen) in the record's schedule (the last row of each wins, as the node's later entry)."""
    with open(path) as f:
        sch = json.load(f)["schedules"]
    return {(r["id"], r["stmtLen"]): r["gas"] for s in sch for r in s["pqz"] if r["op"] == 12}


def rows(set_, ceilings=CEILINGS, price=None):
    """Every per-kind ragequit row of the set: one per (shape, depositor kind) and one msig per shape at the largest w
    registration admits; `config` soft (cache, Solidity, msig) or precompile."""
    with open(ceilings) as f:
        keys = json.load(f)["sets"][set_]["keys"]
    price = price if price is not None else prices(schedule(set_))
    out = []
    for k in keys:
        for x in k["shapes"]:
            if "depositorKinds" not in x:
                continue
            p = price[(k["id"], k["stmtLen"])]
            pay = "public" if x["variant"].startswith("RAGEQUIT-PUB") else "hidden"
            base = {"set": set_, "variant": x["variant"], "shape": x["shape"], "payout": pay, "id": k["id"],
                    "stmtLen": k["stmtLen"], "price": p}  # fmt: skip
            m = x["msig"]
            w = m["registrableW"]
            ks = [(d["kind"], d["path"], d["verify"], d["figure"]) for d in x["depositorKinds"]]
            for kind, path, bound, fig in ks + [("msig", "cache", w, m["figureBeforeAuth"] - w)]:
                over = fig < p
                out.append(base | {"config": "precompile" if path == "precompile" else "soft", "kind": kind,
                                   "path": path, "bound": bound, "figure": fig, "overFigure": over,
                                   "expected": "unfit" if over and pay == "hidden" else "fit"}
                           | ({"w": w} if kind == "msig" else {}))  # fmt: skip
    return out


def control_of(row, all_rows):
    """An unfit row's control: a fitting row of the same configuration, shape and payout (the dearest fitting single key
    there), or None."""
    c = [r for r in all_rows if r["config"] == row["config"] and r["variant"] == row["variant"]
         and r["shape"] == row["shape"] and r["expected"] == "fit" and r["kind"] != "msig"]  # fmt: skip
    return min(c, key=lambda r: r["figure"]) if c else None


def is_cap(ans):
    """The node's refusal for the per-transaction cap, and only that."""
    e = ans.get("error") or ""
    if ans.get("stage") == "call" and ans.get("gas") == CAP and re.search(r"out of gas", e, re.I):
        return True
    return bool(e) and not e.startswith("0x") and bool(CAP_REFUSAL.search(e))


def classify(row, ans, control_landed):
    """ans: {stage: estimate | call | send, error: the node's message (a revert as its 0x data), landed: bool};
    control_landed: whether the row's control landed (an unfit row only)."""
    err = ans.get("error")
    if row["expected"] == "fit":
        return "LANDED" if ans.get("landed") and not err else f"FAIL {err or 'not landed'}"
    if ans.get("landed") and not err:
        return "ACCEPTED_UNDER_BOUND"
    if not is_cap(ans):
        return f"FAIL {err or 'not landed'}"
    return "REFUSED_CAP" if control_landed else "NO_CONTROL"


def gas(receipt, block, trace, registry, verify_sel):
    """(regular, state, authorization) of a transaction alone in its block. receipt gasUsed = regular + state; the
    block's gasUsed = max(regular, state); the trace's top frame says which is the regular one (its gasUsed is regular
    gas); the authorization = the gasUsed of the registry's frame whose input starts with the verify selector."""
    if int(receipt["transactionIndex"], 16) != 0 or len(block["transactions"]) != 1:
        raise ValueError("GAS_NOT_ALONE: the transaction is not alone in its block")
    tot, mx = int(receipt["gasUsed"], 16), int(block["gasUsed"], 16)
    lo = tot - mx
    top = int(trace["gasUsed"], 16)
    regular, state = (mx, lo) if abs(top - mx) <= abs(top - lo) else (lo, mx)
    auth = None
    stack = [trace]
    while stack:
        f = stack.pop()
        if (f.get("to") or "").lower() == registry.lower() and (f.get("input") or "").startswith(verify_sel):
            auth = int(f["gasUsed"], 16)
            break
        stack += f.get("calls") or []
    return regular, state, auth


def self_test():
    import tempfile

    bad = []

    def want(ok, what):
        print(("ok    " if ok else "FAIL  ") + what)
        if not ok:
            bad.append(what)

    for s in ("n2048-kmax1024", "n2304-kmax4096"):
        with open(CEILINGS) as f:
            ks = json.load(f)["sets"][s]["keys"]
        n = sum(len(x["depositorKinds"]) + 1 for k in ks for x in k["shapes"] if "depositorKinds" in x)
        rs = rows(s)
        want(len(rs) == n and n > 0, f"{s}: {len(rs)} rows = the file's per-kind ragequit rows and one msig per shape")
        hid = {(r["kind"], r["path"]) for r in rs if r["payout"] == "hidden" and r["expected"] == "unfit"}
        want(("mldsa87", "cache") in hid, f"{s}: mldsa87 on the cache unfit in a hidden shape")
        want(all(r["expected"] == "fit" and (r["kind"] == "msig" or not r["overFigure"]) for r in rs
                 if r["payout"] == "public"), f"{s}: every public row expected to land, the single keys under their figure")  # fmt: skip
        want(all(control_of(r, rs) for r in rs if r["expected"] == "unfit" and r["payout"] == "hidden"),
             f"{s}: every unfit hidden row has a control")  # fmt: skip
    # the per-kind bounds are pool_ceilings.py's (the file the JSON is generated from)
    sys.path.insert(0, NM)
    import pool_ceilings

    caps = {(k, p): cap for k, p, _, cap, _ in pool_ceilings.DEPOSITOR_KINDS}
    rs = rows("n2304-kmax4096")
    want(all(caps[(r["kind"], r["path"])] == r["bound"] for r in rs if r["kind"] != "msig"),
         "every single-key row's bound = pool_ceilings.DEPOSITOR_KINDS' cap")  # fmt: skip
    want(all(r["w"] == pool_ceilings.registrable_w("n2304-kmax4096") for r in rs if r["kind"] == "msig"),
         "the msig rows' w = pool_ceilings.registrable_w")  # fmt: skip
    # a row added to the fixture appears; none kept by hand
    with tempfile.TemporaryDirectory() as d:
        with open(CEILINGS) as f:
            c = json.load(f)
        s = "n2304-kmax4096"
        x = next(x for k in c["sets"][s]["keys"] for x in k["shapes"]
                 if "depositorKinds" in x and x["variant"].startswith("RAGEQUIT-HID"))  # fmt: skip
        x["depositorKinds"].append(dict(x["depositorKinds"][0], kind="newkind", figure=1))
        p = os.path.join(d, "c.json")
        with open(p, "w") as f:
            json.dump(c, f)
        rs = rows(s, ceilings=p)
        want(len(rs) == len(rows(s)) + 1 and any(r["kind"] == "newkind" and r["expected"] == "unfit" for r in rs),
             "a row added to the fixture appears (unfit at figure 1)")  # fmt: skip
    unfit = {"expected": "unfit"}
    fit = {"expected": "fit"}
    cap_call = {"stage": "call", "gas": CAP, "error": "out of gas"}
    cap_est = {"stage": "estimate", "error": "gas required exceeds allowance (16777216)"}
    cap_send = {"stage": "send", "error": "transaction gas limit too high (cap: 16777216, tx: 16900000)"}
    proof = {"stage": "call", "gas": CAP, "error": "0xc3b0d8cd"}  # ProofRejected()
    funds = {"stage": "send", "error": "insufficient funds for gas * price + value"}
    landed = {"stage": "send", "landed": True}
    want(classify(unfit, cap_call, True) == "REFUSED_CAP", "the cap at eth_call (out of gas at 2^24): REFUSED_CAP")
    want(classify(unfit, cap_est, True) == "REFUSED_CAP", "the cap at the estimate: REFUSED_CAP")
    want(classify(unfit, cap_send, True) == "REFUSED_CAP", "the cap at the send: REFUSED_CAP")
    want(classify(unfit, proof, True) == "FAIL 0xc3b0d8cd", "ProofRejected() is not the cap: FAIL by name")
    want(classify(unfit, funds, True).startswith("FAIL insufficient"), "an unfunded sender is not the cap: FAIL")
    want(classify(unfit, {"stage": "call", "gas": 15_000_000, "error": "out of gas"}, True).startswith("FAIL"),
         "out of gas below the cap is not the cap")  # fmt: skip
    want(classify(unfit, landed, True) == "ACCEPTED_UNDER_BOUND", "an unfit row that lands: ACCEPTED_UNDER_BOUND")
    want(classify(unfit, cap_call, False) == "NO_CONTROL", "a refusal without its landed control: NO_CONTROL")
    want(classify(fit, landed, False) == "LANDED", "a fitting row that lands: LANDED")
    want(classify(fit, proof, False).startswith("FAIL"), "a fitting row refused: FAIL")
    reg, sel = "0x" + "aa" * 20, "0x12345678"
    rc = {"transactionIndex": "0x0", "gasUsed": hex(9_000_000), "gasEstimate": hex(1)}
    blk = {"transactions": ["0x01"], "gasUsed": hex(7_000_000)}
    tr = {"gasUsed": hex(7_000_000), "to": "0x" + "bb" * 20, "input": "0x",
          "calls": [{"to": reg, "input": sel + "00", "gasUsed": hex(4_000_000)}]}  # fmt: skip
    want(gas(rc, blk, tr, reg, sel) == (7_000_000, 2_000_000, 4_000_000),
         "gas: regular 7,000,000 and state 2,000,000 from the receipt and the block, the authorization from the trace")  # fmt: skip
    tr2 = dict(tr, gasUsed=hex(2_000_000))
    want(gas(rc, blk, tr2, reg, sel)[:2] == (2_000_000, 7_000_000), "gas: the trace's top frame names the regular side")
    try:
        gas(dict(rc, transactionIndex="0x1"), blk, tr, reg, sel)
        want(False, "a transaction not alone in its block refused")
    except ValueError as e:
        want("GAS_NOT_ALONE" in str(e), "a transaction not alone in its block refused GAS_NOT_ALONE")
    if bad:
        print(f"ragequitfit self-test: {len(bad)} FAIL")
        return 1
    print("ragequitfit self-test: ok")
    return 0


def main(argv):
    if argv[:1] == ["self-test"]:
        return self_test()
    if argv[:1] == ["rows"] and len(argv) == 3 and argv[1] == "--set":
        rs = rows(argv[2])
        for r in rs:
            print(f"{r['config']} | {r['set']} | {r['kind']} {r['path']} | {r['variant']} | {r['payout']} | "
                  f"{r['expected']} | figure {r['figure']:,} | price {r['price']:,}")  # fmt: skip
        print(f"{len(rs)} rows")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
