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
  REFUSED_CAP            an unfit row refused by the node for the cap (tx_gas_cap.CAP_REFUSAL's words; or `out of gas` or
                         UAVerifyGas() for a call offered the cap and ROOM of state gas above it, EIP-8037), after its
                         control (the same call by a depositor of a fitting kind) landed
  NO_CONTROL             an unfit row refused while its control did not land: counts for nothing
  LANDED_WITHIN_BOUND    an unfit row the chain accepted, and its measured gas explains the record's refusal (landed_unfit):
                         the record prices the kind's whole cap and a margin the transaction did not use
  ACCEPTED_UNDER_BOUND   any other unfit row the chain accepted: recorded with its real gas and reported, a finding
  FAIL <error>           any other refusal (ProofRejected(), AuthRejected(), an unfunded sender), by name
Gas columns (gas): the receipt (the transaction alone in its block: receipt gasUsed = regular + state, the block's
gasUsed = their max, EIP-8037) and the trace (the registry's frame = the authorization, its outermost verifier frames
inside it); never the estimate; a landed row without them is a failure by name (GAS_...). The proofs are honest, so shorter than the verifier's maximum; the gap is priced per row (gap, at_max)
and both figures are recorded (controller call 28 (a)). The chain part is ragequitfit_chain.py, run by ragequitfit.sh.

    ragequitfit.py self-test
    ragequitfit.py rows --set <set>            the rows and their expectation, per configuration
    ragequitfit.py engine --set <set>          engine.Pqz of a copy at the set, from block 0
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
sys.path.insert(0, NM)
import pool_ceilings  # noqa: E402

# the cap the record's figures are computed at; a run takes its chain's, the registry's txGasCap()
CAP = pool_ceilings.CAP
PASS = ("LANDED", "REFUSED_CAP", "LANDED_WITHIN_BOUND")
ROOM = (
    24_000_000  # state gas above the regular cap in an offered call (EIP-8037): its refusal is then the regular part's
)
STARVED = "0xedd8d6f8"  # UAVerifyGas(): a check that would start with less gas than it must hand over (T-AUTH-4)
SEL_AUTH = "0x9600639d"  # requireAuthorized(bytes32,bytes32,bytes32,UASig); ragequitfit_chain.py checks it
sys.path.insert(0, os.path.join(EVM, "script"))
from tx_gas_cap import CAP_REFUSAL  # noqa: E402  (the clients' words for a gas above the per-transaction cap)


def schedule(set_):
    return os.path.join(NM, f"runs/2026-12-13-t13-pool-{set_}-engine-pqz.json")


def prices(path):
    """op 12's price per (id, stmtLen) in the record's schedule (the last row of each wins, as the node's later entry)."""
    with open(path) as f:
        sch = json.load(f)["schedules"]
    return {(r["id"], r["stmtLen"]): r["gas"] for s in sch for r in s["pqz"] if r["op"] == 12}


def rows(set_, ceilings=CEILINGS, price=None, offchain=False):
    """Every per-kind ragequit row of the set: one per (shape, depositor kind) and one msig per shape at the largest w
    registration admits; `config` soft (cache, Solidity, msig) or precompile. `offchain`: the soft rows on an OFFCHAIN
    token (config offchain), which pays no op 12: price 0."""
    with open(ceilings) as f:
        keys = json.load(f)["sets"][set_]["keys"]
    price = price if price is not None else prices(schedule(set_))
    out = []
    for k in keys:
        for x in k["shapes"]:
            if "depositorKinds" not in x:
                continue
            p = 0 if offchain else price[(k["id"], k["stmtLen"])]
            pay = "public" if x["variant"].startswith("RAGEQUIT-PUB") else "hidden"
            base = {"set": set_, "variant": x["variant"], "shape": x["shape"], "payout": pay, "id": k["id"],
                    "stmtLen": k["stmtLen"], "maxProofLen": x["maxProofLen"], "price": p}  # fmt: skip
            m = x["msig"]
            w = m["registrableW"]
            ks = [(d["kind"], d["path"], d["verify"], d["figure"], d["calldata"]) for d in x["depositorKinds"]]
            for kind, path, bound, fig, cd in ks + [("msig", "cache", w, m["figureBeforeAuth"] - w, x["calldata"])]:
                if offchain and path == "precompile":
                    continue
                over = fig < p
                out.append(base | {"config": "offchain" if offchain else "precompile" if path == "precompile" else "soft", "kind": kind,
                                   "path": path, "bound": bound, "figure": fig, "overFigure": over,
                                   "limit": pool_ceilings.LIMIT if pool_ceilings.kind_of(cd) == "7825-margin" else CAP,
                                   "expected": "unfit" if over and pay == "hidden" else "fit"}
                           | ({"w": w} if kind == "msig" else {}))  # fmt: skip
    return out


def new_rows(set_):
    """The kinds the record holds no bound for: Falcon on its precompile, at every shape. Recorded as measured, named as
    new rows, outside the record's count."""
    base = {(r["variant"], r["shape"]): r for r in rows(set_) if r["config"] == "precompile"}
    return [r | {"kind": k, "bound": None, "figure": None, "overFigure": False, "expected": "fit", "new": True}
            for r in base.values() for k in ("fndsa512", "fndsa1024")]  # fmt: skip


def engine(set_):
    """engine.Pqz of a copy at the set, from block 0: the set's base rows and ML-DSA prices (engine-pqz.json's first
    schedule at its own set, else chain/engine-pqz-provisional-<n>.json), the record's pool rows and prices, Falcon's
    prices (engine-pqz.json's pool schedule). A ragequit pays a pool row alone (op 12)."""
    own = "engine-pqz" if set_ == "n2304-kmax4096" else f"engine-pqz-provisional-{set_.split('-')[0]}"
    with open(os.path.join(NM, f"chain/{own}.json")) as f:
        base = json.load(f)["schedules"][0]
    with open(schedule(set_)) as f:
        pool = json.load(f)["schedules"][0]
    with open(os.path.join(NM, "chain/engine-pqz.json")) as f:
        fn = json.load(f)["schedules"][1]
    return {"schedules": [base | pool | {k: fn[k] for k in ("fndsa512Gas", "fndsa1024Gas")}
                          | {"timestamp": "0x0", "pqz": base["pqz"] + pool["pqz"]}]}  # fmt: skip


def pad32(n):
    return (n + 31) // 32 * 32


def registrable(set_):
    """The largest msig worst case registration admits at the set, as the record takes it (pool_ceilings.py)."""
    return pool_ceilings.registrable_w(set_)


def msig_w(ms, caps):
    """An n-of-n msig's registered worst case (UARegistryRegLib `_worst` + `_worstHeld`); `caps`: {kind: (verify cap,
    signature bytes, post-quantum)}."""
    cs = [caps[m][0] for m in ms]
    return sum(cs) + 45_000 * len(ms) + 3_500 + max(0, max(cs) - 400_000) // 63


def msig_fits(ms, caps, budget, tx_cap, debit):
    """The registry admits the n-of-n msig as a PQZ holder: PQ-eligible (`_pqEligible`: the classical weight below the
    threshold), `verifyBudget`, the debit bound (`_debitFits`). The registration itself checks the rest on the chain."""
    w, a = msig_w(ms, caps), sum(192 + pad32(caps[m][1]) for m in ms)
    return (any(caps[m][2] for m in ms) and w <= budget and w + w // 63 + 5_000 + debit + 16 * a <= tx_cap
            and debit + 64 * a <= tx_cap)  # fmt: skip


def msig_shape(caps, budget, tx_cap, debit, n=8):
    """(w, members): the n-of-n msig (at most `n` members, one level) of the largest worst case the registry admits; of
    equal ones the one of fewest members, then the first by name. A member only adds to w and to the calldata, so a set over
    a limit is not grown. Kinds of equal figures count once, by the first name."""
    ks, best = [k for k in sorted(caps) if k == min(x for x in caps if caps[x] == caps[k])], (0, 0, [])

    def grow(i, ms):
        nonlocal best
        for j in range(i, len(ks)):
            c = [*ms, ks[j]]
            pq = [*c, next(k for k in ks if caps[k][2])]  # the limits alone: a classical set may still take a pq member
            if not (msig_fits(c, caps, budget, tx_cap, debit) or msig_fits(pq, caps, budget, tx_cap, debit)):
                continue
            if msig_fits(c, caps, budget, tx_cap, debit):
                best = max(best, (msig_w(c, caps), -len(c), c), key=lambda b: b[:2])
            if len(c) < n:
                grow(j, c)

    grow(0, [])
    return best[0], best[2]


# the member kinds ragequitfit_chain.py signs: the five post-quantum ones, then clientkeys' scripts/ua-signers.mjs (controller
# call 28, the ruling on the msig row's w)
SIGNED = ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024", "secp256k1", "p256", "bls12381-minsig")


def deployed_kinds():
    """{kind: (verify cap, signature bytes, post-quantum)} of every registered single-record member kind the deploy enables
    with no precompile for the PQ kinds: the caps of script/DeployBase.sol, the kinds of UAKinds.isMember, the bytes of
    UARegistryRegLib._sigBytes, read from the sources. A member kind without a cap there is refused by name."""

    def src(p):
        with open(os.path.join(EVM, p)) as f:
            return f.read()

    num = lambda x: int(x.replace("_", ""), 0)  # noqa: E731
    dep, lib = src("script/DeployBase.sol"), src("src/ua/UARegistryRegLib.sol")
    kinds = {
        k: int(v, 16)
        for k, v in re.findall(r"uint16 internal constant (\w+) = (0x[0-9a-f]{4});", src("src/ua/UAKinds.sol"))
    }
    const = {k: num(v) for k, v in re.findall(r"uint64 internal constant (CAP_\w+) = ([\d_]+);", dep)}
    rows = re.findall(r"KindConfig\(\s*UAKinds\.(\w+),[^;]*?(CAP_\w+|\b[\d_]+),\s*false,\s*0\s*\)", dep)
    caps = {k: const[v] if v in const else num(v) for k, v in rows}
    sig = {k: num(v) for k, v in re.findall(r"kind == UAKinds\.(\w+)\) return ([\d_]+);", lib)}
    other = num(re.search(r"function _sigBytes\(.*?\n        return ([\d_]+);", lib, re.S).group(1))
    out = {}
    for k, v in kinds.items():
        pq = 0x0130 <= v <= 0x013F
        if not (0x0100 <= v <= 0x0119 or v == 0x0121 or pq):  # no native id, no nested msig, no Zether or PQZ key
            continue
        cap = const.get("CAP_" + k) if pq else caps.get(k)
        if cap is None:
            raise SystemExit(f"FIT_KIND_CAP {k}: no cap read from script/DeployBase.sol")
        out[k.lower().replace("_", "-")] = (cap, sig.get(k, other), pq)
    return out


def msig_row(set_, kinds=SIGNED, cap=CAP):
    """`msig_shape` over the deployed kinds at the set (`kinds` None: all of them, signed here or not) and the cap."""
    sys.path.insert(0, os.path.join(EVM, "script/pqz"))
    import publish_guard

    caps = {k: v for k, v in deployed_kinds().items() if kinds is None or k in kinds}
    return msig_shape(caps, 12_000_000, cap, publish_guard.debit_min_gas(set_))


def gap(row, proof_len):
    """(calldata bytes, gas) between a proof of `proof_len` bytes and the verifier's maximum for the row's shape: 16 gas a
    byte of padded calldata and op 12's length charge (pool_ceilings.py's). An honest proof cannot be made longer: its
    opened columns are drawn by Fiat-Shamir (controller call 28 (a))."""
    mx = row["maxProofLen"]
    if proof_len > mx:
        raise ValueError(f"PROOF_OVER_MAX: {proof_len} > {mx}")
    charge = lambda n: 3 * ((5 + row["stmtLen"] + n + 31) // 32)  # noqa: E731
    d = pad32(mx) - pad32(proof_len)
    return d, 16 * d + charge(mx) - charge(proof_len)


def at_max(row, proof_len, regular, calldata):
    """The transaction's regular gas at the verifier's maximum proof length: the measured gas plus the gap, or the
    calldata floor (15,000 + 64 a byte) where that is larger."""
    d, g = gap(row, proof_len)
    return max(regular + g, 15_000 + 64 * (calldata + d))


def control_of(row, all_rows):
    """An unfit row's control: a fitting row of the same configuration, shape and payout (the dearest fitting single key
    there), or None."""
    c = [r for r in all_rows if r["config"] == row["config"] and r["variant"] == row["variant"]
         and r["shape"] == row["shape"] and r["expected"] == "fit" and r["kind"] != "msig"]  # fmt: skip
    return min(c, key=lambda r: r["figure"]) if c else None


def is_cap(ans, cap):
    """The node's refusal for the per-transaction cap (`cap`, the registry's `txGasCap()`), and only that: its own words for
    a gas above the cap, or a call offered the cap plus ROOM of state gas that ran out of regular gas (`out of gas`, or the
    registry's UAVerifyGas())."""
    e = ans.get("error") or ""
    if ans.get("stage") == "call":
        return ans.get("gas", 0) >= cap + ROOM and (e == STARVED or bool(re.search(r"out of gas", e, re.I)))
    m = re.search(r"allowance \((\d+)\)", e)
    if m and int(m.group(1)) < cap:
        return False
    return bool(e) and not e.startswith("0x") and bool(CAP_REFUSAL.search(e))


def classify(row, ans, control_landed, cap):
    """ans: {stage: estimate | call | send, error: the node's message (a revert as its 0x data), landed: bool};
    control_landed: whether the row's control landed (an unfit row only)."""
    err = ans.get("error")
    if row["expected"] == "fit":
        return "LANDED" if ans.get("landed") and not err else f"FAIL {err or 'not landed'}"
    if ans.get("landed") and not err:
        return "ACCEPTED_UNDER_BOUND"  # `landed_unfit` may name it once its gas is measured
    if not is_cap(ans, cap):
        return f"FAIL {err or 'not landed'}"
    return "REFUSED_CAP" if control_landed else "NO_CONTROL"


def landed_unfit(row, x):
    """An unfit row that landed, its gas `x` measured. The record's figure prices the kind's whole cap and keeps the
    figure's limit (`limit`: 2^24 less the 7825-margin, or 2^24 at the floor): LANDED_WITHIN_BOUND only where the measured
    gas at the maximum proof length, with what the check left of that cap, is over that limit, so the refusal was the
    bound's own; any other is ACCEPTED_UNDER_BOUND. An msig's w holds its members' overhead: its check is the whole
    authorization."""
    check = x.get("auth" if row["kind"] == "msig" else "verify")
    if check is None or x.get("atMax") is None or x["atMax"] + row["bound"] - check <= row["limit"]:
        return "ACCEPTED_UNDER_BOUND"
    return "LANDED_WITHIN_BOUND"


TOL = 50_000  # between a transaction's regular gas and its trace's account of it (the base cost's version)


def split(receipt, block, trace, cap):
    """(regular, state) of a transaction alone in its block (refused otherwise). receipt gasUsed = regular + state; the
    block's gasUsed = max(regular, state) (EIP-8037); the regular one is at most `cap`, the chain's per-transaction cap
    (EIP-7825, the registry's `txGasCap()`). Both under it: the one the trace's top frame accounts for (15,000, its
    calldata at 4 and 16 gas and its execution, or the floor of 64 a byte), else (None, None), unknown. Evidence that
    cannot be is refused by name: neither under the cap, or a top frame that accounts for the one over it."""
    if int(receipt["transactionIndex"], 16) != 0 or len(block["transactions"]) != 1:
        raise ValueError("GAS_NOT_ALONE: the transaction is not alone in its block")
    tot, mx = int(receipt["gasUsed"], 16), int(block["gasUsed"], 16)
    sides = sorted({(mx, tot - mx), (tot - mx, mx)})
    under = [x for x in sides if x[0] <= cap]
    if not under:
        raise ValueError(f"GAS_SPLIT_OVER_CAP: {sides[0][0]:,} and {sides[0][1]:,}, both over {cap:,}")
    near = []
    if trace is not None:
        top = next(f for f in trace if not f["traceAddress"])
        cd = bytes.fromhex(top["action"].get("input", "0x")[2:])
        want = max(15_000 + 16 * len(cd) - 12 * cd.count(0) + used(top), 15_000 + 64 * len(cd))
        near = [x for x in sides if abs(x[0] - want) <= TOL]
        if len(near) == 1 and near[0] not in under:
            raise ValueError(f"GAS_SPLIT_CONTRADICTION: the trace accounts for {near[0][0]:,}, over {cap:,}")
    if len(under) == 1:
        return under[0]
    return near[0] if len(near) == 1 else (None, None)


def used(f):
    return int((f.get("result") or {}).get("gasUsed", "0x0"), 16)


def gas(receipt, block, trace, registry, ua, verifiers, cap):
    """(regular, state, authorization, verifiers) of a landed transaction alone in its block (`split`). The authorization =
    the registry frame `requireAuthorized(ua, ...)` of the depositor `ua` (trace_transaction's frames), verifiers = the
    outermost frames of the registry's `verifiers` under it (a verifier's call to itself is inside its frame). Each part a
    row needs is there and no larger than what holds it, else refused by name."""
    regular, state = split(receipt, block, trace, cap)
    if regular is None:
        raise ValueError("GAS_SPLIT_UNKNOWN: the trace's top frame accounts for neither part")
    to = lambda f: (f["action"].get("to") or "").lower()  # noqa: E731
    want = SEL_AUTH + ua.removeprefix("0x")
    reg = [f for f in trace if to(f) == registry.lower() and f["action"].get("input", "").startswith(want)]
    if not reg:
        raise ValueError("GAS_NO_AUTH_FRAME: no requireAuthorized of the depositor in the trace")
    at, vs = reg[0]["traceAddress"], {v.lower() for v in verifiers}
    under = {tuple(f["traceAddress"]): used(f) for f in trace if f["traceAddress"][: len(at)] == at and to(f) in vs}
    outer = [g for a, g in under.items() if not any(a[:n] in under for n in range(len(a)))]
    if not outer:
        raise ValueError("GAS_NO_VERIFIER_FRAME: no verifier under the depositor's authorization")
    auth, verify = used(reg[0]), sum(outer)
    if verify > auth:
        raise ValueError(f"GAS_VERIFY_OVER_AUTH: verifiers {verify:,} in an authorization of {auth:,}")
    if auth > regular:
        raise ValueError(f"GAS_AUTH_OVER_REGULAR: an authorization of {auth:,} in {regular:,} of regular gas")
    return regular, state, auth, verify


def coverage(rs, res, cap):
    """The rows against their results {name: {verdict, regular, state, auth, verify, atMax}}: the ones not run, the ones
    as expected, the findings (a failure, an unfit row that landed, an authorization over its bound, over 2^24 at the
    maximum proof length)."""
    out = {"missing": [r["name"] for r in rs if r["name"] not in res], "ok": 0, "findings": []}
    for r in rs:
        x = res.get(r["name"])
        if x is None:
            continue
        bad = []
        if x["verdict"] not in PASS:
            bad.append(x["verdict"])
        if x.get("auth") is not None and r["bound"] is not None and x["auth"] > r["bound"]:
            bad.append(f"the authorization {x['auth']:,} over its bound {r['bound']:,}")
        if x.get("atMax") is not None and x["atMax"] > cap:
            bad.append(f"{x['atMax']:,} at the maximum proof length, over {cap:,}")
        out["ok"] += not bad
        out["findings"] += [f"{r['name']}: {b}" for b in bad]
    return out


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
    caps = {(k, p): cap for k, p, _, cap, _ in pool_ceilings.DEPOSITOR_KINDS}
    rs = rows("n2304-kmax4096")
    want(all(caps[(r["kind"], r["path"])] == r["bound"] for r in rs if r["kind"] != "msig"),
         "every single-key row's bound = pool_ceilings.DEPOSITOR_KINDS' cap")  # fmt: skip
    want(all(r["w"] == registrable("n2304-kmax4096") for r in rs if r["kind"] == "msig"),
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
    cap_call = {"stage": "call", "gas": CAP + ROOM, "error": "out of gas"}
    starved = {"stage": "call", "gas": CAP + ROOM, "error": "0xedd8d6f8"}  # UAVerifyGas()
    cap_est = {"stage": "estimate", "error": "gas required exceeds allowance (16777216)"}
    cap_send = {"stage": "send", "error": "transaction gas limit too high (cap: 16777216, tx: 16900000)"}
    proof = {"stage": "call", "gas": CAP + ROOM, "error": "0xc3b0d8cd"}  # ProofRejected()
    funds = {"stage": "send", "error": "insufficient funds for gas * price + value"}
    landed = {"stage": "send", "landed": True}
    want(classify(unfit, cap_call, True, CAP) == "REFUSED_CAP",
         "the cap at eth_call (out of gas with the state gas's room above 2^24): REFUSED_CAP")  # fmt: skip
    want(classify(unfit, dict(cap_call, gas=CAP), True, CAP).startswith("FAIL"),
         "out of gas at 2^24 exactly may be the state gas (EIP-8037): not the cap")  # fmt: skip
    want(classify(unfit, starved, True, CAP) == "REFUSED_CAP",
         "UAVerifyGas() with the state gas's room above 2^24 (a check starved by the cap): REFUSED_CAP")  # fmt: skip
    want(classify(unfit, dict(starved, gas=15_000_000), True, CAP).startswith("FAIL"),
         "UAVerifyGas() below the cap is not the cap")  # fmt: skip
    want(classify(unfit, {"stage": "estimate", "error": "gas required exceeds allowance (15000000)"}, True, CAP).startswith(
         "FAIL"), "an estimate refused at an allowance below 2^24 is not the cap")  # fmt: skip
    want(classify(unfit, cap_est, True, CAP) == "REFUSED_CAP", "the cap at the estimate: REFUSED_CAP")
    want(classify(unfit, cap_send, True, CAP) == "REFUSED_CAP", "the cap at the send: REFUSED_CAP")
    want(classify(unfit, proof, True, CAP) == "FAIL 0xc3b0d8cd", "ProofRejected() is not the cap: FAIL by name")
    want(classify(unfit, funds, True, CAP).startswith("FAIL insufficient"), "an unfunded sender is not the cap: FAIL")
    want(classify(unfit, {"stage": "call", "gas": 15_000_000, "error": "out of gas"}, True, CAP).startswith("FAIL"),
         "out of gas below the cap is not the cap")  # fmt: skip
    want(classify(unfit, landed, True, CAP) == "ACCEPTED_UNDER_BOUND", "an unfit row that lands: ACCEPTED_UNDER_BOUND")
    want(classify(unfit, cap_call, False, CAP) == "NO_CONTROL", "a refusal without its landed control: NO_CONTROL")
    want(classify(fit, landed, False, CAP) == "LANDED", "a fitting row that lands: LANDED")
    want(classify(fit, proof, False, CAP).startswith("FAIL"), "a fitting row refused: FAIL")
    # an unfit row that lands: within the record's bound only where what the check left of its cap explains the refusal
    u = {"kind": "fndsa1024", "bound": 5_250_000, "limit": CAP - 1_000_000}
    # the copy's measurement of 2026-12-19
    x = {"regular": 1, "state": 1, "auth": 4_818_975, "verify": 4_801_944, "atMax": 16_324_551}
    want(landed_unfit(u, x) == "LANDED_WITHIN_BOUND",
         "an unfit row that lands, its gas and the rest of its cap over the figure's limit: LANDED_WITHIN_BOUND")  # fmt: skip
    want(landed_unfit(u, dict(x, atMax=15_777_216)) == "LANDED_WITHIN_BOUND",
         "an unfit row that lands under the limit, over it only by the rest of its cap: LANDED_WITHIN_BOUND")  # fmt: skip
    want(landed_unfit(u, dict(x, atMax=15_777_216 - 448_056)) == "ACCEPTED_UNDER_BOUND",
         "an unfit row that lands and would at its whole cap: ACCEPTED_UNDER_BOUND")  # fmt: skip
    want(landed_unfit(u, dict(x, verify=None)) == "ACCEPTED_UNDER_BOUND",
         "an unfit row that lands, its check not measured: ACCEPTED_UNDER_BOUND")  # fmt: skip
    m = {"kind": "msig", "bound": 10_139_611, "limit": CAP}
    want(landed_unfit(m, dict(x, auth=10_000_000, verify=9_000_000, atMax=CAP - 139_611)) == "ACCEPTED_UNDER_BOUND",
         "an msig's w holds its members' overhead: its authorization is what is left of w")  # fmt: skip
    reg, ver, ua = "0x" + "aa" * 20, "0x" + "cc" * 20, "0x" + "11" * 32
    cd = "0x" + "00" * 1_000 + "01" * 500  # 4,000 + 8,000 of calldata
    rc = {"transactionIndex": "0x0", "gasUsed": hex(9_000_000), "gasEstimate": hex(1)}
    blk = {"transactions": ["0x01"], "gasUsed": hex(7_000_000)}

    def frame(at, to, inp, used):
        return {"action": {"to": to, "input": inp}, "result": {"gasUsed": hex(used)}, "traceAddress": at}

    def refused(f, name, what):
        try:
            f()
            want(False, what)
        except ValueError as e:
            want(str(e).startswith(name), f"{what}: {name}")

    # the verdict's own authorization (another UA) before the depositor's; the depositor's frame holds two verifier frames,
    # the first with a call to itself inside (the ML-DSA verifiers'), which is no third one (R1-11)
    top = lambda g: frame([], "0x" + "bb" * 20, cd, g)  # noqa: E731
    tr = [top(7_000_000 - 27_000),
          frame([0], reg, SEL_AUTH + "22" * 32, 50_000), frame([0, 0], ver, "0x01", 40_000),
          frame([1], reg, SEL_AUTH + ua[2:], 4_000_000),
          frame([1, 1], ver, "0x01", 3_000_000), frame([1, 1, 0], ver, "0x02", 2_900_000),
          frame([1, 2], ver, "0x01", 600_000)]  # fmt: skip
    want(gas(rc, blk, tr, reg, ua, {ver}, CAP) == (7_000_000, 2_000_000, 4_000_000, 3_600_000),
         "gas: regular 7,000,000 and state 2,000,000 from the receipt and the block; the depositor's authorization "
         "4,000,000 and its outermost verifiers 3,600,000 from the trace, the verdict's frame left out")  # fmt: skip
    tr2 = [top(2_000_000 - 27_000)] + tr[1:]
    refused(lambda: gas(rc, blk, tr2, reg, ua, {ver}, CAP), "GAS_AUTH_OVER_REGULAR",
            "an authorization over the transaction's regular gas")  # fmt: skip
    want(split(rc, blk, tr2, CAP) == (2_000_000, 7_000_000), "split: the trace's top frame names the regular side")
    # R1-4: the cap is the chain's; the calldata's price and the floor are part of the regular side
    want(split(rc, blk, tr2, 6_000_000) == (2_000_000, 7_000_000) == split(rc, blk, None, 6_000_000),
         "split: one component under the chain's cap is the regular one")  # fmt: skip
    refused(lambda: split(rc, blk, tr, 6_000_000), "GAS_SPLIT_CONTRADICTION",
            "a trace that names the component over the cap")  # fmt: skip
    refused(lambda: split(dict(rc, gasUsed=hex(16_000_000)), dict(blk, gasUsed=hex(8_000_000)), None, 7_999_999),
            "GAS_SPLIT_OVER_CAP", "both components over the cap")  # fmt: skip
    want(split(rc, blk, None, CAP) == (None, None), "split: no trace, both under the cap: unknown")
    want(split(rc, blk, [top(4_000_000)], CAP) == (None, None), "split: a top frame that explains neither: unknown")
    big = "0x" + "00" * 100_000  # floor 15,000 + 6,400,000; standard 15,000 + 400,000 + 100,000
    want(split(dict(rc, gasUsed=hex(7_000_000)), dict(blk, gasUsed=hex(6_415_000)),
               [frame([], reg, big, 100_000)], CAP) == (6_415_000, 585_000),
         "split: a floor-bound transaction's regular side is its calldata floor, not the side near its execution")  # fmt: skip
    refused(lambda: gas(rc, blk, [top(4_000_000), *tr[1:]], reg, ua, {ver}, CAP), "GAS_SPLIT_UNKNOWN",
            "a landed row whose split is unknown")  # fmt: skip
    # R1-5: a landed row holds its frames
    refused(lambda: gas(rc, blk, tr[:3], reg, ua, {ver}, CAP), "GAS_NO_AUTH_FRAME", "no authorization frame")
    refused(lambda: gas(rc, blk, tr[:4], reg, ua, {ver}, CAP), "GAS_NO_VERIFIER_FRAME", "no verifier frame")
    refused(lambda: gas(rc, blk, [*tr[:4], frame([1, 1], ver, "0x", 4_000_001)], reg, ua, {ver}, CAP),
            "GAS_VERIFY_OVER_AUTH", "verifier frames over the frame that holds them")  # fmt: skip
    want(not is_cap({"stage": "call", "gas": CAP + ROOM, "error": "out of gas"}, 2 * CAP)
         and is_cap({"stage": "call", "gas": 2 * CAP + ROOM, "error": "out of gas"}, 2 * CAP),
         "is_cap: the cap of the chain, not 2^24")  # fmt: skip
    r0 = {"maxProofLen": 1000, "stmtLen": 480}
    want(
        gap(r0, 900) == (96, 96 * 16 + 3 * (47 - 44)),
        "gap: 96 B of padded calldata at 16 gas and op 12's length charge",
    )
    want(gap(r0, 1000) == (0, 0), "gap: none at the maximum length")
    want(at_max(r0, 900, 7_000_000, 10_000) == 7_000_000 + 1_545, "at_max: the measured regular gas plus the gap")
    want(at_max(r0, 900, 655_000, 10_000) == 15_000 + 64 * 10_096, "at_max: the calldata floor where it is larger")
    try:
        gap(r0, 1001)
        want(False, "a proof over the verifier's maximum refused")
    except ValueError as e:
        want("OVER_MAX" in str(e), "a proof over the verifier's maximum refused PROOF_OVER_MAX")
    try:
        gas(dict(rc, transactionIndex="0x1"), blk, tr, reg, ua, {ver}, CAP)
        want(False, "a transaction not alone in its block refused")
    except ValueError as e:
        want("GAS_NOT_ALONE" in str(e), "a transaction not alone in its block refused GAS_NOT_ALONE")
    # the msig shape of the largest admitted worst case (UARegistryRegLib's rules)
    caps = {"a": (4_250_000, 2_420, True), "b": (5_250_000, 1_280, True), "c": (50_000, 1_024, False)}
    w, ms = msig_shape(caps, 12_000_000, CAP, 6_359_000)
    want(w == msig_w(ms, caps) and w <= 10_195_070 and msig_fits(ms, caps, 12_000_000, CAP, 6_359_000),
         f"msig_shape: {len(ms)} members, w {w:,} inside the registry's limit")  # fmt: skip
    want(
        msig_w(["a", "a"], caps) == 2 * 4_295_000 + 3_500 + 3_850_000 // 63,
        "msig_w: the two caps, 45,000 each, the hold",
    )
    want(
        not msig_fits(["c"] * 3, caps, 12_000_000, CAP, 6_359_000),
        "an msig of classical members alone is no PQZ holder",
    )
    want(not msig_fits(["b", "b"], caps, 12_000_000, CAP, 6_359_000), "an msig over the debit bound does not fit")
    want(not msig_fits(["a", "a"], caps, 8_000_000, CAP, 0), "an msig over verifyBudget does not fit")
    # the msig row's w: the deployed caps' own maximum, over the kinds signed here and over every deployed kind. A new kind
    # or another cap moves one of these, so the row cannot go stale unseen (controller call 28)
    dk = deployed_kinds()
    want(dk["p256"] == (400_000, 1_024, False) and dk["bls12381-minsig"] == (200_000, 1_024, False)
         and dk["fndsa1024"] == (5_250_000, 1_280, True) and set(SIGNED) <= set(dk) and len(dk) == 20,
         f"deployed_kinds: the caps of DeployBase.sol, {len(dk)} member kinds")  # fmt: skip
    for s, signed, every in (
        ("n2304-kmax4096", (10_139_611, ["bls12381-minsig", "fndsa512", "fndsa512", "mldsa44", "p256"]),
         (10_140_484, ["bip340", "bls12381-multi", "fndsa1024", "mldsa44"])),
        ("n2048-kmax1024", (9_032_626, ["mldsa87"]),
         (9_045_484, ["bls12381-multi", "bls12381-multi", "bls12381-multi", "fndsa1024", "fndsa512"])),
    ):  # fmt: skip
        want(
            msig_row(s) == signed, f"{s}: the largest msig of the kinds signed here: w {msig_row(s)[0]:,}, {signed[1]}"
        )
        want(msig_row(s, None) == every, f"{s}: over every deployed kind: w {msig_row(s, None)[0]:,}, {every[1]}")
    # the OFFCHAIN rows and the kinds without a record row
    s = "n2304-kmax4096"
    off, soft = rows(s, offchain=True), [r for r in rows(s) if r["config"] == "soft"]
    want(len(off) == len(soft) and all(r["config"] == "offchain" and r["price"] == 0 and r["expected"] == "fit"
         for r in off), "the OFFCHAIN rows: the soft rows without op 12's price, each expected to land")  # fmt: skip
    new = new_rows(s)
    want({r["kind"] for r in new} == {"fndsa512", "fndsa1024"} and len(new) == 24 and all(r["bound"] is None for r in new),
         "new_rows: Falcon on its precompile at every shape, no bound of the record")  # fmt: skip
    # coverage: a row not run is listed; a finding never passes as ok
    two = [dict(soft[0], name="x"), dict(soft[1], name="y")]
    res = {"x": {"verdict": "LANDED", "regular": 5, "state": 1, "auth": 3, "verify": 2, "atMax": 6}}
    rep = coverage(two, res, CAP)
    want(
        rep["missing"] == ["y"] and rep["ok"] == 1 and not rep["findings"], "coverage: a row not run is listed by name"
    )
    res["y"] = dict(res["x"], verdict="ACCEPTED_UNDER_BOUND")
    want(
        coverage(two, res, CAP)["findings"] == ["y: ACCEPTED_UNDER_BOUND"],
        "coverage: an unfit row that landed is a finding",
    )
    res["y"] = dict(res["x"], auth=two[1]["bound"] + 1)
    want(
        "over its bound" in coverage(two, res, CAP)["findings"][0],
        "coverage: an authorization over its bound is a finding",
    )
    res["y"] = dict(res["x"], atMax=CAP + 1)
    want(
        "maximum proof length" in coverage(two, res, CAP)["findings"][0],
        "coverage: over 2^24 at the maximum proof length is a finding",
    )
    # the engine of a copy at the set: the base rows, the record's pool rows, Falcon's prices
    e = engine(s)["schedules"]
    with open(os.path.join(NM, "chain/engine-pqz.json")) as f:
        ref = json.load(f)["schedules"][1]
    key = lambda x: sorted((r["op"], r["id"], r["stmtLen"], r["gas"]) for r in x["pqz"])  # noqa: E731
    want(len(e) == 1 and key(e[0]) == key(ref) and {k: v for k, v in e[0].items() if k not in ("pqz", "timestamp")} == {
         k: v for k, v in ref.items() if k not in ("pqz", "timestamp")},
         "engine(n2304-kmax4096) = engine-pqz.json's pool schedule, from block 0")  # fmt: skip
    ops = lambda x: sorted((r["op"], r["stmtLen"]) for r in x["pqz"] if r["op"] < 8)  # noqa: E731
    e2 = engine("n2048-kmax1024")["schedules"][0]
    want(len(ops(e2)) == len(ops(e[0])) > 0 and sum(r["op"] == 12 for r in e2["pqz"]) == 6,
         "engine(n2048-kmax1024): the set's own base rows and the record's op 12 rows")  # fmt: skip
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
    if argv[:1] == ["engine"] and len(argv) == 3 and argv[1] == "--set":
        print(json.dumps(engine(argv[2]), indent=1))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
