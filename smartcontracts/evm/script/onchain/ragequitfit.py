#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""pqz-pool L2 Task 30 (owner 2026-12-13): the ragequit's fit per depositor kind on a real chain. The rows are read from
pqz-core/nethermind/pool-ceilings.json (each ragequit shape's `depositorKinds` and `msig`) and priced by the set's
schedule of the record (pqz-core/nethermind/runs/2026-12-13-t13-pool-<set>-engine-pqz.json, op 12 by id and stmtLen);
no list of shapes or kinds is kept here. A hidden row is `unfit` where its figure is below op 12's scheduled price (an
msig: its figure before the authorization minus w), else `fit`; a public row is `fit` (it must land, PQP-0053: the public
ragequit fits for every admitted kind), `overFigure` where its figure is below the price (the n2304-kmax4096 msig band
the owner accepted: over its 7825-margin figure, under 2^24).

The verdicts, decided by `judge` alone, from a row's evidence (the receipt's and the block's gas, the trace's frames, the
node's refusal), for a new result, a resumed one and the report; a verdict written beside the evidence is never read:
  LANDED                 an expected-fit row's call landed, its measurements complete, consistent with each other and inside
                         the record's bounds
  REFUSED_CAP            an unfit row whose call, offered the cap and ROOM of state gas above it (EIP-8037), ran out of
                         regular gas (the node's exact out-of-gas answer or UAVerifyGas()), its nullifier unspent, after its
                         control (the same call by a depositor of a fitting kind) was itself proven LANDED, that control's
                         transaction recorded with the refusal; every result bound to its row (`bound_to`)
  NO_CONTROL             an unfit row refused while its control is not proven: counts for nothing
  LANDED_WITHIN_BOUND    an unfit row the chain accepted, and its measured gas explains the record's refusal (landed_unfit):
                         the record prices the kind's whole cap and a margin the transaction did not use
  ACCEPTED_UNDER_BOUND   any other unfit row the chain accepted: a finding
  FAIL <reason>          anything else, by name
`coverage` lists the rows that were not run and the findings.

  ragequitfit.py rows --set <set>      the set's rows
  ragequitfit.py engine --set <set>    engine.Pqz for a local copy of the set (its base rows, the record's pool rows)
  ragequitfit.py self-test
The chain run is ragequitfit.sh's. UNAUDITED."""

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
                                   "path": path, "bound": bound, "figure": fig, "overFigure": over, "calldata": cd,
                                   "limit": pool_ceilings.LIMIT if pool_ceilings.kind_of(cd) == "7825-margin" else CAP,
                                   "expected": "unfit" if over and pay == "hidden" else "fit"}
                           | ({"w": w} if kind == "msig" else {}))  # fmt: skip
    return out


def new_rows(set_):
    """The kinds the record holds no bound for: Falcon on its precompile, at every shape. Recorded as measured, named as
    new rows, outside the record's count."""
    return [r | {"config": "precompile", "path": "precompile", "bound": None, "figure": None, "overFigure": False,
                 "expected": "fit", "new": True} for r in rows(set_) if r["kind"] in ("fndsa512", "fndsa1024")]  # fmt: skip


def engine(set_):
    """engine.Pqz of a copy at the set, from block 0: the set's base rows and ML-DSA prices (engine-pqz.json's first
    schedule at its own set, else chain/engine-pqz-provisional-<n>.json), the record's pool rows and prices, Falcon's
    prices and, at its own set, every row of engine-pqz.json's pool schedule that neither holds (the taxed payments' and
    the second auditor's, ops 16 to 22 and that auditor's op 5); a provisional file carries the payments' itself, and the
    pool's are priced at no other set. A ragequit pays a pool row alone (op 12)."""
    own = "engine-pqz" if set_ == "n2304-kmax4096" else f"engine-pqz-provisional-{set_.split('-')[0]}"
    with open(os.path.join(NM, f"chain/{own}.json")) as f:
        base = json.load(f)["schedules"][0]
    with open(schedule(set_)) as f:
        pool = json.load(f)["schedules"][0]
    with open(os.path.join(NM, "chain/engine-pqz.json")) as f:
        fn = json.load(f)["schedules"][1]
    key = lambda r: (r["op"], r["id"].lower(), r["stmtLen"], r.get("legs"), r.get("auditorOn"))  # noqa: E731
    held = {key(r) for r in base["pqz"] + pool["pqz"]}
    late = [r for r in fn["pqz"] if key(r) not in held] if own == "engine-pqz" else []
    return {"schedules": [base | pool | {k: fn[k] for k in ("fndsa512Gas", "fndsa1024Gas")}
                          | {"timestamp": "0x0", "pqz": base["pqz"] + pool["pqz"] + late}]}  # fmt: skip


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


def msig_fits(ms, caps, budget, tx_cap, debit, retention):
    """The registry admits the n-of-n msig as a PQZ holder: PQ-eligible (`_pqEligible`: the classical weight below the
    threshold), `verifyBudget`, the debit bound (`_debitFits`, `retention` on its line 1 only). The registration itself checks the rest on the chain."""
    w, a = msig_w(ms, caps), sum(192 + pad32(caps[m][1]) for m in ms)
    return (any(caps[m][2] for m in ms) and w <= budget and w + w // 63 + 5_000 + debit + retention + 16 * a <= tx_cap
            and debit + 64 * a <= tx_cap)  # fmt: skip


def msig_shape(caps, budget, tx_cap, debit, retention, n=8):
    """(w, members): the n-of-n msig (at most `n` members, one level) of the largest worst case the registry admits; of
    equal ones the one of fewest members, then the first by name. A member only adds to w and to the calldata, so a set over
    a limit is not grown. Kinds of equal figures count once, by the first name."""
    ks, best = [k for k in sorted(caps) if k == min(x for x in caps if caps[x] == caps[k])], (0, 0, [])

    def grow(i, ms):
        nonlocal best
        for j in range(i, len(ks)):
            c = [*ms, ks[j]]
            pq = [*c, next(k for k in ks if caps[k][2])]  # the limits alone: a classical set may still take a pq member
            if not (
                msig_fits(c, caps, budget, tx_cap, debit, retention)
                or msig_fits(pq, caps, budget, tx_cap, debit, retention)
            ):
                continue
            if msig_fits(c, caps, budget, tx_cap, debit, retention):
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
    return msig_shape(caps, 12_000_000, cap, publish_guard.debit_min_gas(set_), publish_guard.debit_retention_gas(set_))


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


def control_of(row, all_rows):
    """An unfit row's control: a fitting row of the same configuration, shape and payout (the dearest fitting single key
    there), or None."""
    c = [r for r in all_rows if r["config"] == row["config"] and r["variant"] == row["variant"]
         and r["shape"] == row["shape"] and r["expected"] == "fit" and r["kind"] != "msig"]  # fmt: skip
    return min(c, key=lambda r: r["figure"]) if c else None


# The supported node's eth_call answer for a call out of gas (Nethermind 2.x). Typed, not recorded: to be confirmed from the
# first chain-copy run (the re-review's F1-3), and corrected there if the node's object differs.
OOG = {
    "code": -32000,
    "message": "out of gas",
}


def node_oog(err):
    """Whether `err` (e2e.rpc's message, `eth_call: {json}`) is the node's out-of-gas answer `OOG` and nothing else: no other
    words, no revert data (R3-7)."""
    m = re.fullmatch(r"eth_call: (\{.*\})", err, re.S)
    try:
        return bool(m) and json.loads(m.group(1)) == OOG
    except ValueError:
        return False


def is_cap(err, gas, cap):
    """Whether an eth_call's refusal `err` (the revert data, else the node's message) is the per-transaction cap's (`cap`,
    the registry's `txGasCap()`): a call offered the cap plus ROOM of state gas that ran out of regular gas, by the node's
    exact out-of-gas answer (`node_oog`) or as the registry's UAVerifyGas(); any other text is not the cap."""
    return gas >= cap + ROOM and (err == STARVED or node_oog(err))


def alone(receipt, block):
    """Refuses a transaction that failed, is not the one alone in its block, or whose block is another."""
    if int(receipt["status"], 16) != 1:
        raise ValueError("GAS_TX_FAILED: the transaction's status is not 1")
    if int(receipt["transactionIndex"], 16) != 0 or len(block["transactions"]) != 1:
        raise ValueError("GAS_NOT_ALONE: the transaction is not alone in its block")
    if block["transactions"] != [receipt["transactionHash"]] or block["hash"] != receipt["blockHash"]:
        raise ValueError("GAS_OTHER_BLOCK: the block does not hold the receipt's transaction")


TOL = 50_000  # between a transaction's standard gas and its trace's account of it (the base cost's version, refunds)
REFUND_QUOTIENT = 5  # EIP-3529's MAX_REFUND_QUOTIENT: a refund is at most the gas used before it // 5


def parts(total, blk, floor, std, cap, room=ROOM):
    """(the standard term, the state gas) of a transaction alone in its block: `total` its receipt's gasUsed =
    max(standard + state, floor), `blk` the block's = max(standard, state, floor) (EIP-7976, EIP-8037), `std` the standard
    term its trace accounts for (None: no trace). A block's gas over the floor is one of the two and the receipt holds the
    other: the standard one is the one at most `cap` (EIP-7825, the registry's `txGasCap()`) that the trace accounts for.
    A block's gas at the floor hides both: the standard term is the trace's, the state gas the rest of a receipt over the
    floor, else None, unknown. `room`: the gas the call was offered above the cap, for its state; state gas past it is drawn
    from the regular gas, and the trace may count it. (None, None): the evidence names neither. Evidence that cannot be is
    refused by name.
    A receipt below the block is a refund: the receipt nets it, the block's gas is taken before it (EIP-7778, this chain's
    eip7778TransitionTimestamp), and it is at most the gas used before it // 5 (EIP-3529, eip3529Transition). The block is then
    the standard term, which the trace must name (within TOL), and the receipt is below it by at most the block // 5 (the
    refund r = block + state - receipt <= (block + state) // 5 holds only then); the state gas is unknown (state - r is
    what the receipt holds). Any other receipt below the block is refused."""
    if total < blk:
        if not (floor <= total and std is not None and abs(std - blk) <= TOL and blk - total <= blk // REFUND_QUOTIENT):
            raise ValueError(f"GAS_IMPOSSIBLE: receipt {total:,}, block {blk:,}, calldata floor {floor:,}")
        return blk, None
    if not floor <= blk <= total <= 2 * blk:
        raise ValueError(f"GAS_IMPOSSIBLE: receipt {total:,}, block {blk:,}, calldata floor {floor:,}")
    if blk == floor:
        if std is None or room < floor:
            return None, None
        if not total - floor - TOL <= std <= floor + TOL:
            raise ValueError(f"GAS_SPLIT_CONTRADICTION: the trace accounts for {std:,} in a receipt of {total:,} at the "
                             f"floor {floor:,}")  # fmt: skip
        std = min(std, floor)
        return std, total - std if total > floor else None
    sides = sorted({(blk, total - blk), (total - blk, blk)})
    under = [x for x in sides if x[0] <= cap]
    if not under:
        raise ValueError(f"GAS_SPLIT_OVER_CAP: {sides[0][0]:,} and {sides[0][1]:,}, both over {cap:,}")
    if std is None:
        return under[0] if len(under) == 1 else (None, None)
    near = [x for x in under if -TOL <= std - x[0] <= TOL + max(0, x[1] - room)]
    if not near:
        raise ValueError(f"GAS_SPLIT_CONTRADICTION: the trace accounts for {std:,}; the receipt and the block hold "
                         f"{blk:,} and {total - blk:,}, the cap is {cap:,}")  # fmt: skip
    return near[0] if len(near) == 1 else (None, None)


def floor_of(n):
    """The calldata floor of `n` bytes (EIP-7976)."""
    return 15_000 + 64 * n


def data_gas(data):
    return 16 * len(data) - 12 * data.count(0)


def used(f):
    """A trace frame's gasUsed; a frame without it is no measurement."""
    g = (f.get("result") or {}).get("gasUsed")
    if g is None:
        raise ValueError(f"GAS_FRAME_UNMEASURED: the frame {f['traceAddress']} holds no gasUsed")
    return int(g, 16)


def top_of(trace, data):
    """The gas of the trace's top frame, which must be the call of `data`."""
    top = next((f for f in trace if not f["traceAddress"]), None)
    if top is None or top["action"].get("input", "0x").lower() != "0x" + data.hex():
        raise ValueError("GAS_OTHER_TRACE: the trace's top frame is not the transaction's call")
    return used(top)


def split(receipt, block, data, trace, cap, room=ROOM):
    """(standard, state, floor) of a landed call of `data` (`alone`, `parts`)."""
    alone(receipt, block)
    std = None if trace is None else 15_000 + data_gas(data) + top_of(trace, data)
    fl = floor_of(len(data))
    return *parts(int(receipt["gasUsed"], 16), int(block["gasUsed"], 16), fl, std, cap, room), fl


def evidence(receipt, block, data, trace, registry, ua, verifiers):
    """What a landed row keeps of its transaction, every figure as the node gave it: the receipt's and the block's gas, the
    calldata's standard gas, the top frame's execution, the authorization (the registry frame `requireAuthorized(ua, ...)` of
    the depositor `ua`) and its verifiers' (the outermost frames of `verifiers` under it: a verifier's call to itself is inside
    its frame). `verifiers` holds one address per key that signs, so an msig's members of one kind repeat it; a frame
    missing, one more, or one without its gas is refused by name."""
    alone(receipt, block)
    x = {"tx": receipt["transactionHash"], "block": receipt["blockHash"], "to": (receipt.get("to") or "").lower(),
         "gasUsed": int(receipt["gasUsed"], 16),
         "blockGas": int(block["gasUsed"], 16), "dataGas": data_gas(data), "top": top_of(trace, data)}  # fmt: skip
    to = lambda f: (f["action"].get("to") or "").lower()  # noqa: E731
    want = SEL_AUTH + ua.removeprefix("0x")
    reg = [f for f in trace if to(f) == registry.lower() and f["action"].get("input", "").startswith(want)]
    if not reg:
        raise ValueError("GAS_NO_AUTH_FRAME: no requireAuthorized of the depositor in the trace")
    at, vs = reg[0]["traceAddress"], sorted(v.lower() for v in verifiers)
    under = {tuple(f["traceAddress"]): f for f in trace if f["traceAddress"][: len(at)] == at and to(f) in vs}
    outer = [f for a, f in under.items() if not any(a[:n] in under for n in range(len(a)))]
    if sorted(to(f) for f in outer) != vs:
        raise ValueError(f"GAS_VERIFIER_FRAMES: {len(outer)} verifier calls under the authorization of {len(vs)} keys")
    frame = {tuple(f["traceAddress"]): f for f in trace}
    chain = [used(frame[tuple(at[:n])]) if tuple(at[:n]) in frame else -1 for n in range(len(at) + 1)]
    if chain != sorted(chain, reverse=True):
        raise ValueError(f"GAS_FRAME_OVER_PARENT: the frames down to the authorization hold {chain}")
    return x | {"auth": used(reg[0]), "verify": sum(map(used, outer))}


EVIDENCE = (
    "tx",
    "block",
    "offer",
    "gasUsed",
    "blockGas",
    "calldata",
    "dataGas",
    "proofLen",
    "top",
    "auth",
    "verify",
    "token",
    "bind",
    "to",
    "dataHash",
)
VERDICT = 96  # an OFFCHAIN token's call holds its verifier's 65-byte signature, padded, beyond the record's empty one


def measured(row, x, cap):
    """The figures of a landed row from its evidence (`evidence`, the call's and the proof's lengths): the standard term, the
    state gas and the floor as used, and the two regular terms at the verifier's maximum proof length, apart. Evidence
    that is incomplete, contradicts itself or is not this row's is refused by name."""
    for k in EVIDENCE:
        if not x.get(k):
            raise ValueError(f"GAS_EVIDENCE_MISSING {k}")
    n, fl = x["calldata"], floor_of(x["calldata"])
    if not 4 * n <= x["dataGas"] <= 16 * n:
        raise ValueError(f"GAS_CALLDATA: {x['dataGas']:,} of standard gas for {n:,} bytes")
    if not x["verify"] <= x["auth"] <= x["top"]:
        raise ValueError(f"GAS_FRAME_OVER_PARENT: verifiers {x['verify']:,}, authorization {x['auth']:,}, execution "
                         f"{x['top']:,}")  # fmt: skip
    # R3-4: a receipt is at most what its transaction offered; as it is max(standard + state, floor), that also bounds the
    # state gas drawn from the regular allowance past the offer's room (standard + state - room <= cap)
    if x["gasUsed"] > x["offer"]:
        raise ValueError(f"GAS_OVER_OFFER: a receipt of {x['gasUsed']:,}, the transaction offered {x['offer']:,}")
    room = max(0, x["offer"] - cap)
    std, state = parts(x["gasUsed"], x["blockGas"], fl, 15_000 + x["dataGas"] + x["top"], cap, room)
    if std is None:
        raise ValueError("GAS_SPLIT_UNKNOWN: the trace's top frame accounts for neither part")
    d, g = gap(row, x["proofLen"])
    more = n + d - row["calldata"]  # beside the record's call: the verdict's signature; an msig's several signatures
    if more < 0 if row["kind"] == "msig" else more != (VERDICT if row["config"] == "offchain" else 0):
        raise ValueError(f"GAS_OTHER_CALL: {n:,} B of calldata and a gap of {d:,}, the record's call holds "
                         f"{row['calldata']:,}")  # fmt: skip
    m = {
        "standard": std,
        "state": state,
        "floor": fl,
        "gap": g,
        "more": more,
        "stdMax": std + g,
        "floorMax": fl + 64 * d,
    }
    return m | {"atMax": max(m["stdMax"], m["floorMax"])}


def whole_cap(row, x, m):
    """The standard term at the maximum proof length with what the check left of the kind's cap. An msig's w holds its
    members' overhead: its check is the whole authorization."""
    return m["stdMax"] + row["bound"] - x["auth" if row["kind"] == "msig" else "verify"]


# how far the record stands over a landed hidden row: one work figure for both matrices and every kind, rounded up, and the
# dearest kind's overhead; 13,834 to 43,978 on the soft rows of 2026-12-19
SLACK = 45_000


def landed_unfit(row, x, m):
    """An unfit row that landed. The record's figure prices the kind's whole cap and keeps the figure's limit (`limit`: 2^24
    less the 7825-margin, or 2^24 at the floor): LANDED_WITHIN_BOUND only where the measured regular gas at the maximum
    proof length, with what the check left of that cap, is over that limit or under it by less than the record's own
    rounding (SLACK), so the refusal was the bound's own; any other is ACCEPTED_UNDER_BOUND. The unused cap is standard gas:
    it adds nothing above the calldata floor until it passes it."""
    full = max(whole_cap(row, x, m), m["floorMax"])
    return "LANDED_WITHIN_BOUND" if full > row["limit"] - SLACK else "ACCEPTED_UNDER_BOUND"


def judge(row, by, res, cap):
    """(the verdict, the figures) of the row's evidence res[row["name"]]: the only place a row is proven. `by`: {name:
    row}, for the control. A landing needs its whole evidence (`measured`), inside the bounds of the record; a refusal the
    regular cap's own (`is_cap`), an unspent nullifier and a control that is proven here too."""
    x = res[row["name"]]
    if x.get("fail"):
        return f"FAIL {x['fail']}", {}
    if x.get("set") != row["set"]:
        return f"FAIL a result at {x.get('set')}", {}
    if x.get("tx"):
        if x.get("spent") is not True:
            return "FAIL landed, yet the nullifier does not read spent", {}
        try:
            m = measured(row, x, cap)
            bound_to(row, x, res)
        except ValueError as e:
            return f"FAIL {e}", {}
        if x["to"] != x["token"].lower():  # the re-review's F1-5: the landing is a call of this row's token
            return f"FAIL GAS_OTHER_TARGET: the receipt's to {x['to']}, the row's token {x['token']}", m
        if m["atMax"] > cap:
            return f"FAIL {m['atMax']:,} at the maximum proof length, over {cap:,}", m
        if row["kind"] == "msig" and not (x["auth"] <= x.get("w", -1) <= row["w"]):
            return (
                f"FAIL GAS_MSIG_W: the authorization {x['auth']:,}, the registered w {x.get('w')}, the row's {row['w']:,}",
                m,
            )
        if row["bound"] is not None:
            check = x["auth" if row["kind"] == "msig" else "verify"]
            if check > row["bound"]:
                return f"FAIL the authorization {check:,} over its bound {row['bound']:,}", m
            rec = row["limit"] - row["figure"] + row["price"] + 16 * m["more"]
            if whole_cap(row, x, m) > rec:
                return f"FAIL {whole_cap(row, x, m):,} at the kind's whole cap, over the record's {rec:,}", m
        return "LANDED" if row["expected"] == "fit" else landed_unfit(row, x, m), m
    err = x.get("call")
    if err == "runs":
        return f"FAIL the call ran, the transaction did not land: {x.get('send')}", {}
    if row["expected"] == "fit" or not is_cap(err or "", x.get("callGas") or 0, cap):
        return f"FAIL {err or 'no answer recorded'}", {}
    if x.get("spent") is not False:
        return "FAIL refused, yet the nullifier does not read unspent", {}
    for k in ("estimate", "token", "bind"):  # every field the report reads (R3-6)
        if not x.get(k):
            return f"FAIL GAS_EVIDENCE_MISSING {k}", {}
    try:
        bound_to(row, x, res)
    except ValueError as e:
        return f"FAIL {e}", {}
    c = by.get(row["control"])
    v, m = judge(c, by, res, cap) if c and c["expected"] == "fit" and c["name"] in res else ("", {})
    # R3-6: the control that answered before the refusal, by its transaction recorded with the refusal
    before = c is not None and x.get("controlTx") is not None and x["controlTx"] == res.get(c["name"], {}).get("tx")
    return "REFUSED_CAP" if before and v == "LANDED" and (m["state"] or ROOM + 1) <= ROOM else "NO_CONTROL", {}


def bind_of(row):
    """What a result is bound to (R3-5): the row's configuration, call (entry, variant, shape, payout) and signer kind."""
    return {k: row[k] for k in ("config", "variant", "shape", "payout", "kind")}


def bound_to(row, x, res):
    """Refuses a result that is not this row's: another row's binding, or a token or landing transaction another result of
    the same state holds (one landing certifies one row; each row has its own token)."""
    if x.get("bind") != bind_of(row):
        raise ValueError(f"GAS_OTHER_ROW: the result is bound to {x.get('bind')}")
    for k in ("token", "tx"):
        if x.get(k) and any(y is not x and y.get(k) == x[k] for y in res.values()):
            raise ValueError(f"GAS_DUPLICATE_{k.upper()}: {x[k]} is another result's too")


def coverage(rs, res, cap):
    """The rows against their results {name: evidence}: the ones not run, the ones `judge` proves, the findings."""
    by = {r["name"]: r for r in rs}
    v = {n: judge(r, by, res, cap)[0] for n, r in by.items() if n in res}
    return {"missing": [n for n in by if n not in res], "ok": sum(x in PASS for x in v.values()),
            "findings": [f"{n}: {x}" for n, x in v.items() if x not in PASS]}  # fmt: skip


def sample(row):
    """Evidence `judge` proves for the row, made up for the self-tests: an unfit row's refusal, a fit row's landing 10,000
    gas under the record's figure."""
    h = format(abs(hash(row["name"])) % (1 << 60), "015x")  # one transaction, block and token a row
    x = {
        "name": row["name"],
        "set": row["set"],
        "callGas": CAP + ROOM,
        "call": "runs",
        "estimate": "runs",
        "spent": True,
        "token": "0x" + h.rjust(40, "a"),
        "bind": bind_of(row),
    }
    if row["expected"] == "unfit":
        ctl = row.get("control") and format(abs(hash(row["control"])) % (1 << 60), "015x")
        return x | {
            "call": STARVED,
            "estimate": STARVED,
            "spent": False,
            "controlTx": ctl and "0x" + ctl.rjust(64, "1"),
        }
    more = 1_600 if row["kind"] == "msig" else VERDICT if row["config"] == "offchain" else 0
    n, bound = row["calldata"] + more, row["bound"] or 250_000
    auth, verify = (bound - 50_000, bound - 60_000) if row["kind"] == "msig" else (bound + 10_000, bound - 10_000)
    std = 11_500_000 if row["figure"] is None else row["limit"] - row["figure"] + row["price"] + 16 * more - 60_000
    state, data = 21_700_000 if row["payout"] == "hidden" else 783_360, 16 * n - 70_000
    ms = (
        {"w": row["w"] - 40_000} if row["kind"] == "msig" else {}
    )  # the registered w of a signed shape, under the row's
    return x | ms | {"tx": "0x" + h.rjust(64, "1"), "block": "0x" + h.rjust(64, "2"), "to": x["token"], "dataHash": "0x" + h.rjust(64, "3"),
                     "offer": CAP + ROOM, "calldata": n,
                     "dataGas": data, "proofLen": row["maxProofLen"], "gasUsed": max(std + state, floor_of(n)),
                     "blockGas": max(std, state, floor_of(n)), "top": std - 15_000 - data, "auth": auth, "verify": verify}  # fmt: skip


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
    # one row proven, then the same row with one thing wrong (`judge`)
    base = {"n2304-kmax4096": rows("n2304-kmax4096")}["n2304-kmax4096"]
    u = next(r for r in base if r["kind"] == "fndsa1024" and r["variant"] == "RAGEQUIT-HID A0C0L0U0 p2")
    ctl = next(r for r in base if r["kind"] == "fndsa512" and r["variant"] == u["variant"])
    fit, unfit = dict(ctl, name="c", control=None), dict(u, name="u", control="c")
    by = {"c": fit, "u": unfit}

    def judged(row, what, **change):
        """The verdict on the row's sample with `change` made to it, beside its control's sample."""
        return judge(row, by, {"c": sample(fit)} | {row["name"]: sample(row) | change}, CAP)[0]

    def says(row, want_, what, **change):
        v = judged(row, what, **change)
        want(v.startswith(want_), f"{what}: {want_}" + ("" if v.startswith(want_) else f" (got {v})"))

    want(u["expected"] == "unfit" and judged(fit, "") == "LANDED" and judged(unfit, "") == "REFUSED_CAP",
         "a landing with its whole evidence: LANDED; a refusal for the cap beside its control: REFUSED_CAP")  # fmt: skip
    for k in EVIDENCE:
        says(fit, f"FAIL GAS_EVIDENCE_MISSING {k}" if k != "tx" else "FAIL", f"a landing without its {k}", **{k: None})
    # F1-5: a landing whose receipt names another contract than the row's token
    says(fit, "FAIL GAS_OTHER_TARGET", "a landing of another contract's call", to="0x" + "b" * 40)
    want(judge(fit, by, {"c": {"name": "c", "set": fit["set"], "verdict": "LANDED"}}, CAP)[0].startswith("FAIL"),
         "a verdict alone proves nothing")  # fmt: skip
    says(fit, "FAIL a result at n2048", "a result of another set", set="n2048-kmax1024")
    says(fit, "FAIL landed, yet", "a landing whose nullifier reads unspent", spent=False)
    says(fit, "FAIL GAS_OTHER_CALL", "a landing of another row's call", calldata=sample(fit)["calldata"] - 640)
    says(fit, "FAIL GAS_FRAME_OVER_PARENT", "verifiers over their authorization", verify=sample(fit)["auth"] + 1)
    says(fit, "FAIL GAS_FRAME_OVER_PARENT", "an authorization over the call's execution", auth=sample(fit)["top"] + 1)
    says(fit, "FAIL GAS_CALLDATA", "more standard gas than 16 a byte", dataGas=16 * sample(fit)["calldata"] + 1)
    says(fit, "FAIL the authorization", "a check over the kind's cap", verify=fit["bound"] + 1, auth=fit["bound"] + 2)
    std = floor_of(sample(fit)["calldata"]) + 100_000
    says(fit, "FAIL GAS_SPLIT_UNKNOWN", "a landing whose state gas is as large as its standard gas, within the trace's reach",
         top=std - 15_000 - sample(fit)["dataGas"], blockGas=std + 20_000, gasUsed=2 * std + 20_000)  # fmt: skip
    over = CAP + 1 - 15_000 - sample(fit)["dataGas"] - gap(fit, fit["maxProofLen"] - 32)[1]
    want(judge(dict(fit, bound=None), by, {"c": sample(fit) | {
        "proofLen": fit["maxProofLen"] - 32, "calldata": fit["calldata"] - 32, "top": over,
        "gasUsed": over + 15_000 + sample(fit)["dataGas"] + 21_700_000}}, CAP)[0].startswith("FAIL 16,777,217 at the maximum"),
        "a landing of a kind without a bound, over 2^24 at the maximum proof length")  # fmt: skip
    more = {k: sample(fit)[k] + 60_000 for k in ("gasUsed", "top")}
    says(fit, "FAIL 1", "a landing over the record's own figure: the record misses gas", **more)
    says(fit, f"FAIL {STARVED}", "a fitting row refused", tx=None, call=STARVED)
    says(fit, "FAIL the call ran, the transaction did not land: 0xc3b0d8cd", "a call that ran, the send refused",
         tx=None, send="0xc3b0d8cd")  # fmt: skip
    oog = "eth_call: " + json.dumps(OOG)  # OOG typed: to be confirmed from the first chain-copy run (F1-3)
    print(f"note  OOG {json.dumps(OOG)} is typed, to be confirmed from the first chain-copy run (F1-3)")
    says(unfit, "REFUSED_CAP", "the node's out of gas with the state gas's room above the cap", call=oog)
    says(unfit, "FAIL eth_call", "out of gas at 2^24 exactly may be the state gas (EIP-8037)", call=oog, callGas=CAP)
    # R3-7: only the node's exact answer; other words that hold "out of gas" are not the cap
    for t in (
        'eth_call: {"code": -32000, "message": "upstream error: out of gas estimate unavailable"}',
        "out of gas",
        'eth_call: {"code": -32000, "message": "out of gas", "data": "0x01"}',
        oog + " and more",
    ):
        says(unfit, "FAIL", f"not the node's out-of-gas answer: {t[:60]}", call=t)
    # R3-6: the refusal names the control's landing that preceded it; a later or another one proves nothing
    says(unfit, "NO_CONTROL", "a refusal saved before its control landed (no control transaction)", controlTx=None)
    says(unfit, "NO_CONTROL", "a refusal naming another control transaction", controlTx="0x" + "77" * 32)
    says(unfit, "FAIL GAS_EVIDENCE_MISSING estimate", "a refusal without its estimate", estimate=None)
    # R3-5: a result is its row's alone
    says(unfit, "FAIL GAS_OTHER_ROW", "a refusal bound to another row", bind=bind_of(fit))
    says(fit, "FAIL GAS_OTHER_ROW", "a landing of another row's call (another variant)", bind=bind_of(unfit))
    says(fit, "FAIL GAS_EVIDENCE_MISSING bind", "a landing bound to nothing", bind=None)
    want(judge(fit, by, {"c": sample(fit), "u": sample(unfit) | {"tx": sample(fit)["tx"]}}, CAP)[0].startswith(
         "FAIL GAS_DUPLICATE_TX"), "one landing transaction under two rows")  # fmt: skip
    want(judge(fit, by, {"c": sample(fit), "u": sample(unfit) | {"token": sample(fit)["token"]}}, CAP)[0].startswith(
         "FAIL GAS_DUPLICATE_TOKEN"), "one token under two rows")  # fmt: skip
    msr = dict(next(r for r in base if r["kind"] == "msig" and r["expected"] == "fit"), name="m", control=None)
    ok = judge(msr, {msr["name"]: msr}, {msr["name"]: sample(msr)}, CAP)[0]
    lo = judge(msr, {msr["name"]: msr}, {msr["name"]: sample(msr) | {"w": sample(msr)["auth"] - 1}}, CAP)[0]
    hi = judge(msr, {msr["name"]: msr}, {msr["name"]: sample(msr) | {"w": msr["w"] + 1}}, CAP)[0]
    nw = judge(msr, {msr["name"]: msr}, {msr["name"]: {k: v for k, v in sample(msr).items() if k != "w"}}, CAP)[0]
    want(ok == "LANDED" and all(v.startswith("FAIL GAS_MSIG_W") for v in (lo, hi, nw)),
         "an msig landing: its authorization within the registered w, that w within the row's; none recorded: FAIL")  # fmt: skip
    # R3-4: a receipt over the transaction's offer, or state gas past the offer's room drawn beyond the cap
    says(fit, "FAIL GAS_OVER_OFFER", "a receipt over its offer (60,290,329 against 40,777,216)",
         gasUsed=60_290_329, blockGas=45_000_000, top=15_290_329 - 15_000 - sample(fit)["dataGas"])  # fmt: skip
    says(fit, "FAIL GAS_OVER_OFFER", "a receipt one gas over a smaller offer", offer=sample(fit)["gasUsed"] - 1)
    says(fit, "LANDED", "a receipt of exactly its offer", offer=sample(fit)["gasUsed"])
    says(unfit, "FAIL 0xedd8d6f8", "UAVerifyGas() below the cap is not the cap", callGas=15_000_000)
    says(unfit, "FAIL 0xc3b0d8cd", "ProofRejected() is not the cap", call="0xc3b0d8cd")
    says(
        unfit,
        "FAIL insufficient",
        "an unfunded sender is not the cap",
        call="insufficient funds for gas * price + value",
    )
    says(unfit, "FAIL the node: 0xedd8d6f8", "the selector in a message is no revert data", call="the node: 0xedd8d6f8")
    says(unfit, "FAIL refused, yet", "a refusal whose nullifier reads spent", spent=True)
    says(unfit, "FAIL refused, yet", "a refusal whose nullifier was not read", spent=None)
    says(unfit, "FAIL no answer", "a refusal without its answer", call=None)
    for what, c in (("not run", {}), ("a verdict alone", {"c": {"name": "c", "set": fit["set"], "verdict": "LANDED"}}),
                    ("whose state gas is over the room", {"c": sample(fit) | {
                        "blockGas": ROOM + 1, "gasUsed": sample(fit)["gasUsed"] + ROOM + 1 - 21_700_000}})):  # fmt: skip
        want(judge(unfit, by, c | {"u": sample(unfit)}, CAP)[0] == "NO_CONTROL", f"a control {what}: NO_CONTROL")
    want(not is_cap(oog, CAP + ROOM, 2 * CAP) and is_cap(oog, 2 * CAP + ROOM, 2 * CAP),
         "is_cap: the cap of the chain, not 2^24")  # fmt: skip
    # an unfit row that lands: within the record's bound only where what the check left of its cap explains the refusal
    uf = {"kind": "fndsa1024", "bound": 5_250_000, "limit": CAP - 1_000_000}
    x = {"auth": 4_818_975, "verify": 4_801_944}  # the copy's measurement of 2026-12-19
    m = {"stdMax": 16_324_551, "floorMax": 14_543_768}
    want(landed_unfit(uf, x, m) == "LANDED_WITHIN_BOUND",
         "an unfit row that lands, its gas and the rest of its cap over the figure's limit: LANDED_WITHIN_BOUND")  # fmt: skip
    want(landed_unfit(uf, x, dict(m, stdMax=15_777_216)) == "LANDED_WITHIN_BOUND",
         "an unfit row that lands under the limit, over it only by the rest of its cap: LANDED_WITHIN_BOUND")  # fmt: skip
    under = 15_777_216 - 448_056 - SLACK
    want([landed_unfit(uf, x, dict(m, stdMax=n)) for n in (under, under + 1)] == ["ACCEPTED_UNDER_BOUND",
         "LANDED_WITHIN_BOUND"], "an unfit row that lands and would at its whole cap, by more than the record rounds: "
         "ACCEPTED_UNDER_BOUND")  # fmt: skip
    want(landed_unfit(uf, {"auth": 4_000_000, "verify": 3_750_000}, dict(m, stdMax=14_000_000)) == "ACCEPTED_UNDER_BOUND",
         "standard 14,000,000 under the floor 14,543,768, 1,500,000 of the cap unused: 15,500,000, inside the limit")  # fmt: skip
    want(landed_unfit(uf, {"auth": 4_000_000, "verify": 5_200_000}, {"stdMax": 1, "floorMax": 15_777_217})
         == "LANDED_WITHIN_BOUND", "a floor over the limit by itself: LANDED_WITHIN_BOUND")  # fmt: skip
    ms = {"kind": "msig", "bound": 10_139_611, "limit": CAP}
    want(landed_unfit(ms, {"auth": 10_000_000, "verify": 9_000_000}, dict(m, stdMax=CAP - 139_611 - SLACK))
         == "ACCEPTED_UNDER_BOUND", "an msig's w holds its members' overhead: its authorization is what is left of w")  # fmt: skip
    # the split of a receipt (R1-4, R2-4): both figures of the node, the calldata floor and the trace agree, or a name
    reg, ver, ver2, ua = "0x" + "aa" * 20, "0x" + "cc" * 20, "0x" + "dd" * 20, "0x" + "11" * 32
    data = bytes(1_000) + b"\1" * 500  # 4,000 + 8,000 of calldata; floor 111,000

    def tx(total, blk):
        return ({"status": "0x1", "transactionIndex": "0x0", "gasUsed": hex(total), "gasEstimate": hex(1),
                 "transactionHash": "0x01", "blockHash": "0x02", "to": "0x" + "EE" * 20},
                {"transactions": ["0x01"], "hash": "0x02", "gasUsed": hex(blk)})  # fmt: skip

    def frame(at, to, inp, g):
        return {
            "action": {"to": to, "input": inp},
            "result": {} if g is None else {"gasUsed": hex(g)},
            "traceAddress": at,
        }

    def refused(f, name, what):
        try:
            f()
            want(False, what)
        except ValueError as e:
            want(str(e).startswith(name), f"{what}: {name}")

    top = lambda std, d=data: frame([], "0x" + "bb" * 20, "0x" + d.hex(), std - 15_000 - data_gas(d))  # noqa: E731
    rc, blk = tx(9_000_000, 7_000_000)
    sp = lambda total, b, std, cap=CAP, d=data, room=ROOM: split(  # noqa: E731
        *tx(total, b), d, std and [top(std, d)], cap, room)  # fmt: skip
    want(
        sp(9_000_000, 7_000_000, 7_000_000) == (7_000_000, 2_000_000, 111_000), "split: the trace names the larger side"
    )
    want(
        sp(9_000_000, 7_000_000, 2_000_000) == (2_000_000, 7_000_000, 111_000),
        "split: the trace names the smaller side",
    )
    want(sp(9_000_000, 7_000_000, None, 6_000_000)[:2] == (2_000_000, 7_000_000),
         "split, no trace: one side under the chain's cap is the standard one")  # fmt: skip
    want(sp(9_000_000, 7_000_000, None)[:2] == (None, None), "split, no trace: both sides under the cap: unknown")
    refused(lambda: sp(9_000_000, 7_000_000, 7_000_000, 6_000_000), "GAS_SPLIT_CONTRADICTION",
            "a trace that names the side over the cap")  # fmt: skip
    refused(lambda: sp(16_000_000, 8_000_000, None, 7_999_999), "GAS_SPLIT_OVER_CAP", "both sides over the cap")
    refused(lambda: split(*tx(28_000_000, 22_000_000), b"", [frame([], reg, "0x", 8_000_000)], CAP),
            "GAS_SPLIT_CONTRADICTION", "28,000,000 and 22,000,000 with 8,000,000 of execution: neither side")  # fmt: skip
    refused(
        lambda: sp(9_000_000, 7_000_000, 4_000_000), "GAS_SPLIT_CONTRADICTION", "a trace that explains neither side"
    )
    refused(lambda: sp(9_000_000, 7_000_000, 9_000_000), "GAS_SPLIT_CONTRADICTION", "a trace that holds the state gas of a "
            "call with room for it")  # fmt: skip
    want(sp(9_000_000, 7_000_000, 8_900_000, room=0)[:2] == (None, None),
         "split: a call without room pays its state gas from its regular gas: the trace names neither")  # fmt: skip
    want(sp(9_000_000, 7_000_000, 3_000_000, room=6_000_000)[:2] == (2_000_000, 7_000_000),
         "split: 1,000,000 of the state gas past the room")  # fmt: skip
    for total, b in ((6_999_999, 7_000_000), (14_000_001, 7_000_000), (9_000_000, 110_999)):
        refused(lambda: sp(total, b, None), "GAS_IMPOSSIBLE", f"a receipt of {total:,} in a block of {b:,}")  # noqa: B023
    # a refund (the 2026-12-20 final run's poolExclude: receipt 1,296,455, block 1,319,687, two slots cleared, the refund
    # counter 23,232): the receipt nets it, the block does not (EIP-7778); at most the block's gas // 5 (EIP-3529)
    want(sp(1_296_455, 1_319_687, 1_319_687) == (1_319_687, None, 111_000),
         "split: a refund under its cap, the trace naming the block's standard term: that term, the state gas unknown")  # fmt: skip
    refused(lambda: sp(7_000_000 - 1_400_001, 7_000_000, 7_000_000), "GAS_IMPOSSIBLE",
            "a receipt below the block by more than the refund cap (block // 5)")  # fmt: skip
    refused(lambda: sp(6_976_768, 7_000_000, 5_000_000), "GAS_IMPOSSIBLE",
            "a receipt below the block whose trace does not name the block's standard term")  # fmt: skip
    big = bytes(100_000)  # floor 6,415,000; standard 415,000 and its execution
    want(sp(6_415_000, 6_415_000, 515_000, d=big) == (515_000, None, 6_415_000),
         "split: a floor-bound transaction: its standard term is the trace's, its state gas unknown")  # fmt: skip
    want(sp(6_500_000, 6_415_000, 5_000_000, d=big) == (5_000_000, 1_500_000, 6_415_000),
         "split: a block at the floor, a receipt over it: the state gas is the receipt's rest")  # fmt: skip
    want(sp(6_415_000, 6_415_000, None, d=big)[:2] == (None, None) == sp(6_415_000, 6_415_000, 515_000, d=big, room=0)[:2],
         "split: at the floor, no trace or no room for the state gas: unknown")  # fmt: skip
    refused(lambda: sp(6_415_000, 6_415_000, 6_500_000, d=big), "GAS_SPLIT_CONTRADICTION",
            "a standard term over the floor the block reads")  # fmt: skip
    # the evidence of a landed row (R1-5, R1-11, R2-4). The verdict's own authorization (another UA) before the depositor's;
    # the depositor's holds two verifiers, the first with a call to itself inside (the ML-DSA verifiers')
    tr = [top(7_000_000),
          frame([0], reg, SEL_AUTH + "22" * 32, 50_000), frame([0, 0], ver, "0x01", 40_000),
          frame([1], "0x" + "bb" * 20, "0x", 4_500_000), frame([1, 2], reg, SEL_AUTH + ua[2:], 4_000_000),
          frame([1, 2, 1], ver, "0x01", 3_000_000), frame([1, 2, 1, 0], ver, "0x02", 2_900_000),
          frame([1, 2, 2], ver2, "0x01", 600_000)]  # fmt: skip
    ev = lambda t=tr, vs=(ver, ver2), r=rc, b=blk: evidence(r, b, data, t, reg, ua, vs)  # noqa: E731
    want(ev() == {"tx": "0x01", "block": "0x02", "to": "0x" + "ee" * 20, "gasUsed": 9_000_000, "blockGas": 7_000_000, "dataGas": 12_000,
                  "top": 6_973_000, "auth": 4_000_000, "verify": 3_600_000},
         "evidence: the receipt's and the block's gas; the depositor's authorization 4,000,000 and its outermost verifiers "
         "3,600,000, the verdict's frame left out")  # fmt: skip
    refused(lambda: ev(tr[:4]), "GAS_NO_AUTH_FRAME", "no authorization frame")
    refused(lambda: ev(tr[:5]), "GAS_VERIFIER_FRAMES", "no verifier frame")
    refused(lambda: ev(tr[:-1]), "GAS_VERIFIER_FRAMES", "an msig with one of its members' verifiers missing")
    refused(
        lambda: ev(tr, (ver, ver, ver2)), "GAS_VERIFIER_FRAMES", "two members of one kind, one call of its verifier"
    )
    for i, what in ((7, "verifier"), (4, "authorization"), (3, "enclosing"), (0, "top")):
        bare = [f | {"result": {}} if j == i else f for j, f in enumerate(tr)]
        refused(lambda: ev(bare), "GAS_FRAME_UNMEASURED", f"the {what} frame without its gasUsed")  # noqa: B023
    refused(lambda: ev([*tr[:3], frame([1], reg, "0x", 3_999_999), *tr[4:]]), "GAS_FRAME_OVER_PARENT",
            "an authorization over the frame that holds it")  # fmt: skip
    refused(lambda: ev([top(7_000_000, b"\1"), *tr[1:]]), "GAS_OTHER_TRACE", "the trace of another call")
    refused(lambda: ev(r=dict(rc, transactionIndex="0x1")), "GAS_NOT_ALONE", "a transaction not alone in its block")
    refused(lambda: ev(r=dict(rc, status="0x0")), "GAS_TX_FAILED", "a transaction that failed")
    refused(lambda: ev(r=dict(rc, transactionHash="0x03")), "GAS_OTHER_BLOCK", "a receipt of another transaction")
    refused(lambda: ev(b=dict(blk, hash="0x03")), "GAS_OTHER_BLOCK", "a block of another hash")
    r0 = {"maxProofLen": 1000, "stmtLen": 480}
    want(
        gap(r0, 900) == (96, 96 * 16 + 3 * (47 - 44)),
        "gap: 96 B of padded calldata at 16 gas and op 12's length charge",
    )
    want(gap(r0, 1000) == (0, 0), "gap: none at the maximum length")
    # both regular terms at the maximum length, apart: the gap on the standard one, 64 a byte on the floor
    rg = dict(fit, config="soft", maxProofLen=1000, stmtLen=480, calldata=10_096)
    x = {
        "tx": "0x1",
        "block": "0x2",
        "calldata": 10_000,
        "dataGas": 160_000,
        "proofLen": 900,
        "auth": 2,
        "verify": 1,
        "offer": CAP + ROOM,
        "token": "0xt",
        "bind": bind_of(rg),
        "to": "0xt",
        "dataHash": "0x3",
    }
    m = measured(rg, x | {"gasUsed": 7_000_000, "blockGas": 5_000_000, "top": 4_825_000}, CAP)
    want((m["stdMax"], m["floorMax"], m["atMax"]) == (5_001_545, 661_144, 5_001_545) and m["state"] == 2_000_000,
         "at the maximum length: the standard term plus the gap")  # fmt: skip
    m = measured(rg, x | {"gasUsed": 655_000, "blockGas": 655_000, "top": 325_000}, CAP)
    want((m["stdMax"], m["floorMax"], m["atMax"]) == (501_545, 661_144, 661_144),
         "at the maximum length: the calldata floor where it is larger")  # fmt: skip
    try:
        gap(r0, 1001)
        want(False, "a proof over the verifier's maximum refused")
    except ValueError as e:
        want("OVER_MAX" in str(e), "a proof over the verifier's maximum refused PROOF_OVER_MAX")
    # the msig shape of the largest admitted worst case (UARegistryRegLib's rules)
    caps = {"a": (4_250_000, 2_420, True), "b": (5_250_000, 1_280, True), "c": (50_000, 1_024, False)}
    w, ms = msig_shape(caps, 12_000_000, CAP, 6_359_000, 935_000)
    want(w == msig_w(ms, caps) and w <= 9_274_679 and msig_fits(ms, caps, 12_000_000, CAP, 6_359_000, 935_000),
         f"msig_shape: {len(ms)} members, w {w:,} inside the registry's limit")  # fmt: skip
    want(
        msig_w(["a", "a"], caps) == 2 * 4_295_000 + 3_500 + 3_850_000 // 63,
        "msig_w: the two caps, 45,000 each, the hold",
    )
    want(
        not msig_fits(["c"] * 3, caps, 12_000_000, CAP, 6_359_000, 935_000),
        "an msig of classical members alone is no PQZ holder",
    )
    want(
        not msig_fits(["b", "b"], caps, 12_000_000, CAP, 6_359_000, 935_000),
        "an msig over the debit bound does not fit",
    )
    want(not msig_fits(["a", "a"], caps, 8_000_000, CAP, 0, 0), "an msig over verifyBudget does not fit")
    # line 1's retention (CTR-UA-0016): w 9,274,680 is over it; the second line holds no retention
    nine = {
        "n": (
            next(c for c in range(9_000_000, 9_300_000) if msig_w(["n"], {"n": (c, 3_309, True)}) >= 9_274_680),
            3_309,
            True,
        )
    }
    want(msig_w(["n"], nine) in (9_274_680, 9_274_681) and msig_fits(["n"], nine, 12_000_000, CAP, 6_359_000, 0)
         and not msig_fits(["n"], nine, 12_000_000, CAP, 6_359_000, 935_000),
         "the debit bound's line 1 holds the retention: w 9,274,680 refused")  # fmt: skip
    # the msig row's w: the deployed caps' own maximum, over the kinds signed here and over every deployed kind. A new kind
    # or another cap moves one of these, so the row cannot go stale unseen (controller call 28)
    dk = deployed_kinds()
    want(dk["p256"] == (400_000, 1_024, False) and dk["bls12381-minsig"] == (200_000, 1_024, False)
         and dk["fndsa1024"] == (5_250_000, 1_280, True) and set(SIGNED) <= set(dk) and len(dk) == 20,
         f"deployed_kinds: the caps of DeployBase.sol, {len(dk)} member kinds")  # fmt: skip
    for s, signed, every in (
        ("n2304-kmax4096", (9_195_484, ["bls12381-minsig", "bls12381-minsig", "bls12381-minsig", "fndsa1024", "fndsa512",
                                        "p256", "secp256k1"]),
         (9_210_484, ["bip340", "bls12381-multi", "bls12381-multi", "fndsa1024", "fndsa512", "p256"])),
        ("n2048-kmax1024", (8_165_484, ["bls12381-minsig", "fndsa1024", "fndsa512"]),
         (8_165_484, ["bls12381-minsig", "fndsa1024", "fndsa512"])),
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
    want({r["kind"] for r in new} == {"fndsa512", "fndsa1024"} and len(new) == 24 and all(
         r["bound"] is None and r["config"] == r["path"] == "precompile" and r["price"] for r in new),
         "new_rows: Falcon on its precompile at every shape, no bound of the record")  # fmt: skip
    # coverage: a row not run is listed; a row `judge` does not prove is a finding
    two = [
        dict(r, name=n, control=None)
        for n, r in zip("xy", [r for r in soft if r["expected"] == "fit"][:2], strict=True)
    ]
    rep = coverage(two, {"x": sample(two[0])}, CAP)
    want(rep == {"missing": ["y"], "ok": 1, "findings": []}, "coverage: a row not run is listed by name")
    rep = coverage(two, {"x": sample(two[0]), "y": {"name": "y", "set": s, "verdict": "LANDED"}}, CAP)
    want(
        rep["ok"] == 1 and rep["findings"][0].startswith("y: FAIL"),
        "coverage: a verdict without its evidence is a finding",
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
