# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""PQP-0053's figures of the pool rows (L1 plan, controller call 14 as amended 2026-12-07): per set and row of
max-proof-len.json, a figure and the name of its kind. Stdlib only. Run with python3 -I.

    pool_ceilings.py            write pool-ceilings.json beside this file
    pool_ceilings.py --check    compare it with a fresh computation; exit 1 on a difference

Per row of smartcontracts/vectors/pqz-pool/<set>/max-proof-len.json (its id and stmtLen from stmts.json):
    calldata  = max_proof_len padded to 32 B + the entry's statement-independent argument bytes (the spike's measured
                calldata less its proof bytes, pqz-core/research/pool-spike/runs/2026-11-30-fix-measure.txt, the set's
                mds section: they do not depend on the matrix)
    execution = the spike's non-precompile gas of the entry; an entry that inserts takes the set's and matrix's forge-
                measured insert 1 + 100,000 (2026-11-30-fix-forge.txt), the others the spike's own figure
    floor = 15,000 + 64 * calldata
    "7825-margin": floor <= 2^24 - 1,000,000: the ceiling 2^24 - 1,000,000 - 15,000 - 16 * calldata - execution
    "floor-bound": 2^24 - 1,000,000 < floor <= 2^24: the floor-binding price 48 * calldata - execution, a hard limit
    "over-cap":    floor > 2^24: no figure (price null), no price fits
A missing input row is an error, never a default. Until L2 pins its own execution, these are the spike's."""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "../.."))
POOL_VEC = os.path.join(ROOT, "smartcontracts/vectors/pqz-pool")
SPIKE = os.path.join(ROOT, "pqz-core/research/pool-spike/runs")
OUT = os.path.join(HERE, "pool-ceilings.json")
CAP = 1 << 24
LIMIT = CAP - 1_000_000
BASE = 15_000
SPIKE_PRICE = 3_322_000  # the spike's precompile price, the R_REG row [estimate]: its tolerance column is at this price

# a vector relation (and A flag) -> the spike's entry of the same calldata and execution shape; the link transaction has
# R_NOTE_OUT's shape (contract spec §3, "The link transaction"); C0 / C1 share their entry (equal arguments and
# execution in the spike's Lineage and Creator rows)
ENTRY = {
    ("NOTE-IN", None): "(c) R_NOTE_IN",
    ("WITHDRAW", "A0"): "(a) withdraw, public amount, ALL",
    ("WITHDRAW", "A1"): "(b) withdraw + association tree",
    ("WITHDRAW-COMMIT", None): "(a') hidden withdraw step A (c_w)",
    ("WITHDRAW-HIDDEN", None): "(e) merged hidden withdraw (A + B, one circuit)",
    ("NOTE-OUT", None): "(d) R_NOTE_OUT (step B)",
    ("LINK", None): "(d) R_NOTE_OUT (step B)",
    ("RAGEQUIT-PUB", None): "(g) ragequit, public payout (Lineage)",
    ("RAGEQUIT-HID", None): "(g) ragequit, hidden payout (Lineage)",
}


class InputError(Exception):
    pass


def spike_entries(text):
    """{(set, matrix): {"insert": exec of an insert, "rows": {name: (proof, calldata, execution)}}} from fix-measure"""
    out, cur = {}, None
    for line in text.splitlines():
        if m := re.match(r"== (n\d+-kmax\d+)(-p2)?\b", line):
            cur = out.setdefault((m[1], "p2" if m[2] else "mds"), {"insert": None, "rows": {}})
        elif cur is not None and (m := re.match(r"set \S+; execution of an insert (\d+)$", line)):
            cur["insert"] = int(m[1])
        elif cur is not None and line.startswith("(") and line.count(" | ") == 14:
            c = [x.strip() for x in line.split(" | ")]
            proof, cd, tol = int(c[3]), int(c[6]), int(c[13])
            # tolerance = floor - standard = (15,000 + 64 cd) - (15,000 + 16 cd + price + execution)
            cur["rows"][c[0]] = (proof, cd, 48 * cd - SPIKE_PRICE - tol)
    return out


def forge_inserts(text):
    """{(set, matrix): insert 1} from fix-forge"""
    out = {}
    for line in text.splitlines():
        c = [x.strip() for x in line.split(" | ")]
        if len(c) == 8 and re.fullmatch(r"n\d+-kmax\d+", c[1]):
            out[(c[1], "p2" if c[2] == "p2" else "mds")] = int(c[5].replace(",", ""))
    return out


def entry_inputs(spike, forge, set_, matrix, relation, flags):
    name = ENTRY.get((relation, flags[:2])) or ENTRY.get((relation, None))
    if name is None:
        raise InputError(f"{relation} {flags}: no spike entry")
    sec = spike.get((set_, "mds"))
    if sec is None or name not in sec["rows"]:
        raise InputError(f"{set_}: no spike row {name!r}")
    proof, cd, ex = sec["rows"][name]
    if (set_, "mds") not in forge or (set_, matrix) not in forge:
        raise InputError(f"{set_} {matrix}: no forge insert row")
    if forge[(set_, "mds")] + 100_000 != sec["insert"]:
        raise InputError(
            f"{set_}: fix-measure's insert {sec['insert']} != fix-forge's {forge[(set_, 'mds')]} + 100,000"
        )
    if ex == sec["insert"]:  # an entry that inserts
        ex = forge[(set_, matrix)] + 100_000
    # where the spike measured the matrix too, its figures must be these (the rule's own check)
    alt = spike.get((set_, matrix)) if matrix != "mds" else None
    if alt is not None:
        p2, cd2, ex2 = alt["rows"][name]
        if (cd2 - p2, ex2) != (cd - proof, ex):
            raise InputError(f"{set_} {matrix} {name}: spike args / execution {(cd2 - p2, ex2)} != {(cd - proof, ex)}")
    return cd - proof, ex


def ceiling(max_proof_len, args, execution):
    cd = (max_proof_len + 31) // 32 * 32 + args
    if BASE + 64 * cd <= LIMIT:
        return cd, "7825-margin", LIMIT - BASE - 16 * cd - execution
    if BASE + 64 * cd <= CAP:
        return cd, "floor-bound", 48 * cd - execution
    return cd, "over-cap", None


RANK = {"7825-margin": 2, "floor-bound": 1, "over-cap": 0}


def below(a, b):
    """(kind, price) a strictly lower than b: a worse kind, or the same kind and a lower price"""
    return (RANK[a[0]], a[1] or 0) < (RANK[b[0]], b[1] or 0)


def compute(pool_vec=POOL_VEC, spike_dir=SPIKE):
    def read(p):
        if not os.path.isfile(p):
            raise InputError(f"missing input {os.path.relpath(p, ROOT)}")
        with open(p) as f:
            return f.read()

    spike = spike_entries(read(os.path.join(spike_dir, "2026-11-30-fix-measure.txt")))
    forge = forge_inserts(read(os.path.join(spike_dir, "2026-11-30-fix-forge.txt")))
    sets = sorted(d for d in os.listdir(pool_vec) if os.path.isfile(os.path.join(pool_vec, d, "max-proof-len.json")))
    if not sets:
        raise InputError("no pool set")
    out = {}
    for s in sets:
        rows, keys = [], {}
        st = {
            (r["relation"], r["flags"], r["matrix"]): r
            for r in json.loads(read(os.path.join(pool_vec, s, "stmts.json")))["rows"]
        }
        for m in json.loads(read(os.path.join(pool_vec, s, "max-proof-len.json")))["rows"]:
            r = st.get((m["relation"], m["flags"], m["matrix"]))
            if r is None or r["op"] != m["op"] or r["maxProofLen"] != m["maxProofLen"]:
                raise InputError(f"{s} {m['relation']} {m['flags']} {m['matrix']}: no equal stmts.json row")
            args, ex = entry_inputs(spike, forge, s, r["matrix"], r["relation"], r["flags"])
            cd, kind, price = ceiling(r["maxProofLen"], args, ex)
            rows.append(
                {
                    "relation": r["relation"],
                    "flags": r["flags"],
                    "matrix": r["matrix"],
                    "op": r["op"],
                    "id": r["psid"],
                    "stmtLen": r["stmtLen"],
                    "maxProofLen": r["maxProofLen"],
                    "calldata": cd,
                    "execution": ex,
                    "kind": kind,
                    "price": price,
                }
            )
            # one schedule row per (op, id, stmtLen): the lowest of the variants sharing it (rank, then price)
            k = (r["op"], r["psid"], r["stmtLen"])
            if k not in keys or below((kind, price), keys[k][:2]):
                keys[k] = (kind, price, f"{r['relation']} {r['flags']} {r['matrix']}")
        out[s] = {
            "rows": rows,
            "keys": [
                {"op": k[0], "id": k[1], "stmtLen": k[2], "kind": v[0], "price": v[1], "variant": v[2]}
                for k, v in sorted(keys.items())
            ],
        }
    return {
        "generator": "pqz-core/nethermind/pool_ceilings.py",
        "rule": "PQP-53 / L1 plan call 14: floor = 15,000 + 64 cd; 7825-margin (floor <= 2^24 - 1,000,000) ="
        " 2^24 - 1,000,000 - 15,000 - 16 cd - execution; floor-bound (floor <= 2^24) = 48 cd - execution; over-cap"
        " (floor > 2^24): none; cd = max_proof_len padded to 32 + the spike's statement-independent arguments;"
        " execution the spike's (inserts from fix-forge) until L2 pins its own",
        "sets": out,
    }


def dump(j):
    return json.dumps(j, indent=1) + "\n"


def main(argv):
    try:
        j = dump(compute())
    except InputError as e:
        print(f"pool_ceilings: {e}", file=sys.stderr)
        return 2
    if argv[1:] == ["--check"]:
        with open(OUT) as f:
            same = f.read() == j
        print(f"pool-ceilings.json {'up to date' if same else 'DIFFERS (rerun pool_ceilings.py)'}")
        return 0 if same else 1
    with open(OUT, "w") as f:
        f.write(j)
    for s, v in json.loads(j)["sets"].items():
        print(s, "; ".join(f"op {k['op']} {k['stmtLen']} {k['kind']} {k['price'] or 0:,}" for k in v["keys"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
