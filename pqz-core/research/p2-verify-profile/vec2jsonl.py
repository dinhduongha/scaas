# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# research: the n2304 pool vectors (stmts with proofs, cheats, forced) as {name, expect, input} jsonl rows
import json, os, struct, sys

V = sys.argv[1]
out = open(sys.argv[2], "w")


def inp(op, stmt, proof):
    return bytes([op]) + struct.pack(">I", len(stmt)) + stmt + proof


def hx(s):
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def proof_of(f):
    return hx(json.load(open(os.path.join(V, f)))["proof"])


n = 0
for r in json.load(open(os.path.join(V, "stmts.json")))["rows"]:
    if not r.get("proofFile"):
        continue
    i = inp(int(r["op"]), hx(r["stmt"]), proof_of(r["proofFile"]))
    out.write(
        json.dumps(
            {
                "kind": "vec-honest",
                "name": f"vec {r['relation']} {r['flags']} {r['matrix']}",
                "expect": "1",
                "input": i.hex(),
            }
        )
        + "\n"
    )
    n += 1
for r in json.load(open(os.path.join(V, "cheat.json")))["rows"]:
    i = inp(int(r["op"]), hx(r["stmt"]), proof_of(r["proofFile"]))
    out.write(
        json.dumps(
            {
                "kind": "vec-cheat",
                "name": "vec cheat " + r["name"],
                "expect": "1" if r["valid"] == "True" else "0",
                "input": i.hex(),
            }
        )
        + "\n"
    )
    n += 1
for r in json.load(open(os.path.join(V, "forced.json")))["rows"]:
    i = inp(int(r["op"]), hx(r["stmt"]), hx(r["proof"]))
    out.write(
        json.dumps(
            {
                "kind": "vec-forced",
                "name": f"vec forced {r['circuit']} as {r['opTag']} {r['matrix']}",
                "expect": "1" if r["valid"] == "True" else "0",
                "input": i.hex(),
            }
        )
        + "\n"
    )
    n += 1
print(n, "rows")
