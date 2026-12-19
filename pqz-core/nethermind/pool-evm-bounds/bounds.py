# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The EVM-side execution bounds before L2 (PQP-0053, "The codec before L2 exists"; the Merkle hash plan's Task 12).
Stdlib only, python3 -I. UNAUDITED.

    bounds.py rows <set>     target/rows-<set>.json: the forge harness's inputs at the set (both matrices): the replayed
                             op 13 rows of merkle-op.json by name (input and answer, never recomputed), the empty-subtree
                             table z_0 .. z_32 (the hash generator's reference compression, checked against the
                             published empty root), each scenario's start state derived from its recorded calls
    bounds.py result         bounds.json from target/bounds-<set>.json of both sets (the forge run's figures), with the
                             commit of the harness, the worst case and the justification of each bound
    bounds.py run            rows, `forge test` through scripts/capped, then result, at both sets
    bounds.py l2             bounds.json from L2's own figures (PQP-0053: "L2's build replaces the bound by its own
                             measurement"; fix-round question 2, controller call (a) + (i)): the pins
                             smartcontracts/evm/test/vectors/pqz-pool-bounds/<set>/*.json that L2's test
                             test/pqz/pool/PqzPoolBounds.t.sol writes over the same intervals and worst cases on L2's
                             code; the harness stays the record before L2
    bounds.py --check        bounds.json holds every bound pool_ceilings.py reads, at both sets, each an integer; where
                             its source is L2, each bound equal to L2's pinned figure

The bounds: the EVM side of one APPEND, of each PATH use of the contract spec's table of tree writes (the stored-node
write, the exclusion with one call and with two), the wire codec per packed shape (a u with one and with two v legs,
gross) and one pool hash of the token's own Solidity per matrix (H_5 or H_6): regular gas, op prices excluded, the largest
over the named worst cases, plus the allowance named where the harness cannot meet a worse case."""

import json
import os
import subprocess
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "../../.."))
VEC = os.path.join(ROOT, "smartcontracts/vectors/pqz-pool")
SETS = ("n2048-kmax1024", "n2304-kmax4096")
MATRICES = ("mds", "p2")
OUT = os.path.join(HERE, "bounds.json")
TARGET = os.path.join(HERE, "target")
# the bounds pool_ceilings.py reads: item -> the forge figure's key
BOUNDS = ("append", "pathStored", "exclusion1", "exclusion2", "codec1", "codec2", "hashMds", "hashP2")
SEQ = 40  # the sequential inserts the storage test replays from index 0 (levels 0 to 5 written and read)
CARRY = [f"append-carry-{i}" for i in range(1048571, 1048577)]
TERMINAL = [f"append-terminal-{i}" for i in (4294967293, 4294967294, 4294967295)]
STORED = ("stored-deposits-ascending", "stored-deposits-descending", "stored-exclusion")
FRONTIER = (
    "frontier-exclusion-h0",
    "frontier-exclusion-h16",
    "frontier-exclusion-h31",
    "frontier-exclusion-capacity",
    "frontier-exclusions-consecutive",
)
JUSTIFY = {
    "append": "the largest regular gas over APPEND at index 0 (no frontier read, frontier[0] written fresh), 2^31 - 1 (31"
    " entries read, frontier[31] written for the first time) and 2^32 - 1 (32 entries read, no frontier write), each with"
    " the root ring's slot fresh and overwritten, both matrices; every slot cold (one isolated transaction per call), the"
    " leaf's two slots fresh. An L2 APPEND reads at most 32 entries and writes at most one entry, the leaf, the root and"
    " the counters, which these cases hold at their largest; the stand-in at the op's address is a cold account in forge"
    " (2,600) where the precompile is warm (100): an over-count",
    "pathStored": "the stored-node association write of stored-deposits-ascending (siblings read by nodeAt: 31 empty"
    " subtrees, 1 stored node) and the same with the 33 path nodes' slots overwritten instead of fresh, both matrices,"
    " the larger, plus the allowance for a stored sibling read as an empty subtree (the one stored level: the harness"
    " reads z_h from a data contract, EXTCODECOPY, where L2 holds code constants: an over-count); the leaf H_5(label) is"
    " the entry's work, outside this bound",
    "exclusion1": "the one-call exclusion (poolAssocStep() = 2) of stored-exclusion, its path nodes fresh and overwritten,"
    " both matrices, the larger, plus the allowance for each stored sibling read as an empty subtree",
    "exclusion2": "the two-call exclusion (poolAssocStep() = 1) of each frontier-exclusion scenario's first exclusion (h ="
    " 0, 16, 31, 32 and 3), both matrices, the largest: 32 sibling checks, both calls, the root comparison, the frontier"
    " repair, the root, epoch and record writes",
    "codec1": "the packed u and one v leg: length and canonical checks and the expansion to be8 words at every coefficient"
    " q - 1 (a full-width ciphertext); gross: the be8 handling it replaces is in no item of E (the entry-work allowance"
    " covers the nullifier and the payout), so it is not deducted",
    "codec2": "as codec1 with two v legs (the auditor copy)",
    "hashMds": "one sponge of one permutation in Solidity over the Cauchy matrix, the set's generated PqzPoolPermMds: the"
    " label H_6(pi; n) or the association leaf H_5(label), the dearer generator row; the state filled, the permutation"
    " (its gas does not move with the words), the digest packed; pi's read is the entry's work",
    "hashP2": "as hashMds over the Poseidon2 matrix (PqzPoolPermP2)",
}


L2_FIGS = os.path.join(ROOT, "smartcontracts/evm/test/vectors/pqz-pool-bounds")
L2_TEST = "smartcontracts/evm/test/pqz/pool/PqzPoolBounds.t.sol"
JUSTIFY_L2 = {
    "append": "L2's PqzPoolTree.insert on the note tree by op 13 APPEND at index 0, 2^31 - 1 and 2^32 - 1, the root ring's"
    " slot fresh and overwritten, both matrices, the largest; every slot cold (one isolated transaction per call), the"
    " leaf's two slots fresh; the stand-in at the op's address a cold account in forge (2,600) where the precompile is"
    " warm (100): an over-count",
    "pathStored": "L2's PqzPoolTree.pathWrite (poolAssocStep() = 2) of stored-deposits-ascending's first write: its"
    " stored siblings at their places, the 33 path nodes fresh and overwritten, both matrices, the larger, plus the"
    " allowance for each stored sibling of the call read as an empty subtree instead (nodeAt's z_h, a code constant, over"
    " a stored node); the leaf H_5(label) is the entry's work, outside this bound",
    "exclusion1": "L2's exclusion where poolAssocStep() = 2: PqzPoolTree.pathWrite of 0^8 at stored-exclusion's index"
    " with the window restarted, then the epoch and the record writes, the path nodes fresh and overwritten, both"
    " matrices, the larger, plus the allowance for each stored sibling read as an empty subtree",
    "exclusion2": "L2's exclusion where poolAssocStep() = 1: PqzPoolTree.excludeFrontier (the siblings checked, both PATH"
    " calls, the root comparison, the frontier repair, the root) then the epoch and the record writes, at each"
    " frontier-exclusion scenario's first exclusion (h = 0, 16, 31, 32 and 3), both matrices, the largest",
    "codec1": "L2's decoder PqzPoolStmtLib.unpack over the packed u and one v leg at every coefficient q - 1: the lengths,"
    " the expansion to be8 words and the canonical check; gross",
    "codec2": "as codec1 with two v legs (the auditor copy)",
    "hashMds": "one sponge by L2's hash library over the Cauchy matrix (PqzPoolHashMds.sponge, an external call as the"
    " token makes it): the label H_6(pi; n) or the association leaf H_5(label), the dearer generator row",
    "hashP2": "as hashMds over the Poseidon2 matrix (PqzPoolHashP2.sponge)",
}


def jload(p):
    with open(p) as f:
        return json.load(f)


def compressor(s, m):
    """the hash generator's reference compression at set s, matrix m, and its z table checked against the empty root"""
    sys.path.insert(0, os.path.join(ROOT, "pqz-core/params/sets"))
    import gen_pool_hash as G

    d = jload(os.path.join(VEC, s, f"hash-{m}.json"))
    c = d["constants"]

    def ints(x):
        return [ints(y) for y in x] if isinstance(x, list) else int(x)

    h = {"Q": int(d["q"]), "RF": int(d["rf"]), "RP": int(d["rp"])}
    h |= {k: ints(c[k]) for k in ("RC_FULL", "RC_PART", "ME", "MU")}
    z = G.zeros(h)
    if z[32] != [int(x) for x in d["tree"]["emptyRoot"]]:
        raise SystemExit(f"{s} {m}: z_32 is not the published empty root")
    return z


def dig(words):
    """8 field words -> the 64-byte digest (PQP-0008's w0 || w1, 8 be8 words)"""
    return b"".join(w.to_bytes(8, "big") for w in words)


def hx(b):
    return "0x" + b.hex()


def key(name):
    return name.replace("-", "_").replace(".", "_")


def rows(s):
    mo = jload(os.path.join(VEC, s, "merkle-op.json"))
    with open(os.path.join(ROOT, "pqz-core/params/sets", s, "set.toml"), "rb") as f:
        toml = tomllib.load(f)
    q = int(mo["q"])
    if toml["q"] != q:
        raise SystemExit(f"{s}: merkle-op.json's q is not set.toml's")
    out = {"set": s, "q": q, "bits": (q - 1).bit_length(), "n": toml["n"]}
    for m in MATRICES:
        by = {r["name"]: r for r in mo["rows"] if r["matrix"] == m}
        z = compressor(s, m)
        zb = [dig(w) for w in z]
        mm = {"z": hx(b"".join(zb))}

        def row(name, by=by, m=m):
            r = by[name]
            if int(r["status"]) != 0:
                raise SystemExit(f"{s} {m} {name}: status {r['status']}")
            return {"input": r["input"], "output": r["output"]}

        mm["seq"] = {
            "inputs": [by[f"append-seq-{i}"]["input"] for i in range(SEQ)],
            "outputs": [by[f"append-seq-{i}"]["output"] for i in range(SEQ)],
        }
        # the generator's H_5 and H_6 rows (the token's own Solidity hashes)
        for r in jload(os.path.join(VEC, s, f"hash-{m}.json"))["sponge"]:
            if r["tag"] in (5, 6):
                inp = [int(x) for x in r["input"]]
                mm[f"h{r['tag']}"] = {
                    "capacity": [int(x) for x in r["capacity"]],
                    "input": inp + [0] * (8 - len(inp)),
                    "output": hx(dig([int(x) for x in r["output"]])),
                }
        for name in ["append-seq-0", "append-31", *CARRY, *TERMINAL]:
            mm[key(name)] = row(name)
        sc = {x["name"]: x for x in mo["scenarios"] if x["matrix"] == m}
        for name in STORED:
            x = sc[name]
            calls = [row(c) for c in x["calls"]]
            written = set()
            pre = {}
            for c in calls:
                b = bytes.fromhex(c["input"][2:])
                j = int.from_bytes(b[28:32], "big")
                for h in range(32):
                    sib = b[96 + 64 * h : 160 + 64 * h]
                    pos = (h << 32) | ((j >> h) ^ 1)
                    if pos not in written and sib != zb[h]:
                        pre[pos] = hx(sib)
                written.add(j)  # level 0
                for h in range(1, 33):
                    written.add((h << 32) | (j >> h))
            mm[key(name)] = {
                "calls": calls,
                "preKeys": sorted(pre),
                "preNodes": [pre[k] for k in sorted(pre)],
                "root": x["root"],
            }
        for name in FRONTIER:
            x = sc[name]
            ex = eval_list(x["exclude"])
            rh = eval_list(x["repairH"])
            nxt = int(x["next"])
            olds = [row(c) for c in x["calls"] if c.endswith("path-old")]
            news = [row(c) for c in x["calls"] if c.endswith("path-new")]
            app = [row(c) for c in x["calls"] if c.endswith("append")]
            front = {}
            for k, h in enumerate(rh):
                if h in front or h == 32:
                    continue
                o = bytes.fromhex(olds[k]["output"][2:])
                old_in = bytes.fromhex(olds[k]["input"][2:])
                front[h] = hx(old_in[32:96]) if h == 0 else hx(o[64 * (h - 1) : 64 * h])
            if app:
                a = bytes.fromhex(app[0]["input"][2:])
                p = 96
                for b in range(32):
                    if (nxt >> b) & 1:
                        front.setdefault(b, hx(a[p : p + 64]))
                        p += 64
            leaves = []
            for k in range(len(ex)):
                leaves.append(hx(bytes.fromhex(olds[k]["input"][2:])[32:96]))
            first_root = bytes.fromhex(olds[0]["output"][2:])[64 * 31 :]
            mm[key(name)] = {
                "next": nxt,
                "exclude": ex,
                "repairH": rh,
                "repairNode": [hx(dig([0] * 8)) if n == "none" else n for n in eval_list_str(x["repairNode"])],
                "leaves": leaves,
                "paths": [hx(bytes.fromhex(o["input"][2:])[96:]) for o in olds],
                "old": olds,
                "new": news,
                "append": app,
                "frontKeys": sorted(front),
                "frontNodes": [front[b] for b in sorted(front)],
                "startRoot": hx(first_root),
                "root": x["root"],
            }
        out[m] = mm
    os.makedirs(TARGET, exist_ok=True)
    with open(os.path.join(TARGET, f"rows-{s}.json"), "w") as f:
        json.dump(out, f)
    print(f"target/rows-{s}.json: both matrices, {SEQ} sequential inserts, {len(STORED) + len(FRONTIER)} scenarios")


def eval_list(v):
    return [int(x) for x in (v if isinstance(v, list) else json.loads(v))]


def eval_list_str(v):
    return v if isinstance(v, list) else json.loads(v.replace("'", '"'))


def git(*a):
    return subprocess.run(["git", "-C", ROOT, *a], capture_output=True, text=True, check=True).stdout.strip()


def result():
    sets = {}
    for s in SETS:
        p = os.path.join(TARGET, f"bounds-{s}.json")
        if not os.path.isfile(p):
            raise SystemExit(f"no forge figures at {s}: run `bounds.py run`")
        f = jload(p)
        b = {}
        for k in BOUNDS:
            x = f[k]
            b[k] = {
                "gas": int(x["bound"]),
                "measured": int(x["measured"]),
                "allowance": int(x["allowance"]),
                "state": int(x["state"]),
                "worst": x["worst"],
                "justification": JUSTIFY[k],
            }
        sets[s] = b
    head = git("rev-parse", "HEAD")
    dirty = git(
        "status",
        "--porcelain",
        "--",
        "pqz-core/nethermind/pool-evm-bounds/src",
        "pqz-core/nethermind/pool-evm-bounds/test",
    )
    if dirty:
        raise SystemExit("the harness has uncommitted changes: the result names a commit that holds its producer")
    j = {
        "generator": "pqz-core/nethermind/pool-evm-bounds/bounds.py",
        "status": "UNAUDITED. PQP-0053's conservative EVM-side bounds before L2 (regular gas, forge under isolate = true,"
        " op prices excluded); L2's own measurement replaces them",
        "commit": head,
        "sets": sets,
    }
    with open(OUT, "w") as f:
        json.dump(j, f, indent=1)
        f.write("\n")
    print(
        f"bounds.json at {head[:9]}: "
        + "; ".join(f"{s} " + ", ".join(f"{k} {v['gas']:,}" for k, v in b.items()) for s, b in sets.items())
    )


def l2_figures(figs=L2_FIGS):
    """{set: {item: figure}} from L2's pinned figures, every item of BOUNDS exactly once per set"""
    out = {}
    for s in SETS:
        d = os.path.join(figs, s)
        if not os.path.isdir(d):
            raise SystemExit(f"no L2 figures at {s}: run {L2_TEST} with POOL_BOUNDS_WRITE=1 at the set")
        b = {}
        for f in sorted(os.listdir(d)):
            for k, x in jload(os.path.join(d, f)).items():
                if not isinstance(x, dict):
                    continue
                if k not in BOUNDS or k in b:
                    raise SystemExit(f"{s} {f}: item {k} unknown or twice")
                b[k] = x
        missing = [k for k in BOUNDS if k not in b]
        if missing:
            raise SystemExit(f"{s}: no L2 figure for {', '.join(missing)}")
        out[s] = b
    return out


def l2():
    sets = {}
    for s, b in l2_figures().items():
        sets[s] = {
            k: {
                "gas": int(b[k]["bound"]),
                "measured": int(b[k]["measured"]),
                "allowance": int(b[k]["allowance"]),
                "state": int(b[k]["state"]),
                "worst": b[k]["worst"],
                "justification": JUSTIFY_L2[k],
            }
            for k in BOUNDS
        }
    if git("status", "--porcelain", "--", os.path.relpath(L2_FIGS, ROOT), L2_TEST):
        raise SystemExit(
            "L2's figures or their test have uncommitted changes: the result names a commit that holds them"
        )
    head = git("rev-parse", "HEAD")
    j = {
        "generator": "pqz-core/nethermind/pool-evm-bounds/bounds.py l2",
        "source": "L2",
        "status": "UNAUDITED. PQP-0053's EVM-side figures measured on L2's code (regular gas, forge under isolate = true,"
        f" op prices excluded) by {L2_TEST} over the harness's intervals and worst cases; the harness's own figures"
        " (bounds.py result) are the record before L2",
        "commit": head,
        "sets": sets,
    }
    with open(OUT, "w") as f:
        json.dump(j, f, indent=1)
        f.write("\n")
    print(
        f"bounds.json (L2) at {head[:9]}: "
        + "; ".join(f"{s} " + ", ".join(f"{k} {v['gas']:,}" for k, v in b.items()) for s, b in sets.items())
    )


def check(out=OUT, figs=L2_FIGS):
    j = jload(out)
    for s in SETS:
        for k in BOUNDS:
            if type(j["sets"][s][k]["gas"]) is not int:
                raise SystemExit(f"{s} {k}: no integer bound")
    if j.get("source") == "L2":
        for s, b in l2_figures(figs).items():
            for k in BOUNDS:
                if j["sets"][s][k]["gas"] != int(b[k]["bound"]):
                    raise SystemExit(
                        f"{s} {k}: bounds.json {j['sets'][s][k]['gas']} is not L2's figure {b[k]['bound']}"
                    )
    print("bounds.json: every bound at both sets" + (", each L2's figure" if j.get("source") == "L2" else ""))


def run():
    capped = os.path.join(ROOT, "scripts/capped")
    for s in SETS:
        rows(s)
        e = {**os.environ, "BOUNDS_SET": s}
        subprocess.run([capped, "forge", "test", "-vv"], cwd=HERE, env=e, check=True)
    result()


def main(argv):
    if argv[1:2] == ["rows"] and len(argv) == 3:
        rows(argv[2])
    elif argv[1:] == ["result"]:
        result()
    elif argv[1:] == ["run"]:
        run()
    elif argv[1:] == ["l2"]:
        l2()
    elif argv[1:] == ["--check"]:
        check()
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
