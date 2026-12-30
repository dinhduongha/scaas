#!/usr/bin/env python3
"""P6f: one flat corpus of PQZ precompile inputs from the parameter set's vectors (P6e Task 11), for every consumer
(the C# tests, the harness, the calibration, probe.sh, e2e.py). Run with python3 -I.

    [PQZ_SET=<set>] corpus.py <out.jsonl>
    [PQZ_SET=<set>] corpus.py --pool <out.jsonl>
    [PQZ_SET=<set>] corpus.py --self-check      (the pool corpus built in memory: pool_corpus_holds_merkle_hash_shapes)

--pool (L1 plan Task 29): the set's pool inputs from smartcontracts/vectors/pqz-pool/<set>/ (none: an error), apart from
the main corpus (whose consumers build their schedule from its honest rows and hold no pool row). One JSON object per
line as below, id = the pool id (0x hex), form = "<relation> <flags> <matrix>", and dearest (item 12's dearest variant
of its op and matrix): honest = stmts.json's proved rows (expect "1"), and stmts-aud2.json's (ops 20 to 22, the second auditor's; SAU-0025); split = the proved rows of its
opening-only tags, never the precompile's (SAU-0028; expect "0"); negative = negatives.json's and negatives-aud2.json's rows through their
edits, each checked against its inputBytes / inputSha3; forced = forced.json; cheat = cheat.json and cheat-aud2.json (where present); the
three expect "0"; merkle = op 13's calibration inputs (PQP-0054 "The corpus"; the Merkle hash plan's Task 11) from
merkle-op.json, per matrix the valid APPEND inputs at an index with 32 set bits (2,144 B in, 64 B out) and with 31 (2,080
B in, 128 B out) and the valid PATH inputs (2,144 B in, 2,048 B out), form "<mode> <shape> <matrix>", expect the
output's hex (its exact bytes and length); merkle-control = merkle-op.json's refusals, timed apart and never inside a
valid input's p99 (controller call 4), expect the zero word; selftest = op 15's input 0f 00000000 (the pool self-test; op 13 until the owner's numbering of
2026-12-08) and selftest.json's digest.

PQZ_SET: the set (default n2304-kmax4096, pqz-ffi's default build, the library the node loads; plan 5h Task 8d), its
vectors smartcontracts/vectors/pqz/<set>/ (n2048-kmax1024: smartcontracts/vectors/pqz/).

One JSON object per line: kind (honest | flip | negative | fee0 | split | selftest), name, id (pqzl | pqzh | -), form, op,
stmt_len, input (hex), expect ("1", "0", "revert", or the 32-byte self-test hash in hex). The honest inputs are the
proof_<id>.json rows (op 7 rows keyed by their case, form TRANSFER-MULTI); flip = the honest input with negative.json's "proof middle byte bit 3 flipped" edit (decodes,
fails in the verifier); negative = every negative.json and negative_aud2.json row through pqz_kat.apply_edits; fee0 = fee0.json's statements
under each id; selftest = selftest.json's input and hash. Nothing here is computed afresh: the edits and expectations
are the vectors' own."""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../smartcontracts/vectors/pqz"))
os.environ.setdefault("PQZ_SET", "n2304-kmax4096")  # pqz_kat.py reads it at import
import pqz_kat as K  # noqa: E402  (the vectors' own checker: apply_edits, statement_rows, with_id, IDS)

VEC = K.VEC_DIR


POOL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../smartcontracts/vectors/pqz-pool")


# op 13's corpus shapes: (mode byte, input bytes, output bytes) -> shape name (PQP-0054 "The corpus")
MERKLE_SHAPES = {(0, 2144, 64): "append-32", (0, 2080, 128): "append-31", (1, 2144, 2048): "path"}


def pool_rows():
    d = os.path.join(POOL_DIR, K.SET)
    if not os.path.isfile(os.path.join(d, "stmts.json")):
        sys.exit(f"corpus --pool: no pool vectors for {K.SET}")

    def load(name):
        with open(os.path.join(d, name)) as f:
            return json.load(f)

    h = lambda x: bytes.fromhex(x[2:])  # noqa: E731
    rows, pos = [], {}

    def add(kind, name, idn, form, inp, expect, dearest=False):
        rows.append(
            {
                "kind": kind,
                "name": name,
                "id": idn,
                "form": form,
                "op": inp[0],
                "stmt_len": int.from_bytes(inp[1:5], "big"),
                "input": inp.hex(),
                "expect": expect,
                "dearest": dearest,
            }
        )

    for r in load("stmts.json")["rows"] + load("stmts-aud2.json")["rows"]:
        if not r.get("proofFile"):
            continue
        key = f"{r['relation']} {r['flags']} {r['matrix']}"
        pos[key] = pos[r["proofFile"]] = (r["op"], h(r["stmt"]), h(load(r["proofFile"])["proof"]), r["psid"], key)
        # an opening-only tag of op 22 is never the precompile's (SAU-0028): no honest input of it, so no row to price
        kind, e = ("split", "0") if r.get("openingOnly") else ("honest", "1")
        add(kind, key, r["psid"], key, K.precompile_input(*pos[key][:3]), e, r["dearest"])
    for r in load("negatives.json")["rows"] + load("negatives-aud2.json")["rows"]:
        op, s, p, idn, key = pos[
            r["proofFile"] if "relation" not in r else f"{r['relation']} {r['flags']} {r['matrix']}"
        ]
        s, p = bytearray(s), bytearray(p)
        for e in r["edits"]:
            ((k, v),) = e.items()
            if k == "op":
                op = v
            elif k == "stmt_set":
                b = h(v[1])
                s[v[0] : v[0] + len(b)] = b
            elif k in ("stmt_resize", "proof_resize"):
                a = s if k == "stmt_resize" else p
                del a[v:]
                a.extend(bytes(v - len(a)))
            elif k == "stmt_flip":
                s[v[0]] ^= 1 << v[1]
            elif k == "proof_flip":
                p[v[0]] ^= 1 << v[1]
            else:
                sys.exit(f"corpus --pool: {r['name']}: edit {k}")
        inp = K.precompile_input(op, bytes(s), bytes(p))
        if len(inp) != r["inputBytes"] or "0x" + hashlib.sha3_256(inp).hexdigest() != r["inputSha3"]:
            sys.exit(f"corpus --pool: {r['name']}: the input differs from its inputBytes / inputSha3")
        add("negative", r["name"], idn, key, inp, "0")
    for r in load("forced.json")["rows"]:
        st = h(r["stmt"])
        add(
            "forced",
            f"forced {r['circuit']} as {r['opTag']} {r['matrix']}",
            "0x" + st[32:64].hex(),
            f"{r['opTag']} {r['matrix']}",
            K.precompile_input(r["op"], st, h(r["proof"])),
            "0",
        )
    if os.path.isfile(os.path.join(d, "cheat.json")):
        for r in load("cheat.json")["rows"]:
            st = h(r["stmt"])
            add(
                "cheat",
                r["name"],
                "0x" + st[32:64].hex(),
                r["cheat"],
                K.precompile_input(r["op"], st, h(load(r["proofFile"])["proof"])),
                "0",
            )
    if os.path.isfile(os.path.join(d, "cheat-aud2.json")):
        for r in load("cheat-aud2.json")["rows"]:
            st = h(r["stmt"])
            add(
                "cheat",
                r["name"],
                "0x" + st[32:64].hex(),
                r["name"],
                K.precompile_input(r["op"], st, h(r["proof"])),
                "0",
            )
    for r in load("merkle-op.json")["rows"]:
        inp, outp = h(r["input"]), h(r["output"])
        if r["status"] != 0 or r["len"] != len(outp):
            sys.exit(f"corpus --pool: merkle-op.json {r['name']}: status {r['status']}, len {r['len']}")
        mode = {0: "APPEND", 1: "PATH"}.get(inp[2])
        if r["class"] == "refusal":
            add("merkle-control", r["name"], "-", f"{mode or 'REFUSED'} refusal {r['matrix']}", inp, outp.hex())
        elif (shape := MERKLE_SHAPES.get((inp[2], len(inp), len(outp)))) is not None:
            add("merkle", r["name"], "-", f"{mode} {shape} {r['matrix']}", inp, outp.hex())
    add("selftest", "POOL_SELFTEST", "-", "POOL-SELFTEST", bytes([15, 0, 0, 0, 0]), load("selftest.json")["digest"][2:])
    return rows


def pool_corpus_holds_merkle_hash_shapes(rows):
    """both APPEND shapes and PATH per matrix with their lengths, the refusals marked as controls (the zero word)"""
    m = [r for r in rows if r["kind"] in ("merkle", "merkle-control")]
    for r in m:
        inp, out = bytes.fromhex(r["input"]), bytes.fromhex(r["expect"])
        assert r["op"] == 13 and inp[0] == 13, r["name"]
        if r["kind"] == "merkle-control":
            assert out == bytes(32), f"{r['name']}: a control expects the zero word"
        else:
            mode, shape, matrix = r["form"].split()
            assert MERKLE_SHAPES[(inp[2], len(inp), len(out))] == shape and inp[1] == ("mds", "p2").index(matrix), r[
                "name"
            ]
    for matrix in ("mds", "p2"):
        for shape in MERKLE_SHAPES.values():
            assert any(r["kind"] == "merkle" and r["form"].split()[1:] == [shape, matrix] for r in m), (
                f"{matrix}: no {shape}"
            )
        assert any(r["kind"] == "merkle-control" and r["form"].endswith(matrix) for r in m), f"{matrix}: no control"
    print(f"pool_corpus_holds_merkle_hash_shapes: ok (set {K.SET}, {len(m)} op 13 inputs)")


def pool_main(out):
    rows = pool_rows()
    with open(out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    kinds = {}
    for r in rows:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    print(f"pool corpus {out} (set {K.SET}): {len(rows)} inputs {kinds}")


def main(out):
    stmts = {f: bytes.fromhex(r["stmt"]) for f, r in K.statement_rows(VEC).items()}
    stmts |= {c: bytes.fromhex(r["stmt"]) for c, r in K.multi_rows(VEC).items()}  # op 7: keyed by case (P6-ANON S4)
    rows_p = {n: K.load(VEC, f"proof_{n}.json")["rows"] for n in K.IDS}
    proofs = {(r.get("case", r["form"]), n): bytes.fromhex(r["proof"]) for n in K.IDS for r in rows_p[n]}
    neg = K.load(VEC, "negative.json")["rows"]
    rows = []

    def add(kind, name, idn, form, inp, expect):
        rows.append(
            {
                "kind": kind,
                "name": name,
                "id": idn,
                "form": form,
                "op": inp[0] if inp else -1,
                "stmt_len": int.from_bytes(inp[1:5], "big") if len(inp) >= 5 else -1,
                "input": inp.hex(),
                "expect": expect,
            }
        )

    for n in K.IDS:
        for r in rows_p[n]:
            key = r.get("case", r["form"])
            op = 7 if r["form"] == "TRANSFER-MULTI" else K.OP_BYTE[r["form"].rstrip("0")]
            add(
                "honest",
                f"{key} {n}",
                n,
                r["form"],
                K.precompile_input(op, K.with_id(stmts[key], K.IDS[n]), proofs[key, n]),
                "1",
            )
    for r in neg:
        e = {"0": "0", "revert": "revert"}[r["expect"]]
        kind = "flip" if r["name"].endswith("proof middle byte bit 3 flipped") else "negative"
        add(kind, r["name"], r["id"], r["form"], K.apply_edits(r, stmts, proofs), e)
    for r in K.load(VEC, "fee0.json")["rows"]:
        s = bytes.fromhex(r["stmt"])
        for idn in K.IDS:
            p = bytes.fromhex(r[idn]["proof"])
            op = int(r["op"])
            add(
                "fee0",
                f"fee0 {r['form']} {idn}",
                idn,
                r["form"],
                K.precompile_input(op, K.with_id(s, K.IDS[idn]), p),
                "1",
            )
    # op 16, the taxed payment (plan 2026-12-22-pqz-taxed-payment B1): proof_pqzl_tax.json's forms of PQZL_TAX_ID are
    # honest (expect "1"); those of PQZL_TAX_SPLIT_ID, never the precompile's, "split" (expect "0", and no schedule row);
    # negative.json's tax_rows through their edits
    taxed = {r["case"]: r for r in K.load(VEC, K.TAX_FILE)["rows"]}
    tb = {c: (r["op"], bytes.fromhex(r["stmt"]), bytes.fromhex(r["proof"])) for c, r in taxed.items()}
    tp = {c: b[2] for c, b in tb.items()}
    for c, r in taxed.items():
        kind, e = ("split", "0") if r["split"] else ("honest", "1")
        add(kind, f"{c} {r['id']}", r["id"], "TRANSFER-TAX", K.precompile_input(*tb[c]), e)
    for r in K.load(VEC, "negative.json").get("tax_rows", []):
        # a flip is of an honest input with a schedule row: not under the split id, which has none
        flip = r["name"].endswith("proof middle byte bit 3 flipped") and not taxed[r["case"]]["split"]
        add(
            "flip" if flip else "negative",
            r["name"],
            r["id"],
            r["form"],
            K.apply_edits(r, {}, tp, tb[r["case"]]),
            r["expect"],
        )
    # ops 18 and 19 and C's disclosure (op 5) under the second auditor's id (SAU-0020 to SAU-0027): as op 16, the forms of the
    # split id "split" (no row); negative_aud2.json's rows through their edits
    f = K.load(VEC, K.pqz_aud2.PROOFS)
    pay = {r["case"]: r for r in f["rows"] + f["disclosures"]}
    b2 = {c: (r["op"], bytes.fromhex(r["stmt"]), bytes.fromhex(r["proof"])) for c, r in pay.items()}
    p2 = {c: b[2] for c, b in b2.items()}
    form = {18: "TRANSFER-AUD2", 19: "TRANSFER-TAX-AUD2", 5: "DISCLOSE-AUDITOR2"}
    for c, r in pay.items():
        kind, e = ("honest", "1") if r["precompile"] else ("split", "0")
        add(kind, f"{c} {r['id']}", r["id"], form[r["op"]], K.precompile_input(*b2[c]), e)
    for r in K.load(VEC, K.pqz_aud2.NEGATIVE)["rows"]:
        own = pay[r["case"]]
        flip = r["name"].endswith("proof middle byte bit 3 flipped") and own["precompile"]
        inp = K.apply_edits(r, {}, p2, b2[r["case"]])
        add("flip" if flip else "negative", r["name"], own["id"], form[own["op"]], inp, r["expect"])
    st = K.load(VEC, "selftest.json")
    add("selftest", "OP_SELFTEST", "-", "SELFTEST", bytes.fromhex(st["input"]), st["hash"])
    with open(out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    kinds = {}
    for r in rows:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    print(f"corpus {out} (set {K.SET}): {len(rows)} inputs {kinds}")


if __name__ == "__main__":
    if sys.argv[1] == "--self-check":
        pool_corpus_holds_merkle_hash_shapes(pool_rows())
    elif sys.argv[1] == "--pool":
        pool_main(sys.argv[2])
    else:
        main(sys.argv[1])
