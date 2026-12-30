"""Fuzz inputs from the frozen vectors (smartcontracts/vectors/pqz/, P6e D9, P6-ANON S4), rebuilt at run time by run.sh
(light):

    python3 -I pqz-core/fuzz/seeds.py <out dir>

<out>/honest.bin: the honest precompile inputs as be32(len) || input records: proof_pqzl.json's 8 forms (pqz-stmt
FORMS order), proof_pqzh.json's 8, fee0.json's 4 forms under PQZL and PQZH (the first 24, P6e; src/lib.rs relies on
the first 16 being PQZL then PQZH in FORMS order), then the op 7 R_TXM rows (P6-ANON S5): proof_pqzl.json's 11 and
proof_pqzh.json's 8 (every built (id, M, auditorOn), statements from statement_transfer_multi.json), then the op 7
disclosures of both ids (R0-1, statement_transfer_multi.json `disclosures`), then the files of
regress/valid/ (valid inputs from outside the vectors, see README.md). <out>/seeds/precompile/: those inputs, the
self-test inputs (op 6, op 15) and every row of negative.json's rows (input rebuilt by pqz_kat.py's apply_edits); the split transfer
(three-key spec K3-0004, PQZL_SPLIT_ID, which the precompile never serves) goes to the target offchain only:
<out>/honest_split.bin, proof_pqzl_split.json's honest inputs (the set's own file, at every set), and
<out>/seeds/offchain/: the honest inputs, the honest split inputs and negative.json's split_rows; seeds/mutate/,
seeds/codec/: one empty edit script per honest input and mode / codec and selector.

The pool (pqz-pool L1 Task 25; smartcontracts/vectors/pqz-pool/<set>/, absent at a set without a pool):
<out>/pool_honest.bin, every stored positive of stmts.json and stmts-aud2.json (op 22's opening-only ones to honest_split.bin: the
precompile refuses them) (op, stmt, its proof file's proof) as be32(len) || input
records (empty without a pool); <out>/seeds/pool_op<op>/ for op 8..12, 14, 15, 17 and 20..22, without the op byte (the target adds
it): the op's positives, its forced.json rows and every negatives.json and negatives-aud2.json row whose input (rebuilt from its edits, its
inputBytes and inputSha3 checked) has that op byte; pool_op15 (the pool self-test, op 13 until the owner's numbering of
2026-12-08): the exact input `00000000` and two neighbours, at every set; seeds/offchain/pool-*: every one of those
pool inputs; seeds/precompile/pool-*: the rows whose op byte is none of those keys (L0+L1 review cx L-11).

Op 13 (the Merkle hash plan's Task 7): <out>/seeds/pool_merkle/, every row of the set's merkle-op.json without its op
byte; seeds/precompile/merkle-000, the first row whose answer is a result (status 0; 64, 128 or 2,048 bytes), whole. At
a set without merkle-op.json (no pool): the one fixed input 0x0d then 95 zero bytes (the dedicated target's seed its
95-byte suffix). check_seeds then reads both back from disk and fails the run on any difference.

The Falcon export (fndsa-precompile spec FP-8, the Merkle hash plan's Task 7c): <out>/seeds/fndsa/, every `wire` row of
smartcontracts/vectors/fndsa/verify.json behind its degree selector byte (0 fndsa512, 1 fndsa1024), at every set;
check_fndsa_seeds reads them back and compares them with the file as a multiset.
"""

import hashlib
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "../../smartcontracts/vectors/pqz"))
import pqz_kat as k  # noqa: E402  (PQZ_SET selects the parameter set and its vector directory)

V = k.VEC_DIR
IDN = list(k.IDS)  # "pqzl", and "pqzh" where the set has PQZH

out = sys.argv[1]
stmts = {f: bytes.fromhex(r["stmt"]) for f, r in k.statement_rows(V).items()}
stmts |= {c: bytes.fromhex(r["stmt"]) for c, r in k.multi_rows(V).items()}  # op 7: keyed by case
rows = {n: k.load(V, f"proof_{n}.json")["rows"] for n in k.IDS}
proofs = {(r.get("case", r["form"]), n): bytes.fromhex(r["proof"]) for n in k.IDS for r in rows[n]}


def kind(r):
    """form (the 8 forms), multi (op 7), disc (an op 7 disclosure, R0-1: a case, op 4 / 5)"""
    return "multi" if r["op"] == 7 else "disc" if "case" in r else "form"


def inputs(n, want):
    return [
        k.precompile_input(
            r["op"], k.with_id(stmts[r.get("case", r["form"])], k.IDS[n]), proofs[r.get("case", r["form"]), n]
        )
        for r in rows[n]
        if kind(r) == want
    ]


honest = [x for n in IDN for x in inputs(n, "form")]
honest += [
    k.precompile_input(r["op"], k.with_id(bytes.fromhex(r["stmt"]), k.IDS[n]), bytes.fromhex(r[n]["proof"]))
    for n in IDN
    for r in k.load(V, "fee0.json")["rows"]
]
n_p6e = len(honest)
honest += [x for n in IDN for x in inputs(n, "multi")]
n_multi = len(honest) - n_p6e
honest += [x for n in IDN for x in inputs(n, "disc")]  # after the op 7 rows: src/lib.rs's indices stay
n_disc = len(honest) - n_p6e - n_multi
rv = os.path.join(HERE, "regress", "valid")
# regress/valid/ holds v3-set inputs (valid under that set only)
extra = (
    [open(os.path.join(rv, f), "rb").read() for f in sorted(os.listdir(rv))]
    if os.path.isdir(rv) and k.SET == k.V3
    else []
)
honest += extra
with open(os.path.join(out, "honest.bin"), "wb") as f:
    for b in honest:
        f.write(len(b).to_bytes(4, "big") + b)
shutil.rmtree(
    os.path.join(out, "seeds"), ignore_errors=True
)  # stale seeds could hold valid proofs the oracle does not know
neg = [k.apply_edits(r, stmts, proofs) for r in k.load(V, "negative.json")["rows"]]
sp = {
    r["form"]: (r["op"], bytes.fromhex(r["stmt"]), bytes.fromhex(r["proof"]))
    for r in k.load(V, "proof_pqzl_split.json")["rows"]
}
split = [k.precompile_input(*x) for x in sp.values()]
# op 16, the taxed payment (proof_pqzl_tax.json): the forms of PQZL_TAX_ID, valid on the precompile, to tax_honest.bin; those of
# PQZL_TAX_SPLIT_ID, off-chain only, beside the split transfer
taxed = {r["case"]: r for r in k.load(V, k.TAX_FILE)["rows"]}
tp = {c: bytes.fromhex(r["proof"]) for c, r in taxed.items()}
tb = {c: (r["op"], bytes.fromhex(r["stmt"]), tp[c]) for c, r in taxed.items()}
tax0 = [k.precompile_input(*tb[c]) for c, r in taxed.items() if not r["split"]]
split += [k.precompile_input(*tb[c]) for c, r in taxed.items() if r["split"]]
tneg = [k.apply_edits(r, {}, tp, tb[r["case"]]) for r in k.load(V, "negative.json").get("tax_rows", [])]
# ops 18 and 19 and C's disclosures (proof_pqzl_aud2.json), the same way: PQZL_AUD2_ID's to tax_honest.bin, the split id's
# off-chain only
af = k.load(V, k.pqz_aud2.PROOFS)
aud2 = {r["case"]: r for r in af["rows"] + af["disclosures"]}
ab = {c: (r["op"], bytes.fromhex(r["stmt"]), bytes.fromhex(r["proof"])) for c, r in aud2.items()}
tax0 += [k.precompile_input(*ab[c]) for c, r in aud2.items() if r["id"] == "pqzl_aud2"]
split += [k.precompile_input(*ab[c]) for c, r in aud2.items() if r["id"] != "pqzl_aud2"]
ap = {c: x[2] for c, x in ab.items()}
tneg += [k.apply_edits(r, {}, ap, ab[r["case"]]) for r in k.load(V, k.pqz_aud2.NEGATIVE)["rows"]]
with open(os.path.join(out, "tax_honest.bin"), "wb") as f:
    for b in tax0:
        f.write(len(b).to_bytes(4, "big") + b)
for t, op in (("tax_op16", k.OP_TAX), ("aud2_op18", 18), ("aud2_op19", 19)):  # without the op byte: the target adds it
    d = os.path.join(out, "seeds", t)
    os.makedirs(d, exist_ok=True)
    for i, b in enumerate(b for b in tax0 + split + tneg if b[0] == op):
        with open(os.path.join(d, f"vec-{i:03}"), "wb") as f:
            f.write(b[1:])
with open(os.path.join(out, "honest_split.bin"), "wb") as f:
    for b in split:
        f.write(len(b).to_bytes(4, "big") + b)
sneg = [
    k.apply_edits(r, stmts, proofs, sp[r["form"]] if r["id"] == "pqzl_split" else None)
    for r in k.load(V, "negative.json").get("split_rows", [])
]
d = os.path.join(out, "seeds", "precompile")
os.makedirs(d, exist_ok=True)
for i, b in enumerate(honest + [bytes([6, 0, 0, 0, 0]), bytes([15, 0, 0, 0, 0])] + neg):
    with open(os.path.join(d, f"vec-{i:03}"), "wb") as f:
        f.write(b)
d = os.path.join(out, "seeds", "offchain")
os.makedirs(d, exist_ok=True)
for i, b in enumerate(honest + split + sneg + tax0 + tneg):
    with open(os.path.join(d, f"vec-{i:03}"), "wb") as f:
        f.write(b)
# tax_op16, without the op byte: one decodable statement of each form of R_TX_TAX (the set's own lengths, every other word and
# coefficient 0) behind a one-byte proof, so that the campaign starts past the length check; with the op byte, the same eight
# for `offchain`, the only target whose entry serves the split id's four
d = os.path.join(out, "seeds", "tax_op16")
os.makedirs(d, exist_ok=True)
for f, n in k._S["lengths"]["tax"].items():
    s = bytearray(n)
    s[:32] = bytes.fromhex(k._S["tax_op"][1])
    s[32:64] = bytes.fromhex(k._S["pqzl_tax_split_id" if f[1] == "1" else "pqzl_tax_id"])
    s[32 * 14 + 31] = int(f[5])  # auditorOn
    s[32 * 22 + 31] = int(f[3])  # feePayee
    for t, op in (("tax_op16", b""), ("offchain", b"\x10")):
        with open(os.path.join(out, "seeds", t, f"form-{f}"), "wb") as o:
            o.write(op + n.to_bytes(4, "big") + s + b"\1")
# aud2_op18, aud2_op19: the same, of every form of ops 18 and 19
for name, x in k._S["aud2_forms"].items():
    s = bytearray(x["stmt"])
    s[:32] = bytes.fromhex(k._S["aud2_ops"][str(x["op"])][1])
    s[32:64] = bytes.fromhex(k._S["pqzl_aud2_split_id" if x["S"] else "pqzl_aud2_id"])
    s[32 * 14 + 31] = x["A"]
    if x["op"] == 18 and not x["S"]:
        s[32 * 10 + 31] = x["legs"]
    if x["op"] == 19:
        s[32 * 22 + 31] = x["F"]  # feePayee
    for t, op in ((f"aud2_op{x['op']}", b""), ("offchain", bytes([x["op"]]))):
        with open(os.path.join(out, "seeds", t, f"form-{name}"), "wb") as o:
            o.write(op + x["stmt"].to_bytes(4, "big") + s + b"\1")
# codec: byte 0 = codec + 5 x (honest index >> 4), byte 1 bits 0..3 = honest index & 15 (src/lib.rs pqz_fuzz_codec)
for t, seeds in (
    ("mutate", [bytes([c, m]) for c in range(len(honest)) for m in range(4)]),
    ("codec", [bytes([x + 5 * (c >> 4), c & 15]) for x in range(5) for c in range(len(honest))]),
):
    os.makedirs(os.path.join(out, "seeds", t), exist_ok=True)
    for i, b in enumerate(seeds):
        with open(os.path.join(out, "seeds", t, f"seed-{i:03}"), "wb") as f:
            f.write(b)
# the pool (module doc)
PD = os.path.join(HERE, "../../smartcontracts/vectors/pqz-pool", k.SET)
# whether the set has a pool is its generated metadata's word, never a vector file's absence: a file missing at a pool set
# stops here (final L0 + L1 review B-4)
with open(os.path.join(HERE, "../params/sets", k.SET, "rust/set.rs"), encoding="utf-8") as f:
    SET_RS = f.read()
HAS_POOL = re.search(r"const HAS_POOL: bool = (true|false);", SET_RS)[1] == "true"


def pool_json(n):
    with open(os.path.join(PD, n), encoding="utf-8") as f:
        return json.load(f)


def h0(v):
    return bytes.fromhex(v.removeprefix("0x"))


def pin(op, s, p):
    return bytes([op]) + len(s).to_bytes(4, "big") + s + p


ppos, ponly, pall, pseeds = [], [], [], {op: [] for op in (8, 9, 10, 11, 12, 14, 15, 17, 20, 21, 22)}
if HAS_POOL:
    pos = {}
    for r in pool_json("stmts.json")["rows"] + pool_json("stmts-aud2.json")["rows"]:
        if r.get("proofFile"):
            x = (r["op"], h0(r["stmt"]), h0(pool_json(r["proofFile"])["proof"]))
            pos[r["relation"], r["flags"], r["matrix"]] = pos[r["proofFile"]] = x
            (ponly if r.get("openingOnly") else ppos).append(pin(*x))
    pf = [pin(r["op"], h0(r["stmt"]), h0(r["proof"])) for r in pool_json("forced.json")["rows"]]
    pneg = []
    for r in pool_json("negatives.json")["rows"] + pool_json("negatives-aud2.json")["rows"]:
        op, s, p = pos[(r["relation"], r["flags"], r["matrix"]) if "relation" in r else r["proofFile"]]
        s, p = bytearray(s), bytearray(p)
        for e in r["edits"]:
            ((key, v),) = e.items()
            if key == "op":
                op = v
            elif key == "stmt_set":
                s[v[0] : v[0] + len(h0(v[1]))] = h0(v[1])
            elif key in ("stmt_resize", "proof_resize"):
                x = s if key == "stmt_resize" else p
                del x[v:]
                x += bytes(v - len(x))
            elif key in ("stmt_flip", "proof_flip"):
                (s if key == "stmt_flip" else p)[v[0]] ^= 1 << v[1]
            else:
                raise ValueError(f"pool row {r['name']}: edit {key}")
        b = pin(op, bytes(s), bytes(p))
        if len(b) != r["inputBytes"] or "0x" + hashlib.sha3_256(b).hexdigest() != r["inputSha3"]:
            raise ValueError(f"pool row {r['name']}: input differs from its inputBytes / inputSha3")
        pneg.append(b)
    pall = ppos + ponly + pf + pneg
    # op 22's opening-only positives, as the split inputs: valid off chain, refused by the precompile
    with open(os.path.join(out, "honest_split.bin"), "ab") as f:
        for b in ponly:
            f.write(len(b).to_bytes(4, "big") + b)
    for b in pall:
        if b[0] in pseeds:
            pseeds[b[0]].append(b[1:])
# op 15's exact input and two neighbours at every set: without a pool op 15 is a miss (L0+L1 review cx L-11)
pseeds[15] += [bytes(4), bytes(5), bytes(3) + b"\x01"]
# ops 17 and 22, as tax_op16's: one decodable statement per form of the generated tables POOL_TAX and POOL_TAX_AUD2 and matrix,
# every word 0 but the tag, the id and a fee payee where the form has its leg, behind a one-byte proof
for op, table in ((17, "POOL_TAX"), (22, "POOL_TAX_AUD2")):
    forms = re.search(rf"const {table}: .*? = &\[\n(.*?)^\];", SET_RS, re.S | re.M)[1]
    for tag, fields in re.findall(r'"SCAAS[^"]*", \[([^]]*)\],.*?&\[(\("opTag.*?)\]', forms, re.S):
        for m in ("MDS", "P2"):
            pid = re.search(rf"PQZH_{table}_ID_{m}: \[u8; 32\] = \[([^]]*)\]", SET_RS)[1]
            words = {"opTag": bytes(int(x, 0) for x in tag.split(", "))}
            words["proofSystemId"] = bytes(int(x, 0) for x in pid.split(", "))
            words["feePayee"] = bytes(31) + bytes(['"pk_fee"' in fields])
            s = b"".join(words.get(x, bytes(int(n))) for x, n in re.findall(r'"(\w+)", (\d+)', fields))
            pseeds[op].append(len(s).to_bytes(4, "big") + s + b"\1")
# every pool input to the off-chain entry, and a row whose op edit leaves the dedicated keys to the precompile target
# (cx L-11)
for t, seeds in (("offchain", pall), ("precompile", [b for b in pall if b[0] not in pseeds])):
    for i, b in enumerate(seeds):
        with open(os.path.join(out, "seeds", t, f"pool-{i:03}"), "wb") as f:
            f.write(b)
with open(os.path.join(out, "pool_honest.bin"), "wb") as f:
    for b in ppos:
        f.write(len(b).to_bytes(4, "big") + b)
for op, seeds in pseeds.items():
    d = os.path.join(out, "seeds", f"pool_op{op}")
    os.makedirs(d, exist_ok=True)
    for i, b in enumerate(seeds):
        with open(os.path.join(d, f"vec-{i:03}"), "wb") as f:
            f.write(b)
print(
    f"seeds.py: {len(ppos)} pool positives -> pool_honest.bin; pool seeds "
    + ", ".join(f"op {op} {len(v)}" for op, v in pseeds.items())
)
print(
    f"seeds.py: {len(honest)} honest inputs -> honest.bin ({n_p6e} P6e, {n_multi} op 7, {n_disc} op 7 disclosures, "
    f"{len(extra)} regress/valid); "
    f"{len(honest) + 2 + len(neg)} precompile seeds ({len(neg)} negative.json rows, "
    f"{sum(r['form'] == 'TRANSFER-MULTI' for r in k.load(V, 'negative.json')['rows'])} of them op 7)"
)
print(
    f"seeds.py: {len(split)} honest split inputs -> honest_split.bin; {len(honest) + len(split) + len(sneg) + len(tax0) + len(tneg)} "
    f"offchain seeds ({len(sneg)} negative.json split_rows, {len(tneg)} of the taxed and second-auditor payments); {len(tax0)} of their inputs -> tax_honest.bin"
)


# op 13, OP_POOL_MERKLE_HASH (the Merkle hash plan's Task 7, PQP-0111). The check reads the written seeds back from disk
# and compares them with merkle-op.json on its own: seeds/pool_merkle/ holds every row's input without the op byte, as a
# multiset; the generic target's one op 13 seed (seeds/precompile/merkle-*) is a row's whole input whose recorded status
# is PQZ_FFI_OK (0) and whose output is 64, 128 or 2,048 bytes (never a 32-byte refusal). A set without a pool
# (controller call 6): the one fixed input, index-zero MDS APPEND, 0x0d then 95 zero bytes (the dedicated target
# takes the 95-byte suffix, the generic one all 96).
MERKLE_FIXED = bytes([13]) + bytes(95)


def merkle_rows():
    return pool_json("merkle-op.json")["rows"] if HAS_POOL else None


def check_seeds(out):
    bad = []
    rows = merkle_rows()

    def files(t, prefix):
        d = os.path.join(out, "seeds", t)
        names = sorted(f for f in os.listdir(d) if f.startswith(prefix)) if os.path.isdir(d) else []
        return [open(os.path.join(d, f), "rb").read() for f in names]

    ded, gen = files("pool_merkle", ""), files("precompile", "merkle-")
    if rows is None:
        want, allowed = [MERKLE_FIXED[1:]], {MERKLE_FIXED}
    else:
        want = [h0(r["input"])[1:] for r in rows]
        allowed = {h0(r["input"]) for r in rows if r["status"] == 0 and len(h0(r["output"])) in (64, 128, 2048)}
    if sorted(ded) != sorted(want):
        bad.append(f"seeds/pool_merkle/: {len(ded)} inputs, not merkle-op.json's {len(want)} rows without the op byte")
    if len(gen) != 1 or gen[0] not in allowed:
        bad.append(f"seeds/precompile/merkle-*: {len(gen)} inputs, not one valid op 13 row's whole input")
    if bad:
        sys.exit("seeds.py check: " + "; ".join(bad))
    print(f"seeds.py check: op 13 seeds ok ({len(ded)} pool_merkle, 1 precompile)")


def write_merkle_seeds(out):
    rows = merkle_rows()
    if rows is None:
        ded, gen = [MERKLE_FIXED[1:]], MERKLE_FIXED
    else:
        ded = [h0(r["input"])[1:] for r in rows]
        # the first row with a non-refusal result, whole (op byte included)
        gen = next(h0(r["input"]) for r in rows if r["status"] == 0 and len(h0(r["output"])) in (64, 128, 2048))
    d = os.path.join(out, "seeds", "pool_merkle")
    os.makedirs(d, exist_ok=True)
    for i, b in enumerate(ded):
        with open(os.path.join(d, f"vec-{i:04}"), "wb") as f:
            f.write(b)
    with open(os.path.join(out, "seeds", "precompile", "merkle-000"), "wb") as f:
        f.write(gen)


# The Falcon export (fndsa-precompile spec FP-8, the Merkle hash plan's Task 7c): <out>/seeds/fndsa/, every `wire` row of
# smartcontracts/vectors/fndsa/verify.json behind its degree selector (targets/fndsa.c: the first byte's low bit, 0 =
# fndsa512, 1 = fndsa1024). check_fndsa_seeds reads them back from disk and compares them with the file, as a multiset.
FNDSA = os.path.join(HERE, "../../smartcontracts/vectors/fndsa/verify.json")
FNDSA_SELECT = {"fndsa512": b"\x00", "fndsa1024": b"\x01"}


def fndsa_seeds():
    with open(FNDSA) as f:
        return [FNDSA_SELECT[r["kind"]] + bytes.fromhex(r["input"][2:]) for r in json.load(f)["wire"]]


def write_fndsa_seeds(out):
    d = os.path.join(out, "seeds", "fndsa")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for i, b in enumerate(fndsa_seeds()):
        with open(os.path.join(d, f"wire-{i:04}"), "wb") as f:
            f.write(b)


def check_fndsa_seeds(out):
    d = os.path.join(out, "seeds", "fndsa")
    got = sorted(open(os.path.join(d, f), "rb").read() for f in os.listdir(d)) if os.path.isdir(d) else []
    with open(FNDSA) as f:  # the file read again, the selector spelled apart from the writer's table
        want = sorted(bytes([r["kind"] == "fndsa1024"]) + bytes.fromhex(r["input"][2:]) for r in json.load(f)["wire"])
    if got != want or not want:
        sys.exit(
            f"seeds.py check: seeds/fndsa/: {len(got)} inputs, not verify.json's {len(want)} wire rows with their selector"
        )
    print(f"seeds.py check: fndsa seeds ok ({len(got)} wire rows)")


# fndsa512-multi (plan 2026-12-13-fndsa-multi-l01 Task 10): <out>/seeds/fndsa_multi/, every `kat` and `negative` input of
# smartcontracts/vectors/fndsa-multi/vectors.json; <out>/fndsa_multi_honest.bin, the `kat` inputs (u32 BE length, bytes),
# the only inputs the oracle lets verify. check_fndsa_multi_seeds reads both back and compares them with the file.
FNDSA_MULTI = os.path.join(HERE, "../../smartcontracts/vectors/fndsa-multi/vectors.json")


def fndsa_multi_rows():
    with open(FNDSA_MULTI) as f:
        v = json.load(f)
    return [bytes.fromhex(r["input"][2:]) for r in v["kat"]], [bytes.fromhex(r["input"][2:]) for r in v["negative"]]


def write_fndsa_multi_seeds(out):
    kat, neg = fndsa_multi_rows()
    d = os.path.join(out, "seeds", "fndsa_multi")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    for i, b in enumerate(kat + neg):
        with open(os.path.join(d, f"row-{i:02}"), "wb") as f:
            f.write(b)
    with open(os.path.join(out, "fndsa_multi_honest.bin"), "wb") as f:
        for b in kat:
            f.write(len(b).to_bytes(4, "big") + b)


def check_fndsa_multi_seeds(out):
    kat, neg = fndsa_multi_rows()
    d = os.path.join(out, "seeds", "fndsa_multi")
    got = sorted(open(os.path.join(d, f), "rb").read() for f in os.listdir(d)) if os.path.isdir(d) else []
    b, honest = open(os.path.join(out, "fndsa_multi_honest.bin"), "rb").read(), []
    while len(b) >= 4:
        n = int.from_bytes(b[:4], "big")
        honest.append(b[4 : 4 + n])
        b = b[4 + n :]
    if not kat or got != sorted(kat + neg) or honest != kat:
        sys.exit(
            f"seeds.py check: seeds/fndsa_multi/: {len(got)} inputs and {len(honest)} honest, not vectors.json's "
            f"{len(kat)} kat + {len(neg)} negative"
        )
    print(f"seeds.py check: fndsa_multi seeds ok ({len(kat)} kat, {len(neg)} negative)")


write_merkle_seeds(out)
check_seeds(out)
write_fndsa_seeds(out)
check_fndsa_seeds(out)
write_fndsa_multi_seeds(out)
check_fndsa_multi_seeds(out)
