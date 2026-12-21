# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The independent check of smartcontracts/vectors/fndsa/verify.json (fndsa-precompile spec FP-7; the Merkle hash plan's
Task 7a). Python stdlib only (hashlib.shake_256); it shares no code with falcon-rs, FnDsa.sol or the generator.

For every norm-bound and decoder-bound row (`norm-*`, `dec-*`): decode `h` (14-bit big-endian, each `< q`: a canonical
key), decode `s2` by the reference compressed format (sign, 7 low bits, unary high part) without its bounds, recompute
`c = HashToPoint(salt || msg)` (SHAKE256, 16-bit big-endian draws, `t < 61445` kept, `t mod q`), `s1 = c - s2*h mod
(q, x^n + 1)` centred (schoolbook), the norm `||s1||^2 + ||s2||^2`; require the recorded norm, and the expected word:
1 iff the strict decoder (`|v| <= 2047`, no "-0", every bit after the last coefficient and the padding zero) takes `s2`
and the norm is at most the bound. The decoder refusals (`dec-2048`, `dec-minus-zero`) must be within the bound: only
the decoder refuses them. For the timed rows: the class's word (1 timed-valid, 0 timed-late), the recorded draws and
word count, and per kind and class one row of 65,536 B and none longer. For every row: its framing and header bytes
agree with its class. Prints the count per class and kind; exit 1 naming each row that fails. UNAUDITED.

  python3 -I smartcontracts/vectors/fndsa/check.py [verify.json]"""

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

Q = 12289
KINDS = {
    "fndsa512": {"logn": 9, "pk": 897, "sig": 666, "bound": 34034726},
    "fndsa1024": {"logn": 10, "pk": 1793, "sig": 1280, "bound": 70265242},
}
LONG = 65536  # the timed rows' long message (FP-7, revision 10)
FRAMING = {"frame-empty", "frame-short", "frame-pk-minus-1", "frame-pk-plus-1", "frame-sig-minus-1", "frame-sig-plus-1"}


def b(h):
    return bytes.fromhex(h[2:])


def hash_to_point(salt, msg, n):
    """c and the number of 16-bit draws"""
    size = 4 * n
    while True:
        stream = hashlib.shake_256(salt + msg).digest(size)
        c, draws = [], 0
        for i in range(0, size, 2):
            draws += 1
            t = (stream[i] << 8) | stream[i + 1]
            if t < 61445:
                c.append(t % Q)
                if len(c) == n:
                    return c, draws
        size *= 2


def decode_h(enc, n):
    v = int.from_bytes(enc, "big")
    total = 8 * len(enc)
    return [(v >> (total - 14 * (i + 1))) & 0x3FFF for i in range(n)], v & ((1 << (total - 14 * n)) - 1)


def decode_s2(comp, n):
    """the coefficients without bounds, and whether the strict decoder takes the encoding"""
    bits = "".join(f"{x:08b}" for x in comp)
    p, s2, strict = 0, [], True
    for _ in range(n):
        if p + 8 > len(bits):
            return None, False
        neg, m = bits[p] == "1", int(bits[p + 1 : p + 8], 2)
        p += 8
        while True:
            if p >= len(bits):
                return None, False
            p += 1
            if bits[p - 1] == "1":
                break
            m += 128
        if m > 2047 or (neg and m == 0):
            strict = False
        s2.append(-m if neg else m)
    if "1" in bits[p:]:
        strict = False
    return s2, strict


def centred(v):
    v %= Q
    return v - Q if v > Q // 2 else v


def norm_of(h, s2, c, n):
    """||c - s2*h mod (q, x^n + 1)||^2 (centred) + ||s2||^2; s2 is sparse"""
    prod = [0] * n
    for i, si in enumerate(s2):
        if si == 0:
            continue
        for j, hj in enumerate(h):
            k = i + j
            if k < n:
                prod[k] += si * hj
            else:
                prod[k - n] -= si * hj
    return sum(centred(ci - pi) ** 2 for ci, pi in zip(c, prod)) + sum(x * x for x in s2)


def check_row(r, sec):
    k = KINDS[r["kind"]]
    pkl, sigl, logn, n = k["pk"], k["sig"], k["logn"], 1 << k["logn"]
    cls, want = r["class"], r["expect"]
    if sec != "wire":
        kd, msg, sig = b(r["keyData"]), b(r["msg"]), b(r["sig"])
        if len(msg) != 32:
            return "ua_msg not 32 bytes"
        if sec == "typed":
            if want != 0 or (len(kd), len(sig)) == (pkl, sigl):
                return "a typed row with the right lengths or word 1"
            return None
        if b(r["input"]) != kd + sig + msg or len(kd) != pkl or len(sig) != sigl:
            return "the wire form is not keyData || sig || msg"
        if kd[0] != logn or sig[0] != 0x30 + logn:
            return "a header"
        return None
    x = b(r["input"])
    hdr = len(x) >= pkl + sigl and x[0] == logn and x[pkl] == 0x30 + logn
    if cls in FRAMING:
        ok = {
            "frame-empty": lambda: len(x) == 0,
            "frame-short": lambda: len(x) == pkl + sigl - 1,
            "frame-pk-minus-1": lambda: x[0] == logn and x[pkl - 1] == 0x30 + logn,
            "frame-pk-plus-1": lambda: x[0] == logn and x[pkl] == 0 and x[pkl + 1] == 0x30 + logn,
            "frame-sig-minus-1": lambda: hdr,
            "frame-sig-plus-1": lambda: hdr,
        }[cls]()
        return None if ok and want == 0 else "framing"
    if cls.startswith("pk-header"):
        return None if x[0] != logn and x[pkl] == 0x30 + logn and want == 0 else "pk header"
    if cls.startswith("sig-header"):
        return None if x[0] == logn and x[pkl] != 0x30 + logn and want == 0 else "sig header"
    if not hdr:
        return "the headers of its class"
    h, tail = decode_h(x[1:pkl], n)
    salt, comp, msg = x[pkl + 1 : pkl + 41], x[pkl + 41 : pkl + sigl], x[pkl + sigl :]
    if cls == "pk-coeff-q":
        return None if max(h) >= Q and want == 0 else "no coefficient >= q"
    if cls == "pk-coeff-q-exact":  # review F-2 (codex): exactly q, once, every other coefficient canonical
        return None if h.count(Q) == 1 and max(h) == Q and want == 0 else "not one coefficient equal to q"
    if cls.startswith("timed-"):
        if want != (cls == "timed-valid"):  # the class's word: 1 for a valid signature, 0 for a late refusal
            return f"expect {want}, the class {cls} answers {int(cls == 'timed-valid')}"
        c, draws = hash_to_point(salt, msg, n)
        if r.get("timed") is not True or r["msgLen"] != len(msg) or r["words"] != -(-len(msg) // 32):
            return "timed fields"
        return None if r["draws"] == draws else f"draws {draws}, recorded {r['draws']}"
    if not (cls.startswith("norm-") or cls.startswith("dec-")):
        return None
    if max(h) >= Q or tail:
        return "h is not canonical"
    s2, strict = decode_s2(comp, n)
    if s2 is None:
        return "s2 does not decode"
    c, _ = hash_to_point(salt, msg, n)
    norm = norm_of(h, s2, c, n)
    if norm != r["norm"]:
        return f"norm {norm}, recorded {r['norm']}"
    word = int(strict and norm <= k["bound"])
    if word != want:
        return f"word {word}, recorded {want}"
    if cls in ("dec-2048", "dec-minus-zero") and (strict or norm > k["bound"]):
        return "not refused by the decoder alone"
    want_norm = {
        "norm-eq": k["bound"],
        "norm-over": k["bound"] + 1,
        "dec-2047": 2047**2,
        "dec-2048": 2048**2,
        "norm-wrap-i32": 2**31,  # a signed 32-bit accumulator reads it negative (review V-5)
        "norm-wrap-u32": 2**32 + k["bound"],  # an unsigned 32-bit accumulator reads the bound
    }
    if cls in want_norm and norm != want_norm[cls]:
        return f"norm {norm} is not the class's"
    return None


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("verify.json")
    d = json.loads(path.read_text())
    counts, bad = Counter(), []
    for sec in ("wire", "ua", "typed"):
        for r in d[sec]:
            counts[(sec, r["kind"], r["class"])] += 1
            why = check_row(r, sec)
            if why:
                bad.append(f"{r['id']}: {why}")
    # the long row (FP-7, revision 10): per kind and timed class one row of 65,536 B, none longer
    for kind in KINDS:
        for cls in ("timed-valid", "timed-late"):
            ls = [r["msgLen"] for r in d["wire"] if r["kind"] == kind and r["class"] == cls]
            if ls.count(LONG) != 1 or max(ls, default=0) > LONG:
                bad.append(f"{kind} {cls}: {ls.count(LONG)} rows of {LONG:,} B, longest {max(ls, default=0):,} B")
    for (sec, kind, cls), c in sorted(counts.items()):
        print(f"{sec} {kind} {cls}: {c}")
    for x in bad:
        print(f"FAIL {x}")
    print(f"fndsa check.py: {sum(counts.values())} rows, {len(bad)} failed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
