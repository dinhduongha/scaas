#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The generator of the PQZ pool hash (PQP-0010, PQP-0011; pqz-pool L0 Task 1, moved from the spike's
pqz-core/research/pool-spike/gen_params.py with its constants and checks unchanged). UNAUDITED.

A Poseidon2-type permutation over F_q of a parameter set (q from pqz-core/params/sets/<set>/set.toml), width 16, S-box
x^3, Poseidon2's internal layer J + diag(mu), in two external-layer variants (hashMatrix): `mds` (0, a Cauchy MDS
matrix, the default) and `p2` (1, Poseidon2's circ(2 M4, M4, M4, M4) with the full rounds ePrint 2026/306 skips added).
Derived with stdlib only:
  1. the round numbers: the Poseidon2 reference inequalities (ePrint 2023/537; HorizenLabs `poseidon2_rust_params.sage`)
     at M = 128 bits, the least 16 R_F + R_P, then the hash note's margin (docs/research/2026-11-30-pqz-pool-hash.md
     section 4): R_F + 4, R_P x 1.25; `p2` adds P2_SKIP full rounds;
  2. the round constants: SHAKE256(LABEL || "/rc"), LABEL = "SCAAS-POOL-HASH-Q<bits>-T16-X3-[P2-]V0" (bits = the bit
     length of q - 1), 8-byte big-endian words masked to that many bits, accepted below q;
  3. the Cauchy matrix from SHAKE256(LABEL || "/me" || be32(try)), mu from SHAKE256(LABEL || "/mu" || be32(try)), each
     accepted only when the characteristic polynomial of every M^i, i <= max(2t, R_P), is irreducible of degree 16;
     M4 checked MDS mod q; the IV from SHAKE256(LABEL || "/iv").

Outputs at every set (review X-9: the same file names; a stub with zero constants where x^3 is no permutation,
n2816-kmax65536, whose Solidity `permute` reverts PoolUnsupportedSet()):
  pqz-core/params/sets/<set>/rust/pool_hash_{mds,p2}.rs, pqz-core/params/sets/<set>/PqzPoolPerm{Mds,P2}.sol;
  the default set's Solidity copies smartcontracts/evm/src/pqz/pool/PqzPoolPerm{Mds,P2}.sol (as src/pqz/PqzSet.sol);
  at each pool set the hash rows of PQP-0119 (row 1) smartcontracts/vectors/pqz-pool/<set>/hash-{mds,p2}.json, with
  "inputs": the sha256 of the set.toml they were made from.

  python3 -I gen_pool_hash.py [--set <set>] [--root <repo>]           write
  python3 -I gen_pool_hash.py --check [--set <set>] [--root <repo>]   regenerate, compare byte for byte, refuse a stale
                                                                       input (STALE_INPUT), recompute every hash row
                                                                       with the committed Rust constants
"""

import functools
import hashlib
import json
import math
import os
import re
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
from gen_set import keccak256  # noqa: E402

T = 16
ALPHA = 3
M_SEC = 128
SETS = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"]
DEFAULT_SET = "n2304-kmax4096"
VARIANTS = ("mds", "p2")
LIB = {"mds": "PqzPoolPermMds", "p2": "PqzPoolPermP2"}
# Poseidon2's 4 x 4 matrix (Grassi, Khovratovich, Schofnegger, ePrint 2023/323, section 5.1)
M4 = [[5, 7, 1, 3], [4, 6, 1, 1], [1, 3, 5, 7], [1, 1, 4, 6]]
# the full rounds ePrint 2026/306 skips through Poseidon2's external layer at t = 16 (about t / 4)
P2_SKIP = 4
# PQP-0011's tags (the O4 key chain): sponges 1, 2, 4-6, 8, 13 with their input lengths; tagged compressions 3, 7, 9-12, 14
SPONGE_CASES = [(1, 19), (2, 8), (4, 10), (5, 8), (6, 1), (8, 8), (13, 8)]
TCOMPRESS_TAGS = [3, 7, 9, 10, 11, 12, 14]
PERMUTE_ROWS, COMPRESS_ROWS = 12, 4
TREE_LEAVES = 5
DEPTH = 32
# the derivation's field: set by derive() for the functions below it (stream, the matrix checks)
Q = BITS = LABEL = VARIANT = None


def set_toml(name, root=REPO):
    with open(os.path.join(root, "pqz-core", "params", "sets", name, "set.toml"), "rb") as h:
        return tomllib.load(h)


def has_pool(t):
    """a set with PQZH whose x^3 is a permutation of its F_q"""
    return bool(t.get("pqzh")) and math.gcd(ALPHA, t["q"] - 1) == 1


# ---- field helpers ----


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):  # deterministic for n < 3.3e24
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def stream(tag):
    """field elements from SHAKE256(LABEL || tag): 8-byte BE words, low BITS bits, accepted below q"""
    buf = hashlib.shake_256(LABEL + tag).digest(1 << 16)
    for i in range(0, len(buf), 8):
        v = int.from_bytes(buf[i : i + 8], "big") & ((1 << BITS) - 1)
        if v < Q:
            yield v
    raise RuntimeError("stream exhausted")


# ---- round numbers (Poseidon2 reference, poseidon2_rust_params.sage `sat_inequiv_alpha`) ----


def log2_binom(n, k):
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2)


def sat(p, t, rf, rp, alpha, m):
    n = math.ceil(math.log2(p))  # FIELD_SIZE
    la2 = math.log(2, alpha)  # Sage log(2, alpha) = log_alpha(2)
    lp = math.log2(p)
    rf1 = 6 if m <= (math.floor(lp - (alpha - 1) / 2.0)) * (t + 1) else 10  # statistical
    rf2 = 1 + math.ceil(la2 * min(m, n)) + math.ceil(math.log(t, alpha)) - rp  # interpolation
    rf3 = la2 * min(m, lp) - rp  # Groebner 1
    rf4 = t - 1 + la2 * min(m / float(t + 1), lp / 2.0) - rp  # Groebner 2
    rf5 = (t - 2 + (m / float(2 * math.log2(alpha))) - rp) / float(t - 1)  # Groebner 3
    rf_max = max(math.ceil(rf1), math.ceil(rf2), math.ceil(rf3), math.ceil(rf4), math.ceil(rf5))
    r_temp = math.floor(t / 3.0)  # ePrint 2023/537 term
    over = (rf - 1) * t + rp + r_temp + r_temp * (rf / 2.0) + rp + alpha
    under = r_temp * (rf / 2.0) + rp + alpha
    cost_gb4 = math.ceil(2 * log2_binom(over, under))
    return rf >= rf_max and cost_gb4 >= m


def rounds(p, t=T, alpha=ALPHA, m=M_SEC):
    """(base R_F, base R_P) with the least t R_F + R_P, no margin; (reference margin); (the hash note's margin)"""
    best = None
    for rp in range(1, 500):
        for rf in range(4, 100, 2):
            if sat(p, t, rf, rp, alpha, m):
                c = t * rf + rp
                if best is None or c < best[0]:
                    best = (c, rf, rp)
                break
    _, rf, rp = best
    return (rf, rp), (rf + 2, math.ceil(1.075 * rp)), (rf + 4, math.ceil(1.25 * rp))


def rounds_p2(p):
    """the `p2` variant: the MDS variant's rounds plus the full rounds ePrint 2026/306 skips (P2_SKIP)"""
    _, _, (rf, rp) = rounds(p)
    return rf + P2_SKIP, rp


def det(m):
    """the determinant mod q (Gaussian elimination)"""
    a = [row[:] for row in m]
    n, d = len(a), 1
    for c in range(n):
        piv = next((r for r in range(c, n) if a[r][c] % Q), None)
        if piv is None:
            return 0
        if piv != c:
            a[c], a[piv] = a[piv], a[c]
            d = -d
        d = d * a[c][c] % Q
        inv = pow(a[c][c], Q - 2, Q)
        for r in range(c + 1, n):
            f = a[r][c] * inv % Q
            for k in range(c, n):
                a[r][k] = (a[r][k] - f * a[c][k]) % Q
    return d % Q


def p2_external():
    """circ(2 M4, M4, M4, M4): invertible mod q, M4 MDS mod q (every square minor nonzero)"""
    from itertools import combinations

    for k in range(1, 5):
        for rows in combinations(range(4), k):
            for cols in combinations(range(4), k):
                assert det([[M4[r][c] for c in cols] for r in rows]) != 0, "M4 is not MDS mod q"
    m = [[(2 if i // 4 == j // 4 else 1) * M4[i % 4][j % 4] % Q for j in range(T)] for i in range(T)]
    assert det(m) != 0, "the external layer is singular mod q"
    return m


# ---- matrices ----


def matmul(a, b):
    return [[sum(a[i][k] * b[k][j] for k in range(T)) % Q for j in range(T)] for i in range(T)]


def charpoly(a):
    """Faddeev-LeVerrier: coefficients c[0..t] of det(xI - A), c[t] = 1 (1/k exists mod q for k <= 16)"""
    c = [0] * (T + 1)
    c[T] = 1
    mk = [[0] * T for _ in range(T)]
    ident = [[int(i == j) for j in range(T)] for i in range(T)]
    for k in range(1, T + 1):
        am = matmul(a, mk)
        mk = [[(am[i][j] + c[T - k + 1] * ident[i][j]) % Q for j in range(T)] for i in range(T)]
        amk = matmul(a, mk)
        tr = sum(amk[i][i] for i in range(T)) % Q
        c[T - k] = (-tr * pow(k, Q - 2, Q)) % Q
    return c


def pmulmod(a, b, f):
    """a b mod f, f monic of degree t, a, b of degree < t"""
    r = [0] * (2 * T - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                r[i + j] += x * y
    for d in range(2 * T - 2, T - 1, -1):
        c = r[d] % Q
        if c:
            for j in range(T):
                r[d - T + j] -= c * f[j]
        r[d] = 0
    return [v % Q for v in r[:T]]


def ppowmod(a, e, f):
    r = [1] + [0] * (T - 1)
    while e:
        if e & 1:
            r = pmulmod(r, a, f)
        a = pmulmod(a, a, f)
        e >>= 1
    return r


def pgcd(a, b):
    def trim(p):
        p = [v % Q for v in p]
        while p and p[-1] == 0:
            p.pop()
        return p

    a, b = trim(a), trim(b)
    while b:
        inv = pow(b[-1], Q - 2, Q)
        while len(a) >= len(b):
            c = a[-1] * inv % Q
            s = len(a) - len(b)
            for j in range(len(b)):
                a[s + j] -= c * b[j]
            a = trim(a)
        a, b = b, a
    return a


def irreducible(f):
    """Rabin's test for f monic of degree 16 (only prime divisor 2): x^(q^16) = x mod f, gcd(x^(q^8) - x, f) = 1"""
    x = [0, 1] + [0] * (T - 2)
    y = x
    for k in range(1, T + 1):
        y = ppowmod(y, Q, f)
        if k == T // 2:
            d = list(y)
            d[1] = (d[1] - 1) % Q
            if len(pgcd(d, f)) != 1:
                return False
    return y == x


def minpoly_ok(m, upto):
    p = m
    for i in range(1, upto + 1):
        if not irreducible(charpoly(p)):
            return False, i
        p = matmul(p, m)
    return True, 0


def cauchy(tries, upto):
    for k in range(tries):
        g = stream(b"/me" + k.to_bytes(4, "big"))
        xs = [next(g) for _ in range(2 * T)]
        x, y = xs[:T], xs[T:]
        if len(set(xs)) != 2 * T or any((a + b) % Q == 0 for a in x for b in y):
            continue
        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]
        if minpoly_ok(m, upto)[0]:
            return m, k
    raise RuntimeError("no external matrix")


def internal(tries, upto):
    for k in range(tries):
        g = stream(b"/mu" + k.to_bytes(4, "big"))
        mu = [next(g) for _ in range(T)]
        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]
        if minpoly_ok(m, upto)[0]:
            return mu, k
    raise RuntimeError("no internal matrix")


def pmul(a, b):
    r = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] = (r[i + j] + x * y) % Q
    return r


def controls():
    """negative controls of the checks: products of factors of degree 8 + 8 and 3 + 13 are reducible; the
    characteristic polynomial annihilates its matrix (Cayley-Hamilton)"""
    g = stream(b"/control")
    for d in (8, 3):
        f = pmul([next(g) for _ in range(d)] + [1], [next(g) for _ in range(T - d)] + [1])
        assert not irreducible(f), f"Rabin's test accepted a product of degrees {d} and {T - d}"
    a = [[next(g) for _ in range(T)] for _ in range(T)]
    c = charpoly(a)
    acc = [[0] * T for _ in range(T)]
    for k in range(T, -1, -1):  # Horner: acc = acc A + c_k I
        acc = matmul(acc, a)
        for i in range(T):
            acc[i][i] = (acc[i][i] + c[k]) % Q
    assert all(v == 0 for row in acc for v in row), "charpoly(A)(A) != 0"


@functools.lru_cache(maxsize=None)
def derive(q, variant):
    """the hash of field F_q and one variant: {Q, BITS, LABEL, RF, RP, RC_FULL, RC_PART, ME, MU, IV}"""
    global Q, BITS, LABEL, VARIANT
    Q, BITS, VARIANT = q, (q - 1).bit_length(), variant
    LABEL = f"SCAAS-POOL-HASH-Q{BITS}-T16-X3-{'P2-' if variant == 'p2' else ''}V0".encode()
    assert is_prime(Q) and math.gcd(ALPHA, Q - 1) == 1, "x^3 must be a permutation of F_q"
    controls()
    rf, rp = rounds(Q)[2] if variant == "mds" else rounds_p2(Q)
    g = stream(b"/rc")
    rcf = [[next(g) for _ in range(T)] for _ in range(rf)]
    rcp = [next(g) for _ in range(rp)]
    # F-8: the invariant-subspace check covers M^i for every i up to the partial rounds (and at least 2t)
    upto = max(2 * T, rp)
    me, kme = cauchy(64, upto) if variant == "mds" else (p2_external(), "-")
    mu, kmu = internal(64, upto)
    g = stream(b"/iv")
    iv = [next(g) for _ in range(6)]
    print(f"q = {Q} ({BITS} bits) {variant}: (R_F, R_P) = ({rf}, {rp}), M_E try {kme}, M_I try {kmu}", flush=True)
    return {
        "Q": Q,
        "LABEL": LABEL.decode(),
        "RF": rf,
        "RP": rp,
        "RC_FULL": rcf,
        "RC_PART": rcp,
        "ME": me,
        "MU": mu,
        "IV": iv,
        "KME": kme if variant == "mds" else None,
        "KMU": kmu,
    }


# ---- the hash on a constants dict (the derivation's or one parsed from a Rust output) ----


def words(v, n, h, what):
    """a hash input (PQP-0040, PQP-0008: every field word canonical): `n` words (any count when n is None), each in [0, q);
    refused, never reduced, as Rust and Solidity refuse it (L0 review group 11)"""
    v = list(v)
    if n is not None and len(v) != n:
        raise ValueError(f"pool hash: {what}: {n} words, not {len(v)}")
    if not all(isinstance(x, int) and 0 <= x < h["Q"] for x in v):
        raise ValueError(f"pool hash: {what}: a word outside [0, q)")
    return v


def permute(s, h):
    q, me = h["Q"], h["ME"]
    s = words(s, T, h, "permutation")

    def ext(v):
        return [sum(me[i][j] * v[j] for j in range(T)) % q for i in range(T)]

    rf = h["RF"]
    s = ext(s)
    for r in range(rf // 2):
        s = ext([pow((s[i] + h["RC_FULL"][r][i]) % q, 3, q) for i in range(T)])
    for c in h["RC_PART"]:
        s[0] = pow((s[0] + c) % q, 3, q)
        sm = sum(s) % q
        s = [(h["MU"][i] * s[i] + sm) % q for i in range(T)]
    for r in range(rf // 2, rf):
        s = ext([pow((s[i] + h["RC_FULL"][r][i]) % q, 3, q) for i in range(T)])
    return s


def compress(l, r, h):
    l, r = words(l, 8, h, "compression left"), words(r, 8, h, "compression right")
    o = permute(l + r, h)
    return [(o[i] + l[i]) % h["Q"] for i in range(8)]


def capacity(tag, n, dom, h):
    dom = words(dom, 6, h, "domain")
    # the tag is a word too: outside [0, q) refused, never reduced (L0+L1 review cx C-4)
    (tag,) = words([tag], 1, h, "tag")
    return [tag, n] + [(h["IV"][i] + dom[i]) % h["Q"] for i in range(6)]


def sponge(tag, dom, m, h):
    m = words(m, None, h, "sponge message")
    if not 1 <= len(m) <= 19:
        raise ValueError(f"pool hash: sponge message: 1 to 19 words, not {len(m)}")
    s = [0] * 8 + capacity(tag, len(m), dom, h)
    for c in range(0, len(m), 8):
        for i, x in enumerate(m[c : c + 8]):
            s[i] = (s[i] + x) % h["Q"]
        s = permute(s, h)
    return s[:8]


def tcompress(tag, dom, x, y, h):
    x, y = words(x, 8, h, "tagged compression x"), words(y, 8, h, "tagged compression y")
    k = capacity(tag, 16, dom, h)
    return compress(x, [(y[i] + k[i]) % h["Q"] for i in range(8)], h)


def expand(tag, n, h):
    """field elements from keccak256(tag || be64(ctr)), 8-byte BE words masked to the bit length of q - 1, accepted
    below q (the spike's `expand`, PQP-0005 / PQP-0006's method)"""
    if not 2 <= h["Q"] < 1 << 64:
        raise ValueError("pool hash: expand: q outside [2, 2^64)")
    if not (isinstance(n, int) and 0 <= n <= 1 << 16):
        raise ValueError("pool hash: expand: a count outside [0, 2^16]")
    q, mask, out, ctr = h["Q"], (1 << (h["Q"] - 1).bit_length()) - 1, [], 0
    while len(out) < n:
        d = keccak256(tag + ctr.to_bytes(8, "big"))
        ctr += 1
        for i in range(0, 32, 8):
            v = int.from_bytes(d[i : i + 8], "big") & mask
            if v < q and len(out) < n:
                out.append(v)
    return out


def add_words(d, k, v, h):
    d = list(d)
    d[k] = (d[k] + v) % h["Q"]
    return d


def zeros(h):
    z = [[0] * 8]
    for _ in range(DEPTH):
        z.append(compress(z[-1], z[-1], h))
    return z


def tree_root(leaves, h, z):
    level = leaves
    for k in range(DEPTH):
        level = [compress(level[i], level[i + 1] if i + 1 < len(level) else z[k], h) for i in range(0, len(level), 2)]
    return level[0] if level else z[DEPTH]


def last_root(frontier, leaf, h):
    """the root after the insert at index 2^32 - 1: every index bit is 1, so the node is always the right input"""
    cur = leaf
    for f in frontier:
        cur = compress(f, cur, h)
    return cur


# ---- the hash rows (PQP-0119 row 1) ----


CONSTANTS = ("RC_FULL", "RC_PART", "ME", "MU", "IV")


def constants(h):
    """the derived constants as named fields, field elements as decimal strings (JSON readers without 64-bit integers
    read them exactly; controller call, Task 17), and the try indices of the external (`mds`; `p2`'s is fixed: null) and
    internal matrices"""

    def dec(x):
        return [dec(y) for y in x] if isinstance(x, list) else str(x)

    out = {k: dec(h[k]) for k in CONSTANTS}
    out["kme"], out["kmu"] = h.get("KME"), h.get("KMU")
    return out


def rows(h, inputs, matrix):
    e = lambda tag, n: expand(tag, n, h)  # noqa: E731
    ins = [[0] * 16, [h["Q"] - 1] * 16, [int(i == 0) for i in range(16)], [int(i == 15) for i in range(16)]]
    ins += [e(b"pool-kat-perm" + bytes([k]), 16) for k in range(PERMUTE_ROWS - 4)]
    perm = [{"input": x, "output": permute(x, h)} for x in ins]
    comp = []
    for k in range(COMPRESS_ROWS):
        v = e(b"pool-kat-comp" + bytes([k]), 16)
        comp.append({"left": v[:8], "right": v[8:], "output": compress(v[:8], v[8:], h)})
    # a test pool's constant (PQP-0006's derivation; the pool rows' own pi values are clientkeys' derive rows)
    chain_uid, token = bytes([0x76]) * 32, bytes([0x22]) * 20
    pool = e(b"SCAAS-POOL-DOM-V0" + chain_uid + token, 6)
    nf = add_words(pool, 0, 5, h)
    uses = {
        1: ("leaf H_1(v_lo, v_hi, beta, label, p)", pool),
        2: ("CREATOR nullifier H_2(rho), leaf index 5 in the domain", nf),
        4: ("amount commitment H_4(w_lo, w_hi, rho_w)", pool),
        5: ("association leaf H_5(label)", pool),
        6: ("label H_6(depositNo)", pool),
        8: ("CREATOR chain H_8(rho)", pool),
        13: ("spend image ak = H_13(ask), no domain (PQP-11's key chain)", [0] * 6),
    }
    sp = []
    for tag, n in SPONGE_CASES:
        what, dom = uses[tag]
        seed = b"pool-kat-sponge" + bytes([tag]) + (b"" if tag in (3, 4) else bytes([n]))
        m = e(seed, n)
        sp.append(
            {
                "tag": tag,
                "len": n,
                "use": what,
                "dom": dom,
                "capacity": capacity(tag, n, dom, h),
                "input": m,
                "output": sponge(tag, dom, m, h),
            }
        )
    salt = e(b"pool-kat-salt", 2)
    tcs = {
        3: ("address a_k = C_3(o, d_k), no domain (PQP-11's key chain)", [0] * 6, None),
        7: ("precommitment p = C_7(a, rho)", pool, None),
        9: (
            "CREATOR value pad C_9(rho', nf), the salt in the domain",
            add_words(add_words(pool, 0, salt[0], h), 1, salt[1], h),
            None,
        ),
        10: ("LINEAGE nullifier C_10(rho, nk): x = rho, y = nk (the shifted block), leaf index 5", nf, None),
        11: ("step-1 commitment c = C_11(p, (beta = 1, 0^7))", pool, [1] + [0] * 7),
        12: ("the auditor link's commitment cl = C_12(rho_l, (n = 5, 0^7))", pool, [5] + [0] * 7),
        14: ("incoming viewing key o = C_14(ak, nk), no domain (PQP-11's key chain)", [0] * 6, None),
    }
    tc = []
    for tag in TCOMPRESS_TAGS:
        what, dom, y = tcs[tag]
        v = e(b"pool-kat-tc" + bytes([tag]), 16)
        y = y or v[8:]
        tc.append(
            {
                "tag": tag,
                "use": what,
                "dom": dom,
                "capacity": capacity(tag, 16, dom, h),
                "x": v[:8],
                "y": y,
                "output": tcompress(tag, dom, v[:8], y, h),
            }
        )
    # Fable re-review R-1, R-2 as the overview's section 15 restates them (O4): nk and rho fixed test words; nf =
    # C_10(rho, nk) at leaf 5 shifts the owner's nk, the old order C_10(nk, rho) the payer's rho and differs; rho shifted
    # by the index difference at leaf 6 must not share the nullifier
    nk, rho = e(b"pool-kat-lineage-nk", 8), e(b"pool-kat-lineage-rho", 8)
    dom2 = add_words(pool, 0, 6, h)
    cap, cap2 = capacity(10, 16, nf, h), capacity(10, 16, dom2, h)
    rho2 = add_words(rho, 2, -1, h)
    lineage = {
        "use": "R-1: C_10(rho, nk) shifts nk, never rho: nf != nfOldOrder; R-2: nf != nf2",
        "nk": nk,
        "rho": rho,
        "dom": nf,
        "capacity": cap,
        "nf": tcompress(10, nf, rho, nk, h),
        "nfOldOrder": tcompress(10, nf, nk, rho, h),
        "rho2": rho2,
        "dom2": dom2,
        "capacity2": cap2,
        "nf2": tcompress(10, dom2, rho2, nk, h),
    }
    z = zeros(h)
    leaves = [e(b"pool-kat-leaf" + bytes([k]), 8) for k in range(TREE_LEAVES)]
    roots = [tree_root(leaves[:k], h, z) for k in range(TREE_LEAVES + 1)]
    fr = e(b"pool-kat-frontier", 8 * DEPTH)
    frontier = [fr[8 * i : 8 * i + 8] for i in range(DEPTH)]
    leaf = e(b"pool-kat-last-leaf", 8)
    return {
        "generator": "pqz-core/params/sets/gen_pool_hash.py",
        "status": "UNAUDITED",
        "inputs": inputs,
        "matrix": matrix,
        "hashMatrix": VARIANTS.index(matrix),
        "label": h["LABEL"],
        "q": h["Q"],
        "rf": h["RF"],
        "rp": h["RP"],
        "constants": constants(h),
        "pool": {"chainUid": "0x" + chain_uid.hex(), "token": "0x" + token.hex(), "dom": pool},
        "permute": perm,
        "compress": comp,
        "sponge": sp,
        "tcompress": tc,
        "lineage": lineage,
        "tree": {"depth": DEPTH, "leaves": leaves, "roots": roots, "emptyRoot": z[DEPTH]},
        "index": {
            "last": {"idx": (1 << DEPTH) - 1, "frontier": frontier, "leaf": leaf, "root": last_root(frontier, leaf, h)},
            "firstInvalid": {"idx": 1 << DEPTH, "error": "TreeFull"},
        },
    }


def check_rows(h, kat):
    """every row recomputed from its stored inputs with the constants h (the Python permutation): the problems, [] if
    none"""
    bad = []
    q = h["Q"]
    if (kat.get("q"), kat.get("label"), kat.get("rf"), kat.get("rp")) != (q, h["LABEL"], h["RF"], h["RP"]):
        bad.append("q, label or rounds")
    c = kat.get("constants", {})
    for k in CONSTANTS:  # the rows' constants equal the ones checked here (from the Rust output in check())
        if c.get(k) != constants(h)[k]:
            bad.append(f"constants {k}")
    # the classes the generator writes (rows()): a file missing one is refused (L0+L1 review cx V-12, as clientkeys)
    if (len(kat["permute"]), len(kat["compress"])) != (PERMUTE_ROWS, COMPRESS_ROWS):
        bad.append(f"permute / compress rows, want {PERMUTE_ROWS} / {COMPRESS_ROWS}")
    for k, r in enumerate(kat["permute"]):
        if permute(r["input"], h) != r["output"]:
            bad.append(f"permute row {k}")
    for k, r in enumerate(kat["compress"]):
        if compress(r["left"], r["right"], h) != r["output"]:
            bad.append(f"compress row {k}")
    pool = kat["pool"]
    if pool["dom"] != expand(
        b"SCAAS-POOL-DOM-V0" + bytes.fromhex(pool["chainUid"][2:]) + bytes.fromhex(pool["token"][2:]), 6, h
    ):
        bad.append("pool constant")
    for k, r in enumerate(kat["sponge"]):
        if (
            r["capacity"] != capacity(r["tag"], len(r["input"]), r["dom"], h)
            or r["len"] != len(r["input"])
            or (sponge(r["tag"], r["dom"], r["input"], h) != r["output"])
        ):
            bad.append(f"sponge row {k}")
    for k, r in enumerate(kat["tcompress"]):
        if (
            r["capacity"] != capacity(r["tag"], 16, r["dom"], h)
            or tcompress(r["tag"], r["dom"], r["x"], r["y"], h) != (r["output"])
        ):
            bad.append(f"tcompress row {k}")
    if sorted((r["tag"], r["len"]) for r in kat["sponge"]) != sorted(SPONGE_CASES):
        bad.append(f"sponge (tag, length) cases, want {SPONGE_CASES}")
    if [r["tag"] for r in kat["tcompress"]] != TCOMPRESS_TAGS:
        bad.append(f"tagged compression tags, want {TCOMPRESS_TAGS}")
    ln = kat["lineage"]
    if (
        "a" in ln
        or "capacityA" in ln
        or [ln["capacity"], ln["capacity2"]] != [capacity(10, 16, ln["dom"], h), capacity(10, 16, ln["dom2"], h)]
        or ln["rho2"] != add_words(ln["rho"], 2, -1, h)
        or ln["nf"] != tcompress(10, ln["dom"], ln["rho"], ln["nk"], h)
        or ln["nfOldOrder"] != tcompress(10, ln["dom"], ln["nk"], ln["rho"], h)
        or ln["nf2"] != tcompress(10, ln["dom2"], ln["rho2"], ln["nk"], h)
        or ln["nf"] == ln["nfOldOrder"]
        or ln["nf"] == ln["nf2"]
    ):
        bad.append("lineage row")
    z = zeros(h)
    tr = kat["tree"]
    if tr["depth"] != DEPTH or len(tr["leaves"]) != TREE_LEAVES or len(tr["roots"]) != TREE_LEAVES + 1:
        bad.append("tree shape")
    for k, want in enumerate(tr["roots"]):
        if tree_root(tr["leaves"][:k], h, z) != want:
            bad.append(f"tree root {k}")
    if tr["emptyRoot"] != z[DEPTH] or tr["roots"][0] != z[DEPTH]:
        bad.append("empty root")
    last, inv = kat["index"]["last"], kat["index"]["firstInvalid"]
    if (
        last["idx"] != (1 << DEPTH) - 1
        or len(last["frontier"]) != DEPTH
        or (last_root(last["frontier"], last["leaf"], h) != last["root"])
    ):
        bad.append("last index row")
    if inv != {"idx": 1 << DEPTH, "error": "TreeFull"}:
        bad.append("first invalid index row")
    return bad


# ---- outputs ----

HDR = (
    "Generated by pqz-core/params/sets/gen_pool_hash.py (do not edit): the PQZ pool hash (PQP-10) at set {set},\n"
    "hashMatrix {variant}: a Poseidon2-type permutation over F_q, q = {q}, t = 16, x^3, R_F = {rf}, R_P = {rp},\n"
    "{ext} external layer, Poseidon2's internal layer J + diag(mu). UNAUDITED.\n"
)
STUB_HDR = (
    "Generated by pqz-core/params/sets/gen_pool_hash.py (do not edit): set {set} has no pool hash (x^3 is not a\n"
    "permutation of its F_q, gcd(3, q - 1) = 3; no PQZH): a stub with zero constants (review X-9), hashMatrix {variant}.\n"
)


def hdr(name, variant, h):
    if h is None:
        return STUB_HDR.format(set=name, variant=variant)
    ext = "an MDS (Cauchy)" if variant == "mds" else "Poseidon2's circ(2 M4, M4, M4, M4)"
    return HDR.format(set=name, variant=variant, q=h["Q"], rf=h["RF"], rp=h["RP"], ext=ext)


def stub_consts():
    return {
        "Q": 0,
        "LABEL": "",
        "RF": 0,
        "RP": 0,
        "RC_FULL": [],
        "RC_PART": [],
        "ME": [[0] * 16] * 16,
        "MU": [0] * 16,
        "IV": [0] * 6,
    }


def rust(name, variant, h):
    c = h or stub_consts()
    row = lambda v: "[" + ", ".join(str(x) for x in v) + "]"  # noqa: E731
    # the repository's licence line first, as the Solidity emitter's (L0+L1 review cx V-13)
    o = ["// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n"]
    o.append("".join("//! " + line + "\n" for line in hdr(name, variant, h).splitlines()))
    o.append("#![allow(clippy::unreadable_literal)]\n\n")
    o.append(f"pub const HAS_POOL: bool = {'true' if h else 'false'};\n")
    o.append(f'pub const LABEL: &str = "{c["LABEL"]}";\npub const Q: u64 = {c["Q"]};\n')
    o.append(f"pub const RF: usize = {c['RF']};\npub const RP: usize = {c['RP']};\n")
    o.append("/// full-round constants, rounds 0..RF/2 before the partial rounds, RF/2..RF after\n")
    o.append("pub const RC_FULL: [[u64; 16]; RF] = [\n")
    for k in range(c["RF"]):
        o.append("    " + row(c["RC_FULL"][k]) + ",\n")
    o.append("];\n/// partial-round constants (added to word 0 only)\n")
    o.append("pub const RC_PART: [u64; RP] = " + row(c["RC_PART"]) + ";\n")
    o.append("/// external (full-round and initial) matrix, row-major\npub const ME: [[u64; 16]; 16] = [\n")
    for r in c["ME"]:
        o.append("    " + row(r) + ",\n")
    o.append("];\n/// internal matrix J + diag(MU)\npub const MU: [u64; 16] = " + row(c["MU"]) + ";\n")
    o.append("/// the sponge's capacity IV (words 10..16, added to the domain words)\npub const IV: [u64; 6] = ")
    o.append(row(c["IV"]) + ";\n")
    return "".join(o)


def parse_rust(text):
    """the `pub const`s of a Rust output, as Python values"""
    out = {}
    for m in re.finditer(r"^pub const (\w+): [^=]+= (.*?);\n", text, re.S | re.M):
        out[m.group(1)] = json.loads(re.sub(r",\s*\]", "]", m.group(2)))
    return out


def selector(sig):
    return keccak256(sig.encode())[:4].hex()


def sol(name, variant, h):
    lib = LIB[variant]
    o = ["// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n"]
    o += ["// " + line + "\n" for line in hdr(name, variant, h).splitlines()]
    o.append("pragma solidity ^0.8.24;\n\n")
    o.append(f"/// The pool hash's permutation (hashMatrix {variant}) on 16 words in memory, each < q.\n")
    o.append(f"library {lib} {{\n    uint256 internal constant Q = 0x{(h or {'Q': 0})['Q']:x};\n\n")
    o.append("    /// a word >= q: one value would have two encodings\n    error NonCanonical();\n")
    o.append("    /// a set without the pool hash (review X-9)\n    error PoolUnsupportedSet();\n\n")
    # the sponge's capacity IV (PQP-0011, words 10..16, added to the domain words): a contract-only output, as the
    # Rust output's IV (zeros in the stub; controller call 22)
    o.append("    /// the sponge's capacity IV (PQP-0011): IV<i> + dom[i] is capacity word 10 + i\n")
    for i, x in enumerate((h or stub_consts())["IV"]):
        o.append(f"    uint256 internal constant IV{i} = 0x{x:x};\n")
    # the empty subtrees z_0 .. z_32 (PQP-0007), 33 digests of 8 be8 words (PQP-0008's w0 || w1): the tree's code
    # constants, contract-only as the IV (controller call 22's class; empty in the stub)
    zs = "".join(w.to_bytes(8, "big").hex() for d in zeros(h) for w in d) if h else ""
    o.append("    /// the empty subtrees z_0 .. z_32 (PQP-0007): 33 digests, each 8 be8 words\n")
    o.append(
        f'    bytes internal constant Z =\n        hex"{zs}";\n' if zs else '    bytes internal constant Z = hex"";\n'
    )
    o.append("\n")
    if h is None:
        o.append(
            "    function permute(uint256[16] memory) internal pure {\n        revert PoolUnsupportedSet();\n    }\n}\n"
        )
        return "".join(o)
    q, rf, rp, rcf, rcp, me, mu = h["Q"], h["RF"], h["RP"], h["RC_FULL"], h["RC_PART"], h["ME"], h["MU"]
    hx = hex
    o.append("    /// the permutation in place: s[i] < q for every i on entry (else NonCanonical) and on exit\n")
    o.append('    function permute(uint256[16] memory s) internal pure {\n        assembly ("memory-safe") {\n')
    o.append(f"            let q := 0x{q:x}\n")
    for i in range(T):
        a = f"add(s, {hx(32 * i)})" if i else "s"
        o.append(
            f"            if iszero(lt(mload({a}), q)) {{ mstore(0, shl(224, 0x{selector('NonCanonical()')})) revert(0, 4) }}\n"
        )
    # external matrix: t = scratch; out_i = sum_j M_ij s_j mod q (16 products of words < 2^50: no overflow)
    o.append("            function me(p, t) {\n")
    if variant == "mds":
        for i in range(T):
            o.append(f"                {{ let a := mul({hx(me[i][0])}, mload(p))\n")
            for j in range(1, T):
                o.append(f"                  a := add(a, mul({hx(me[i][j])}, mload(add(p, {hx(32 * j)}))))\n")
            o.append(f"                  mstore(add(t, {hx(32 * i)}), mod(a, 0x{q:x})) }}\n")
    else:
        # circ(2 M4, M4, M4, M4) x = y_b + sum_c y_c per 4-word block b, y_b = M4 x_b, kept in t unreduced, then one
        # column sum at a time (few locals: no stack too deep)
        w = lambda k: f"mload(add(p, {hx(32 * k)}))" if k else "mload(p)"  # noqa: E731
        for b in range(4):
            for i in range(4):
                t4 = [f"mul({M4[i][j]}, {w(4 * b + j)})" for j in range(4)]
                o.append(
                    f"                mstore(add(t, {hx(32 * (4 * b + i))}), "
                    f"add(add({t4[0]}, {t4[1]}), add({t4[2]}, {t4[3]})))\n"
                )
        for i in range(4):
            c = [f"mload(add(t, {hx(32 * (4 * b + i))}))" for b in range(4)]
            o.append(f"                {{ let cs := add(add({c[0]}, {c[1]}), add({c[2]}, {c[3]}))\n")
            for b in range(4):
                a = f"add(t, {hx(32 * (4 * b + i))})"
                o.append(f"                  mstore({a}, mod(add(mload({a}), cs), 0x{q:x}))\n")
            o.append("                }\n")
    o.append("            }\n")
    o.append("            let t := mload(0x40)\n")
    o.append("            me(s, t)\n")
    cur, oth = "t", "s"

    def full(rc):
        nonlocal cur, oth
        lines = []
        for i in range(T):
            lines.append(
                f"            {{ let x := add(mload(add({cur}, {hx(32 * i)})), {hx(rc[i])}) "
                f"mstore(add({cur}, {hx(32 * i)}), mod(mul(mul(x, x), x), q)) }}\n"
            )
        lines.append(f"            me({cur}, {oth})\n")
        cur, oth = oth, cur
        return lines

    for r in range(rf // 2):
        o += full(rcf[r])
    for r in range(rp):
        o.append(
            f"            {{ let x := add(mload({cur}), {hx(rcp[r])}) mstore({cur}, mod(mul(mul(x, x), x), q)) }}\n"
        )
        o.append(f"            {{ let sum := mload({cur})\n")
        for j in range(1, T):
            o.append(f"              sum := add(sum, mload(add({cur}, {hx(32 * j)})))\n")
        for i in range(T):
            a = f"add({cur}, {hx(32 * i)})" if i else cur
            o.append(f"              mstore({a}, mod(add(mul({hx(mu[i])}, mload({a})), sum), q))\n")
        o.append("            }\n")
    for r in range(rf // 2, rf):
        o += full(rcf[r])
    if cur != "s":
        for i in range(T):
            o.append(f"            mstore(add(s, {hx(32 * i)}), mload(add(t, {hx(32 * i)})))\n")
    o.append("        }\n    }\n}\n")
    return "".join(o)


def dump(obj):
    """the rows as JSON: one row object per line"""
    out = ["{"]
    items = list(obj.items())
    for k, (key, v) in enumerate(items):
        end = "," if k + 1 < len(items) else ""
        if isinstance(v, list) and v and isinstance(v[0], dict):
            out.append(f'  "{key}": [\n' + ",\n".join("    " + json.dumps(x) for x in v) + f"\n  ]{end}")
        else:
            out.append(f'  "{key}": {json.dumps(v)}{end}')
    return "\n".join(out) + "\n}\n"


def rust_path(name, variant):
    return f"pqz-core/params/sets/{name}/rust/pool_hash_{variant}.rs"


def toml_input(name, root=REPO):
    rel = f"pqz-core/params/sets/{name}/set.toml"
    with open(os.path.join(root, rel), "rb") as h:
        return rel, hashlib.sha256(h.read()).hexdigest()


def outputs(name, root=REPO):
    """the repo-relative paths render() writes for one set, without computing them"""
    pool = has_pool(set_toml(name, root))
    out = []
    for v in VARIANTS:
        out += [rust_path(name, v), f"pqz-core/params/sets/{name}/{LIB[v]}.sol"]
        out += [f"smartcontracts/evm/src/pqz/pool/{LIB[v]}.sol"] if name == DEFAULT_SET else []
        out += [f"smartcontracts/vectors/pqz-pool/{name}/hash-{v}.json"] if pool else []
    return out


def render(name, root=REPO):
    """{repo-relative path: text} of every output of one set"""
    t = set_toml(name, root)
    pool = has_pool(t)
    files = {}
    for v in VARIANTS:
        h = derive(t["q"], v) if pool else None
        files[rust_path(name, v)] = rust(name, v, h)
        s = sol(name, v, h)
        files[f"pqz-core/params/sets/{name}/{LIB[v]}.sol"] = s
        if name == DEFAULT_SET:
            files[f"smartcontracts/evm/src/pqz/pool/{LIB[v]}.sol"] = s
        if pool:
            rel, sha = toml_input(name, root)
            files[f"smartcontracts/vectors/pqz-pool/{name}/hash-{v}.json"] = dump(rows(h, {rel: sha}, v))
    assert sorted(files) == sorted(outputs(name, root)), "outputs() is not render()'s list"
    return files


def check(name, root):
    """the problems of one set's committed outputs"""
    bad = []
    for v in VARIANTS:  # a stale or missing input first (PQP-0119's order is checked, not listed)
        f = os.path.join(root, f"smartcontracts/vectors/pqz-pool/{name}/hash-{v}.json")
        if has_pool(set_toml(name, root)) and os.path.exists(f):
            with open(f) as h:
                for rel, sha in json.load(h).get("inputs", {}).items():
                    p = os.path.join(root, rel)
                    if not os.path.exists(p) or hashlib.sha256(open(p, "rb").read()).hexdigest() != sha:
                        bad.append(f"STALE_INPUT {rel} (read by smartcontracts/vectors/pqz-pool/{name}/hash-{v}.json)")
    for rel, text in render(name, root).items():
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            bad.append(f"missing {rel}")
            continue
        with open(p) as h:
            if h.read() != text:
                bad.append(rel)
    if has_pool(set_toml(name, root)):  # every row again, with the committed Rust constants
        for v in VARIANTS:
            rs, js = (
                os.path.join(root, rust_path(name, v)),
                os.path.join(root, f"smartcontracts/vectors/pqz-pool/{name}/hash-{v}.json"),
            )
            if os.path.exists(rs) and os.path.exists(js):
                with open(rs) as a, open(js) as b:
                    rel = os.path.relpath(js, root)
                    bad += [f"{rel}: {x}" for x in check_rows(parse_rust(a.read()), json.load(b))]
    return bad


def main(argv):
    root, names = REPO, SETS
    if "--root" in argv:
        root = os.path.abspath(argv[argv.index("--root") + 1])
    if "--set" in argv:
        names = [argv[argv.index("--set") + 1]]
        if names[0] not in SETS:
            sys.exit(f"unknown set {names[0]}")
    if "--check" in argv:
        bad = [x for n in names for x in check(n, root)]
        if bad:
            print("gen_pool_hash.py --check: differs: " + ", ".join(bad))
            return 1
        print(f"gen_pool_hash.py --check: {', '.join(names)}: every output byte-identical, every hash row recomputed")
        return 0
    for n in names:
        for rel, text in render(n, root).items():
            p = os.path.join(root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as h:
                h.write(text)
            print("wrote", rel)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
