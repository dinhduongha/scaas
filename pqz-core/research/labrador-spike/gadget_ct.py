# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Arm A's lifting gadget (research only, UNAUDITED): one PQZ ciphertext at the set's q, proved inside LaBRADOR's ring
# Z_q'[Y]/(Y^256 + 1), q' = 2^38 - 107 < q = 61275424977257 (n2304-kmax4096): the hard direction of the toolkit paper's
# lifting. The ciphertext row relations (pqz_keys.c: u = A r + e1, v = <b, r> + e2 + Delta m, d = 64, k = 36) hold over
# Z_q[X]/(X^64 + 1); X -> Y^4 embeds that ring in LaBRADOR's. q has 46 bits, so every public operand mod q is split in T
# limbs of w bits, the partial products P_t = A_t r are witnesses (bounded, so their definition mod q' holds over Z), and
# the row sum is carried limb by limb (column t holds every term of weight 2^(w t)):
#   S_t = P_t + [t=0] e + sum_s Delta_(t-s) m_s - u_t - q_t k,   S_0 = 2^w c_0,  S_t + c_(t-1) = 2^w c_t,  top: = 0
# with the quotient k, the message limbs m_s and the carries c witnesses. Every equation's terms stay below q'/2 at the bounds the proof
# guarantees (budget in check_budget()), so it holds over Z, hence mod q. Simplification: v is published in full (64
# coefficients) rather than the 16 the set packs; the message m is not linked to a note here.
# Use: python3 gadget_ct.py <out.log> [zk 0|1]   (standalone: the gadget alone; withdraw_a.py appends it to a path)
import os, random, sys

import numpy as np

X = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(X, "lazer", "python")]

Q = 61275424977257  # n2304-kmax4096 (params/sets/n2304-kmax4096/set.toml)
D, K = 64, 36  # PQZ_K polys of degree d
DELTA = 233747196  # PQZ_DELTA = floor(q / 2^18)
# LaBRADOR stores input witness coefficients as int16 (labrador poly.h: union vecn), so every witness coefficient of
# the gadget must stay below 2^15: limbs of W = 7 bits keep |A_t r| < 2^14 for ternary r of 2,304 coefficients
W, T = 7, 7  # T * W = 49 >= 46 bits
S = 3  # the message m < 2^16 in S limbs of W bits (column t + s carries Delta_t m_s)
QP = 2**38 - 107  # LaBRADOR LOGQ = 38
NB = 256  # LaBRADOR's base degree
ROWS = K + 1  # 36 rows of u, one of v
# guaranteed l_inf (via l2) bounds of the approximate-norm witnesses (the extractor's, not the honest ones)
B_P, B_K, B_C = 2**28, 2**24, 2**24
B_R, B_E, B_M = 48 * 38, 2**6, 2**8  # exact l2 bounds: ||r||_1 <= sqrt(2304) * 38 (PQZ_BETA_S), e, m_s


def limbs(x, n=T):
    return [(x >> (W * t)) & (2**W - 1) for t in range(n)]


def ncols(i):
    return T + S - 1 if i == K else T


def check_budget():
    """every column and definition equation stays below q'/2 at the guaranteed bounds, so it holds over Z"""
    m = 2**W - 1
    col = B_P + B_E + S * m * B_M + m + m * B_K + B_C + 2**W * B_C
    dfn = B_P + m * B_R
    assert col < QP // 2 and dfn < QP // 2, (col, dfn)
    return col, dfn


def negamul(a, b):  # over Z, mod X^D + 1
    c = np.convolve(np.array(a, dtype=object), np.array(b, dtype=object))
    out = [int(c[i]) for i in range(D)]
    for i in range(D, len(c)):
        out[i - D] -= int(c[i])
    return out


def embed(a):  # Z[X]/(X^64+1) -> Z[Y]/(Y^256+1), X -> Y^4
    out = [0] * NB
    for i, x in enumerate(a):
        out[4 * i] = x
    return out


def cbd(eta, n, rng):
    return [sum(rng.getrandbits(1) for _ in range(eta)) - sum(rng.getrandbits(1) for _ in range(eta)) for _ in range(n)]


def terms(i, t, inst):
    """column t of row i over Z: [(coefficient, witness key)] and the public value (moved to the right side)"""
    out = [(1, ("P", t, i))] if t < T else []
    if t == 0:
        out.append((1, ("e", i)))
    if i == K:
        dl = limbs(DELTA)
        out += [(dl[t - s], ("m", s)) for s in range(S) if 0 <= t - s < T and dl[t - s]]
    if t < T:
        out.append((-limbs(Q)[t], ("k", i)))
    if t > 0:
        out.append((1, ("c", t - 1, i)))
    if t < ncols(i) - 1:
        out.append((-(2**W), ("c", t, i)))
    rhs = [limbs(x)[t] if t < T else 0 for x in inst["u"][i]]
    return out, rhs


def instance(seed=1):
    """a ciphertext with its secrets, and every lifted witness; asserts each column equation over Z"""
    rng = random.Random(seed)
    A = [[[rng.randrange(Q) for _ in range(D)] for _ in range(K)] for _ in range(ROWS)]  # rows 0..35 = A, row 36 = b
    r = [cbd(1, D, rng) for _ in range(K)]
    e = [cbd(20, D, rng) for _ in range(ROWS)]
    mv = [rng.randrange(2**16) for _ in range(D)]
    w = {("m", s): [(x >> (W * s)) & (2**W - 1) for x in mv] for s in range(S)}
    for i in range(ROWS):
        w[("e", i)] = e[i]
        for t in range(T):
            acc = [0] * D
            for j in range(K):
                acc = [x + y for x, y in zip(acc, negamul([(a >> (W * t)) & (2**W - 1) for a in A[i][j]], r[j]))]
            w[("P", t, i)] = acc
    u = []
    for i in range(ROWS):
        tot = [
            sum(2 ** (W * t) * w[("P", t, i)][x] for t in range(T)) + e[i][x] + (DELTA * mv[x] if i == K else 0)
            for x in range(D)
        ]
        u.append([x % Q for x in tot])
        w[("k", i)] = [(x - y) // Q for x, y in zip(tot, u[i])]
    inst = dict(A=A, r=r, u=u, w=w)
    for i in range(ROWS):  # carries, then the check of every column over Z
        prev = [0] * D
        for t in range(ncols(i)):
            tm, rhs = terms(i, t, inst)
            Sx = [sum(c * w[k][x] for c, k in tm if k[0] != "c") - rhs[x] + prev[x] for x in range(D)]
            if t < ncols(i) - 1:
                assert all(v % 2**W == 0 for v in Sx), ("column", i, t)
                w[("c", t, i)] = prev = [v // 2**W for v in Sx]
            else:
                assert all(v == 0 for v in Sx), ("top column", i)
        for t in range(ncols(i)):
            tm, rhs = terms(i, t, inst)
            assert all(sum(c * w[k][x] for c, k in tm) == rhs[x] for x in range(D)), ("recheck", i, t)
    big = max(abs(x) for v in w.values() for x in v)
    assert big < 2**15, ("int16 witness", big)
    return inst


def sq(v):
    return sum(x * x for x in v)


def keys():
    """the gadget's witness vectors in order (r is one vector of K polys): (key, kind) kind exact | approx"""
    ks = [("r", "exact")] + [(("e", i), "exact") for i in range(ROWS)] + [(("m", s), "exact") for s in range(S)]
    ks += [(("P", t, i), "approx") for t in range(T) for i in range(ROWS)] + [(("k", i), "approx") for i in range(ROWS)]
    ks += [(("c", t, i), "approx") for i in range(ROWS) for t in range(ncols(i) - 1)]
    return ks


def describe(desc, first=0):
    """witness vectors and constraints of the gadget, appended to a proof_statement_description"""
    inst = instance()
    req = {"P": B_P**2, "k": B_K**2, "c": B_C**2}
    for k, kind in keys():
        v = [x for p in inst["r"] for x in p] if k == "r" else inst["w"][k]
        idx = len(desc.list_degrees)
        desc.list_degrees.append(NB)
        desc.list_number_polynomials.append(K if k == "r" else 1)
        desc.list_norm_constraints.append(max(sq(v), 1))
        if kind == "approx":
            desc.approx_norm_list.append((idx, req[k[0]]))
    desc.number_constraints += T * ROWS + sum(ncols(i) for i in range(ROWS))
    return inst


def append(PS, nxt, inst):
    """the gadget's witnesses and constraints, from witness index nxt; returns the next index"""
    from lazer import ffi, polyring_t, poly_t, polyvec_t

    ring = polyring_t(NB, QP)
    keep, idx = [], {}
    for k, _ in keys():
        polys = inst["r"] if k == "r" else [inst["w"][k]]
        arr = ffi.new("int64_t []", [x for p in polys for x in embed(p)])
        keep.append(arr)
        PS.append_witness_pointer(arr, NB, len(polys))
        idx[k] = nxt
        nxt += 1
    pl = lambda a: poly_t(ring, [x % QP for x in a])
    cst = lambda c: pl(embed([c] + [0] * (D - 1)))
    for i in range(ROWS):
        for t in range(T):  # P_t,i = A_t,i r over Z (bounded both sides)
            At = [embed([-((a >> (W * t)) & (2**W - 1)) for a in inst["A"][i][j]]) for j in range(K)]
            PS.append_statement(
                [cst(1), polyvec_t(ring, K, [pl(a) for a in At])], [idx[("P", t, i)], idx["r"]], poly_t(ring)
            )
        for t in range(ncols(i)):
            tm, rhs = terms(i, t, inst)
            PS.append_statement([cst(c) for c, _ in tm], [idx[k] for _, k in tm], pl(embed(rhs)))
    PS._gadget_keep = keep
    return nxt


class Desc:
    def __init__(self):
        self.list_degrees, self.list_number_polynomials, self.list_norm_constraints = [], [], []
        self.number_constraints, self.num_deg0_constraints, self.approx_norm_list = 0, 0, []


if __name__ == "__main__" and len(sys.argv) == 1:  # self-check only: every equation over Z, int16 witness
    print("budget (column, definition):", check_budget(), "q'/2 =", QP // 2)
    instance()
    print("instance ok: every column and definition holds over Z")
elif __name__ == "__main__":
    import record  # re-executes with LD_LIBRARY_PATH when needed

    print("budget (column, definition):", check_budget(), "q'/2 =", QP // 2)
    out, zk = sys.argv[1], len(sys.argv) < 3 or sys.argv[2] == "1"
    from labrados import proof_statement

    d = Desc()
    inst = describe(d, 0)
    record.start(out)
    PS = proof_statement(
        d.list_degrees,
        d.list_number_polynomials,
        d.list_norm_constraints,
        d.number_constraints,
        "38",
        zk=zk,
        approx_norm_list=d.approx_norm_list,
    )
    append(PS, 0, inst)
    PS.smpl_verify()
    err = PS.gen_params(PS.params, PS.statement, 1 if zk else 0, 1)
    record.stop()
    print("gen_params error:", err, "witness vectors:", len(d.list_degrees), "constraints:", d.number_constraints)
