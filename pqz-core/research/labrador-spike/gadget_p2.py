# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Arm A, keeping the pool's hash (research only, UNAUDITED): one Poseidon2-type permutation over F_q (the set's pool
# hash, params/sets/n2304-kmax4096/rust/pool_hash_mds.rs: t = 16, x^3, R_F = 10, R_P = 35, Cauchy external layer,
# internal J + diag(mu)) proved inside LaBRADOR's ring mod q' = 2^38 - 107 < q. LaBRADOR's moduli (2^32 - 99, 2^36 - 243,
# 2^38 - 107) do not split Y^256 + 1, so there are no slots: every F_q value is its own ring element, the binary
# polynomial x(Y) of its 46 bits (x(2) = x, BIN norm), and every product mod q is one ring equation over Z[Y]:
#   x(Y) y(Y) - z(Y) - k(Y) Q(Y) = (Y - 2) e(Y)      (z, k binary; e the carries, exact l2 norm)
# whose coefficients stay far below q'/2 (|x y| <= 46), so it holds over Z, and at Y = 2 gives z = x y mod q.
# A linear layer output u_i = sum_j M_ij x_j + rc is the same equation with the public binary polynomials M_ij(Y).
# Every round's 16 outputs are materialised (u, k, e: 3 ring elements). An S-box x^3 is two products (6 ring elements).
# The permutation is computed with the set's constants in Poseidon2's order (initial external layer, R_F/2 full, R_P
# partial, R_F/2 full); it is a cost model, not checked against the Rust hash.
# Use: python3 gadget_p2.py <out.log> <zk 0|1> [perms]   -> one log of `perms` chained permutations (default 1)
import os, random, re, sys

X = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [X, os.path.join(X, "lazer", "python")]
R = os.path.abspath(os.path.join(X, "..", "..", ".."))
Q, NB, QP, BITS = 61275424977257, 256, 2**38 - 107, 46


def consts():
    s = open(os.path.join(R, "pqz-core/params/sets/n2304-kmax4096/rust/pool_hash_mds.rs")).read()
    arr = lambda name: [
        int(x)
        for x in re.search(r"pub const %s:[^=]*= \[(.*?)\];" % name, s, re.S)
        .group(1)
        .replace("[", " ")
        .replace("]", " ")
        .replace(",", " ")
        .split()
    ]
    rf, rp = int(re.search(r"RF: usize = (\d+)", s).group(1)), int(re.search(r"RP: usize = (\d+)", s).group(1))
    rcf = arr("RC_FULL")
    return (
        rf,
        rp,
        [rcf[16 * i : 16 * i + 16] for i in range(rf)],
        arr("RC_PART"),
        [arr("ME")[16 * i : 16 * i + 16] for i in range(16)],
        arr("MU"),
    )


def bits(x):
    assert x >= 0
    return [(x >> i) & 1 for i in range(max(BITS, x.bit_length()))]


def pmul(a, b):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] += x * y
    return out


def padd(*ps):
    out = [0] * max(len(p) for p in ps)
    for p in ps:
        for i, x in enumerate(p):
            out[i] += x
    return out


def divx2(p):
    """e with p = (Y - 2) e over Z; asserts p(2) = 0"""
    n = len(p)
    e = [0] * (n - 1)
    # p_0 = -2 e_0, p_i = e_{i-1} - 2 e_i, p_{n-1} = e_{n-2}
    e[n - 2] = p[n - 1]
    for i in range(n - 2, 0, -1):
        e[i - 1] = p[i] + 2 * e[i]
    assert p[0] == -2 * e[0], "p(2) != 0"
    return e


class Circ:
    """witness vectors and constraints of the gadget; each gate is (terms, quad) with terms = [(poly, wit)]"""

    def __init__(self):
        self.w = []  # (coeffs, kind) kind: 'bin' | 'exact'
        self.cons = []  # (lin [(public poly, wit)], quad [(wit, wit)])

    def wire(self, x):
        self.w.append((bits(x % Q), "bin"))
        return len(self.w) - 1, x % Q

    def gate(self, lin_pub, quad, rhs_val, rhs_poly_terms):
        """value side: rhs_val = sum over Z of (pub(2) * x) + products; adds z, k, e and the constraint
        sum lin_pub + quad - z - k Q(Y) - (Y - 2) e = 0. lin_pub: [(pub int, (wit, val)) or (pub int, None) const]"""
        z = rhs_val % Q
        k = rhs_val // Q
        iz = self.wire(z)[0]
        self.w.append((bits(k), "bin"))
        ik = len(self.w) - 1
        # the polynomial identity over Z[Y]
        p = [0]
        for c, wv in lin_pub:
            p = padd(p, bits(c) if wv is None else pmul(bits(c), self.w[wv[0]][0]))
        for a, b in quad:
            p = padd(p, pmul(self.w[a][0], self.w[b][0]))
        p = padd(p, [-x for x in self.w[iz][0]], [-x for x in pmul(bits(k), bits(Q))])
        e = divx2(p + [0])
        self.w.append((e, "exact"))
        ie = len(self.w) - 1
        self.cons.append((lin_pub, quad, iz, ik, ie))
        return iz, z


def permutation(c, st):
    rf, rp, rcf, rcp, me, mu = consts()

    def ext(xs, rc):
        return [
            c.gate(
                [(me[i][j], xs[j]) for j in range(16)] + ([(rc[i], None)] if rc else []),
                [],
                sum(me[i][j] * xs[j][1] for j in range(16)) + (rc[i] if rc else 0),
                None,
            )
            for i in range(16)
        ]

    def cube(x):
        y = c.gate([], [(x[0], x[0])], x[1] * x[1], None)
        return c.gate([], [(y[0], x[0])], y[1] * x[1], None)

    def internal(xs, rc0):
        return [
            c.gate(
                [(1, xs[j]) for j in range(16)] + [(mu[i], xs[i])] + ([(rc0, None)] if (rc0 and i == 0) else []),
                [],
                sum(x[1] for x in xs) + mu[i] * xs[i][1] + (rc0 if i == 0 else 0),
                None,
            )
            for i in range(16)
        ]

    # round constants are added inside the next linear layer's gate (they are public): full round r adds rcf[r]
    # before its S-boxes, so S-box inputs are ext(...) outputs that already carry the constants
    s = ext(st, rcf[0])
    for r in range(rf // 2):
        s = [cube(x) for x in s]
        s = ext(s, rcf[r + 1] if r + 1 < rf // 2 else None)
    # partial rounds: rcp[0] is folded into the last full layer's gate in the reference order; here, a cost model,
    # each internal layer carries the next round's word-0 constant instead
    for r in range(rp):
        s = internal([cube(s[0])] + s[1:], rcp[r + 1] if r + 1 < rp else rcf[rf // 2][0])
    for r in range(rf // 2, rf):
        s = [cube(x) for x in s]
        s = ext(s, rcf[r + 1] if r + 1 < rf else None)
    return s


def build(perms, seed=1):
    rng = random.Random(seed)
    c = Circ()
    st = [c.wire(rng.randrange(Q)) for _ in range(16)]
    for _ in range(perms):
        st = permutation(c, st)
    return c


def emit(c, out, zk):
    import record
    from labrados import proof_statement
    from lazer import ffi, polyring_t, poly_t

    ring = polyring_t(NB, QP)
    pl = lambda a: poly_t(ring, [x % QP for x in a] + [0] * (NB - len(a)))
    order = [i for i, w in enumerate(c.w)]
    degs = [NB] * len(order)
    npol = [1] * len(order)
    norms = [0 if w[1] == "bin" else max(1, sum(x * x for x in w[0])) for w in c.w]
    nq = sum(1 for cn in c.cons if cn[1])
    record.start(out)
    PS = proof_statement(degs, npol, norms, len(c.cons), "38", zk=zk)
    keep = []
    for coeffs, _ in c.w:
        arr = ffi.new("int64_t []", coeffs + [0] * (NB - len(coeffs)))
        keep.append(arr)
        PS.append_witness_pointer(arr, NB, 1)
    qpoly = [-x for x in bits(Q)]
    for lin, quad, iz, ik, ie in c.cons:
        sl, wl, rhs = [], [], [0]
        for cc, wv in lin:
            if wv is None:
                rhs = padd(rhs, [-x for x in bits(cc)])
            else:
                sl.append(pl(bits(cc))), wl.append(wv[0])
        sl += [pl([-1]), pl(qpoly), pl([2, -1])]
        wl += [iz, ik, ie]
        if quad:
            PS.append_quadratic_statement(sl, wl, [1] * len(quad), [a for a, _ in quad], [b for _, b in quad], pl(rhs))
        else:
            PS.append_statement(sl, wl, pl(rhs))
    PS.smpl_verify()
    err = PS.gen_params(PS.params, PS.statement, 1 if zk else 0, 1)
    record.stop()
    print("gen_params error:", err, "witness vectors:", len(c.w), "constraints:", len(c.cons), "quadratic:", nq)


if __name__ == "__main__":
    import record  # re-executes with LD_LIBRARY_PATH when needed

    perms = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    c = build(perms)
    nb = sum(1 for w in c.w if w[1] == "bin")
    print(
        "perms",
        perms,
        "ring elements",
        len(c.w),
        "(bin",
        nb,
        "exact",
        len(c.w) - nb,
        ") constraints",
        len(c.cons),
        "coefficients",
        len(c.w) * NB,
    )
    if sys.argv[1] != "-":
        emit(c, sys.argv[1], sys.argv[2] == "1")
