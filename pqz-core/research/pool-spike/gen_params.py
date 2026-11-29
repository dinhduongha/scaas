#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The one generator of the pool hash (research spike, UNAUDITED): a Poseidon2-type permutation over F_q,
q = 2^42 - 215, width 16, S-box x^3, an MDS (Cauchy) external layer and Poseidon2's internal layer J + diag(mu).

It derives, deterministically and with stdlib only:
  1. the round numbers: the Poseidon2 reference inequalities (statistical, interpolation, three Groebner bounds and the
     binomial term of ePrint 2023/537; HorizenLabs/poseidon2 `poseidon2_rust_params.sage`) at M = 128 bits, the least
     16 R_F + R_P, then this study's margin (docs/research/2026-11-30-pqz-pool-hash.md section 4): R_F + 4, R_P x 1.25;
  2. the round constants: SHAKE256(LABEL || "/rc"), 8-byte big-endian words masked to 42 bits, accepted below q;
  3. the external matrix: Cauchy M[i][j] = 1 / (x_i + y_j), x, y from SHAKE256(LABEL || "/me" || be32(try)), all 32
     distinct and every x_i + y_j != 0 (so MDS by construction); the internal diagonal mu from SHAKE256(LABEL || "/mu" ||
     be32(try)). Each matrix M must have, for every i in 1..2t, an irreducible characteristic polynomial of M^i of
     degree t (so the minimal polynomial is irreducible of degree t: Poseidon2's `check_minpoly_condition`; no
     invariant subspace of any M^i); a failed try is resampled with the next counter.

Writes src/params.rs and ../../../smartcontracts/evm/test/research/pool/Poseidon2Q.sol.
  python3 -I gen_params.py           write both files, print the derivation
  python3 -I gen_params.py --check   regenerate in memory, fail unless both files are byte-identical
  python3 -I gen_params.py --rounds  print the round numbers for every PQZH set's q (the field changes per set)
"""

import hashlib
import math
import os
import sys

Q = 2**42 - 215
T = 16
ALPHA = 3
M_SEC = 128
LABEL = b"SCAAS-POOL-HASH-Q42-T16-X3-V0"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT_RS = os.path.join(HERE, "src", "params.rs")
OUT_SOL = os.path.join(HERE, "..", "..", "..", "smartcontracts", "evm", "test", "research", "pool", "Poseidon2Q.sol")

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
    """field elements from SHAKE256(LABEL || tag): 8-byte BE words, low 42 bits, accepted below q"""
    buf = hashlib.shake_256(LABEL + tag).digest(1 << 16)
    for i in range(0, len(buf), 8):
        v = int.from_bytes(buf[i : i + 8], "big") & ((1 << 42) - 1)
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
    """(base R_F, base R_P) with the least t R_F + R_P, no margin; (reference margin); (this study's margin)"""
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
        # M_k = A M_{k-1} + c_{t-k+1} I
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


def minpoly_ok(m):
    p = m
    for i in range(1, 2 * T + 1):
        if not irreducible(charpoly(p)):
            return False, i
        p = matmul(p, m)
    return True, 0


def cauchy(tries):
    for k in range(tries):
        g = stream(b"/me" + k.to_bytes(4, "big"))
        xs = [next(g) for _ in range(2 * T)]
        x, y = xs[:T], xs[T:]
        if len(set(xs)) != 2 * T or any((a + b) % Q == 0 for a in x for b in y):
            continue
        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]
        ok, i = minpoly_ok(m)
        print(f"  M_E try {k}: {'ok' if ok else f'M^{i} fails the minimal-polynomial condition'}")
        if ok:
            return m, k
    raise RuntimeError("no external matrix")


def internal(tries):
    for k in range(tries):
        g = stream(b"/mu" + k.to_bytes(4, "big"))
        mu = [next(g) for _ in range(T)]
        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]
        ok, i = minpoly_ok(m)
        print(f"  M_I try {k}: {'ok' if ok else f'M^{i} fails the minimal-polynomial condition'}")
        if ok:
            return mu, k
    raise RuntimeError("no internal matrix")


# ---- output ----

HDR = (
    "Generated by pqz-core/research/pool-spike/gen_params.py (do not edit): the pool hash of the PQZ anonymity spike,\n"
    "a Poseidon2-type permutation over F_q, q = 2^42 - 215, t = 16, x^3, R_F = {rf}, R_P = {rp}, an MDS (Cauchy) external\n"
    "layer, Poseidon2's internal layer J + diag(mu). Research code, UNAUDITED (docs/research/2026-11-30-pqz-pool-hash.md).\n"
)


def rust(rf, rp, rcf, rcp, me, mu):
    h = "".join("//! " + line + "\n" for line in HDR.format(rf=rf, rp=rp).splitlines())
    o = [h, "#![allow(clippy::unreadable_literal)]\n\n"]
    o.append(f"pub const RF: usize = {rf};\npub const RP: usize = {rp};\n")
    o.append("/// full-round constants, rounds 0..RF/2 before the partial rounds, RF/2..RF after\n")
    o.append("pub const RC_FULL: [[u64; 16]; RF] = [\n")
    for r in rcf:
        o.append("    [" + ", ".join(str(v) for v in r) + "],\n")
    o.append("];\n/// partial-round constants (added to word 0 only)\n")
    o.append("pub const RC_PART: [u64; RP] = [" + ", ".join(str(v) for v in rcp) + "];\n")
    o.append("/// external (full-round and initial) matrix, row-major\npub const ME: [[u64; 16]; 16] = [\n")
    for r in me:
        o.append("    [" + ", ".join(str(v) for v in r) + "],\n")
    o.append(
        "];\n/// internal matrix J + diag(MU)\npub const MU: [u64; 16] = [" + ", ".join(str(v) for v in mu) + "];\n"
    )
    return "".join(o)


def sol(rf, rp, rcf, rcp, me, mu, zeros):
    """The library: permutation, compression, empty-subtree roots. Memory words p .. p + 0x1e0 hold the state."""
    hx = lambda v: hex(v)
    o = ["// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n"]
    o += ["// " + line + "\n" for line in HDR.format(rf=rf, rp=rp).splitlines()]
    o.append("pragma solidity ^0.8.24;\n\n")
    o.append("/// Research spike only (no product code): the pool hash on 16 words in memory, each < q.\n")
    o.append(f"library Poseidon2Q {{\n    uint256 internal constant Q = 0x{Q:x};\n\n")
    o.append("    /// the permutation in place: s[i] < q for every i on entry and on exit\n")
    o.append('    function permute(uint256[16] memory s) internal pure {\n        assembly ("memory-safe") {\n')
    o.append(f"            let q := 0x{Q:x}\n")
    # external matrix: t = scratch; out_i = sum_j M_ij s_j mod q (16 products of 42-bit words < 2^88)
    o.append("            function me(p, t) {\n")
    for i in range(T):
        o.append(f"                {{ let a := mul({hx(me[i][0])}, mload(p))\n")
        for j in range(1, T):
            o.append(f"                  a := add(a, mul({hx(me[i][j])}, mload(add(p, {hx(32 * j)}))))\n")
        o.append(f"                  mstore(add(t, {hx(32 * i)}), mod(a, 0x{Q:x})) }}\n")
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
    o.append("        }\n    }\n\n")
    o.append(
        "    /// the tree node C(l, r) = first 8 words of P(l || r) + (l || r)\n"
        "    function compress(uint256[8] memory l, uint256[8] memory r) internal pure returns (uint256[8] memory o) {\n"
        "        uint256[16] memory s;\n"
        "        for (uint256 i; i < 8; ++i) {\n            s[i] = l[i];\n            s[i + 8] = r[i];\n        }\n"
        "        permute(s);\n"
        "        for (uint256 i; i < 8; ++i) {\n            o[i] = addmod(s[i], l[i], Q);\n        }\n    }\n\n"
    )
    o.append("    /// the root of an empty subtree of height h (h <= 32): z_0 = 0, z_(h+1) = C(z_h, z_h)\n")
    o.append("    function zero(uint256 h) internal pure returns (uint256[8] memory z) {\n")
    for h, z in enumerate(zeros):
        if h == 0:
            o.append("        if (h == 0) return z;\n")
            continue
        o.append(f"        if (h == {h}) return [uint256({hx(z[0])})" + "".join(f", {hx(v)}" for v in z[1:]) + "];\n")
    o.append("        revert();\n    }\n}\n")
    return "".join(o)


# a reference permutation in Python (only for the empty-subtree roots the Solidity embeds; the vectors come from Rust)
def permute(s, rf, rp, rcf, rcp, me, mu):
    def mds(v):
        return [sum(me[i][j] * v[j] for j in range(T)) % Q for i in range(T)]

    s = mds(s)
    for r in range(rf // 2):
        s = mds([pow((s[i] + rcf[r][i]) % Q, 3, Q) for i in range(T)])
    for r in range(rp):
        s[0] = pow((s[0] + rcp[r]) % Q, 3, Q)
        sm = sum(s) % Q
        s = [(mu[i] * s[i] + sm) % Q for i in range(T)]
    for r in range(rf // 2, rf):
        s = mds([pow((s[i] + rcf[r][i]) % Q, 3, Q) for i in range(T)])
    return s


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


def derive():
    assert is_prime(Q) and math.gcd(ALPHA, Q - 1) == 1, "x^3 must be a permutation of F_q"
    controls()
    base, ref, ours = rounds(Q)
    rf, rp = ours
    print(
        f"q = 2^42 - 215, t = {T}, alpha = {ALPHA}, M = {M_SEC}: base (R_F, R_P) = {base}, "
        f"reference margin {ref}, this study {ours}; S-boxes {T * rf + rp}"
    )
    g = stream(b"/rc")
    rcf = [[next(g) for _ in range(T)] for _ in range(rf)]
    rcp = [next(g) for _ in range(rp)]
    me, _ = cauchy(64)
    mu, _ = internal(64)
    zeros = [[0] * 8]
    for _ in range(32):
        z = zeros[-1]
        o = permute(z + z, rf, rp, rcf, rcp, me, mu)
        zeros.append([(o[i] + z[i]) % Q for i in range(8)])
    return rust(rf, rp, rcf, rcp, me, mu), sol(rf, rp, rcf, rcp, me, mu, zeros)


def main():
    if "--rounds" in sys.argv:
        for name, p in [
            ("n2048-kmax1024", Q),
            ("n2304-kmax4096", 61_275_424_977_257),
            ("n2560-kmax16384", 2**50 - 42_310_535),
        ]:
            print(
                name, "prime", is_prime(p), "gcd(3, q-1) =", math.gcd(3, p - 1), "rounds (base, ref, ours)", rounds(p)
            )
        return
    rs, so = derive()
    if "--check" in sys.argv:

        def read(f):
            with open(f) as h:
                return h.read()

        bad = [f for f, want in ((OUT_RS, rs), (OUT_SOL, so)) if read(f) != want]
        if bad:
            sys.exit("differs: " + ", ".join(bad))
        print("check: both files byte-identical")
        return
    for f, text in ((OUT_RS, rs), (OUT_SOL, so)):
        with open(f, "w") as h:
            h.write(text)
        print("wrote", os.path.relpath(f, HERE))


if __name__ == "__main__":
    main()
