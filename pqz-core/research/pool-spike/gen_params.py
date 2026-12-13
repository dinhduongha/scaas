#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The one generator of the pool hash (research spike, UNAUDITED): a Poseidon2-type permutation over F_q of a PQZ
parameter set (q read from pqz-core/params/sets/<set>/set.toml), width 16, S-box x^3, an MDS (Cauchy) external layer
and Poseidon2's internal layer J + diag(mu). One hash per set; every set with PQZH (set.toml `pqz`h = true) is generated;
a set where x^3 is not a permutation of F_q is reported and skipped, never forced.

It derives, deterministically and with stdlib only:
  1. the round numbers: the Poseidon2 reference inequalities (statistical, interpolation, three Groebner bounds and the
     binomial term of ePrint 2023/537; HorizenLabs/poseidon2 `poseidon2_rust_params.sage`) at M = 128 bits, the least
     16 R_F + R_P, then this study's margin (docs/research/2026-11-30-pqz-pool-hash.md section 4): R_F + 4, R_P x 1.25;
  2. the round constants: SHAKE256(LABEL || "/rc"), LABEL = "SCAAS-POOL-HASH-Q<bits>-T16-X3-V0" (bits = the bit length
     of q - 1, as pqz-stmt's LOG2Q), 8-byte big-endian words masked to that many bits, accepted below q;
  3. the external matrix: Cauchy M[i][j] = 1 / (x_i + y_j), x, y from SHAKE256(LABEL || "/me" || be32(try)), all 32
     distinct and every x_i + y_j != 0 (so MDS by construction); the internal diagonal mu from SHAKE256(LABEL || "/mu" ||
     be32(try)). Each matrix M must have, for every i in 1..max(2t, R_P), an irreducible characteristic polynomial of
     M^i of degree t (so the minimal polynomial is irreducible of degree t: Poseidon2's `check_minpoly_condition`; no
     invariant subspace of any M^i); a failed try is resampled with the next counter.

Writes per set src/params/<set>.rs and, under smartcontracts/evm/test/research/pool/, Poseidon2Q<TAG>.sol (the library)
and PoolHash<TAG>.t.sol (the forge test on the shared PoolHashBase.sol), TAG = N2048 / N2304 / N2560.
  python3 -I gen_params.py           write every set's files, print the derivation
  python3 -I gen_params.py --check   regenerate in memory, fail unless every file is byte-identical
  python3 -I gen_params.py --rounds  print the round numbers for every set's q, PQZH or not
"""

import hashlib
import json
import math
import os
import sys
import tomllib

T = 16
ALPHA = 3
M_SEC = 128
HERE = os.path.dirname(os.path.abspath(__file__))
SETS = ["n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536"]
SETS_DIR = os.path.join(HERE, "..", "..", "params", "sets")
SOL_DIR = os.path.join(HERE, "..", "..", "..", "smartcontracts", "evm", "test", "research", "pool")
# the set and variant being generated (use_set): "mds", the default (a Cauchy MDS external layer), or "p2" (Poseidon2's
# external layer circ(2 M4, M4, M4, M4) with full rounds added for the round skipping of ePrint 2026/306; owner
# 2026-11-30: both a token-creation option)
Q = BITS = LABEL = SET = TAG = VARIANT = None
# Poseidon2's 4 x 4 matrix (Grassi, Khovratovich, Schofnegger, ePrint 2023/323, section 5.1)
M4 = [[5, 7, 1, 3], [4, 6, 1, 1], [1, 3, 5, 7], [1, 1, 4, 6]]
# the full rounds ePrint 2026/306 skips through Poseidon2's external layer at t = 16 (about t / 4)
P2_SKIP = 4
# the pool spec's tags (PQP-0011): sponge 1-6, 8 (1, 2 also in the spike's earlier forms); tagged compressions 7, 9-12
SPONGE_TAGS = {1, 2, 3, 4, 5, 6, 8}
TCOMPRESS_TAGS = [7, 9, 10, 11, 12]
# Codex RR-18: the sponge cases as (tag, input length): PQP-0011's uses (leaf 19, CREATOR nullifier 8, address 8, amount
# commitment 10, association leaf 8, label 1, H_8 8) and the spike's earlier leaf (26) and LINEAGE nullifier (16)
SPONGE_CASES = sorted([(1, 19), (2, 8), (3, 8), (4, 10), (5, 8), (6, 1), (8, 8), (1, 26), (2, 16)])
# the tree rows: the empty root and the roots after 1..5 inserts
TREE_LEAVES = 5


def set_toml(name):
    with open(os.path.join(SETS_DIR, name, "set.toml"), "rb") as h:
        return tomllib.load(h)


def use_set(name, variant="mds"):
    global Q, BITS, LABEL, SET, TAG, VARIANT
    Q = set_toml(name)["q"]
    BITS = (Q - 1).bit_length()
    VARIANT = variant
    LABEL = f"SCAAS-POOL-HASH-Q{BITS}-T16-X3-{'P2-' if variant == 'p2' else ''}V0".encode()
    SET = name
    TAG = name.split("-")[0].upper() + ("P2" if variant == "p2" else "")


def suffix():
    return "-p2" if VARIANT == "p2" else ""


def outputs():
    return (
        os.path.join(HERE, "src", "params", SET + suffix() + ".rs"),
        os.path.join(SOL_DIR, f"Poseidon2Q{TAG}.sol"),
        os.path.join(SOL_DIR, f"PoolHash{TAG}.t.sol"),
    )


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


def rounds_p2(p):
    """the Poseidon2-matrix variant: the MDS variant's rounds plus the full rounds ePrint 2026/306 skips (P2_SKIP), so
    that after the published skip the variant keeps the MDS variant's 10 effective full rounds"""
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
    """circ(2 M4, M4, M4, M4) (Poseidon2's external layer for t = 16): invertible mod q, M4 MDS mod q (every square
    minor nonzero); not MDS itself (the lever of the round skipping the added full rounds cover)"""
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
        ok, i = minpoly_ok(m, upto)
        print(f"  M_E try {k}: {'ok' if ok else f'M^{i} fails the minimal-polynomial condition'}")
        if ok:
            return m, k
    raise RuntimeError("no external matrix")


def internal(tries, upto):
    for k in range(tries):
        g = stream(b"/mu" + k.to_bytes(4, "big"))
        mu = [next(g) for _ in range(T)]
        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]
        ok, i = minpoly_ok(m, upto)
        print(f"  M_I try {k}: {'ok' if ok else f'M^{i} fails the minimal-polynomial condition'}")
        if ok:
            return mu, k
    raise RuntimeError("no internal matrix")


# ---- output ----

HDR = (
    "Generated by pqz-core/research/pool-spike/gen_params.py (do not edit): the pool hash of the PQZ anonymity spike\n"
    "at set {set}: a Poseidon2-type permutation over F_q, q = {q}, t = 16, x^3, R_F = {rf}, R_P = {rp}, {ext}\n"
    "external layer, Poseidon2's internal layer J + diag(mu). Research code, UNAUDITED\n"
    "(docs/research/2026-11-30-pqz-pool-hash.md).\n"
)


def hdr(rf, rp):
    ext = "an MDS (Cauchy)" if VARIANT == "mds" else "Poseidon2's circ(2 M4, M4, M4, M4)"
    return HDR.format(set=SET, q=Q, rf=rf, rp=rp, ext=ext)


def rust(rf, rp, rcf, rcp, me, mu, iv):
    h = "".join("//! " + line + "\n" for line in hdr(rf, rp).splitlines())
    o = [h, "#![allow(clippy::unreadable_literal)]\n\n"]
    o.append(f'pub const SET: &str = "{SET}";\npub const VARIANT: &str = "{VARIANT}";\npub const Q: u64 = {Q};\n')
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
    o.append(
        "/// the sponge's capacity IV (words 10..16, added to the domain words; F-6)\npub const IV: [u64; 6] = ["
        + ", ".join(str(v) for v in iv)
        + "];\n"
    )
    return "".join(o)


def sol(rf, rp, rcf, rcp, me, mu, zeros):
    """The library: permutation, compression, empty-subtree roots. Memory words p .. p + 0x1e0 hold the state."""
    hx = lambda v: hex(v)
    o = ["// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n"]
    o += ["// " + line + "\n" for line in hdr(rf, rp).splitlines()]
    o.append("pragma solidity ^0.8.24;\n\n")
    o.append("/// Research spike only (no product code): the pool hash on 16 words in memory, each < q.\n")
    o.append(f"library Poseidon2Q{TAG} {{\n    uint256 internal constant Q = 0x{Q:x};\n\n")
    o.append("    /// a word >= q: one value would have two encodings (A-3)\n    error NonCanonical();\n\n")
    o.append("    /// the permutation in place: s[i] < q for every i on entry (else NonCanonical) and on exit\n")
    o.append('    function permute(uint256[16] memory s) internal pure {\n        assembly ("memory-safe") {\n')
    o.append(f"            let q := 0x{Q:x}\n")
    for i in range(T):
        a = f"add(s, {hx(32 * i)})" if i else "s"
        # 0x7ba9e47a = bytes4(keccak256("NonCanonical()")), checked by the forge test
        o.append(f"            if iszero(lt(mload({a}), q)) {{ mstore(0, shl(224, 0x7ba9e47a)) revert(0, 4) }}\n")
    # external matrix: t = scratch; out_i = sum_j M_ij s_j mod q (16 products of 42-bit words < 2^88)
    o.append("            function me(p, t) {\n")
    if VARIANT == "mds":
        for i in range(T):
            o.append(f"                {{ let a := mul({hx(me[i][0])}, mload(p))\n")
            for j in range(1, T):
                o.append(f"                  a := add(a, mul({hx(me[i][j])}, mload(add(p, {hx(32 * j)}))))\n")
            o.append(f"                  mstore(add(t, {hx(32 * i)}), mod(a, 0x{Q:x})) }}\n")
    else:
        # circ(2 M4, M4, M4, M4) x = y_b + sum_c y_c per 4-word block b, y_b = M4 x_b, kept in t unreduced (every sum
        # < 2^57 for words < q), then one column sum at a time (few locals: no stack too deep)
        w = lambda k: f"mload(add(p, {hx(32 * k)}))" if k else "mload(p)"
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
                o.append(f"                  mstore({a}, mod(add(mload({a}), cs), 0x{Q:x}))\n")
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


def sol_test():
    """the set's forge test: the shared base (PoolHashBase.sol) bound to this set's library and vectors"""
    lib = f"Poseidon2Q{TAG}"
    return (
        "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0\n"
        f"// Generated by pqz-core/research/pool-spike/gen_params.py (do not edit): the pool hash test at set {SET}.\n"
        "pragma solidity ^0.8.24;\n\n"
        'import {PoolTreeBase, PoolHashGasBase} from "./PoolHashBase.sol";\n'
        f'import {{{lib}}} from "./{lib}.sol";\n\n'
        f"contract PoolTree{TAG} is PoolTreeBase {{\n"
        f"    function _bits() internal pure override returns (uint256) {{\n        return {BITS};\n    }}\n\n"
        "    function _compress(uint256[8] memory l, uint256[8] memory r) internal pure override returns (uint256[8] memory) {\n"
        f"        return {lib}.compress(l, r);\n    }}\n\n"
        "    function _zero(uint256 height) internal pure override returns (uint256[8] memory) {\n"
        f"        return {lib}.zero(height);\n    }}\n\n"
        "    function _permute(uint256[16] memory s) internal pure override {\n"
        f"        {lib}.permute(s);\n    }}\n}}\n\n"
        f"contract PoolHashGasTest{TAG} is PoolHashGasBase {{\n"
        "    function _kat() internal pure override returns (string memory) {\n"
        f'        return "test/research/pool/poseidon2q-kat-{SET}{suffix()}.json";\n    }}\n\n'
        f"    function _q() internal pure override returns (uint256) {{\n        return {lib}.Q;\n    }}\n\n"
        f"    function _newTree() internal override returns (PoolTreeBase) {{\n        return new PoolTree{TAG}();\n    }}\n\n"
        "    function _compress(uint256[8] memory l, uint256[8] memory r) internal pure override returns (uint256[8] memory) {\n"
        f"        return {lib}.compress(l, r);\n    }}\n\n"
        "    function _zero(uint256 height) internal pure override returns (uint256[8] memory) {\n"
        f"        return {lib}.zero(height);\n    }}\n\n"
        "    function _permute(uint256[16] memory s) internal pure override {\n"
        f"        {lib}.permute(s);\n    }}\n}}\n"
    )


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


def kat_check(hp):
    """A-6: this generator's own permutation, compression and sponge against every row of the set's vectors (written by
    the Rust reference, read by forge): a second, independent evaluation"""
    rf, rp, rcf, rcp, me, mu, iv = hp
    full = os.path.join(SOL_DIR, f"poseidon2q-kat-{SET}{suffix()}.json")
    path = os.path.relpath(full, os.path.join(HERE, "..", "..", ".."))
    with open(full) as h:
        kat = json.load(h)
    perm = lambda s: permute(s, rf, rp, rcf, rcp, me, mu)
    bad = []
    for k, r in enumerate(kat["permute"]):
        if perm(r["input"]) != r["output"]:
            bad.append(f"{path}: permute row {k}")
    for k, r in enumerate(kat["compress"]):
        o = perm(r["left"] + r["right"])
        if [(o[i] + r["left"][i]) % Q for i in range(8)] != r["output"]:
            bad.append(f"{path}: compress row {k}")
    for k, r in enumerate(kat["sponge"]):
        m = r["input"]
        cap = [r["tag"], len(m)] + [(iv[i] + r.get("dom", [0] * 6)[i]) % Q for i in range(6)]
        s = [0] * 8 + cap
        for c in range(0, len(m), 8):
            for i, x in enumerate(m[c : c + 8]):
                s[i] = (s[i] + x) % Q
            s = perm(s)
        if r.get("capacity") != cap or r.get("len", len(m)) != len(m) or s[:8] != r["output"]:
            bad.append(f"{path}: sponge row {k}")
    # the tagged compressions C_tag(x, y; dom) = C(x, y + capacity(tag, 16, dom)) (hash review F-1, F-7)
    for k, r in enumerate(kat.get("tcompress", [])):
        cap = [r["tag"], 16] + [(iv[i] + r["dom"][i]) % Q for i in range(6)]
        o = perm(r["x"] + [(r["y"][i] + cap[i]) % Q for i in range(8)])
        if r["capacity"] != cap or [(o[i] + r["x"][i]) % Q for i in range(8)] != r["output"]:
            bad.append(f"{path}: tcompress row {k}")
    # Codex ALL-25: the exact tag set of the pool spec (PQP-0011), so a dropped row is refused, not skipped
    if {r["tag"] for r in kat["sponge"]} != SPONGE_TAGS:
        bad.append(f"{path}: sponge tags {sorted({r['tag'] for r in kat['sponge']})}, want {sorted(SPONGE_TAGS)}")
    if sorted(r["tag"] for r in kat.get("tcompress", [])) != TCOMPRESS_TAGS:
        bad.append(f"{path}: tagged compression tags, want {TCOMPRESS_TAGS}")
    if sorted((r["tag"], len(r["input"])) for r in kat["sponge"]) != SPONGE_CASES:
        bad.append(f"{path}: sponge (tag, length) cases, want {SPONGE_CASES}")
    # Codex ALL-25: every tree row recomputed (roots[0] the empty root, roots[k + 1] after leaves[0..k])
    node = lambda l, r: [(x + l[i]) % Q for i, x in enumerate(perm(l + r)[:8])]
    zeros = [[0] * 8]
    for _ in range(32):
        zeros.append(node(zeros[-1], zeros[-1]))

    def root(leaves):
        level = leaves
        for h in range(32):
            level = [node(level[i], level[i + 1] if i + 1 < len(level) else zeros[h]) for i in range(0, len(level), 2)]
        return level[0] if level else zeros[32]

    tree = kat["tree"]
    if tree["depth"] != 32 or len(tree["leaves"]) != TREE_LEAVES or len(tree["roots"]) != TREE_LEAVES + 1:
        bad.append(f"{path}: tree shape")
    for k, want in enumerate(tree["roots"]):
        if root(tree["leaves"][:k]) != want:
            bad.append(f"{path}: tree root {k}")
    # Fable re-review R-1, R-2: the LINEAGE nullifier C_10(rho, nk; pi + idx) shifts nk's block, so the payer's crafted
    # rho = kappa_3 - kappa_10 does not give nf = a + nk, and rho shifted by the index difference gives another nullifier
    ln = kat.get("lineage")
    sub = lambda x, y: [(x[i] - y[i]) % Q for i in range(8)]
    add = lambda x, y: [(x[i] + y[i]) % Q for i in range(8)]
    if not ln:
        bad.append(f"{path}: no lineage row")
    else:
        cap = lambda dom: [10, 16] + [(iv[i] + dom[i]) % Q for i in range(6)]
        nf = lambda rho, dom: add(perm(rho + add(ln["nk"], cap(dom)))[:8], rho)
        a = perm(ln["nk"] + ln["capacityA"])[:8]
        rho2 = list(ln["rho"])
        rho2[2] = (rho2[2] - 1) % Q
        if (
            ln["capacityA"] != [3, 8] + [iv[i] % Q for i in range(6)]
            or [ln["capacity"], ln["capacity2"]] != [cap(ln["dom"]), cap(ln["dom2"])]
            or ln["a"] != a
            or ln["rho"] != sub(ln["capacityA"], ln["capacity"])
            or ln["rho2"] != rho2
            or [ln["nf"], ln["nf2"]] != [nf(ln["rho"], ln["dom"]), nf(rho2, ln["dom2"])]
            or sub(ln["nf"], a) == ln["nk"]
            or ln["nf"] == ln["nf2"]
        ):
            bad.append(f"{path}: lineage row")
    print(
        f"{SET}{suffix()}: vectors checked against this generator's permutation: {len(kat['permute'])} permutations, "
        f"{len(kat['compress'])} compressions, {len(kat['sponge'])} sponges, "
        f"{len(kat.get('tcompress', []))} tagged compressions, {int('lineage' in kat)} lineage row, "
        f"{len(kat['tree']['roots'])} tree roots, {len(bad)} differ"
    )
    return bad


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
    rf, rp = ours if VARIANT == "mds" else rounds_p2(Q)
    print(
        f"{SET} ({VARIANT}): q = {Q} ({BITS} bits), t = {T}, alpha = {ALPHA}, M = {M_SEC}: base (R_F, R_P) = {base}, "
        f"reference margin {ref}, this study {(rf, rp)}; S-boxes {T * rf + rp}"
    )
    g = stream(b"/rc")
    rcf = [[next(g) for _ in range(T)] for _ in range(rf)]
    rcp = [next(g) for _ in range(rp)]
    # F-8: the invariant-subspace check covers M^i for every i up to the partial rounds (and at least 2t)
    upto = max(2 * T, rp)
    assert upto >= rp, f"the subspace check covers M^1..M^{upto} only, R_P = {rp}"
    me = cauchy(64, upto)[0] if VARIANT == "mds" else p2_external()
    mu, _ = internal(64, upto)
    g = stream(b"/iv")
    iv = [next(g) for _ in range(6)]
    zeros = [[0] * 8]
    for _ in range(32):
        z = zeros[-1]
        o = permute(z + z, rf, rp, rcf, rcp, me, mu)
        zeros.append([(o[i] + z[i]) % Q for i in range(8)])
    hp = (rf, rp, rcf, rcp, me, mu, iv)
    return (rust(rf, rp, rcf, rcp, me, mu, iv), sol(rf, rp, rcf, rcp, me, mu, zeros), sol_test()), hp


def main():
    if "--rounds" in sys.argv:
        for name in SETS:
            t = set_toml(name)
            p = t["q"]
            g = math.gcd(3, p - 1)
            r = (rounds(p), "p2", rounds_p2(p)) if g == 1 else "x^3 is not a permutation: not computed"
            print(
                f"{name}: q = {p}, prime {is_prime(p)}, pqzh {t.get('pqzh')}, gcd(3, q - 1) = {g}, rounds (base, ref, ours) {r}"
            )
        return
    bad = []
    for name in SETS:
        t = set_toml(name)
        if not t.get("pqzh"):
            g = math.gcd(ALPHA, t["q"] - 1)
            print(
                f"{name}: skipped, no PQZH at this set (set.toml pqzh = false), so no pool withdraw proof exists there; "
                f"also gcd(3, q - 1) = {g}: x^3 is {'not ' if g != 1 else ''}a permutation of its F_q"
            )
            continue
        use_set(name)
        if math.gcd(ALPHA, Q - 1) != 1:
            print(f"{name}: skipped, x^3 is not a permutation of F_q (gcd(3, q - 1) = {math.gcd(3, Q - 1)})")
            continue
        for variant in ("mds", "p2"):
            use_set(name, variant)
            bad += generate()
    if "--check" in sys.argv:
        if bad:
            sys.exit("differs: " + ", ".join(bad))
        print("check: every file byte-identical")


def generate():
    bad = []
    texts, hp = derive()
    if "--check" in sys.argv:
        if os.path.exists(os.path.join(SOL_DIR, f"poseidon2q-kat-{SET}{suffix()}.json")):
            bad += kat_check(hp)
        else:
            bad.append(f"no vectors for {SET}{suffix()}")
    if True:
        for f, text in zip(outputs(), texts):
            if "--check" in sys.argv:
                with open(f) as h:
                    if h.read() != text:
                        bad.append(f)
            else:
                os.makedirs(os.path.dirname(f), exist_ok=True)
                with open(f, "w") as h:
                    h.write(text)
                print("wrote", os.path.relpath(f, HERE))
    return bad


if __name__ == "__main__":
    main()
