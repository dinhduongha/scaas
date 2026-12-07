#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Sizing of the SIS (Ajtai) tree hash, the pool's second choice (ARCH-POS-0031; docs/research/2026-11-30-pqz-pool-hash.md
section 7). Every figure is an [estimate] from the stated model; nothing here is measured.

Node: h(l, r) = A . bits(l || r) mod q over R_q = Z_q[X]/(X^64 + 1), q = 2^42 - 215; a digest is n ring elements
(N = 64 n coefficients); the input is the binary decomposition of two digests, m = 2 N 42 bits (m / 64 binary ring
elements); A is n x (m / 64) uniform ring elements. A collision gives a nonzero x in {-1, 0, 1}^m with A x = 0: an
MSIS instance with l2 bound sqrt(m) (the l-infinity bound 1 makes the real problem harder; l2 is the conservative one).

Hardness: the least BKZ block size b with min over d <= m of delta(b)^d q^(N / d) <= sqrt(m) (the standard SIS
estimate; delta(b) = ((pi b)^(1/b) b / (2 pi e))^(1 / (2 (b - 1)))), core-SVP 0.292 b classical, 0.265 b quantum.
Native: n (m / 64) products of a dense by a binary polynomial, 64 x 64 conditional additions each.
Precompile: 0.359 M gas per ms (docs/contracts/pq-zero-knowledge.md section 9.3, the 2026-10-15 calibration).
Circuit (Ligero, per tree level): the sibling's bits, the next node's input bits (the output decomposition), and one
path-select product per bit pair (bit replica, difference, product): 5 slots per input bit position, 42 N positions.
"""

import math

Q = 2**42 - 215
ROW_SLOTS, BYTES_PER_ROW, FIXED = 695, 726, 144_720  # pqzh preset l; measured per-row bytes and fixed part (note 6)
GAS_PER_MS = 359_000
CALLDATA_MAX = 261_909


def delta(b):
    return ((math.pi * b) ** (1 / b) * b / (2 * math.pi * math.e)) ** (1 / (2 * (b - 1)))


def blocksize(n_rows, m, bound):
    lq = math.log2(Q)
    for b in range(50, 3000):
        ld = math.log2(delta(b))
        d_opt = math.sqrt(n_rows * lq / ld)
        d = min(m, max(n_rows + 1, d_opt))
        if d * ld + n_rows * lq / d <= math.log2(bound):
            return b
    return None


def main():
    print(
        "n | N | input bits m | BKZ b | core-SVP classical / quantum | ring products per node | adds per node | "
        "native us per node (1-2 adds per ns) | precompile gas per node | per depth-32 insert | "
        "circuit slots per level | rows at depth 32 | proof bytes at depth 32 | fits calldata"
    )
    for n in (1, 2, 4):
        big_n = 64 * n
        m = 2 * big_n * 42
        b = blocksize(big_n, m, math.sqrt(m))
        svp = f"{0.292 * b:.0f} / {0.265 * b:.0f}" if b else "> 876 / > 795"
        prods = n * (m // 64)
        adds = prods * 64 * 64
        us_lo, us_hi = adds / 2000, adds / 1000
        g_lo, g_hi = us_lo / 1000 * GAS_PER_MS, us_hi / 1000 * GAS_PER_MS
        slots = 5 * 42 * big_n
        rows = math.ceil(32 * slots / ROW_SLOTS)
        proof = FIXED + rows * BYTES_PER_ROW
        print(
            f"{n} | {big_n} | {m} | {b or '> 3000'} | {svp} | {prods} | {adds:,} | "
            f"{us_lo:.0f}-{us_hi:.0f} | {g_lo:,.0f}-{g_hi:,.0f} | {32 * g_lo / 1e6:.2f}-{32 * g_hi / 1e6:.2f} M | "
            f"{slots:,} | {rows} | {proof:,} | {'yes' if proof < CALLDATA_MAX else 'no'}"
        )
    depth_fit = (CALLDATA_MAX - FIXED) // BYTES_PER_ROW * ROW_SLOTS // (5 * 42 * 64)
    print(f"n = 1: the deepest tree whose path alone fits the calldata ceiling: {depth_fit} levels")


if __name__ == "__main__":
    main()
