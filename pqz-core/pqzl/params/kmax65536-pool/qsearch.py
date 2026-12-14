#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Research (docs/research/2026-12-14-kmax65536-pool-set.md): a q for a K_MAX 65,536 set at n = 2816 that has PQZH and
the pool. UNAUDITED; stdlib only, no estimator, no timing, no crate run: every size here is the layout model of
pqz-core/pqzh/ligero/ligero_params.py [model].

Admissible q (each rule is one an existing generator or core checks; the note's section 2 names them):
  - prime, q = 9 mod 16 (LaZer: X^64 + 1 splits into l = 4 factors; gen_set.py consts);
  - 2^3 * 19 * 43 * 431 | q - 1 (PQZH: the radices of THE preset; n-study/budget.py RADIX);
  - gcd(3, q - 1) = 1 (the pool: x^3 a permutation of F_q; gen_pool_hash.py has_pool);
  - n-study/budget.py's noise budget at n = 2816, K_MAX = 65,536 with mint margin >= 3.08 (owner O3 2026-10-19);
  - q < 2^54 (LOG2Q 54 as n2816-kmax65536).
So q = 1 + 2,817,016 t with t = 1 mod 6, from the margin floor to 2^54. Shortlist: the largest admissible prime (the
rule that picked 2^54 - 327: the largest prime below 2^54 of the form), the smallest, and the largest whose q - 1 also
has 7 and 17 (n2304-kmax4096's preset B radices). Each runs through ligero_params.py's set model (THE preset, then its
preset search) and a search for the cheapest prover among the presets whose every built bound fits MAX_PROOF_PQZH.

  python3 -I pqz-core/pqzl/params/kmax65536-pool/qsearch.py > pqz-core/pqzl/params/kmax65536-pool/qsearch.txt
"""

import contextlib
import io
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
for p in ("pqzl/params/n-study", "pqzh/ligero", "params/sets"):
    sys.path.insert(0, os.path.join(CORE, p))
import gen_pool_hash as gph
import ligero_params as lp
from budget import budget, is_prime

N, KMAX, MARGIN = 2816, 65536, 3.08
RADIX = 2**3 * 19 * 43 * 431
Q_N2816 = 2**54 - 327
SMALL = [p for p in range(5, 432) if all(p % d for d in range(2, p)) and p not in (19, 43, 431)]
S_AUD = 4  # n2816-kmax65536's (pqzl/params/anon/hints-s.txt at 2^54 - 327); the hint study reruns at the new q
MAX_PROOF_PQZH, MAX_INPUT = 327_680, 524_288
BUILT = [r for r in lp.SET_RELS if not (r[0] == "txm" and r[1] == 8)]  # PQZH's built shapes (op 7 up to M = 4)


def factor(n):
    f, p = [], 2
    while p * p <= n:
        while n % p == 0:
            f.append(p)
            n //= p
        p += 1 if p == 2 else 2
    return f + ([n] if n > 1 else [])


def gen(q, primes):
    return next(g for g in range(2, q) if all(pow(g, (q - 1) // r, q) != 1 for r in primes))


def nonsquare(q):
    return next(g for g in range(2, q) if pow(g, (q - 1) // 2, q) == q - 1)


def extra(q):
    """the small primes (5 .. 431) of q - 1 beside 19, 43, 431, with multiplicity"""
    m, out = (q - 1) // RADIX, []
    for p in SMALL:
        while m % p == 0:
            out.append(p)
            m //= p
    return out


def consts(q, rad, n, k, t):
    b = budget(N, KMAX, q)
    return {
        "SET_NAME": "candidate",
        "N": N,
        "K": N // 64,
        "Q": q,
        "LOG2Q": (q - 1).bit_length(),
        "K_MAX": KMAX,
        "MBITS": b["m"],
        "CBITS": b["m"] - 3,
        "EBITS": b["e_bits"] + 1,
        "BETA_S": b["bs"],
        "BETA_E": b["be"],
        "BETA_2": 64,
        "DELTA": b["D"],
        "S_AUD": S_AUD,
        "GEN": gen(q, set(factor(q - 1))),
        "NR": nonsquare(q),
        "RADICES": rad,
        "PRESET_N": n,
        "PRESET_K": k,
        "PRESET_T": t,
        "MAX_PROOF_PQZH": MAX_PROOF_PQZH,
        "MAX_INPUT": MAX_INPUT,
    }


def model(c):
    """ligero_params.main_set on these constants (no set directory, no crate run, no vectors)"""
    lp.set_consts = lambda name: (c, "qsearch.py constants (n-study budget + candidate q)")
    lp.crate_sizes = lambda name: (None, {})
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        lp.main_set(f"candidate-{c['Q']}")
    return buf.getvalue()


def cheapest(q, rad, kmax=1100, nmax=2**18, top=6):
    """presets on the crate's domains (n, k | 4 * prod(radices), gen_set.py pqzh_preset), proven, n >= 4k, t = the
    minimum + 1 (the other sets' practice), every built bound <= MAX_PROOF_PQZH: the cheapest by the model's R_TX
    prover FFT products"""
    p = lp.Lay(consts(q, rad, 32756, 817, 122))
    dom = 4 * math.prod(rad)
    assert (q - 1) % dom == 0
    divs = sorted(d for d in range(1, nmax + 1) if dom % d == 0)
    fits = []
    for kk in (d for d in divs if 64 <= d <= kmax):
        for nn in (d for d in divs if d >= 4 * kk):
            tt = lp.t_of(lp.factor_proven(nn, kk)) + 1
            if kk - tt - 1 < 16:
                continue
            worst = max(lp.bound_set(p, r, nn, kk, tt) for r in BUILT)
            n2 = next((d for d in divs if d >= 2 * kk - 1), None)
            if worst > MAX_PROOF_PQZH or n2 is None:
                continue
            # the naive per-stage cost (fft_cost) ranks the pairs; the crate-shaped model runs on the 40 cheapest only
            proxy = lp.rows_set(p, ("tx",), kk - tt - 1) * (lp.fft_cost(kk) + lp.fft_cost(nn) + lp.fft_cost(n2))
            fits.append((proxy, nn, kk, tt, worst, n2))
    out = []
    for _, nn, kk, tt, worst, n2 in sorted(fits)[:40]:
        pr = lp.prover_fft_set(p, ("tx",), nn, kk, tt, n2, rad)
        qb = tt * -math.log2(lp.factor_proven(nn, kk)) + lp.POW
        out.append((pr, nn, kk, tt, worst, lp.bound_set(p, ("tx",), nn, kk, tt), qb, n2))
    out.sort()
    print("| radices | n | k | t | l | R_TX bound | largest built bound | query bits | N2 | R_TX prover products |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for pr, nn, kk, tt, worst, btx, qb, n2 in out[:top]:
        print(
            f"| {'/'.join(map(str, rad))} | {nn:,} = {'*'.join(map(str, factor(nn)))} | {kk} = "
            f"{'*'.join(map(str, factor(kk)))} | {tt} | {kk - tt - 1} | {btx:,} | {worst:,} | {qb:.2f} | {n2:,} | "
            f"{pr:.3g} |"
        )
    return out[:top]


def reference_provers():
    """R_TX prover FFT products of the built PQZH sets' presets, the same model (their constants from set.toml +
    budget, not rust/set.rs: ligero_params.read_rs refuses the pool's string arrays in rust/set.rs at origin/dev)"""
    sys.path.insert(0, os.path.join(CORE, "params", "sets"))
    rows = []
    for name in ("n2304-kmax4096", "n2560-kmax16384"):
        t = gph.set_toml(name)
        q, pre = t["q"], t["pqzh_preset"]
        b = budget(t["n"], t["k_max"], q)
        c = {
            "N": t["n"],
            "LOG2Q": (q - 1).bit_length(),
            "BETA_S": b["bs"],
            "BETA_E": b["be"],
            "BETA_2": 64,
            "MBITS": b["m"],
            "CBITS": b["m"] - 3,
            "EBITS": b["e_bits"] + 1,
            "S_AUD": t["s_aud"],
        }
        p = lp.Lay(c)
        dom = 4 * math.prod(pre["radices"])
        n2 = min(d for d in range(2 * pre["k"] - 1, dom + 1) if dom % d == 0)
        rows.append(
            (
                name,
                pre["n"],
                pre["k"],
                pre["t"],
                lp.prover_fft_set(p, ("tx",), pre["n"], pre["k"], pre["t"], n2, pre["radices"]),
                lp.bound_set(p, ("tx",), pre["n"], pre["k"], pre["t"]),
            )
        )
    return rows


def main():
    d_min = math.ceil(2**30 + MARGIN * (KMAX - 1) * 15_940)
    q_lo, q_hi = d_min << 22, 2**54
    print(f"# K_MAX 65,536 at n = {N}: admissible q in [{q_lo:,}, 2^54) (log2 {math.log2(q_lo):.5f} .. 54)\n")
    print(
        f"n2816-kmax65536 today: q = 2^54 - 327, q - 1 = {' * '.join(map(str, factor(Q_N2816 - 1)))}, "
        f"gcd(3, q - 1) = {math.gcd(3, Q_N2816 - 1)}, margin {budget(N, KMAX, Q_N2816)['margin']:.4f}\n"
    )
    t = -(-(q_lo - 1) // RADIX)
    t += (1 - t) % 6  # t = 1 mod 6: t odd (q = 9 mod 16) and t = 1 mod 3 (RADIX = 1 mod 3, so q - 1 = 1 mod 3)
    found = []
    while 1 + RADIX * t < q_hi:
        q = 1 + RADIX * t
        if is_prime(q):
            b = budget(N, KMAX, q)
            assert b["ok"] and b["margin"] >= MARGIN and q % 16 == 9 and q % 3 == 2
            found.append(q)
        t += 6
    print(f"admissible primes: {len(found):,} of {(q_hi - q_lo) // (6 * RADIX):,} values t = 1 mod 6\n")
    ex = {q: extra(q) for q in found}
    print("## Extra small primes of q - 1 (beside 2^3, 19, 43, 431): admissible q with each\n")
    print("| prime | admissible q with it |\n|---|---|")
    for p in SMALL[:8]:
        print(f"| {p} | {sum(1 for q in found if p in ex[q]):,} |")
    w717 = [q for q in found if 7 in ex[q] and 17 in ex[q]]
    print(f"| 7 and 17 (`n2304-kmax4096`'s preset B radices) | {len(w717):,} |\n")
    short = [("A: the largest", found[-1]), ("B: the smallest", found[0]), ("C: the largest with 7 and 17", w717[-1])]
    print("## Shortlist\n")
    print("| pick | q | 2^54 - q | q - 1 | GEN | NR | Delta | margin |\n|---|---|---|---|---|---|---|---|")
    for lab, q in short:
        f = factor(q - 1)
        b = budget(N, KMAX, q)
        print(
            f"| {lab} | {q:,} | {2**54 - q:,} | {' * '.join(map(str, f))} | {gen(q, set(f))} | {nonsquare(q)} | "
            f"{b['D']:,} | {b['margin']:.4f} |"
        )
    print("\n## R_TX prover FFT products of the built PQZH sets' presets (same model)\n")
    print("| set | n | k | t | R_TX bound | R_TX prover products |\n|---|---|---|---|---|---|")
    for name, n, k, tq, pr, btx in reference_provers():
        print(f"| {name} | {n:,} | {k} | {tq} | {btx:,} | {pr:.3g} |")
    for lab, q in short:
        ex_q = sorted(set(ex[q]))
        print(f"\n## {lab}: q = {q:,}\n\n### ligero_params.py --set model, THE preset (n 32,756, k 817, t 122)\n")
        print(model(consts(q, [2, 19, 43, 431], 32756, 817, 122)))
        print("### Cheapest prover among the presets whose every built bound fits MAX_PROOF_PQZH 327,680\n")
        cheapest(q, [2, 19, 43, 431])
        if ex_q:
            print()
            cheapest(q, sorted({2, 19, 43, 431} | set(ex_q)))
    q = short[0][1]
    rad, pn, pk = [2, 5, 19, 43, 431], 32_680, 860
    pt = lp.t_of(lp.factor_proven(pn, pk)) + 1
    print(f"\n## The proposed preset at A: radices {rad}, n {pn:,}, k {pk}, t {pt} (the minimum + 1)\n")
    print(model(consts(q, rad, pn, pk, pt)))
    global S_AUD
    S_AUD = 3
    p3 = lp.Lay(consts(q, rad, pn, pk, pt))
    S_AUD = 4
    print(
        f"If the hint study at A gave s_aud = 3 (G = 2 for an audited op 7 M = 4): R_TXM4 rows "
        f"{lp.rows_set(p3, ('txm', 4, 1), pk - pt - 1)}, bound {lp.bound_set(p3, ('txm', 4, 1), pn, pk, pt):,} B\n"
    )
    # the pool's largest bound (WITHDRAW-HIDDEN, p2) at n2560-kmax16384 is 277,792 B = 134 rows at l = 694
    # (smartcontracts/vectors/pqz-pool/n2560-kmax16384/max-proof-len.json); its cells (rows x l) scaled by N, or not
    p = lp.Lay(consts(q, rad, pn, pk, pt))
    ell = pk - pt - 1
    for lab, cells in (("cells as n2560", 134 * 694), ("cells x 2816 / 2560", 134 * 694 * N / 2560)):
        m = math.ceil(cells / ell)
        mid = sum(min(pt, -(-pn // (1 << lv))) for lv in range(1, (pn - 1).bit_length()))
        b = 32 + (2 * (2 * pk - 1) + (2 * pk - 1 - ell)) * 4 * p.eb + 8 + pt * (32 + (m + 12) * p.eb)
        b += (mid + 2 - pt) * lp.DIGEST
        print(f"pool WITHDRAW-HIDDEN p2 [estimate], {lab}: rows {m}, bound {b:,} B")
    print(f"\n## Pool hash at A, q = {q:,} (gen_pool_hash.py derive)\n")
    print(f"(R_F, R_P): base / reference / the hash note's margin {gph.rounds(q)}; p2 {gph.rounds_p2(q)}")
    with contextlib.redirect_stdout(io.StringIO()):
        hs = {v: gph.derive(q, v) for v in gph.VARIANTS}
    for v, h in hs.items():
        print(
            f"- {v}: label {h['LABEL']}, (R_F, R_P) = ({h['RF']}, {h['RP']}), S-boxes {16 * h['RF'] + h['RP']}, "
            f"matrix try {h['KME']}, mu try {h['KMU']}"
        )
    b = budget(N, KMAX, q)
    pts = N * (math.log2(2 * b["bs"] + 1) + math.log2(2 * b["be"] + 1))
    print(
        f"\nPool binding counting side (research 2026-11-28-pqz-anonymity.md section 9.1): ball {pts:,.0f} bits against "
        f"N log2 q = {N * (q - 1).bit_length():,}; Delta / 2 = {b['D'] / 2 / 1e6:,.1f} M against ||e2|| <= 64"
    )


if __name__ == "__main__":
    assert factor(Q_N2816 - 1) == [2, 2, 2, 3, 1789, 419563967521] and math.gcd(3, Q_N2816 - 1) == 3
    assert budget(N, KMAX, Q_N2816)["margin"] >= MARGIN and SMALL[:3] == [5, 7, 11]
    main()
