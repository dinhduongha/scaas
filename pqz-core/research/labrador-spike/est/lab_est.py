# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# LaBRADOR spike (research): the lattice-estimator on the instances LaBRADOR c1ae0e6 accepts. LaBRADOR picks each
# commitment rank kappa as the least with log2(beta) < 2 sqrt(LOGQ log2(delta) N kappa), delta = 1.00444 (data.h,
# proofsystem.c sis_secure): so the worst instance it accepts at rank kappa has beta just below that threshold. We
# estimate that worst instance per kappa (MSIS, l2, m = 16 n columns), and the MLWE of the LNP zero-knowledge round
# (7 polys of degree 256, ternary secret and error, the dimension printed for the withdraw statement).
# Run: sh run_est.sh  (docker sage 10.7 image of pqzl/params/run.sh, vendored lattice-estimator 53da598)
import os
from math import log2, sqrt

import estimator as le
from estimator.lwe_parameters import LWEParameters
from estimator import nd as ND
from estimator.sis_parameters import SISParameters

assert os.environ.get("LE_COMMIT", "").startswith("53da598")
N = 256
import sys

SETQ = 61275424977257  # n2304-kmax4096 (arm B: LaBRADOR at the set's q, log2 q = 45.80; LOGQ 46 in the rule)
ARGS = [a for a in sys.argv[1:] if a != "mlwe"]
ROWS = ((46, 2**46 - SETQ),) if "setq" in ARGS else ((38, 107), (32, 99))
for logq, qoff in ROWS if "mlwe" not in sys.argv else ():
    q = 2**logq - qoff
    for kappa in (1, 2, 3, 4, 5):
        lb = min(logq, 2 * sqrt(logq * log2(1.00444) * N * kappa))
        if lb >= logq - 1:
            print(f"q 2^{logq}-{qoff} | kappa {kappa} | log2 beta {lb:.2f} | beta >= q/2: not a SIS bound", flush=True)
            continue
        n = kappa * N
        p = SISParameters(n=n, q=q, length_bound=2**lb, m=16 * n, norm=2)
        r = le.SIS.lattice(p, red_cost_model=le.RC.ADPS16)
        r2 = le.SIS.lattice(p, red_cost_model=le.RC.MATZOV)
        print(
            f"q 2^{logq}-{qoff} | kappa {kappa} | log2 beta {lb:.2f} | beta(BKZ) {int(r['beta'])} | "
            f"core-SVP (ADPS16) 2^{float(log2(r['rop'])):.1f} | MATZOV 2^{float(log2(r2['rop'])):.1f}",
            flush=True,
        )
for dim, q in ((7, 2**38 - 107), (7, SETQ)) if "mlwe" in sys.argv else ():
    p = LWEParameters(n=dim * N, q=q, Xs=ND.Uniform(-1, 1), Xe=ND.Uniform(-1, 1), m=dim * N)
    r = le.LWE.primal_usvp(p, red_cost_model=le.RC.ADPS16)
    r2 = le.LWE.primal_usvp(p, red_cost_model=le.RC.MATZOV)
    print(
        f"LNP MLWE {dim} x {N}, q {q}, ternary | usvp beta {int(r['beta'])} | core-SVP 2^{float(log2(r['rop'])):.1f} | "
        f"MATZOV 2^{float(log2(r2['rop'])):.1f}",
        flush=True,
    )
