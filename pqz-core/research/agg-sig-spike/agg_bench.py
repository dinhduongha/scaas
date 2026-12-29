#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Aggregate-signature spike (research only, UNAUDITED): one LaBRADOR aggregate of N Falcon signatures, upstream
LaZer 3330e48 Python API (build with build.sh). Prints LaBRADOR's own output, then one line `RESULT {json}`.

Modes:
  demo  LaZer's python/agg_sig/agg_sig.py statement, N parameterised: one key, one fixed target t drawn from a seed
        (no message, no salt, no HashToPoint), the norms of s1 and s2 bounded separately (beta^2/2 each).
  real  N signers with N distinct keys, N random 32-byte messages and N random 40-byte salts;
        c_i = HashToPoint(salt_i || msg_i) (round-3 Falcon, SHAKE256, t < 61445 rejection) computed outside the proof;
        Falcon's own signing (sign_dyn) on c_i; each signature checked against Falcon's verification equation here
        (numpy, independent of LaZer); the statement is Falcon's acceptance test exactly:
        exists (s2_i, s1_i), v_i:  h_i*s2_i + s1_i + q*v_i = c_i over Z_q' (q' ~ 2^38, no wrap-around, asserted),
        ||(s1_i, s2_i)||^2 <= floor(beta^2) (exact), v_i short (approximate norm, only needs no wrap-around).
        The verifier rebuilds the statement and the parameters itself from (h_i, c_i): nothing comes from the prover
        but the proof.
"""

import argparse
import hashlib
import json
import math
import os
import resource
import sys
import time

import numpy as np

X = os.path.dirname(os.path.abspath(__file__))
PY = os.path.join(X, "lazer", "python")
os.chdir(os.path.join(PY, "agg_sig"))  # the cffi module's library path is relative ('..'), as the demos run it
sys.path.insert(0, PY)
from lazer import *  # noqa: E402,F401,F403
from lazer import _invmod  # noqa: E402
from labrados import *  # noqa: E402,F401,F403

Q = 12289
BETA2 = {512: 34034726, 1024: 70265242}  # floor(beta^2), Falcon round-3 / FndsaVerifier
LIFT_GUARANTEE = 2**44  # the approximate norm of v_i the proof guarantees (LaZer's agg_sig.py value)


def hash_to_point(data: bytes, n: int) -> list:
    """Round-3 Falcon HashToPoint (non-constant-time variant): SHAKE256(data), 16-bit big-endian words, keep t < 61445."""
    out, length = [], 4 * n
    while True:
        buf = hashlib.shake_256(data).digest(length)
        out = []
        for i in range(0, length, 2):
            t = (buf[i] << 8) | buf[i + 1]
            if t < 61445:
                out.append(t % Q)
                if len(out) == n:
                    return out
        length *= 2


def negacyclic_mul_mod_q(a, b):
    n = len(a)
    full = np.convolve(np.asarray(a, dtype=np.int64), np.asarray(b, dtype=np.int64))
    r = full[:n].copy()
    r[: n - 1] -= full[n:]
    return np.mod(r, Q)


def centered(x):
    x = np.mod(np.asarray(x, dtype=np.int64), Q)
    return np.where(x > Q // 2, x - Q, x)


def falcon_verify_eq(h, c, s1, s2, n):
    """Falcon's acceptance test on decoded values: s1 == c - s2*h (mod q) and ||(s1,s2)||^2 <= floor(beta^2)."""
    lhs = centered(np.asarray(c) - negacyclic_mul_mod_q(s2, h))
    ok_eq = bool(np.array_equal(lhs, centered(s1)))
    nsq = int(np.sum(centered(s1) ** 2) + np.sum(centered(s2) ** 2))
    return ok_eq and nsq <= BETA2[n], nsq


def coeffs(p):
    return [int(x) for x in p.to_list()]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["demo", "real"], required=True)
    ap.add_argument("--n", type=int, required=True, help="number of signatures")
    ap.add_argument("--falcon", type=int, choices=[512, 1024], default=512)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    deg, N = a.falcon, a.n
    if a.mode == "demo":
        assert deg == 512, "demo mode is LaZer's Falcon-512 statement"
    rng = np.random.default_rng(a.seed)
    big = polyring_t(deg, LAB_RING_38.mod)
    primesize = str(math.ceil(math.log2(big.mod)))
    ID = int_to_poly(1, big)
    inv_q = _invmod(Q, big.mod)
    keygen = falcon_keygen if deg == 512 else falcon1024_keygen
    presample = falcon_preimage_sample if deg == 512 else falcon1024_preimage_sample
    fring = polyring_t(deg, Q)
    res = {"mode": a.mode, "falcon": deg, "n": N, "seed": a.seed}
    t0 = time.perf_counter()

    if a.mode == "demo":
        norms = [17017363, 17017363, round(1248245003 * 0.75)]
        approx = [(3 * i + 2, LIFT_GUARANTEE) for i in range(N)]
        PS = proof_statement([deg] * (3 * N), [1] * (3 * N), norms * N, N, primesize, approx_norm_list=approx)
        assert (
            Q // 2 * math.sqrt(deg) * math.sqrt(norms[1]) + math.sqrt(norms[0]) + Q * math.sqrt(LIFT_GUARANTEE) + Q // 2
            < big.mod
        )
        sk, _, pk = keygen()
        l_pk = pk.lift(big)
        tpp = hashlib.shake_128(bytes.fromhex("00")).digest(32)
        f_t = poly_t.urandom_static(fring, Q, tpp, 0)
        l_t = f_t.lift(big)
        j = rej = 0
        while j < N:
            s1, s2 = presample(sk, f_t)
            l_s1, l_s2 = s1.lift(big), s2.lift(big)
            v = (l_t - l_s1 - l_pk * l_s2) * inv_q
            v.redc()
            if l_s1.l2sq() < norms[0] and l_s2.l2sq() < norms[1] and v.l2sq() < norms[2]:
                PS.fresh_statement([l_pk, ID, ID * Q], [l_s2, l_s1, v], l_t)
                j += 1
            else:
                rej += 1
        res["resampled"] = rej
        t1 = time.perf_counter()
        res["t_keys_sign_statement_s"] = t1 - t0
        PS.smpl_verify()
        tp = time.perf_counter()
        err, params, proof = PS.pack_prove()
        res["t_prove_s"] = time.perf_counter() - tp
        assert err == 0
        tv = time.perf_counter()
        ok = pack_verify([params, proof], PS.output_statement(), primesize)
        res["t_verify_s"] = time.perf_counter() - tv
        res["verify_ok"] = bool(ok)
        res["verifier_rebuilt_statement"] = False
    else:
        vnorm = math.ceil(1.5 * deg * BETA2[deg] / 12)  # honest bound on ||v_i||^2 (v ~ h*s2/q)
        assert (
            Q // 2 * math.sqrt(deg) * math.sqrt(BETA2[deg])
            + math.sqrt(BETA2[deg])
            + Q * math.sqrt(LIFT_GUARANTEE)
            + Q // 2
            < big.mod
        ), "Falcon equation could wrap around q'"

        def new_ps():
            return proof_statement(
                [deg, deg] * N,
                [2, 1] * N,
                [BETA2[deg], vnorm] * N,
                N,
                primesize,
                approx_norm_list=[(2 * i + 1, LIFT_GUARANTEE) for i in range(N)],
            )

        signers = []  # (h, salt, msg, c) as the verifier sees them
        PS = new_ps()
        t_keys = t_sign = t_check = 0.0
        half_fail = nsq_max = 0
        for i in range(N):
            tk = time.perf_counter()
            sk, pkenc, pk = keygen()
            t_keys += time.perf_counter() - tk
            msg = rng.bytes(32)
            salt = rng.bytes(40)
            c = hash_to_point(salt + msg, deg)
            ts = time.perf_counter()
            s1, s2 = presample(sk, poly_t(fring, c))
            t_sign += time.perf_counter() - ts
            h, cs1, cs2 = coeffs(pk), coeffs(s1), coeffs(s2)
            tc = time.perf_counter()
            ok, nsq = falcon_verify_eq(h, c, cs1, cs2, deg)
            t_check += time.perf_counter() - tc
            assert ok, f"signature {i} fails Falcon's verification equation"
            nsq_max = max(nsq_max, nsq)
            if int(np.sum(centered(cs1) ** 2)) >= BETA2[deg] // 2 or int(np.sum(centered(cs2) ** 2)) >= BETA2[deg] // 2:
                half_fail += 1  # would not fit LaZer's demo statement (each half <= beta^2/2)
            l_pk, l_s1, l_s2 = pk.lift(big), s1.lift(big), s2.lift(big)
            l_c = poly_t(fring, c).lift(big)
            v = (l_c - l_s1 - l_pk * l_s2) * inv_q
            v.redc()
            assert v.l2sq() < vnorm
            PS.fresh_statement([polyvec_t(big, 2, [l_pk, ID]), ID * Q], [polyvec_t(big, 2, [l_s2, l_s1]), v], l_c)
            signers.append((h, salt, msg))
        res.update(
            t_keygen_s=t_keys,
            t_sign_s=t_sign,
            t_falcon_check_s=t_check,
            half_bound_fail=half_fail,
            max_normsq=nsq_max,
            beta2=BETA2[deg],
        )
        PS.smpl_verify()
        tp = time.perf_counter()
        err, _, proof = PS.pack_prove()
        res["t_prove_s"] = time.perf_counter() - tp
        assert err == 0
        # The verifier: HashToPoint per signature, its own statement and parameters, then the proof.
        tv = time.perf_counter()
        VS = new_ps()
        for i, (h, salt, msg) in enumerate(signers):
            c = hash_to_point(salt + msg, deg)
            VS.cur_witness_num += 2  # witness slots exist only on the prover's side
            VS.append_statement(
                [polyvec_t(big, 2, [poly_t(fring, h).lift(big), ID]), ID * Q],
                [2 * i, 2 * i + 1],
                poly_t(fring, c).lift(big),
            )
        res["t_verify_statement_s"] = time.perf_counter() - tv
        tg = time.perf_counter()
        vparams = ffi.new("labrador" + primesize + "_dch_pack_params")
        assert VS.gen_params(vparams, VS.statement, 0, 0) == 0
        res["t_verify_params_s"] = time.perf_counter() - tg
        tl = time.perf_counter()
        ok = pack_verify([vparams, proof], VS.output_statement(), primesize)
        res["t_verify_labrador_s"] = time.perf_counter() - tl
        res["t_verify_s"] = time.perf_counter() - tv
        res["verify_ok"] = bool(ok)
        res["verifier_rebuilt_statement"] = True
        VS.free_params(vparams)
        # Negative control: one message changed, the verifier's statement no longer matches the proof.
        h0, salt0, msg0 = signers[0]
        BS = new_ps()
        for i, (h, salt, msg) in enumerate(signers):
            m = bytes([msg[0] ^ 1]) + msg[1:] if i == 0 else msg
            BS.cur_witness_num += 2
            BS.append_statement(
                [polyvec_t(big, 2, [poly_t(fring, h).lift(big), ID]), ID * Q],
                [2 * i, 2 * i + 1],
                poly_t(fring, hash_to_point(salt + m, deg)).lift(big),
            )
        bparams = ffi.new("labrador" + primesize + "_dch_pack_params")
        assert BS.gen_params(bparams, BS.statement, 0, 0) == 0
        res["tampered_msg_rejected"] = not pack_verify([bparams, proof], BS.output_statement(), primesize)
        BS.free_params(bparams)
    res["max_rss_mib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    sys.stdout.flush()
    print("RESULT " + json.dumps(res), flush=True)


if __name__ == "__main__":
    main()
