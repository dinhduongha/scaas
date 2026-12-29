# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Statement recorder (research only, UNAUDITED): wraps the C entry points that LaZer's labrados.proof_statement calls
# (py_init_witness, py_set_witness_vector, py_init_statement, py_append_constraint, py_append_quadratic,
# py_append_deg0_constraint, py_gen_params) so that every call, with its arrays, is written to a log. replay.c reads the
# log and makes the same calls natively or in wasm32, with no Python: the same witness, statement and zk flag, so the
# prover and the verifier there run on exactly the statement the Python frontend built.
# Use: import record; record.start(path) before building the statement; record.stop() after pack_prove().
# Log: little-endian; per call one tag byte, then u64 scalars and i64 arrays (lengths implied by the scalars).
import os
import struct
import sys

# LaZer's Python module loads libhash.so / libhexl_wrapper.so from lazer/: the loader reads LD_LIBRARY_PATH at start
_L = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lazer")
if _L not in os.environ.get("LD_LIBRARY_PATH", "").split(":"):
    os.environ["LD_LIBRARY_PATH"] = _L + ":" + os.environ.get("LD_LIBRARY_PATH", "")
    os.execv(sys.executable, [sys.executable] + sys.argv)


import labrados
from lazer import ffi

N = 256  # LaBRADOR's base degree (labrados.LAB_DEGREE)
_f = None


def _u(*xs):
    _f.write(struct.pack("<%dQ" % len(xs), *xs))


def _a(p, n):  # n int64 from a cdata pointer
    _f.write(ffi.buffer(ffi.cast("int64_t *", p), 8 * n))


def _arr(p, n):
    return [p[i] for i in range(n)]


def _wrap(ps):
    iw, sw, ist, ac, aq, ad, gp = (
        ps.init_witness,
        ps.set_witness_vector,
        ps.init_statement,
        ps.append_constraint,
        ps.append_quadratic,
        ps.append_deg0_constraint,
        ps.gen_params,
    )

    def init_witness(wt, r, n):
        if _f:
            _f.write(b"I")
            _u(r, *_arr(n, r))
        return iw(wt, r, n)

    def set_witness_vector(wt, idx, n, deg, s):
        if _f:
            _f.write(b"W")
            _u(idx, n, deg)
            _a(s, n * deg * N)
        return sw(wt, idx, n, deg, s)

    def init_statement(st, r, n, normsq, req, normty, nrq, nzq, nint):
        if _f:
            _f.write(b"S")
            _u(r, *_arr(n, r))
            _u(*_arr(normsq, r))
            _u(*_arr(req, r))
            _u(*_arr(normty, r))
            _u(nrq, nzq, nint)
        return ist(st, r, n, normsq, req, normty, nrq, nzq, nint)

    def append_constraint(st, nvec, idx, n, deg, phi, b, full):
        if _f:
            ns = _arr(n, nvec)
            _f.write(b"C")
            _u(nvec, deg, full)
            _u(*_arr(idx, nvec))
            _u(*ns)
            _a(phi, sum(ns) * deg * N)
            _a(b, deg * N)
        return ac(st, nvec, idx, n, deg, phi, b, full)

    def append_quadratic(st, nlin, nprod, il, i1, i2, lp, deg, a, phi, b):
        if _f:
            ls = _arr(lp, nlin)
            _f.write(b"Q")
            _u(nlin, nprod, deg)
            _u(*_arr(il, nlin))
            _u(*_arr(i1, nprod))
            _u(*_arr(i2, nprod))
            _u(*ls)
            _a(a, nprod)
            _a(phi, sum(ls) * deg * N)
            _a(b, deg * N)
        return aq(st, nlin, nprod, il, i1, i2, lp, deg, a, phi, b)

    def append_deg0(st, idx, deg):
        if _f:
            _f.write(b"D")
            _u(idx, deg)
        return ad(st, idx, deg)

    def gen_params(pp, st, zk, debug):
        if _f:
            _f.write(b"P")
            _u(zk)
        return gp(pp, st, zk, debug)

    ps.init_witness, ps.set_witness_vector, ps.init_statement = init_witness, set_witness_vector, init_statement
    ps.append_constraint, ps.append_quadratic, ps.append_deg0_constraint = (
        append_constraint,
        append_quadratic,
        append_deg0,
    )
    ps.gen_params = gen_params


_orig = labrados.proof_statement.func_choose_define


def _choose(self, primesize):
    _orig(self, primesize)
    _wrap(self)
    if _f:
        _f.write(b"L")
        _u(int(primesize))


labrados.proof_statement.func_choose_define = _choose


def start(path):
    global _f
    _f = open(path, "wb")


def stop():
    global _f
    if _f:
        _f.write(b"E")
        _f.close()
    _f = None
