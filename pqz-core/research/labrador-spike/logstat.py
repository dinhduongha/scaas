# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Shape of a recorded statement (record.py's log): witness vectors, polys, coefficients, constraints.
# Usage: python3 logstat.py out/<name>.log...
import struct
import sys


def stat(path):
    b = open(path, "rb").read()
    o = 0

    def u():
        nonlocal o
        (x,) = struct.unpack_from("<Q", b, o)
        o += 8
        return x

    vec = polys = coef = lin = quad = 0
    while o < len(b):
        c = chr(b[o])
        o += 1
        if c == "E":
            break
        if c == "L":
            u()
        elif c == "I":
            r = u()
            o += 8 * r
        elif c == "W":
            u()
            n, deg = u(), u()
            vec, polys, coef = vec + 1, polys + n * deg, coef + n * deg * 256
            o += 8 * n * deg * 256
        elif c == "S":
            r = u()
            o += 8 * (4 * r + 3)
        elif c == "C":
            nvec, deg = u(), u()
            u()
            idx = [u() for _ in range(nvec)]
            n = [u() for _ in range(nvec)]
            o += 8 * (sum(n) * deg * 256 + deg * 256)
            lin += 1
            del idx
        elif c == "Q":
            nlin, nprod, deg = u(), u(), u()
            o += 8 * (nlin + 2 * nprod)
            ls = [u() for _ in range(nlin)]
            o += 8 * (nprod + sum(ls) * deg * 256 + deg * 256)
            quad += 1
        elif c == "D":
            o += 16
        elif c == "P":
            u()
        else:
            raise SystemExit(f"{path}: unknown record {c!r} at {o - 1}")
    return dict(vectors=vec, polys256=polys, coefficients=coef, linear=lin, quadratic=quad)


for p in sys.argv[1:]:
    print(p.split("/")[-1], stat(p))
