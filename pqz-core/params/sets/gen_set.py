#!/usr/bin/env python3
"""PQZ parameter sets (owner 2026-10-21: one directory per set, chosen at compile time, one set per library build; one
input file per set, one generic generator). From sets/<set>/set.toml (n, k_max, q, pqz_delta, kmlwe_min, description,
approval, max_input, roll_max, [pqzh_preset], the proofSystemId labels pqzl_id / pqzh_id: the only place these values are written) this writes every derived file of the set:

  <rel>_params.sage   the LaZer codegen specs of the 42 PQZL relations (reg, tx, tx0, the split transfer txs / txs0 of
                      PQZL_SPLIT_ID, burn, ds, dr, R_TXM M = 2 / 4 / 8 with and without the auditor, G = ceil(M / 4)
                      randomness groups, the bench-only M = 16, the eight forms tax<S><F><A> of R_TX_TAX, TAX_FORMS, and
                      the 18 forms with the second auditor, aud2_forms)
  pqz_set.h           every parameter-dependent constant of the C core outside LaZer's codegen headers
  rust/set.rs         the same for the Rust crates (pqzl, pqz-stmt, pqzh-ligero; `#[path]` per cargo feature set-<set>);
                      a set with pqz-stmt (not core_only) also MAX_PROOF_PQZH, MAX_INPUT (plan 5h Task 8c part 2),
                      PQZH (set.toml pqzh) and PQZH_ID (the zero word without PQZH: plan 5h Task 8d part 1b); every set PQZL_ID (plan 5h Task 8d: keccak256 of set.toml's labels, one id per
                      set and proof system, checked distinct across the sets and from the retired ids)
  set.json            every derived constant the Python tools need (pqz_kat.py, e_s0_set.py)
  PqzSet.sol          the Solidity constants of the set (make.sh <set> sol compiles it; PQZ_SOL_INSTALL=1 copies it to
                      smartcontracts/evm/src/pqz/, where the contracts read it: plan 5h Task 8d part 2): HAS_PQZH and
                      PQZH_ID (0 without PQZH), ROLL_MAX (set.toml roll_max: plan 5h Task 8d part 2b), the P46 packed `acc` slot count, and from the set's vectors (zero words
                      until the set has them) the precompile's self-test hash and PqzKeyVerifier's R_REG probe hashes
  pqzh_set.rs         a set with `pqzh = true`: PQZH's (Ligero, pqz-core/pqzh/ligero) constants from set.toml's
                      [pqzh_preset] (radices, n, k, t) and q (the factors of q - 1, the generator, the non-square)

and keeps the per-set feature lists of the Rust crates in step (the `gen_set.py sets` blocks of their Cargo.toml and
the generated `stmt/src/sets.rs`, `pqzl/rust/src/params/mod.rs` comes from to_rust.py). The norm bounds, digit / carry
/ noise widths and Delta come from pqz-core/pqzl/params/n-study/budget.py (`budget`); the ring constants (NTT roots,
Barrett) are computed here. Stdlib only (Python >= 3.11: tomllib), deterministic:

  python3 -I pqz-core/params/sets/gen_set.py <set> | --all            write
  python3 -I pqz-core/params/sets/gen_set.py <set> | --all --check    exit 1 if a committed file differs, a set
                                                                       directory holds a file no step writes or lacks a
                                                                       codegen header, or the contracts' PqzSet.sol is
                                                                       not n2304-kmax4096's (the committed set, CONTRACTS)

Adding a set: write sets/<set>/set.toml, then pqz-core/params/sets/make.sh <set> all (README.md beside this file).
"""

import functools
import hashlib
import itertools
import json
import math
import os
import re
import sys
import textwrap
import tomllib
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.normpath(os.path.join(HERE, "..", ".."))
REPO = os.path.normpath(os.path.join(CORE, ".."))
sys.path.insert(0, os.path.join(CORE, "pqzl", "params", "n-study"))
sys.path.insert(0, HERE)  # gen_pool_hash.py (the pool hash outputs, PQP-0051)
from budget import budget  # noqa: E402

N2048 = "n2048-kmax1024"  # pqz-stmt's set without a feature, vectors in smartcontracts/vectors/pqz/ itself (pqz-ffi's default is n2304-kmax4096)
CONTRACTS = (
    "n2304-kmax4096"  # the committed smartcontracts/evm/src/pqz/PqzSet.sol (plan 5h Task 8d part 2; one set per build)
)
SOL_EVM = os.path.join(REPO, "smartcontracts", "evm", "src", "pqz", "PqzSet.sol")
U64 = ("Q", "ZETA", "IROOT", "ZETA3", "INV2", "INVZ", "INVI", "INVZ3", "R64", "MUX")


# ---------------------------------------------------------------- proofSystemIds (plan 5h Task 8d: the one bump)
@functools.cache
def keccak256(data):
    """Keccak-256 (rate 136, pad 0x01; not hashlib's SHA3-256): selfcheck() pins it to the retired ids"""
    rc = [
        1,
        0x8082,
        0x800000000000808A,
        0x8000000080008000,
        0x808B,
        0x80000001,
        0x8000000080008081,
        0x8000000000008009,
        0x8A,
        0x88,
        0x80008009,
        0x8000000A,
        0x8000808B,
        0x800000000000008B,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x800A,
        0x800000008000000A,
        0x8000000080008081,
        0x8000000000008080,
        0x80000001,
        0x8000000080008008,
    ]
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    m64 = 2**64 - 1
    msg = bytearray(data) + b"\x01"
    msg += bytes(-len(msg) % 136)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i : off + 8 * i + 8], "little")
        for r in rc:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[x - 1] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & m64) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    n = rot[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << n) | (a[x][y] >> (64 - n))) & m64 if n else a[x][y]
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= r
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# the retired ids (decisions CTR-PQZ-0009): never a set's id; pqz-stmt's tests refuse them
RETIRED = {
    "scaas/pqz/lnp22/mlwe-d64k32-q42l4/v1": None,
    "scaas/pqz/lnp22/mlwe-d64k32-q42l4/v2": "2e07e6ed1fd303a08c89b3eab6e8423fdfb8f31202958dd682a0619313798c2f",
    "scaas/pqz/lnp22/mlwe-d64k32-q42l4/v3": "8079d65b5e5c15e330f7e65c875776dfc1b0f6c93ced90c045e83865d116baef",
    "scaas/pqz/pqzh/ligero-fq-r431-keccak256-zk-proven/v1": "0a47a7689250ba178a52ad5972cdd9153358c022cb694c08d2389e82de2fead4",
    "scaas/pqz/pqzh/stark-d1-goldilocks5-fri-keccak256-zk/v1": "aa1f92ddc5763201c2582c8387bd6513842e52779310d6bcf39a7fec99284304",
}
# the per-set ids of plan 5h Task 8d (PQZL v4, PQZH v2), retired by the R0 review fix (2026-10-25: R0-1 / R0-C2 / R0-C3)
RETIRED |= {
    lab: keccak256(lab.encode()).hex()
    for lab in (
        "scaas/pqz/lnp22/mlwe-d64k32-q42l4/v4",
        "scaas/pqz/lnp22/mlwe-d64k36-q46l4/v4",
        "scaas/pqz/lnp22/mlwe-d64k40-q50l4/v4",
        "scaas/pqz/lnp22/mlwe-d64k44-q54l4/v4",
        "scaas/pqz/pqzh/ligero-fq42-n32756k817t121-keccak256-zk-proven/v2",
        "scaas/pqz/pqzh/ligero-fq46-n45752k952t120-keccak256-zk-proven/v2",
        "scaas/pqz/pqzh/ligero-fq50-n32756k817t122-keccak256-zk-proven/v2",
    )
}
# the R0-fix ids (PQZL v5, PQZH v3), retired by the three-key round (2026-11-13, K3-0004b: T-35 / T-36; by chain reset only)
RETIRED |= {
    lab: keccak256(lab.encode()).hex()
    for lab in (
        "scaas/pqz/lnp22/mlwe-d64k32-q42l4/v5",
        "scaas/pqz/lnp22/mlwe-d64k36-q46l4/v5",
        "scaas/pqz/lnp22/mlwe-d64k40-q50l4/v5",
        "scaas/pqz/lnp22/mlwe-d64k44-q54l4/v5",
        "scaas/pqz/pqzh/ligero-fq42-n32756k817t121-keccak256-zk-proven/v3",
        "scaas/pqz/pqzh/ligero-fq46-n45752k952t120-keccak256-zk-proven/v3",
        "scaas/pqz/pqzh/ligero-fq50-n32756k817t122-keccak256-zk-proven/v3",
    )
}
# the three-key ids (PQZL v6, PQZL_SPLIT_ID split-v1), retired with the 16 headers regenerated after the early audit's
# Codex PQL-1 / PQL-2 (owner 2026-12-02: comment lines only, an id-digest change; by chain reset only); PQZH v4 stays
RETIRED |= {
    lab: keccak256(lab.encode()).hex()
    for k in ("d64k32-q42l4", "d64k36-q46l4", "d64k40-q50l4", "d64k44-q54l4")
    for lab in (f"scaas/pqz/lnp22/mlwe-{k}/v6", f"scaas/pqz/lnp22/mlwe-{k}/split-v1")
}


def ids(name):
    """{"pqzl": (label, id), "pqzl_split": .., "pqzl_tax": .., "pqzl_tax_split": .., "pqzh": ..} of the set (no pqzh for a
    set without pqzh = true): keccak256 of set.toml's pqzl_id / pqzl_split_id / pqzl_tax_id / pqzl_tax_split_id / pqzh_id
    labels. pqzl_split is PQZL_SPLIT_ID, the id of
    opening tokens (three-key spec K3-0004: R_TXS, burn / refresh, R_DS; OFFCHAIN only, never the precompile's); pqzl_tax and
    pqzl_tax_split serve R_TX_TAX's forms with S = 0 and S = 1 and nothing else (PTX-0021); pqzl_aud2 and pqzl_aud2_split the
    payments with the second auditor on a token without and with the opening (SAU-0025). A label
    names the parameters it fixes (PQZL d64k<k>-q<log2q>, PQZH fq<log2q>-n<n>k<k>t<t> of [pqzh_preset]), so a label that
    no longer matches its set fails here"""
    t = load(name)
    k, L = t["n"] // 64, (t["q"] - 1).bit_length()
    out = {
        s: t[f"{s}_id"] for s in ("pqzl", "pqzl_split", "pqzl_tax", "pqzl_tax_split", "pqzl_aud2", "pqzl_aud2_split")
    }
    for s in out:
        assert f"/mlwe-d64k{k}-q{L}l4/" in out[s], f"{name}: {s}_id {out[s]} does not name d64k{k}-q{L}"
    assert out["pqzl_split"].rsplit("/", 1)[1].startswith("split-"), (
        f"{name}: pqzl_split_id {out['pqzl_split']} is no split-v<n>"
    )
    for s, pre in (
        ("pqzl_tax", "tax-v"),
        ("pqzl_tax_split", "tax-split-v"),
        ("pqzl_aud2", "aud2-v"),
        ("pqzl_aud2_split", "aud2-split-v"),
    ):
        assert re.fullmatch(rf"{pre}\d+", out[s].rsplit("/", 1)[1]), f"{name}: {s}_id {out[s]} is no {pre}<n>"
    if t.get("pqzh"):
        out["pqzh"] = t["pqzh_id"]
        p = t["pqzh_preset"]
        want = f"/ligero-fq{L}-n{p['n']}k{p['k']}t{p['t']}-"
        assert want in out["pqzh"], f"{name}: pqzh_id {out['pqzh']} does not name {want}"
    return {s: (lab, keccak256(lab.encode())) for s, lab in out.items()}


def check_ids():
    """every id of every set distinct, none retired (a proof of one set never verifies under another set's id)"""
    seen = {}
    for s in sets():
        for sys_, (lab, h) in list(stmt_ids(s).items()) + [(f"pool {m}", x) for m, x in pool_ids(s).items()]:
            assert lab not in RETIRED and h.hex() not in RETIRED.values(), f"{s}: {sys_} id {lab} is retired"
            assert h not in seen, f"{s}: {sys_} id {lab} = {seen[h]}'s"
            seen[h] = f"{s} {sys_}"


# ---------------------------------------------------------------- the taxed payment R_TX_TAX (PTX-0020, PTX-0021)
TAX_OP = "SCAAS-PQZ-OP-TRANSFER-TAX-V1"  # word 0 of the statement is its keccak256
# the forms (S, F, A): S the sender's own randomness group (an opening token), F the fee leg, A the auditor
TAX_FORMS = tuple(itertools.product((0, 1), repeat=3))


def tax_rel(form):
    return "tax%d%d%d" % form


def tax_code(form):
    """the form's ABDLOP code: op 16 and the form's bits, 0x10 | S << 2 | F << 1 | A; distinct from every built code (1..5,
    0x41, 0x81, 0xc1, 0x70 | aud << 3 | log2 M)"""
    S, F, A = form
    return 0x10 | S << 2 | F << 1 | A


# the bound rows' binary witness (PTX-0023): rows L, U (and F) 22 digits of 4 bits and 21 carries of 22 bits, row M 16
# digits and 15 carries of 1 bit; by F
TAX_BITS = tuple((2 + F) * (22 * 4 + 21 * 22) + 16 * 4 + 15 for F in (0, 1))


def tax_len(form, pk):
    """the statement length of a form (spec 4.3): header 640, rule block 384, the body; pk = the set's key size"""
    S, F, A = form
    return 1024 + pk * (5 + 2 * F + A + S) + 128 * (4 + F + A * (2 + F))


# ---------------------------------------------------------------- the anonymity pool (PQP-0051; pqz-pool L0 Task 4)
# The pool's Fiat-Shamir seed label (core PQP-0052), covered by the pool id's digest row (Codex C-3)
# PQP-0051 (L0 review X-2): the digest row's depth, layout tag and transcript label are read from the code that uses them,
# so an edit there moves the row (gen_set.py --check refuses a stale one); each pattern must match exactly once
POOL_CODE = {
    "depth": (os.path.join(CORE, "pqzh", "ligero", "src", "pool", "hash.rs"), r"pub const DEPTH: usize = (\d+);"),
    "layoutTag": (os.path.join(CORE, "pqzh", "ligero", "src", "pool", "rel.rs"), r"B::new\(ell, Layout::(\w+)\)"),
    "transcript": (os.path.join(CORE, "pqzh", "ligero", "src", "transcript.rs"), r'Seed::Pool => b"([^"]+)"'),
}


def pool_code(key):
    path, rx = POOL_CODE[key]
    with open(path) as f:
        hits = re.findall(rx, f.read())
    if len(hits) != 1:
        raise RuntimeError(f"{os.path.relpath(path, REPO)}: the pool {key} found {len(hits)} times, not once")
    return int(hits[0]) if key == "depth" else hits[0]


POOL_MATRICES = ("mds", "p2")
# PQP-0041: (<NAME>, op, the letters that vary); a letter an op does not vary on is 0
POOL_OPS = (
    ("NOTE-IN", 8, "C"),
    ("WITHDRAW", 9, "ACL"),
    ("WITHDRAW-COMMIT", 9, "ACL"),
    ("WITHDRAW-HIDDEN", 10, "CU"),
    ("NOTE-OUT", 11, "U"),
    ("RAGEQUIT-PUB", 12, "C"),
    ("RAGEQUIT-HID", 12, "CU"),
    ("LINK", 14, ""),
)
# PQP-0040's 192-byte header
POOL_HEADER = (("opTag", 32), ("proofSystemId", 32), ("chainId", 32), ("token", 32), ("chainUid", 32), ("ctx", 32))


def has_pool(name):
    """a set with PQZH whose x^3 permutes its F_q (gen_pool_hash.py writes a stub elsewhere)"""
    t = load(name)
    return bool(t.get("pqzh")) and math.gcd(3, t["q"] - 1) == 1


def pool_ids(name):
    """{matrix: (label, id)} of the set's pool ids (PQP-0051), {} without a pool: keccak256 of
    scaas/pqz/pqzh-pool/ligero-fq<log2q>-n<n>k<k>t<t>-<mds|p2>-keccak256-zk-proven/v1 at the set's preset"""
    if not has_pool(name):
        return {}
    t = load(name)
    p, L = t["pqzh_preset"], (t["q"] - 1).bit_length()
    out = {}
    for m in POOL_MATRICES:
        lab = f"scaas/pqz/pqzh-pool/ligero-fq{L}-n{p['n']}k{p['k']}t{p['t']}-{m}-keccak256-zk-proven/v1"
        out[m] = (lab, keccak256(lab.encode()))
    return out


def stmt_ids(name):
    """the ids of the set in pqz-stmt's ALL_IDS: `ids`, the tax pool ids (op 17's, pool_tax_<matrix>) and the second
    auditor's (ops 20 and 21's, pool_aud2_<matrix>; op 22's, pool_tax_aud2_<matrix>)"""
    out = ids(name)
    for kind, f in (("tax", pool_tax_ids), ("aud2", pool_aud2_ids), ("tax_aud2", pool_tax_aud2_ids)):
        out |= {f"pool_{kind}_{m}": x for m, x in f(name).items()}
    return out


def pool_tags():
    """the 31 (<NAME>, op, flags) of PQP-0041, in its table's order, each flag set A<a>C<c>L<l>U<u>"""
    out = []
    for name, op, var in POOL_OPS:
        for bits in itertools.product((0, 1), repeat=len(var)):
            f = dict(zip(var, bits))
            out.append((name, op, "".join(f"{x}{f.get(x, 0)}" for x in "ACLU")))
    return out


def pool_body(name, flags, n):
    """the body fields (name, bytes) of a pool statement, core section 7 (Codex C-5: step A's suffix cw, fee, feeB
    [, linkCommit, feeL])"""
    f = {flags[i]: flags[i + 1] == "1" for i in range(0, 8, 2)}
    D, PI, B, V, PK = 64, 48, 8, 128, 8 * n
    memo = [("vMemo", 16), ("salt", 16)] if f["C"] else []
    link = [("linkCommit", D), ("feeL", B)] if f["L"] else []
    asp = [("aspRoot", D)] if f["A"] else []
    pka = [("pk_a", PK)] if f["U"] else []
    va = [("v_a", V)] if f["U"] else []
    head = [("pi", PI), ("root", D)] + asp + [("nf", D), ("changeLeaf", D)] + memo
    return {
        "NOTE-IN": [("pi", PI), ("label", D), ("c", D), ("cm", D), ("pk_pool", PK), ("u", PK), ("v_t", V)],
        "WITHDRAW": head + [("amount", B), ("fee", B)] + link,
        "WITHDRAW-COMMIT": head + [("cw", D), ("fee", B), ("feeB", B)] + link,
        "WITHDRAW-HIDDEN": head + [("fee", B), ("pk_R", PK)] + pka + [("u", PK), ("v_R", V)] + va,
        "NOTE-OUT": [("pi", PI), ("cw", D), ("pk_R", PK)] + pka + [("u", PK), ("v_R", V)] + va,
        "RAGEQUIT-PUB": [("depositor", 32), ("pi", PI), ("idx", B), ("cm", D), ("label", D), ("nf", D), ("amount", B)],
        "RAGEQUIT-HID": [("depositor", 32), ("pi", PI), ("idx", B), ("cm", D), ("label", D), ("nf", D), ("pk_D", PK)]
        + pka
        + [("u", PK), ("v_D", V)]
        + va,
        "LINK": [("pi", PI), ("linkCommit", D), ("pk_a", PK), ("u_l", PK), ("v_l", V)],
    }[name]


def pool_layouts(n):
    """[[opTag preimage, [[field, bytes, offset], ...]], ...] of the 31 pool statements at ring dimension n, header
    included (offsets from 0)"""
    out = []
    for name, _, flags in pool_tags():
        fields, off = [], 0
        for nm, w in list(POOL_HEADER) + pool_body(name, flags, n):
            fields.append([nm, w, off])
            off += w
        out.append([f"SCAAS-PQZ-OP-POOL-{name}-{flags}-V1", fields])
    return out


# ---------------------------------------------------------------- the pool's taxed payout (PPX-0011, PPX-0012, PPX-0014), op 17
# (<NAME>, F the hidden fee leg, G the randomness groups); of the four letters only U, the auditor, varies
POOL_TAX_OP = 17
POOL_TAX_NAMES = (("NOTE-OUT-TAX", 0, 1), ("NOTE-OUT-TAX-FEE", 1, 1), ("NOTE-OUT-TAX-FEE2", 1, 2))
# PTX-0001's rule block, 32-byte words
TAX_BLOCK = ("payee", "taxAccount", "feePayee", "taxRateLo", "taxFloor", "taxRateHi", "taxCap", "minAmt")
TAX_BLOCK += ("feeRateLo", "feeFloor", "payId", "envHash")


def pool_tax_ids(name):
    """{matrix: (label, id)} of the set's tax pool ids (PPX-0011): the pool labels under pqzh-pool-tax, {} without a pool"""
    out = {}
    for m, (lab, _) in pool_ids(name).items():
        lab = lab.replace("/pqzh-pool/", "/pqzh-pool-tax/")
        out[m] = (lab, keccak256(lab.encode()))
    return out


def pool_tax_hints(name, F, G, U):
    """(the hints of the largest randomness group, the set's bound), PPX-0012: 16 for each leg and each auditor copy of the
    group; 32 S_AUD with the auditor, 64 without (CTR-PQZ-0004)"""
    legs = 2 + F * (G == 1)
    return 16 * legs * (1 + U), 32 * load(name)["s_aud"] if U else 64


def pool_tax_tags(name):
    """the (<NAME>, flags, F, G, U) of PPX-0011 the set admits: a group over its hint bound has no tag"""
    return [
        (nm, f"A0C0L0U{U}", F, G, U)
        for nm, F, G in POOL_TAX_NAMES
        for U in (0, 1)
        if pool_tax_hints(name, F, G, U)[0] <= pool_tax_hints(name, F, G, U)[1]
    ]


def pool_tax_layouts(name):
    """[[opTag preimage, [[field, bytes, offset], ...]], ...] of the set's taxed payouts (PPX-0014), as pool_layouts"""
    PK, V, out = 8 * load(name)["n"], 128, []
    for nm, flags, F, G, U in pool_tax_tags(name):
        legs = ("N", "T", "F")[: 2 + F]
        body = [("pi", 48), ("cw", 64)] + [(x, 32) for x in TAX_BLOCK]
        body += [(x, PK) for x in ("pk_payee", "pk_tax", "pk_fee")[: 2 + F]] + [("pk_a", PK)] * U
        body += [(x, PK) for x in ("u_pay", "u_fee")[:G]]
        body += [x for j in legs for x in [(f"v_{j}", V)] + [(f"v_a{j}", V)] * U]
        fields, off = [], 0
        for x, w in list(POOL_HEADER) + body:
            fields.append([x, w, off])
            off += w
        out.append([f"SCAAS-PQZ-OP-POOL-{nm}-{flags}-V1", fields])
    return out


# ---------------------------------------------------------------- the second auditor C (SAU-0020 to SAU-0028)
AUD2_OPS = {18: "SCAAS-PQZ-OP-TRANSFER-AUD2-V1", 19: "SCAAS-PQZ-OP-TRANSFER-TAX-AUD2-V1"}  # op -> its opTag's preimage
AUD2_DISCLOSE_OP = "SCAAS-PQZ-OP-DISCLOSE-AUDITOR2-V1"  # C's disclosure: op 5 under PQZL_AUD2_ID (SAU-0050)
# the opening-only forms and tags (SAU-0021): one payment group over the set's hint count, taken on an opening token alone,
# whose readers hold the group's seed. aud2_hint_check holds the list to be exactly what is over the count
OPENING_ONLY = {N2048: ("aud2t101", "aud2t111", "NOTE-OUT-TAX-AUD2-A0C0L0U1", "NOTE-OUT-TAX-FEE2-AUD2-A0C0L0U1")}


def s_aud2(name):
    """legs per randomness group of a transfer with both auditors (SAU-0021): 48 hints a leg inside the set's 32 S_AUD"""
    t = load(name)
    assert t["s_aud2"] >= 1 and 48 * t["s_aud2"] <= 32 * t["s_aud"], (
        f"{name}: s_aud2 {t['s_aud2']}: over 32 s_aud hints"
    )
    return t["s_aud2"]


def aud2_forms(name):
    """the PQZL payments with C the set generates, in order: R_TXM2 aud2m<M><A> (SAU-0022), R_TXS2 aud2s<A> (SAU-0023),
    R_TX_TAX2 aud2t<S><F><A> (SAU-0024). place: each leg's (group, window), the window of both copies; own: v_f's group;
    c: the legs with a copy for C. Codes: 0x30 | A << 3 | log2 M, 0x28 | A, 0x20 | S << 2 | F << 1 | A"""
    s, s2, out = load(name)["s_aud"], s_aud2(name), []

    def form(rel, op, code, S, F, A, place, groups, own, c):
        legs, pk = len(place), 8 * load(name)["n"]
        head = 640 + (32 if op == 18 else 384)  # the header, then payId or the rule block
        stmt = head + pk * (3 + legs + A + groups) + 128 * (2 + legs * (1 + A) + c)
        out.append(
            dict(
                rel=rel, op=op, code=code, S=S, F=F, A=A, legs=legs, place=place, groups=groups, own=own, c=c, stmt=stmt
            )
        )

    for lg, A in itertools.product(range(4), (0, 1)):
        M, g = 1 << lg, s2 if A else s
        form(f"aud2m{M}{A}", 18, 0x30 | A << 3 | lg, 0, 0, A, [divmod(j, g) for j in range(M)], -(-M // g), 0, M)
    for A in (0, 1):
        form(f"aud2s{A}", 18, 0x28 | A, 1, 0, A, [(0, 0)], 2, 1, 1)
    for S, F, A in TAX_FORMS:
        # the payee's leg with C's copy leaves the payment group where the group is over the count and the token has no opening
        two = not S and 16 * (2 * (1 + A) + 1) > 32 * s
        place = [(0, 0)] + ([(1, 0), (1, 1)] if two else [(0, 1), (1, 0)])[: 1 + F]
        G = 2 if two else 1 + F + S
        form("aud2t%d%d%d" % (S, F, A), 19, 0x20 | S << 2 | F << 1 | A, S, F, A, place, G, G - 1 if S else 0, 1)
    return out


AUD2_RELS = tuple(f"aud2m{1 << lg}{a}" for lg in range(4) for a in (0, 1)) + ("aud2s0", "aud2s1")
AUD2_RELS += tuple("aud2t%d%d%d" % f for f in TAX_FORMS)


def debit_shapes(name):
    """{rel: (legs, groups, state's copies, C's copies, bound rows' forms F or None)} of every debit relation of the set:
    what the cores size themselves by"""
    s, out = load(name)["s_aud"], {"tx": (1, 1, 1, 0, None), "tx0": (1, 1, 0, 0, None), "burn": (0, 1, 0, 0, None)}
    out |= {"txs": (1, 2, 1, 0, None), "txs0": (1, 2, 0, 0, None)}
    for M in (2, 4, 8, 16):
        out |= {f"txm{M}": (M, -(-M // s), M, 0, None), f"txm{M}0": (M, -(-M // 4), 0, 0, None)}
    out |= {tax_rel((S, F, A)): (2 + F, 1 + F + S, A * (2 + F), 0, F) for S, F, A in TAX_FORMS}
    for f in aud2_forms(name):
        out[f["rel"]] = (f["legs"], f["groups"], f["A"] * f["legs"], f["c"], f["F"] if f["op"] == 19 else None)
    return out


MAX_PROOF_PQZL = 98_304  # the built PQZL ids' (pqzl/src/pqz.h PQZ_MAX_PROOF, stmt/src/lib.rs MAX_PROOF_PQZL)


def aud2_max_proof(name):
    """MAX_PROOF of PQZL_AUD2_ID and PQZL_AUD2_SPLIT_ID (set.toml pqzl_aud2_max_proof, owner 2026-12-29: 147,456 B at every
    set); the built PQZL ids keep MAX_PROOF_PQZL. The largest statement with it is inside MAX_INPUT"""
    t = load(name)
    mp, top = t["pqzl_aud2_max_proof"], max(f["stmt"] for f in aud2_forms(name))
    assert 5 + top + mp <= t["max_input"], f"{name}: 5 + {top} + {mp} is over max_input {t['max_input']}"
    return mp


CAPS = (
    ("LEGS", "legs of a debit"),
    ("GROUPS", "randomness groups"),
    ("ROWS", "R_q-linear rows: row 1, and row 2 per group"),
    ("EVALS", "evaluation equations"),
    ("PRODUCTS", "products of a key or u_T with a witness vector in the evaluation equations"),
    ("BIN", "binary polys"),
    ("NORMS", "exact l2 blocks"),
)


def capacities(name, oversize):
    """what the cores' arrays hold, CAPS' order: the largest of the set's generated debit relations (with `oversize`, the
    bench-only R_TXM M = 16 too)"""
    k, sp, top = load(name)["n"] // 64, specs(name), [0] * len(CAPS)
    for rel, (legs, G, a, c, F) in debit_shapes(name).items():
        if rel in ("txm16", "txm160") and not oversize:
            continue
        v = legs + 1 + a + c
        evals = 16 * (v + 2) + (0 if F is None else 16 + 22 * (2 + F))
        nbin = int(re.search(r"^nbin = (\d+)$", sp[rel], re.M)[1])
        top = [max(x, y) for x, y in zip(top, (legs, G, k * (1 + G), evals, v + 1, nbin, 2 + 2 * G + v))]
    return top


def aud2_hints(form):
    """the hints of a PQZL form's largest randomness group: 16 for each leg and each copy of it (CTR-PQZ-0004)"""
    h = [0] * form["groups"]
    for j, (g, _) in enumerate(form["place"]):
        h[g] += 16 * (1 + form["A"] + (j < form["c"]))
    return max(h)


# the pool's payouts with C: (<NAME>, op, the letters that vary) of ops 20 and 21 (SAU-0025), and op 22's shapes, each its
# groups of legs (SAU-0028)
POOL_AUD2_OPS = (("NOTE-OUT-AUD2", 20, "U"), ("WITHDRAW-HIDDEN-AUD2", 21, "CU"))
POOL_TAX_AUD2_OP = 22
POOL_TAX_AUD2_NAMES = (
    ("NOTE-OUT-TAX-AUD2", ("NT",)),
    ("NOTE-OUT-TAX-FEE-AUD2", ("NTF",)),
    ("NOTE-OUT-TAX-FEE2-AUD2", ("NT", "F")),
    ("NOTE-OUT-TAX-SPLIT-AUD2", ("N", "T")),
    ("NOTE-OUT-TAX-FEE-SPLIT-AUD2", ("N", "TF")),
)


def pool_relabel(name, kind):
    """{matrix: (label, id)}: the pool labels under pqzh-pool-<kind>, {} without a pool"""
    out = {}
    for m, (lab, _) in pool_ids(name).items():
        lab = lab.replace("/pqzh-pool/", f"/pqzh-pool-{kind}/")
        out[m] = (lab, keccak256(lab.encode()))
    return out


def pool_aud2_ids(name):
    """the ids of ops 20 and 21 (SAU-0025)"""
    return pool_relabel(name, "aud2")


def pool_tax_aud2_ids(name):
    """the ids of op 22 (SAU-0025)"""
    return pool_relabel(name, "tax-aud2")


def pool_tax_aud2_hints(name, groups, U):
    """(the hints of the largest group, the set's bound): 16 for each leg, each state's copy and C's on the payee's leg"""
    return max(16 * (len(g) * (1 + U) + ("N" in g)) for g in groups), 32 * load(name)["s_aud"] if U else 64


def pool_tax_aud2_tags(name):
    """op 22's closed list at the set (SAU-0028): (<NAME>, flags, groups, U). A shape over the hint count has a tag only on
    OPENING_ONLY; a split shape only where the shape it splits is over"""
    fits = lambda g, U: pool_tax_aud2_hints(name, g, U)[0] <= pool_tax_aud2_hints(name, g, U)[1]  # noqa: E731
    out = []
    for U in (0, 1):
        for nm, g in POOL_TAX_AUD2_NAMES:
            whole = {("N", "T"): ("NT",), ("N", "TF"): ("NT", "F")}.get(g)
            flags = f"A0C0L0U{U}"
            if (fits(g, U) and not (whole and fits(whole, U))) or f"{nm}-{flags}" in OPENING_ONLY.get(name, ()):
                out.append((nm, flags, g, U))
    return out


def with_offsets(body):
    """[[field, bytes, offset], ...] of a pool statement: the header, then the body"""
    fields, off = [], 0
    for x, w in list(POOL_HEADER) + body:
        fields.append([x, w, off])
        off += w
    return fields


def pool_aud2_layouts(name):
    """[[opTag preimage, fields], ...] of ops 20 and 21: the twin's with pk_c after the keys and v_c last"""
    n, out = load(name)["n"], []
    for nm, op, var in POOL_AUD2_OPS:
        for bits in itertools.product((0, 1), repeat=len(var)):
            f = dict(zip(var, bits))
            flags = "".join(f"{x}{f.get(x, 0)}" for x in "ACLU")
            body = pool_body(nm.removesuffix("-AUD2"), flags, n)
            body.insert([x for x, _ in body].index("u"), ("pk_c", 8 * n))
            out.append([f"SCAAS-PQZ-OP-POOL-{nm}-{flags}-V1", with_offsets(body + [("v_c", 128)])])
    return out


def pool_tax_aud2_layouts(name):
    """[[opTag preimage, fields], ...] of op 22's tags at the set (SAU-0028), as pool_tax_layouts; u_1 is the payee's group"""
    PK, V, out = 8 * load(name)["n"], 128, []
    for nm, flags, groups, U in pool_tax_aud2_tags(name):
        legs = "NTF"[: sum(map(len, groups))]
        body = [("pi", 48), ("cw", 64)] + [(x, 32) for x in TAX_BLOCK]
        body += [(x, PK) for x in ("pk_payee", "pk_tax", "pk_fee")[: len(legs)]] + [("pk_a", PK)] * U + [("pk_c", PK)]
        body += [(x, PK) for x in ("u_1", "u_2")[: len(groups)]]
        body += [x for j in legs for x in [(f"v_{j}", V)] + [(f"v_a{j}", V)] * U + ([("v_cN", V)] if j == "N" else [])]
        out.append([f"SCAAS-PQZ-OP-POOL-{nm}-{flags}-V1", with_offsets(body)])
    return out


def aud2_hint_check(name):
    """SAU-0021: every generated form and tag is inside its set's hint count, 32 S_AUD (a pool tag without the state's copy
    64), but the OPENING_ONLY list, which holds exactly the ones over it"""
    top = 32 * load(name)["s_aud"]
    over = [f["rel"] for f in aud2_forms(name) if aud2_hints(f) > top]
    for nm, flags, g, U in pool_tax_aud2_tags(name) if has_pool(name) else []:
        got, bound = pool_tax_aud2_hints(name, g, U)
        over += [f"{nm}-{flags}"] if got > bound else []
    want = list(OPENING_ONLY.get(name, ()))
    assert over == want, f"aud2_hint_check: {name}: over the hint count {over}, the opening-only list {want}"


def pool_hash_outputs(name, m):
    """the constants gen_pool_hash.py wrote for the set and matrix (main runs its --check first)"""
    import gen_pool_hash

    with open(os.path.join(HERE, name, "rust", f"pool_hash_{m}.rs"), encoding="utf-8") as f:
        return gen_pool_hash.parse_rust(f.read())


def pool_digest_input(name, m):
    """what a pool label fixes (PQP-0051; Codex C-3): the set constants, the preset, the matrix's generated hash outputs
    (constants label, round constants, matrix, mu, R_F, R_P, IV), the depth, the layout tag, the ordered per-tag
    statement layout, the pool transcript label and the PQZH_ID label whose Fiat-Shamir chain the pool uses"""
    _, _, cs = consts(name)
    c = {k: v for k, v, s, _ in cs if s is None}
    _, gen, nr, rad, n, k, tq, _ = pqzh_preset(name)
    h = pool_hash_outputs(name, m)
    return {
        "set": c,
        "preset": {"radices": rad, "n": n, "k": k, "t": tq, "gen": gen, "nr": nr},
        "matrix": m,
        "hash": {x: h[x] for x in ("LABEL", "RF", "RP", "RC_FULL", "RC_PART", "ME", "MU", "IV")},
        "depth": pool_code("depth"),
        "layoutTag": pool_code("layoutTag"),
        "layout": pool_layouts(c["N"]),
        "transcript": pool_code("transcript"),
        "pqzh_label": ids(name)["pqzh"][0],
        # the verifier's accept limits (PQP-0051's clarification of 2026-12-06, core-l0 F-PQP-3's rule)
        "max_input": limits(name)[1],
        "max_proof": limits(name)[0],
    }


def pool_tax_digest_input(name, m):
    """what a tax pool label fixes (PPX-0011): the pool row's inputs and the ordered layouts of the taxed payouts"""
    return pool_digest_input(name, m) | {"tax_layout": pool_tax_layouts(name)}


def pool_aud2_digest_input(name, m):
    """what a pool id of ops 20 and 21 fixes: the pool row's inputs and the ordered layouts of the payouts with C"""
    return pool_digest_input(name, m) | {"aud2_layout": pool_aud2_layouts(name)}


def pool_tax_aud2_digest_input(name, m):
    """what a pool id of op 22 fixes: the pool row's inputs, the ordered layouts and the opening-only tags"""
    return pool_digest_input(name, m) | {
        "tax_aud2_layout": pool_tax_aud2_layouts(name),
        "opening_only": [x for x in OPENING_ONLY.get(name, ()) if x.startswith("NOTE-OUT")],
    }


def pool_digest(d):
    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()


def c_bytes(h):
    return "{ " + ", ".join(f"0x{x:02x}" for x in h) + " }"


def sets():
    return sorted(d for d in os.listdir(HERE) if os.path.exists(os.path.join(HERE, d, "set.toml")))


# the keys a set.toml may hold (core-l0 F-I-4: an unknown key, a typo of a known one, is refused, never ignored)
KEYS = {
    "description",
    "n",
    "k_max",
    "q",
    "pqz_delta",
    "s_aud",
    "s_aud2",
    "kmlwe_min",
    "pqzh",
    "pqzh_value",
    "max_input",
    "roll_max",
    "debit_min_gas",
    "debit_retention_gas",
    "verifier_rest_measured_gas",
    "verifier_retention_gas",
    "verifier_rest_margin_gas",
    "verifier_rest_floor_gas",
    "pqzl_id",
    "pqzl_split_id",
    "pqzl_tax_id",
    "pqzl_tax_split_id",
    "pqzl_aud2_id",
    "pqzl_aud2_split_id",
    "pqzl_aud2_max_proof",
    "pqzh_id",
    "core_only",
    "frozen",
    "pqzh_preset",
    "pqzl_c",
    "approval",
    "debit_retention_run",
    "pool_merged_withdraw",
}
SUBKEYS = {
    "pqzh_preset": {"description", "radices", "n", "k", "t", "max_proof"},
    "pqzl_c": {"prove_arena_mib", "wasm_max_legs"},
    "approval": {"date", "what"},
    "debit_retention_run": {"at_debit_min_gas", "measured_debit_gas", "measured_retention_gas"},
}


def load(name):
    with open(os.path.join(HERE, name, "set.toml"), "rb") as f:
        t = tomllib.load(f)
    bad = sorted(set(t) - KEYS) + [f"{k}.{x}" for k, ks in SUBKEYS.items() for x in sorted(set(t.get(k, {})) - ks)]
    assert not bad, f"set {name}: unknown set.toml keys {bad}"
    # L0 review V-8 (PQP-0003): a TOML boolean only (bool("false") is true)
    mw = t.get("pool_merged_withdraw", False)
    assert isinstance(mw, bool), f"set {name}: set.toml pool_merged_withdraw must be a TOML boolean, not {mw!r}"
    n, K = t["n"], t["k_max"]
    assert n % 64 == 0, f"set {name}: n = {n} is not a multiple of the ring degree 64"
    want = f"n{n}-kmax{K}"
    assert name == want, f"set directory {name}: set.toml says {want}"
    return t


# the hint study, all four sets at their own q (CTR-PQZ-0003's record of the encryption instance with hints)
HINTS = os.path.join(CORE, "pqzl", "params", "anon", "hints-s.txt")
# CTR-PQZ-0003's owner-accepted exception (2026-10-15, restated 2026-10-25): n2048-kmax1024's groups (s_aud 2 with the
# auditor, 4 without) are above the study's largest passing s (1 / 3); the set is documented as not recommended
HINT_EXCEPTIONS = {"n2048-kmax1024": 2}


def hint_record(name, q, text=None):
    """the hint study's record of the set: from its "<name>: 0." section to the next set's, and only if it states the
    set's q (core-l0 PQP-0006 / F-I-3: never another set's section, never another modulus)"""
    text = open(HINTS, encoding="utf-8").read() if text is None else text
    heads = list(re.finditer(r"^(n\d+-kmax\d+): 0\. ", text, re.M))
    for i, h in enumerate(heads):
        if h[1] == name:
            rec = text[h.start() : heads[i + 1].start() if i + 1 < len(heads) else len(text)]
            return rec if re.search(rf"^set {re.escape(name)}: n = \d+, q = {q} ", rec, re.M) else None
    return None


def s_aud_ok(name, q, s_aud, text=None):
    """s_aud in 1..4 (one pk_a^T r_g of 64 coefficients holds at most 4 windows of 16) and, by the hint study's record of
    the set at its q (M16, core L0 review 2026-12-02; core-l0 PQP-0006), at most its largest passing s with the auditor, and
    the groups of 4 without it at most the largest without; an owner-accepted exception only as HINT_EXCEPTIONS names it"""
    rec = hint_record(name, q, text)
    m = rec and re.search(r"^largest s in \(1\.\.4\) with .*?: auditor on (\d), auditor off (\d)", rec, re.M)
    if not m or not 1 <= s_aud <= 4:
        return False
    return (s_aud <= int(m[1]) and 4 <= int(m[2])) or HINT_EXCEPTIONS.get(name) == s_aud


def is_prime(n):
    """Miller-Rabin with the 12 bases 2 .. 37: exact for n < 3.3 * 10^24 (every q here is below 2^56; core-l0 F-PQP-2)"""
    assert n < 3 * 10**24
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n < 2:
        return False
    for p in bases:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def consts(name):
    t = load(name)
    n, K, q = t["n"], t["k_max"], t["q"]
    # before the zeta search: for a composite q it does not end (core-l0 F-PQP-2)
    assert is_prime(q), f"{name}: q = {q} is not prime"
    b = budget(n, K, q)
    assert b["ok"] and q % 16 == 9, f"{name}: the §4.3 budget fails or q != 9 mod 16"
    L = (q - 1).bit_length()  # the ring's log2q (LaZer codegen: ceil(log2(q - 1)))
    assert 2 ** (L - 1) < q < 2**L
    # the specialised verifiers' int64 JL fold sums 256 terms in [0, q) and pqz_modq_i64 takes |x| <= q 2^(63 - L): both
    # need 256 q < 2^63, i.e. L <= 55 (review R2-C1 / R1-C12; pqz_sv.c and sv.rs assert the same)
    assert L <= 55, f"{name}: log2 q = {L} > 55 (the SV's JL fold / modq_i64 bound)"
    s_aud = t["s_aud"]
    assert s_aud_ok(name, q, s_aud), (
        f"{name}: s_aud {s_aud} (1..4, and within {os.path.relpath(HINTS, REPO)}'s largest s of this set at q = {q})"
    )
    # g: the smallest quadratic non-residue >= 3, so zeta = g^((q - 1) / 8) has order 8 (g^((q - 1) / 2) = -1); 3 for
    # n2048-kmax1024, n2304-kmax4096 and n2560-kmax16384, 5 for n2816-kmax65536 (q = 2^54 - 327: 3 is a residue). Any
    # primitive 8th root gives the same ring arithmetic: the NTT is internal to the cores (2026-10-22, 8b item 6)
    g = next(g for g in range(3, q) if pow(g, (q - 1) // 2, q) == q - 1)
    z = pow(g, (q - 1) // 8, q)
    assert pow(z, 4, q) == q - 1, f"{name}: {g}^((q - 1) / 8) is not a primitive 8th root of unity"
    i, z3 = z * z % q, pow(z, 3, q)
    inv = lambda x: pow(x, q - 2, q)  # noqa: E731
    mbits, ebits = b["m"], b["e_bits"] + 1
    assert 2 * L + 4 <= L + 63  # Barrett: floor(x / 2^(L-1)) MUX < 2^128
    # pqz_sv.c's largest sum: c (sum over <= SVPR + SVBIN products of two values < q, 64 terms each; 65 at
    # n2304-kmax4096, 68 at n2816-kmax65536, pqz_sv.c asserts <= 128), 2^9 for c: < 2^(2L + 22);
    # NP primes near 2^30 hold |x| < P / 2 ~ 2^(30 NP - 1)
    sv_np = next(m for m in range(4, 8) if 30 * m - 1 > 2 * L + 22 + 1)
    # pqz_sv.c / sv.rs: (SVPR + SVBIN) * 64 * 512 <= 2^22 (review R2-C6): SVPR <= 33 + the binary polys of R_TXM M = 8
    # or of R_TX_TAX with a fee leg (its bound rows' TAX_BITS)
    tx_bits = 64 + 16 * mbits + 15 * (mbits - 3) + 16 * ebits + max(64 * 8, 64 * 3 + TAX_BITS[1])
    assert (34 + -(-tx_bits // 64)) * 64 * 512 <= 1 << 22, f"{name}: the SV evaluation sum bound"
    c = [
        ("SET_NAME", None, f'"{name}"', "the set's name"),
        ("K", b["k"], None, "polys per key / ciphertext vector u"),
        ("N", n, None, "ring dimension n = k d"),
        ("Q", q, None, "the modulus (prime, q = 9 mod 16)"),
        ("LOG2Q", L, None, "ceil(log2(q - 1)): coder / urandom width of a value mod q, A expansion"),
        ("DELTA", b["D"], None, f"floor(q / 2^{mbits + 2})"),
        ("K_MAX", K, None, "credits per account between refreshes"),
        ("MBITS", mbits, None, "digit sums M_i < 2^MBITS (15 K_MAX < 2^MBITS)"),
        ("CBITS", mbits - 3, None, "carries c_i + 64, i < 15"),
        ("EBITS", ebits, None, f"e_T,i + 2^{ebits - 1} and e'_i + 2^{ebits - 1} (|e| < E = 2^{ebits - 1})"),
        ("BETA_S", b["bs"], None, "||s||, ||r|| bound (CBD(1))"),
        ("BETA_E", b["be"], None, "||e||, ||e1|| bound (CBD(20))"),
        ("BETA_2", 64, None, "||e2_j|| bound (16 coefficients)"),
        (
            "S_AUD",
            s_aud,
            None,
            "legs per randomness group of an audited R_TXM (auditor copy of leg j at window j mod S_AUD)",
        ),
        ("ZETA", z, None, f"{g}^((q - 1) / 8), a primitive 8th root of unity"),
        ("IROOT", i, None, "zeta^2"),
        ("ZETA3", z3, None, "zeta^3"),
        ("INV2", inv(2), None, "1/2"),
        ("INVZ", inv(z), None, "1/zeta"),
        ("INVI", inv(i), None, "1/zeta^2"),
        ("INVZ3", inv(z3), None, "1/zeta^3"),
        ("R64", 2**64 % q, None, "2^64 mod q"),
        ("BARX", 2 * L + 4, None, "Barrett input range: x < 2^BARX = 2^(2 log2q + 4) > 16 q^2 (a basemul column sum)"),
        ("MUX", 2 ** (2 * L + 4) // q, None, "floor(2^BARX / q) < 2^(log2q + 5)"),
        ("SV_NP", sv_np, None, "30-bit CRT primes of the specialised verifier (pqz_sv.c): P / 2 above its largest sum"),
    ]
    return t, b, c


# ---------------------------------------------------------------- PQZH (plan 5h Task 8c part 2: the generator owns it)
def factor(m):
    """the prime factors of m, ascending, with multiplicity (trial division: q - 1 has small factors and one cofactor)"""
    out, d = [], 2
    while d * d <= m:
        while m % d == 0:
            out.append(d)
            m //= d
        d += 1
    return out + ([m] if m > 1 else [])


def limits(name):
    """(MAX_PROOF_PQZH, MAX_INPUT) of a set with pqz-stmt (not core_only): set.toml's max_input, [pqzh_preset]'s
    max_proof (0 for a set without PQZH: pqz-stmt knows no PQZH id there; plan 5h Task 8d part 1b)"""
    t = load(name)
    return (t["pqzh_preset"]["max_proof"] if t.get("pqzh") else 0), t["max_input"]


def pqzh_preset(name):
    """the checked PQZH constants of a set with pqzh = true: (QM1, GEN, NR, radices, n, k, t, description)"""
    t = load(name)
    q, p = t["q"], t["pqzh_preset"]
    rad, n, k, tq = p["radices"], p["n"], p["k"], p["t"]
    f = factor(q - 1)
    primes = sorted(set(f))
    gen = next(g for g in range(2, q) if all(pow(g, (q - 1) // r, q) != 1 for r in primes))
    nr = next(g for g in range(2, q) if pow(g, (q - 1) // 2, q) == q - 1)
    dom = 4 * math.prod(rad)  # fft.rs: every domain size divides 4 * the product of the radices
    assert q % 4 == 1 and rad == sorted(set(rad)) and all((q - 1) % r == 0 for r in rad) and (q - 1) % dom == 0, (
        f"{name}: [pqzh_preset] radices {rad} vs q - 1 = {f}"
    )
    assert dom % n == 0 and dom % k == 0 and 0 < tq < k - 1 and pow(gen, n * k // math.gcd(n, k), q) != 1, (
        f"{name}: [pqzh_preset] n {n}, k {k}, t {tq} (n, k on the radices' domains, GEN H_n and H_k disjoint)"
    )
    # the proven regime's floor (review 3w u5-6), exactly: per query max(1 - e / n, (e + 2k - 2) / n), e = (n - 2k + 1) / 2
    # the unique-decoding radius of RS[n, 2k - 1] (ligero_params.py factor_proven); t queries + 16 grinding bits >= 128
    # n >= 4 k first: for k near n the factor is 1 and the t search below does not end (core-l0 PQP-0007)
    assert n >= 4 * k, f"{name}: [pqzh_preset] n {n}, k {k}: needs n >= 4 k (proven regime)"
    e = (n - 2 * k + 1) // 2
    fq = max(Fraction(n - e, n), Fraction(e + 2 * k - 2, n))
    tmin = next(x for x in itertools.count(1) if fq.numerator**x << 112 <= fq.denominator**x)
    assert tq >= tmin, f"{name}: [pqzh_preset] n {n}, k {k}, t {tq}: needs t >= {tmin} (proven regime)"
    return f, gen, nr, rad, n, k, tq, p["description"]


def pqzh_text(name):
    t = load(name)
    f, gen, nr, rad, n, k, tq, desc = pqzh_preset(name)
    mp, _ = limits(name)

    def fac(x):
        return " ".join(
            f"{r}^{e}" if e > 1 else str(r) for r, e in sorted({r: factor(x).count(r) for r in factor(x)}.items())
        )

    head = textwrap.wrap(
        f"PQZH (Ligero, pqz-core/pqzh/ligero) constants of parameter set `{name}` (q = {t['q']:,}): {desc}.",
        116,
        initial_indent="//! ",
        subsequent_indent="//! ",
        break_on_hyphens=False,
    )
    return "\n".join(
        head
        + [
            "//! Generated by `pqz-core/params/sets/gen_set.py` from set.toml's [pqzh_preset] and q: do not edit. Checked there",
            "//! (factors of q - 1, generator, non-square, radices dividing q - 1, n and k on their domains), by `python3 -I",
            f"//! pqz-core/pqzh/ligero/ligero_params.py --set {name}` (soundness, sizes) and the crate's unit tests `fq::tests` /",
            f"//! `fft::tests` / `ligero::tests`. MAX_PROOF_PQZH ({mp:,} B: the precompile's and the prover's limit) and the lattice",
            "//! constants (q, n, k, Delta, bit widths, bounds) are in ./rust/set.rs.",
            "#![allow(dead_code)]",
            "/// the prime factors of q - 1, with multiplicity",
            f"pub(crate) const QM1: &[u64] = &[{', '.join(f'{x:_}' for x in f)}];",
            "/// the smallest generator of F_q^*: the domains H_n = <GEN^((q - 1) / n)> and the commitment coset GEN H_n",
            f"pub(crate) const GEN: u64 = {gen};",
            "/// F_q^4 = F_q[X]/(X^4 - NR): NR the smallest non-square (q = 1 mod 4, so X^4 - NR is irreducible)",
            f"pub(crate) const NR: u64 = {nr};",
            "/// FFT radices, ascending (the largest is the deepest stage; each stage a direct r-point DFT); each divides q - 1, 4",
            "/// times their product bounds the domain sizes (fft.rs)",
            f"pub(crate) const RADICES: [usize; {len(rad)}] = [{', '.join(map(str, rad))}];",
            f"/// the preset (Params::proven): proven regime, n = {n:,} = {fac(n)} (the code on the coset {gen} H_n), k = {k:,} = {fac(k)},",
            f"/// t = {tq}, l = k - t - 1 = {k - tq - 1}",
            f"pub(crate) const PRESET_N: usize = {n:_};",
            f"pub(crate) const PRESET_K: usize = {k:_};",
            f"pub(crate) const PRESET_T: usize = {tq:_};",
            "",
        ]
    )


def c_text(name):
    t, _, cs = consts(name)
    out = [
        f"/* PQZL parameter set {name}: {t['description']}. Generated by pqz-core/params/sets/gen_set.py: do not edit.",
        "   One set per library build (pqzl/build.sh PQZ_SET=<set>: pqz-core/params/sets/<set>). */",
        "#ifndef PQZ_SET_H",
        "#define PQZ_SET_H",
        "",
    ]
    for k, v, s, doc in cs:
        val = s if s is not None else (f"{v}ULL" if k in U64 else f"((int64_t){v})" if k == "DELTA" else str(v))
        out.append(f"#define PQZ_{k} {val} /* {doc} */")
    i = ids(name)
    out.append(f'/* proofSystemId (statement bytes 32..63) = keccak256("{i["pqzl"][0]}"): the cores only hash it */')
    out.append(f"#define PQZ_PROOF_SYSTEM_ID {c_bytes(i['pqzl'][1])}")
    if "pqzh" in i:
        out.append(
            f'/* PQZH\'s proofSystemId = keccak256("{i["pqzh"][0]}") (the C side writes it only in test tools) */'
        )
        out.append(f"#define PQZ_PQZH_ID {c_bytes(i['pqzh'][1])}")
    out.append(f'/* PQZL_SPLIT_ID = keccak256("{i["pqzl_split"][0]}"): opening tokens\' id (R_TXS; test tools only) */')
    out.append(f"#define PQZ_PROOF_SYSTEM_SPLIT_ID {c_bytes(i['pqzl_split'][1])}")
    out.append(f'/* PQZL_TAX_ID = keccak256("{i["pqzl_tax"][0]}"): R_TX_TAX with S = 0 (PTX-21; test tools only) */')
    out.append(f"#define PQZ_PROOF_SYSTEM_TAX_ID {c_bytes(i['pqzl_tax'][1])}")
    out.append(
        f'/* PQZL_TAX_SPLIT_ID = keccak256("{i["pqzl_tax_split"][0]}"): R_TX_TAX with S = 1 (test tools only) */'
    )
    out.append(f"#define PQZ_PROOF_SYSTEM_TAX_SPLIT_ID {c_bytes(i['pqzl_tax_split'][1])}")
    out.append(f'/* R_TX_TAX\'s opTag = keccak256("{TAX_OP}") */')
    out.append(f"#define PQZ_TAX_OP_TAG {c_bytes(keccak256(TAX_OP.encode()))}")
    out.append(
        "/* R_TX_TAX's forms: PQZ_REL_TAX<S><F><A> the ABDLOP code, PQZ_TAX<S><F><A>_STMT the statement bytes */"
    )
    for f in TAX_FORMS:
        n = "%d%d%d" % f
        out.append(f"#define PQZ_REL_TAX{n} 0x{tax_code(f):02x}")
        out.append(f"#define PQZ_TAX{n}_STMT {tax_len(f, 512 * (t['n'] // 64))}")
    out.append("/* the second auditor C (SAU-20 to SAU-25) */")
    out.append(f"#define PQZ_S_AUD2 {s_aud2(name)} /* legs per randomness group of a transfer with both auditors */")
    for k, what in (("aud2", "R_TXM2, R_TX_TAX2 with S = 0"), ("aud2_split", "R_TXS2, R_TX_TAX2 with S = 1")):
        lab, h = i[f"pqzl_{k}"]
        out.append(f'/* PQZL_{k.upper()}_ID = keccak256("{lab}"): {what} */')
        out.append(f"#define PQZ_PROOF_SYSTEM_{k.upper()}_ID {c_bytes(h)}")
    out.append(f"#define PQZ_MAX_PROOF_AUD2 {aud2_max_proof(name)} /* MAX_PROOF of these two ids (owner 2026-12-29) */")
    for op, pre in AUD2_OPS.items():
        out.append(
            f'/* op {op}\'s opTag = keccak256("{pre}") */\n#define PQZ_OP{op}_TAG {c_bytes(keccak256(pre.encode()))}'
        )
    out.append(
        "/* the forms, X (relation, op, code, S, F, A, legs, C's copies, groups, v_f's group, the legs' groups, the legs' windows,\n"
        "   statement bytes); a leg's group and window are the hex digit of its index, leg 0 the lowest */\n"
        "#define PQZ_AUD2_FORMS(X) "
        + " ".join(
            f"X ({f['rel']}, {f['op']}, 0x{f['code']:02x}, {f['S']}, {f['F']}, {f['A']}, {f['legs']}, {f['c']}, {f['groups']}, "
            f"{f['own']}, 0x{sum(g << 4 * j for j, (g, _) in enumerate(f['place'])):x}, "
            f"0x{sum(w << 4 * j for j, (_, w) in enumerate(f['place'])):x}, {f['stmt']})"
            for f in aud2_forms(name)
        )
    )
    out.append(
        "/* what the arrays hold: the largest of the set's generated debit relations */\n#ifdef PQZ_TXM_OVERSIZE"
    )
    for big in (True, False):
        out += [f"#define PQZ_CAP_{k} {v} /* {doc} */" for (k, doc), v in zip(CAPS, capacities(name, big))]
        out.append("#else" if big else "#endif")
    out += ["", "#endif", ""]
    return "\n".join(out)


def rs_text(name):
    t, _, cs = consts(name)
    out = [
        f"//! PQZL parameter set `{name}`: {t['description']}. Generated by `pqz-core/params/sets/gen_set.py`: do not edit.",
        "//! One set per build (cargo features `set-<set>`); `crate::params::set` re-exports it.",
        "#![allow(dead_code)]",
    ]
    for k, v, s, doc in cs:
        if s is not None:
            out.append(f"/// {doc}\npub(crate) const {k}: &str = {s};")
            continue
        ty = (
            "u64"
            if k in U64
            else "i64"
            if k == "DELTA"
            else "u32"
            if k in ("LOG2Q", "MBITS", "CBITS", "EBITS", "BARX")
            else "usize"
        )
        out.append(f"/// {doc}\npub(crate) const {k}: {ty} = {v:_};")
    if not t.get("core_only"):  # pqz-stmt's per-set limits (plan 5h Task 8c part 2)
        mp, mi = limits(name)
        out.append(
            f"/// MAX_PROOF(PQZH id): the precompile's and the PQZH prover's proof limit (set.toml [pqzh_preset] max_proof)\n"
            f"pub(crate) const MAX_PROOF_PQZH: usize = {mp:_};"
        )
        out.append(
            f"/// MAX_INPUT: the precompile input limit of pqz-stmt (set.toml max_input)\npub(crate) const MAX_INPUT: usize = {mi:_};"
        )
        cc = t["pqzl_c"]
        out.append(
            f"/// pqz-ffi's C backend: the prover arena in MiB (set.toml [pqzl_c] prove_arena_mib)\n"
            f"pub(crate) const C_PROVE_ARENA_MIB: usize = {cc['prove_arena_mib']:_};"
        )
        out.append(
            f"/// pqz-ffi's C backend: the largest op 7 M proved in wasm32 (set.toml [pqzl_c] wasm_max_legs)\n"
            f"pub(crate) const C_WASM_MAX_LEGS: usize = {cc['wasm_max_legs']};"
        )
        out.append(
            f"/// whether this set has PQZH (set.toml pqzh): without it pqz-stmt knows no PQZH id (PQZH_ID below is the zero\n"
            f"/// word, never accepted) and pqz-ffi has no PQZH build\npub(crate) const PQZH: bool = {str(bool(t.get('pqzh'))).lower()};"
        )
        if not t.get("pqzh"):
            out.append('/// no PQZH at this set: no label\npub(crate) const PQZH_LABEL: &str = "";')
            out.append(
                "/// no PQZH at this set: the zero word (pqz-stmt refuses it: `PQZH` is false)\npub(crate) const PQZH_ID: [u8; 32] = [0; 32];"
            )
    out.append(
        "/// R_TX_TAX's opTag (PTX-21): (preimage, keccak256(preimage))\n"
        f'pub(crate) const TAX_OP_TAG: (&str, [u8; 32]) = ("{TAX_OP}", [{", ".join(f"0x{x:02x}" for x in keccak256(TAX_OP.encode()))}]);'
    )
    out.append(
        "/// R_TX_TAX's forms (PTX-20): (S, F, A, the ABDLOP code, the statement bytes)\n"
        "pub(crate) const TAX_FORMS: [(bool, bool, bool, u8, usize); 8] = [\n"
        + "".join(
            f"    ({', '.join(str(bool(x)).lower() for x in f)}, 0x{tax_code(f):02x}, {tax_len(f, 512 * (t['n'] // 64)):_}),\n"
            for f in TAX_FORMS
        )
        + "];"
    )
    out.append(
        f"/// legs per randomness group of a transfer with both auditors (SAU-21; set.toml s_aud2)\n"
        f"pub(crate) const S_AUD2: usize = {s_aud2(name)};"
    )
    out.append(
        "/// MAX_PROOF of PQZL_AUD2_ID and PQZL_AUD2_SPLIT_ID (set.toml pqzl_aud2_max_proof, owner 2026-12-29)\n"
        f"pub(crate) const MAX_PROOF_AUD2: usize = {aud2_max_proof(name):_};"
    )
    for nm, what, pre in (
        ("AUD2_OP_TAG", "op 18's opTag (SAU-25)", AUD2_OPS[18]),
        ("TAX_AUD2_OP_TAG", "op 19's opTag (SAU-25)", AUD2_OPS[19]),
        ("AUD2_DISCLOSE_TAG", "C's disclosure (SAU-50), op 5 under PQZL_AUD2_ID", AUD2_DISCLOSE_OP),
    ):
        out.append(
            f"/// {what}: (preimage, keccak256(preimage))\n"
            f'pub(crate) const {nm}: (&str, [u8; 32]) = ("{pre}", [{", ".join(f"0x{x:02x}" for x in keccak256(pre.encode()))}]);'
        )
    low = lambda x: str(bool(x)).lower()  # noqa: E731
    out.append(
        "/// a payment from a balance with the second auditor C (SAU-22 to SAU-24): op 18 or 19; `split` the sender's own group\n"
        "/// (an opening token), `fee` the fee leg, `aud` the state's copies; `place` each leg's (group, window), the window of its\n"
        "/// copies; `own` the group of v_f; `copies` the legs with a copy for C, from leg 0; the ABDLOP code, the statement bytes;\n"
        "/// `opening_only` a form over the set's hint count, taken on an opening token alone (SAU-21)\n"
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct Aud2Form {\n    pub name: &'static str,\n    pub op: u8,\n    pub split: bool,\n"
        "    pub fee: bool,\n    pub aud: bool,\n    pub place: &'static [(usize, usize)],\n"
        "    pub groups: usize,\n    pub own: usize,\n    pub copies: usize,\n    pub code: u8,\n"
        "    pub stmt: usize,\n    pub opening_only: bool,\n}\n"
        f"pub(crate) const AUD2_FORMS: [Aud2Form; {len(AUD2_RELS)}] = [\n"
        + "".join(
            f'    Aud2Form {{ name: "{f["rel"]}", op: {f["op"]}, split: {low(f["S"])}, fee: {low(f["F"])}, aud: {low(f["A"])}, '
            f"place: &{f['place']}, groups: {f['groups']}, own: {f['own']}, copies: {f['c']}, code: 0x{f['code']:02x}, "
            f"stmt: {f['stmt']:_}, opening_only: {low(f['rel'] in OPENING_ONLY.get(name, ()))} }},\n"
            for f in aud2_forms(name)
        )
        + "];"
    )
    for i_, (k, doc) in enumerate(CAPS):
        out.append(
            f"/// {doc}: the largest of the set's generated debit relations, without and with the bench-only R_TXM M = 16\n"
            f"/// (feature `oversize`)\npub(crate) const CAP_{k}: [usize; 2] = {[capacities(name, b)[i_] for b in (False, True)]};"
        )
    pi = pool_ids(name)
    out.append(
        "/// whether this set has the anonymity pool (PQZH and x^3 a permutation of F_q; PQP-51): without it the pool\n"
        f"/// ids are the zero word and the labels empty\npub(crate) const HAS_POOL: bool = {'true' if pi else 'false'};"
    )
    for m in POOL_MATRICES:
        lab, h = pi.get(m, ("", bytes(32)))
        out.append(
            f'/// the pool id label of hashMatrix {m} (PQP-51)\npub(crate) const PQZH_POOL_LABEL_{m.upper()}: &str = "{lab}";'
        )
        out.append(
            f"/// the pool id of hashMatrix {m}: keccak256(PQZH_POOL_LABEL_{m.upper()}) (zero without a pool)\n"
            f"pub(crate) const PQZH_POOL_ID_{m.upper()}: [u8; 32] = [{', '.join(f'0x{x:02x}' for x in h)}];"
        )
    rows = "".join(
        f'    ("{pre}", &[{", ".join(f'("{nm}", {w})' for nm, w, _ in fs)}]),\n'
        for pre, fs in (pool_layouts(load(name)["n"]) if pi else [])
    )
    tags = "".join(
        f'    ("{pre}", [{", ".join(f"0x{x:02x}" for x in keccak256(pre.encode()))}]),\n'
        for pre, _ in pool_layouts(load(name)["n"])
    )
    out.append(
        "/// the 31 pool opTags (PQP-41): (preimage, keccak256(preimage)), at every set\n"
        f"pub(crate) const POOL_OP_TAGS: &[(&str, [u8; 32])] = &[\n{tags}];"
    )
    out.append(
        "/// the pool statements' layouts (core section 7, PQP-40 / PQP-41): per opTag preimage, the ordered (field, bytes)\n"
        "/// from offset 0, the header included; the pool ids' digest rows cover them (Codex C-3). Empty without a pool\n"
        f"pub(crate) const POOL_LAYOUT: &[(&str, &[(&str, usize)])] = &[\n{rows}];"
    )
    pt = pool_tax_ids(name)
    for m in POOL_MATRICES:
        lab, h = pt.get(m, ("", bytes(32)))
        out.append(
            f'/// the tax pool id label of hashMatrix {m} (PPX-11), op 17 only\npub(crate) const PQZH_POOL_TAX_LABEL_{m.upper()}: &str = "{lab}";'
        )
        out.append(
            f"/// the tax pool id of hashMatrix {m}: keccak256(PQZH_POOL_TAX_LABEL_{m.upper()}) (zero without a pool)\n"
            f"pub(crate) const PQZH_POOL_TAX_ID_{m.upper()}: [u8; 32] = [{', '.join(f'0x{x:02x}' for x in h)}];"
        )
    lay = pool_tax_layouts(name) if pt else []
    rows = "".join(
        f'    ("{pre}", [{", ".join(f"0x{x:02x}" for x in keccak256(pre.encode()))}], ({", ".join(str(bool(x)).lower() if i != 1 else str(x) for i, x in enumerate(f[2:]))}),\n'
        f"        &[{', '.join(f'("{nm}", {w})' for nm, w, _ in fs)}]),\n"
        for (pre, fs), f in zip(lay, pool_tax_tags(name))
    )
    out.append(
        "/// the taxed payouts of op 17 at this set (PPX-11, PPX-12, PPX-14): (the opTag's preimage, keccak256 of it, (F the fee\n"
        "/// leg, G the randomness groups, A the auditor), the ordered (field, bytes) from offset 0, the header included). A group\n"
        "/// over the set's hint bound has no row. Empty without a pool\n"
        "#[allow(clippy::type_complexity)]\n"
        f"pub(crate) const POOL_TAX: &[(&str, [u8; 32], (bool, usize, bool), &[(&str, usize)])] = &[\n{rows}];"
    )
    for kind, f, what in (
        ("AUD2", pool_aud2_ids, "ops 20 and 21"),
        ("TAX_AUD2", pool_tax_aud2_ids, "op 22"),
    ):
        for m in POOL_MATRICES:
            lab, h = f(name).get(m, ("", bytes(32)))
            out.append(
                f"/// the pool id label of {what}, hashMatrix {m} (SAU-25)\n"
                f'pub(crate) const PQZH_POOL_{kind}_LABEL_{m.upper()}: &str = "{lab}";'
            )
            out.append(
                f"/// the pool id of {what}, hashMatrix {m}: keccak256 of its label (zero without a pool)\n"
                f"pub(crate) const PQZH_POOL_{kind}_ID_{m.upper()}: [u8; 32] = [{', '.join(f'0x{x:02x}' for x in h)}];"
            )
    row = lambda pre, mid, fs: (  # noqa: E731
        f'    ("{pre}", [{", ".join(f"0x{x:02x}" for x in keccak256(pre.encode()))}], {mid}\n'
        f"        &[{', '.join(f'("{nm}", {w})' for nm, w, _ in fs)}]),\n"
    )
    rows = "".join(row(pre, "", fs) for pre, fs in (pool_aud2_layouts(name) if pi else []))
    out.append(
        "/// the payouts with C of ops 20 and 21 (SAU-25, SAU-26): (the opTag's preimage, keccak256 of it, the ordered\n"
        "/// (field, bytes) from offset 0, the header included). Empty without a pool\n"
        "#[allow(clippy::type_complexity)]\n"
        f"pub(crate) const POOL_AUD2: &[(&str, [u8; 32], &[(&str, usize)])] = &[\n{rows}];"
    )
    rows = "".join(
        row(
            pre,
            f"&[{', '.join(str(len(g)) for g in groups)}], {low(U)}, {low(f'{nm}-{flags}' in OPENING_ONLY.get(name, ()))},",
            fs,
        )
        for (pre, fs), (nm, flags, groups, U) in (
            zip(pool_tax_aud2_layouts(name), pool_tax_aud2_tags(name)) if pi else []
        )
    )
    out.append(
        "/// the taxed payouts with C of op 22 at this set, a closed list (SAU-28): (the opTag's preimage, keccak256 of it, the\n"
        "/// legs of each randomness group in leg order, A the state's copy, opening-only: over the set's hint count, taken on an\n"
        "/// opening token alone and never served by the precompile; the ordered (field, bytes) from offset 0). Empty without a pool\n"
        "#[allow(clippy::type_complexity)]\n"
        f"pub(crate) const POOL_TAX_AUD2: &[(&str, [u8; 32], &[usize], bool, bool, &[(&str, usize)])] = &[\n{rows}];"
    )
    for sys_, (lab, h) in ids(name).items():
        out.append(
            f'/// {sys_.upper()}\'s proofSystemId label (set.toml {sys_}_id)\npub(crate) const {sys_.upper()}_LABEL: &str = "{lab}";'
        )
        out.append(
            f"/// {sys_.upper()}'s proofSystemId: keccak256({sys_.upper()}_LABEL)\n"
            f"pub(crate) const {sys_.upper()}_ID: [u8; 32] = [{', '.join(f'0x{x:02x}' for x in h)}];"
        )
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- the LaZer codegen specs (was the set's gen_pa.py)
def specs(name):
    """the 42 <rel>_params.sage of the set: the production shapes of n2048-kmax1024 (pqzl/params/*.sage), the bit widths
    and norm bounds of the set, log2q rounded down as pqzl/params/n-study/gen_specs.py (LaZer's D loop hangs otherwise),
    pqz_delta / kmlwe_min from set.toml (e_s1's results; no kmlwe_min = LaZer's default hiding rank)."""
    t, b, cs = consts(name)
    N, K_MAX, Q = t["n"], t["k_max"], t["q"]
    k, bs, be, m, eb = N // 64, b["bs"], b["be"], b["m"], b["e_bits"] + 1
    tx_bits = 64 + 64 + 16 * m + 15 * (m - 3) + 16 * eb  # d, d', M_i, c_i + 64, e_T + 2^(eb-1)
    blk = f"{bs}^2 + {be}^2"
    log2q = Q.bit_length() if math.log2(Q) > Q.bit_length() - 0.01 else Q.bit_length() - 1
    head0 = (
        f"# Set {name} (pqz-core/params/sets/{name}/set.toml; generated by pqz-core/params/sets/gen_set.py: do not "
        f"edit):\n# n = {N} (k = {k}), q = {Q} (2^{math.log2(Q):.3f}, prime, q = 9 mod 16), Delta = {b['D']}, "
        f"beta_s = {bs}, beta_e = {be},\n# K_MAX = {K_MAX:,}: M_i {m} bits, carries {m - 3} bits (c_i + 64), "
        f"e_T / e' + 2^{eb - 1} in {eb} bits.\n"
        f"# pqz_delta / kmlwe_min: set.toml (checked by e_s1: MSIS beta >= 450, hiding MLWE uSVP and dual_hybrid >= 450).\n"
    )
    kml = f"kmlwe_min = {t['kmlwe_min']}\n" if "kmlwe_min" in t else ""
    out = {}

    # the nprime = 1 filler's l2 bound, derived from what the filler is (review R0-C2, fix round m10): s[0] has 64
    # coefficients in [-1, 1] (CBD(1)), so ||s[0]||_2 <= isqrt(64 * 1^2) = 8; an e2 block is bounded by its exact-l2
    # proof, BETA_2 (set constants)
    beta_2 = next(v for k_, v, *_ in cs if k_ == "BETA_2")
    FILL = {
        "s0": ("s[0]: 64 coefficients in [-1, 1], l2 <= %d" % math.isqrt(64 * 1**2), math.isqrt(64 * 1**2)),
        "e2": (f"|coefficients| <= 20, l2 <= {beta_2} (its exact-l2 block)", beta_2),
    }

    def spec(rel, what, ks, Bs, e2, bits, bprime, filler):
        # LaZer's codegen reads Bprime as the l2 bound alpha4 of the filler (stdev4 = gamma4 sqrt(337) alpha4; bimodal z4
        # is exact only for ||R' s4|| <= sqrt(337) alpha4): it must bound the filler's l2 norm (review R0-C2)
        pre, kind = filler
        desc, l2 = FILL[kind]
        filler = pre + desc
        assert bprime >= l2, f"{name} {rel}: Bprime {bprime} below the filler's l2 bound {l2}"
        nbin = math.ceil(bits / 64) if bits else 0
        m1 = len(ks) * k + e2 + nbin
        alpha = " + ".join(
            x
            for x in (
                f"{len(ks) // 2} * ({blk})" if len(ks) > 2 else blk,
                f"{e2} * 64^2" if e2 else "",
                f"{nbin} * 64" if nbin else "",
            )
            if x
        )
        n = ", ".join([str(k)] * len(ks) + ["1"] * e2)
        B = ", ".join([str(x) for x in Bs] + ["64"] * e2)
        out[rel] = (
            f"# {what}\n" + head0 + f'pqz_verbose = 1\nname = "pqz_{rel}"\nq_fixed = {Q}\npqz_L = 4\nlog2q = {log2q}\n'
            f"pqz_delta = {t['pqz_delta']}\n{kml}d = 64\n\n"
            f"m1 = {m1}\nalpha = sqrt({alpha})\nl = 0\n\nnbin = {nbin}\nn = [{n}]\nB = [{B}]\n\n"
            f"# LaZer's tbox needs nprime > 0: a one-poly approximate l_inf proof as filler ({filler}).\n"
            f"nprime = 1\nBprime = {bprime}\n"
        )

    def debit(G):
        return [k] * (2 + 2 * G), [bs, be] * (1 + G)

    s0 = ("", "s0")
    spec("reg", f"R_REG pk = A s + e; s1 = s, e ({k} polys each)", [k, k], [bs, be], 0, 0, 8, s0)
    ks, Bs = debit(1)
    spec(
        "tx",
        f"R_TX: s_f, e_f, r, e1 ({k} polys each), e2_t, e2_f, e2_a; {tx_bits} bits (d 64, d' 64, M 16x{m}, "
        f"c 15x{m - 3}, e_T 16x{eb})",
        ks,
        Bs,
        3,
        tx_bits,
        64,
        ("e2_t, ", "e2"),
    )
    spec("tx0", f"R_TX0 (auditor off): R_TX without e2_a; {tx_bits} bits", ks, Bs, 2, tx_bits, 64, ("e2_t, ", "e2"))
    # PQZL_SPLIT_ID's op 1 (three-key spec K3-0004, CTR-PQZ-0004's split randomness): the leg's (r, e1) for u, v_t, v_a and
    # the sender's own (r_f, e1_f) for u_f, v_f; two randomness groups, the bits of R_TX
    ks2, Bs2 = debit(2)
    spec(
        "txs",
        f"R_TXS: s_f, e_f, r, e1, r_f, e1_f ({k} polys each), e2_t, e2_f, e2_a; {tx_bits} bits (as R_TX)",
        ks2,
        Bs2,
        3,
        tx_bits,
        64,
        ("e2_t, ", "e2"),
    )
    spec(
        "txs0", f"R_TXS0 (auditor off): R_TXS without e2_a; {tx_bits} bits", ks2, Bs2, 2, tx_bits, 64, ("e2_t, ", "e2")
    )
    spec(
        "burn",
        f"R_BURN / REFRESH: s_f, e_f, r, e1, e2_f; {tx_bits - 64} bits (d public)",
        ks,
        Bs,
        1,
        tx_bits - 64,
        64,
        ("e2_f, ", "e2"),
    )
    spec("ds", f"R_DS: s1 = r, e1 ({k} polys each), e2_t", [k, k], [bs, be], 1, 0, 64, ("e2_t, ", "e2"))
    spec(
        "dr",
        f"R_DR: s1 = s, e ({k} polys each), e'_i + 2^{eb - 1} in {eb} bits ({16 * eb} bits)",
        [k, k],
        [bs, be],
        0,
        16 * eb,
        8,
        s0,
    )
    for M in (2, 4, 8, 16):
        bits = tx_bits - 64 + 64 * M
        for aud in (1, 0):
            sg = t["s_aud"] if aud else 4  # owner 2026-10-25: s_aud legs per group with the auditor, 4 without
            G = -(-M // sg)
            ks, Bs = debit(G)
            e2 = M + 1 + aud * M
            rel = f"txm{M}" + ("" if aud else "0")
            what = (
                f"R_TXM M = {M}, G = {G} randomness group(s) of <= {sg} legs, auditor {'on' if aud else 'off'}: s_f, "
                f"e_f, (r_g, e1_g) x {G}, e2_j, e2_f"
                + (", e2_{a,j}" if aud else "")
                + f"; {e2} e2 blocks, {bits} bits"
                + ("; OVERSIZE (bench builds only, -DPQZ_TXM_OVERSIZE)" if M == 16 else "")
            )
            spec(rel, what, ks, Bs, e2, bits, 64, ("e2_0, the first leg's noise, ", "e2"))
    # R_TX_TAX (PTX-0023): R_TXM with the legs payee, tax account [, fee payee] in two groups (payment, fee) and, with S = 1,
    # the sender's own group last, as R_TXS; the bound rows' digits and carries after R_TXM's bits
    for form in TAX_FORMS:
        S, F, A = form
        legs, G = 2 + F, 1 + F + S
        bits = tx_bits - 64 + 64 * legs + TAX_BITS[F]
        ks, Bs = debit(G)
        e2 = legs + 1 + A * legs
        what = (
            f"R_TX_TAX S = {S}, F = {F}, A = {A}: s_f, e_f, (r, e1) of the payment group"
            + (", of the fee group" if F else "")
            + (", the sender's (r_f, e1_f)" if S else "")
            + f"; e2_N, e2_T{', e2_F' if F else ''}, e2_f"
            + (", one e2_a per leg" if A else "")
            + f"; {e2} e2 blocks, {bits} bits ({TAX_BITS[F]} of the bound rows)"
        )
        spec(tax_rel(form), what, ks, Bs, e2, bits, 64, ("e2_N, the first leg's noise, ", "e2"))
    # the payments with C (SAU-0022 to SAU-0024): the twin's witness with C's e2 last of the e2 blocks
    for f in aud2_forms(name):
        legs, G, A = f["legs"], f["groups"], f["A"]
        bits = tx_bits - 64 + 64 * legs + (TAX_BITS[f["F"]] if f["op"] == 19 else 0)
        ks, Bs = debit(G)
        e2 = legs * (1 + A) + 1 + f["c"]
        kind = "R_TX_TAX2" if f["op"] == 19 else "R_TXS2" if f["S"] else "R_TXM2"
        what = (
            f"{kind} (SAU-22 to SAU-24), {legs} leg(s), state's auditor {'on' if A else 'off'}: s_f, e_f, (r_g, e1_g) x {G}, "
            f"e2 of the legs, e2_f{', of the state copies' if A else ''}, of C's {f['c']}; {e2} e2 blocks, {bits} bits"
        )
        spec(f["rel"], what, ks, Bs, e2, bits, 64, ("e2_0, the first leg's noise, ", "e2"))
    return out


# ---------------------------------------------------------------- set.json and PqzSet.sol
def lengths(k, pack):
    """the statement / object byte lengths of pqz-stmt for k polys per vector (n2048-kmax1024: k = 32); the bundle `R` in
    the stored form, every part's be8 lanes as `pack` = PACK_BITS bits (CTR-PQZ-0023; early audit 2026-12-02 PQH-2)"""
    pk, v, h = 512 * k, 128, 640
    pkp, vp = pk // 8 * pack // 8, v // 8 * pack // 8
    return {
        "pk": pk,
        "v": v,
        "ct": pk + v,
        "header": h,
        "stmt": {
            "TRANSFER": h + 5 * pk + 4 * v,
            "TRANSFER0": h + 4 * pk + 3 * v,
            "BURN": h + 3 * pk + 2 * v,
            "REFRESH": h + 3 * pk + 2 * v,
            "REGISTER": 96 + pk,
            "DISCLOSE-SENDER": 288 + 2 * pk + v,
            "DISCLOSE-RECEIVER": 288 + 2 * pk + v,
            "DISCLOSE-AUDITOR": 288 + 2 * pk + v,
            # PQZL_SPLIT_ID's op 1 (three-key spec K3-0004): TRANSFER / TRANSFER0 with u_f appended
            "TRANSFER-SPLIT": h + 6 * pk + 4 * v,
            "TRANSFER-SPLIT0": h + 5 * pk + 3 * v,
        },
        # R_TX_TAX's eight forms (PTX-0020), by S, F, A
        "tax": {"S%dF%dA%d" % f: tax_len(f, pk) for f in TAX_FORMS},
        "bundle": 16 + pkp + 2 * vp + 32,
        "bundle0": 16 + pkp + vp + 32,
    }


def json_text(name):
    t, b, cs = consts(name)
    c = {k.lower(): v for k, v, s, d in cs if s is None}
    j = (
        {
            "set": name,
            "description": t["description"],
            "approval": t["approval"],
            "core_only": t.get("core_only", False),
            "pqzh": t.get("pqzh", False),
            "pqz_delta": t["pqz_delta"],
            "kmlwe_min": t.get("kmlwe_min"),
            "d": 64,
        }
        | c
        | {
            "e": 2 ** (c["ebits"] - 1),
            "b_fresh": 2 * c["beta_e"] * c["beta_s"] + c["beta_2"],
            "pack_bits": pack_bits(t["q"]),
            "lengths": lengths(c["k"], pack_bits(t["q"])),
        }
    )
    if not t.get("core_only"):
        j["max_proof_pqzh"], j["max_input"] = limits(name)
    for sys_, (lab, h) in ids(name).items():
        j[f"{sys_}_label"], j[f"{sys_}_id"] = lab, h.hex()
    j["tax_op"] = [TAX_OP, keccak256(TAX_OP.encode()).hex()]
    tag = lambda pre: [pre, keccak256(pre.encode()).hex()]  # noqa: E731
    j["s_aud2"], j["max_proof_aud2"] = s_aud2(name), aud2_max_proof(name)
    j["aud2_ops"] = {str(op): tag(pre) for op, pre in AUD2_OPS.items()} | {"5": tag(AUD2_DISCLOSE_OP)}
    j["relations"] = len(ALL_RELS)  # the codegen specs of the set (e_s0_set.py's expected count)
    j["aud2_forms"] = {f["rel"]: {k: v for k, v in f.items() if k != "rel"} for f in aud2_forms(name)}
    if t.get("pqzh"):
        p = t["pqzh_preset"]
        j["pqzh_preset"] = {"radices": p["radices"], "n": p["n"], "k": p["k"], "t": p["t"], "ell": p["k"] - p["t"] - 1}
    return json.dumps(j, indent=1) + "\n"


def vec_dir(name):
    """the set's vectors (pqz-ffi vectors/run.sh): smartcontracts/vectors/pqz/ for n2048-kmax1024, else /<set>/"""
    return os.path.join(REPO, "smartcontracts", "vectors", "pqz", *([] if name == N2048 else [name]))


STALE = []  # sets whose vectors carry another id (sol_vectors)
POOL_STALE = []  # sets with a pool whose selftest.json has no digest (pool_selftest)


def pool_selftest_file(name):
    """the pool self-test vectors of `name` (PQP-0051), the input of POOL_SELFTEST"""
    return os.path.join(REPO, "smartcontracts", "vectors", "pqz-pool", name, "selftest.json")


def pool_selftest(name, f=None):
    """op 15's answer at the set (PQP-0051; pqz-pool L0 Task 21; op 13 until the owner's numbering of 2026-12-08): smartcontracts/vectors/pqz-pool/<set>/selftest.json's
    digest, written by pqz-pool-vectors proofs as selftest::pool_digest computes it (keccak256 of its 132-byte preimage:
    pool_kat, merkle_kat, the set's two pool ids, the four results; merkle_kat = keccak256 of the four op 13 answers
    the file records, PQP-0054, the Merkle hash plan's Task 5); the zero word at a set without a pool. A set with a pool whose file has
    no digest yet, or whose preimage carries other pool ids (vectors of an older preset: regenerate them), is stale:
    zero, a warning, and --check fails. A digest that is not keccak256 of its preimage, or a preimage of another
    length, is refused."""
    if not pool_ids(name):
        return bytes(32)
    quiet, f = f is not None, f or pool_selftest_file(name)  # a given file: selfcheck's copies, no warning
    j = {}
    if os.path.exists(f):
        with open(f, encoding="utf-8") as fh:
            j = json.load(fh)

    def stale(why):
        if name not in POOL_STALE:
            POOL_STALE.append(name)
            if not quiet:
                rel = os.path.relpath(f, REPO)
                print(f"gen_set.py: WARNING {name}: {why} in {rel}, POOL_SELFTEST = 0", file=sys.stderr)
        return bytes(32)

    if "digest" not in j:
        return stale("no pool self-test digest")
    pre, d = bytes.fromhex(j["preimage"][2:]), bytes.fromhex(j["digest"][2:])
    ids_ = pool_ids(name)
    assert keccak256(pre) == d, f"{name}: selftest.json's digest is not keccak256 of its preimage"
    assert len(pre) == 132, f"{name}: selftest.json's preimage is not 132 bytes (PQP-51, PQP-54)"
    if pre[64:96] != ids_["mds"][1] or pre[96:128] != ids_["p2"][1]:
        return stale("a pool self-test of other pool ids (PQP-51)")
    # PQP-0054 "The self-test": merkleKat is keccak256 of the four recorded op 13 answers, in this order
    a = j.get("merkleAnswers", {})
    ans = [bytes.fromhex(a.get(k, "0x")[2:]) for k in ("appendMds", "appendP2", "pathMds", "pathP2")]
    assert [len(x) for x in ans] == [128, 128, 2048, 2048], f"{name}: selftest.json's op 13 answers' lengths (PQP-54)"
    mk = bytes.fromhex(j["merkleKat"][2:])
    assert keccak256(b"".join(ans)) == mk, (
        f"{name}: selftest.json's merkleKat is not keccak256 of its four op 13 answers (PQP-54)"
    )
    # L0 review V-9: the pin a correct verifier answers: poolKat, merkleKat, the two ids, the results 1, 0, 1, 0
    assert j.get("results") == [1, 0, 1, 0], f"{name}: selftest.json's results are not [1,0,1,0] (PQP-51)"
    want = bytes.fromhex(j["poolKat"][2:]) + mk + ids_["mds"][1] + ids_["p2"][1] + bytes([1, 0, 1, 0])
    assert pre == want, f"{name}: selftest.json's preimage is not poolKat, merkleKat, the pool ids and 1,0,1,0 (PQP-51)"
    return d


def sol_vectors(name):
    """(SELFTEST, PROBE_PQZL, PROBE_PQZH) of the set's vectors: selftest.json's hash, and keccak256(psid || message ||
    pk || proof) of the self-test's R_REG vector (statement_register.json row 0, proof_<sys>.json row 4 REGISTER) per
    proof system, PqzKeyVerifier's pinned probe. Zero words where the set has no vectors (yet) or no PQZH."""
    d, z = vec_dir(name), bytes(32)
    if not os.path.exists(os.path.join(d, "selftest.json")):
        # a set with vectors (not core_only) whose vectors are absent: zero pins, and --check fails (core-l0 PQP-0002)
        if not load(name).get("core_only") and name not in STALE:
            STALE.append(name)
            print(
                f"gen_set.py: WARNING {name}: no vectors at {os.path.relpath(d, REPO)}, PqzSet.sol SELFTEST / PROBE_* = 0 "
                f"until `make.sh {name} vectors`",
                file=sys.stderr,
            )
        return z, z, z
    rd = lambda f: json.load(open(os.path.join(d, f), encoding="utf-8"))  # noqa: E731
    st = bytes.fromhex(rd("statement_register.json")["rows"][0]["stmt"])
    # each proof system's vectors under its id: the statements' PQZL id, and every proof_<sys>.json's proof_system_id
    # (review 3w u5-7: a PQZH bump alone left a probe over a proof never made under the new id)
    other = [
        s.upper()
        for s, (_, h) in ids(name).items()
        if s in ("pqzl", "pqzh")
        and ((s == "pqzl" and st[32:64] != h) or rd(f"proof_{s}.json")["proof_system_id"] != h.hex())
    ]
    if other:
        # the vectors are another id's (an id bump before `make.sh <set> vectors`): no hashes yet, never silently
        # (review R0 fix round m12): a warning here, and main() fails --check
        if name not in STALE:
            STALE.append(name)
            print(
                f"gen_set.py: WARNING {name}: its vectors carry another {' / '.join(other)} id, PqzSet.sol SELFTEST / "
                f"PROBE_* = 0 until `make.sh {name} vectors`",
                file=sys.stderr,
            )
        return z, z, z
    out = [bytes.fromhex(rd("selftest.json")["hash"])]
    for sys_ in ("pqzl", "pqzh"):
        if sys_ not in ids(name):
            out.append(z)
            continue
        row = rd(f"proof_{sys_}.json")["rows"][4]
        assert row["form"] == "REGISTER", f"{name}: proof_{sys_}.json row 4 is {row['form']}"
        out.append(keccak256(ids(name)[sys_][1] + st[64:] + bytes.fromhex(row["proof"])))
    return tuple(out)


def pack_bits(q):
    """ceil(log2 q) by integer arithmetic (review R2-C4: a float log2 rounds q just above a power of two down): q is a
    prime, not a power of two, so it is q's bit length"""
    b = q.bit_length()
    assert 2 ** (b - 1) < q < 2**b
    return b


def acc_words(name):
    """the slots of a materialised `acc` under P46 (owner 2026-10-21): CT / 32 words of four coefficients, each word
    packed into 4 * PACK_BITS / 8 bytes (PACK_BITS = ceil(log2 q), even at every set), in 32-byte slots"""
    t = load(name)
    pack = pack_bits(t["q"])
    assert pack % 2 == 0, f"{name}: PACK_BITS {pack} is odd (a packed word would not be whole bytes)"
    return -(-lengths(t["n"] // 64, pack)["ct"] // 32 * pack // 2 // 32)


def roll_max(name):
    """set.toml roll_max: the contracts' ROLL_MAX (plan 5h D8, Review Focus 5; measured per set in Task 8d part 2b by
    smartcontracts/evm/test/pqz/PqzStateGas.t.sol; on both relay paths since its fix round). A multiple of 16, below K_MAX, and a rollover's 64-bit lanes hold
    ROLL_MAX + 1 terms of at most q - 1: (ROLL_MAX + 1) q < 2^64."""
    t = load(name)
    r, q = t["roll_max"], t["q"]
    assert 0 < r < t["k_max"] and r % 16 == 0, f"{name}: roll_max {r} is not a positive multiple of 16 below K_MAX"
    assert (r + 1) * q < 2**64, f"{name}: roll_max {r}: (ROLL_MAX + 1) q >= 2^64 (lane overflow, Review Focus 5)"
    return r


def debit_min_gas(name):
    """set.toml debit_min_gas: at least the cheapest built PQZL debit form's full relayed regular gas on the costlier relay
    path, rounded up to 1,000 (review2 T2, C0-5; owner 2026-11-12 option (b)); the UA registry bounds a PQZ holder's
    worst-case authorization + this by 2^24 (EIP-7825)."""
    g = load(name)["debit_min_gas"]
    assert 0 < g < 2**24, f"{name}: debit_min_gas {g} is not in (0, 2^24)"
    return g


def debit_retention_gas(name):
    """set.toml debit_retention_gas (owner 2026-12-31, CTR-UA-0016 / CTR-PQZ-0012): the gap between the debit bound's
    one-frame hold ``w + w/63`` and the holder's check nested in the relayed debit's frames (the largest holder cost that
    runs on a chain, the bound's own debit form), measured at this set, plus the room debit_min_gas has over the measured
    debit, which a debit may use up with no test red (64/63 of it, as the bound counts w), rounded up to 1,000. The figures
    of the run stand beside it ([debit_retention_run]): one made at another debit_min_gas is stale and refused by name. Its
    own key, in the bound's line 1 only. Contract-only: in PqzSet.sol and SET_DIGEST, outside the id-digest rows."""
    t = load(name)
    g, debit, run = t["debit_retention_gas"], debit_min_gas(name), t["debit_retention_run"]
    assert run["at_debit_min_gas"] == debit, (
        f"{name}: debit_retention_gas is stale: measured at debit_min_gas {run['at_debit_min_gas']}, now {debit}; "
        "measure the debit's edge on a chain copy again"
    )
    room = debit - run["measured_debit_gas"]
    assert room >= 0, f"{name}: debit_min_gas {debit} is under the measured debit {run['measured_debit_gas']}"
    want = -(-(run["measured_retention_gas"] - (-room * 64 // 63)) // 1_000) * 1_000
    assert g == want, f"{name}: debit_retention_gas {g} is not {want}, its run's term and the debit's room rounded up"
    assert isinstance(g, int) and 0 <= g < 2**24 and g % 1_000 == 0, (
        f"{name}: debit_retention_gas {g!r} is not a multiple of 1,000 in [0, 2^24)"
    )
    return g


# REST of the OFFCHAIN verifier's bound, line 1 (controller 2026-12-19, re-review R2-1 ruling 3): the measured maximum +
# the measured retention gap + the margin, three named numbers; REST_FLOOR, line 2, one
REST_PARTS = ("verifier_rest_measured_gas", "verifier_retention_gas", "verifier_rest_margin_gas")
REST_KEYS = REST_PARTS + ("verifier_rest_floor_gas",)


def verifier_rest_gas(name, key=None):
    """REST = set.toml verifier_rest_measured_gas + verifier_retention_gas + verifier_rest_margin_gas (key None), or one
    key of REST_KEYS. verifier_rest_measured_gas / verifier_rest_floor_gas (CTR-PQZ-0028's Change of 2026-12-16, ruling
    R1, controller call T24c-2): over the verdict-carrying entries of an OFFCHAIN token at the set, the largest standard
    term (15,000 + calldata 4 / 16 + execution) and the largest EIP-7976 floor term (15,000 + 64 per calldata byte) of the
    full relayed transaction, each rounded up to 1,000. verifier_retention_gas: the measured gap between line 1 and the
    largest verifier cost the dearest entry runs with on a chain (offered 2^24 regular and ample state gas);
    verifier_rest_margin_gas: the stated margin (re-review R2, controller 2026-12-19). The bound: W + W/63 + 5,000 + REST
    + 21 A <= cap and REST_FLOOR + 64 A <= cap. Contract-only: in PqzSet.sol and SET_DIGEST, outside the id-digest rows."""
    if key is None:
        return sum(verifier_rest_gas(name, k) for k in REST_PARTS)
    assert key in REST_KEYS, key
    g = load(name)[key]
    assert isinstance(g, int) and 0 <= g < 2**24 and g % 1_000 == 0, (
        f"{name}: {key} {g!r} is not a multiple of 1,000 in [0, 2^24)"
    )
    assert g > 0 or key == "verifier_retention_gas", f"{name}: {key} is 0"
    return g


def sol_text(name):
    t, b, cs = consts(name)
    c = {k: v for k, v, s, d in cs if s is None}
    pack = pack_bits(t["q"])
    ln = lengths(c["K"], pack)
    u = lambda x: f"{x:_}"  # noqa: E731
    rows = [
        ("N", c["N"], "ring dimension n = k d"),
        ("K", c["K"], "polys per key / ciphertext vector u"),
        ("Q", c["Q"], "the modulus"),
        ("DELTA", c["DELTA"], f"floor(q / 2^{c['MBITS'] + 2})"),
        ("K_MAX", c["K_MAX"], "credits per account between refreshes"),
        ("LOG2Q", c["LOG2Q"], "ceil(log2(q - 1))"),
        (
            "PACK_BITS",
            pack,
            "stored-blob packing width ceil(log2 q) (P46 ruling, owner 2026-10-21; built in plan 5h Task 8d part 2)",
        ),
        ("S_AUD", c["S_AUD"], "legs per randomness group of an audited op 7 (R0-1; groups of 4 without the auditor)"),
        (
            "ROLL_MAX",
            roll_max(name),
            "entries per rollover: the largest multiple of 16 whose relayed rollover stays under 0.75 * 2^24 on both relay paths, mtxExecute and uaExecute (set.toml roll_max)",
        ),
        (
            "PQZ_DEBIT_MIN_GAS",
            debit_min_gas(name),
            "at least the cheapest built PQZL debit form (burn 1), full relayed regular gas on the costlier relay path, uaExecute, rounded up to 1,000 (set.toml debit_min_gas; the UA registry's PQZ holder bound)",
        ),
        (
            "PQZ_DEBIT_RETENTION_GAS",
            debit_retention_gas(name),
            "the UA registry's PQZ holder bound, line 1 only, beside PQZ_DEBIT_MIN_GAS: the gap between its one-frame hold and the holder's check nested in the relayed debit, measured at this set, plus the room of PQZ_DEBIT_MIN_GAS, rounded up to 1,000 (set.toml debit_retention_gas; owner 2026-12-31)",
        ),
        (
            "PQZ_VERIFIER_REST_GAS",
            verifier_rest_gas(name),
            "REST of the OFFCHAIN verifier's bound, its line 1 (CTR-PQZ-0028, 2026-12-16; T24c-2; re-review R2-1): PQZ_VERIFIER_REST_MEASURED_GAS + PQZ_VERIFIER_RETENTION_GAS + PQZ_VERIFIER_REST_MARGIN_GAS",
        ),
        (
            "PQZ_VERIFIER_REST_MEASURED_GAS",
            verifier_rest_gas(name, "verifier_rest_measured_gas"),
            "the largest standard term (15,000 intrinsic + calldata 4 / 16 + execution) of a verdict-carrying entry's full relayed transaction, rounded up to 1,000 (set.toml verifier_rest_measured_gas)",
        ),
        (
            "PQZ_VERIFIER_RETENTION_GAS",
            verifier_rest_gas(name, "verifier_retention_gas"),
            "the measured gap between line 1 and the largest verifier cost the dearest entry runs with on a chain, rounded up to 1,000 (set.toml verifier_retention_gas)",
        ),
        (
            "PQZ_VERIFIER_REST_MARGIN_GAS",
            verifier_rest_gas(name, "verifier_rest_margin_gas"),
            "the stated margin of REST (re-review R2, controller 2026-12-19; set.toml verifier_rest_margin_gas)",
        ),
        (
            "PQZ_VERIFIER_REST_FLOOR_GAS",
            verifier_rest_gas(name, "verifier_rest_floor_gas"),
            "REST_FLOOR of the OFFCHAIN verifier's bound, its line 2 (CTR-PQZ-0028, 2026-12-16; T24c-2): the largest EIP-7976 floor term (15,000 intrinsic + 64 per calldata byte) of a verdict-carrying entry's full relayed transaction, rounded up to 1,000 (set.toml verifier_rest_floor_gas)",
        ),
        ("PK", ln["pk"], "pk / u bytes (k polys x 64 be8)"),
        ("V", ln["v"], "v bytes (16 be8)"),
        ("CT", ln["ct"], "ciphertext u || v bytes"),
        ("STMT_TRANSFER", ln["stmt"]["TRANSFER"], "op 1 statement, auditor on"),
        ("STMT_TRANSFER0", ln["stmt"]["TRANSFER0"], "op 1 statement, auditor off"),
        (
            "STMT_TRANSFER_SPLIT",
            ln["stmt"]["TRANSFER-SPLIT"],
            "op 1 statement under PQZL_SPLIT_ID (R_TXS, u_f appended; K3-4), auditor on",
        ),
        ("STMT_TRANSFER_SPLIT0", ln["stmt"]["TRANSFER-SPLIT0"], "op 1 statement under PQZL_SPLIT_ID, auditor off"),
        ("STMT_BURN", ln["stmt"]["BURN"], "op 2 statement (burn / refresh)"),
        ("STMT_REGISTER", ln["stmt"]["REGISTER"], "op 3 statement"),
        ("STMT_DISCLOSE", ln["stmt"]["DISCLOSE-SENDER"], "op 4 / 5 statement"),
        *(
            (
                "STMT_TRANSFER_TAX_%d%d%d" % f,
                tax_len(f, ln["pk"]),
                "R_TX_TAX statement (PTX-20), S = %d (an opening token), F = %d (a fee leg), A = %d (the auditor)" % f,
            )
            for f in TAX_FORMS
        ),
        (
            "S_AUD2",
            s_aud2(name),
            "legs per randomness group of a transfer with the state's auditor and the second auditor (SAU-21); S_AUD with the second auditor alone",
        ),
        *(
            (
                "STMT_AUD2_SPLIT%d" % f["A"],
                f["stmt"],
                "op 18 statement under PQZL_AUD2_SPLIT_ID (R_TXS2, SAU-23), A = %d (the state's auditor)" % f["A"],
            )
            for f in aud2_forms(name)
            if f["op"] == 18 and f["S"]
        ),
        *(
            (
                "STMT_TAX_AUD2_%d%d%d" % (f["S"], f["F"], f["A"]),
                f["stmt"],
                "R_TX_TAX2 statement (SAU-24), S = %d (an opening token), F = %d (a fee leg), A = %d (the state's auditor)"
                % (f["S"], f["F"], f["A"])
                + (", in two groups: the second u is `uTax`" if f["place"][1] == (1, 0) else ""),
            )
            for f in aud2_forms(name)
            if f["op"] == 19
        ),
        ("BUNDLE", ln["bundle"], "the bundle R (stored form, CTR-PQZ-23), auditor on"),
        ("BUNDLE0", ln["bundle0"], "the bundle R (stored form), auditor off"),
    ]
    out = [
        "// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0",
        "pragma solidity ^0.8.24;",
        "",
        f"/// @title PqzSet: the PQZ parameter set `{name}` ({t['description']})",
        "/// @notice Generated by pqz-core/params/sets/gen_set.py from the set's set.toml: do not edit. One set per build",
        "/// (owner 2026-10-21): `PQZ_SOL_INSTALL=1 pqz-core/params/sets/make.sh <set> sol` writes this file; every PQZ",
        f"/// contract reads its set from it (plan 5h Task 8d part 2). The committed one is {CONTRACTS}; another set's",
        "/// build: smartcontracts/evm/script/pqz/at-set.sh <set> (installs, runs forge, restores).",
        "library PqzSet {",
        f'    string internal constant NAME = "{name}";',
    ]
    for k, v, doc in rows:
        out.append(f"    /// {doc}\n    uint256 internal constant {k} = {u(v)};")
    # group 3h (pqz-proof-path spec §2.2, plan T58): a debit record's 16-bit `deltaP`. A first debit's `p` reaches K_MAX - 1 by
    # the units rule (a later one's p - p_prev K_MAX - 2), so the bound is K_MAX - 1; a `uint16` literal: a set beyond it
    # fails to compile (solc refuses the conversion) instead of wrapping
    out.append(
        "    /// the largest `deltaP` of a PQZ debit record, K_MAX - 1 (a first debit's p; later debits K_MAX - 2): a uint16, so a\n"
        "    /// set whose K_MAX - 1 exceeds 65,535 fails the build\n"
        f"    uint16 internal constant DELTA_P_MAX = {u(c['K_MAX'] - 1)};"
    )
    i = ids(name)
    lab, h = i["pqzl"]
    out.append(
        f'    /// PQZL\'s proofSystemId: keccak256("{lab}")\n    bytes32 internal constant PQZL_ID = 0x{h.hex()};'
    )
    lab, h = i["pqzl_split"]
    out.append(
        f"    /// PQZL_SPLIT_ID, the id of opening tokens (pqzOpening; R_TXS split randomness; OFFCHAIN only, never the\n"
        f'    /// precompile\'s): keccak256("{lab}")\n    bytes32 internal constant PQZL_SPLIT_ID = 0x{h.hex()};'
    )
    for sys_, what in (("pqzl_tax", "S = 0"), ("pqzl_tax_split", "S = 1, an opening token; never the precompile's")):
        lab, h = i[sys_]
        out.append(
            f'    /// {sys_.upper()}_ID, the id of R_TX_TAX\'s forms with {what} (PTX-21): keccak256("{lab}")\n'
            f"    bytes32 internal constant {sys_.upper()}_ID = 0x{h.hex()};"
        )
    out.append(
        f'    /// R_TX_TAX\'s opTag, word 0 of its statement: keccak256("{TAX_OP}")\n'
        f"    bytes32 internal constant TAX_OP_TAG = 0x{keccak256(TAX_OP.encode()).hex()};"
    )
    for sys_, what in (
        ("pqzl_aud2", "the payments with the second auditor on a token without the opening, and its disclosure"),
        ("pqzl_aud2_split", "the payments with the second auditor on an opening token; never the precompile's"),
    ):
        lab, h = i[sys_]
        out.append(
            f'    /// {sys_.upper()}_ID, {what} (SAU-25): keccak256("{lab}")\n'
            f"    bytes32 internal constant {sys_.upper()}_ID = 0x{h.hex()};"
        )
    for nm, what, pre in (
        ("AUD2_OP_TAG", "op 18's opTag, the transfer with the second auditor", AUD2_OPS[18]),
        ("TAX_AUD2_OP_TAG", "op 19's opTag, the taxed payment with the second auditor", AUD2_OPS[19]),
        ("AUD2_DISCLOSE_TAG", "the second auditor's disclosure's opTag (op 5, SAU-50)", AUD2_DISCLOSE_OP),
    ):
        out.append(
            f'    /// {what}: keccak256("{pre}")\n'
            f"    bytes32 internal constant {nm} = 0x{keccak256(pre.encode()).hex()};"
        )
    two = any(f["op"] == 19 and f["place"][1] == (1, 0) for f in aud2_forms(name))
    out.append(
        "    /// whether R_TX_TAX2 with both auditors on a token without the opening is in two groups, the payee's leg alone (SAU-24)\n"
        f"    bool internal constant TAX_AUD2_TWO_GROUPS = {'true' if two else 'false'};"
    )
    has = "pqzh" in i
    out.append(
        f"    /// PQZH (Ligero) built at this set (set.toml pqzh; pqz-stmt HAS_PQZH): {'true' if has else 'false: PQZH_ID is the zero word, never accepted'}\n"
        f"    bool internal constant HAS_PQZH = {'true' if has else 'false'};"
    )
    val = bool(t.get("pqzh_value", False))
    assert not val or has, f"{name}: pqzh_value without pqzh"
    out.append(
        "    /// PQZH value tokens (set.toml pqzh_value; owner 2026-10-27, C0-2): `init` refuses PQZH_ID unless true; the holder-kind rule applies\n"
        f"    bool internal constant PQZH_VALUE = {'true' if val else 'false'};"
    )
    lab, h = i["pqzh"] if has else ("none at this set", bytes(32))
    out.append(
        f"    /// PQZH's proofSystemId: {'keccak256("' + lab + '")' if has else lab}\n    bytes32 internal constant PQZH_ID = 0x{h.hex()};"
    )
    pi = pool_ids(name)
    out.append(
        "    /// the anonymity pool at this set (PQZH and x^3 a permutation of F_q; PQP-51): without it the pool ids are\n"
        f"    /// the zero word\n    bool internal constant HAS_POOL = {'true' if pi else 'false'};"
    )
    mw = bool(t.get("pool_merged_withdraw", False))
    out.append(
        "    /// the merged hidden withdraw at this set (set.toml pool_merged_withdraw; PQP-3's clarification of 2026-12-06):\n"
        "    /// contract-only, in SET_DIGEST and outside the id-digest rows (review A-7)\n"
        f"    bool internal constant POOL_MERGED_WITHDRAW = {'true' if mw else 'false'};"
    )
    for m in POOL_MATRICES:
        lab, h = pi.get(m, ("none at this set", bytes(32)))
        out.append(
            f"    /// the pool id of hashMatrix {m}: {'keccak256("' + lab + '")' if pi else lab}\n"
            f"    bytes32 internal constant PQZH_POOL_ID_{m.upper()} = 0x{h.hex()};"
        )
    for m in POOL_MATRICES:
        lab, h = pool_tax_ids(name).get(m, ("none at this set", bytes(32)))
        out.append(
            f"    /// the tax pool id of hashMatrix {m} (op 17 only, PPX-11): {'keccak256("' + lab + '")' if pi else lab}\n"
            f"    bytes32 internal constant PQZH_POOL_TAX_ID_{m.upper()} = 0x{h.hex()};"
        )
    for kind, f, what in (("AUD2", pool_aud2_ids, "ops 20 and 21"), ("TAX_AUD2", pool_tax_aud2_ids, "op 22")):
        for m in POOL_MATRICES:
            lab, h = f(name).get(m, ("none at this set", bytes(32)))
            out.append(
                f"    /// the pool id of {what} with hashMatrix {m} (SAU-25): {'keccak256("' + lab + '")' if pi else lab}\n"
                f"    bytes32 internal constant PQZH_POOL_{kind}_ID_{m.upper()} = 0x{h.hex()};"
            )
    out.append(
        "    /// the precompile's op 15 (OP_POOL_SELFTEST) answer at this set (PQP-51: smartcontracts/vectors/pqz-pool/<set>/\n"
        "    /// selftest.json's digest; 0 at a set without a pool)\n"
        f"    bytes32 internal constant POOL_SELFTEST = 0x{pool_selftest(name).hex()};"
    )
    ctp = ln["ct"] // 32 * pack // 2
    out.append(
        f"    /// keccak256 of the zero ciphertext Trivial(0) packed at PACK_BITS ({ctp:,} zero bytes: a new account's `acc`, P46)\n"
        f"    bytes32 internal constant ZERO_HASH = 0x{keccak256(bytes(ctp)).hex()};"
    )
    sv = sol_vectors(name)
    src = os.path.relpath(vec_dir(name), REPO)
    out.append(
        f"    /// the precompile's OP_SELFTEST answer at this set ({src}/selftest.json hash; 0: no vectors yet)\n"
        f"    bytes32 internal constant SELFTEST = 0x{sv[0].hex()};"
    )
    out.append(
        "    /// keccak256(psid || message || pk || proof) of the self-test's R_REG vector (statement_register.json row 0,\n"
        "    /// proof_<sys>.json row 4): PqzKeyVerifier's pinned probe per proof system (0: no vectors / no PQZH)\n"
        f"    bytes32 internal constant PROBE_PQZL = 0x{sv[1].hex()};\n    bytes32 internal constant PROBE_PQZH = 0x{sv[2].hex()};"
    )
    out.append(
        "    /// the build's set identity (T-26, review 3w u5-4; owner 2026-11-13): keccak256 of the generated constant block,\n"
        "    /// gen_set.py set_digest: every `<type> [internal ]constant <NAME> = <value>;` of this file but SET_DIGEST, in\n"
        "    /// file order, as `<type> <NAME> = <value>` joined by one newline (PQZ_ACC_WORDS included)\n"
        f"    bytes32 internal constant SET_DIGEST = 0x{bytes(32).hex()};"
    )
    out += [
        "",
        "    /// op 7 statement bytes: header || pk_f || pk_0..pk_{M-1} || [pk_a] || T || u_0..u_{G-1} || v_0..v_{M-1} || v_f",
        "    /// || [v_{a,0}..v_{a,M-1}], G = ceil(M / S_AUD) with the auditor, ceil(M / 4) without (pqz-stmt multi_len)",
        "    function multiLen(uint256 m, bool aud) internal pure returns (uint256) {",
        "        uint256 a = aud ? 1 : 0;",
        "        uint256 g = aud ? (m + S_AUD - 1) / S_AUD : (m + 3) / 4; // randomness groups (R0-1)",
        "        return 640 + (1 + m + a + g) * PK + CT + (m + 1 + a * m) * V;",
        "    }",
        "",
        "    /// op 18 statement bytes under PQZL_AUD2_ID (R_TXM2, SAU-22): op 7's with payId after the header, pk_c after the",
        "    /// keys and one v_c per leg; groups of S_AUD2 legs with the state's auditor, of S_AUD without",
        "    function multiAud2Len(uint256 m, bool aud) internal pure returns (uint256) {",
        "        uint256 a = aud ? 1 : 0;",
        "        uint256 s = aud ? S_AUD2 : S_AUD;",
        "        return 672 + (2 + m + a + (m + s - 1) / s) * PK + CT + (2 * m + 1 + a * m) * V;",
        "    }",
        "}",
        "",
        "// The slots of a materialised `acc` under P46 (owner 2026-10-21): CT / 32 words of four coefficients, each packed into",
        "// 4 * PACK_BITS / 8 bytes, in 32-byte slots. At file level: Solidity takes no library member as an array length.",
        f"uint256 constant PQZ_ACC_WORDS = {acc_words(name)};",
        "",
    ]
    s = "\n".join(out)
    return s.replace(f"SET_DIGEST = 0x{bytes(32).hex()};", f"SET_DIGEST = 0x{set_digest(s).hex()};")


# T-26 (review 3w u5-4; owner 2026-11-13 "Đồng ý, gộp 5 lỗi class (b) vào round 3 khoá."): SET_DIGEST names the whole
# generated constant block, so a body module built from an earlier PqzSet.sol of the same set (another id, S_AUD,
# ROLL_MAX, debit bound, vectors) is told apart. The block: every constant declaration of the file (library and file
# level) in file order, SET_DIGEST excluded, each as "<type> <NAME> = <value>" (the value's text as written, digit
# separators included), joined by "\n"; SET_DIGEST = keccak256 of that UTF-8 text.
CONST_RE = re.compile(r"^\s*(\w+) (?:internal )?constant (\w+) = (.+);$", re.M)


def set_digest(sol):
    """keccak256 of the constant block of a PqzSet.sol text (SET_DIGEST excluded)"""
    return keccak256(
        "\n".join(f"{ty} {nm} = {v}" for ty, nm, v in CONST_RE.findall(sol) if nm != "SET_DIGEST").encode()
    )


def digest_ok(sol):
    """whether a PqzSet.sol text's SET_DIGEST is its constant block's (a constant edited without the digest fails)"""
    m = re.search(r"SET_DIGEST = 0x([0-9a-f]{64});", sol)
    return bool(m) and m.group(1) == set_digest(sol).hex()


# ---------------------------------------------------------------- the Rust crates' per-set wiring
BEGIN, END = "# BEGIN gen_set.py sets", "# END gen_set.py sets"


def taplo_line(x, width=120):
    """`key = [a, b, ...]` as taplo 0.9.3 writes it with the root taplo.toml (column_width 120): one line when it fits,
    else one element a line, two spaces in, a trailing comma (scripts/format.sh formats the TOML files)"""
    if len(x) <= width or " = [" not in x or not x.endswith("]"):
        return x
    key, items = x[: x.index(" = [")], x[x.index(" = [") + 4 : -1].split(", ")
    return key + " = [\n" + "".join(f"  {e},\n" for e in items) + "]"


def cargo_block(path, lines):
    """the Cargo.toml text of `path` with the lines between BEGIN and END replaced"""
    s = open(path, encoding="utf-8").read()
    i, j = s.index(BEGIN), s.index(END)
    return s[: s.index("\n", i) + 1] + "".join(taplo_line(x) + "\n" for x in lines) + s[j:]


def wiring():
    """{path: text} of the per-set feature lists (one feature set-<set> per set in every crate that selects one)"""
    ss = sets()
    rs = [s for s in ss if not load(s).get("core_only")]  # sets with pqz-stmt / pqz-ffi (vectors, precompile)
    f = lambda s: "set-" + s  # noqa: E731
    out = {}
    p = os.path.join(CORE, "pqzl", "rust", "Cargo.toml")
    out[p] = cargo_block(p, [f"{f(s)} = []" for s in ss])
    p = os.path.join(CORE, "pqzl", "rust", "wasm", "Cargo.toml")
    out[p] = cargo_block(p, [f'{f(s)} = ["pqzl/{f(s)}"]' for s in ss])
    p = os.path.join(CORE, "stmt", "Cargo.toml")
    out[p] = cargo_block(p, [f"{f(s)} = []" for s in rs])
    p = os.path.join(CORE, "ffi", "Cargo.toml")
    out[p] = cargo_block(
        p,
        [
            f'{f(s)} = ["pqz-stmt/{f(s)}", "pqzl?/{f(s)}"'
            + (f', "pqzh-ligero?/{f(s)}", "pqzh"' if load(s).get("pqzh") else "")
            + "]"
            for s in rs
        ],
    )
    p = os.path.join(CORE, "ffi", "wasm", "Cargo.toml")
    out[p] = cargo_block(p, [f'{f(s)} = ["pqz-ffi/{f(s)}"]' for s in rs])
    p = os.path.join(CORE, "ffi", "wallet-wasm", "Cargo.toml")  # the browser wallet's module (TODO 3zf)
    out[p] = cargo_block(p, [f'{f(s)} = ["pqz-ffi/{f(s)}"]' for s in rs])
    p = os.path.join(CORE, "fuzz", "Cargo.toml")
    out[p] = cargo_block(p, [f'{f(s)} = ["pqz-ffi/{f(s)}"]' for s in rs])
    # at most one set-<set>; none = the frozen set (a plain `cargo test` of pqz-stmt or pqzh-ligero; pqz-ffi, pqzh-ligero's
    # set features and the gate always pass one): the frozen set's module also stands for "no feature"
    others = [s for s in rs if s != N2048]
    none = "not(any(" + ", ".join(f'feature = "{f(s)}"' for s in others) + "))"
    mods = "".join(
        (f'#[cfg(any(feature = "{f(s)}", {none}))]' if s == N2048 else f'#[cfg(feature = "{f(s)}")]')
        + f'\n#[path = "../../params/sets/{s}/rust/set.rs"]\nmod set;\n'
        for s in rs
    )
    cnt = " + ".join(f'cfg!(feature = "{f(s)}") as u8' for s in rs)
    out[os.path.join(CORE, "stmt", "src", "sets.rs")] = (
        "// Generated by pqz-core/params/sets/gen_set.py: do not edit. The parameter set of this build (owner 2026-10-21:\n"
        "// pqz-core/params/sets/<set>/, one per build, cargo feature set-<set>; the same rust/set.rs as the PQZL crate).\n"
        f'{mods}const _: () = assert!({cnt} <= 1, "pqz-stmt: at most one parameter set feature set-<set> (none: {N2048})");\n'
        f"/// the sets this crate builds for (set.toml without core_only)\npub const SETS: &[&str] = &[{', '.join(repr(s).replace(chr(39), chr(34)) for s in rs)}];\n"
        "/// every set's proofSystemIds (set, system, id; core_only sets too): the tests refuse each other set's\n"
        "#[cfg(test)]\npub(crate) const ALL_IDS: &[(&str, &str, Word)] = &[\n"
        + "".join(f'    ("{s}", "{k}", hex32("{h.hex()}")),\n' for s in ss for k, (_, h) in stmt_ids(s).items())
        + "];\n"
        "/// the retired ids (gen_set.py RETIRED, decisions CTR-PQZ-09; label, id): the tests refuse each\n"
        "#[cfg(test)]\npub(crate) const RETIRED_IDS: &[(&str, Word)] = &[\n"
        + "".join(f'    ("{lab}", hex32("{h}")),\n' for lab, h in RETIRED.items() if h)
        + "];\n"
    )
    # the Nethermind plugin's ids per set (review R4-C3): PqzStartupCheck refuses a schedule whose current or a later
    # row carries another id; the set is the plugin's -p:PqzSet (SelfTest.cs: its OP_SELFTEST hash)
    br = "".join(
        f"#{'if' if i == 0 else 'elif'} PQZ_SET_{s.upper().replace('-', '_')}\n"
        f'    public const string PqzlId = "{ids(s)["pqzl"][1].hex()}", PqzhId = "{ids(s)["pqzh"][1].hex() if "pqzh" in ids(s) else ""}";\n'
        f'    public const string PqzlTaxId = "{ids(s)["pqzl_tax"][1].hex()}";\n'
        f'    public const string PoolIdMds = "{pool_ids(s)["mds"][1].hex() if pool_ids(s) else ""}", PoolIdP2 = "{pool_ids(s)["p2"][1].hex() if pool_ids(s) else ""}";\n'
        f'    public const string PoolTaxIdMds = "{pool_tax_ids(s)["mds"][1].hex() if pool_ids(s) else ""}", PoolTaxIdP2 = "{pool_tax_ids(s)["p2"][1].hex() if pool_ids(s) else ""}";\n'
        f'    public const string PqzlAud2Id = "{ids(s)["pqzl_aud2"][1].hex()}";\n'
        f"    public const int PqzlAud2MaxProof = {aud2_max_proof(s)};\n"
        + "".join(
            f'    public const string Pool{k}Id{m.capitalize()} = "{x(s)[m][1].hex() if pool_ids(s) else ""}";\n'
            for k, x in (("Aud2", pool_aud2_ids), ("TaxAud2", pool_tax_aud2_ids))
            for m in POOL_MATRICES
        )
        + f'    public const string PoolSelftest = "{pool_selftest(s).hex() if pool_ids(s) else ""}";\n'
        for i, s in enumerate(rs)
    )
    out[os.path.join(CORE, "nethermind", "Nethermind.Pqz", "PqzSetIds.cs")] = (
        "// Generated by pqz-core/params/sets/gen_set.py: do not edit.\n"
        "namespace Nethermind.Pqz;\n\n"
        "/// <summary>Review R4-C3: the proofSystemIds of the library's parameter set (keccak256 of set.toml's pqzl_id /\n"
        '/// pqzh_id; <c>PqzhId</c> empty for a set without PQZH), compiled in next to <see cref="SelfTest.ExpectedHash"/>\n'
        '/// (MSBuild <c>-p:PqzSet</c>). <see cref="PqzStartupCheck"/> refuses a schedule whose current or a later row\n'
        "/// carries another id.</summary>\n"
        "public static class PqzSetIds\n{\n"
        + br
        + '#else\n#error "unknown PqzSet (MSBuild -p:PqzSet=<set>, a directory of pqz-core/params/sets)"\n#endif\n}\n'
    )
    return out


def files(names):
    out = {}
    for s in names:
        d = os.path.join(HERE, s)
        out[os.path.join(d, "pqz_set.h")] = c_text(s)
        out[os.path.join(d, "rust", "set.rs")] = rs_text(s)
        out[os.path.join(d, "set.json")] = json_text(s)
        out[os.path.join(d, "PqzSet.sol")] = sol_text(s)
        out |= {os.path.join(d, f"{r}_params.sage"): x for r, x in specs(s).items()}
        if load(s).get("pqzh"):
            out[os.path.join(d, "pqzh_set.rs")] = pqzh_text(s)
    return out | wiring()


# the files a set directory may hold: set.toml, the docs, gen_set.py's, codegen's, to_rust.py's and make.sh's outputs
RELS = (
    "reg",
    "tx",
    "tx0",
    "txs",
    "txs0",
    "burn",
    "ds",
    "dr",
    "txm2",
    "txm20",
    "txm4",
    "txm40",
    "txm8",
    "txm80",
    "txm16",
    "txm160",
)
TAX_RELS = tuple(tax_rel(f) for f in TAX_FORMS)
SET_FILES = {
    "set.toml",
    "SET.md",
    "PQZH.md",
    "pqz_set.h",
    "PqzSet.sol",
    "set.json",
    "codegen.txt",
    "codegen-check.txt",
    "e-s0.txt",
    "e-s1.txt",
    "lazer-3330e48-kat.json",
    "lazer-3330e48-kat-build.txt",
    "rust/set.rs",
    "rust/mod.rs",
}
ALL_RELS = RELS + TAX_RELS + AUD2_RELS
SET_FILES |= {f(r) for r in ALL_RELS for f in ("{}_params.sage".format, "pqz_{}_params.h".format, "rust/{}.rs".format)}
# the pool hash outputs of gen_pool_hash.py (PQP-0010), at every set (a stub where there is no pool hash)
SET_FILES |= {"rust/pool_hash_mds.rs", "rust/pool_hash_p2.rs", "PqzPoolPermMds.sol", "PqzPoolPermP2.sol"}
# pqzh_set.rs: written above for a set with pqzh = true (stray() allows it there only). Hand-written research files of
# n2304-kmax4096 (plan 5h Task 8c part 1b, owner 2026-10-22), kept as they are: pqzh_set_fallback.rs (THE preset,
# fallback A = pqzh-ligero feature `fallback-retry`, never in production) and pqzh_set_spike_b.rs (the superseded t = 119
# spike, not compiled)
RESEARCH = {"n2304-kmax4096": {"pqzh_set_fallback.rs", "pqzh_set_spike_b.rs"}}  # allowed in that directory only


def stray(name):
    """paths in the set's directory that no step writes (dot files / directories are make.sh's scratch), and missing
    codegen headers"""
    d = os.path.join(HERE, name)
    ok = SET_FILES | ({"pqzh_set.rs"} if load(name).get("pqzh") else set()) | RESEARCH.get(name, set())
    out = [
        os.path.join(d, f"pqz_{r}_params.h")
        for r in ALL_RELS
        if not os.path.exists(os.path.join(d, f"pqz_{r}_params.h"))
    ]
    for root, dirs, fs in os.walk(d):
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        out += [
            os.path.join(root, f)
            for f in fs
            if not f.startswith(".") and os.path.relpath(os.path.join(root, f), d).replace(os.sep, "/") not in ok
        ]
    return sorted(out)


# ---------------------------------------------------------------- the committed records bound to the specs (review 3w)
def header(name, rel):
    """what a codegen header states (its comment block) and the struct fields the cores read (lambda, log2stdev*,
    prooflen)"""
    text = open(os.path.join(HERE, name, f"pqz_{rel}_params.h"), encoding="ascii").read()
    com = "\n".join(x for x in text.splitlines() if x.startswith("//"))
    g = lambda pat: re.search(pat, com)[1]  # noqa: E731
    ex = re.search(r"exact euclidean: yes \(dimensions: \[([\d, ]*)\], bounds: \[([\d., ]*)\]\)", com)
    ap = re.search(r"approximate infinity: yes \(psi: [\d.]+, dimension: (\d+), bound: ([\d.]+)\)", com)
    st = {
        nm: [a.strip() for a in body.split(",")]
        for nm, body in re.findall(r"^static const \w+_t (pqz_\w+) = \{\{(.*)\}\};$", text, re.M)
    }
    p = f"pqz_{rel}"
    stdev = [int(st[nm][i]) for nm in st for i in (13, 17) if re.fullmatch(p + r"_(tbox|quad_eval_|quad_many_)", nm)]
    stdev += [int(st[p][i]) for i in (8, 12)]  # lnp_tbox_params_t log2stdev3, log2stdev4
    return {
        "q": int(g(r"modulus q = (\d+)")),
        "m1": int(g(r"s1: m1 = (\d+)")),
        "m2": int(g(r"s2: m2 = (\d+)")),
        "nbin": int(re.search(r"binary: (?:no|yes \(dimension: (\d+)\))", com)[1] or 0),
        "n": [int(x) for x in ex[1].split(",")],
        "B": [float(x) for x in ex[2].split(",")],
        "nprime": int(ap[1]),
        "bprime": float(ap[2]),
        "kmsis": int(g(r"MSIS dimension: (\d+)")),
        "rhf": float(g(r"MSIS root hermite factor: ([\d.]+)")),
        "kmlwe": int(g(r"MLWE dimension: (\d+)")),
        "D": int(g(r"\bD = (\d+)")),
        "gamma": int(g(r"gamma = (\d+)")),
        "lambda": int(st[f"{p}_quad_eval"][-1]),
        "proof": int(st[p][-1].rstrip("UL")),
        "log2stdev": stdev,
    }


def bind(name):
    """problems binding the set's committed records to its specs (review 3w u5-3): each codegen header's comment block to
    its spec (q, m1, exact-l2 dimensions and bounds, nbin, the approximate bound Bprime, MLWE dimension = kmlwe_min, MSIS
    root Hermite factor <= pqz_delta) and every log2stdev < 24 (review 3w u1-2: from 24 the Gaussian sampler gives one
    value for all coefficients), its proof size under the limit of its id; e-s1.txt's `=>` lines to set.toml and the headers
    (kmsis, m2, D, gamma, lambda, proof size; every beta >= 450); codegen.txt's sizes and sha256 prefixes to the headers"""
    t, d, out = load(name), os.path.join(HERE, name), []
    sp, hs = specs(name), {}
    rd = lambda f: open(os.path.join(d, f), encoding="utf-8").read() if os.path.exists(os.path.join(d, f)) else ""  # noqa: E731
    for r in ALL_RELS:
        if not os.path.exists(os.path.join(d, f"pqz_{r}_params.h")):
            continue  # stray() reports it
        h = hs[r] = header(name, r)
        s = sp[r]
        v = lambda k: re.search(rf"^{k} = (.*)$", s, re.M)[1]  # noqa: E731
        want = {
            "q": t["q"],
            "m1": int(v("m1")),
            "nbin": int(v("nbin")),
            "nprime": int(v("nprime")),
            "bprime": float(v("Bprime")),
            "n": [int(x) for x in v("n").strip("[]").split(",")],
            "B": [float(x) for x in v("B").strip("[]").split(",")],
            "kmlwe": t.get("kmlwe_min", h["kmlwe"]),
        }
        out += [f"pqz_{r}_params.h {k} {h[k]} != spec {w}" for k, w in want.items() if h[k] != w]
        if h["rhf"] > t["pqz_delta"]:
            out.append(f"pqz_{r}_params.h MSIS root Hermite factor {h['rhf']} > pqz_delta {t['pqz_delta']}")
        if max(h["log2stdev"]) >= 24:
            out.append(f"pqz_{r}_params.h log2stdev {max(h['log2stdev'])} >= 24 (the sampler's limit)")
        # an honest proof over its id's limit is refused by its own prover, at run time only. The header states codegen's estimate:
        # no proof of the vectors is over 0.9625 of it (120 rows, four sets), so 97 % of it is held to the limit
        top = aud2_max_proof(name) if r in AUD2_RELS else MAX_PROOF_PQZL
        if h["proof"] * 97 > top * 100 and r not in ("txm160", "txm16"):  # M = 16: bench only
            out.append(f"pqz_{r}_params.h proof {h['proof']}: 97 % of it is over its id's limit {top} B")
    es1 = re.findall(
        r"^=> \S*?(\w+)_params\.sage: pqz_delta = ([\d.]+), kmlwe_min = (\d+) \(kmsis = (\d+), m2 = (\d+), "
        r"D = (\d+), gamma = (\d+), lambda = (\d+), MSIS beta (\d+), MLWE uSVP beta (\d+), dual_hybrid (\d+) "
        r"/ (\d+), codegen proof size ~(\d+) B\)$",
        rd("e-s1.txt"),
        re.M,
    )
    if sorted(x[0] for x in es1) != sorted(ALL_RELS):
        out.append(f"e-s1.txt: result lines for {sorted(x[0] for x in es1)}, not the {len(ALL_RELS)} relations")
    for r, dl, km, kmsis, m2, D, gamma, lam, *beta, proof in es1:
        h = hs.get(r)
        got = (float(dl), int(km), int(kmsis), int(m2), int(D), int(gamma), int(lam), int(proof))
        want = (
            (t["pqz_delta"], t.get("kmlwe_min"), *(h[k] for k in ("kmsis", "m2", "D", "gamma", "lambda", "proof")))
            if h
            else None
        )
        if got != want or min(map(int, beta)) < 450:
            out.append(f"e-s1.txt {r}: {got}, betas {beta} vs set.toml / header {want}, betas >= 450")
    # e-s0.txt (core-l0 F-PQP-2): its set line states this set's n, K_MAX, q, and its gate line is MET
    e0 = rd("e-s0.txt")
    m = re.search(rf"^0\. Set {re.escape(name)}: n = (\d+), K_MAX = ([\d,]+), q = (\d+) ", e0, re.M)
    if not m or (int(m[1]), int(m[2].replace(",", "")), int(m[3])) != (t["n"], t["k_max"], t["q"]):
        out.append(f"e-s0.txt: no set line of n {t['n']}, K_MAX {t['k_max']}, q {t['q']}")
    if not re.search(rf"^GATE \({re.escape(name)}: .*\): MET$", e0, re.M):
        out.append(f"e-s0.txt: no line GATE ({name}: ...): MET")
    cg = rd("codegen.txt")
    rows = {r: (int(b), x) for r, b, x in re.findall(r"^== (\w+): (\d+) B, sha256 ([0-9a-f]{16})$", cg, re.M)}
    if (
        not cg.startswith("LaZer ")
        or not cg.splitlines()[0].endswith(f"; set {name}")
        or sorted(rows) != sorted(ALL_RELS)
    ):
        out.append(f"codegen.txt: not the {len(ALL_RELS)} relations of set {name}")
    for r, (b, x) in rows.items():
        p = os.path.join(d, f"pqz_{r}_params.h")
        raw = open(p, "rb").read() if os.path.exists(p) else b""
        if (len(raw), hashlib.sha256(raw).hexdigest()[:16]) != (b, x):
            out.append(f"codegen.txt {r}: {b} B, sha256 {x} != pqz_{r}_params.h's")
    return [f"{name}: {x}" for x in out]


# label -> sha256 of what the label fixes (review 3w u5-5): a row is written once, when the label first appears;
# `--check` (and a write) fails when the parameters move under a label already in the table
DIGESTS = os.path.join(HERE, "id-digests.json")


def digests(name):
    """{label: sha256 hex} of the set's proof systems: PQZL the set constants (pqz_set.h's), pqz_delta, kmlwe_min and the
    16 codegen headers; the tax labels the same constants, the 8 tax headers, the op tag and the codes; PQZH the set constants and the [pqzh_preset] (radices, n, k, t, generator, non-square)"""
    t, _, cs = consts(name)
    c = {k: v for k, v, s, _ in cs if s is None}
    # core-l0 F-PQP-3: the verifier's accept limits too (MAX_INPUT of every id, MAX_PROOF_PQZH of PQZH's): a change of
    # either under an unchanged label is "parameters changed", as any other constant
    mp, mi = limits(name) if not t.get("core_only") else (0, 0)
    fixed = c | {"pqz_delta": t["pqz_delta"], "kmlwe_min": t.get("kmlwe_min"), "max_input": mi}

    def pqzl(rels, extra=None):
        h = hashlib.sha256(json.dumps(fixed | (extra or {}), sort_keys=True).encode())
        for r in rels:
            p = os.path.join(HERE, name, f"pqz_{r}_params.h")
            h.update(f"\n{r}\n".encode() + (open(p, "rb").read() if os.path.exists(p) else b"missing"))
        return h.hexdigest()

    i = ids(name)
    d = pqzl(RELS)
    out = {i["pqzl"][0]: d, i["pqzl_split"][0]: d}  # one PQZL library: the same parameters
    # the two tax labels (PTX-0021): one digest, the same constants, the eight tax headers, the op tag and the forms' codes;
    # the built rows above never read a tax header
    d = pqzl(TAX_RELS, {"tax_op": TAX_OP, "tax_codes": {tax_rel(f): tax_code(f) for f in TAX_FORMS}})
    out |= {i["pqzl_tax"][0]: d, i["pqzl_tax_split"][0]: d}
    # the two ids with C (SAU-0025): the same constants, their own proof limit, S_AUD2, the forms, and the headers of the
    # forms and of R_DR, which C's disclosure is
    extra = {"s_aud2": s_aud2(name), "max_proof": aud2_max_proof(name), "forms": aud2_forms(name)}
    extra |= {"ops": AUD2_OPS, "disclose": AUD2_DISCLOSE_OP, "opening_only": OPENING_ONLY.get(name, ())}
    d = pqzl(AUD2_RELS + ("dr",), extra)
    out |= {i["pqzl_aud2"][0]: d, i["pqzl_aud2_split"][0]: d}
    if "pqzh" in i:
        _, gen, nr, rad, n, k, tq, _ = pqzh_preset(name)
        ph = c | {"radices": rad, "n": n, "k": k, "t": tq, "gen": gen, "nr": nr, "max_input": mi, "max_proof": mp}
        out[i["pqzh"][0]] = hashlib.sha256(json.dumps(ph, sort_keys=True).encode()).hexdigest()
    for m, (lab, _) in pool_ids(name).items():
        out[lab] = pool_digest(pool_digest_input(name, m))
    for m, (lab, _) in pool_tax_ids(name).items():
        out[lab] = pool_digest(pool_tax_digest_input(name, m))
    for m, (lab, _) in pool_aud2_ids(name).items():
        out[lab] = pool_digest(pool_aud2_digest_input(name, m))
    for m, (lab, _) in pool_tax_aud2_ids(name).items():
        out[lab] = pool_digest(pool_tax_aud2_digest_input(name, m))
    return out


def digest_moved(lab, name, have, new):
    """the refusal when a label's parameters moved under it, None when they did not"""
    return f"parameters changed under label {lab} ({name}): bump the version" if have != new else None


def digest_table(names):
    """(the table's text with the labels of `names` added, the labels whose parameters moved, the pool labels whose
    row is added or would change: a write of pool rows, controller call 28)"""
    have = json.load(open(DIGESTS, encoding="utf-8")) if os.path.exists(DIGESTS) else {}
    new, moved, touched = dict(have), [], set()
    kinds = (pool_ids, pool_tax_ids, pool_aud2_ids, pool_tax_aud2_ids)
    pool = {lab for s in names for f in kinds for lab, _ in f(s).values()}
    for s in names:
        ok = not bind(s)  # a new row only for consistent records: a new label's specs step precedes its codegen
        for lab, dg in digests(s).items():
            if digest_moved(lab, s, have.get(lab, dg), dg):
                moved.append(digest_moved(lab, s, have[lab], dg))
                touched.add(lab)
            elif ok and lab not in new:
                new[lab] = dg
                touched.add(lab)
    rows = sorted(pool & touched)
    return json.dumps(new, indent=1, sort_keys=True) + "\n", moved, rows


def main(argv):
    flags = [a for a in argv if a.startswith("-")]
    if set(flags) - {"--check", "--all"}:
        print(f"gen_set.py: unknown flags {sorted(set(flags) - {'--check', '--all'})}: --check, --all", file=sys.stderr)
        return 2
    check = "--check" in argv
    names = [a for a in argv if not a.startswith("--")]
    names = sets() if "--all" in argv or not names else names
    bad = [n for n in names if n not in sets()]
    if bad:
        print(f"gen_set.py: no set.toml for {bad}; sets: {sets()}")
        return 2
    check_ids()
    # the pool ids' digest rows read the hash generator's outputs: its --check first (PQP-0051), under --check and on a
    # write of pool rows (a pool label's row added or changed, computed from the committed outputs); no other write
    # runs it (controller call 28). Only the sets processed are checked, --all all four (controller call 29). A refused
    # check writes nothing.
    import gen_pool_hash

    def pool_check():
        if all(gen_pool_hash.main(["--check", "--set", s]) == 0 for s in names):
            return True
        print("gen_set.py: gen_pool_hash.py --check failed: the pool hash outputs are not the generator's")
        return False

    if check and not pool_check():
        return 1
    table, moved, pool_rows = digest_table(names)
    if not check and pool_rows and not pool_check():
        if moved:  # a refused write names every reason (pqz pool R2: a set.toml edit both stales the hash rows' input
            # and moves the pool rows, which carry the accept limits)
            print("gen_set.py: nothing written: " + "; ".join(moved), file=sys.stderr)
        return 1
    if moved and not check:
        print("gen_set.py: nothing written: " + "; ".join(moved), file=sys.stderr)
        return 1
    fs = files(names) | {DIGESTS: table}
    diff = []
    for p, t in fs.items():
        if check:
            if not os.path.exists(p) or open(p, encoding="utf-8").read() != t:
                diff.append(os.path.relpath(p, REPO))
        else:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(t)
    if check:
        # the contracts' PqzSet.sol: exactly the committed set's generated text (plan 5h Task 8d part 2)
        if not os.path.exists(SOL_EVM) or open(SOL_EVM, encoding="utf-8").read() != sol_text(CONTRACTS):
            diff.append(os.path.relpath(SOL_EVM, REPO))
        diff += [os.path.relpath(p, REPO) for s in names for p in stray(s)]
        diff += [f"{s} (no vectors, or vectors under another id: zero SELFTEST / PROBE_*)" for s in STALE]
        diff += [f"{s} (pool self-test stale: zero POOL_SELFTEST)" for s in POOL_STALE]
        diff += moved + [x for s in names for x in bind(s)]
        # T-26: every committed PqzSet.sol carries its own constant block's SET_DIGEST
        for p in [os.path.join(HERE, s, "PqzSet.sol") for s in names] + [SOL_EVM]:
            if os.path.exists(p) and not digest_ok(open(p, encoding="utf-8").read()):
                diff.append(f"{os.path.relpath(p, REPO)} (SET_DIGEST is not its constant block's)")
    print(
        "gen_set.py%s: %d sets, %d files%s"
        % (" --check" if check else "", len(names), len(fs) + check, (", differ: " + " ".join(diff)) if diff else "")
    )
    return 1 if diff else 0


def merged_contract_only():
    """Task 4a (PQP-0003's clarification, review A-7): POOL_MERGED_WITHDRAW is written with set.toml's value, and the flag
    flipped in a set's loaded table moves SET_DIGEST and no id-digest row"""
    global load
    real = load
    for s in sets():
        t = real(s)
        mw = bool(t.get("pool_merged_withdraw", False))
        sol, dg = sol_text(s), digests(s)
        want = f"bool internal constant POOL_MERGED_WITHDRAW = {'true' if mw else 'false'};"
        assert want in sol, f"pool_merged_withdraw_contract_only: {s}: the constant is not set.toml's"
        load = lambda n, _s=s, _t=t: {**_t, "pool_merged_withdraw": not mw} if n == _s else real(n)  # noqa: E731
        try:
            sol2, dg2 = sol_text(s), digests(s)
        finally:
            load = real
        assert set_digest(sol2) != set_digest(sol), f"pool_merged_withdraw_contract_only: {s}: SET_DIGEST unmoved"
        assert dg2 == dg, f"pool_merged_withdraw_contract_only: {s}: an id-digest row moved"


def rest_contract_only():
    """Task 24c (CTR-PQZ-0028 ruling R1, T24c-2; re-review R2-1): PQZ_VERIFIER_REST_GAS (the sum of its three parts), each
    part, PQZ_VERIFIER_REST_FLOOR_GAS and PQZ_DEBIT_RETENTION_GAS are written with set.toml's values (so each is in
    SET_DIGEST, the digest of that text), and the figures moved in a set's loaded table move SET_DIGEST and no id-digest row"""
    global load
    real = load
    for s in sets():
        t = real(s)
        sol = sol_text(s)
        want = {
            "PQZ_VERIFIER_REST_GAS": sum(t[k] for k in REST_PARTS),
            "PQZ_VERIFIER_REST_MEASURED_GAS": t["verifier_rest_measured_gas"],
            "PQZ_VERIFIER_RETENTION_GAS": t["verifier_retention_gas"],
            "PQZ_VERIFIER_REST_MARGIN_GAS": t["verifier_rest_margin_gas"],
            "PQZ_VERIFIER_REST_FLOOR_GAS": t["verifier_rest_floor_gas"],
            "PQZ_DEBIT_RETENTION_GAS": t["debit_retention_gas"],
        }
        for const, v in want.items():
            assert f"uint256 internal constant {const} = {v:_};" in sol, (
                f"rest_contract_only: {s}: {const} is not set.toml's"
            )
        dg = digests(s)
        run = {**t["debit_retention_run"]}
        run["measured_retention_gas"] += 1_000  # the term follows its run
        up = {k: t[k] + 1_000 for k in REST_KEYS + ("debit_retention_gas",)} | {"debit_retention_run": run}
        load = lambda n, _s=s, _t=t, _u=up: {**_t, **_u} if n == _s else real(n)  # noqa: E731
        try:
            sol2, dg2 = sol_text(s), digests(s)
        finally:
            load = real
        assert set_digest(sol2) != set_digest(sol), f"rest_contract_only: {s}: SET_DIGEST unmoved"
        assert dg2 == dg, f"rest_contract_only: {s}: an id-digest row moved"


def pool_selftest_from_vectors():
    """Task 21: POOL_SELFTEST (and the plugin's PoolSelftest) is selftest.json's digest at each set with a pool, the zero
    word elsewhere; on a temporary copy, a digest that is not keccak256 of its preimage, a preimage with one byte of
    a pool id changed and (the Merkle hash plan's Task 5) one byte of a recorded op 13 answer changed are refused, and
    the untouched copy (the control) reads the same digest"""
    import tempfile

    for s in sets():
        d = pool_selftest(s)
        assert f"bytes32 internal constant POOL_SELFTEST = 0x{d.hex()};" in sol_text(s), (
            f"pool_selftest_from_vectors: {s}"
        )
        if not pool_ids(s):
            assert d == bytes(32), f"pool_selftest_from_vectors: {s} has no pool, POOL_SELFTEST is not zero"
            continue
        assert d != bytes(32) or s in POOL_STALE, f"pool_selftest_from_vectors: {s}: zero with a digest present"
        if s in POOL_STALE:
            continue
        src = pool_selftest_file(s)
        with open(src, encoding="utf-8") as fh:
            j = json.load(fh)
        with tempfile.TemporaryDirectory() as t:
            f = os.path.join(t, "selftest.json")

            def put(x, _f=f):
                with open(_f, "w", encoding="utf-8") as o:
                    json.dump(x, o)

            put(j)
            assert pool_selftest(s, f) == d, f"pool_selftest_from_vectors: {s}: the control copy reads another digest"
            pre = bytearray.fromhex(j["preimage"][2:])
            pre[72] ^= 1  # a byte of PQZH_POOL_ID_MDS
            put({**j, "preimage": "0x" + pre.hex(), "digest": "0x" + keccak256(bytes(pre)).hex()})
            assert pool_selftest(s, f) == bytes(32) and s in POOL_STALE, (
                f"pool_selftest_from_vectors: {s}: a preimage with another pool id not stale"
            )
            POOL_STALE.remove(s)
            put({**j, "digest": "0x" + bytes(32).hex()})
            try:
                pool_selftest(s, f)
                raise RuntimeError(f"pool_selftest_from_vectors: {s}: a digest not over its preimage accepted")
            except AssertionError:
                pass
            # L0 review V-9: the last result byte 0 -> 1 with the digest recomputed (results left [1,0,1,0]): refused
            pre = bytearray.fromhex(j["preimage"][2:])
            pre[131] ^= 1
            put({**j, "preimage": "0x" + pre.hex(), "digest": "0x" + keccak256(bytes(pre)).hex()})
            try:
                pool_selftest(s, f)
                raise RuntimeError(
                    f"pool_selftest_from_vectors: {s}: a preimage whose results are not 1,0,1,0 accepted"
                )
            except AssertionError:
                pass
            # Task 5: one byte of one recorded op 13 answer changed, merkleKat, the preimage and the digest as they are:
            # refused by the four-answer hash check, by name
            a = dict(j["merkleAnswers"])
            x = bytearray.fromhex(a["pathP2"][2:])
            x[0] ^= 1
            put({**j, "merkleAnswers": {**a, "pathP2": "0x" + x.hex()}})
            try:
                pool_selftest(s, f)
                raise RuntimeError(f"pool_selftest_from_vectors: {s}: a changed op 13 answer accepted")
            except AssertionError as e:
                assert "keccak256 of its four op 13 answers" in str(e), f"pool_selftest_from_vectors: {s}: {e}"


def selfcheck():
    merged_contract_only()
    rest_contract_only()
    pool_selftest_from_vectors()
    # M16 (core L0 review 2026-12-02, Fable A-3): s_aud within the hint study's largest passing s (auditor on; groups of
    # 4 auditor off); n2048-kmax1024's owner-accepted exception (CTR-PQZ-0003) is the one set above it
    # the q each set's hint record states (not set.toml's: the self-check tests the matching, not today's set.toml)
    qs = {m[1]: int(m[2]) for m in re.finditer(r"^set (n\d+-kmax\d+): n = \d+, q = (\d+) ", open(HINTS).read(), re.M)}
    assert s_aud_ok("n2304-kmax4096", qs["n2304-kmax4096"], 3) and s_aud_ok(N2048, qs[N2048], 2)
    assert s_aud_ok("n2560-kmax16384", qs["n2560-kmax16384"], 4)
    assert not s_aud_ok("n2304-kmax4096", qs["n2304-kmax4096"], 4), (
        "M16: s_aud 4 at n2304-kmax4096 (128 hints, dual 443.21) accepted"
    )
    assert not s_aud_ok(N2048, qs[N2048], 3) and not s_aud_ok("n9999-kmax1", 1, 1)
    assert not s_aud_ok("n2304-kmax4096", qs["n2304-kmax4096"] + 2, 3), "PQP-6: a hint record of another q"
    assert is_prime(2**61 - 1) and is_prime(4398046510889) and not is_prime(61275424977241)  # n2048's q; n2304's q - 16
    assert not is_prime(3215031751) and not is_prime(3825123056546413051), "strong pseudoprimes to the first bases"
    # Keccak-256, not SHA3-256: the retired PQZL v1..v3 / PQZH v1 ids (pqz_kat.py's keccak256, decisions CTR-PQZ-0009)
    for lab, h in RETIRED.items():
        assert h is None or keccak256(lab.encode()).hex() == h, lab
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    # n2048-kmax1024 keeps main's constants of before the parameter sets (pqz_ntt.c / pqz_rel.c / pqz_keys.c of main)
    c = {k: v for k, v, s, d in consts(N2048)[2]}
    assert (c["K"], c["Q"], c["LOG2Q"], c["DELTA"], c["MBITS"], c["CBITS"], c["EBITS"]) == (
        32,
        4398046510889,
        42,
        2**26 - 1,
        14,
        11,
        25,
    )
    assert (c["BETA_S"], c["BETA_E"], c["ZETA"], c["INVZ3"]) == (36, 164, 3367489746414, 1030556764475)
    assert lengths(32, 42)["stmt"]["TRANSFER"] == 83_072 and lengths(32, 42)["bundle"] == 10_968
    assert (
        lengths(32, 42)["stmt"]["TRANSFER-SPLIT"] == 99_456 and lengths(32, 42)["stmt"]["TRANSFER-SPLIT0"] == 82_944
    )  # K3-0004
    # CTR-PQZ-0023 (early audit 2026-12-02 PQH-2): R in the stored form, 13,480 / 13,388 B at n2304-kmax4096
    assert (lengths(36, 46)["bundle"], lengths(36, 46)["bundle0"]) == (13_480, 13_388)
    # T-26: SET_DIGEST covers every constant; one edited constant (value, name or type), or a dropped one, fails; the
    # digest line itself and the comments do not count
    sol = sol_text(N2048)
    assert digest_ok(sol) and len(CONST_RE.findall(sol)) >= 30
    for a, b in (
        ("S_AUD = 2;", "S_AUD = 3;"),
        ("ROLL_MAX = ", "ROLL_MAX = 1"),
        ("uint16 internal constant DELTA_P_MAX", "uint256 internal constant DELTA_P_MAX"),
        ("PQZ_ACC_WORDS = ", "PQZ_ACC_WORDS = 9"),
        ("bool internal constant PQZH_VALUE = true;", "bool internal constant PQZH_VALUE = false;"),
    ):
        assert a in sol and not digest_ok(sol.replace(a, b, 1)), a
    assert digest_ok(sol.replace("/// the modulus", "/// q"))
    tax_selfcheck()
    # n2048-kmax1024's spec shapes are pqzl/params/*.sage's (the record its first headers were made from)
    s = specs(N2048)
    assert (
        "m1 = 146\n" in s["tx"]
        and "nbin = 15\n" in s["tx"]
        and "m1 = 223\n" in s["txm80"]
        and "nbin = 22\n" in s["txm8"]
    )
    assert "m1 = 359\n" in s["txm8"] and "m1 = 219\n" in s["txm4"] and "Bprime = 8\n" in s["reg"]  # s_aud = 2 (R0-1)
    if "n2304-kmax4096" in sets():
        c = {k: v for k, v, s, d in consts("n2304-kmax4096")[2]}
        assert (c["K"], c["DELTA"], c["MBITS"], c["EBITS"], c["BETA_S"], c["BETA_E"]) == (
            36,
            233747196,
            16,
            27,
            38,
            173,
        )
        s = specs("n2304-kmax4096")  # as gen_pa.py (now legacy/) wrote them, comment lines aside
        assert (
            "m1 = 163\n" in s["tx"]
            and "nbin = 16\n" in s["tx"]
            and "m1 = 160\n" in s["burn"]
            and "nbin = 15\n" in s["burn"]
        )
        assert (
            "m1 = 79\n" in s["dr"] and "m1 = 73\n" in s["ds"] and "m1 = 72\n" in s["reg"] and "log2q = 45\n" in s["tx"]
        )
        assert "m1 = 168\n" in s["txm40"] and "m1 = 248\n" in s["txm80"] and "nbin = 23\n" in s["txm8"]
        assert "m1 = 244\n" in s["txm4"] and "m1 = 328\n" in s["txm8"] and "Bprime = 8\n" in s["dr"]  # s_aud = 3 (R0-1)
        # R_TXS: R_TX + (r_f, e1_f) (72 polys); R_TXS0 one e2 block fewer
        assert "m1 = 235\n" in s["txs"] and "m1 = 234\n" in s["txs0"] and "nbin = 16\n" in s["txs"]

    pool_selfcheck()
    pool_tax_selfcheck()
    aud2_selfcheck()


# the codes of the 16 built relations (rel.rs RELS and the oversize M = 16, pqz_int.h): a tax form's is none of them
BUILT_CODES = {1, 2, 3, 4, 5, 0x41, 0x81, 0xC1} | {0x70 | a << 3 | m for a in (0, 1) for m in range(5)}


def tax_selfcheck():
    """PTX-0020 / PTX-0021: the op tag, the eight codes, the lengths of spec 4.3's table, the four PQZL ids of a set
    distinct (the generated files: test_gen_set.py `tax:`)"""
    tag = "76cbd0339975c91d83daf2dc941d5f1a8ece1636f1c98c04c9c71e323745141c"
    assert keccak256(TAX_OP.encode()).hex() == tag, "tax: the op tag is not the spec's"
    # PTX-0023's count, written out: rows L and U 550 bits each, M 79, F 550; with R_TXM's part the spec's table
    assert TAX_BITS == (1_179, 1_729), f"tax: the bound rows' bits {TAX_BITS}"
    table = {N2048: (2_160, 2_774), "n2304-kmax4096": (2_254, 2_868), "n2560-kmax16384": (2_348, 2_962)}
    table["n2816-kmax65536"] = (2_442, 3_056)
    for s in sets():
        sp = specs(s)
        got = tuple(int(re.search(r"e2 blocks, (\d+) bits", sp[tax_rel((0, F, 0))])[1]) for F in (0, 1))
        assert got == table.get(s, got), f"tax: {s}: the forms' binary witness {got}"
    codes = [tax_code(f) for f in TAX_FORMS]
    assert len(set(codes)) == 8 and not set(codes) & BUILT_CODES, f"tax: the forms' codes {codes}"
    assert [tax_len(f, 18_432) for f in TAX_FORMS] == [
        93_696,
        112_384,
        130_688,
        149_504,
        112_128,
        130_816,
        149_120,
        167_936,
    ], "tax: the statement lengths at n2304-kmax4096"
    want = {
        N2048: (83_456, 100_096, 133_120, 116_480, 149_504),
        "n2304-kmax4096": (93_696, 112_384, 149_504, 130_816, 167_936),
        "n2560-kmax16384": (103_936, 124_672, 165_888, 145_152, 186_368),
        "n2816-kmax65536": (114_176, 136_960, 182_272, 159_488, 204_800),
    }
    for s in sets():
        i = ids(s)
        four = [i[x][1] for x in ("pqzl", "pqzl_split", "pqzl_tax", "pqzl_tax_split")]
        assert len(set(four)) == 4, f"tax: {s}: the four PQZL ids are not pairwise distinct"
        pk = 8 * load(s)["n"]
        got = tuple(tax_len(f, pk) for f in ((0, 0, 0), (0, 0, 1), (0, 1, 1), (1, 0, 1), (1, 1, 1)))
        assert got == want.get(s, got), f"tax: {s}: the statement lengths {got}"


def pool_tax_selfcheck():
    """PPX-0011, PPX-0012, PPX-0014: the tags' hashes, the tag set and the hint bound per set, the layouts' lengths, the ids
    apart from every other id; the digest row reads the layouts and leaves the pool's row alone"""
    hashes = {
        "NOTE-OUT-TAX-A0C0L0U0": "09ff7605cca5baae0987943bd478380bf9e376baafc8316c93c41566cee50bb9",
        "NOTE-OUT-TAX-A0C0L0U1": "bb4db1b707f9ca007c5962e35d90de6cac5989a453e000a699971be6fe84efbb",
        "NOTE-OUT-TAX-FEE-A0C0L0U0": "3976a1d168afd9c417152777999161aea93c3a9b08ed69169e3419ea261b9ad0",
        "NOTE-OUT-TAX-FEE-A0C0L0U1": "bc61ec11e18bb40d5cb867cac36c0eca9e7ea1ff15752c9185fefc8fbb2ebbe6",
        "NOTE-OUT-TAX-FEE2-A0C0L0U0": "06eb8a08e7854cd812ae568d9df36852a25e9f440d20eb0ba6dc10fc3916202c",
        "NOTE-OUT-TAX-FEE2-A0C0L0U1": "a0c0e125b545f74f5715a1ad2b5ff7799f7f636ffb842272618b62e8f3621631",
    }
    seen = {h for s in sets() for i in (ids(s), pool_ids(s)) for _, h in i.values()}
    seen |= {bytes.fromhex(h) for h in RETIRED.values() if h}
    for s in sets():
        if not has_pool(s):
            assert not pool_tax_ids(s), f"pool tax: {s}: an id without a pool"
            continue
        n, t = load(s)["n"], pool_tax_tags(s)
        for _, _, F, G, U in t:
            got, top = pool_tax_hints(s, F, G, U)
            assert got <= top, f"pool_tax_hint_budget: {s}: F {F} G {G} A {U}: {got} hints over {top}"
        want = [x for x in hashes if s != N2048 or x != "NOTE-OUT-TAX-FEE-A0C0L0U1"]
        lay = pool_tax_layouts(s)
        assert [p for p, _ in lay] == [f"SCAAS-PQZ-OP-POOL-{x}-V1" for x in want], f"pool tax: {s}: the tags"
        for (p, fs), x, (_, _, F, G, U) in zip(lay, want, t):
            assert keccak256(p.encode()).hex() == hashes[x], f"pool tax: the hash of {p}"
            length = 688 + 8 * n * (2 + F + U + G) + 128 * (2 + F) * (1 + U)
            assert fs[-1][1] + fs[-1][2] == length, f"pool tax: {s}: the length of {p}"
        preset = load(s)["pqzh_preset"]
        for m, (lab, h) in pool_tax_ids(s).items():
            q = f"fq{(load(s)['q'] - 1).bit_length()}-n{preset['n']}k{preset['k']}t{preset['t']}"
            assert lab == f"scaas/pqz/pqzh-pool-tax/ligero-{q}-{m}-keccak256-zk-proven/v1", f"pool tax: {s} {m}: label"
            assert h == keccak256(lab.encode()) and h not in seen, f"pool tax: {s} {m}: the id is another id"
            seen.add(h)
            d, row = digests(s), pool_ids(s)[m][0]
            assert d[row] == pool_digest(pool_digest_input(s, m)), f"pool tax: {s} {m}: the pool's row"
            x = pool_tax_digest_input(s, m)
            assert d[lab] == pool_digest(x) and x["layout"] == pool_layouts(n), f"pool tax: {s} {m}: the row"
            x["tax_layout"][0][1][6][0] = "cw"
            assert d[lab] != pool_digest(x), f"pool tax: {s} {m}: the row does not read the layouts"


def aud2_selfcheck():
    """SAU-0021 to SAU-0028: the forms, their codes, groups and lengths, op 22's closed list and its lengths, the hint
    counts and the opening-only list, the ids pairwise distinct, the capacities over every form, the digest rows"""
    codes = [f["code"] for f in aud2_forms(N2048)]
    assert len(set(codes)) == 18 and not set(codes) & (BUILT_CODES | {tax_code(f) for f in TAX_FORMS}), f"aud2: {codes}"
    # op 22's lengths, SAU-0028's table: U0 (TAX, FEE, FEE2), then U1's
    k = ("TAX", "TAX-FEE", "TAX-FEE2", "TAX-SPLIT", "TAX-FEE-SPLIT")
    table = {
        N2048: ((66_608, 83_120, 99_504), {k[0]: 83_248, k[2]: 116_272, k[3]: 99_632, k[4]: 116_272}),
        "n2304-kmax4096": ((74_800, 93_360, 111_792), {k[0]: 93_488, k[2]: 130_608}),
        "n2560-kmax16384": ((82_992, 103_600, 124_080), {k[0]: 103_728, k[1]: 124_464, k[2]: 144_944}),
    }
    want_s2 = {N2048: 1, "n2304-kmax4096": 2, "n2560-kmax16384": 2, "n2816-kmax65536": 2}
    for s in sets():
        assert s_aud2(s) == want_s2.get(s, s_aud2(s)), f"aud2: {s}: s_aud2 {s_aud2(s)}"
        aud2_hint_check(s)
        i = [h for _, h in stmt_ids(s).values()] + [h for _, h in pool_ids(s).values()]
        assert len(set(i)) == len(i) == (15 if has_pool(s) else len(ids(s))), f"aud2: {s}: two ids of the set are equal"
        forms, sp, built = aud2_forms(s), specs(s), debit_shapes(s)
        assert tuple(f["rel"] for f in forms) == AUD2_RELS, f"aud2: {s}: the relations"
        two = [f["rel"] for f in forms if f["op"] == 19 and f["place"][1] == (1, 0)]
        assert two == (["aud2t001", "aud2t011"] if s == N2048 else []), f"aud2: {s}: the two-group forms {two}"
        for f in forms:
            n = "%d%d%d" % (f["S"], f["F"], f["A"])
            if (
                f["op"] == 19
            ):  # the twin's length with pk_c and v_c, and one u more in a two-group form without the fee leg
                add = 128 + 8 * load(s)["n"] * (2 if f["rel"] in two and not f["F"] else 1)
                assert f["stmt"] == tax_len((f["S"], f["F"], f["A"]), 8 * load(s)["n"]) + add, f"aud2: {s} {n}"
        # every debit relation's spec has the shape the capacities are computed from, and the capacities hold it
        cap = dict(zip((x for x, _ in CAPS), capacities(s, True)))
        for rel, (legs, G, a, c, _) in built.items():
            dims = re.search(r"^n = \[(.*)\]$", sp[rel], re.M)[1].split(", ")
            assert len(dims) == 3 + 2 * G + legs + a + c <= cap["NORMS"], f"aud2: {s} {rel}: {len(dims)} norm blocks"
            assert int(re.search(r"^nbin = (\d+)$", sp[rel], re.M)[1]) <= cap["BIN"], f"aud2: {s} {rel}: nbin"
        assert (cap["PRODUCTS"] + cap["BIN"]) * 64 * 512 <= 1 << 22, f"aud2: {s}: the SV evaluation sum bound"
        if not has_pool(s):
            assert not pool_aud2_ids(s) and not pool_tax_aud2_ids(s), f"aud2: {s}: an id without a pool"
            continue
        u0, u1 = table[s]
        want = [(f"NOTE-OUT-{x}-AUD2-A0C0L0U0", y) for x, y in zip(k, u0)]
        want += [(f"NOTE-OUT-{x}-AUD2-A0C0L0U1", u1[x]) for x in k if x in u1]
        lay = pool_tax_aud2_layouts(s)
        got = [(p[len("SCAAS-PQZ-OP-POOL-") : -3], fs[-1][1] + fs[-1][2]) for p, fs in lay]
        assert got == want, f"aud2: {s}: op 22's tags {got}"
        mp, mi = limits(s)
        for p, fs in lay + pool_aud2_layouts(s):
            assert 5 + fs[-1][1] + fs[-1][2] + mp <= mi, f"aud2: {s}: {p} is over MAX_INPUT"
        twins = {p: fs[-1][1] + fs[-1][2] for p, fs in pool_layouts(load(s)["n"])}
        got = {p.replace("-AUD2", ""): fs[-1][1] + fs[-1][2] for p, fs in pool_aud2_layouts(s)}
        assert len(got) == 6, f"aud2: {s}: the tags of ops 20 and 21"
        for p, x in got.items():
            assert x == twins[p] + 8 * load(s)["n"] + 128, f"aud2: {s}: the length of {p} with C"


def pool_selfcheck():
    """pqz-pool L0 Task 4 (PQP-0051, Codex C-3): the pool ids, their digest rows and HAS_POOL"""
    import copy

    every = {h for s in sets() for _, h in stmt_ids(s).values()} | {bytes.fromhex(h) for h in RETIRED.values() if h}
    seen = set()
    for s in sets():
        t = load(s)
        sol, rs = sol_text(s), rs_text(s)
        pool = bool(t.get("pqzh")) and math.gcd(3, t["q"] - 1) == 1
        ok = f"bool internal constant HAS_POOL = {'true' if pool else 'false'};" in sol
        ok &= f"pub(crate) const HAS_POOL: bool = {'true' if pool else 'false'};" in rs
        for m in ("mds", "p2"):
            lab, h = "", bytes(32)
            if pool:
                p = t["pqzh_preset"]
                lab = (
                    f"scaas/pqz/pqzh-pool/ligero-fq{(t['q'] - 1).bit_length()}-n{p['n']}k{p['k']}t{p['t']}-{m}"
                    "-keccak256-zk-proven/v1"
                )
                h = keccak256(lab.encode())
            ok &= f"bytes32 internal constant PQZH_POOL_ID_{m.upper()} = 0x{h.hex()};" in sol
            ok &= f'pub(crate) const PQZH_POOL_LABEL_{m.upper()}: &str = "{lab}";' in rs
            ok &= f"pub(crate) const PQZH_POOL_ID_{m.upper()}: [u8; 32] = [{', '.join(f'0x{x:02x}' for x in h)}];" in rs
            if pool:
                # pool_ids_not_retired_or_other: no pool id is another id, a retired one or another set's pool id
                assert h not in every and h not in seen, f"pool_ids_not_retired_or_other: {s} {m}"
                seen.add(h)
        assert ok, f"pool_ids_are_labels_keccak: {s}"
    # the layouts' lengths are core section 7.7's (+64 A1, +32 C1, +72 L1)
    for n in (2048, 2304, 2560):
        for pre, fs in pool_layouts(n):
            f = {x: pre[-10 + 2 * i] == "1" for i, x in enumerate("ACLU")}
            name = pre[len("SCAAS-PQZ-OP-POOL-") : -len("-A0C0L0U0-V1")]
            u = f["U"]
            want = {
                "NOTE-IN": 560 + 16 * n,
                "WITHDRAW": 448,
                "WITHDRAW-COMMIT": 512,
                "WITHDRAW-HIDDEN": 696 + 24 * n if u else 568 + 16 * n,
                "NOTE-OUT": 560 + 24 * n if u else 432 + 16 * n,
                "RAGEQUIT-PUB": 480,
                "RAGEQUIT-HID": 728 + 24 * n if u else 600 + 16 * n,
                "LINK": 432 + 16 * n,
            }[name]
            if name.startswith("WITHDRAW"):
                want += 64 * f["A"] + 32 * f["C"] + 72 * f["L"]
            assert fs[-1][1] + fs[-1][2] == want, f"pool layout length {pre} at n = {n}"
    assert len(pool_tags()) == 31
    for s in sets():
        for m, (lab, _) in pool_ids(s).items():
            d = pool_digest_input(s, m)
            base = pool_digest(d)
            assert digests(s)[lab] == base, f"{s} {m}: the pool label's digest row"

            def moved(edit, what):
                x = copy.deepcopy(d)
                edit(x)
                msg = digest_moved(lab, s, base, pool_digest(x))
                assert msg and "bump the version" in msg, what

            moved(
                lambda x: x["hash"]["RC_FULL"][0].__setitem__(0, x["hash"]["RC_FULL"][0][0] ^ 1),
                "pool_digest_row_moves",
            )
            moved(lambda x: x["hash"]["IV"].__setitem__(5, x["hash"]["IV"][5] ^ 1), "pool_digest_row_iv_word")
            # PQP-0051's clarification of 2026-12-06 (controller call 25): the verifier's accept limits, as PQZL's and PQZH's
            mp, mi = limits(s)
            assert (d.get("max_input"), d.get("max_proof")) == (mi, mp), f"pool_digest_row_limits: {s} {m}"
            moved(lambda x: x.__setitem__("max_input", x["max_input"] + 1), "pool_digest_row_limits (max_input)")
            moved(lambda x: x.__setitem__("max_proof", x["max_proof"] + 4096), "pool_digest_row_limits (max_proof)")
            moved(lambda x: x.__setitem__("pqzh_label", x["pqzh_label"] + "-bumped"), "pqzh_bump_moves_pool_row")
            moved(
                lambda x: x.__setitem__("transcript", "SCAAS-PQZH-POOL-LIGERO-V2"), "pool_digest_row_moves (transcript)"
            )

            def swap(x):  # two equal-width fields of one layout swapped (root and nf, 64 bytes each)
                f = dict(x["layout"])["SCAAS-PQZ-OP-POOL-WITHDRAW-A0C0L0U0-V1"]
                i, j = [k for k, (nm, _, _) in enumerate(f) if nm in ("root", "nf")]
                assert f[i][1] == f[j][1]
                f[i][0], f[j][0] = f[j][0], f[i][0]

            moved(swap, "pool_digest_row_layout_swap")


if __name__ == "__main__":
    selfcheck()
    sys.exit(main(sys.argv[1:]))
