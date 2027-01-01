# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""PQP-0053's per-shape figures of the pool rows (L1 plan, controller call 14 as amended 2026-12-07; the Merkle hash
plan's Task 11): per set, per row of max-proof-len.json and per entry shape of that row, the calldata, the floor, the
kind and, where every execution input is known, the figure that bounds the shape's key's scheduled price. Stdlib only.
Run with python3 -I.

    pool_ceilings.py            write pool-ceilings.json beside this file
    pool_ceilings.py --check    compare it with a fresh computation; exit 1 on a difference

Per row of smartcontracts/vectors/pqz-pool/<set>/max-proof-len.json (op, id and stmtLen from the equal stmts.json row)
and per shape the entry can submit (a PRECOMPILE token: no opening, an empty verdict):
    B (calldata) = max_proof_len padded to 32 B + the entry's counted ABI (ABI below) + the packed ciphertext legs it
                   carries (u: n coefficients of ceil(log2 q) bits; v: 16 coefficients, padded to 32 B; PQP-0027) + a
                   populated delivery (1,856 B) on a CREATOR pass shape
    floor = 15,000 + 64 B
    E = the entry's work + per tree write its EVM side and its op 13 price (the contract spec's table of tree writes) +
        each pool hash the entry computes in Solidity (HASHES) + the codec where it takes a packed ciphertext; the proof
        call's length charge 3 ceil((5 + stmtLen + max_proof_len) / 32) is lengthCharge, apart, deducted once
    a ragequit, per depositor kind (owner 2026-12-13; DEPOSITOR_KINDS): E + the kind's verifier cap (the registry's capped
        call bounds the verifier's frame) + the overhead (the registry's frame around the verifier, AUTH_OVERHEAD), at the
        kind's own signature bytes; an msig at its registered worst case w, which holds its members' overhead: its figure before the authorization (figure - w is its figure) and the largest w
        register admits at the set (the debit bound of CTR-PQZ-0012). The public ragequit's figure is its dearest single
        key's; the hidden ragequit has none: a kind over its figure is refused by the SDK fit check (AnonExitUnfit) and
        exits by the public ragequit
    "7825-margin": floor <= 2^24 - 1,000,000: figure 2^24 - 1,000,000 - 15,000 - 16 B - E - lengthCharge
    "floor-bound": 2^24 - 1,000,000 < floor <= 2^24: figure 48 B - E - lengthCharge, a hard limit
    "over-cap":    floor > 2^24: no figure, no price fits
The rows of an op whose entry fixes no ABI figure yet (17; 20 to 22, the second auditor's) are listed by their keys alone
("noCeiling"), so the ceilings and that list together are the library's price rows.
A missing vector row is an error, never a default. An execution input without a value (op 13's prices before the
owner's run, read from pool-prices.json; an EVM side or the codec without its bound in pool-evm-bounds/bounds.json,
Task 12's forge harness, each bound entering E once) leaves the shape unresolved: no figure, it has not passed. n2560-kmax16384 is a customer set: its
shapes keep bytes and kind only (the Merkle hash plan's Global Constraints)."""

import json
import os
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "../.."))
POOL_VEC = os.path.join(ROOT, "smartcontracts/vectors/pqz-pool")
SETS_DIR = os.path.join(ROOT, "pqz-core/params/sets")
PRICES = os.path.join(HERE, "pool-prices.json")  # op 13's four prices per set, from the owner's run (Task 13)
# the EVM-side bounds before L2 (the Merkle hash plan's Task 12: pool-evm-bounds/bounds.py, its forge harness)
BOUNDS = os.path.join(HERE, "pool-evm-bounds", "bounds.json")
OUT = os.path.join(HERE, "pool-ceilings.json")
CAP = 1 << 24
# the 1,000,000 under 2^24 (owner 2026-12-07), its value kept since a ragequit's work is measured (R2-7). It no longer stands
# in for work the figure leaves out. On a ragequit it still covers: state the runs did not hold (a second registry
# generation's walk, cold reads no row took, another payout key), repricing of the EVM or of op 12, an msig's signatures
# beyond the ABI's one slot (16 gas a byte, about 27,000 for five members), and a shape or kind no run landed. On the other
# entries, measured on forge pins since R2-10, it also covers what a chain adds to a forge row, the shapes no pin holds
# and a pass shape's populated delivery.
LIMIT = CAP - 1_000_000
BASE = 15_000
FIGURE_SETS = ("n2048-kmax1024", "n2304-kmax4096")  # n2560-kmax16384: bytes and kind only
V_COEFFS = 16  # a v leg's coefficients (PQP-0027)
DELIVERY = 1_856  # a populated delivery beyond the empty one (contract spec §10.1)

# the counted ABI beside the padded proof and ciphertext legs, in bytes [computed, the contract spec's §10 and §10.1]:
# step 2 PqzPoolNoteIn 260 + the empty verdict 480; the public withdraw 548 + 512 + 480; step A 1,636; op 10 2,020;
# step B, the link and the ragequits from §10's floors (the ragequit holds its depositor's single-key ML-DSA-65
# signature, 3,309 B padded to 3,328); test_spec_floors checks them against those floors
ABI = {
    "NOTE-IN": 740,
    "WITHDRAW": 1_540,
    "WITHDRAW-COMMIT": 1_636,
    "WITHDRAW-HIDDEN": 2_020,
    "NOTE-OUT": 1_444,
    "LINK": 964,
    "RAGEQUIT-PUB": 5_124,
    "RAGEQUIT-HID": 5_124,
}
# the output ciphertext's v legs: "U" (one, two with the auditor copy U1), 1 (the link, whatever its flags), 0 (none)
LEGS = {"WITHDRAW-HIDDEN": "U", "NOTE-OUT": "U", "RAGEQUIT-HID": "U", "LINK": 1}
TAX_OP = 17  # the taxed payout
AUD2 = "stmts-aud2.json"  # ops 20 to 22, the payouts with the second auditor (SAU-0025), each row with its maxProofLen
PASS = ("WITHDRAW", "WITHDRAW-COMMIT", "WITHDRAW-HIDDEN")  # a CREATOR (C1) row's pass delivery shape
# the ragequits' own work by (relation, v legs), measured in place of the spike's 100,000 and 200,000 (L2 re-review R2-7,
# 2026-12-19): the largest over 135 ragequits landed at n2304-kmax4096 on local copies (both matrices, every depositor kind
# of the configurations soft, precompile and offchain; smartcontracts/evm/runs/2026-12-13-pqz-pool-l2-ragequit-fit.txt) of
#     standard gas - 15,000 - 16 a calldata byte - op 12's price and length charge - the registry's authorization frame
#     - this row's other items (H_6(label), the codec), + 3 a byte up to the maximum proof length,
# rounded up to 5,000. It holds the token's call through its clone and its face (the calldata copied by each), the body and
# the proof's digest, the form's checks, the statement, op 12's input and the exit (the payout blob's regular gas); an
# OFFCHAIN token's verdict too; less 12 gas for each zero byte of the calldata, which 16 B counts whole. At n2048-kmax1024
# no chain ran: its forge pins are 237,000 to 275,000 below, so the same figures bound it.
WORK_RAGEQUIT = {("RAGEQUIT-PUB", 0): 585_000, ("RAGEQUIT-HID", 1): 960_000, ("RAGEQUIT-HID", 2): 1_145_000}
# the other entries' own work by (relation, v legs), measured in place of the spike's 100,000 (an entry that inserts) and
# 200,000 (NOTE-OUT, LINK) (L2 re-review R2-10, 2026-12-19): no chain run holds these entries with their regular and state
# gas apart, so the forge pins of both figure sets (smartcontracts/evm/test/vectors/pqz-pool-gas/<set>.json, a PRECOMPILE
# token at the stand-in's prices; an OFFCHAIN token where the entry writes no tree, since its tree runs in Solidity) by the
# ragequits' rule: <key>_regular + <key>_calldataGas - 16 a calldata byte - the op's price and length charge - this
# shape's other items (its tree writes, hashes and codec; NOTE-IN's state-heavy pin is its assoc-step-2 shape) + 3 a byte
# up to the maximum proof length, the largest rounded up to 5,000. The largest is n2304-kmax4096's in every entry. One
# key has no pin: NOTE-OUT with one leg takes its two legs' figure (the second leg only adds). WITHDRAW-HIDDEN with two
# legs is n2304-kmax4096's synthetic merged auditor-copy pin (PqzPoolMergedTwoLegGasTest, 1,072,553; the Fable review's
# D-1), in place of the extrapolation from n2048-kmax1024 (1,072,980 -> 1,075,000). A pass shape's populated delivery is
# in no pin: the margin under 2^24 covers it. The proof's hash in state (CTR-PQZ-0083: one new slot's regular part and the hash
# of the proof in place) raised every key's dearest pin by 48,000 to 58,000; the two legs' figures are 1,130,577 and 1,156,093.
WORK_ENTRY = {
    ("NOTE-IN", 0): 680_000,
    ("WITHDRAW", 0): 570_000,
    ("WITHDRAW-COMMIT", 0): 635_000,
    ("WITHDRAW-HIDDEN", 1): 930_000,
    ("WITHDRAW-HIDDEN", 2): 1_135_000,
    ("NOTE-OUT", 1): 1_160_000,
    ("NOTE-OUT", 2): 1_160_000,
    ("LINK", 1): 885_000,
}
# (relation, shape) -> the op 13 modes of its tree writes (the contract spec's table of tree writes)
TREE_WRITES = {
    ("NOTE-IN", "basic"): ("APPEND",),
    ("NOTE-IN", "assoc-step-2"): ("APPEND", "PATH"),
    ("WITHDRAW", "basic"): ("APPEND",),
    ("WITHDRAW", "pass"): ("APPEND",),
    ("WITHDRAW-COMMIT", "basic"): ("APPEND",),
    ("WITHDRAW-COMMIT", "pass"): ("APPEND",),
    ("WITHDRAW-HIDDEN", "basic"): ("APPEND",),
    ("WITHDRAW-HIDDEN", "pass"): ("APPEND",),
    ("NOTE-OUT", "basic"): (),
    ("LINK", "basic"): (),
    ("RAGEQUIT-PUB", "basic"): (),
    ("RAGEQUIT-HID", "basic"): (),
}
CODEC = ("WITHDRAW-HIDDEN", "NOTE-OUT", "LINK", "RAGEQUIT-HID")  # the entries that take a packed ciphertext
AUTH = ("RAGEQUIT-PUB", "RAGEQUIT-HID")
# the depositor's authorization of a ragequit per depositor kind (owner 2026-12-13; the CTR-PQZ-0012 holders): (kind,
# verifier path, script/DeployBase.sol's cap constant, the cap, the signature's bytes, UARegistryRegLib._sigBytes); the
# Falcon kinds are Solidity on every chain until the precompile path is built (accounts.md, fndsa-precompile-path)
DEPOSITOR_KINDS = (
    ("mldsa44", "precompile", "CAP_MLDSA44_PRECOMPILE", 200_000, 2_420),
    ("mldsa65", "precompile", "CAP_MLDSA65_PRECOMPILE", 200_000, 3_309),
    ("mldsa87", "precompile", "CAP_MLDSA87_PRECOMPILE", 250_000, 4_627),
    ("mldsa44", "cache", "CAP_MLDSA44", 4_250_000, 2_420),
    ("mldsa65", "cache", "CAP_MLDSA65", 5_950_000, 3_309),
    ("mldsa87", "cache", "CAP_MLDSA87", 8_850_000, 4_627),
    ("fndsa512", "solidity", "CAP_FNDSA512", 2_500_000, 666),
    ("fndsa1024", "solidity", "CAP_FNDSA1024", 5_250_000, 1_280),
)
ABI_SIG = 3_328  # the signature ABI's ragequit rows count: single-key ML-DSA-65, 3,309 B padded
# the registry's requireAuthorized frame less its verifier's, the largest over the same landed rows (mldsa87 on its
# precompile 21,177; fndsa1024 in Solidity 17,031), rounded up to 1,000; the typed digest and the key read are the token's
# work, in WORK_RAGEQUIT
AUTH_OVERHEAD = 22_000
MSIG_A = 192 + ABI_SIG  # an msig's authorization bytes in its debit bound, at the ABI's one signature slot
SIG_GAS_MARGIN = 5_000  # SigCheck.GAS_MARGIN
# the bounds the rows read (bounds.json's items): each tree write's EVM side by op 13 mode (a PATH in a proof row is the
# stored-node association write of step 2 where poolAssocStep() = 2) and the codec by the v legs; bounds.json also holds
# the exclusions' (exclusion1, exclusion2), which no proof row carries
EVM_SIDE = {"APPEND": "append", "PATH": "pathStored"}
EVM_BOUNDS = ("append", "pathStored", "codec1", "codec2", "hashMds", "hashP2")
# the pool hashes an entry computes in Solidity for its statement or its tree write (final review C-2): the label
# H_6(pi; depositNo) where the entry takes it from the deposit record, which holds no label (PQP-0009, PQP-0021,
# PQP-0030), and the association leaf H_5(label) of step 2 where poolAssocStep() = 2, whose label
# PqzPoolExitLib.assocLeaf computes again (review D-2)
LABEL, ASSOC_LEAF = "H_6(label) in Solidity", "H_5(association leaf) in Solidity"
HASHES = {
    ("NOTE-IN", "basic"): (LABEL,),
    ("NOTE-IN", "assoc-step-2"): (LABEL, LABEL, ASSOC_LEAF),
    ("RAGEQUIT-PUB", "basic"): (LABEL,),
    ("RAGEQUIT-HID", "basic"): (LABEL,),
}
HASH_BOUND = {"mds": "hashMds", "p2": "hashP2"}
MERKLE_FIELD = {
    ("APPEND", "mds"): "poolAppendMdsGas",
    ("APPEND", "p2"): "poolAppendP2Gas",
    ("PATH", "mds"): "poolPathMdsGas",
    ("PATH", "p2"): "poolPathP2Gas",
}


class InputError(Exception):
    pass


def key_row(r):
    """a statement row's variant and its price row's key"""
    return {
        k: r["psid" if k == "id" else k] for k in ("relation", "flags", "matrix", "op", "id", "stmtLen", "maxProofLen")
    }


def legs(set_):
    """(bytes of a packed u, bytes of a packed v padded to 32 B) at the set"""
    with open(os.path.join(SETS_DIR, set_, "set.toml"), "rb") as f:
        t = tomllib.load(f)
    bits = (t["q"] - 1).bit_length()
    return t["n"] * bits // 8, (V_COEFFS * bits // 8 + 31) // 32 * 32


def row_shapes(relation, flags):
    """the shapes a PRECOMPILE token can submit on a row"""
    out = ["basic"]
    if relation in PASS and flags[2:4] == "C1":
        out.append("pass")
    if relation == "NOTE-IN":
        out.append("assoc-step-2")
    return out


def kind_of(cd):
    floor = BASE + 64 * cd
    return "7825-margin" if floor <= LIMIT else "floor-bound" if floor <= CAP else "over-cap"


def figure(kind, cd, e):
    """the figure for the key's scheduled price, e = E + the length charge"""
    if kind == "7825-margin":
        return LIMIT - BASE - 16 * cd - e
    if kind == "floor-bound":
        return 48 * cd - e
    return None


def execution(relation, shape, matrix, prices, bounds, nv):
    """E's items, each once: [{item, gas}], gas None where no value exists; bounds: {item: gas} at the set (may lack
    any), nv: the packed ciphertext's v legs"""
    modes = TREE_WRITES[(relation, shape)]
    if relation in AUTH:
        out = [{"item": "entry work (measured on landed ragequits)", "gas": WORK_RAGEQUIT[(relation, nv)]}]
    else:
        out = [{"item": "entry work (measured on the forge pins)", "gas": WORK_ENTRY[(relation, nv)]}]
    for m in modes:
        out.append({"item": f"{m} EVM side", "gas": bounds.get(EVM_SIDE[m])})
        p = None if prices is None else prices[MERKLE_FIELD[(m, matrix)]]
        out.append({"item": f"op 13 {m} {matrix}", "gas": p})
    out += [{"item": h, "gas": bounds.get(HASH_BOUND[matrix])} for h in HASHES.get((relation, shape), ())]
    if relation in CODEC:
        out.append({"item": "codec", "gas": bounds.get("codec2" if nv == 2 else "codec1")})
    return out


def pad32(n):
    return (n + 31) // 32 * 32


def registrable_w(set_):
    """the largest msig worst case w register admits as a PQZ holder at the set (UARegistryRegLib._debitFits, txGasCap
    2^24, a = MSIG_A): w + w / 63 + SigCheck.GAS_MARGIN + PQZ_DEBIT_MIN_GAS + PQZ_DEBIT_RETENTION_GAS + 16 a <= 2^24"""
    with open(os.path.join(SETS_DIR, set_, "set.toml"), "rb") as f:
        t = tomllib.load(f)
    room = CAP - SIG_GAS_MARGIN - t["debit_min_gas"] - t["debit_retention_gas"] - 16 * MSIG_A
    w = room * 63 // 64
    while w + 1 + (w + 1) // 63 <= room:
        w += 1
    while w + w // 63 > room:
        w -= 1
    return w


def depositor(x, e, set_):
    """a ragequit shape's authorization per depositor kind; e = E + the length charge"""
    rows = []
    for name, path, const, cap, sig in DEPOSITOR_KINDS:
        cd = x["calldata"] + pad32(sig) - ABI_SIG
        rows.append(
            {
                "kind": name,
                "path": path,
                "verify": cap,
                "verifySource": f"script/DeployBase.sol {const}",
                "overhead": AUTH_OVERHEAD,
                "sigBytes": pad32(sig),
                "calldata": cd,
                "figure": figure(kind_of(cd), cd, e + cap + AUTH_OVERHEAD),
            }
        )
    msig = {
        "figureBeforeAuth": figure(x["kind"], x["calldata"], e),
        "registrableW": registrable_w(set_),
    }
    return rows, msig


def compute(pool_vec=POOL_VEC, prices=None, bounds=None):
    """prices: {set: {the four chainspec fields}}; None reads PRICES (absent file: no prices). bounds: {set: {item:
    gas}}; None reads BOUNDS (absent file: no bounds)"""

    def read(p):
        if not os.path.isfile(p):
            raise InputError(f"missing input {os.path.relpath(p, ROOT)}")
        with open(p) as f:
            return json.load(f)

    if prices is None:
        prices = read(PRICES) if os.path.isfile(PRICES) else {}
    if bounds is None:
        r = read(BOUNDS) if os.path.isfile(BOUNDS) else {"sets": {}}
        bounds = {s: {k: v["gas"] for k, v in b.items()} for s, b in r["sets"].items()}
    # a gas input is a positive integer: the plugin refuses any other price (final review C-4)
    for what, given in (("bound", bounds), ("price", prices)):
        for s, b in given.items():
            for k, v in b.items():
                if type(v) is not int or v <= 0:
                    raise InputError(f"{s} {k}: the {what} {v!r} is not a positive integer")

    def variants(s, f):
        """{(relation, flags, matrix): row} of the set's file, each variant once"""
        out = {}
        for r in read(os.path.join(pool_vec, s, f))["rows"]:
            k = (r["relation"], r["flags"], r["matrix"])
            if k in out:
                raise InputError(f"{s} {f}: {' '.join(k)} twice")
            out[k] = r
        return out

    sets = sorted(d for d in os.listdir(pool_vec) if os.path.isfile(os.path.join(pool_vec, d, "max-proof-len.json")))
    if not sets:
        raise InputError("no pool set")
    out = {}
    for s in sets:
        p = prices.get(s)
        if p is not None and sorted(p) != sorted(MERKLE_FIELD.values()):
            raise InputError(f"{s}: the price input holds {sorted(p)}, not the four op 13 fields")
        u, v = legs(s)
        # the two files hold the same variants, each once: a variant missing or doubled would lose its key a ceiling
        # with every key still present (final review E-1)
        st, ml = variants(s, "stmts.json"), variants(s, "max-proof-len.json")
        for k in st:
            if k not in ml:
                raise InputError(f"{s} {' '.join(k)}: no max-proof-len.json row")
        rows, keys, bare = [], {}, []
        for k, m in ml.items():
            r = st.get(k)
            if r is None or r["op"] != m["op"] or r["maxProofLen"] != m["maxProofLen"]:
                raise InputError(f"{s} {m['relation']} {m['flags']} {m['matrix']}: no equal stmts.json row")
            # op 17 has no ceiling yet: its rows are priced with the plugin's (the taxed payment plan, Task B1), whose entry fixes
            # the ABI figure
            if m["op"] == TAX_OP:
                bare.append(key_row(r))
                continue
            rel, fl, mx, mpl = r["relation"], r["flags"], r["matrix"], r["maxProofLen"]
            rows.append(key_row(r))
            nv = {"U": 1 + (fl[6:8] == "U1"), 1: 1}.get(LEGS.get(rel), 0)
            for sh in row_shapes(rel, fl):
                cd = (mpl + 31) // 32 * 32 + ABI[rel] + (u + nv * v if nv else 0) + (DELIVERY if sh == "pass" else 0)
                kind = kind_of(cd)
                x = {
                    "variant": f"{rel} {fl} {mx}",
                    "shape": sh,
                    "maxProofLen": mpl,
                    "calldata": cd,
                    "floor": BASE + 64 * cd,
                    "kind": kind,
                    "lengthCharge": 3 * ((5 + r["stmtLen"] + mpl + 31) // 32),
                }
                if s not in FIGURE_SETS:
                    x |= {"figure": None, "status": "informational (a customer set: bytes and kind only)"}
                else:
                    ex = execution(rel, sh, mx, p, bounds.get(s, {}), nv)
                    missing = [e["item"] for e in ex if e["gas"] is None]
                    e = None if missing else sum(e["gas"] for e in ex)
                    if kind == "over-cap":
                        status = "over-cap: no price fits"
                    elif missing:
                        status = f"unresolved: {', '.join(missing)}"
                    else:
                        status = "resolved"
                    x |= {
                        "execution": ex,
                        "figure": None if e is None else figure(kind, cd, e + x["lengthCharge"]),
                        "status": status,
                    }
                    if rel in AUTH and status == "resolved":
                        dk, ms = depositor(x, e + x["lengthCharge"], s)
                        x |= {"depositorKinds": dk, "msig": ms}
                        if rel == "RAGEQUIT-PUB":
                            low = min(dk, key=lambda r: r["figure"])
                            x |= {
                                "figure": low["figure"],
                                "status": f"resolved: per depositor kind, the figure of the dearest single key"
                                f" ({low['kind']} {low['path']})",
                            }
                        else:
                            x |= {
                                "figure": None,
                                "status": "per depositor kind: a kind over its figure is refused by the SDK fit check"
                                " (AnonExitUnfit) and exits by the public ragequit (owner 2026-12-13)",
                            }
                keys.setdefault((r["op"], r["psid"], r["stmtLen"]), []).append(x)
        # nor have ops 20 to 22 (the second-auditor plan's Task P7): their entries are not built. An opening-only tag has no row
        # of its own on the precompile (SAU-0028)
        bare += [key_row(r) for r in variants(s, AUD2).values() if not r["openingOnly"]]
        out[s] = {
            "rows": rows,
            "noCeiling": bare,
            "keys": [{"op": k[0], "id": k[1], "stmtLen": k[2], "shapes": v} for k, v in sorted(keys.items())],
        }
    return {
        "generator": "pqz-core/nethermind/pool_ceilings.py",
        "rule": "PQP-0053 / L1 plan call 14, per shape: floor = 15,000 + 64 B; 7825-margin (floor <= 2^24 - 1,000,000)"
        " = 2^24 - 1,000,000 - 15,000 - 16 B - E - lengthCharge; floor-bound (floor <= 2^24) = 48 B - E - lengthCharge;"
        " over-cap (floor > 2^24): none; B = max_proof_len padded to 32 + the counted ABI + the packed legs + a pass"
        " delivery; a shape with an execution input lacking a value is unresolved; a ragequit per depositor kind: E + the"
        " kind's verifier cap + the registry's overhead at its signature bytes, an msig's figure before its w (owner"
        " 2026-12-13); n2560-kmax16384 bytes and kind only; noCeiling: the price rows of the ops whose entry fixes no ABI"
        " figure yet (17, 20 to 22)",
        "sets": out,
    }


def dump(j):
    return json.dumps(j, indent=1) + "\n"


def main(argv):
    try:
        j = dump(compute())
    except InputError as e:
        print(f"pool_ceilings: {e}", file=sys.stderr)
        return 2
    if argv[1:] == ["--check"]:
        with open(OUT) as f:
            same = f.read() == j
        print(f"pool-ceilings.json {'up to date' if same else 'DIFFERS (rerun pool_ceilings.py)'}")
        return 0 if same else 1
    with open(OUT, "w") as f:
        f.write(j)
    for s, v in json.loads(j)["sets"].items():
        sh = [x for k in v["keys"] for x in k["shapes"]]
        n = {}
        for x in sh:
            st = x["status"].split(":")[0]
            n[st] = n.get(st, 0) + 1
        print(s, f"{len(v['rows'])} rows, {len(v['keys'])} keys, {len(sh)} shapes", n)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
