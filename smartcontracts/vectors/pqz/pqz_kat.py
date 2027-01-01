#!/usr/bin/env python3
"""Independent PQZ KAT (pq-zero-knowledge.md §4, §5, §7; P6e plan Task 4). Python 3 stdlib only (hashlib SHAKE, an own
Keccak-256 checked against hashlib's SHA3 permutation): no numpy, no third-party package, runs under `python3 -I`.

Implements everything of PQZL except the proofs: the matrix A (SHAKE128 "SCAAS-PQZ-A-V2"), CBD, KeyGen, Enc, Dec,
Add / Sub / Trivial, digits, the opTags and the set's two proofSystemIds, every statement layout (build and parse, with the
canonical-encoding rules of the plan's D15 / R6), ctHash, authDigest, the bundle and opening encodings, entryRef.

  pqz_kat.py --check [vector.json ...]   self-test, then recompute every non-proof field of every vector file
                                         (default: every *.json next to this script); exit 1 on any drift
  pqz_kat.py --check --pool <set> [--dir DIR]
                                         the pool rows (pqz-pool L0 Task 20e; DIR: ../pqz-pool/<set>): stmts.json
                                         decoded by gen_set.py's pool layout (header, ctx = typed.json's, words < q,
                                         re-encoded byte for byte); pi, the label H_6(depositNo; pi) and notes.json's
                                         fixture words (gen_pool_hash.py's permutation); step1.json rebuilt from the
                                         op-1 rows with PQP-0020's fold; merkle-op.json, every op 13 row recomputed
                                         (the Merkle hash plan, Task 4). Stated limit: roots, nf, cm, c, cw, linkCommit
                                         and changeLeaf are compared with notes.json only, not recomputed (witness
                                         preimages); pqz-pool-vectors --check and the proofs verifying cover them
  pqz_kat.py --c-keys run.jsonl          compare the C core's keys KAT (pqz-core test/pqz_keys_kat.c output:
                                         SHAKE256, KeyGen, Enc, Dec) with this implementation; exit 1 on any drift

A vector file without a checker here is a failure: the generator (P6e Task 11) adds the file and its checker
together. Public data only: nothing here is constant-time.

Parameter set (owner 2026-10-21: one per build): PQZ_SET=<set> (default n2304-kmax4096, the default of every build
since plan 5h Task 8d; n2048-kmax1024's files are next to this script, every other set's in <set>/); the set's constants come from pqz-core/params/sets/<set>/set.json (gen_set.py), its files from
<set>/ next to this script. PQZH files exist for every set whose set.json says pqzh (plan 5h Task 8c part 2: its preset,
MAX_PROOF_PQZH and MAX_INPUT from set.json too); a set without PQZH has PQZL files only.
"""

import bisect
import glob
import hashlib
import hmac
import json
import math
import os
import sys

V3 = "n2048-kmax1024"
SET = os.environ.get("PQZ_SET", "n2304-kmax4096")  # the builds' default (plan 5h Task 8d)
_HERE = os.path.dirname(os.path.abspath(__file__))
_S = json.load(open(os.path.join(_HERE, "..", "..", "..", "pqz-core", "params", "sets", SET, "set.json")))
VEC_DIR = _HERE if SET == V3 else os.path.join(_HERE, SET)  # the set's vector files
Q = _S["q"]  # v3: 2^42 - 215
D = 64
K = _S["k"]  # v3: 32
N = D * K  # v3: 2048
LOG2Q = _S["log2q"]  # the A expansion's width: values mod 2^LOG2Q, kept if < q (v3: 42)
DELTA = _S["delta"]  # v3: 2^26 - 1
K_MAX, M_BITS, E_BITS = _S["k_max"], _S["mbits"], _S["ebits"] - 1  # |e_T| < 2^E_BITS (v3: 1,024, 14, 24)
B_S, B_E, B_2 = _S["beta_s"], _S["beta_e"], _S["beta_2"]  # v3: 36, 164, 64
B_FRESH = B_E * B_S + B_S * B_E + B_2  # v3: 11,872 (§4.3)
HAS_PQZH = _S["pqzh"]
assert (_S["n"], _S["d"], B_FRESH, _S["lengths"]["pk"]) == (N, D, _S["b_fresh"], 512 * K) and Q % 16 == 9
PK_BYTES = 512 * K  # v3: 16,384
V_BYTES = 128
CT_BYTES = PK_BYTES + V_BYTES
HEADER_BYTES = 640
HEADER = [
    "opTag",
    "proofSystemId",
    "chainId",
    "token",
    "registry",
    "fromUA",
    "toUA",
    "beneficiaryUA",
    "fee",
    "amount",
    "recipient",
    "sendCounter",
    "p",
    "validUntilBlock",
    "auditorOn",
    "shieldIn",
    "chainUid",
    "envelopeBinding",
    "salt",
    "memoHash",
]  # §7.7, 32-byte words
DISC = ["opTag", "proofSystemId", "chainId", "chainUid", "token", "registry", "entryRef", "amount", "kind"]  # §7.9

# ---------------------------------------------------------------- Keccak-256 (rate 136, pad 0x01)
_RC = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = 2**64 - 1


def _keccak_f(a):  # a[x][y], 64-bit lanes
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[x - 1] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _M64) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                r = _ROT[x][y]
                b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << r) | (a[x][y] >> (64 - r))) & _M64 if r else a[x][y]
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def _sponge(data, pad, rate=136, out=32):
    msg = bytearray(data) + bytes([pad])
    msg += bytes(-len(msg) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i : off + 8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(25))[:out]


def keccak256(*parts):
    return _sponge(b"".join(parts), 0x01)


def shake128(data, n):
    return hashlib.shake_128(data).digest(n)


def shake256(data, n):
    return hashlib.shake_256(data).digest(n)


# ---------------------------------------------------------------- ids, tags (§5, CTR-PQZ-0009, P6e D2 / D3)
# the set's ids (plan 5h Task 8d: one per set and proof system): keccak256 of set.json's labels (set.toml pqzl_id /
# pqzh_id); the self-test compares them with gen_set.py's ids and refuses the retired ones
PQZL_ID = keccak256(_S["pqzl_label"].encode())
# a set without PQZH (set.json pqzh false, n2816-kmax65536) has no PQZH id: the zero word, refused (as pqz-stmt)
PQZH_ID = keccak256(_S["pqzh_label"].encode()) if HAS_PQZH else bytes(32)
# PQZL_SPLIT_ID (three-key spec K3-0004): opening tokens' id, SPLIT_FORMS only (FORMS_OF)
PQZL_SPLIT_ID = keccak256(_S["pqzl_split_label"].encode())
# the taxed confidential payment's two ids (op 16, R_TX_TAX; spec 2026-12-22-pqz-taxed-payment PTX-0021): the forms with
# S = 0 and those of an opening token (S = 1); neither serves any other op
PQZL_TAX_ID = keccak256(_S["pqzl_tax_label"].encode())
PQZL_TAX_SPLIT_ID = keccak256(_S["pqzl_tax_split_label"].encode())
KNOWN_IDS = (PQZL_ID, PQZL_SPLIT_ID, PQZH_ID) if HAS_PQZH else (PQZL_ID, PQZL_SPLIT_ID)
# the "other id" negative rows: the other proof system's id, at a set without PQZH another set's PQZL id (n2304-kmax4096's;
# review 8d1b M2: not the zero word, which the "unknown proofSystemId" rows already carry)
OTHER_ROW = "the other system's proofSystemId" if HAS_PQZH else "another set's proofSystemId (n2304-kmax4096 PQZL)"
ID2 = PQZH_ID if HAS_PQZH else PQZL_ID  # the second id the self-test mixes in (PQZL at a set without PQZH)
RETIRED_IDS = {
    "PQZL v2": "2e07e6ed1fd303a08c89b3eab6e8423fdfb8f31202958dd682a0619313798c2f",  # forgeable (lazer#28, F9)
    "PQZL v3": "8079d65b5e5c15e330f7e65c875776dfc1b0f6c93ced90c045e83865d116baef",  # .../mlwe-d64k32-q42l4/v3
    "PQZH v1": "0a47a7689250ba178a52ad5972cdd9153358c022cb694c08d2389e82de2fead4",
}  # .../ligero-fq-r431-.../v1
# this set's ids of plan 5h Task 8d (PQZL v4, PQZH v2), retired by the R0 review fix (2026-10-25), and of the R0 fix
# (PQZL v5, PQZH v3), retired by the three-key round (2026-11-13, K3-0004b: T-35 / T-36), and of the three-key round (PQZL
# v6, split-v1), retired by the header regeneration (owner 2026-12-02): its labels with /v7 -> /v4, /v5, /v6, /split-v1,
# /v4 -> /v2, /v3 (pqz-vectors retired_ids)
assert _S["pqzl_label"].endswith("/v7") and (not HAS_PQZH or _S["pqzh_label"].endswith("/v4"))
assert _S["pqzl_split_label"] == _S["pqzl_label"][:-3] + "/split-v2"
for _v in ("4", "5", "6"):
    RETIRED_IDS["PQZL v" + _v] = keccak256(_S["pqzl_label"][:-3].encode() + b"/v" + _v.encode()).hex()
    if HAS_PQZH and _v != "6":
        RETIRED_IDS["PQZH v" + str(int(_v) - 2)] = keccak256(
            _S["pqzh_label"][:-3].encode() + b"/v" + str(int(_v) - 2).encode()
        ).hex()
RETIRED_IDS["PQZL split-v1"] = keccak256(_S["pqzl_label"][:-3].encode() + b"/split-v1").hex()
OP_NAMES = [
    "TRANSFER",
    "BURN",
    "REFRESH",
    "REGISTER",
    "DISCLOSE-SENDER",
    "DISCLOSE-RECEIVER",
    "DISCLOSE-AUDITOR",
    "TRANSFER-MULTI",
]
OP_TAG = {n: keccak256(b"SCAAS-PQZ-OP-" + n.encode() + b"-V1") for n in OP_NAMES}
OP_BYTE = {
    "TRANSFER": 1,
    "BURN": 2,
    "REFRESH": 2,
    "REGISTER": 3,
    "DISCLOSE-SENDER": 4,
    "DISCLOSE-RECEIVER": 5,
    "DISCLOSE-AUDITOR": 5,
    "TRANSFER-MULTI": 7,
}
STMT_BYTES = {
    "TRANSFER": 640 + 5 * PK_BYTES + 4 * V_BYTES,
    "TRANSFER0": 640 + 4 * PK_BYTES + 3 * V_BYTES,
    "BURN": 640 + 3 * PK_BYTES + 2 * V_BYTES,
    "REFRESH": 640 + 3 * PK_BYTES + 2 * V_BYTES,
    "REGISTER": 96 + PK_BYTES,
    "DISCLOSE-SENDER": 288 + 2 * PK_BYTES + V_BYTES,
    "DISCLOSE-RECEIVER": 288 + 2 * PK_BYTES + V_BYTES,
    "DISCLOSE-AUDITOR": 288 + 2 * PK_BYTES + V_BYTES,  # v3: 83,072 / 66,560 / 50,048 / 16,480 / 33,184
    # PQZL_SPLIT_ID's op 1 (K3-0004): TRANSFER / TRANSFER0 with u_f appended (v3: 99,456 / 82,944)
    "TRANSFER-SPLIT": 640 + 6 * PK_BYTES + 4 * V_BYTES,
    "TRANSFER-SPLIT0": 640 + 5 * PK_BYTES + 3 * V_BYTES,
}
assert STMT_BYTES == _S["lengths"]["stmt"]
# the forms each id serves (K3-0004; pqz-stmt `forms`): PQZL_SPLIT_ID the split transfer, burn, refresh and the sender
# disclosure; PQZL / PQZH every other form (op 7 too) and never the split transfer
FORMS = (
    "TRANSFER",
    "TRANSFER0",
    "BURN",
    "REFRESH",
    "REGISTER",
    "DISCLOSE-SENDER",
    "DISCLOSE-RECEIVER",
    "DISCLOSE-AUDITOR",
    "TRANSFER-MULTI",
)
SPLIT_FORMS = ("TRANSFER-SPLIT", "TRANSFER-SPLIT0", "BURN", "REFRESH", "DISCLOSE-SENDER")
FORMS_OF = {i: (SPLIT_FORMS if i == PQZL_SPLIT_ID else FORMS) for i in KNOWN_IDS}
# the disclosure kind word's low byte, the form's OpeningKind (T-36, review 3w u3-6): SENDER_S 0, RECEIVER_X 1, AUDITOR 2
OPENING_KIND = {"DISCLOSE-SENDER": 0, "DISCLOSE-RECEIVER": 1, "DISCLOSE-AUDITOR": 2}


def word(x):
    """32-byte big-endian word from an int, or from bytes of length <= 32 (left-padded: addresses, 16-byte salt)."""
    if isinstance(x, int):
        return x.to_bytes(32, "big")
    assert len(x) <= 32
    return bytes(32 - len(x)) + bytes(x)


def entry_ref(chain_id, chain_uid, token, from_ua, send_counter):
    """keccak256(abi.encode(keccak256("SCAAS-PQZ-ENTRY-V1"), chainid, chainUid, token, fromUA, sendCounter))."""
    return keccak256(
        keccak256(b"SCAAS-PQZ-ENTRY-V1"),
        word(chain_id),
        word(chain_uid),
        word(token),
        word(from_ua),
        word(send_counter),
    )


PQZ_AUTH_TYPEHASH = keccak256(
    b"PqzAuth(uint8 op,bytes32 opTag,bytes32 psid,uint256 chainId,address token,address registry,bytes32 from,bytes32 to,"
    b"bytes32 beneficiary,uint256 fee,uint256 amount,bytes32 recipient,uint64 sendCounter,uint64 p,uint256 validUntilBlock,"
    b"bool auditorOn,uint256 shieldIn,bytes32 chainUid,bytes32 binding,uint128 salt,bytes32 memoHash,bytes32 bodyHash,"
    b"bytes32 proofHash,bytes32 auditorUA,uint64 auditorKeyVersion,uint8 auditorCheck)"
)
EIP712_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
)


# the bytes a vector row's `auth_digest` binds as its proof (pqz-vectors' AUTH_PROOF): a fixed string, not a proof
AUTH_PROOF = b"pqz-vectors: the proof bytes PqzAuth.proofHash binds (not a proof)"

# the named auditor a row's `auth_digest` binds when its statement has the auditor copies (ABS-0010, pqz-vectors' AUTH_AUDITOR)
AUTH_AUDITOR = b"pqz-vectors: PqzAuth.auditorUA"


def row_auditor(stmt):
    """The three auditor words of a vector row: AUTH_AUDITOR, version 7, flag 2 by the header's auditorOn, else zero."""
    on = int.from_bytes(stmt[448:480], "big") == 1
    return (kec(AUTH_AUDITOR), 7, 2) if on else NO_AUDITOR


NO_AUDITOR = (bytes(32), 0, 0)


def auth_digest(op, stmt, proof, auditor=NO_AUDITOR):
    """The typed `PqzAuth` (TS-D19): hashStruct = typehash, op, the 640 header bytes as words, bodyHash = keccak256(stmt[640:]),
    proofHash = keccak256(proof) (ARCH-POS-0033, owner 2026-11-30), the named auditor's three words `(auditorUA,
    auditorKeyVersion, auditorCheck)` (0 without the copies, on a burn and on a pool deposit), under the token's domain: name, version 1, and the statement's own chainId, token and chainUid (the salt) words."""
    domain = keccak256(
        EIP712_DOMAIN_TYPEHASH, keccak256(b"SCaaS PqzToken"), keccak256(b"1"), stmt[64:96], stmt[96:128], stmt[512:544]
    )
    named = auditor[0] + word(auditor[1]) + word(auditor[2])
    return keccak256(
        b"\x19\x01", domain, keccak256(PQZ_AUTH_TYPEHASH, word(op), stmt[:640], kec(stmt[640:]), kec(proof), named)
    )


def ct_hash(ct):
    assert len(ct) == CT_BYTES
    return keccak256(ct)


# ---------------------------------------------------------------- ring R_q = Z_q[X]/(X^64 + 1)
def _pack(cs):  # Kronecker substitution, 64-bit slots, non-negative coefficients
    return int.from_bytes(b"".join(c.to_bytes(8, "little") for c in cs), "little")


def _unpack(x, n):
    b = x.to_bytes(8 * n, "little")
    return [int.from_bytes(b[8 * i : 8 * i + 8], "little") for i in range(n)]


def dot(big, small):
    """sum_j big[j] * small[j] in R_q; big: polys with coefficients in [0, q) (or their _pack), small: polys with
    coefficients in [-1, 1]. Slot sums stay below k * 64 * q < 2^64 (v3: 32 * 64 * q)."""
    accp = accn = 0
    for a, s in zip(big, small):
        a = a if isinstance(a, int) else _pack(a)
        accp += a * _pack([c if c > 0 else 0 for c in s])
        accn += a * _pack([-c if c < 0 else 0 for c in s])
    p, n = _unpack(accp, 2 * D), _unpack(accn, 2 * D)
    return [(p[k] - p[k + D] - n[k] + n[k + D]) % Q for k in range(D)]


def polys(vec):  # N coefficients -> K polys
    return [list(vec[D * i : D * i + D]) for i in range(K)]


def matrix_A():
    """A[i][j] from SHAKE128("SCAAS-PQZ-A-V2" || u8(i) || u8(j)): 8-byte BE words, low LOG2Q bits, keep if < q."""
    A = []
    for i in range(K):
        row = []
        for j in range(K):
            n, cs = 8 * D + 64, []
            while len(cs) < D:
                st = shake128(b"SCAAS-PQZ-A-V2" + bytes([i, j]), n)
                cs = [
                    v for v in (int.from_bytes(st[o : o + 8], "big") & (2**LOG2Q - 1) for o in range(0, n, 8)) if v < Q
                ]
                n *= 2
            row.append(cs[:D])
        A.append(row)
    return A


_A = None
_AP = None


def A():
    global _A, _AP
    if _A is None:
        _A = matrix_A()
        _AP = [[_pack(p) for p in row] for row in _A]
    return _A


def a_bytes():
    return b"".join(enc_poly(p) for row in A() for p in row)  # A[0][0], A[0][1], ...: K x K x 512 B


def mul_A(s):  # A·s
    A()
    return [dot(_AP[i], s) for i in range(K)]


def mul_AT(r):  # A^T·r
    A()
    return [dot([_AP[j][i] for j in range(K)], r) for i in range(K)]


# ---------------------------------------------------------------- encodings
def enc_poly(p, n=D):
    return b"".join(c.to_bytes(8, "big") for c in p[:n])


def enc_vec(v):
    return b"".join(enc_poly(p) for p in v)


class NonCanonical(ValueError):
    pass


def dec_coeffs(b):
    cs = [int.from_bytes(b[o : o + 8], "big") for o in range(0, len(b), 8)]
    if any(c >= Q for c in cs):
        raise NonCanonical("coefficient >= q")
    return cs


def dec_vec(b):
    assert len(b) == PK_BYTES
    return polys(dec_coeffs(b))


# ---------------------------------------------------------------- §4.2 algorithms
def bits_lsb(stream):
    return "".join(format(x, "08b")[::-1] for x in stream)


def cbd(bits, pos, eta, n):
    """n coefficients CBD_eta from the bit string (LSB-first) at pos: a = sum of eta bits, b = the next eta, a - b."""
    out = []
    for _ in range(n):
        a = bits.count("1", pos, pos + eta)
        b = bits.count("1", pos + eta, pos + 2 * eta)
        out.append(a - b)
        pos += 2 * eta
    return out, pos


def sq(v):
    return sum(c * c for c in v)


KEYGEN_TAG = b"SCAAS-PQZ-KEYGEN-V2" + bytes([len(SET)]) + SET.encode()  # the set's name in it (review R2-C3)


def keygen_sample(seed32, max_ctr=64, bs=B_S, be=B_E):
    """(s, e, ctr): SHAKE256("SCAAS-PQZ-KEYGEN-V2" || u8(len(set)) || set || seed32 || be4(ctr)), s <- CBD_1^n then
    e <- CBD_20^n from one stream; resample while ||s|| > beta_s or ||e|| > beta_e; ctr >= 64 is an error."""
    assert len(seed32) == 32
    for ctr in range(max_ctr):
        bits = bits_lsb(shake256(KEYGEN_TAG + seed32 + ctr.to_bytes(4, "big"), (2 * N + 40 * N) // 8))
        s, p = cbd(bits, 0, 1, N)
        e, _ = cbd(bits, p, 20, N)
        if sq(s) <= bs * bs and sq(e) <= be * be:
            return s, e, ctr
    raise ValueError("KeyGen: counter 64 reached")


def keygen(seed32, bs=B_S, be=B_E):
    """(pk bytes, s, e, ctr); pk = A·s + e. bs, be: the norm thresholds (lowered only to test the resample path)."""
    s, e, ctr = keygen_sample(seed32, bs=bs, be=be)
    t = mul_A(polys(s))
    pk = [[(t[i][k] + e[D * i + k]) % Q for k in range(D)] for i in range(K)]
    return enc_vec(pk), s, e, ctr


def enc_sample(seed_enc, n, max_ctr=64, bs=B_S, be=B_E, b2=B_2):
    """(r, e1, [e2_j], ctr) from SHAKE256("SCAAS-PQZ-ENC-V1" || seed_enc || be4(ctr)), one stream in that order."""
    assert len(seed_enc) == 32
    for ctr in range(max_ctr):
        bits = bits_lsb(
            shake256(b"SCAAS-PQZ-ENC-V1" + seed_enc + ctr.to_bytes(4, "big"), (2 * N + 40 * N + 40 * 16 * n) // 8)
        )
        r, p = cbd(bits, 0, 1, N)
        e1, p = cbd(bits, p, 20, N)
        e2 = []
        for _ in range(n):
            x, p = cbd(bits, p, 20, 16)
            e2.append(x)
        if sq(r) <= bs * bs and sq(e1) <= be * be and all(sq(x) <= b2 * b2 for x in e2):
            return r, e1, e2, ctr
    raise ValueError("Enc: counter 64 reached")


def encrypt(pks, msgs, r, e1, e2, win=None):
    """u = A^T r + e1; v_j[i] = (pk_j^T r)[16 w_j + i] + e2_j[i] + Delta * m_j[i] mod q (w_j = win[j], the window,
    default 0; R0-1). pks: bytes; msgs: 16 digits each."""
    rp = polys(r)
    t = mul_AT(rp)
    u = enc_vec([[(t[i][k] + e1[D * i + k]) % Q for k in range(D)] for i in range(K)])
    vs = []
    for j, (pk, m, x) in enumerate(zip(pks, msgs, e2)):
        a, o = dot(dec_vec(pk), rp), 16 * (win[j] if win else 0)
        vs.append(enc_poly([(a[o + i] + x[i] + DELTA * m[i]) % Q for i in range(16)], 16))
    return u, vs


def enc_seed(pks, msgs, seed_enc, bs=B_S, be=B_E, b2=B_2, win=None):
    """(u, [v_j], ctr) = Enc({(pk_j, m_j)}, seed_enc), recipient j at window win[j] (default 0)."""
    r, e1, e2, ctr = enc_sample(seed_enc, len(pks), bs=bs, be=be, b2=b2)
    u, vs = encrypt(pks, msgs, r, e1, e2, win)
    return u, vs, ctr


def centre(x):
    x %= Q
    return x - Q if x > Q // 2 else x


def dec(s, ct, win=0):
    """(M[16], noise[16], value): w_i = centre(v_i - (u^T s)_{16 win + i}) (win: the v's window, R0-1), M_i =
    round(w_i / Delta) (no ties: Delta odd)."""
    u, v = dec_vec(ct[:PK_BYTES]), dec_coeffs(ct[PK_BYTES:])
    a = dot(u, polys(s))
    M, noise = [], []
    for i in range(16):
        w = centre(v[i] - a[16 * win + i])
        m = (2 * w + DELTA) // (2 * DELTA)
        M.append(m)
        noise.append(w - DELTA * m)
    return M, noise, sum(m * 16**i for i, m in enumerate(M))


def ct_add(a, b, sign=1):
    x, y = dec_coeffs(a), dec_coeffs(b)
    return b"".join(((p + sign * q) % Q).to_bytes(8, "big") for p, q in zip(x, y))


def ct_sub(a, b):
    return ct_add(a, b, -1)


def trivial(m):
    return bytes(PK_BYTES) + enc_poly([(DELTA * d) % Q for d in m], 16)


def digits(x):
    assert 0 <= x < 2**64
    return [(x >> (4 * i)) & 15 for i in range(16)]


# ---------------------------------------------------------------- statements (§7.2, §7.7, §7.9; plan D15 / R6)
def build_header(op, f):
    """f: dict of header fields (ints or bytes; missing = 0); opTag and proofSystemId from op and f['proofSystemId']
    (default PQZL)."""
    w = dict(f)
    w["opTag"] = OP_TAG[op]
    w.setdefault("proofSystemId", PQZL_ID)
    if "salt" in w and not isinstance(w["salt"], int):
        assert len(w["salt"]) == 16
    return b"".join(word(w.get(k, 0)) for k in HEADER)


def build_debit(op, f, pk_f, T, out, pk_t=None, pk_a=None, u_f=None):
    """TRANSFER: header || pk_f || pk_t || [pk_a] || T || out (out = u || v_t || v_f || [v_a]) || [u_f] (u_f: the split
    transfer of PQZL_SPLIT_ID, K3-0004); BURN / REFRESH: header || pk_f || T || out (out = u || v_f). auditorOn follows
    pk_a (R6)."""
    if op == "TRANSFER":
        f = dict(f, auditorOn=1 if pk_a is not None else 0)
        assert u_f is None or len(u_f) == PK_BYTES
        body = pk_f + pk_t + (pk_a or b"") + T + out + (u_f or b"")
        assert len(out) == PK_BYTES + (4 if pk_a is not None else 3) * V_BYTES - V_BYTES
    else:
        assert op in ("BURN", "REFRESH") and pk_t is None and pk_a is None and len(out) == CT_BYTES
        body = pk_f + T + out
    return build_header(op, f) + body


def build_register(message, pk, psid=PQZL_ID):
    return OP_TAG["REGISTER"] + psid + word(message) + pk


def build_disclose(op, f, pk, u, v):
    w = dict(f, opTag=OP_TAG[op])
    w.setdefault("proofSystemId", PQZL_ID)
    return b"".join(word(w.get(k, 0)) for k in DISC) + pk + u + v


# header words the contract always writes as 0 for the form (§7.7 "toUA (0 for burn/refresh)", "amount (burn; else
# 0)", "recipient (burn; else 0)", "salt (burn/refresh 0)"; §7.5 refresh: amount = 0 and recipient = 0; a burn has no
# auditor); checked in HEADER order after the scalars, the salt form and auditorOn (P6e D15, controller 2026-10-14)
ZERO_WORDS = {
    "TRANSFER": ("amount", "recipient"),
    "BURN": ("toUA", "auditorOn", "salt"),
    "REFRESH": ("toUA", "amount", "recipient", "auditorOn", "salt"),
}


def _scalar(b, name):  # a header word the relations read: < 2^64
    x = int.from_bytes(b, "big")
    if x >= 2**64:
        raise NonCanonical(name + " >= 2^64")
    return x


def parse(op_byte, stmt, ids=KNOWN_IDS):
    """Statement -> dict (op name, words, objects), or NonCanonical / ValueError for every D15 / R6 rule: length of
    the op (op 1 by length: 83,072 auditor on, 66,560 off), opTag of the op, a known proofSystemId, coefficients < q,
    fee / amount < 2^64 (every debit form: the decoder is stricter than the relations, which read amount only for
    BURN), the salt word = 16 zero bytes || salt (CTR-PQZ-0019; pqz-core only hashes it, the decoder enforces it),
    auditorOn equal to the length's value, and the words §7.7 / §7.5 fix to 0 (ZERO_WORDS: a transfer's amount and
    recipient, a burn's toUA / auditorOn / salt, a refresh's toUA / amount / recipient / auditorOn / salt)."""
    tag = stmt[:32]
    names = [n for n in OP_NAMES if OP_TAG[n] == tag and OP_BYTE[n] == op_byte]
    if not names:
        raise ValueError("opTag does not belong to op")
    op = names[0]
    psid = stmt[32:64]
    if psid not in ids:
        raise ValueError("unknown proofSystemId")
    n = len(stmt)
    split = psid == PQZL_SPLIT_ID
    # op 1's form by length under the id (K3-0004: the two ids' op 1 lengths never collide), then the id serves the form
    form = op
    if op == "TRANSFER":
        form = (
            "TRANSFER-SPLIT" + ("0" if n == STMT_BYTES["TRANSFER-SPLIT0"] else "")
            if split
            else "TRANSFER0"
            if n == STMT_BYTES["TRANSFER0"]
            else "TRANSFER"
        )
    if form not in FORMS_OF[psid]:
        raise ValueError("unknown proofSystemId")
    if op == "TRANSFER-MULTI":
        return parse_multi(stmt, psid)
    out = {"op": op}
    if op == "REGISTER":
        if n != STMT_BYTES[op]:
            raise ValueError("length")
        out["message"] = stmt[64:96]
        dec_vec(stmt[96:])
        out["pk"] = stmt[96:]
        return out
    if op.startswith("DISCLOSE"):
        if n != STMT_BYTES[op]:
            raise ValueError("length")
        for i, k in enumerate(DISC):
            out[k] = stmt[32 * i : 32 * i + 32]
        _scalar(out["amount"], "amount")
        # kind = OpeningKind + 256 w < 2^16: the form's OpeningKind (T-36); w = 0 but for AUDITOR, w < S_AUD there (R0-1)
        k = int.from_bytes(out["kind"], "big")
        if k >> 16 or (k >> 8) >= (S_AUD if op == "DISCLOSE-AUDITOR" else 1) or k & 255 != OPENING_KIND[op]:
            raise ValueError("kind")
        o = 32 * len(DISC)
        out["pk"], out["u"], out["v"] = (
            stmt[o : o + PK_BYTES],
            stmt[o + PK_BYTES : o + 2 * PK_BYTES],
            stmt[o + 2 * PK_BYTES :],
        )
        dec_coeffs(stmt[o:])
        return out
    aud = None
    if op == "TRANSFER":
        pre = "TRANSFER-SPLIT" if split else "TRANSFER"
        aud = {STMT_BYTES[pre]: 1, STMT_BYTES[pre + "0"]: 0}.get(n)
        if aud is None:
            raise ValueError("length")
    elif n != STMT_BYTES[op]:
        raise ValueError("length")
    for i, k in enumerate(HEADER):
        out[k] = stmt[32 * i : 32 * i + 32]
    _scalar(out["fee"], "fee")
    _scalar(out["amount"], "amount")
    if out["salt"][:16] != bytes(16):
        raise NonCanonical("salt word not 16 zero bytes || salt")
    a = int.from_bytes(out["auditorOn"], "big")
    if op == "TRANSFER" and a != aud:
        raise ValueError("auditorOn does not match the length")
    for k in HEADER:
        if k in ZERO_WORDS[op] and any(out[k]):
            raise NonCanonical(k + " must be 0")
    body = stmt[HEADER_BYTES:]
    dec_coeffs(body)
    keys = ["pk_f"] + (["pk_t"] + (["pk_a"] if aud else []) if op == "TRANSFER" else [])
    o = 0
    for k in keys:
        out[k], o = body[o : o + PK_BYTES], o + PK_BYTES
    out["T"], o = body[o : o + CT_BYTES], o + CT_BYTES
    out["u"], o = body[o : o + PK_BYTES], o + PK_BYTES
    vk = (["v_t", "v_f"] + (["v_a"] if aud else [])) if op == "TRANSFER" else ["v_f"]
    for k in vk:
        out[k], o = body[o : o + V_BYTES], o + V_BYTES
    if split and op == "TRANSFER":
        out["u_f"], o = body[o : o + PK_BYTES], o + PK_BYTES
    assert o == len(body)
    return out


# ---------------------------------------------------------------- op 7 R_TXM (P6-ANON plan §4, D6, R4, D3 / D20)
# legs per randomness group (r_g, e1_g, u_g) without the auditor (D4); with it S_AUD (set.json s_aud; owner 2026-10-25,
# R0-1 direction 2: the auditor copy of leg j at the window j mod S_AUD of pk_a^T r_g; pqzl/params/anon/hints-s.txt)
LEGS_PER_GROUP = 4
S_AUD = _S["s_aud"]


def lpg(aud):
    return S_AUD if aud else LEGS_PER_GROUP


# op 7 leg counts per id, either auditor mode (pqz-stmt built_legs; D20)
BUILT_LEGS = {PQZL_ID: (1, 2, 4, 8)} | ({PQZH_ID: (1, 2, 4)} if HAS_PQZH else {})
MULTI_HEADER = [{"toUA": "recipientsHash", "recipient": "M"}.get(k, k) for k in HEADER]


def groups(m, aud):
    return -(-m // lpg(aud))


def multi_len(m, aud):
    """640 || pk_f || pk_0..pk_{M-1} || [pk_a] || T || u_0..u_{G-1} || v_0..v_{M-1} || v_f || [v_{a,0}..v_{a,M-1}]"""
    return HEADER_BYTES + (1 + m + aud) * PK_BYTES + CT_BYTES + groups(m, aud) * PK_BYTES + (m + 1 + aud * m) * V_BYTES


def recipients_hash(uas):
    """recipientsHash = keccak256 of the recipients' UAs in leg order, each a 32-byte word (12 zero bytes ||
    address)."""
    return keccak256(b"".join(word(a) for a in uas))


def build_multi(f, pk_f, pks, T, us, vs, v_f, pk_a=None, v_as=None):
    """Op 7 statement. f: header fields by MULTI_HEADER name (recipientsHash in word 192; M = len(pks) in word 320 and
    auditorOn from pk_a are set here); pks / us / vs / v_as: lists of objects."""
    m, aud = len(pks), pk_a is not None
    assert len(us) == groups(m, aud) and len(vs) == m and (v_as is not None) == aud and (not aud or len(v_as) == m)
    w = dict(f, M=m, auditorOn=int(aud), opTag=OP_TAG["TRANSFER-MULTI"])
    w.setdefault("proofSystemId", PQZL_ID)
    return (
        b"".join(word(w.get(k, 0)) for k in MULTI_HEADER)
        + pk_f
        + b"".join(pks)
        + (pk_a or b"")
        + T
        + b"".join(us)
        + b"".join(vs)
        + v_f
        + b"".join(v_as or [])
    )


def parse_multi(stmt, psid):
    """Op 7 after opTag and id (parse): header present, the auditorOn word (0 / 1) and the M word (one of
    BUILT_LEGS[id]) fix the length (R4; the length alone does not: (M = 1, on) and (M = 2, off) are both
    83,072 B), then fee / amount < 2^64, the salt form, amount = 0, coefficients < q."""
    if len(stmt) < HEADER_BYTES:
        raise ValueError("length")
    out = {"op": "TRANSFER-MULTI"}
    for i, k in enumerate(MULTI_HEADER):
        out[k] = stmt[32 * i : 32 * i + 32]
    m, aud = int.from_bytes(out["M"], "big"), int.from_bytes(out["auditorOn"], "big")
    if aud not in (0, 1):
        raise ValueError("auditorOn does not match the length")
    if m not in BUILT_LEGS[psid]:
        raise ValueError("M not a built leg count")
    if len(stmt) != multi_len(m, aud):
        raise ValueError("length")
    out["legs"], out["auditor"] = m, aud
    _scalar(out["fee"], "fee")
    _scalar(out["amount"], "amount")
    if out["salt"][:16] != bytes(16):
        raise NonCanonical("salt word not 16 zero bytes || salt")
    if any(out["amount"]):
        raise NonCanonical("amount must be 0")
    body = stmt[HEADER_BYTES:]
    dec_coeffs(body)
    o = 0

    def take(k):
        nonlocal o
        o += k
        return body[o - k : o]

    out["pk_f"] = take(PK_BYTES)
    out["pks"] = [take(PK_BYTES) for _ in range(m)]
    if aud:
        out["pk_a"] = take(PK_BYTES)
    out["T"] = take(CT_BYTES)
    out["us"] = [take(PK_BYTES) for _ in range(groups(m, aud))]
    out["vs"] = [take(V_BYTES) for _ in range(m)]
    out["v_f"] = take(V_BYTES)
    if aud:
        out["v_as"] = [take(V_BYTES) for _ in range(m)]
    assert o == len(body)
    return out


# ---------------------------------------------------------------- op 16 R_TX_TAX (spec 2026-12-22-pqz-taxed-payment §3.1, §4)
OP_TAX, TAX_TAG = 16, keccak256(b"SCAAS-PQZ-OP-TRANSFER-TAX-V1")
assert TAX_TAG.hex() == _S["tax_op"][1] and _S["pqzl_tax_id"] == PQZL_TAX_ID.hex()
assert _S["pqzl_tax_split_id"] == PQZL_TAX_SPLIT_ID.hex()
TAX_BLOCK = [
    "payee",
    "taxAccount",
    "feePayee",
    "taxRateLo",
    "taxFloor",
    "taxRateHi",
    "taxCap",
    "minAmt",
    "feeRateLo",
    "feeFloor",
    "payId",
    "envHash",
]  # PTX-0001, 32-byte words after the header
TAX_NUM = {k: 10**6 if k.endswith(("RateLo", "RateHi")) else 2**64 - 1 for k in TAX_BLOCK[3:10]}
TAX_IDS = {"pqzl_tax": PQZL_TAX_ID, "pqzl_tax_split": PQZL_TAX_SPLIT_ID}


def tax_len(s, f, a):
    """§4.3: 1,024 + PK (5 + 2F + A + S) + 128 (4 + F + A (2 + F))"""
    return HEADER_BYTES + 384 + PK_BYTES * (5 + 2 * f + a + s) + V_BYTES * (4 + f + a * (2 + f))


def parse_tax(stmt):
    """An op 16 statement, in §4.3's decoder order: opTag, id, header present, auditorOn 0 / 1, F from feePayee, S from
    the id, the length of (S, F, A), each block word's range (the fee words 0 without a fee payee), fee, amount, salt, the
    header words that are 0, coefficients."""
    if stmt[:32] != TAX_TAG:
        raise ValueError("opTag does not belong to op")
    if stmt[32:64] not in TAX_IDS.values():
        raise ValueError("unknown proofSystemId")
    s = int(stmt[32:64] == PQZL_TAX_SPLIT_ID)
    if len(stmt) < HEADER_BYTES:
        raise ValueError("length")
    out = {k: stmt[32 * i : 32 * i + 32] for i, k in enumerate(HEADER)}
    a = int.from_bytes(out["auditorOn"], "big")
    if a > 1:
        raise ValueError("auditorOn does not match the length")
    if len(stmt) < HEADER_BYTES + 384:
        raise ValueError("length")
    b = {k: stmt[HEADER_BYTES + 32 * i : HEADER_BYTES + 32 * i + 32] for i, k in enumerate(TAX_BLOCK)}
    f = int(any(b["feePayee"]))
    if len(stmt) != tax_len(s, f, a):
        raise ValueError("length")
    for k, top in TAX_NUM.items():
        if int.from_bytes(b[k], "big") > top:
            raise NonCanonical(f"TaxWord({k})")
    for k in ("feeRateLo", "feeFloor"):
        if not f and any(b[k]):
            raise NonCanonical(k + " must be 0")
    _scalar(out["fee"], "fee")
    _scalar(out["amount"], "amount")
    if out["salt"][:16] != bytes(16):
        raise NonCanonical("salt word not 16 zero bytes || salt")
    for k in ("toUA", "amount", "recipient"):
        if any(out[k]):
            raise NonCanonical(k + " must be 0")
    dec_coeffs(stmt[HEADER_BYTES + 384 :])
    return dict(out, op="TRANSFER-TAX", form=(s, f, a), block=b)


def tax_group_seed(seed_enc, g, legs):
    """PTX-0022: seed_grp(g) = SHAKE256("SCAAS-PQZ-ENC-TAXGRP-V1" || seed_enc || be4(g) || (UA_j || keccak256(pk_j)) for the
    group's legs)[0..32); legs: [(UA, pk)]"""
    named = b"".join(ua + kec(pk) for ua, pk in legs)
    return shake256(b"SCAAS-PQZ-ENC-TAXGRP-V1" + seed_enc + g.to_bytes(4, "big") + named, 32)


def enc_tax(s, pk_f, d_f, legs, pk_a, seed_enc):
    """R_TX_TAX's encryption (PTX-0022). legs: [(UA, pk, digits)], the payee, the tax account[, the fee payee]. S = 0: the
    payment group from seed_enc with the new balance after its legs, the fee group from seed_enc_1; S = 1: seed_grp(1),
    seed_grp(2), and the sender's own group, the last, from seed_enc. The auditor's copy of a group's i-th leg at window i."""
    o = {k: [] for k in ("us", "vs", "v_as", "rs", "e1s", "e2", "e2_a", "seeds")}
    for g, grp in ((1, legs[:2]), (2, legs[2:])):
        if not grp:
            continue
        n, own = len(grp), g == 1 and not s
        aud = grp if pk_a is not None else []
        pks = [x[1] for x in grp] + [pk_f] * own + [pk_a] * len(aud)
        msgs = [x[2] for x in grp] + [d_f] * own + [x[2] for x in aud]
        win = [0] * (n + own) + list(range(len(aud)))
        seed = tax_group_seed(seed_enc, g, [x[:2] for x in grp]) if s else enc_group_seed(seed_enc, g - 1)
        r, e1, e2, _ = enc_sample(seed, len(pks))
        u, vs = encrypt(pks, msgs, r, e1, e2, win)
        o["us"].append(u), o["rs"].append(r), o["e1s"].append(e1), o["seeds"].append(seed)
        o["vs"] += vs[:n]
        o["e2"] += e2[:n]
        if own:
            o["v_f"], o["e2_f"] = vs[n], e2[n]
        o["v_as"] += vs[n + own :]
        o["e2_a"] += e2[n + own :]
    if s:
        r, e1, e2, _ = enc_sample(seed_enc, 1)
        u, vs = encrypt([pk_f], [d_f], r, e1, e2)
        o["us"].append(u), o["rs"].append(r), o["e1s"].append(e1)
        o["v_f"], o["e2_f"] = vs[0], e2[0]
    return o


def tax_rule_ok(b, n, t, f):
    """PTX-0002 by its right-hand (floor) forms: T between the floor and the cap, N at least minAmt, F at least its floor"""
    x = {k: int.from_bytes(b[k], "big") for k in TAX_NUM}
    return (
        x["taxRateLo"] * n // 10**6 + x["taxFloor"] <= t <= (x["taxRateHi"] * n + 10**6 * x["taxCap"]) // 10**6
        and n >= x["minAmt"]
        and f >= x["feeRateLo"] * n // 10**6 + x["feeFloor"]
    )


def enc_group_seed(seed_enc, g):
    """seed_enc_g of R_TXM group g (P6-ANON D13): seed_enc for g = 0, else SHAKE256("SCAAS-PQZ-ENC-GROUP-V1" ||
    seed_enc || be4(g))[0..32)."""
    return seed_enc if g == 0 else shake256(b"SCAAS-PQZ-ENC-GROUP-V1" + seed_enc + g.to_bytes(4, "big"), 32)


def enc_multi(pk_f, d_f, legs, pk_a, seed_enc):
    """The R_TXM encryption (P6-ANON §4, D13): group g (legs j with j // s = g, s = S_AUD with the auditor, 4 without)
    is one Enc from enc_group_seed(seed_enc, g) to its legs, then (g = 0) pk_f with d_f, then (pk_a given) pk_a once per
    leg of the group with that leg's digits, the copy of the group's i-th leg at window i (R0-1). legs: [(pk_j,
    digits_j)]. -> dict: us, vs, v_f, v_as, and the witness parts rs, e1s, e2 (legs), e2_f, e2_a, ctrs."""
    o = {k: [] for k in ("us", "vs", "v_as", "rs", "e1s", "e2", "e2_a", "ctrs")}
    sg = lpg(pk_a is not None)
    for g in range(groups(len(legs), pk_a is not None)):
        grp = legs[sg * g : sg * (g + 1)]
        n = len(grp)
        pks = [x[0] for x in grp] + ([pk_f] if g == 0 else []) + ([pk_a] * n if pk_a is not None else [])
        msgs = [x[1] for x in grp] + ([d_f] if g == 0 else []) + ([x[1] for x in grp] if pk_a is not None else [])
        win = [0] * (n + (g == 0)) + (list(range(n)) if pk_a is not None else [])
        r, e1, e2, ctr = enc_sample(enc_group_seed(seed_enc, g), len(pks))
        u, vs = encrypt(pks, msgs, r, e1, e2, win)
        a0 = n + (g == 0)
        o["us"].append(u), o["rs"].append(r), o["e1s"].append(e1), o["ctrs"].append(ctr)
        o["vs"] += vs[:n]
        o["e2"] += e2[:n]
        if g == 0:
            o["v_f"], o["e2_f"] = vs[n], e2[n]
        o["v_as"] += vs[a0:]
        o["e2_a"] += e2[a0:]
    return o


def hkdf_expand(prk, info, n):
    """HKDF-Expand-SHA256 (RFC 5869)."""
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + t, i + 1
    return out[:n]


def memo_stream(key_seed, hw, salt, n):
    """the op 7 memo keystream (P6-ANON §5.4, CTR-PQZ-0023): key = HKDF-SHA256(IKM key_seed, no salt, info "PQZ/memo/v1"
    || chainUid || token (20 bytes) || fromUA || sendCounter || salt) (32 B), sendCounter the 32-byte header word as it
    stands (owner 2026-12-02); ks = HKDF-Expand-SHA256(key, "PQZ/memo/ks/v1", n). hw: header words by MULTI_HEADER name."""
    prk = hmac.new(bytes(32), key_seed, hashlib.sha256).digest()
    key = hkdf_expand(
        prk, b"PQZ/memo/v1" + hw["chainUid"] + hw["token"][12:] + hw["fromUA"] + hw["sendCounter"] + salt, 32
    )
    return hkdf_expand(key, b"PQZ/memo/ks/v1", n)


def memo_seal(key_seed, hw, aud, legs):
    """memo = salt || ((u8(auditorOn) || u8(M) || (be8(a_j) || UA_j)_{j<M}) XOR ks) (18 + 40 M bytes); legs: [(a_j,
    UA_j word)]; salt = the low 16 bytes of the salt word."""
    plain = bytes([int(aud), len(legs)]) + b"".join(a.to_bytes(8, "big") + ua for a, ua in legs)
    salt = hw["salt"][16:]
    return salt + bytes(x ^ y for x, y in zip(plain, memo_stream(key_seed, hw, salt, len(plain))))


def memo_open(key_seed, hw, memo):
    """memo_seal backwards: (auditorOn, [(a_j, UA_j)]), or None for a length other than 18 + 40 M, an M byte that
    disagrees with it, or a flags byte other than 0 / 1 (pqz-ffi memo::open)."""
    if len(memo) < 58 or (len(memo) - 18) % 40:
        return None
    ks = memo_stream(key_seed, hw, memo[:16], len(memo) - 16)
    plain = bytes(x ^ y for x, y in zip(memo[16:], ks))
    if plain[0] > 1 or 18 + 40 * plain[1] != len(memo):
        return None
    return plain[0] == 1, [
        (int.from_bytes(plain[i : i + 8], "big"), plain[i + 8 : i + 40]) for i in range(2, len(plain), 40)
    ]


def bundle(salt16, u, v_t, v_a, to_ua):
    """R = salt(16) || P(u) || P(v_t) || [P(v_a)] || toUA(32), every part in the stored form (CTR-PQZ-0023; P46: 13,480 B,
    13,388 B without v_a at n2304-kmax4096): the preimage of transferCiphertextHash (early audit 2026-12-02 PQH-2)."""
    assert len(salt16) == 16
    return salt16 + pack_stored(u) + pack_stored(v_t) + (pack_stored(v_a) if v_a else b"") + word(to_ua)


def legacy_bundle(salt16, u, v_t, v_a, to_ua):
    """The legacy unpacked bundle salt(16) || u || v_t || v_a || toUA(32) (pqz-stmt legacy_parse_bundle): only the base
    of the legacy opening codec rows of negative.json."""
    assert len(salt16) == 16
    return salt16 + u + v_t + (v_a or b"") + word(to_ua)


def legacy_opening(bundle_bytes, proof):
    """abi.encode(bytes bundle, bytes proof): the legacy opening (CTR-PQZ-0014: the opening is the proof alone)."""

    def tail(b):
        return word(len(b)) + b + bytes(-len(b) % 32)

    t1 = tail(bundle_bytes)
    return word(64) + word(64 + len(t1)) + t1 + tail(proof)


def precompile_input(op_byte, stmt, proof):
    return bytes([op_byte]) + len(stmt).to_bytes(4, "big") + stmt + proof


# ---------------------------------------------------------------- self-test
def selftest(log):
    bad = []

    def ok(cond, what):
        (log if cond else bad.append)(("ok   " if cond else "FAIL ") + what)

    for n in (0, 1, 135, 136, 137, 300):
        m = bytes((7 * i + 1) & 255 for i in range(n))
        ok(_sponge(m, 0x06) == hashlib.sha3_256(m).digest(), f"Keccak-f permutation = hashlib sha3_256, {n} B")
    ok(keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "keccak256('')")
    ok(
        keccak256(b"scaas/pqz/lnp22/mlwe-d64k32-q42l4/v3").hex() == RETIRED_IDS["PQZL v3"],
        "keccak256 of the retired v3 label",
    )
    ok(
        PQZL_ID.hex() == _S["pqzl_id"] and f"/mlwe-d64k{K}-q{LOG2Q}l4/" in _S["pqzl_label"],
        f"PQZL proofSystemId {_S['pqzl_label']} = {PQZL_ID.hex()[:8]}... (set.json)",
    )
    if HAS_PQZH:
        ok(PQZH_ID.hex() == _S["pqzh_id"], f"PQZH proofSystemId {_S['pqzh_label']} = {PQZH_ID.hex()[:8]}... (set.json)")
    else:
        ok("pqzh_id" not in _S and _S["max_proof_pqzh"] == 0, "no PQZH id at this set (set.json)")
    ok(
        PQZL_SPLIT_ID.hex() == _S["pqzl_split_id"] and _S["pqzl_split_label"].endswith("/split-v2"),
        f"PQZL_SPLIT_ID {_S['pqzl_split_label']} = {PQZL_SPLIT_ID.hex()[:8]}... (set.json)",
    )
    ok(
        not {PQZL_ID.hex(), PQZH_ID.hex(), PQZL_SPLIT_ID.hex()} & set(RETIRED_IDS.values())
        and len({PQZL_ID, PQZH_ID, PQZL_SPLIT_ID}) == 3,
        "ids not retired, distinct",
    )
    ok(
        len(RETIRED_IDS) == 7 + 2 * HAS_PQZH,
        f"{len(RETIRED_IDS)} retired ids (PQZL v2 to v6 and split-v1, PQZH v1 to v3)",
    )
    plan = {
        "TRANSFER": "ef22f3d1",
        "BURN": "7383374d",
        "REFRESH": "f118f2df",
        "REGISTER": "69562a9c",
        "DISCLOSE-SENDER": "868cc07c",
        "DISCLOSE-RECEIVER": "d8356cfb",
        "DISCLOSE-AUDITOR": "d6019aa4",
        "TRANSFER-MULTI": "6f6a773a",
    }
    for k, v in plan.items():
        ok(OP_TAG[k].hex().startswith(v), f"opTag {k} = {OP_TAG[k].hex()[:8]}...")
    log(f"     A digest keccak256(A bytes) = {keccak256(a_bytes()).hex()}")
    # KeyGen / Enc / Dec round trip, Add / Sub / Trivial, noise inside B_FRESH
    keys = [keygen(bytes([i]) * 32) for i in range(3)]
    for (pk, s, e, ctr), i in zip(keys, range(3)):
        ok(ctr == 0 and sq(s) <= B_S**2 and sq(e) <= B_E**2, f"KeyGen seed {i:02x}*32: ctr 0, norms")
    vals = [123456789, 2**64 - 1, 0]
    u, vs, _ = enc_seed([k[0] for k in keys], [digits(x) for x in vals], bytes(range(32)))
    for j in range(3):
        M, noise, val = dec(keys[j][1], u + vs[j])
        ok(
            val == vals[j] and M == digits(vals[j]) and max(map(abs, noise)) <= B_FRESH,
            f"Dec(Enc(m)) = m, recipient {j}, max |noise| {max(map(abs, noise))} <= {B_FRESH}",
        )
    c = ct_add(u + vs[0], trivial(digits(5)))
    ok(dec(keys[0][1], c)[2] == vals[0] + 5, "Add with Trivial(5)")
    ok(dec(keys[0][1], ct_sub(c, trivial(digits(5))))[2] == vals[0], "Sub")
    # every statement form: build -> parse -> same objects; lengths; the D15 / R6 rejections
    pk, ct = keys[0][0], u + vs[0]
    out4, out3 = u + vs[0] + vs[1] + vs[2], u + vs[0] + vs[1]
    hdr = {"chainId": 22779, "token": bytes(range(20)), "fee": 7, "salt": bytes(range(16)), "sendCounter": 3}
    forms = {
        "TRANSFER": build_debit("TRANSFER", hdr, pk, ct, out4, pk_t=pk, pk_a=pk),
        "TRANSFER0": build_debit("TRANSFER", hdr, pk, ct, out3, pk_t=pk),
        "BURN": build_debit("BURN", dict(hdr, amount=9, recipient=0xBEEF, salt=0), pk, ct, ct),
        "REFRESH": build_debit("REFRESH", dict(hdr, salt=0), pk, ct, ct),
        "REGISTER": build_register(bytes(range(32)), pk),
        "DISCLOSE-SENDER": build_disclose("DISCLOSE-SENDER", {"amount": 5, "kind": 0}, pk, u, vs[0]),
        "DISCLOSE-RECEIVER": build_disclose("DISCLOSE-RECEIVER", {"amount": 5, "kind": 1}, pk, u, vs[0]),
        "DISCLOSE-AUDITOR": build_disclose("DISCLOSE-AUDITOR", {"amount": 5, "kind": 2}, pk, u, vs[0]),
    }
    for name, st in forms.items():
        op = name.rstrip("0")
        p = parse(OP_BYTE[op], st)
        ok(len(st) == STMT_BYTES[name] and p["op"] == op and p.get("pk", p.get("pk_f")) == pk, f"statement {name}")

    def rejects(st, op_byte, what, why):
        try:
            parse(op_byte, st)
            ok(False, f"reject: {what} (accepted)")
        except ValueError as x:
            ok(str(x) == why, f"reject: {what}: {x}")

    t = forms["TRANSFER"]
    rejects(t[:-1], 1, "length - 1", "length")
    rejects(t + b"\0", 1, "length + 1", "length")
    rejects(
        t[:448] + word(0) + t[480:],
        1,
        f"auditorOn 0 on the {STMT_BYTES['TRANSFER']:,}-byte form",
        "auditorOn does not match the length",
    )
    rejects(
        forms["TRANSFER0"][:448] + word(1) + forms["TRANSFER0"][480:],
        1,
        f"auditorOn 1 on the {STMT_BYTES['TRANSFER0']:,}-byte form",
        "auditorOn does not match the length",
    )
    rejects(t[:448] + word(2) + t[480:], 1, "auditorOn 2", "auditorOn does not match the length")
    rejects(t[:256] + word(2**64) + t[288:], 1, "fee >= 2^64", "fee >= 2^64")
    rejects(t[:576] + b"\1" + t[577:], 1, "salt word top byte set", "salt word not 16 zero bytes || salt")
    b = forms["BURN"]
    rejects(b[:591] + b"\x80" + b[592:], 2, "burn salt word byte 15 set", "salt word not 16 zero bytes || salt")
    rejects(b[:288] + word(2**64) + b[320:], 2, "burn amount >= 2^64", "amount >= 2^64")
    rejects(
        t[:288] + word(2**64) + t[320:], 1, "transfer amount >= 2^64 (decoder stricter than R_TX)", "amount >= 2^64"
    )
    for form, at, name in (
        ("TRANSFER", 288, "amount"),
        ("TRANSFER", 320, "recipient"),
        ("TRANSFER0", 320, "recipient"),
        ("BURN", 192, "toUA"),
        ("BURN", 448, "auditorOn"),
        ("BURN", 576, "salt"),
        ("REFRESH", 192, "toUA"),
        ("REFRESH", 288, "amount"),
        ("REFRESH", 320, "recipient"),
        ("REFRESH", 448, "auditorOn"),
        ("REFRESH", 576, "salt"),
    ):
        st, w = forms[form], word(0x0101)  # low bytes only: the salt word keeps its 16-zero-byte form
        rejects(st[:at] + w + st[at + 32 :], OP_BYTE[form.rstrip("0")], f"{form} {name} != 0", name + " must be 0")
    rejects(t[:640] + Q.to_bytes(8, "big") + t[648:], 1, "coefficient = q", "coefficient >= q")
    rejects(t[:640] + (2**LOG2Q).to_bytes(8, "big") + t[648:], 1, f"coefficient = 2^{LOG2Q}", "coefficient >= q")
    rejects(t, 2, "TRANSFER statement under op 2", "opTag does not belong to op")
    rejects(t[:32] + bytes(32) + t[64:], 1, "unknown proofSystemId", "unknown proofSystemId")
    d = forms["DISCLOSE-SENDER"]
    rejects(d[:224] + word(2**64) + d[256:], 4, "disclosure amount >= 2^64", "amount >= 2^64")
    rejects(d[:256] + word(256) + d[288:], 4, "SENDER_S kind window 1", "kind")
    da = forms["DISCLOSE-AUDITOR"]
    rejects(da[:256] + word(2 + 256 * S_AUD) + da[288:], 5, f"AUDITOR kind window {S_AUD} (S_AUD)", "kind")
    rejects(da[:256] + word(2 + 2**16) + da[288:], 5, "kind word >= 2^16", "kind")
    ok(
        parse(5, da[:256] + word(2 + 256 * (S_AUD - 1)) + da[288:])["op"] == "DISCLOSE-AUDITOR",
        f"AUDITOR kind window {S_AUD - 1} accepted",
    )
    # T-36: the kind word's low byte is the form's OpeningKind (positive controls: the forms above, each with its own)
    dr = forms["DISCLOSE-RECEIVER"]
    for st, op_byte, k, what in (
        (d, 4, 1, "SENDER_S low byte 1"),
        (d, 4, 2, "SENDER_S low byte 2"),
        (dr, 5, 0, "RECEIVER_X low byte 0"),
        (dr, 5, 2, "RECEIVER_X low byte 2"),
        (da, 5, 1 + 256, "AUDITOR low byte 1 (window 1)"),
        (da, 5, 0, "AUDITOR low byte 0"),
    ):
        rejects(st[:256] + word(k) + st[288:], op_byte, what, "kind")
    # K3-0004: PQZL_SPLIT_ID serves the split transfer, burn, refresh and the sender disclosure only; the split lengths
    # never collide with op 1's under PQZL_ID / PQZH_ID
    uf = keys[1][0]
    sp = {
        "TRANSFER-SPLIT": build_debit(
            "TRANSFER", dict(hdr, proofSystemId=PQZL_SPLIT_ID), pk, ct, out4, pk_t=pk, pk_a=pk, u_f=uf
        ),
        "TRANSFER-SPLIT0": build_debit(
            "TRANSFER", dict(hdr, proofSystemId=PQZL_SPLIT_ID), pk, ct, out3, pk_t=pk, u_f=uf
        ),
    }
    for name, st in sp.items():
        p = parse(1, st)
        ok(
            len(st) == STMT_BYTES[name]
            and p["u_f"] == uf
            and st[: len(forms[name.replace("-SPLIT", "")])][64:] == forms[name.replace("-SPLIT", "")][64:],
            f"statement {name}: u_f appended, earlier offsets unchanged",
        )
    op1 = [STMT_BYTES[k] for k in ("TRANSFER", "TRANSFER0", "TRANSFER-SPLIT", "TRANSFER-SPLIT0")]
    ok(len(set(op1)) == 4, f"op 1 lengths of both PQZL ids distinct: {op1}")
    sid = lambda st: st[:32] + PQZL_SPLIT_ID + st[64:]  # noqa: E731
    for name in ("BURN", "REFRESH", "DISCLOSE-SENDER"):
        ok(parse(OP_BYTE[name], sid(forms[name]))["op"] == name, f"{name} under PQZL_SPLIT_ID accepted")
    for name, why in (
        ("TRANSFER", "length"),
        ("TRANSFER0", "length"),
        ("REGISTER", "unknown proofSystemId"),
        ("DISCLOSE-RECEIVER", "unknown proofSystemId"),
        ("DISCLOSE-AUDITOR", "unknown proofSystemId"),
    ):
        rejects(sid(forms[name]), OP_BYTE[name.rstrip("0")], f"{name} under PQZL_SPLIT_ID", why)
    for i in KNOWN_IDS[:1] + KNOWN_IDS[2:]:
        rejects(
            sp["TRANSFER-SPLIT"][:32] + i + sp["TRANSFER-SPLIT"][64:], 1, "TRANSFER-SPLIT under PQZL / PQZH", "length"
        )
    # op 7 R_TXM: every built shape of both ids (fee 0 too), round trip, op 1's body at M = 1, every rule
    lens = {(m, a): multi_len(m, a) for m in (1, 2, 4, 8, 16) for a in (1, 0)}
    v3 = SET != V3 or (
        lens[1, 1] == 83072
        and lens[1, 0] == 66560
        and lens[2, 1] == 99712
        and lens[2, 0] == 83072
        and lens[4, 1] == 149376
        and lens[4, 0] == 116096
        and lens[8, 1] == 248704
        and lens[16, 0] == 363392
    )
    ok(
        v3
        and lens[1, 1] == STMT_BYTES["TRANSFER"]
        and lens[1, 0] == STMT_BYTES["TRANSFER0"]
        and lens[2, 0] == lens[1, 1]
        and len(set(lens.values())) == 9,
        f"op 7 lengths (plan §4), distinct except (M = 1, on) = (M = 2, off) = {STMT_BYTES['TRANSFER']:,}",
    )

    def multi(psid, m, aud, fee):
        f = dict(hdr, proofSystemId=psid, fee=fee, recipientsHash=recipients_hash(range(1, m + 1)))
        return build_multi(
            f,
            pk,
            [keys[j % 3][0] for j in range(m)],
            ct,
            [u] * groups(m, aud),
            [vs[j % 3] for j in range(m)],
            vs[1],
            pk_a=pk if aud else None,
            v_as=[vs[2]] * m if aud else None,
        )

    for psid, name in ((PQZL_ID, "PQZL"), (PQZH_ID, "PQZH"))[: 1 + HAS_PQZH]:
        for aud in (1, 0):
            for m in BUILT_LEGS[psid]:
                st = multi(psid, m, aud, 0 if m % 2 else 7)
                p = parse(7, st)
                back = build_multi(
                    {k: p[k] for k in MULTI_HEADER if k not in ("opTag", "M", "auditorOn")} | {"salt": p["salt"][16:]},
                    p["pk_f"],
                    p["pks"],
                    p["T"],
                    p["us"],
                    p["vs"],
                    p["v_f"],
                    pk_a=p.get("pk_a"),
                    v_as=p.get("v_as"),
                )
                ok(
                    len(st) == multi_len(m, aud) and p["legs"] == m and back == st,
                    f"op 7 {name} M = {m} auditor {'on' if aud else 'off'}: build(parse(x)) = x",
                )
    for aud in (1, 0):  # F6: M = 1 has op 1's body
        st = multi(PQZL_ID, 1, aud, 7)
        t1 = forms["TRANSFER" if aud else "TRANSFER0"]
        ok(
            st[HEADER_BYTES:]
            == build_debit(
                "TRANSFER",
                hdr,
                pk,
                ct,
                u + vs[0] + vs[1] + (vs[2] if aud else b""),
                pk_t=keys[0][0],
                pk_a=pk if aud else None,
            )[HEADER_BYTES:]
            and len(st) == len(t1),
            f"op 7 M = 1 body = op 1 body, auditor {'on' if aud else 'off'}",
        )
    s2, s4, l4 = multi(PQZL_ID, 2, 1, 0), multi(ID2, 4, 0, 5), multi(PQZL_ID, 4, 0, 0)
    for st, op_byte, what, why in (
        (s2[:-1], 7, "length - 1", "length"),
        (s2 + b"\0", 7, "length + 1", "length"),
        (s2[:640] + bytes(multi_len(3, 1) - 640), 7, "M = 3 length, M word 2", "length"),
        (s2[:640] + bytes(multi_len(0, 1) - 640), 7, "M = 0 length, M word 2", "length"),
        (s2[:639], 7, "header cut", "length"),
        (s2[:320] + word(0) + s2[352:], 7, "M word 0", "M not a built leg count"),
        (s2[:320] + word(3) + s2[352:], 7, "M word 3", "M not a built leg count"),
        *(
            [(s4[:320] + word(8) + s4[352:], 7, "PQZH M word 8 (not built)", "M not a built leg count")]
            if HAS_PQZH
            else []
        ),
        (s2[:320] + word(16) + s2[352:], 7, "PQZL M word 16 (oversize only)", "M not a built leg count"),
        (s2[:320] + word(2**64 + 2) + s2[352:], 7, "M word high bits", "M not a built leg count"),
        (s2[:320] + word(4) + s2[352:], 7, "M word 4 on the M = 2 length", "length"),
        (s2[:448] + word(0) + s2[480:], 7, "auditorOn 0 on an auditor-on statement", "length"),
        (l4[:448] + word(1) + l4[480:], 7, "auditorOn 1 on an auditor-off statement", "length"),
        (s4[:448] + word(2) + s4[480:], 7, "auditorOn 2", "auditorOn does not match the length"),
        (s2[:288] + word(1) + s2[320:], 7, "amount 1", "amount must be 0"),
        (s2[:288] + word(2**64) + s2[320:], 7, "amount >= 2^64", "amount >= 2^64"),
        (s2[:256] + word(2**64) + s2[288:], 7, "fee >= 2^64", "fee >= 2^64"),
        (s2[:579] + b"\1" + s2[580:], 7, "salt word high half", "salt word not 16 zero bytes || salt"),
        (s2[:-8] + Q.to_bytes(8, "big"), 7, "coefficient = q in v_{a,M-1}", "coefficient >= q"),
        (s2[:32] + bytes(32) + s2[64:], 7, "unknown proofSystemId", "unknown proofSystemId"),
        (s2[:32] + PQZL_SPLIT_ID + s2[64:], 7, "op 7 under PQZL_SPLIT_ID (K3-5)", "unknown proofSystemId"),
        (s2, 1, "op 7 statement under op 1", "opTag does not belong to op"),
        (t, 7, "op 1 statement under op 7", "opTag does not belong to op"),
    ):
        rejects(st, op_byte, f"op 7: {what}", why)
    one = multi(PQZL_ID, 1, 1, 0)
    two = parse(7, one[:320] + word(2) + one[352:448] + word(0) + one[480:])
    ok(
        two["legs"] == 2 and not two["auditor"] and two["pks"][1] == pk and two["v_f"] == vs[2],
        f"op 7 at {STMT_BYTES['TRANSFER']:,} B: the M / auditorOn words pick (1, on) or (2, off)",
    )
    # the resample path and the counter-64 error, with lowered thresholds (the real ones are never exceeded)
    # lowered to about the mean norms (v3: 32 / 143 / 12): ceil(sqrt(n / 2)), floor(sqrt(10 n)), floor(sqrt(160))
    ls, le, l2 = math.isqrt(N // 2 - 1) + 1, math.isqrt(10 * N), math.isqrt(160)
    ctrs = [keygen_sample(bytes([i]) * 32, bs=ls, be=le)[2] for i in range(4)]
    ok(any(c >= 1 for c in ctrs), f"KeyGen resamples with ||s|| <= {ls}, ||e|| <= {le}: counters {ctrs}")
    ctrs = [enc_sample(bytes([i]) * 32, 2, bs=ls, be=le, b2=l2)[3] for i in range(4)]
    ok(any(c >= 1 for c in ctrs), f"Enc resamples with {ls} / {le} / {l2}: counters {ctrs}")
    for what, f in (
        ("KeyGen", lambda: keygen_sample(bytes(32), bs=0)),
        ("Enc", lambda: enc_sample(bytes(32), 1, b2=0)),
    ):
        try:
            f()
            ok(False, f"{what}: counter 64 error")
        except ValueError as x:
            ok("counter 64" in str(x), f"{what}: counter 64 error")
    # bundle / opening sizes, entryRef / ctHash / authDigest shapes
    # the expected lengths from the set's constants (CTR-PQZ-0023: 16 + PKP + 2 VP + 32), not from bundle() itself
    bl = (len(bundle(bytes(16), u, vs[0], vs[2], 1)), len(bundle(bytes(16), u, vs[0], None, 1)))
    ok(
        bl == (16 + PKP + 2 * VP + 32, 16 + PKP + VP + 32) == (_S["lengths"]["bundle"], _S["lengths"]["bundle0"])
        and (SET != "n2304-kmax4096" or bl == (13480, 13388)),
        f"bundle {bl[0]:,} / {bl[1]:,} B",
    )
    o = legacy_opening(b"\1" * 33, b"\2" * 5)
    ok(len(o) == 64 + 32 + 64 + 32 + 32 and o[:64] == word(64) + word(160), "opening = abi.encode(bytes, bytes)")
    log(f"     entryRef(22779, 1, token, 2, 0) = {entry_ref(22779, 1, bytes(range(20)), 2, 0).hex()}")
    # u5-2: check_proofs refuses a file whose id is not one of the set's (before any row is read); positive control:
    # the set's own proof files in --check
    for what, i in (("all-zero id", bytes(32)), ("retired PQZL v5", bytes.fromhex(RETIRED_IDS["PQZL v5"]))):
        r = check_proofs({"file": "proof_pqzh.json", "proof_system_id": i.hex(), "rows": []}, VEC_DIR)
        ok(len(r) == 1 and "is not one of this set's ids" in r[0], f"check_proofs refuses the {what}")
    # K3-0004: PQZL_SPLIT_ID's proofs only in proof_pqzl_split.json (check_split; positive control: that file in --check)
    r = check_proofs({"file": "proof_pqzh.json", "proof_system_id": PQZL_SPLIT_ID.hex(), "rows": []}, VEC_DIR)
    ok(len(r) == 1 and "proof_pqzl_split.json" in r[0], "check_proofs refuses PQZL_SPLIT_ID under another file name")
    return bad


# ---------------------------------------------------------------- --c-keys: the C core's keys KAT
def check_c_keys(path, log):
    bad = []
    pks = {}
    n = dict.fromkeys(
        [
            "shake256",
            "keygen",
            "enc",
            "dec",
            "keygen_lowered",
            "enc_lowered",
            "keygen_resampled",
            "enc_resampled",
            "ctr64_errors",
            "enc_group_seed",
        ],
        0,
    )
    for line in open(path):
        line = line.strip()
        if not line.startswith("{"):
            continue
        r = json.loads(line)
        if "shake256" in r:
            x = r["shake256"]
            n["shake256"] += 1
            if shake256(bytes.fromhex(x["in"]), x["outlen"]).hex() != x["out"]:
                bad.append(f"SHAKE256 in {len(x['in']) // 2} B, out {x['outlen']} B")
        elif "keygen" in r:
            x = r["keygen"]
            n["keygen"] += 1
            pk, s, e, ctr = keygen(bytes.fromhex(x["seed"]))
            pks[x["seed"]] = (pk, s)
            if x["rc"] != 0 or ctr != x["ctr"] or shake256(pk, 32).hex() != x["pk_shake256"]:
                bad.append(f"KeyGen seed {x['seed']}")
        elif "enc_group_seed" in r:  # P6-ANON D13: g = 0 -> seed_enc, else SHAKE256(tag || seed_enc || be4(g))[0..32)
            x = r["enc_group_seed"]
            n["enc_group_seed"] += 1
            se, g = bytes.fromhex(x["seed_enc"]), x["g"]
            want = se if g == 0 else shake256(b"SCAAS-PQZ-ENC-GROUP-V1" + se + g.to_bytes(4, "big"), 32)
            if want.hex() != x["out"]:
                bad.append(f"Enc group seed {x['seed_enc']} g {g}")
        elif "keygen_lowered" in r:  # test-hook thresholds: the resample path, or the counter-64 error (rc 4)
            x = r["keygen_lowered"]
            n["keygen_lowered"] += 1
            try:
                pk, s, e, ctr = keygen(bytes.fromhex(x["seed"]), bs=x["bs"], be=x["be"])
                if x["rc"] != 0 or ctr != x["ctr"] or shake256(pk, 32).hex() != x["pk_shake256"]:
                    bad.append(f"KeyGen lowered {x['bs']} / {x['be']} seed {x['seed']}")
                n["keygen_resampled"] += ctr >= 1
            except ValueError:
                if x["rc"] != 4:
                    bad.append(f"KeyGen lowered {x['bs']} / {x['be']}: C rc {x['rc']}, Python counter-64 error")
                n["ctr64_errors"] += 1
        elif "enc" in r or "enc_lowered" in r:
            low = "enc_lowered" in r
            x = r["enc_lowered" if low else "enc"]
            n["enc_lowered" if low else "enc"] += 1
            th = {k: x[k] for k in ("bs", "be", "b2")} if low else {}
            rec = [pks[sd] for sd in x["recipients"]]
            try:
                u, vs, ctr = enc_seed(
                    [p[0] for p in rec], [digits(v) for v in x["values"]], bytes.fromhex(x["seed_enc"]), **th
                )
            except ValueError:
                if not low or x["rc"] != 4:
                    bad.append(f"Enc seed_enc {x['seed_enc']}: C rc {x['rc']}, Python counter-64 error")
                n["ctr64_errors"] += 1
                continue
            if (
                x["rc"] != 0
                or ctr != x["ctr"]
                or shake256(u, 32).hex() != x["u_shake256"]
                or [v.hex() for v in vs] != x["v"]
            ):
                bad.append(f"Enc seed_enc {x['seed_enc']}")
            n["enc_resampled"] += low and ctr >= 1
            for j, d in enumerate(x.get("dec", [])):  # Dec by each recipient
                M, noise, val = dec(rec[j][1], u + vs[j])
                if M != d["M"] or noise != d["noise"] or val != x["values"][j]:
                    bad.append(f"Dec seed_enc {x['seed_enc']} recipient {j}")
                n["dec"] += 1
        elif "roundtrip" in r or "before_init_rejected" in r or "lowered" in r:
            log(f"     C's own claim (not recomputed here): {line}")
            if r.get("fails", 0) != 0 or r.get("before_init_rejected", 6) != 6:
                bad.append(f"C reports: {line}")
    log(f"     C keys KAT {path}: {n}")
    if (
        n["shake256"] < 10
        or n["keygen"] < 20
        or n["enc"] < 20
        or n["dec"] < 40
        or n["keygen_resampled"] < 1
        or n["enc_resampled"] < 1
        or n["ctr64_errors"] < 2
        or n["enc_group_seed"] < 16
    ):
        bad.append(f"too few cases: {n}")
    return bad


# ---------------------------------------------------------------- precompile decoder (pqz-stmt decode_input)
MAX_INPUT = _S["max_input"]  # 524,288 at every set (n2048-kmax1024: 393,216 until the R0 review fix, owner 2026-10-25)
MAX_PROOF = {
    PQZL_ID: 98304,
    PQZL_SPLIT_ID: 98304,
    PQZL_TAX_ID: 98304,
    PQZL_TAX_SPLIT_ID: 98304,
    PQZH_ID: _S["max_proof_pqzh"],
}  # PQZH: 327,680 at every PQZH set (owner 2026-10-23 / 25); PQZL_SPLIT_ID and the tax ids: PQZL's (K3-0004, PTX-0021)
REASON = {
    "length": "Length",
    "opTag does not belong to op": "OpTag",
    "unknown proofSystemId": "ProofSystemId",
    "fee >= 2^64": "Fee",
    "amount >= 2^64": "Amount",
    "salt word not 16 zero bytes || salt": "Salt",
    "auditorOn does not match the length": "AuditorOn",
    "coefficient >= q": "Coefficient",
    "M not a built leg count": "Legs",
    "kind": "Kind",
}


class Rejected(Exception):
    """args[0] = the reason under pqz-stmt's name (Reject variant; MustBeZero(field))."""


def decode_input(b):
    """u8(op) || be32(len) || stmt || proof -> (op, fields, stmt, proof), in pqz-stmt decode_input's order: length
    <= MAX_INPUT and framing (Input), op (Op; SELFTEST exactly 06 00000000), the statement rules of parse, then
    1 <= len(proof) <= MAX_PROOF(id) (ProofLength)."""
    if len(b) < 5 or len(b) > MAX_INPUT:
        raise Rejected("Input")
    op, n = b[0], int.from_bytes(b[1:5], "big")
    if n > len(b) - 5:
        raise Rejected("Input")
    stmt, proof = b[5 : 5 + n], b[5 + n :]
    if op == 6:
        if stmt:
            raise Rejected("Op")
        if proof:
            raise Rejected("ProofLength")
        return op, None, stmt, proof
    if not (1 <= op <= 5 or op in (7, OP_TAX, pqz_aud2.OP, pqz_aud2.OP_TAXED)):
        raise Rejected("Op")
    try:
        f = pqz_aud2.parse_any(op, stmt) or (parse_tax(stmt) if op == OP_TAX else parse(op, stmt))
    except ValueError as x:
        m = str(x)
        raise Rejected(REASON.get(m) or (f"MustBeZero({m[: -len(' must be 0')]})" if m.endswith(" must be 0") else m))
    if not 1 <= len(proof) <= MAX_PROOF[stmt[32:64]]:
        raise Rejected("ProofLength")
    return op, f, stmt, proof


# ---------------------------------------------------------------- vector files (P6e Task 11): one checker per file
# Everything but proof validity is recomputed here from seeds; proof validity is the generator's (pqz-ffi's pqz-vectors,
# the C verifiers and Ligero) and the wasm32 replay's. A file without a checker fails --check.
IDS = {"pqzl": PQZL_ID, "pqzh": PQZH_ID} if HAS_PQZH else {"pqzl": PQZL_ID}  # the ids with proofs in the set's files
STATEMENT_FILES = [
    "statement_transfer.json",
    "statement_burn.json",
    "statement_refresh.json",
    "statement_register.json",
    "statement_disclose.json",
]
# the set's PQZH preset (set.json pqzh_preset, from set.toml; n2048-kmax1024: THE preset of the D3 id; n2560-kmax16384:
# its n / k with t = 122), never read from
# the vectors; F_q elements of EB = ceil(LOG2Q / 8) bytes (6 at n2048-kmax1024 and n2304-kmax4096, 7 at n2560-kmax16384)
_P = _S.get("pqzh_preset") or {"n": 0, "k": 0, "t": 0, "ell": 0}
LIGERO = {"n": _P["n"], "k": _P["k"], "ell": _P["ell"], "t": _P["t"], "pow_bits": 16, "max_proof": MAX_PROOF[PQZH_ID]}
EB = (LOG2Q + 7) // 8
# the PQZH verifier's exact length bound per form at the set's preset (pqzh-ligero ligero.rs `limits_exact`; decisions.md
# CTR-PQZ-0010, D5), per op 7 shape (M, auditorOn) (n2048-kmax1024: pqzh-ligero.md §15.2, H2)
_LIGERO_MAX = {
    "n2048-kmax1024": (
        (235470, 234744, 234744, 190458),
        {(1, 1): 235470, (1, 0): 234744, (2, 1): 235470, (2, 0): 235470, (4, 1): 279756, (4, 0): 235470},
    ),  # (4, 1): G = 2 (R0-1)
    "n2304-kmax4096": (
        (251608, 251608, 251608, 207688),
        {(1, 1): 251608, (1, 0): 251608, (2, 1): 252328, (2, 0): 251608, (4, 1): 296248, (4, 0): 252328},
    ),  # (4, 1): G = 2 (R0-1)
    "n2560-kmax16384": (
        (304266, 304266, 303412, 234238),
        {(1, 1): 304266, (1, 0): 304266, (2, 1): 304266, (2, 0): 304266, (4, 1): 305120, (4, 0): 304266},
    ),
}
_lm = _LIGERO_MAX.get(SET, ((0, 0, 0, 0), {}))
# (TRANSFER, TRANSFER0, BURN = REFRESH, REGISTER = the disclosures)
LIGERO_MAX = {
    "TRANSFER": _lm[0][0],
    "TRANSFER0": _lm[0][1],
    "BURN": _lm[0][2],
    "REFRESH": _lm[0][2],
    "REGISTER": _lm[0][3],
    "DISCLOSE-SENDER": _lm[0][3],
    "DISCLOSE-RECEIVER": _lm[0][3],
    "DISCLOSE-AUDITOR": _lm[0][3],
}
_memo = {}


def memo(key, fn):
    if key not in _memo:
        _memo[key] = fn()
    return _memo[key]


def load(d, name):
    return memo(("file", d, name), lambda: json.load(open(os.path.join(d, name))))


def kec(b):  # keccak256 of large public bytes, cached (the pure-Python Keccak is the slow part of --check)
    return memo(("kec", b), lambda: keccak256(b))


def key(seed_hex):
    return memo(("key", seed_hex), lambda: keygen(bytes.fromhex(seed_hex)))


def enc_of(o):
    """(u, [v_j], (r, e1, e2, ctr)) of an Enc object {seed_enc, recipients, values}."""
    k = ("enc", o["seed_enc"], tuple(o["recipients"]), tuple(o["values"]))

    def f():
        smp = enc_sample(bytes.fromhex(o["seed_enc"]), len(o["recipients"]))
        u, vs = encrypt([key(x)[0] for x in o["recipients"]], [digits(v) for v in o["values"]], *smp[:3])
        return u, vs, smp

    return memo(k, f)


def fval(v):
    return v if isinstance(v, int) else bytes.fromhex(v)


def with_id(stmt, idb):
    return stmt[:32] + idb + stmt[64:]


def i8(v):
    return bytes(x & 255 for x in v)


def i16(v):
    return b"".join(x.to_bytes(2, "little", signed=True) for x in v)


def fnv(b):
    h = 2166136261
    for x in b:
        h = ((h ^ x) * 16777619) & 0xFFFFFFFF
    return f"{h:08x}"


def value(M):
    return sum(m * 16**i for i, m in enumerate(M))


def cmp(bad, what, got, want):
    if got != want:
        bad.append(f"{what}: {str(got)[:80]} != {str(want)[:80]}")


def key_wit(seed_hex):
    _, s, e, _ = key(seed_hex)
    return i8(s) + i16(e)


def build_stmt(r):
    """the statement bytes (PQZL id) of a statement-file row, from its header / words and objects."""
    form, ob = r["form"], r["objects"]
    if form == "REGISTER":
        return build_register(bytes.fromhex(r["words"]["message"]), key(ob["pk"]["keygen"])[0])
    if form.startswith("DISCLOSE") and "multi_case" in ob:  # an op 7 leg (R0-1): u of its group, v_{a,j} or v_j
        e = multi_build(multi_rows_cached()[ob["multi_case"]])[4]
        j, aud = ob["leg"], form == "DISCLOSE-AUDITOR"
        v = e["v_as"][j] if aud else e["vs"][j]
        return build_disclose(
            form, {k: fval(v_) for k, v_ in r["words"].items()}, key(ob["pk"]["keygen"])[0], e["us"][j // S_AUD], v
        )
    if form.startswith("DISCLOSE"):
        u, vs, _ = enc_of(ob["ct"])
        return build_disclose(
            form, {k: fval(v) for k, v in r["words"].items()}, key(ob["pk"]["keygen"])[0], u, vs[ob["ct"]["leg"]]
        )
    f = {k: fval(v) for k, v in r["header"].items()}
    T = ob["T"]  # bytes (worstcase_noise.json's aggregate) or Enc + Trivial(plus_trivial)
    if not isinstance(T, bytes):
        uT, vT, _ = enc_of(T)
        T = ct_add(uT + vT[0], trivial(digits(T["plus_trivial"])))
    u, vs, _ = enc_of(ob["out"])
    pk_f = key(ob["pk_f"]["keygen"])[0]
    if form.startswith("TRANSFER"):
        pk_a = key(ob["pk_a"]["keygen"])[0] if "pk_a" in ob else None
        return build_debit("TRANSFER", f, pk_f, T, u + b"".join(vs), pk_t=key(ob["pk_t"]["keygen"])[0], pk_a=pk_a)
    return build_debit(form, f, pk_f, T, u + vs[0])


def build_wit(r):
    """the prover-API witness (pqz.h, R3) of a statement-file row, from the seeds."""
    form, ob = r["form"], r["objects"]
    if form in ("REGISTER", "DISCLOSE-RECEIVER", "DISCLOSE-AUDITOR"):
        return key_wit(ob["pk"]["keygen"])
    if form == "DISCLOSE-SENDER":
        rr, e1, e2, _ = enc_of(ob["ct"])[2]
        return i8(rr) + i16(e1) + i16(e2[ob["ct"]["leg"]])
    rr, e1, e2, _ = enc_of(ob["out"])[2]
    vals = ob["out"]["values"]
    w = key_wit(ob["pk_f"]["keygen"]) + i8(rr) + i16(e1) + b"".join(i16(x) for x in e2)
    return w + bytes(digits(vals[0])) + (bytes(digits(vals[1])) if form.startswith("TRANSFER") else b"")


def statement_rows(d):
    """the statement-file rows by form, and the op 7 disclosures (statement_transfer_multi.json, R0-1) by case"""
    out = {r["form"]: r for f in STATEMENT_FILES for r in load(d, f)["rows"]}
    return out | {r["case"]: r for r in load(d, "statement_transfer_multi.json").get("disclosures", [])}


def check_matrix(j, d):
    bad = []
    a = a_bytes()
    for k, want in (
        ("a_bytes", len(a)),
        ("a_keccak", kec(a).hex()),
        ("A_0_0_first8", A()[0][0][:8]),
        ("A_0_0_last8", A()[0][0][56:]),
        (f"A_{K - 1}_{K - 1}_first8", A()[K - 1][K - 1][:8]),
        (f"A_{K - 1}_{K - 1}_last8", A()[K - 1][K - 1][56:]),
    ):
        cmp(bad, k, j[k], want)
    return bad


def check_cbd(j, d):
    bad = []
    for r in j["rows"]:
        stream = bytes.fromhex(r["stream"])
        for p in r["parts"]:
            n = len(p["samples"])
            bits = bits_lsb(shake256(stream, (p["bit_offset"] + 2 * p["eta"] * n + 7) // 8))
            cmp(bad, f"{r['stream'][:40]} {p['what']}", cbd(bits, p["bit_offset"], p["eta"], n)[0], p["samples"])
    return bad + ([] if len(j["rows"]) >= 3 else ["too few rows"])


def check_keygen(j, d):
    bad = []
    for r in j["rows"]:
        pk, s, e, ctr = key(r["seed"])
        got = {"ctr": ctr, "pk_keccak": kec(pk).hex(), "pk_first4": dec_coeffs(pk[:32]), "s_sq": sq(s), "e_sq": sq(e)}
        for k, v in got.items():
            cmp(bad, f"seed {r['seed'][:8]} {k}", r[k], v)
    return bad


def check_enc(j, d):
    bad = []
    cts = []
    for i, r in enumerate(j["rows"]):
        u, vs, smp = enc_of(r)
        cmp(bad, f"row {i} ctr", r["ctr"], smp[3])
        cmp(bad, f"row {i} u_keccak", r["u_keccak"], kec(u).hex())
        cmp(bad, f"row {i} legs", len(r["legs"]), len(vs))
        for k, (leg, v) in enumerate(zip(r["legs"], vs)):
            M, _, val = dec(key(r["recipients"][k])[1], u + v)
            cmp(bad, f"row {i} leg {k}", (leg["v"], leg["M"], leg["value"]), (v.hex(), M, r["values"][k]))
            cmp(bad, f"row {i} leg {k} value", val, r["values"][k])
        cts.append(u + vs[0])
    tr = trivial(digits(j["trivial"]["value"]))
    cmp(bad, "trivial", j["trivial"]["ct_keccak"], kec(tr).hex())
    for o in j["ops"]:
        b = {"trivial 1000": trivial(digits(1000)), "row 5 leg 0": cts[5]}[o["b"]]
        assert o["a"] == "row 0 leg 0"
        c = ct_add(cts[0], b) if o["op"] == "add" else ct_sub(cts[0], b)
        M, _, val = dec(key(o["dec_key"])[1], c)
        cmp(bad, f"op {o['op']} {o['b']}", (o["ct_keccak"], o["M"], o["value"]), (kec(c).hex(), M, val))
    return bad


def check_opening(j, d):
    """opening.json (spec three-key model K3-0004): seed_leg and the split Enc rebuilt here; the KEM rows (coins, openings,
    openKemSeeds: ML-KEM-1024 + X25519 + AES-256-GCM) are pqz-vectors --check's and clientkeys' / ua-rs's."""
    bad = []
    for i, r in enumerate(j["rows"]):
        pk_t = key(r["seed_t"])[0]
        cmp(bad, f"row {i} pk_t_keccak", r["pk_t_keccak"], kec(pk_t).hex())
        sl = shake256(
            b"SCAAS-PQZ-ENC-LEG-V1" + bytes.fromhex(r["seed_enc"]) + bytes(4) + bytes.fromhex(r["toUA"]) + kec(pk_t), 32
        )
        cmp(bad, f"row {i} seed_leg", r["seed_leg"], sl.hex())
        val = lambda ds: sum(x * 16**k for k, x in enumerate(ds))
        uf, vf, _ = enc_of({"seed_enc": r["seed_enc"], "recipients": [r["seed_f"]], "values": [val(r["digits_f"])]})
        cmp(bad, f"row {i} own", (r["u_f_keccak"], r["v_f"]), (kec(uf).hex(), vf[0].hex()))
        rec = [r["seed_t"]] + ([r["seed_a"]] if r["auditorOn"] else [])
        u, vs, _ = enc_of({"seed_enc": sl.hex(), "recipients": rec, "values": [val(r["digits"])] * len(rec)})
        cmp(
            bad,
            f"row {i} leg",
            (r["u_keccak"], r["v_t"], r.get("v_a")),
            (kec(u).hex(), vs[0].hex(), vs[1].hex() if r["auditorOn"] else None),
        )
        cmp(bad, f"row {i} u_f != u", uf != u, True)
        # the sealed seed's aad (CTR-PQZ-0040): chainUid || token || ua || be8(keyVersion) || keccak256(P(u) || P(v)), P the
        # stored form of the op blob (pack_stored, the inverse of the unpack check_state checks against the contract's blobs)
        for role, ua, v in [("t", b"\x11" * 32, vs[0])] + ([("a", b"\xa0" * 32, vs[1])] if r["auditorOn"] else []):
            head = b"\xc1" * 32 + b"\x70" * 20 + ua + bytes(8)
            cmp(bad, f"row {i} aad_{role}", r.get(f"aad_{role}"), (head + kec(pack_stored(u) + pack_stored(v))).hex())
            if r.get(f"aad_{role}") == (head + kec(u + v)).hex():
                bad.append(f"row {i} aad_{role}: keccak256 over the unpacked lanes, not P(u) || P(v)")
    return bad + check_held_kem(j) + check_tax_opening(j["tax"])


def check_tax_opening(t):
    """opening.json `tax` (PTX-0022): the group seeds, the groups' ciphertexts, and of each opening the coins, the kek's info
    and the aad, rebuilt here; the KEM and the AES-256-GCM are pqz-vectors --check's and the clients'."""
    bad, seen, pool = [], set(), t.get("pool_rows", [])
    for r in t["rows"] + pool:  # a pool payout (PPX-0012): the same groups from its seed_pay, no sender's group
        n, uas = r["case"], [bytes.fromhex(x) for x in r["uas"]]
        own = "pk_f" in r
        fee, aud = len(r["leg_keys"]) == 3, "auditorUA" in r
        pks = [key(x)[0] for x in r["leg_keys"]]
        pk_a = key(r["pk_a"])[0] if aud else None
        cmp(bad, f"{n} pk_keccak", r["pk_keccak"], [kec(x).hex() for x in pks])
        legs = [(x, y, digits(z)) for x, y, z in zip(uas, pks, r["amounts"])]
        pk_f, d_f = (key(r["pk_f"])[0], digits(r["new_balance"])) if own else (pks[0], digits(0))
        e = enc_tax(1, pk_f, d_f, legs, pk_a, bytes.fromhex(r["seed_enc" if own else "seed_pay"]))
        e["us"] = e["us"] if own else e["us"][:-1]
        cmp(bad, f"{n} seed_grp", r["seed_grp"], [x.hex() for x in e["seeds"]])
        cmp(bad, f"{n} u", r["u_keccak"], [kec(x).hex() for x in e["us"]])
        cmp(bad, f"{n} v", (r["v"], r["v_a"]), ([x.hex() for x in e["vs"]], [x.hex() for x in e["v_as"]]))
        want = [(0, 0), (0, 1)] + [(1, 1)] * aud + [(0, 2)] * fee + [(1, 2)] * (aud and fee)
        cmp(bad, f"{n} readers", [(x["role"], x["leg"]) for x in r["openings"]], want)
        keks = set()
        for x in r["openings"]:
            role, leg = x["role"], x["leg"]
            g = leg - 1 if role else leg // 2
            js = ([0, 1] if g == 0 else [2]) if role else [leg]
            vs = [(e["v_as"] if role else e["vs"])[i] for i in js]
            ua = bytes.fromhex(r["auditorUA"]) if role else uas[leg]
            at, w = f"{n} role {role} leg {leg}", bytes([role, leg])
            cn = shake256(b"SCAAS-PQZ-OPEN-TAX-COINS-V1" + e["seeds"][g] + w + bytes.fromhex(x["kemPk_keccak"]), 64)
            cmp(bad, f"{at} coins", x["coins"], cn.hex())
            cmp(bad, f"{at} kek_info", x["kek_info"], (b"SCAAS-PQZ-OPEN-TAX-KEK-V1" + w).hex())
            h = kec(pack_stored(e["us"][g]) + b"".join(pack_stored(v) for v in vs))
            aad = bytes.fromhex(r["chainUid"] + r["token"]) + ua + x["keyVersion"].to_bytes(8, "big") + h
            cmp(bad, f"{at} aad", x["aad"], aad.hex())
            cmp(bad, f"{at} opening length", len(x["opening"]), 2 * 1648)
            keks.add((x["kemPk_keccak"], x["kek_info"], x["coins"]))
        cmp(bad, f"{n} coins and kek info apart", len(keks), len(want))
        seen.add((own, fee, aud, len({x["kemPk_keccak"] for x in r["openings"]}) == 1))
    want = [(True, True, True, False), (True, True, True, True), (True, False, False, False)]
    want += [(False, True, True, False), (False, False, False, False)] * pool_mods()[0].has_pool(SET)
    for w in want:
        if w not in seen:
            bad.append(f"tax openings: no row with (a balance's, fee, auditor, one KEM key) = {w}")
    return bad


def check_held_kem(j):
    """opening.json `heldKemSeeds` (spec 2026-12-23-pqz-msig-opening-keys MOK-0002): HKDF-SHA256(held_seed32,
    scaas.ua.kem.v1, label || ua || chainUid || [token] || be64(v), 96), the two held labels; pairwise distinct and
    distinct from the single-key labels over the same ikm. The kemPk is pqz-vectors --check's (no ML-KEM here)."""
    bad, seen = [], set()
    ikm = bytes.fromhex(j["held_seed32"])
    prk = hmac.new(b"scaas.ua.kem.v1", ikm, hashlib.sha256).digest()
    rows = j["heldKemSeeds"]
    for r in rows:
        tok = bytes.fromhex(r["token"])
        tail = bytes.fromhex(r["ua"]) + bytes.fromhex(r["chainUid"]) + tok + r["version"].to_bytes(8, "big")
        held = b"scaas.kem.pqz-opening-held-token.1" if tok else b"scaas.kem.pqz-opening-held.1"
        single = b"scaas.kem.pqz-opening-token.1" if tok else b"scaas.kem.pqz-opening.1"
        at = f"held {r['chainUid'][:4]} {r['token'][:4]} v{r['version']}"
        got = hkdf_expand(prk, held + tail, 96)
        cmp(bad, f"{at} openKemSeed", r["openKemSeed"], got.hex())
        if hkdf_expand(prk, single + tail, 96) == got:
            bad.append(f"{at}: equal to the single-key derivation")
        seen.add(r["openKemSeed"])
    cmp(bad, "held rows", (len(rows), len(seen)), (12, 12))
    cmp(bad, "held rows of each label", sorted({bool(r["token"]) for r in rows}), [False, True])
    return bad


def check_statement(j, d):
    bad = []
    for r in j["rows"]:
        form = r["form"]
        st = build_stmt(r)
        cmp(bad, f"{form} stmt", r["stmt"], st.hex())
        cmp(bad, f"{form} stmt_bytes / op", (r["stmt_bytes"], r["op"]), (STMT_BYTES[form], OP_BYTE[form.rstrip("0")]))
        if form.startswith("DISCLOSE"):  # the disclosed ciphertext is the transfer's out (leg 0 = v_t, leg 2 = v_a)
            ct = dict(r["objects"]["ct"])
            leg = ct.pop("leg")
            cmp(
                bad,
                f"{form} ct = TRANSFER out, leg",
                (ct, leg),
                (statement_rows(d)["TRANSFER"]["objects"]["out"], 2 if form == "DISCLOSE-AUDITOR" else 0),
            )
        debit = OP_BYTE[form.rstrip("0")] <= 2  # only a debit is authorised: a register or disclosure row has no digest
        cmp(bad, f"{form} auth_digest present", "auth_digest" in r, debit)
        cmp(bad, f"{form} auth_proof", r.get("auth_proof"), AUTH_PROOF.hex() if debit else None)
        for n, idb in IDS.items():
            s = with_id(st, idb)
            parse(OP_BYTE[form.rstrip("0")], s)
            cmp(bad, f"{form} {n} stmt_keccak", r["stmt_keccak"][n], kec(s).hex())
            if debit:
                cmp(
                    bad,
                    f"{form} {n} auth_digest",
                    r["auth_digest"].get(n),
                    auth_digest(OP_BYTE[form.rstrip("0")], s, AUTH_PROOF, row_auditor(s)).hex(),
                )
        if form.startswith("TRANSFER"):
            h = {k: fval(v) for k, v in r["header"].items()}
            cmp(
                bad,
                f"{form} entry_ref",
                r["entry_ref"],
                entry_ref(h["chainId"], h["chainUid"], h["token"], h["fromUA"], h["sendCounter"]).hex(),
            )
            f = parse(1, st)
            b = bundle(h["salt"], f["u"], f["v_t"], f.get("v_a"), h["toUA"])
            n = 16 + PKP + VP * (2 if f.get("v_a") else 1) + 32
            cmp(bad, f"{form} bundle", (r["bundle_bytes"], r["bundle_keccak"]), (n, kec(b).hex()))
    return bad


# ---------------------------------------------------------------- op 7 R_TXM vectors (P6-ANON S4, plan D15)
MULTI_FILE = "statement_transfer_multi.json"
# (case, M, auditorOn): every built shape (one real leg, its position varying by shape), a two-real-leg row, an
# all-decoy row, a group-boundary row (real legs b - 1 and b, b = s ceil(4 / s), s = S_AUD: two audited groups; R0 fix m6)
MULTI_CASES = [(f"M{m}-{'on' if a else 'off'}", m, a) for a in (1, 0) for m in (1, 2, 4, 8)] + [
    ("M2-off-two-real", 2, 0),
    ("M4-off-decoys", 4, 0),
    ("M8-on-boundary", 8, 1),
]
# the PQZH verifier's exact length bound per op 7 shape at the set's preset (_LIGERO_MAX above)
LIGERO_MAX_MULTI = _lm[1]


def multi_rows(d):
    return {r["case"]: r for r in load(d, MULTI_FILE)["rows"]}


def multi_rows_cached():
    return multi_rows(VEC_DIR)


def check_mdisc(j, d):
    """the op 7 disclosures (R0-1): statement from the case's multi-group Enc, kind = OpeningKind + 256 w with w =
    j mod S_AUD (auditor copy) or 0 (receiver), the key decrypts the leg's amount at that window"""
    bad = []
    rows = multi_rows(d)
    for r in j.get("disclosures", []):
        case, form, ob = r["case"], r["form"], r["objects"]
        aud = form == "DISCLOSE-AUDITOR"
        cmp(bad, f"{case} name", case, f"{ob['multi_case']}-leg{ob['leg']}-{'auditor' if aud else 'receiver'}")
        mr = rows[ob["multi_case"]]
        st = build_stmt(r)
        cmp(bad, f"{case} stmt", r["stmt"], st.hex())
        cmp(bad, f"{case} stmt_bytes / op", (r["stmt_bytes"], r["op"]), (len(st), OP_BYTE[form]))
        w = ob["leg"] % S_AUD if aud else 0
        cmp(
            bad,
            f"{case} window / kind / auditorOn",
            (ob["window"], r["words"]["kind"], mr["auditorOn"]),
            (w, (2 if aud else 1) + 256 * w, 1),
        )
        amt = mr["objects"]["out"]["values"][ob["leg"]]
        cmp(bad, f"{case} amount", r["words"]["amount"], amt)
        e = multi_build(mr)[4]
        _, _, val = dec(
            key(ob["pk"]["keygen"])[1], e["us"][ob["leg"] // S_AUD] + (e["v_as"] if aud else e["vs"])[ob["leg"]], w
        )
        cmp(bad, f"{case} Dec at window {w}", val, amt)
        h = {k: fval(v) for k, v in mr["header"].items()}
        cmp(
            bad,
            f"{case} entryRef",
            r["words"]["entryRef"],
            entry_ref(h["chainId"], h["chainUid"], h["token"], h["fromUA"], h["sendCounter"]).hex(),
        )
        for n, idb in IDS.items():
            s = with_id(st, idb)
            parse(5, s)
            cmp(bad, f"{case} {n} stmt_keccak", r["stmt_keccak"][n], kec(s).hex())
        cmp(bad, f"{case} auth_digest absent", "auth_digest" in r, False)
    # core-l0 F-PQP-7: the auditor rows cover every window w < S_AUD (a nonzero one alone left windows untested)
    wins = sorted({r["objects"]["window"] for r in j.get("disclosures", []) if r["form"] == "DISCLOSE-AUDITOR"})
    if wins != list(range(S_AUD)):
        bad.append(f"disclosures: the auditor rows' windows {wins}, not every w < S_AUD = {S_AUD}")
    return bad


def multi_ids(m):
    return [n for n, idb in IDS.items() if m in BUILT_LEGS[idb]]


def multi_build(r):
    """(stmt (PQZL id), witness, memo, header words, enc) of a statement_transfer_multi.json row from its seeds: keys,
    T, the multi-group Enc, recipientsHash of objects.uas, the memo under memo.key_seed and its memoHash (with memo.own_tag)."""

    def f():
        ob, out = r["objects"], r["objects"]["out"]
        h = {k: fval(v) for k, v in r["header"].items()}
        pk_f = key(ob["pk_f"]["keygen"])[0]
        pks = [key(x["keygen"])[0] for x in ob["pks"]]
        pk_a = key(ob["pk_a"]["keygen"])[0] if "pk_a" in ob else None
        uT, vT, _ = enc_of(ob["T"])
        T = ct_add(uT + vT[0], trivial(digits(ob["T"]["plus_trivial"])))
        amounts = out["values"]
        e = enc_multi(
            pk_f,
            digits(out["value_f"]),
            [(pk, digits(a)) for pk, a in zip(pks, amounts)],
            pk_a,
            bytes.fromhex(out["seed_enc"]),
        )
        uas = [word(bytes.fromhex(x)) for x in ob["uas"]]
        h["recipientsHash"] = recipients_hash(uas)
        hw = {k: word(h.get(k, 0)) for k in MULTI_HEADER}
        mm = memo_seal(bytes.fromhex(r["memo"]["key_seed"]), hw, pk_a is not None, list(zip(amounts, uas)))
        # the contract's _memoHash: keccak256(memo || ownTag) (CTR-PQZ-0034; early audit 2026-12-02, Codex PQH-4)
        h["memoHash"] = keccak256(mm + bytes.fromhex(r["memo"]["own_tag"]))
        st = build_multi(
            h, pk_f, pks, T, e["us"], e["vs"], e["v_f"], pk_a=pk_a, v_as=e["v_as"] if pk_a is not None else None
        )
        w = (
            key_wit(ob["pk_f"]["keygen"])
            + b"".join(i8(x) + i16(y) for x, y in zip(e["rs"], e["e1s"]))
            + b"".join(i16(x) for x in e["e2"] + [e["e2_f"]] + e["e2_a"])
            + b"".join(bytes(digits(a)) for a in amounts + [out["value_f"]])
        )
        return st, w, mm, hw, e, h, T

    return memo(("multi", json.dumps([r["header"], r["objects"], r["memo"]], sort_keys=True)), f)


def check_multi(j, d):
    bad = []
    seen = []
    for r in j["rows"]:
        case, m, a = r["case"], r["M"], r["auditorOn"]
        seen.append((case, m, a))
        st, w, mm, hw, e, h, T = multi_build(r)
        ob = r["objects"]
        cmp(bad, f"{case} stmt", r["stmt"], st.hex())
        cmp(
            bad,
            f"{case} form / op / bytes / M / auditorOn",
            (
                r["form"],
                r["op"],
                r["stmt_bytes"],
                len(ob["pks"]),
                len(ob["uas"]),
                len(ob["out"]["values"]),
                "pk_a" in ob,
            ),
            ("TRANSFER-MULTI", 7, multi_len(m, a), m, m, m, bool(a)),
        )
        cmp(
            bad,
            f"{case} header recipientsHash / memoHash",
            (r["header"]["recipientsHash"], r["header"]["memoHash"]),
            (h["recipientsHash"].hex(), h["memoHash"].hex()),
        )
        cmp(bad, f"{case} memo", (r["memo"]["memo"], r["memo"]["memo_bytes"]), (mm.hex(), 18 + 40 * m))
        legs = list(zip(ob["out"]["values"], [word(bytes.fromhex(x)) for x in ob["uas"]]))
        cmp(bad, f"{case} memo opens", memo_open(bytes.fromhex(r["memo"]["key_seed"]), hw, mm), (a == 1, legs))
        cmp(
            bad,
            f"{case} groups",
            r["objects"]["out"]["groups"],
            [
                {"seed_enc_g": enc_group_seed(bytes.fromhex(ob["out"]["seed_enc"]), g).hex(), "ctr": c}
                for g, c in enumerate(e["ctrs"])
            ],
        )
        _, _, bal = dec(key(ob["pk_f"]["keygen"])[1], T)
        cmp(
            bad,
            f"{case} debit: Dec(T) = value_f + sum + fee",
            bal,
            ob["out"]["value_f"] + sum(ob["out"]["values"]) + r["header"].get("fee", 0),
        )
        cmp(bad, f"{case} ids", r["ids"], multi_ids(m))
        for n, idb in IDS.items():
            s = with_id(st, idb)
            try:
                p = parse(7, s)
                got = (p["legs"], p["auditor"])
            except ValueError as x:
                got = REASON.get(str(x), str(x))
            cmp(bad, f"{case} {n} parse", got, (m, a) if n in r["ids"] else "Legs")
        cmp(bad, f"{case} stmt_keccak ids", sorted(r["stmt_keccak"]), sorted(r["ids"]))
        cmp(bad, f"{case} auth_digest ids", sorted(r["auth_digest"]), sorted(r["ids"]))
        cmp(bad, f"{case} auth_proof", r.get("auth_proof"), AUTH_PROOF.hex())
        for n in r["ids"]:
            s = with_id(st, IDS[n])
            cmp(bad, f"{case} {n} stmt_keccak", r["stmt_keccak"][n], kec(s).hex())
            cmp(
                bad, f"{case} {n} auth_digest", r["auth_digest"][n], auth_digest(7, s, AUTH_PROOF, row_auditor(s)).hex()
            )
        cmp(
            bad,
            f"{case} entry_ref",
            r["entry_ref"],
            entry_ref(h["chainId"], h["chainUid"], h["token"], h["fromUA"], h["sendCounter"]).hex(),
        )
    cmp(bad, "cases", seen, MULTI_CASES)
    rows = multi_rows(d)
    # the key seeds: the case's own, and pqz-vectors' one other seed (0x4e * 32) for "another key seed" (a changed other
    # seed would still give none: tamper.py)
    for o in j["memo_open"]:
        want = "4e" * 32 if o["name"] == "another key seed" else rows[o["case"]]["memo"]["key_seed"]
        cmp(bad, f"memo_open {o['name']} key_seed", o["key_seed"], want)
    for o in j["memo_open"]:
        r = rows[o["case"]]
        b = bytearray(multi_build(r)[2])
        for ed in o["edits"]:
            ((k, v),) = ed.items()
            if k == "resize":
                del b[v:]
                b += bytes(v - len(b))
            elif k == "flip":
                b[v[0]] ^= 1 << v[1]
            else:
                raise ValueError("edit " + k)
        got = memo_open(bytes.fromhex(o["key_seed"]), multi_build(r)[3], bytes(b))
        got = "none" if got is None else {"auditorOn": got[0], "legs": [[x, ua.hex()] for x, ua in got[1]]}
        cmp(bad, "memo_open " + o["name"], o["result"], got)
    if {type(o["result"]) for o in j["memo_open"]} != {str, dict}:
        bad.append("memo_open: need opened and refused memos")
    return bad + check_mdisc(j, d)


def proof_framing(idn, form, proof, params, row_max=None, bound=None):
    """what can be checked of a proof without verifying it: length within MAX_PROOF(id), PQZL ends in the coder's
    final 1-bit (last byte != 0), PQZH: test polynomials w, q, h canonical (EB-byte BE < q), the exact bound."""
    bad = []
    if not 1 <= len(proof) <= MAX_PROOF[IDS[idn]]:
        bad.append(f"{form}: proof length {len(proof)}")
    if idn == "pqzl" and proof[-1] == 0:
        bad.append(f"{form}: PQZL proof ends in a zero byte")
    if idn == "pqzh":
        cmp(bad, "PQZH params (the set's preset)", {k: params[k] for k in LIGERO}, LIGERO)
        k, ell = params["k"], params["ell"]
        ne = 4 * (2 * (2 * k - 1) + (2 * k - 1 - ell))
        if len(proof) <= 32 + EB * ne + 8 or any(
            int.from_bytes(proof[32 + EB * i : 32 + EB * (i + 1)], "big") >= Q for i in range(ne)
        ):
            bad.append(f"{form}: PQZH test polynomials not canonical")
        if row_max is not None and not (len(proof) <= row_max == (bound or LIGERO_MAX[form]) <= LIGERO["max_proof"]):
            bad.append(f"{form}: max_proof_len {row_max}")
    return bad


def check_split(j, d):
    """proof_pqzl_split.json (spec three-key model K3-0004; UNAUDITED): the split transfer under PQZL_SPLIT_ID, rebuilt from
    the seeds (the base TRANSFER / TRANSFER0 statement's header, keys and T; seed_leg; the leg's and the sender's own
    Enc), the witness, the decoder's acceptance; proof validity is pqz-vectors' (both verifiers)."""
    bad = []
    if j["file"] != "proof_pqzl_split.json":
        return [f"file name {j['file']}: PQZL_SPLIT_ID's proofs are proof_pqzl_split.json"]
    cmp(bad, "params", j["params"], {"max_proof": MAX_PROOF[PQZL_ID]})
    srows = statement_rows(d)
    for r in j["rows"]:
        form, ob = r["form"], r["objects"]
        aud = form == "TRANSFER-SPLIT"
        base = srows[r["base"]["form"]]
        cmp(
            bad,
            f"{form} base",
            (r["base"], r["op"]),
            ({"file": "statement_transfer.json", "form": "TRANSFER" if aud else "TRANSFER0"}, 1),
        )
        pk_t = key(ob["pk_t"]["keygen"])[0]
        sl = shake256(
            b"SCAAS-PQZ-ENC-LEG-V1"
            + bytes.fromhex(ob["own"]["seed_enc"])
            + bytes(4)
            + bytes.fromhex(r["toUA"])
            + kec(pk_t),
            32,
        )
        cmp(bad, f"{form} seed_leg", (ob["seed_leg"], ob["leg"]["seed_enc"]), (sl.hex(), sl.hex()))
        cmp(bad, f"{form} toUA", r["toUA"], fval(base["header"]["toUA"]).hex())
        cmp(
            bad,
            f"{form} recipients",
            (ob["leg"]["recipients"], ob["own"]["recipients"]),
            ([ob["pk_t"]["keygen"]] + ([ob["pk_a"]["keygen"]] if aud else []), [ob["pk_f"]["keygen"]]),
        )
        u, vs, ls = enc_of(ob["leg"])
        uf, vf, os_ = enc_of(ob["own"])
        b = with_id(bytes.fromhex(base["stmt"]), PQZL_SPLIT_ID)
        pre = 640 + (4 if aud else 3) * PK_BYTES + V_BYTES  # header, pk_f, pk_t, [pk_a], T
        st = b[:pre] + u + vs[0] + vf[0] + (vs[1] if aud else b"") + uf
        cmp(bad, f"{form} stmt", (r["stmt"], r["stmt_keccak"]), (st.hex(), kec(st).hex()))
        f = parse(1, st)
        cmp(
            bad,
            f"{form} parsed",
            (f["op"], f["u_f"] == uf, uf != u, len(st)),
            ("TRANSFER", True, True, STMT_BYTES[form]),
        )
        lr, le1, le2, _ = ls
        orr, oe1, oe2, _ = os_
        vals = ob["leg"]["values"]
        w = (
            key_wit(ob["pk_f"]["keygen"])
            + i8(lr)
            + i16(le1)
            + i8(orr)
            + i16(oe1)
            + i16(le2[0])
            + i16(oe2[0])
            + (i16(le2[1]) if aud else b"")
            + bytes(digits(vals[0]))
            + bytes(digits(ob["own"]["values"][0]))
        )
        cmp(bad, f"{form} wit", (r["wit"], r["wit_keccak"]), (w.hex(), keccak256(w).hex()))
        proof = bytes.fromhex(r["proof"])
        cmp(
            bad,
            f"{form} proof",
            (r["proof_bytes"], r["proof_keccak"], r["proof_fnv"]),
            (len(proof), kec(proof).hex(), fnv(proof)),
        )
        try:
            decode_input(precompile_input(1, st, proof))
        except Rejected as x:
            bad.append(f"{form}: the honest input is rejected: {x}")
        bad += proof_framing("pqzl", form, proof, j["params"])
        cmp(bad, f"{form} expect", r["expect"], True)
    cmp(bad, "forms", [r["form"] for r in j["rows"]], ["TRANSFER-SPLIT", "TRANSFER-SPLIT0"])
    return bad


TAX_FILE = "proof_pqzl_tax.json"


def check_tax(j, d):
    """proof_pqzl_tax.json (spec 2026-12-22-pqz-taxed-payment; UNAUDITED): the eight forms (S, F, A) of R_TX_TAX, each statement
    and witness rebuilt from the row's seeds, words and amounts; the rule over the amounts and the sum; the memo; the
    decoder's acceptance. Proof validity is pqz-vectors' (both verifiers)."""
    bad = []
    cmp(bad, "ids", j["proof_system_ids"], {k: v.hex() for k, v in TAX_IDS.items()})
    cmp(bad, "params", j["params"], {"max_proof": MAX_PROOF[PQZL_TAX_ID]})
    for r in j["rows"]:
        s, f, a = form = (r["split"], r["feeLeg"], r["auditorOn"])
        name = "S%dF%dA%d" % form
        cmp(bad, "case", (r["case"], r["op"], r["id"]), (name, OP_TAX, "pqzl_tax_split" if s else "pqzl_tax"))
        cmp(bad, f"{name} words", (list(r["header"]), list(r["block"])), (HEADER, TAX_BLOCK))
        cmp(bad, f"{name} keys", len(r["leg_keys"]), 2 + f)
        hw = {k: bytes.fromhex(v) for k, v in r["header"].items()}
        bw = {k: bytes.fromhex(v) for k, v in r["block"].items()}
        cmp(bad, f"{name} F", any(bw["feePayee"]), bool(f))
        pk_f, pks = key(r["pk_f"])[0], [key(x)[0] for x in r["leg_keys"]]
        pk_a = key(r["pk_a"])[0] if a else None
        cmp(bad, f"{name} pk_a", "pk_a" in r, bool(a))
        am, bal = r["amounts"], r["balance"]
        rest = bal - int.from_bytes(hw["fee"], "big") - sum(am)
        cmp(bad, f"{name} rule", tax_rule_ok(bw, am[0], am[1], am[2] if f else 0) and rest >= 0, True)
        uas = [bw["payee"], bw["taxAccount"], bw["feePayee"]]
        e = enc_tax(
            s,
            pk_f,
            digits(rest),
            [(x, y, digits(z)) for x, y, z in zip(uas, pks, am)],
            pk_a,
            bytes.fromhex(r["seed_enc"]),
        )
        uT, vT, _ = enc_of({"seed_enc": r["sigma_seed_enc"], "recipients": [r["pk_f"]], "values": [bal]})
        memo_ = memo_seal(bytes.fromhex(r["memo_key_seed"]), hw, a, list(zip(am, uas)))
        cmp(bad, f"{name} memo", (r["memo"], hw["memoHash"]), (memo_.hex(), keccak256(memo_)))
        st = (
            b"".join(hw[k] for k in HEADER)
            + b"".join(bw[k] for k in TAX_BLOCK)
            + pk_f
            + b"".join(pks)
            + (pk_a or b"")
            + uT
            + vT[0]
            + b"".join(e["us"])
            + b"".join(e["vs"])
            + e["v_f"]
            + b"".join(e["v_as"])
        )
        cmp(bad, f"{name} stmt", (r["stmt"], r["stmt_keccak"]), (st.hex(), kec(st).hex()))
        w = (
            key_wit(r["pk_f"])
            + b"".join(i8(x) + i16(y) for x, y in zip(e["rs"], e["e1s"]))
            + b"".join(i16(x) for x in e["e2"] + [e["e2_f"]] + e["e2_a"])
            + b"".join(bytes(digits(x)) for x in am + [rest])
        )
        cmp(bad, f"{name} wit", (r["wit"], r["wit_keccak"]), (w.hex(), keccak256(w).hex()))
        proof = bytes.fromhex(r["proof"])
        got = (r["proof_bytes"], r["proof_keccak"], r["proof_fnv"])
        cmp(bad, f"{name} proof", got, (len(proof), kec(proof).hex(), fnv(proof)))
        if proof[-1] == 0:
            bad.append(f"{name}: PQZL proof ends in a zero byte")
        try:
            cmp(bad, f"{name} form", decode_input(precompile_input(OP_TAX, st, proof))[1]["form"], form)
        except Rejected as x:
            bad.append(f"{name}: the honest input is rejected: {x}")
        cmp(bad, f"{name} length", (len(st), len(st)), (tax_len(*form), _S["lengths"]["tax"][name]))
        cmp(bad, f"{name} expect", (r["expect"], r["precompile"]), (True, not s))
    cmp(bad, "forms", [r["case"] for r in j["rows"]], ["S%dF%dA%d" % (i >> 2, i >> 1 & 1, i & 1) for i in range(8)])
    return bad


def check_tax_negative(j, d):
    """negative.json tax_rows (PTX-0021, §4.3, §4.4; UNAUDITED): edits on a row of proof_pqzl_tax.json; the precompile and the
    off-chain entry give 0; the reason is this decoder's. Required per form: every decoder rule and every relation row."""
    bad, names = [], set()
    base = {
        r["case"]: (OP_TAX, bytes.fromhex(r["stmt"]), bytes.fromhex(r["proof"]), r["id"])
        for r in load(d, TAX_FILE)["rows"]
    }
    honest = {precompile_input(*x[:3]) for x in base.values()}
    for r in j.get("tax_rows", []):
        if r["name"] in names:
            bad.append("duplicate tax row " + r["name"])
        names.add(r["name"])
        cmp(bad, r["name"] + " id", (r["form"], r["id"]), ("TRANSFER-TAX", base[r["case"]][3]))
        b = apply_edits(r, {}, {c: x[2] for c, x in base.items()}, base[r["case"]][:3])
        cmp(bad, r["name"] + " input", (r["input_bytes"], r["input_sha3"]), (len(b), hashlib.sha3_256(b).hexdigest()))
        if b in honest:
            bad.append(r["name"] + ": the edits give an honest input")
        try:
            decode_input(b)
            why = "verify"
        except Rejected as x:
            why = x.args[0]
        cmp(bad, r["name"] + " reason", r["reason"], why)
        cmp(bad, r["name"] + " answers", (r["expect"], r["offchain"]), ("0", "0"))
    want = {
        "opTag of op 1": "OpTag",
        "under op 7": "OpTag",
        "unknown proofSystemId (zero word)": "ProofSystemId",
        "PQZL proofSystemId": "ProofSystemId",
        "PQZL split proofSystemId": "ProofSystemId",
        "the other tax proofSystemId": "Length",
        "auditorOn 2": "AuditorOn",
        "auditorOn flipped": "Length",
        "feePayee flipped": "Length",
        "statement length - 1": "Length",
        "statement length + 1": "Length",
        "header cut": "Length",
        "fee 2^64": "Fee",
        "amount 2^64": "Amount",
        "salt high half": "Salt",
        "toUA 1": "MustBeZero(toUA)",
        "amount 1": "MustBeZero(amount)",
        "recipient 1": "MustBeZero(recipient)",
        "last coefficient = q": "Coefficient",
        "empty proof": "ProofLength",
        "MAX_PROOF + 1": "ProofLength",
        "row L: taxFloor + 1": "verify",
        "row U: taxRateHi - 1": "verify",
        "row M: minAmt over N": "verify",
        "row 7: fee + 1": "verify",
        "payId changed": "verify",
        "memoHash changed": "verify",
        "v_f low bit flipped": "verify",
        "proof middle byte bit 3 flipped": "verify",
        "another form's proof": "verify",
    } | {f"{k} over its range": f"TaxWord({k})" for k in TAX_NUM if not k.startswith("fee")}
    got = {r["name"]: r["reason"] for r in j.get("tax_rows", [])}
    for c, x in base.items():
        fee = c[2:4] == "F1"
        w = dict(want)
        if fee:
            w |= {f"{k} over its range": f"TaxWord({k})" for k in ("feeRateLo", "feeFloor")}
            w["row F: feeFloor + 1"] = "verify"
        else:
            w |= {f"{k} 1 without a fee payee": f"MustBeZero({k})" for k in ("feeRateLo", "feeFloor")}
        for n, why in w.items():
            cmp(bad, f"tax row {c}: {n}", got.pop(f"{c}: {n}", None), why)
    cmp(bad, "tax rows nobody asked for", sorted(got), [])
    return bad


def check_proofs(j, d):
    if j.get("proof_system_id") == PQZL_SPLIT_ID.hex():
        return check_split(j, d)
    bad = []
    # the file's id must be one of the set's proof systems with proofs (review 3w Codex u5-2: every id but PQZL's was
    # read as PQZH, an all-zero, retired or foreign id passed)
    idn = {v: k for k, v in IDS.items()}.get(bytes.fromhex(j["proof_system_id"]))
    if idn is None:
        return [f"proof_system_id {j['proof_system_id'][:16]}... is not one of this set's ids {sorted(IDS)}"]
    cmp(bad, "file name", j["file"], f"proof_{idn}.json")
    if idn == "pqzl":
        cmp(bad, "params", j["params"], {"max_proof": MAX_PROOF[PQZL_ID]})
    seen, seen_m = [], []
    for r in j["rows"]:
        form = r["form"]
        if form == "TRANSFER-MULTI":  # op 7 (P6-ANON S4)
            case = r["case"]
            seen_m.append(case)
            sr = multi_rows(d)[case]
            cmp(bad, f"{case} statement", (r["statement"], r["op"]), ({"file": MULTI_FILE, "case": case}, 7))
            st = with_id(bytes.fromhex(sr["stmt"]), IDS[idn])
            cmp(bad, f"{case} stmt_keccak", r["stmt_keccak"], kec(st).hex())
            w = multi_build(sr)[1]
            cmp(bad, f"{case} wit", (r["wit"], r["wit_keccak"]), (w.hex(), keccak256(w).hex()))
            proof = bytes.fromhex(r["proof"])
            cmp(
                bad,
                f"{case} proof",
                (r["proof_bytes"], r["proof_keccak"], r["proof_fnv"]),
                (len(proof), kec(proof).hex(), fnv(proof)),
            )
            try:
                decode_input(precompile_input(7, st, proof))
            except Rejected as x:
                bad.append(f"{case}: the honest input is rejected: {x}")
            bad += proof_framing(
                idn, case, proof, j["params"], r.get("max_proof_len"), LIGERO_MAX_MULTI.get((sr["M"], sr["auditorOn"]))
            )
            cmp(bad, f"{case} expect", r["expect"], True)
            continue
        if "disclosure" in r["statement"]:  # an op 7 disclosure (R0-1)
            sr = statement_rows(d)[r["statement"]["disclosure"]]
            cmp(
                bad,
                f"{form} {r['case']} statement",
                (r["statement"]["file"], r["case"], sr["form"]),
                (MULTI_FILE, sr["case"], form),
            )
        else:
            sr = load(d, r["statement"]["file"])["rows"]
            sr = [x for x in sr if x["form"] == r["statement"]["form"] == form][0]
        st = with_id(bytes.fromhex(sr["stmt"]), IDS[idn])
        cmp(bad, f"{form} stmt_keccak", r["stmt_keccak"], kec(st).hex())
        w = build_wit(sr)
        cmp(bad, f"{form} wit", (r["wit"], r["wit_keccak"]), (w.hex(), keccak256(w).hex()))
        if form == "REGISTER":
            cmp(bad, "REGISTER rnd32 (self-test)", r["rnd32"], "53" * 32)
        proof = bytes.fromhex(r["proof"])
        cmp(
            bad,
            f"{form} proof",
            (r["proof_bytes"], r["proof_keccak"], r["proof_fnv"]),
            (len(proof), kec(proof).hex(), fnv(proof)),
        )
        op = OP_BYTE[form.rstrip("0")]
        cmp(bad, f"{form} op", r["op"], op)
        try:
            decode_input(precompile_input(op, st, proof))
        except Rejected as x:
            bad.append(f"{form}: the honest input is rejected: {x}")
        bad += proof_framing(idn, form, proof, j["params"], r.get("max_proof_len"))
        if "opening_bytes" in r or "opening_keccak" in r:
            bad.append(f"{form}: an opening row (CTR-PQZ-14: the opening is the proof alone; early audit PQH-2)")
        cmp(bad, f"{form} expect", r["expect"], True)
        if "case" not in r:
            seen.append(form)
    cmp(bad, "forms", sorted(seen), sorted(f for f in STMT_BYTES if f in FORMS))  # the split forms: check_split
    cmp(
        bad,
        "op 7 disclosures",
        sorted(r["case"] for r in j["rows"] if "disclosure" in r["statement"]),
        sorted(r["case"] for r in load(d, MULTI_FILE).get("disclosures", [])),
    )
    cmp(bad, "op 7 cases", seen_m, [c for c, m, _ in MULTI_CASES if idn in multi_ids(m)])
    return bad


def apply_edits(r, stmts, proofs, base=None):
    """negative.json: the honest input of (form, id) with the row's edits (see the file's description); base = (op,
    stmt, proof) of a split row's own input (proof_pqzl_split.json).

    An edit has one form, so that another edit of the same effect is refused (tamper.py: a zero word set one byte later, a block
    copied with one equal byte more): a value of a word or more is set at a word of 8 bytes, a block is copied to or swapped with the next."""
    if base is not None:
        op, s, p = base
    elif r["form"] == "-":
        op, s, p = 0, b"", b""
    elif r["form"] == "TRANSFER-MULTI":
        op, s, p = 7, with_id(stmts[r["case"]], IDS[r["id"]]), proofs[r["case"], r["id"]]
    else:
        f = r.get("case", r["form"])  # an op 7 disclosure (R0-1) by its case
        op, s, p = OP_BYTE[r["form"].rstrip("0")], with_id(stmts[f], IDS[r["id"]]), proofs[f, r["id"]]
    s, p = bytearray(s), bytearray(p)
    lenf = raw = size = None
    for e in r["edits"]:
        ((k, v),) = e.items()
        if k == "op":
            op = v
        elif k == "proof_from":
            p = bytearray(proofs[v, r["id"]])
        elif k == "tax_proof_from":  # op 16: proofs by the case of proof_pqzl_tax.json
            p = bytearray(proofs[v])
        elif k == "proof_set":
            b = bytes.fromhex(v[1])
            p[v[0] : v[0] + len(b)] = b
        elif k in ("proof_copy", "proof_swap") and v[1] - v[0] != v[2]:
            raise ValueError(f"edit {k}: {v} is not a block and the next")
        elif k == "stmt_set" and len(v[1]) >= 16 and v[0] % 8:
            raise ValueError(f"edit stmt_set: offset {v[0]} is no word")
        elif k == "proof_copy":
            p[v[1] : v[1] + v[2]] = p[v[0] : v[0] + v[2]]
        elif k == "proof_swap":
            x = p[v[0] : v[0] + v[2]]
            p[v[0] : v[0] + v[2]] = p[v[1] : v[1] + v[2]]
            p[v[1] : v[1] + v[2]] = x
        elif k == "stmt_set":
            b = bytes.fromhex(v[1])
            s[v[0] : v[0] + len(b)] = b
        elif k in ("stmt_resize", "proof_resize"):
            x = s if k == "stmt_resize" else p
            del x[v:]
            x += bytes(v - len(x))
        elif k in ("stmt_flip", "proof_flip"):
            (s if k == "stmt_flip" else p)[v[0]] ^= 1 << v[1]
        elif k == "len_field":
            lenf = v
        elif k == "input_resize":
            size = v
        elif k == "raw":
            raw = bytes.fromhex(v)
        else:
            raise ValueError("edit " + k)
    b = raw if raw is not None else bytes([op]) + (len(s) if lenf is None else lenf).to_bytes(4, "big") + s + p
    if size is not None:
        b = b[:size] + bytes(max(0, size - len(b)))
    return b


def legacy_parse_opening(b):
    """pqz-stmt legacy_parse_opening: the one canonical abi.encode(bytes, bytes) -> (bundle, proof), else Rejected(Opening)."""

    def w(i):
        if i + 32 > len(b) or int.from_bytes(b[i : i + 32], "big") >= 2**64:
            raise Rejected("Opening")
        return int.from_bytes(b[i : i + 32], "big")

    def tail(at):
        n = w(at)
        start, padded = at + 32, at + 32 + -(-n // 32) * 32
        if padded > len(b) or any(b[start + n : padded]):
            raise Rejected("Opening")
        return b[start : start + n], padded

    if w(0) != 64:
        raise Rejected("Opening")
    bnd, nxt = tail(64)
    if w(32) != nxt:
        raise Rejected("Opening")
    proof, end = tail(nxt)
    if end != len(b):
        raise Rejected("Opening")
    return bnd, proof


def check_negative(j, d):
    bad = []
    stmts = {f: bytes.fromhex(r["stmt"]) for f, r in statement_rows(d).items()}
    stmts |= {c: bytes.fromhex(r["stmt"]) for c, r in multi_rows(d).items()}
    proofs = {
        (r.get("case", r["form"]), n): bytes.fromhex(r["proof"])
        for n in IDS
        for r in load(d, f"proof_{n}.json")["rows"]
    }
    cmp(bad, "max_input", j["max_input"], MAX_INPUT)
    names = set()
    # every honest input (a multi case name has op 7)
    ops = {c: OP_BYTE[r["form"]] for c, r in statement_rows(d).items() if "case" in r}
    honest = {
        precompile_input(ops.get(f) or OP_BYTE.get(f.rstrip("0"), 7), with_id(stmts[f], IDS[n]), proofs[f, n])
        for f, n in proofs
    }
    for r in j["rows"]:
        if r["name"] + r["id"] in names:
            bad.append("duplicate row " + r["name"])
        names.add(r["name"] + r["id"])
        # the id names the base input's system; a raw input (form "-") has none (8d part 1: a tamper of a raw row's id
        # went unnoticed)
        cmp(bad, r["name"] + " id", r["id"], "-" if r["form"] == "-" else r["id"] if r["id"] in IDS else "pqzl | pqzh")
        b = apply_edits(r, stmts, proofs)
        cmp(bad, r["name"] + " input", (r["input_bytes"], r["input_sha3"]), (len(b), hashlib.sha3_256(b).hexdigest()))
        try:
            decode_input(b)
            why = "verify"
            if b in honest:
                bad.append(r["name"] + ": the edits give an honest input")
        except Rejected as x:
            why = x.args[0]
        cmp(bad, f"{r['name']} ({r['id']}) reason", r["reason"], why)
        cmp(bad, f"{r['name']} ({r['id']}) expect", r["expect"], "revert" if len(b) > MAX_INPUT else "0")
    # the required coverage: every decoder reason (pqz-stmt Reject), verifier rejections, the revert, and per (form, id)
    # lengths +- 1, every other op byte, an unknown and the other id, the proof edits
    need = {
        "Op",
        "OpTag",
        "ProofSystemId",
        "Length",
        "Fee",
        "Amount",
        "Salt",
        "AuditorOn",
        "Coefficient",
        "Input",
        "ProofLength",
        "Legs",
        "Kind",
        "verify",
    } | {f"MustBeZero({f})" for f in ("amount", "recipient", "toUA", "auditorOn", "salt")}
    got = {r["reason"] for r in j["rows"]}
    if need - got or "revert" not in {r["expect"] for r in j["rows"]}:
        bad.append(f"missing reasons: {sorted(need - got)}")
    for f in (x for x in STMT_BYTES if x in FORMS):  # the split forms' file is proof_pqzl_split.json (check_split)
        op = OP_BYTE[f.rstrip("0")]
        want = [
            f"{f}: statement length - 1",
            f"{f}: statement length + 1",
            f"{f}: unknown proofSystemId (zero word)",
            f"{f}: {OTHER_ROW}",
            f"{f}: proof truncated by 1 byte",
            f"{f}: proof extended by 1 zero byte",
            f"{f}: proof byte 0 bit 0 flipped",
            f"{f}: proof middle byte bit 3 flipped",
            f"{f}: proof last byte bit 7 flipped",
        ]
        want += [f"{f}: under op {o}" for o in range(1, 6) if o != op]
        for n in IDS:
            have = {r["name"] for r in j["rows"] if r["id"] == n}
            if set(want) - have:
                bad.append(f"{f} {n}: missing rows {sorted(set(want) - have)}")
    for c, m, a in MULTI_CASES[:8]:  # op 7 (P6-ANON S4): per built shape and id
        want = [
            f"{c}: {x}"
            for x in (
                "statement length - 1",
                "statement length + 1",
                "unknown proofSystemId (zero word)",
                OTHER_ROW,
                "proof truncated by 1 byte",
                "proof extended by 1 zero byte",
                "proof byte 0 bit 0 flipped",
                "proof middle byte bit 3 flipped",
                "proof last byte bit 7 flipped",
            )
        ]
        want += [f"{c}: under op {o}" for o in range(7)]
        for n in multi_ids(m):
            have = {r["name"] for r in j["rows"] if r["id"] == n and r["form"] == "TRANSFER-MULTI" and r["case"] == c}
            if set(want) - have:
                bad.append(f"{c} {n}: missing rows {sorted(set(want) - have)}")
    # the legacy disclosure opening codec (pqz-stmt legacy_parse_opening)
    tx = statement_rows(d)["TRANSFER"]
    f = parse(1, bytes.fromhex(tx["stmt"]))
    bnd = legacy_bundle(
        bytes.fromhex(tx["header"]["salt"]), f["u"], f["v_t"], f["v_a"], bytes.fromhex(tx["header"]["toUA"])
    )
    base = legacy_opening(bnd, proofs["DISCLOSE-SENDER", "pqzl"])
    for r in j["openings"]:
        b = bytearray(base)
        for e in r["edits"]:
            ((k, v),) = e.items()
            if k == "set":
                x = bytes.fromhex(v[1])
                b[v[0] : v[0] + len(x)] = x
            else:
                del b[v:]
                b += bytes(v - len(b))
        try:
            got = "ok" if legacy_parse_opening(bytes(b)) == (bnd, proofs["DISCLOSE-SENDER", "pqzl"]) else "different"
        except Rejected as x:
            got = x.args[0]
        cmp(bad, "opening " + r["name"], r["reason"], got)
    # each row's edits: a changed one is refused for the same reason, so the reason alone does not tell (tamper.py)
    at, w = 96 + -(-len(bnd) // 32) * 32, lambda x: word(x).hex()  # at: the proof's length word
    sets = [(0, w(65)), (32, w(at + 32)), (64, "01"), (at - 1, "01"), (at, w(1 << 63)), (len(base) - 1, "01")]
    want = [[]] + [[{"set": list(x)}] for x in sets] + [[{"resize": len(base) + x}] for x in (1, -1)]
    cmp(bad, "openings edits", [r["edits"] for r in j["openings"]], want)
    if sorted({r["reason"] for r in j["openings"]}) != ["Opening", "ok"]:
        bad.append("openings: need the canonical one and Opening rejections")
    bad += check_split_negative(j, d, stmts, proofs, honest)
    bad += check_tax_negative(j, d)
    return bad


def check_split_negative(j, d, stmts, proofs, honest):
    """negative.json split_rows (three-key spec K3-0004; UNAUDITED): the split transfer of proof_pqzl_split.json (id
    pqzl_split) or the PQZL TRANSFER / TRANSFER0 (id pqzl) with the edits; the precompile gives 0 (or reverts) and so
    does the off-chain entry (offchain 0); the reason is this decoder's. Required: per split form the length, op, id and
    proof edits and the u / u_f swap; TRANSFER / TRANSFER0 under PQZL_SPLIT_ID."""
    bad = []
    sp = {
        r["form"]: (r["op"], bytes.fromhex(r["stmt"]), bytes.fromhex(r["proof"]))
        for r in load(d, "proof_pqzl_split.json")["rows"]
    }
    honest = honest | {precompile_input(op, s, p) for op, s, p in sp.values()}
    names = set()
    for r in j.get("split_rows", []):
        if r["name"] in names:
            bad.append("duplicate split row " + r["name"])
        names.add(r["name"])
        if r["id"] == "pqzl_split":
            base = sp[r["form"]]
        elif r["id"] == "pqzl" and r["form"] in ("TRANSFER", "TRANSFER0"):
            base = None
        else:
            bad.append(f"{r['name']}: split row of ({r['form']}, {r['id']})")
            continue
        b = apply_edits(r, stmts, proofs, base)
        cmp(bad, r["name"] + " input", (r["input_bytes"], r["input_sha3"]), (len(b), hashlib.sha3_256(b).hexdigest()))
        if b in honest:
            bad.append(r["name"] + ": the edits give an honest input")
        try:
            decode_input(b)
            why = "verify"
        except Rejected as x:
            why = x.args[0]
        cmp(bad, r["name"] + " reason", r["reason"], why)
        cmp(bad, r["name"] + " expect", r["expect"], "revert" if len(b) > MAX_INPUT else "0")
        cmp(bad, r["name"] + " offchain", r["offchain"], "0")
    want = [f"TRANSFER{a}: PQZL_SPLIT_ID (serves only the split transfer)" for a in ("", "0")]
    for f in sp:
        want += [
            f"{f}: {x}"
            for x in (
                "statement length - 1",
                "statement length + 1",
                "unknown proofSystemId (zero word)",
                "PQZL proofSystemId (PQZL_ID never serves the split transfer)",
                "u and u_f swapped",
                "u_f coefficient 0 low bit flipped",
                "v_f low bit flipped",
                "proof truncated by 1 byte",
                "proof extended by 1 zero byte",
                "proof byte 0 bit 0 flipped",
                "proof middle byte bit 3 flipped",
                "proof last byte bit 7 flipped",
            )
        ]
        want += [f"{f}: under op {o}" for o in range(2, 6)]
    if set(want) - names:
        bad.append(f"split rows missing {sorted(set(want) - names)}")
    if "verify" not in {r["reason"] for r in j.get("split_rows", [])}:
        bad.append("split rows: no verifier rejection")
    return bad


def dft(a, W, stride=1):
    """evaluations at omega^0..omega^(n-1) (W = powers of omega, len n) of the polynomial with coefficients a:
    mixed-radix decimation in time over the radices of Ligero's domains (2, 19, 43, 431)."""
    n = len(a)
    if n == 1:
        return list(a)
    p = next(x for x in (2, 19, 43, 431) if n % x == 0)
    m = n // p
    subs = [dft(a[r::p], W, stride * p) for r in range(p)]
    N = len(W)
    return [sum(subs[r][k % m] * W[stride * r * k % N] for r in range(p)) % Q for k in range(n)]


def check_selftest(j, d):
    bad = []
    a_digest = kec(a_bytes())
    pk, s, e, _ = key(j["seed_key"])
    u, vs, _ = enc_of({"seed_enc": j["seed_enc"], "recipients": [j["seed_key"]], "values": [j["msg_value"]]})
    ct = u + vs[0]
    M, _, val = dec(s, ct)
    # a set without PQZH: no Ligero FFT (n 0, empty, not ok) and both PQZH results 0 (pqz-ffi selftest.rs)
    n = 1634 if HAS_PQZH else 0
    if n:
        om = pow(3, (Q - 1) // n, Q)
        W = [pow(om, i, Q) for i in range(n)]
        f = dft([(i * i * 0x9E3779B9 + 1) % Q for i in range(n)], W)
    else:
        f = []
    fb = b"".join(x.to_bytes(EB, "big") for x in f)  # EB-byte elements (6 at n2048-kmax1024, 7 at n2560-kmax16384)
    kat = keccak256(a_digest, kec(pk), kec(ct), bytes(M), kec(fb), bytes([HAS_PQZH]))
    for k, want in (
        ("input", "0600000000"),
        ("message", keccak256(b"SCAAS-PQZ-SELFTEST-V1").hex()),
        ("a_digest", a_digest.hex()),
        ("pk_keccak", kec(pk).hex()),
        ("ct_keccak", kec(ct).hex()),
        ("M", M),
        ("fft", {"n": n, "keccak": kec(fb).hex(), "ok": HAS_PQZH}),
        ("kat_digest", kat.hex()),
        ("results", [1, 0, int(HAS_PQZH), 0]),
        ("hash", keccak256(kat, bytes(j["results"])).hex()),
        ("rnd32", "53" * 32),
    ):
        cmp(bad, k, j[k], want)
    cmp(bad, "Dec value", val, j["msg_value"])
    cmp(bad, "a_digest = matrix.json", j["a_digest"], load(d, "matrix.json")["a_keccak"])
    reg = statement_rows(d)["REGISTER"]
    cmp(
        bad,
        "REGISTER statement = self-test's",
        (reg["words"]["message"], reg["objects"]["pk"]["keygen"]),
        (j["message"], j["seed_key"]),
    )
    for n in IDS:
        row = [r for r in load(d, f"proof_{n}.json")["rows"] if r["form"] == "REGISTER"][0]
        cmp(bad, f"{n} register", j["register"][n]["proof_keccak"], row["proof_keccak"])
        cmp(bad, f"{n} results", [j["register"][n]["valid"], j["register"][n]["invalid"]], [1, 0])
    return bad


MARGIN_E = f"margin_2_{E_BITS}"  # the worst-case files' margin against the proven range 2^E_BITS (v3: margin_2_24)


def rot(x):  # coefficient-0 weights per poly: (x * y)[0] = sum_k rot(x)_k y_k in Z[X]/(X^64 + 1)
    return [x[i] if i % 64 == 0 else -x[i - i % 64 + 64 - i % 64] for i in range(N)]


def align_r(w, b=B_S * B_S):
    from fractions import Fraction

    c = sorted(((Fraction(-abs(w[k]), 2 * a + 1), k, a) for k in range(N) if w[k] for a in range(B_S)))
    r, left = [0] * N, b
    for _, k, a in c:
        if 2 * a + 1 <= left:
            left -= 2 * a + 1
            r[k] += 1 if w[k] > 0 else -1
    return r


def align_e1(z, gen, k, b=B_E * B_E):
    S = [i for i in range(N) if z[i]]
    L = 0
    while (L + 1) ** 2 * len(S) <= b:
        L += 1
    X = (b - L * L * len(S)) // (2 * L + 1)
    pr = shake256(b"SCAAS-PQZ-WORSTCASE-V1" + gen + k.to_bytes(4, "big"), 4 * N)
    e1 = [0] * N
    for rank, i in enumerate(sorted(S, key=lambda i: (int.from_bytes(pr[4 * i : 4 * i + 4], "big"), i))):
        e1[i] = (-1 if z[i] > 0 else 1) * (L + (rank < X))
    return e1


def from_sparse(sp, n=N):
    v = [0] * n
    for poly, c, x in sp:
        v[64 * poly + c] = x
    return v


def ratio(a, b):  # as the generator writes it: truncated to 2 decimals
    return f"{a // b}.{a * 100 // b % 100:02d}"


def proofs_ok(bad, what, o, op, st):
    """both ids' proof objects of a statement (PQZL-id bytes): hashes, framing, the decoder accepts."""
    for n, idb in IDS.items():
        sn = with_id(st, idb)
        cmp(bad, f"{what} {n} stmt_keccak", o["stmt_keccak"][n], kec(sn).hex())
        proof = bytes.fromhex(o[n]["proof"])
        cmp(
            bad,
            f"{what} {n} proof",
            (o[n]["proof_bytes"], o[n]["proof_keccak"], o[n]["proof_fnv"]),
            (len(proof), kec(proof).hex(), fnv(proof)),
        )
        try:
            decode_input(precompile_input(op, sn, proof))
        except Rejected as x:
            bad.append(f"{what} {n} rejected: {x}")
        bad += proof_framing(n, what, proof, dict(LIGERO))


def check_debit(bad, what, db, T):
    cmp(
        bad,
        f"{what} debit form / op / T",
        (db["form"], db["op"], db["objects"]["T"]),
        ("TRANSFER", 1, "the aggregate T above"),
    )
    row = dict(db, objects=dict(db["objects"], T=T))
    st = build_stmt(row)
    cmp(bad, f"{what} debit stmt", (db["stmt"], db["stmt_bytes"]), (st.hex(), len(st)))
    wt = build_wit(row)
    cmp(bad, f"{what} debit wit", (db["wit"], db["wit_keccak"]), (wt.hex(), keccak256(wt).hex()))
    proofs_ok(bad, what + " debit", db, 1, st)


def check_bound(bad, j, b):
    """the worst case the verifier accepts: an attacker key at the norm bounds, credits at B_FRESH exactly."""
    s, e = from_sparse(b["receiver"]["s"]), from_sparse(b["receiver"]["e"])
    if not (sq(s) <= B_S**2 and sq(e) <= B_E**2 and all(abs(x) <= 1 for x in s[:64]) and abs(min(s)) <= 127):
        bad.append("bound receiver key outside R_REG's norms")
    t = mul_A(polys(s))
    pk = enc_vec([[(t[i][k] + e[D * i + k]) % Q for k in range(D)] for i in range(K)])
    _memo[("key", "receiver")] = (pk, s, e, 0)  # the label the statements' objects use
    cmp(bad, "bound pk", b["receiver"]["pk_keccak"], kec(pk).hex())
    rg = b["receiver"]["register"]
    reg = build_register(bytes.fromhex(rg["message"]), pk)
    cmp(bad, "bound register wit", rg["wit"], (i8(s) + i16(e)).hex())
    proofs_ok(bad, "bound register", rg, 3, reg)
    c = b["credit"]
    r, e1, e2 = from_sparse(c["r"]), from_sparse(c["e1"]), c["e2"]
    if not (sq(r) <= B_S**2 and sq(e1) <= B_E**2 and sq(e2) <= B_2**2 and len(e2) == 16):
        bad.append("bound credit vectors outside R_TX's norms")
    u, vs = encrypt([pk], [digits(c["value"])], r, e1, [e2])
    ct = u + vs[0]
    noise = dec(s, ct)[1]
    cmp(bad, "bound credit", (c["ct_keccak"], c["noise0"]), (kec(ct).hex(), noise[0]))
    cmp(bad, "bound credit noise = B_FRESH", c["noise0"], j["b_fresh"])
    sd = b["sender"]
    T_s = ct_add(enc_of(sd["T"])[0] + enc_of(sd["T"])[1][0], trivial(digits(sd["T"]["plus_trivial"])))
    pk_f, pk_a = key(sd["key"]["keygen"])[0], key(sd["auditor"]["keygen"])[0]
    u2, vs2 = encrypt([pk, pk_f, pk_a], [digits(x) for x in sd["out_values"]], r, e1, [e2, [0] * 16, [0] * 16])
    cmp(bad, "bound sender out = the credit", (u2 + vs2[0]).hex(), ct.hex())
    sw = (
        key_wit(sd["key"]["keygen"])
        + i8(r)
        + i16(e1)
        + i16(e2)
        + i16([0] * 32)
        + bytes(digits(sd["out_values"][0]))
        + bytes(digits(sd["out_values"][1]))
    )
    cmp(bad, "bound sender wit", (sd["wit"], sd["wit_keccak"]), (sw.hex(), keccak256(sw).hex()))
    cmp(bad, "bound sender rows", [x["credit"] for x in sd["rows"]], [0, j["credits_n"] - 1])
    for x in sd["rows"]:
        f = {k: fval(v) for k, v in sd["header"].items()}
        f["sendCounter"] = x["sendCounter"]
        st = build_debit("TRANSFER", f, pk_f, T_s, u2 + b"".join(vs2), pk_t=pk, pk_a=pk_a)
        cmp(bad, f"bound sender stmt {x['credit']}", x["stmt"], st.hex())
        proofs_ok(bad, f"bound sender {x['credit']}", x, 1, st)
    nc = j["credits_n"]
    T = ct_add(
        b"".join(x.to_bytes(8, "big") for x in [(nc * c) % Q for c in dec_coeffs(ct)]), trivial(digits(b["shield_in"]))
    )
    M, tn, val = dec(s, T)
    mx = max(map(abs, tn))
    cmp(bad, "bound T", (b["T_keccak"], b["T_M"], b["T_noise"], b["max_abs_noise"]), (kec(T).hex(), M, tn, mx))
    cmp(bad, f"bound T noise = {nc:,} * B_FRESH", mx, nc * j["b_fresh"])
    cmp(bad, "bound value", val, (nc + 1) * c["value"])
    cmp(bad, "bound margins", (b[MARGIN_E], b["margin_mint"]), (ratio(2**E_BITS, mx), ratio(j["mint_threshold"], mx)))
    if not (mx < 2**E_BITS and max(M) < 2**M_BITS):
        bad.append(f"bound T outside the proven ranges: noise {mx}, M {max(M)}")
    check_debit(bad, "bound", b["debit"], T)


def check_illustrative(bad, j, b):
    pk, s, e, _ = key(b["receiver_seed"])
    gen, nc, credit = bytes.fromhex(b["generator_seed"]), j["credits_n"], b["credit_value"]
    cmp(bad, "illustrative credits", len(b["credits_ct_keccak"]), nc)
    w, z = rot(e), rot(s)
    r = align_r(w)
    e2 = [64] + [0] * 15
    rp = polys(r)
    ur = [c for p in mul_AT(rp) for c in p]
    a = dot(dec_vec(pk), rp)
    v1 = [(a[i] + e2[i] + DELTA * m) % Q for i, m in enumerate(digits(credit))]
    se1 = [0] * N
    e1sq = set()
    for k in range(nc):
        e1 = align_e1(z, gen, k)
        e1sq.add(sq(e1))
        se1 = [x + y for x, y in zip(se1, e1)]
        if k % 32 == 0 or k == nc - 1:  # ctHash on a sample (pure-Python Keccak); the aggregate T covers every credit
            ct = enc_vec(polys([(x + y) % Q for x, y in zip(ur, e1)])) + enc_poly(v1, 16)
            cmp(bad, f"credit {k} ctHash", b["credits_ct_keccak"][k], kec(ct).hex())
            if k == 0:
                cmp(bad, "credit noise0", dec(s, ct)[1][0], b["credit_noise0"])
    e10 = align_e1(z, gen, 0)
    cmp(
        bad,
        "credit_norms_sq",
        b["credit_norms_sq"],
        {"r": sq(r), "e1": e1sq.pop() if len(e1sq) == 1 else -1, "e2": 4096},
    )
    cmp(
        bad,
        "credit noise0 formula",
        b["credit_noise0"],
        sum(x * y for x, y in zip(w, r)) - sum(x * y for x, y in zip(z, e10)) + 64,
    )
    cmp(
        bad,
        "credits_keccak",
        b["credits_keccak"],
        keccak256(b"".join(bytes.fromhex(h) for h in b["credits_ct_keccak"])).hex(),
    )
    uT = [(nc * x + y) % Q for x, y in zip(ur, se1)]
    vT = [(nc * x + DELTA * m) % Q for x, m in zip(v1, digits(b["shield_in"]))]
    T = enc_vec(polys(uT)) + enc_poly(vT, 16)
    M, noise, val = dec(s, T)
    mx = max(map(abs, noise))
    cmp(bad, "T", (b["T_keccak"], b["T_M"], b["T_noise"], b["max_abs_noise"]), (kec(T).hex(), M, noise, mx))
    cmp(bad, "T value", val, (nc + 1) * credit)
    cmp(bad, "margin", b[MARGIN_E], ratio(2**E_BITS, mx))
    if not (mx < 2**E_BITS and max(M) < 2**M_BITS):
        bad.append(f"T outside the proven ranges: noise {mx}, M {max(M)}")
    check_debit(bad, "illustrative", b["debit"], T)


def check_fee0(j, d):
    """fee = 0 (owner 2026-10-14): every debit form with a fee word, honest, both ids."""
    bad = check_statement(j, d)
    for r in j["rows"]:
        form = r["form"]
        cmp(bad, f"{form} fee / beneficiary", (r["header"].get("fee"), "beneficiaryUA" in r["header"]), (0, False))
        st = build_stmt(r)
        w = build_wit(r)
        cmp(bad, f"{form} wit", (r["wit"], r["wit_keccak"]), (w.hex(), keccak256(w).hex()))
        proofs_ok(bad, form, r, OP_BYTE[form.rstrip("0")], st)
    cmp(bad, "forms", sorted(r["form"] for r in j["rows"]), ["BURN", "REFRESH", "TRANSFER", "TRANSFER0"])
    return bad


def check_worstcase(j, d):
    bad = []
    cmp(
        bad,
        "constants",
        (j["k_max"], j["credits_n"], j["b_fresh"], j["e_T_range"], j["mint_threshold"]),
        (K_MAX, K_MAX - 1, B_FRESH, 2**E_BITS, DELTA - 2**E_BITS),
    )
    check_bound(bad, j, j["bound"])
    check_illustrative(bad, j, j["illustrative"])
    return bad


# ---------------------------------------------------------------- state.json (ua-rs-sign T15e; no-decryption-oracle spec §4.4)
PACK_B = (Q - 1).bit_length()  # PqzSet.PACK_BITS: ceil(log2 q), the stored form (P46)
PKP, VP = PK_BYTES // 32 * PACK_B // 2, V_BYTES // 32 * PACK_B // 2


def pack_stored(b):
    """P46: the be8 lanes of a part as PACK_B bits each, big-endian, concatenated (the contract's stored form)."""
    n = len(b) // 8
    x = 0
    for i in range(n):
        x = (x << PACK_B) | int.from_bytes(b[8 * i : 8 * i + 8], "big")
    return x.to_bytes(n * PACK_B // 8, "big")


def unpack_stored(b):
    """The 64-bit lanes (be8) of a P46-packed part: every PACK_B bits big-endian, one coefficient."""
    x, n = int.from_bytes(b, "big"), len(b) * 8 // PACK_B
    assert len(b) * 8 == n * PACK_B
    return b"".join(((x >> (PACK_B * (n - 1 - i))) & ((1 << PACK_B) - 1)).to_bytes(8, "big") for i in range(n))


def check_state(j, d):
    """The raw words of the forge state rows rebuilt here (third implementation, beside PqzCore and ua-rs): each account's
    T = acc + Sum pending[rolled, p) + Trivial(shieldIn) at the clients' p (CTR-PQZ-0006), acc from its reference blob or its
    not() slots (checked against accHash); each entry's entryRef and leg ciphertexts from its op blob."""
    bad = []
    cmp(bad, "set", j["set"], SET)
    hx = lambda s: bytes.fromhex(s[2:])
    lo = lambda w, at, n: int.from_bytes(w[32 - at - n : 32 - at], "big")
    for a in j["accounts"]:
        name = a["name"]
        codes = {b["address"]: hx(b["code"])[1:] for b in a["blobs"]}
        s0, s1, s2, s3 = (hx(w) for w in a["account"])
        count, rolled, units, flags = lo(s0, 0, 8), lo(s0, 8, 8), lo(s1, 24, 4), lo(s1, 28, 1)
        p = min(count, rolled + 16, rolled + K_MAX - 1 - units)
        cmp(bad, f"{name}: p, sendCounter", (a["p"], a["sendCounter"]), (p, lo(s2, 0, 8)))
        load = lambda ptr, u, v: (
            unpack_stored(codes["0x" + ptr.hex()][u : u + PKP]) + unpack_stored(codes["0x" + ptr.hex()][v : v + VP])
        )
        if flags & 1:
            stream = b"".join(bytes(255 - x for x in hx(w)) for w in a["accWords"])[: PKP + VP]
            cmp(bad, f"{name}: accHash", keccak256(stream), s3)
            t = unpack_stored(stream)
        elif lo(s1, 0, 20):
            t = load(s1[12:], lo(s1, 20, 2), lo(s1, 22, 2))
        else:
            t = bytes(CT_BYTES)
        cmp(bad, f"{name}: pending indexes", [e["index"] for e in a["pending"]], list(range(rolled, p)))
        for e in a["pending"]:
            w = hx(e["word"])
            t = ct_add(
                t, trivial(digits(lo(w, 12, 8))) if lo(w, 8, 2) == 0 else load(w[:20], lo(w, 10, 2), lo(w, 8, 2))
            )
        t = ct_add(t, trivial(digits(a["shieldIn"])))
        cmp(bad, f"{name}: T", t.hex(), a["T"][2:])
    for e in j["entries"]:
        name = e["name"]
        cmp(
            bad,
            f"{name}: entryRef",
            "0x" + entry_ref(j["chainId"], hx(j["chainUid"]), hx(j["token"]), hx(e["fromUA"]), e["sendCounter"]).hex(),
            e["entryRef"],
        )
        r = hx(e["blob"]["code"])[1:-VP]
        m = len(e["legs"])
        aud = e["legs"][0]["auditorCt"] != ""
        g = groups(m, aud)
        ls = 32 + VP * (1 + aud)
        for leg in e["legs"]:
            k = leg["leg"]
            at = 16 + PKP * g + ls * k
            u = unpack_stored(r[16 + PKP * (k // lpg(aud)) :][:PKP])
            cmp(bad, f"{name} leg {k}: owner", "0x" + r[at + ls - 32 : at + ls].hex(), leg["ua"])
            cmp(bad, f"{name} leg {k}: ct", (u + unpack_stored(r[at : at + VP])).hex(), leg["ct"][2:])
            if aud:
                cmp(
                    bad,
                    f"{name} leg {k}: auditor copy",
                    (u + unpack_stored(r[at + VP : at + 2 * VP])).hex(),
                    leg["auditorCt"][2:],
                )
    return bad


CHECKERS = {
    MULTI_FILE: check_multi,
    "matrix.json": check_matrix,
    "cbd.json": check_cbd,
    "keygen.json": check_keygen,
    "enc.json": check_enc,
    "opening.json": check_opening,
    "statement_*": check_statement,
    TAX_FILE: check_tax,
    "proof_*": check_proofs,
    "negative.json": check_negative,
    "selftest.json": check_selftest,
    "fee0.json": check_fee0,
    "worstcase_noise.json": check_worstcase,
    "state.json": check_state,
}


# the payments with the second auditor (spec 2026-12-27-second-auditor): their files' checkers, ids and limit
sys.path.insert(0, _HERE)
import pqz_aud2  # noqa: E402


class _Here:
    """this module's globals as attributes: a module loaded by its path has no entry in sys.modules"""

    def __getattr__(self, name):
        try:
            return globals()[name]
        except KeyError:
            raise AttributeError(name) from None


pqz_aud2.install(_Here())


# Files another writer owns and another test checks (review 3w u5-1), with the one set whose directory holds them (T-05:
# n2304-kmax4096's pqz/<set>/); state.json also has check_state here and is required at every set (T-41). Keep equal to
# OTHER_WRITERS in pqz-core/ffi/src/bin/pqz-vectors.rs. Any other file without a checker fails, as does such a file at
# another set; a missing required file fails (--check on the set's directory).
OTHER_WRITERS = {
    "verdict.json": (
        "n2304-kmax4096",
        "forge PqzVerdictVectors.t.sol; clientkeys pqz-verdict.test.js, scaas-node pqz.rs",
    ),
    "verifier_fee.json": (
        "n2304-kmax4096",
        "forge PqzVerifierFeeVectors.t.sol; clientkeys pqz-verifier-fee.test.js, "
        "ua-rs tests/pqzfee.rs, scaas-node pqz.rs",
    ),
    "wallet_state.json": (
        "n2304-kmax4096",
        "gen_wallet_state.sh (ua-rs tests/pqz_wallet_rows.rs write_wallet_rows); every binding's wallet rows",
    ),
    # of no set: they stand in pqz/, which is n2048-kmax1024's directory
    "verify_request.json": (
        "n2048-kmax1024",
        "clientkeys scripts/pqz-pool-vectors.mjs payments; scaas-pqz-verifier auth.rs, tests/lean_ids.rs",
    ),
    "verdict_wire.json": (
        "n2048-kmax1024",
        "scaas-pqz-verifier src/wire.rs, its tests; scaas-rpc and scaas-sdk read it",
    ),
}
REQUIRED = ["state.json"] + [n for n, (s, _) in OTHER_WRITERS.items() if s == SET]

# Files whose checker here rebuilds only part of the file (review 3w fix round, the S7 gate's tamper step: 8 of 12
# changed state.json leaves were not caught); the file's writer and its other readers bind the rest. tamper.py counts
# them but requires only that some change is caught.
PARTIAL_CHECKERS = {
    "opening.json": "check_opening rebuilds seed_leg and the split Enc, and the taxed groups with their coins, kek info "
    "and aad; the KEM rows (openings, "
    "openKemSeeds) are pqz-vectors --check's (a second generation, byte for byte) and the "
    "clients' (clientkeys, ua-rs)",
    "state.json": "check_state rebuilds T, accHash, entryRef and the leg ciphertexts from the raw words; "
    "the rest (layout, noneHeaders, records, block numbers) is forge PqzStateVectors.t.sol's "
    "(test_noneHeaderRows reads it back) and ua-rs tests/facade_pqz_state.rs's",
}


def check_files(paths, log):
    bad = []
    for p in paths:
        name = os.path.basename(p)
        fn = CHECKERS.get(name) or CHECKERS.get(name.split("_")[0] + "_*")
        if fn is None and OTHER_WRITERS.get(name, ("",))[0] == SET:
            log(f"other {name}: {OTHER_WRITERS[name][1]}")
            continue
        if fn is None:
            bad.append(f"{name}: no checker in pqz_kat.py")
            continue
        try:
            j = json.load(open(p))
            b = [f"{name}: {x}" for x in fn(j, os.path.dirname(os.path.abspath(p)))]
        except Exception as x:  # a malformed or tampered file must fail, not crash the run
            j, b = {"file": name}, [f"{name}: checker raised {type(x).__name__}: {x}"]
        if j.get("file") != name:
            b.append(f"{name}: file field {j.get('file')}")
        bad += b
        log(("ok   " if not b else "FAIL ") + name)
    return bad


# ---------------------------------------------------------------- the pool's rows (pqz-pool L0 Task 20e, PQP-0119)
# Scope (controller call 20e-1): (a) the statements of stmts.json against gen_set.py's pool layout, the header and
# typed.json's ctx; (b) the hash words a public check recomputes (gen_pool_hash.py's permutation): pi, the label, and
# every named word of notes.json's fixture row equal to the statement's; (c) step1.json rebuilt from the op-1 rows.
# Stated limit: the witness-derived words (roots, nf, cm, c, cw, linkCommit, changeLeaf) are compared with notes.json's
# fixture rows only, not recomputed: pqz-pool-vectors --check (Rust) and the proofs verifying cover them.
POOL_FIX = {"chainId": bytes([1]) * 32, "chainUid": bytes([7]) * 32, "token": bytes(12) + bytes([0x11]) * 20}
POOL_SINK = keccak256(b"scaas.pqz.pool.sink.v1")
POOL_DEPOSIT_TAG = keccak256(b"SCAAS-PQZ-POOL-DEPOSIT-V1")
# the statement fields holding field elements (8-byte big-endian words, each < q)
POOL_FIELD_WORDS = {
    "pi",
    "label",
    "c",
    "cm",
    "root",
    "aspRoot",
    "nf",
    "changeLeaf",
    "cw",
    "linkCommit",
    "vMemo",
    "salt",
}
POOL_KEYS = ("pk_", "u", "v_")
# the Merkle hash plan's Task 6: sha256 of the LINK fixture's u_l and v_l in the stored form (pack_stored; the same
# fields pqz-core's opening::pack and clientkeys' poolPack give), per pool set
POOL_LINK_PACKED = {
    "n2048-kmax1024": (
        "5e5da1529777f67a9353c09f1b6da83fc55ec72afd3104cda60a3de84c990fe4",
        "3ed84deff9e8c0cdb5423258408b58b6502fe0e631d91922692fa78edca186d7",
    ),
    "n2304-kmax4096": (
        "27e213b7194b05871f2fdfc90e745960ba2d8c6ef0e9a577fc2b21bab5bd9fd1",
        "04a0cdf9f3fa225448d87e0d06af452c56f9f8f96894cf0fa790ad4ea55b4fa9",
    ),
    "n2560-kmax16384": (
        "d769505993575b25a7947a71cd713e25da876db10b7cda854137244d490f3a8d",
        "3dc175d1dfd41e03b8ce1a13a7c2620a6c74372d2ce0febe46f35c5d22a7c5f1",
    ),
}
# notes.json fixture name -> statement field
POOL_FIX_FIELD = {
    "leaf": "cm",
    "commitment": "c",
    "nullifier": "nf",
    "leafIndex": "idx",
    "linkU": "u_l",
    "linkV": "v_l",
}


def pool_mods():
    """gen_set.py (the pool layout and ids) and gen_pool_hash.py (the permutation) of pqz-core/params/sets"""
    d = os.path.join(_HERE, "..", "..", "..", "pqz-core", "params", "sets")
    if d not in sys.path:
        sys.path.insert(0, d)
    import gen_pool_hash
    import gen_set

    return gen_set, gen_pool_hash


def pool_hash(m):
    gs, _ = pool_mods()
    return memo(("pool_hash", m), lambda: gs.pool_hash_outputs(SET, m))


def pool_pqz_dir(pool_dir):
    """the set's pqz vectors beside the pool directory (n2048-kmax1024's at pqz/ itself)"""
    d = os.path.join(pool_dir, "..", "..", "pqz")
    return d if SET == V3 else os.path.join(d, SET)


def be64s(b):
    return [int.from_bytes(b[i : i + 8], "big") for i in range(0, len(b), 8)]


def pool_digest(x):
    """notes.json's PqzPoolDigest {w0, w1}: the statement's 64 bytes"""
    return bytes.fromhex(x["w0"][2:]) + bytes.fromhex(x["w1"][2:])


def pool_fix_bytes(k, v, w):
    """a notes.json fixture value as the statement field's bytes (width w)"""
    if isinstance(v, dict):
        return pool_digest(v)[:w]  # vMemo: lanes 0 and 1 of its digest
    if k == "salt":  # the struct's bytes16: each be64 half mod q (PQP-0008; L0 review Fable X-1)
        return b"".join((x % Q).to_bytes(8, "big") for x in be64s(bytes.fromhex(v[2:])))
    if isinstance(v, str) and v.startswith("0x"):
        return bytes.fromhex(v[2:])
    return int(v).to_bytes(w, "big")


def pool_coverage(gs, rows):
    """L0 review V-12 (PQP-0111, PQP-0119): the rows' (relation, flags, matrix) keys are PQP-0041's 31 variants and the set's
    taxed payouts (PPX-0011) under both matrices, each exactly once"""
    tags = [(name, fl) for name, _, fl in gs.pool_tags()] + [t[:2] for t in gs.pool_tax_tags(SET)]
    want = {(name, fl, m) for name, fl in tags for m in gs.POOL_MATRICES}
    got = [(r["relation"], r["flags"], r["matrix"]) for r in rows]
    return (
        [f"no row of {' '.join(k)}" for k in sorted(want - set(got))]
        + [f"{' '.join(k)}: not a pool variant" for k in sorted(set(got) - want)]
        + [f"{' '.join(k)}: a duplicate row" for k in sorted({k for k in got if got.count(k) > 1})]
    )


def check_pool_stmts(j, d):
    """(a) and (b) over stmts.json"""
    gs, gph = pool_mods()
    bad = pool_coverage(gs, j["rows"])
    lay = {pre: fs for pre, fs in gs.pool_layouts(N) + gs.pool_tax_layouts(SET)}
    ids = {m: x for m, (_, x) in gs.pool_ids(SET).items()}
    tax_ids = {m: x for m, (_, x) in gs.pool_tax_ids(SET).items()}
    op_of = {name: op for name, op, _ in gs.POOL_OPS} | {t[0]: gs.POOL_TAX_OP for t in gs.POOL_TAX_NAMES}
    typed = load(d, "typed.json")
    ctx = {(r["relation"], r["flags"], r["matrix"]): r for r in typed["ctx"]}
    fixtures = {(r["relation"], r["flags"], r["matrix"]): r for r in load(d, "notes.json")["fixtures"]}
    derive_pi = [
        [int(x) for x in r["pi"]]
        for r in load(d, "derive.json")["pi"]
        if r["chainUid"] == "0x" + POOL_FIX["chainUid"].hex() and r["token"] == "0x" + POOL_FIX["token"][12:].hex()
    ]
    for r in j["rows"]:
        rel, fl, m = r["relation"], r["flags"], r["matrix"]
        tag = f"{rel} {fl} {m}"
        pre = f"SCAAS-PQZ-OP-POOL-{rel}-{fl}-V1"
        st = bytes.fromhex(r["stmt"][2:])
        fs = lay.get(pre)
        if fs is None:
            bad.append(f"{tag}: no layout {pre}")
            continue
        # (a) the layout, the header, ctx, canonical words, the re-encoding
        cmp(bad, f"{tag} length", (len(st), r["stmtLen"]), (fs[-1][2] + fs[-1][1],) * 2)
        fv = {nm: st[off : off + w] for nm, w, off in fs}
        cmp(bad, f"{tag} op", r["op"], op_of[rel])
        cmp(bad, f"{tag} opTag", (fv["opTag"].hex(), r["opTag"][2:]), (keccak256(pre.encode()).hex(),) * 2)
        cmp(
            bad,
            f"{tag} proofSystemId",
            (fv["proofSystemId"].hex(), r["psid"][2:]),
            ((tax_ids if r["op"] == gs.POOL_TAX_OP else ids)[m].hex(),) * 2,
        )
        for k, v in POOL_FIX.items():
            cmp(bad, f"{tag} {k}", fv[k].hex(), v.hex())
        c = ctx.get((rel, fl, m))
        if c is None:
            bad.append(f"{tag}: no ctx row in typed.json")
        else:
            cmp(bad, f"{tag} ctx = typed.json's", (fv["ctx"].hex(), r["ctx"][2:]), (c["ctx"][2:],) * 2)
            cmp(bad, f"{tag} chainUid = typed.json's", fv["chainUid"].hex(), c["value"]["chainUid"][2:])
            cmp(bad, f"{tag} token = typed.json's", fv["token"][12:].hex(), c["value"]["token"][2:])
            # the block's words the struct names too (PPX-0041; the payee and envHash are not in it)
            for k in gs.TAX_BLOCK:
                if k in fv and k in c["value"]:
                    v = c["value"][k]
                    want = v[2:] if str(v).startswith("0x") else word(int(v)).hex()
                    cmp(bad, f"{tag} {k} = typed.json's", fv[k].hex(), want)
            if "salt" in fv:  # PQP-0008 (L0 review Fable X-1): the struct's bytes16 salt, each be64 half mod q
                cmp(
                    bad,
                    f"{tag} salt = typed.json's mod q",
                    be64s(fv["salt"]),
                    [x % Q for x in be64s(bytes.fromhex(c["value"]["salt"][2:]))],
                )
            # PQP-0029: linkHash = keccak256(abi.encode(PqzPoolLink { bytes u; bytes v; })) (L0+L1 review cx V-1), each
            # field in its stored form (PQP-0027; the Merkle hash plan's Task 6), packed here by pack_stored from op 14's
            # statement fields, its lengths and sha256 compared with the per-set pins before the hash
            if rel == "LINK":
                pu, pv = pack_stored(fv["u_l"]), pack_stored(fv["v_l"])
                pin = POOL_LINK_PACKED.get(SET)
                if pin is None:
                    bad.append(f"{tag}: no pinned packed link fields for {SET}")
                else:
                    cmp(
                        bad,
                        f"{tag} packed u_l (length, sha256)",
                        (len(pu), hashlib.sha256(pu).hexdigest()),
                        (PKP, pin[0]),
                    )
                    cmp(
                        bad,
                        f"{tag} packed v_l (length, sha256)",
                        (len(pv), hashlib.sha256(pv).hexdigest()),
                        (VP, pin[1]),
                    )
                lh = keccak256(word(32) + word(64) + word(64 + len(abi_bytes(pu))) + abi_bytes(pu) + abi_bytes(pv))
                cmp(bad, f"{tag} linkHash = typed.json's", lh.hex(), c["value"]["linkHash"][2:])
        words = {nm: be64s(fv[nm]) for nm, _, _ in fs if nm in POOL_FIELD_WORDS or nm.startswith(POOL_KEYS)}
        for nm, ws in words.items():
            if any(x >= Q for x in ws):
                bad.append(f"{tag} {nm}: a word >= q")
        enc = b"".join(b"".join(x.to_bytes(8, "big") for x in words[nm]) if nm in words else fv[nm] for nm, _, _ in fs)
        cmp(bad, f"{tag} re-encoded", enc == st, True)
        # (b) pi, the label, the fixture row's words
        h = pool_hash(m)
        pi = gph.expand(b"SCAAS-POOL-DOM-V0" + POOL_FIX["chainUid"] + POOL_FIX["token"][12:], 6, h)
        cmp(bad, f"{tag} pi", (words["pi"], derive_pi), (pi, [pi]))
        fx = fixtures.get((rel, fl, m))
        if fx is None:
            bad.append(f"{tag}: no fixture row in notes.json")
            continue
        if "label" in fv:
            lab = gph.sponge(6, pi, [int(fx["depositNo"])], h)
            cmp(bad, f"{tag} label = H_6(depositNo; pi)", (words["label"], be64s(pool_digest(fx["label"]))), (lab, lab))
        for k, v in fx.items():
            if k in ("relation", "flags", "matrix", "op", "depositNo", "payout"):
                continue
            f = POOL_FIX_FIELD.get(k, k)
            if f not in fv:
                if not (k == "amount" and fx.get("payout") == 2 and v == "0"):
                    bad.append(f"{tag}: notes.json's {k} has no statement field")
                continue
            cmp(bad, f"{tag} {f} = notes.json's {k}", fv[f].hex(), pool_fix_bytes(k, v, len(fv[f])).hex())
    return bad


def abi_bytes(b):
    return word(len(b)) + b + bytes(-len(b) % 32)


def fold_memo(row):
    """PQP-0020's fold: keccak256(abi.encode(m1, POOL_DEPOSIT_TAG, commitment, keccak256(abi.encode(delivery))))"""
    dl = row["delivery"]
    parts = [abi_bytes(bytes.fromhex(dl[k][2:])) for k in ("kemCt", "sealedNote", "creatorMemo")]
    offs = [128, 128 + len(parts[0]), 128 + len(parts[0]) + len(parts[1])]
    dd = keccak256(word(32) + word(dl["kemScheme"]) + b"".join(word(o) for o in offs) + b"".join(parts))
    cm = row["commitment"]
    return keccak256(
        bytes.fromhex(row["m1"][2:]) + POOL_DEPOSIT_TAG + bytes.fromhex(cm["w0"][2:]) + bytes.fromhex(cm["w1"][2:]) + dd
    )


def check_pool_step1(j, d):
    """(c): step1.json rebuilt from the set's op-1 rows (statement_transfer.json, proof_pqzl_split.json)"""
    _, gph = pool_mods()
    bad = []
    typed = load(d, "typed.json")
    for i, f in enumerate(typed["fold"]):
        cmp(bad, f"fold row {i} memoHash", f["memoHash"][2:], fold_memo(f).hex())
    folded = fold_memo(typed["fold"][0])
    # pk_pool (PQP-0005): expand(sinkSeed(chainUid, set)), sinkSeed = keccak256(abi.encode(<label>, chainUid, keccak(set)))
    lab = b"SCAAS-PQZ-POOL-SINK-V1"
    seed = keccak256(word(96) + POOL_FIX["chainUid"] + keccak256(SET.encode()) + abi_bytes(lab))
    pk_pool = b"".join(x.to_bytes(8, "big") for x in gph.expand(seed, N, pool_hash("mds")))
    sink = [r for r in load(d, "derive.json")["sink"] if r["chainUid"] == "0x" + POOL_FIX["chainUid"].hex()]
    cmp(bad, "pk_pool = derive.json's sink row", ("0x" + kec(pk_pool).hex(),), tuple(r["keyKeccak"] for r in sink))
    pd = pool_pqz_dir(d)
    srows = statement_rows(pd)
    hw = {k: HEADER.index(k) for k in ("toUA", "chainUid", "memoHash")}
    put = {"toUA": POOL_SINK, "chainUid": POOL_FIX["chainUid"], "memoHash": folded}
    built = {}
    for form in ("TRANSFER", "TRANSFER0"):
        r, aud = srows[form], form == "TRANSFER"
        base, ob = build_stmt(r), r["objects"]
        # PQP-0020 (L0 review V-5): the fold's m1 is the base row's own memoHash word
        mw = 32 * hw["memoHash"]
        cmp(bad, f"{form} fold m1 = its memoHash", typed["fold"][0]["m1"], "0x" + base[mw : mw + 32].hex())
        st = bytearray(base)
        for k, i in hw.items():
            st[32 * i : 32 * i + 32] = put[k]
        st[HEADER_BYTES + PK_BYTES : HEADER_BYTES + 2 * PK_BYTES] = pk_pool
        pks = [pk_pool, key(ob["pk_f"]["keygen"])[0]] + ([key(ob["pk_a"]["keygen"])[0]] if aud else [])
        u, vs, _ = enc_seed(pks, [digits(v) for v in ob["out"]["values"]], bytes.fromhex(ob["out"]["seed_enc"]))
        pre = HEADER_BYTES + (4 if aud else 3) * PK_BYTES + V_BYTES
        built[form] = bytes(st[:pre]) + u + b"".join(vs)
        cmp(bad, f"{form} length", len(built[form]), len(base))
    tx = built["TRANSFER"]
    sp = next(x for x in load(pd, "proof_pqzl_split.json")["rows"] if x["form"] == "TRANSFER-SPLIT")["objects"]
    own = bytes.fromhex(sp["own"]["seed_enc"])
    sl = shake256(b"SCAAS-PQZ-ENC-LEG-V1" + own + bytes(4) + POOL_SINK + kec(pk_pool), 32)
    pk_f, pk_a = key(sp["pk_f"]["keygen"])[0], key(sp["pk_a"]["keygen"])[0]
    u, vs, _ = enc_seed([pk_pool, pk_a], [digits(v) for v in sp["leg"]["values"]], sl)
    uf, vf, _ = enc_seed([pk_f], [digits(v) for v in sp["own"]["values"]], own)
    pre = HEADER_BYTES + 4 * PK_BYTES + V_BYTES
    txs = with_id(tx[:pre], PQZL_SPLIT_ID) + u + vs[0] + vf[0] + vs[1] + uf
    want = [
        ("R_TX", "TRANSFER", tx),
        ("R_TX0", "TRANSFER0", built["TRANSFER0"]),
        ("R_TXS", "TRANSFER-SPLIT", txs),
        ("PQZH op 1", "TRANSFER", with_id(tx, PQZH_ID)),
    ]
    cmp(bad, "classes", [(r["class"], r["form"]) for r in j["rows"]], [(c, f) for c, f, _ in want])
    for r, (c, _, st) in zip(j["rows"], want):
        parse(1, st)
        cmp(
            bad,
            f"{c} stmt",
            (r["stmt"], r["stmtKeccak"], r["stmtBytes"]),
            ("0x" + st.hex(), "0x" + kec(st).hex(), len(st)),
        )
        cmp(bad, f"{c} words", (r["toUA"], r["chainUid"], r["memoHash"]), tuple("0x" + put[k].hex() for k in hw))
        cmp(bad, f"{c} fold", (r["fold"]["m1"], r["fold"]["memoHash"]), (typed["fold"][0]["m1"], "0x" + folded.hex()))
    return bad


def check_pool(pool_set, pool_dir, log):
    """pqz_kat.py --check --pool <set> [--dir DIR]: stmts.json, step1.json, stmts-aud2.json and merkle-op.json"""
    if not gs_has_pool(pool_set):
        return [f"{pool_set}: the set has no pool"]
    # the coverage rule's controls (V-12): stmts.json's checker refuses an empty corpus and its first row twice
    try:
        r0 = load(pool_dir, "stmts.json")["rows"][:1]
        n = 2 * (31 + len(pool_mods()[0].pool_tax_tags(SET)))
        ok = len(check_pool_stmts({"rows": []}, pool_dir)) == n and any(
            x.endswith(": a duplicate row") for x in check_pool_stmts({"rows": 2 * r0}, pool_dir)
        )
    except Exception:  # noqa: BLE001 (a missing or malformed file fails below with its name)
        ok = True
    bad = [] if ok else ["stmts.json: an empty or a duplicated corpus not refused (V-12)"]
    for name, fn in (
        ("stmts.json", check_pool_stmts),
        ("step1.json", check_pool_step1),
        ("stmts-aud2.json", pqz_aud2.check_pool_stmts),
    ):
        try:
            b = [f"{name}: {x}" for x in fn(load(pool_dir, name), pool_dir)]
        except Exception as x:  # a malformed or tampered file must fail, not crash the run
            b = [f"{name}: checker raised {type(x).__name__}: {x}"]
        bad += b
        log(("ok   " if not b else "FAIL ") + f"pool {pool_set} {name}")
    # op 13's rows (the Merkle hash plan, Task 4): the count recomputed per class and mode in the result line
    try:
        b, done = check_pool_merkle(load(pool_dir, "merkle-op.json"), pool_dir)
    except Exception as x:  # a missing, malformed or tampered file must fail, not crash the run
        b, done = [f"merkle-op.json: checker raised {type(x).__name__}: {x}"], {}
    bad += b
    n = ", ".join(f"{c}/{('append', 'path')[md] if md < 2 else md} {k}" for (c, md), k in sorted(done.items()))
    log(("ok   " if not b else "FAIL ") + f"pool {pool_set} merkle-op.json: recomputed {n or 'nothing'}")
    return bad


# ---------------------------------------------------------------- op 13's rows (the Merkle hash plan, Task 4)
# merkle-op.json (PQP-0054 "Homes and gate", PQP-0119 source 1): every row recomputed here from gen_pool_hash.py's
# reference permutation and the tree rules of PQP-0007 and PQP-0054, sharing no code with the Rust op: the op's answer
# from the input alone (the refusals, then APPEND or PATH), each APPEND sequence's nodes against the frontier its own
# answers left, the PATH sample's siblings against the 1,000-leaf tree, the terminal rows against the sparse tree, and
# each scenario's calls re-derived from its kind over a tree rebuilt from its chosen leaves. The count of rows recomputed
# per class and mode must equal the file's.
MERKLE_MATRICES = ("mds", "p2")


def merkle_hashes():
    gs, gph = pool_mods()
    hs = [pool_hash(m) for m in MERKLE_MATRICES]
    return gph, hs, [memo(("pool_zeros", m), lambda h=h: gph.zeros(h)) for m, h in zip(MERKLE_MATRICES, hs)]


def merkle_words(d):
    return b"".join(w.to_bytes(8, "big") for w in d)


def merkle_op(inp):
    """op 13's answer to `inp` (PQP-0054): the result bytes, or None for a refusal"""
    gph, hs, zs = merkle_hashes()
    if len(inp) < 32 or inp[0] != 13 or any(inp[3:28]) or inp[1] > 1 or inp[2] > 1:
        return None
    h, z, mode = hs[inp[1]], zs[inp[1]], inp[2]
    idx = int.from_bytes(inp[28:32], "big")
    n = bin(idx).count("1") if mode == 0 else 32
    if len(inp) != 96 + 64 * n:
        return None
    ws = be64s(inp[32:])
    if any(w >= h["Q"] for w in ws):
        return None
    ds = [ws[i : i + 8] for i in range(0, len(ws), 8)]
    cur, out = ds[0], []
    if mode == 0:
        nxt, node = 1, None
        for i in range(32):
            if idx >> i & 1:
                cur = gph.compress(ds[nxt], cur, h)
                nxt += 1
            else:
                node = cur if node is None else node
                cur = gph.compress(cur, z[i], h)
        return merkle_words(cur) + (merkle_words(node) if node is not None else b"")
    for i in range(32):
        s = ds[1 + i]
        cur = gph.compress(s, cur, h) if idx >> i & 1 else gph.compress(cur, s, h)
        out.append(merkle_words(cur))
    return b"".join(out)


class MerkleSparse:
    """a depth-32 tree by its chosen leaves, every other leaf 0^8"""

    def __init__(self, m, leaves):
        gph, hs, zs = merkle_hashes()
        k = MERKLE_MATRICES.index(m)
        self.c, self.h, self.z, self.leaves = gph.compress, hs[k], zs[k], dict(leaves)
        self.keys, self.cache = sorted(self.leaves), {}

    def set(self, j, leaf):
        self.leaves[j] = leaf
        self.keys, self.cache = sorted(self.leaves), {}

    def node(self, lv, i):
        if (lv, i) not in self.cache:
            lo = i << lv
            at = bisect.bisect_left(self.keys, lo)
            if at == len(self.keys) or self.keys[at] >= (i + 1) << lv:
                v = self.z[lv]
            elif lv == 0:
                v = self.leaves[i]
            else:
                v = self.c(self.node(lv - 1, 2 * i), self.node(lv - 1, 2 * i + 1), self.h)
            self.cache[(lv, i)] = v
        return self.cache[(lv, i)]

    def sib(self, j):
        return [self.node(i, (j >> i) ^ 1) for i in range(32)]


def merkle_in(mx, mode, idx, leaf, nodes):
    return (
        bytes([13, mx, mode])
        + bytes(25)
        + idx.to_bytes(4, "big")
        + merkle_words(leaf)
        + b"".join(map(merkle_words, nodes))
    )


def merkle_sample(seed):
    s = [0, 999] + [x for k in range(1, 10) for x in ((1 << k) - 1, 1 << k)]
    ctr = 0
    while len(s) < 32:
        i = int.from_bytes(keccak256(seed + ctr.to_bytes(4, "big"))[:4], "big") % 1000
        if i not in s:
            s.append(i)
        ctr += 1
    return sorted(s)


def check_pool_merkle(j, d):
    """merkle-op.json: (bad, counts recomputed per (class, mode), the file's counts)"""
    bad, done = [], {}
    gph, hs, zs = merkle_hashes()
    rows = j["rows"]
    have = {}
    for r in rows:
        k = (r["class"], bytes.fromhex(r["input"][2:])[2])
        have[k] = have.get(k, 0) + 1
    by = {(r["matrix"], r["name"]): r for r in rows}
    dig = lambda b: be64s(b)  # noqa: E731
    idx_of = lambda b: int.from_bytes(b[28:32], "big")  # noqa: E731

    def recompute(r):
        """one row: the op's answer from its input alone; returns the input and the answer"""
        inp, out = bytes.fromhex(r["input"][2:]), bytes.fromhex(r["output"][2:])
        want = merkle_op(inp)
        want = bytes(32) if want is None else want
        if (r["status"], r["len"], out) != (0, len(want), want):
            bad.append(f"merkle-op.json: {r['matrix']} {r['name']}: not op 13's answer")
        k = (r["class"], inp[2])
        done[k] = done.get(k, 0) + 1
        return inp, out

    for mx, m in enumerate(MERKLE_MATRICES):
        h, z = hs[mx], zs[mx]
        of = [r for r in rows if r["matrix"] == m]
        # each APPEND sequence: consecutive indices, every node read the frontier its own answers left (the lazy
        # rule, PQP-0007); the first row of a carried sequence supplies its start
        for cls in ("append-seq", "append-carry", "append-terminal"):
            seq, front, prev, leaves = [r for r in of if r["class"] == cls], {}, None, []
            for n, r in enumerate(seq):
                inp, out = recompute(r)
                idx, nodes = idx_of(inp), dig(inp[96:])
                leaves.append(dig(inp[32:96]))
                bits = [i for i in range(32) if idx >> i & 1]
                if prev is not None and idx != prev + 1:
                    bad.append(f"merkle-op.json: {m} {r['name']}: not the next index")
                if cls == "append-seq" and idx != n:
                    bad.append(f"merkle-op.json: {m} {r['name']}: index {idx}, not {n}")
                for k, i in enumerate(bits):
                    got = nodes[8 * k : 8 * k + 8]
                    if i in front:
                        cmp(bad, f"merkle-op.json: {m} {r['name']} node {i}", got, front[i])
                    elif cls == "append-seq" or n > 0:
                        bad.append(f"merkle-op.json: {m} {r['name']}: node {i} was never written")
                    elif cls == "append-terminal":
                        cmp(bad, f"merkle-op.json: {m} {r['name']} node {i} (sparse tree)", got, z[i])
                    front[i] = got
                t = next((i for i in range(32) if not idx >> i & 1), None)
                if t is not None:
                    front[t] = dig(out[64:128])
                prev = idx
            if cls == "append-seq":
                final = dig(out[:64])
                cmp(bad, f"merkle-op.json: {m} the 1,000-leaf root", final, gph.tree_root(leaves, h, z))
                tree = MerkleSparse(m, enumerate(leaves))
            if cls == "append-terminal":
                tl, troot = leaves, dig(out[:64])
        # the PATH sample of the 1,000-leaf tree (PQP-0054): the ruled indices, the tree's siblings, its root
        ps = [r for r in of if r["class"] == "path-sample"]
        got = []
        for r in ps:
            inp, out = recompute(r)
            i = idx_of(inp)
            got.append(i)
            cmp(bad, f"merkle-op.json: {m} {r['name']} siblings", dig(inp[96:]), sum(tree.sib(i), []))
            cmp(bad, f"merkle-op.json: {m} {r['name']} leaf", dig(inp[32:96]), tree.leaves[i])
            cmp(bad, f"merkle-op.json: {m} {r['name']} root", dig(out[-64:]), final)
        cmp(bad, f"merkle-op.json: {m} the PATH sample", got, merkle_sample(bytes.fromhex(j["sample"]["seed"][2:])))
        # PATH at 2^32 - 1 on the sparse tree of the last three indices
        (pt,) = [r for r in of if r["class"] == "path-terminal"]
        inp, out = recompute(pt)
        sp = MerkleSparse(m, zip(range((1 << 32) - 3, 1 << 32), tl))
        cmp(
            bad,
            f"merkle-op.json: {m} path-terminal",
            (idx_of(inp), dig(inp[96:])),
            ((1 << 32) - 1, sum(sp.sib((1 << 32) - 1), [])),
        )
        cmp(bad, f"merkle-op.json: {m} path-terminal root", dig(out[-64:]), troot)
        # the other rows: the answer from the input alone; the bound rows' lanes (PQP-0054)
        top = [h["Q"] - 1] * 8
        for r in of:
            if r["class"] in ("append-31", "bound", "control", "refusal"):
                inp, _ = recompute(r)
        bnd = {r["name"]: bytes.fromhex(r["input"][2:]) for r in of if r["class"] == "bound"}
        cmp(bad, f"merkle-op.json: {m} bound-append", bnd.get("bound-append"), merkle_in(mx, 0, 1, top, [top]))
        cmp(
            bad,
            f"merkle-op.json: {m} bound-path",
            bnd.get("bound-path"),
            merkle_in(mx, 1, 1, top, [top] + [[0] * 8] * 31),
        )
        # the scenarios (PQP-0007, PQP-0037): each call re-derived from the kind over the tree of its chosen leaves
        for s in (x for x in j["scenarios"] if x["matrix"] == m):
            name, nxt = s["name"], s["next"]
            t = MerkleSparse(m, zip(s["leafIndex"], (dig(bytes.fromhex(x[2:])) for x in s["leafValue"])))
            calls, k = [by[(m, c)] for c in s["calls"]], 0
            leaf = lambda j_: t.leaves.get(j_, [0] * 8)  # noqa: E731

            def step(inp):
                nonlocal k
                if k >= len(calls) or bytes.fromhex(calls[k]["input"][2:]) != inp:
                    bad.append(f"merkle-op.json: {m} {name}: call {k} is not the one its kind derives")
                    return bytes(2048)
                _, out = recompute(calls[k])
                k += 1
                return out

            if s["kind"] in ("stored-deposits", "stored-exclusion"):
                if "repairH" in s or "append" in s:
                    bad.append(f"merkle-op.json: {m} {name}: a stored-node scenario with a frontier repair or APPEND")
                js = s.get("deposits") or s["exclude"]
                lv = [dig(bytes.fromhex(x[2:])) for x in s["depositLeaves"]] if "deposits" in s else [[0] * 8] * len(js)
                for j_, lf in zip(js, lv):
                    step(merkle_in(mx, 1, j_, lf, t.sib(j_)))
                    t.set(j_, lf)
            elif s["kind"] == "frontier-exclusion":
                for e, j_ in enumerate(s["exclude"]):
                    sib = t.sib(j_)
                    o1 = step(merkle_in(mx, 1, j_, leaf(j_), sib))
                    cmp(bad, f"merkle-op.json: {m} {name}: the old root", dig(o1[-64:]), t.node(32, 0))
                    o2 = step(merkle_in(mx, 1, j_, [0] * 8, sib))
                    t.set(j_, [0] * 8)
                    hh = (nxt ^ j_).bit_length() - 1
                    node = [0] * 8 if hh == 0 else dig(o2[64 * (hh - 1) : 64 * hh]) if hh < 32 else None
                    cmp(
                        bad,
                        f"merkle-op.json: {m} {name}: repair {e}",
                        (s["repairH"][e], s["repairNode"][e]),
                        (hh, "none" if node is None else "0x" + merkle_words(node).hex()),
                    )
                    if node is not None:
                        cmp(bad, f"merkle-op.json: {m} {name}: the repaired entry", node, t.node(hh, j_ >> hh))
                if nxt < 1 << 32:
                    lf = dig(bytes.fromhex(s["append"][2:]))
                    o = step(merkle_in(mx, 0, nxt, lf, [t.node(i, (nxt >> i) - 1) for i in range(32) if nxt >> i & 1]))
                    t.set(nxt, lf)
                    cmp(bad, f"merkle-op.json: {m} {name}: the APPEND's root", dig(o[:64]), t.node(32, 0))
                elif s["append"] != "none":
                    bad.append(f"merkle-op.json: {m} {name}: an APPEND at capacity")
            else:
                bad.append(f"merkle-op.json: {m} {name}: unknown kind {s['kind']}")
            if k != len(calls):
                bad.append(f"merkle-op.json: {m} {name}: {len(calls)} calls, {k} derived")
            cmp(bad, f"merkle-op.json: {m} {name}: the root", s["root"], "0x" + merkle_words(t.node(32, 0)).hex())
    for k in sorted(set(have) | set(done)):
        if done.get(k, 0) != have.get(k, 0):
            bad.append(f"merkle-op.json: recomputed {done.get(k, 0)} of {have.get(k, 0)} {k[0]} rows of mode {k[1]}")
    return bad, done


def gs_has_pool(name):
    gs, _ = pool_mods()
    return gs.has_pool(name)


def main(argv):
    log = print
    if len(argv) >= 2 and argv[0] == "--c-keys":
        bad = check_c_keys(argv[1], log)
    elif argv[:2] == ["--check", "--pool"] and len(argv) >= 3:
        if argv[2] != SET:  # the module's constants are the set's (PQZ_SET): run again under it
            env = dict(os.environ, PQZ_SET=argv[2])
            os.execve(sys.executable, [sys.executable, "-I", os.path.abspath(__file__)] + argv, env)
        d = argv[argv.index("--dir") + 1] if "--dir" in argv else os.path.join(_HERE, "..", "pqz-pool", SET)
        log(f"     pool rows of {SET} in {os.path.basename(os.path.abspath(d))}")
        bad = check_pool(SET, d, log)
    elif argv and argv[0] == "--check":
        bad = selftest(log)
        files = argv[1:] or sorted(glob.glob(os.path.join(VEC_DIR, "*.json")))
        if not argv[1:]:
            bad += [
                f"{n}: missing in {SET}'s directory (required)"
                for n in REQUIRED
                if not os.path.exists(os.path.join(VEC_DIR, n))
            ]
        log(f"     parameter set {SET} (q = {Q}, n = {N}, K_MAX = {K_MAX:,}{', PQZH' if HAS_PQZH else ', no PQZH'})")
        log(f"     vector files: {len(files)}")
        bad += check_files(files, log)
    else:
        print(__doc__)
        return 2
    for b in bad:
        print("FAIL", b)
    print("pqz_kat:", "FAIL" if bad else "ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
