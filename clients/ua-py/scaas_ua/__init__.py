"""SCaaS Universal Account identity layer (accounts.md §1.3–§1.6) for client systems: the kind table, ids, keyHash,
purpose tags, ua_msg, the portable PoP / KEM record / PQZ key record (typed EIP-712 records, typed-signing TS-D1 … TS-D4), the registry's UAAuth digest, member digests, canonical ids and key-data validation.
The same rules live in Solidity (UAKinds.sol), JS (clientkeys ua.js), Rust (scaas-ua), Go and C#;
smartcontracts/vectors/ua pins all six. secp256k1, P-256, ed25519 and bn254 G1 are integer arithmetic here; bn254 G2
and BLS12-381 use py_ecc. Public inputs only: nothing here is constant-time. UNAUDITED."""

import re
from collections import namedtuple

from Crypto.Hash import keccak as _keccak
from py_ecc import optimized_bls12_381 as _bls
from py_ecc import optimized_bn128 as _bn


class UAError(Exception):
    """An error whose ``code`` every implementation and the vector files share."""

    def __init__(self, code, reason=None):
        super().__init__(f"{code}: {reason}" if reason else code)
        self.code = code
        self.reason = reason


def keccak256(*parts):
    h = _keccak.new(digest_bits=256)
    for p in parts:
        h.update(bytes(p))
    return h.digest()


def _need(ok, reason):
    if not ok:
        raise UAError("UAKeyData", reason)


def _bytes(v):
    """Key data and raw ids are bytes-like only; ints, strs, lists and floats are refused, not coerced."""
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    raise UAError("UAKeyData", "type")


# (number, name, native, lengths (empty = variable), keyHash group)
KINDS = (
    (0x0001, "evm-eoa", True, (20,), None),
    (0x0002, "evm-contract", True, (20,), None),
    (0x0003, "hedera-native", True, (20,), None),
    (0x0010, "solana-ed25519", True, (32,), None),
    (0x0011, "stellar-account", True, (32,), None),
    (0x0012, "soroban-contract", True, (32,), None),
    (0x0013, "aptos-account", True, (32,), None),
    (0x0014, "sui-address", True, (32,), None),
    (0x0015, "cosmos-account", True, (20, 32), None),
    (0x0016, "ton-wallet", True, (32,), None),
    (0x0017, "near-account", True, (32,), None),
    (0x0018, "algorand-address", True, (32,), None),
    (0x0019, "icp-principal", True, tuple(range(1, 30)), None),  # NET-ICP-0005: a principal of 1 to 29 bytes
    (0x0100, "webauthn-p256", False, (96,), "p256"),
    (0x0101, "p256", False, (64,), "p256"),
    (0x0102, "ed25519", False, (32,), "ed25519"),
    (0x0103, "bip340", False, (32,), "secp256k1"),
    (0x0104, "schnorr-bn254", False, (64,), "bn254-g1"),
    (0x0105, "schnorr-bls12381", False, (128,), "bls12381-g1"),
    (0x0106, "bls12381-minsig", False, (256,), "bls12381-g2"),
    (0x0107, "bls-bn254-minsig", False, (128,), "bn254-g2"),
    (0x0110, "musig2-secp256k1", False, (), "secp256k1"),
    (0x0111, "frost-secp256k1", False, (), "secp256k1"),
    (0x0112, "musig2-bn254", False, (), "bn254-g1"),
    (0x0113, "frost-bn254", False, (), "bn254-g1"),
    (0x0120, "msig", False, (), None),
    (0x0130, "mldsa44", False, (1312,), "mldsa44"),
    (0x0131, "mldsa65", False, (1952,), "mldsa65"),
    (0x0132, "fndsa512", False, (897,), "fndsa512"),
    (0x0133, "slhdsa128s", False, (32,), "slhdsa128s"),
    (0x0141, "zether-bls12381", False, (128,), "bls12381-g1"),
    (0x0108, "secp256k1", False, (64,), "secp256k1"),  # 2026-10-17, appended as in kinds.json
    (0x0134, "mldsa87", False, (2592,), "mldsa87"),  # CTR-UA-0039, 2026-11-04, appended as in kinds.json
    (0x0135, "fndsa1024", False, (1793,), "fndsa1024"),  # CTR-UA-0040, 2026-11-04, appended as in kinds.json
    (
        0x0121,
        "bls12381-multi",
        False,
        (),
        None,
    ),  # spec 2026-11-19-bls12381-multi, appended as in kinds.json; no keyHash
)
# Schemes are not kinds (UA-6 U14): 0x0142 is the PQZ key attribute of a PQ holder; it keeps its tag and keyHash group.
PQZ_KEY_LENGTHS = (16384, 18432, 20480, 22528)  # the PQZ parameter sets' public key lengths (PqzSet.PK)
SCHEMES = ((0x0142, "pqz-mlwe", PQZ_KEY_LENGTHS, "pqz-mlwe"),)
_BY = {k[0]: k for k in KINDS}
_SCHEME = {s[0]: s for s in SCHEMES}
GROUPS = (
    "p256",
    "ed25519",
    "secp256k1",
    "bn254-g1",
    "bls12381-g1",
    "bls12381-g2",
    "bn254-g2",
    "mldsa44",
    "mldsa65",
    "fndsa512",
    "slhdsa128s",
    "mldsa87",
    "fndsa1024",
    "pqz-mlwe",
)
PURPOSES = (
    "pop",
    "metatx",
    "metatx-cancel",
    "member",
    "zether-auth",
    "zether-owner",
    "keyop",
    "payee-fee",
    "vp",
    "vc-anchor",
    "trade",
    "kem",
    "pqz-key",
    "membership",
    "msig-update",
    "pqz-verdict",
    "auditor-consent",
    "zether-pool",
)


# The governance bits 0-34 (spec 2026-11-02-governance 1.2): (name, type) by bit. The disclosure sentences are read by the app
# from smartcontracts/vectors/governance/governance_bits.json; bits 35-127 are free, 128-255 the application's bitLabel(bit).
GOVERNANCE_BITS = (
    ("PAYABLE", "capability"),
    ("MINTABLE", "power"),
    ("BURNABLE", "capability"),
    ("RATE_ADJUSTABLE", "power"),
    ("WRAP_DISABLEABLE", "power"),
    ("FREEZE", "power"),
    ("FORCE", "power"),
    ("PAUSE", "power"),
    ("ALLOWLIST", "power"),
    ("DENYLIST", "power"),
    ("RECORD", "power"),
    ("LISTING", "power"),
    ("FEE_ROUTING", "power"),
    ("", "unused"),
    ("", "unused"),
    ("ARBITRATE", "reserved"),
    ("CORRECT", "reserved"),
    ("RESCUABLE", "capability"),
    ("PUBLISH", "power"),
    ("DEPRECATE", "power"),
    ("ENABLE_KIND", "power"),
    ("MODERATE", "power"),
    ("OPERATOR_TRANSFER", "power"),
    ("TAX", "power"),
    ("PQZ_PROOF", "power"),
    # group 3l (wrap limits spec 2026-11-10 §2): the hybrids' wrap controls
    ("WRAP_LIMIT", "capability"),
    ("WRAP_LIST", "power"),
    ("REDEEMER", "power"),
    # round 3s (CTR-GOV-0024): 8, 9 the token's lists (powers), 28 the compliance registry check
    ("KYC", "capability"),
    # CTR-DEX-0032 (owner 2026-11-12): the DEX's closed markets
    ("CLOSED_MARKETS", "capability"),
    # round 3zb + 3zc (CTR-GOV-0029, CTR-GOV-0030): the Normal kinds' burner role, the wrapped kinds' adjustable caps
    ("BURNER", "power"),
    ("SUPPLY_CAP_ADJUSTABLE", "capability"),
    # the setAuditor round (CTR-GOV-0031): the confidential kinds' auditor replacement
    ("AUDITOR", "power"),
    # CTR-GOV-0035, CTR-GOV-0036 (owner 2026-12-22): a hidden relayer fee's minimums, the per-seller tax account
    ("RELAY_FEE_MIN", "power"),
    ("TAX_ACCOUNT", "power"),
)


def kind_info(kind):
    try:
        return _BY[kind]
    except KeyError:
        raise UAError("UAKindUnknown", f"0x{kind:04x}") from None


def _derived(kind):
    if kind in _SCHEME:
        raise UAError("UAKindNotDerived", _SCHEME[kind][1])
    k = kind_info(kind)
    if k[2]:
        raise UAError("UAKindNotDerived", k[1])
    return k


def _tagged(kind):
    """(name, group) of a scheme or a derived kind: tag / keyHash / message accept both; ids and key data kinds only."""
    if kind in _SCHEME:
        return _SCHEME[kind][1], _SCHEME[kind][3]
    k = _derived(kind)
    return k[1], k[4]


def _single_signing(kind):
    return 0x0100 <= kind <= 0x0108 or 0x0110 <= kind <= 0x0113 or 0x0130 <= kind <= 0x0135


def is_native(kind):
    return kind in _BY and _BY[kind][2]


def is_zether(kind):
    return kind == 0x0141


def is_signing(kind):
    return kind in (0x0120, 0x0121, 0x0141) or _single_signing(kind)


def has_surplus_form(kind):
    """The kinds whose signatures have a surplus form (spec 2026-11-19-bls12381-multi §5.3): bls12381-multi only."""
    return kind == 0x0121


def is_pqz_holder(kind):
    """Kinds that may hold a PQZ key attribute: mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024 (CTR-UA-0039 / -0040; an msig per
    msig_pqz_eligible)."""
    return 0x0130 <= kind <= 0x0132 or kind in (0x0134, 0x0135)


def is_member(kind, hedera_native=False):
    """An msig too, one level down: a record that holds one is refused as a member by the registry."""
    return _single_signing(kind) or kind in (0x0001, 0x0002, 0x0120, 0x0121) or (hedera_native and kind == 0x0003)


class TargetError(UAError):
    """Why a registration of ``kind`` does not belong on a registry (``registration_target_ok``): ``code`` ``UAVerifyOnly`` (register
    at ``kind_home``) or ``UAKindNotOnLine`` (``kind_home`` zero: no generation of the line enables the kind)."""

    def __init__(self, code, kind, kind_home):
        super().__init__(code, f"kind 0x{kind:04x} kindHome 0x{kind_home.hex()}")
        self.kind = kind
        self.kind_home = kind_home


def registration_target_ok(kind, registry, kind_home):
    """CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12 "Clients"): a registration of ``kind`` is sent to
    ``registry`` only where ``kind_home`` (the registry's ``kindHome(kind)``, read by the caller: no RPC here) equals it. Both 20
    bytes. Returns None; raises ``TargetError``."""
    registry, kind_home = _sized(registry, 20, "registry"), _sized(kind_home, 20, "kindHome")
    if kind_home == bytes(20):
        raise TargetError("UAKindNotOnLine", kind, kind_home)
    if kind_home != registry:
        raise TargetError("UAVerifyOnly", kind, kind_home)


def kind_tag_string(kind):
    return f"scaas.ua.{_tagged(kind)[0]}.v1"


def tag(kind):
    return keccak256(kind_tag_string(kind).encode())


def group_tag_string(group):
    if group not in GROUPS:
        raise ValueError(f"unknown keyHash group {group}")
    return f"scaas.ua.group.{group}.v1"


def group_tag(group):
    return keccak256(group_tag_string(group).encode())


MSG_TAG = keccak256(b"scaas.ua.msg.v1")


def purpose_tag(purpose, version=1):
    """Every purpose is v1; ``pop`` is also v2 (UA-8: the portable PoP)."""
    if purpose not in PURPOSES or not (version == 1 or (purpose, version) == ("pop", 2)):
        raise UAError("UAPurposeUnknown", purpose)
    return keccak256(f"scaas.ua.purpose.{purpose}.v{version}".encode())


POP_TAG = purpose_tag("pop")  # v1, a registry constant (kinds.json); the portable PoP is POP_V2_TAG
POP_V2_TAG = purpose_tag("pop", 2)
KEM_SCHEME_MLKEM1024_X25519 = 1  # kemPk[0] (CTR-UA-0032); 2 = ML-KEM-1024 + HQC + X25519 is reserved (UAKemScheme)
KEM_PK_LENGTH = 1601  # 0x01 ‖ ML-KEM-1024 ek ‖ X25519 pk (X-Wing order)
DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)"
)
UAAUTH_TYPEHASH = keccak256(b"UAAuth(bytes32 ua,bytes32 purpose,bytes32 digest)")
NAME_HASH = keccak256(b"SCaaS UARegistry")


def _sized(b, n, what):
    b = bytes(b)
    if len(b) != n:
        raise ValueError(f"{what} must be {n} bytes")
    return b


def ua_of(kind, key_data):
    """``keccak256(TAG(kind) ‖ keyData)``; no validation (see derive_ua)."""
    _derived(kind)  # a scheme (0x0142) or a native kind has no derived id
    return keccak256(tag(kind), _bytes(key_data))


def in_native_space(ua_id):
    return _sized(ua_id, 32, "id")[:12] == bytes(12)


def derive_ua(kind, key_data, hedera_native=False):
    """Validate, derive, refuse an id whose top 96 bits are zero (CTR-UA-0003)."""
    validate_key_data(kind, key_data, hedera_native)
    ua = ua_of(kind, key_data)
    if in_native_space(ua):
        raise UAError("UAIdInNativeSpace", ua.hex())
    return ua


def native_id(kind, raw):
    k = kind_info(kind)
    if not k[2]:
        raise UAError("UAKindNotNative", k[1])
    raw = _bytes(raw)
    _need(len(raw) in k[3], "length")
    # icp-principal (NET-ICP-0005): u8 n ‖ 0x00 × (31 − n) ‖ principal; the anonymous principal refused
    if kind == 0x0019:
        _need(raw != b"\x04", "anonymous principal")
        return bytes([len(raw)]) + bytes(31 - len(raw)) + raw
    return bytes(32 - len(raw)) + raw


def key_hash_of(kind, key_data):
    """``keccak256(GROUP(g) ‖ canonical pubkey)``, None for structures. Call on validated key data."""
    group = _tagged(kind)[1]
    if group is None:
        return None
    d = _bytes(key_data)
    lo, hi = {
        0x0100: (0, 32),
        0x0101: (0, 32),
        0x0108: (0, 32),
        0x0110: (1, 33),
        0x0111: (1, 33),
        0x0112: (0, 64),
        0x0113: (0, 64),
    }.get(kind, (0, len(d)))
    _need(len(d) >= hi, "length")
    return keccak256(group_tag(group), d[lo:hi])


def ua_message(kind, purpose, digest):
    return keccak256(MSG_TAG, tag(kind), _sized(purpose, 32, "purposeTag"), _sized(digest, 32, "digest"))


def chain_key_hash(chain_id):
    return keccak256(f"evm:{int(chain_id)}".encode())


def _word(n):
    return int(n).to_bytes(32, "big")


# The portable EIP-712 domain (TS-D1): name and version only, no chainId / verifyingContract / salt (CTR-UA-0007).
PORTABLE_DOMAIN_TYPE = "EIP712Domain(string name,string version)"
PORTABLE_DOMAIN_NAME = "SCaaS UA Portable"
PORTABLE_DOMAIN_VERSION = "1"
PORTABLE_DOMAIN_SEPARATOR = keccak256(
    keccak256(PORTABLE_DOMAIN_TYPE.encode()),
    keccak256(PORTABLE_DOMAIN_NAME.encode()),
    keccak256(PORTABLE_DOMAIN_VERSION.encode()),
)
_KEM_TYPE = "UAKemRecord(bytes32 ua,uint64 version,uint8 scheme,bytes32 kemPkHash)"
_RECORD_TYPE = "UAPortableRecord(bytes32 ua,uint16 kind,bytes32 pqzKeyHash,UAKemRecord kem)"
_PQZ_KEY_TYPE = "UAPqzKey(bytes32 ua,bytes32 pqzKeyHash)"
_PQZ_KEY_VERSION_TYPE = "UAPqzKeyVersion(bytes32 ua,uint64 version,bytes32 pqzKeyHash)"
# encodeType of each portable struct: primary, then the referenced types sorted by name
PORTABLE_TYPES = {
    "UAKemRecord": _KEM_TYPE,
    "UAPortableRecord": _RECORD_TYPE + _KEM_TYPE,
    "UARegistration": "UARegistration(UAPortableRecord record,bytes32 pqzPopHash)" + _KEM_TYPE + _RECORD_TYPE,
    "UAPqzKey": _PQZ_KEY_TYPE,
    "UAPqzKeyRecord": "UAPqzKeyRecord(UAPqzKey key,bytes32 pqzPopHash)" + _PQZ_KEY_TYPE,
    "UAPqzKeyVersion": _PQZ_KEY_VERSION_TYPE,
    "UAPqzKeyVersionRecord": "UAPqzKeyVersionRecord(UAPqzKeyVersion key,bytes32 pqzPopHash)" + _PQZ_KEY_VERSION_TYPE,
    "UAMembership": "UAMembership(bytes32 ua,bytes32 member)",
    # CTR-UA-0044 (TODO 3ze): an msig's structure update on one registry
    "UAMsigUpdate": "UAMsigUpdate(bytes32 ua,bytes32 chainUid,address registry,uint64 version,uint16 threshold,UAMsigMember[] members,"
    "uint256 enabled,uint64 validUntilBlock)UAMsigMember(uint16 kind,bytes32 id,uint16 weight)",
    "UAMsigMember": "UAMsigMember(uint16 kind,bytes32 id,uint16 weight)",
}


def portable_typehash(name):
    return keccak256(PORTABLE_TYPES[name].encode())


def hash_struct(name, *words):
    """``keccak256(typehash(name) ‖ words)``: every portable field is a 32-byte word or a nested struct hash."""
    return keccak256(portable_typehash(name), *(_sized(w, 32, "word") for w in words))


def _typed(struct_hash):
    """``keccak256(0x1901 ‖ DS_P ‖ structHash)``: what ``eth_signTypedData_v4`` returns for a portable record."""
    return keccak256(b"\x19\x01", PORTABLE_DOMAIN_SEPARATOR, struct_hash)


_P25519 = 2**255 - 19
#: the canonical X25519 values of small order: 0, 1, the two of order 8, p - 1
_X25519_SMALL_ORDER = frozenset(
    (
        0,
        1,
        325606250916557431795983626356110631294008115727848805560023387167927233504,
        39382357235489614581723060781553021112529911719440698176882885853963445705823,
        _P25519 - 1,
    )
)


def kem_admission(kem_pk):
    """The public admission check of a scheme-1 ``kemPk`` (CTR-UA-0079), as the contracts, clientkeys and ua-rs: scheme byte 1,
    1,601 B, every 12-bit coefficient of ``ek`` below 3,329 (FIPS 203 §7.2), ``pk_X`` canonical (bit 255 clear, below p) and
    of none of the five small orders. None when admitted, else the reason. A rule on bytes only."""
    pk = _bytes(kem_pk)
    if pk[:1] != b"\x01":
        return "wrong scheme byte"
    if len(pk) != KEM_PK_LENGTH:
        return "wrong length"
    for i in range(1, 1537, 3):
        w = int.from_bytes(pk[i : i + 3], "little")
        if w & 0xFFF >= 3329 or w >> 12 >= 3329:
            return "modulus check"
    x = int.from_bytes(pk[1569:], "little")
    if x >> 255:
        return "pkX bit 255"
    if x >= _P25519:
        return "pkX not below p"
    return "pkX small order" if x in _X25519_SMALL_ORDER else None


def kem_record_hash(ua, version, kem_pk):
    """``hashStruct(UAKemRecord{ua, version, scheme = kemPk[0], kemPkHash = keccak256(kemPk)})``: version 0 … 2^64 − 1
    (version 0 = the key given at ``register``, owner 2026-10-31), ``kem_pk`` = scheme byte ‖ key. No key (version 0, no
    key) is the zero record ``UAKemRecord{ua, 0, 0, 0}`` (TS-D2: a present record has scheme ≠ 0). A key that fails
    ``kem_admission`` is ``UAKemCheck``."""
    pk = _bytes(kem_pk) if kem_pk is not None else b""
    if version == 0 and not pk:
        return hash_struct("UAKemRecord", ua, bytes(32), bytes(32), bytes(32))
    if not 0 <= version < 2**64:
        raise UAError("UAKemVersion", str(version))
    if pk and pk[0] != KEM_SCHEME_MLKEM1024_X25519:
        raise UAError("UAKemScheme", str(pk[0]))
    if len(pk) != KEM_PK_LENGTH:
        raise UAError("UAKemKeyLength", str(len(pk)))
    why = kem_admission(pk)
    if why:
        raise UAError("UAKemCheck", why)
    return hash_struct("UAKemRecord", ua, _word(version), _word(pk[0]), keccak256(pk))


def kem_record_digest(ua, version, kem_pk):
    """The typed ``UAKemRecord`` digest ``setKemKey`` signs (versions ≥ 1: version 0 is the ``register`` key, UAKemVersion here)."""
    if version == 0:
        raise UAError("UAKemVersion", "0")
    return _typed(kem_record_hash(ua, version, kem_pk))


def portable_record_hash(ua, kind, pqz_key_hash, kem_record_hash_):
    """``hashStruct(UAPortableRecord{ua, kind, pqzKeyHash, kem})``; ``kem_record_hash_`` = kem_record_hash (the zero record's when none)."""
    return hash_struct("UAPortableRecord", ua, _word(kind), pqz_key_hash, kem_record_hash_)


def portable_record_digest(ua, kind, pqz_key_hash, kem_record_hash_):
    """The typed ``UAPortableRecord``: what R_REG proves over at ``register`` / the first ``storePqzPop``."""
    return _typed(portable_record_hash(ua, kind, pqz_key_hash, kem_record_hash_))


def registration_digest(ua, kind, pqz_key_hash, kem_record_hash_, pqz_pop_hash):
    """The typed ``UARegistration{record, pqzPopHash}``: what the signer's pop signs under ``ua_message(kind, POP_V2, ·)``
    (and a native msig member signs itself, TS-D4)."""
    return _typed(
        hash_struct("UARegistration", portable_record_hash(ua, kind, pqz_key_hash, kem_record_hash_), pqz_pop_hash)
    )


def kem_record_message(kind, ua, version, kem_pk):
    """What the UA signs for a KEM record: ``ua_message(kind, PURPOSE_KEM, kem_record_digest)``; a KEM holder only (UAKemHolder)."""
    if not is_kem_holder(kind):
        raise UAError("UAKemHolder", f"0x{kind:04x} may not hold a KEM key")
    return ua_message(kind, purpose_tag("kem"), kem_record_digest(ua, version, kem_pk))


def _holds(kind, key_data, inner=None):
    """A PQZ key holder: a single-key PQ kind, or an msig whose key data is PQ-eligible (malformed -> UAKeyData)."""
    if is_pqz_holder(kind):
        return True
    return kind == 0x0120 and len(_bytes(key_data)) > 0 and msig_pqz_eligible(key_data, inner)


def is_kem_holder(kind):
    """A KEM key holder (CTR-UA-0032, T66a): the single PQ kinds only; an msig holds no KEM key (UAKemHolder, as the registry)."""
    return is_pqz_holder(kind)


def _pqz_key_hash_of(pqz_key):
    if len(_bytes(pqz_key)) not in PQZ_KEY_LENGTHS:
        raise UAError("UAKeyData", "PQZ key length")
    return key_hash_of(0x0142, pqz_key)


def _proof_hash_of(pqz_pop, pqz_pop_hash):
    """Proof hash from the proof bytes and / or the hash (absent = 0; an empty or all-zero hash is absent); both given and
    different is UAPqzPopHash, and so is keccak256("") (an empty proof is no proof)."""
    proof = keccak256(_bytes(pqz_pop)) if pqz_pop is not None and len(pqz_pop) > 0 else None
    given = bytes(pqz_pop_hash) if pqz_pop_hash is not None and len(pqz_pop_hash) > 0 else None
    if given is not None and len(given) != 32:
        raise UAError("UAPqzPopHash", "hash must be 32 bytes")
    if given is not None and not any(given):
        given = None
    if proof is not None and given is not None and proof != given:
        raise UAError("UAPqzPopHash", "proof and hash differ")
    h = proof or given or bytes(32)
    if h == keccak256(b""):
        raise UAError("UAPqzPopHash", "empty proof")
    return h


HolderPop = namedtuple(
    "HolderPop",
    "pqz_key_hash pqz_pop_hash kem_record_hash portable_record_digest registration_digest message member_digest",
)
HolderPop.__doc__ = """``kem_record_hash`` is hashStruct(UAKemRecord) (the zero record's when none), ``portable_record_digest`` the typed
UAPortableRecord, ``registration_digest`` the typed UARegistration. ``member_digest`` (msig only, else None) is
``member_digest(ua, message)``: what each derived member signs under ``member``; a native member signs
``registration_digest`` itself (eth_signTypedData_v4, TS-D4)."""


def holder_pop_message(kind, ua, key_data=b"", pqz_key=None, pqz_pop=None, pqz_pop_hash=None, kem_pk=None, inner=None):
    """The portable PoP of a registration (UA-8 P1, P2): a HolderPop. ``pqz_key`` with its proof ``pqz_pop`` (or only its hash
    ``pqz_pop_hash``) and the initial KEM key ``kem_pk`` (its record is always version 0, owner 2026-10-31); None / b'' = absent. Only holders
    carry them (UAPqzHolder: an msig needs ``key_data`` to show it is PQ-eligible; UAKemHolder: a single PQ kind only, never an msig); a PQZ key always comes with
    its proof hash and only with it (UAPqzPopHash). ``inner``: see msig_pqz_eligible."""
    if pqz_key is not None and len(pqz_key) == 0:
        pqz_key = None
    kem = kem_pk if kem_pk is not None and len(kem_pk) else None
    if pqz_key is not None and not _holds(kind, key_data, inner):
        raise UAError("UAPqzHolder", f"0x{kind:04x} may not hold a PQZ key")
    if kem is not None and not is_kem_holder(kind):
        raise UAError("UAKemHolder", f"0x{kind:04x} may not hold a KEM key")
    pop_hash = _proof_hash_of(pqz_pop, pqz_pop_hash)
    if (pqz_key is not None) != any(pop_hash):
        raise UAError("UAPqzPopHash", "a PQZ key comes with its proof hash and only with it")
    kh = _pqz_key_hash_of(pqz_key) if pqz_key is not None else bytes(32)
    kr = kem_record_hash(ua, 0, kem)
    reg = registration_digest(ua, kind, kh, kr, pop_hash)
    msg = ua_message(kind, POP_V2_TAG, reg)
    return HolderPop(
        kh,
        pop_hash,
        kr,
        portable_record_digest(ua, kind, kh, kr),
        reg,
        msg,
        member_digest(ua, msg) if kind == 0x0120 else None,
    )


def pqz_reg_message(kind, ua, pqz_key, kem_pk=None):
    """The message R_REG proves over: ``ua_message(0x0142, POP_V2, portable_record_digest(ua, kind, keyHash(pqz_key),
    kem_record_hash))``, ``kind`` the registering kind (TS-D3); ``kem_pk`` the register KEM key (version 0), None = none."""
    kr = kem_record_hash(ua, 0, kem_pk)
    return ua_message(0x0142, POP_V2_TAG, portable_record_digest(ua, kind, _pqz_key_hash_of(pqz_key), kr))


def pqz_key_digest(ua, pqz_key_hash):
    """The typed ``UAPqzKey{ua, pqzKeyHash}``: what a later PQZ key's R_REG proves over (no proof hash: no cycle)."""
    return _typed(hash_struct("UAPqzKey", ua, pqz_key_hash))


def pqz_key_record_digest(ua, pqz_key_hash, pqz_pop_hash):
    """The typed ``UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}``: what ``setPqzKey``'s signature signs under
    ``ua_message(kind, PURPOSE_PQZ_KEY, ·)`` (and a native msig member signs itself, TS-D4)."""
    return _typed(hash_struct("UAPqzKeyRecord", hash_struct("UAPqzKey", ua, pqz_key_hash), pqz_pop_hash))


def membership_digest(ua, member):
    """The typed ``UAMembership{ua, member}``: what ``member`` signs to accept its slot in the ``msig`` ``ua`` (CTR-UA-0037): a native
    member this digest itself, a derived member ``member_digest(ua, ua_message(MSIG, PURPOSE_MEMBERSHIP, ·))`` under ``member``."""
    return _typed(hash_struct("UAMembership", ua, member))


def msig_update_digest(ua, chain_uid, registry, version, threshold, members, enabled, valid_until_block):
    """CTR-UA-0044: the typed ``UAMsigUpdate{ua, chainUid, registry, version, threshold, members, enabled, validUntilBlock}``, ``members``
    ``(kind, id, weight)`` tuples hashed as an EIP-712 array of ``UAMsigMember``, ``enabled`` the uint256 bitmap (bit i = slot i): what a
    quorum of the stored structure signs for ``updateMsig`` on that one registry, under ``ua_message(MSIG, PURPOSE_MSIG_UPDATE, ·)``."""
    hs = b"".join(hash_struct("UAMsigMember", _word(k), i, _word(w)) for k, i, w in members)
    return _typed(
        hash_struct(
            "UAMsigUpdate",
            ua,
            chain_uid,
            _address_word(registry),
            _word(version),
            _word(threshold),
            keccak256(hs),
            _word(enabled),
            _word(valid_until_block),
        )
    )


PqzKeyRecord = namedtuple(
    "PqzKeyRecord", "pqz_key_hash pqz_pop_hash pqz_key_digest record_digest message pqz_reg_message member_digest"
)


def pqz_key_record_message(kind, ua, key_data, pqz_key, pqz_pop=None, pqz_pop_hash=None, already_set=False, inner=None):
    """The signed, portable, write-once PQZ key record of ``setPqzKey`` (ruling A1-I1): a PqzKeyRecord. ``message`` is what the
    UA signs, ``pqz_reg_message`` what the key's R_REG proves over; holder rules of holder_pop_message; the key and its
    proof hash are both required. ``already_set``: the registration has a key (UAPqzKeySet)."""
    if not _holds(kind, key_data, inner):
        raise UAError("UAPqzHolder", f"0x{kind:04x} may not hold a PQZ key")
    if already_set:
        raise UAError("UAPqzKeySet", "write-once")
    kh = _pqz_key_hash_of(pqz_key)
    pop_hash = _proof_hash_of(pqz_pop, pqz_pop_hash)
    if not any(pop_hash):
        raise UAError("UAPqzPopHash", "a PQZ key record needs its proof hash")
    kd = pqz_key_digest(ua, kh)
    rd = pqz_key_record_digest(ua, kh, pop_hash)
    tag = purpose_tag("pqz-key")
    msg = ua_message(kind, tag, rd)
    return PqzKeyRecord(
        kh, pop_hash, kd, rd, msg, ua_message(0x0142, tag, kd), member_digest(ua, msg) if kind == 0x0120 else None
    )


def pqz_key_version_digest(ua, version, pqz_key_hash):
    """Group 3g: the typed ``UAPqzKeyVersion{ua, version, pqzKeyHash}``, what version v >= 1's R_REG proves over."""
    return _typed(hash_struct("UAPqzKeyVersion", ua, _word(version), pqz_key_hash))


def pqz_key_version_record_digest(ua, version, pqz_key_hash, pqz_pop_hash):
    """Group 3g: the typed ``UAPqzKeyVersionRecord{UAPqzKeyVersion{ua, version, pqzKeyHash}, pqzPopHash}``, what the UA signs for
    version v >= 1 under ``ua_message(kind, PURPOSE_PQZ_KEY, ·)``."""
    return _typed(
        hash_struct(
            "UAPqzKeyVersionRecord", hash_struct("UAPqzKeyVersion", ua, _word(version), pqz_key_hash), pqz_pop_hash
        )
    )


PqzKeyVersionRecord = namedtuple(
    "PqzKeyVersionRecord",
    "pqz_key_hash pqz_pop_hash version_digest record_digest message pqz_reg_message member_digest",
)


def pqz_key_version_record_message(
    kind, ua, key_data, version, pqz_key, pqz_pop=None, pqz_pop_hash=None, stored=(), inner=None
):
    """Group 3g (KV-1): PQZ key version ``version`` >= 1 of ``setPqzKey(ua, version, ...)``: a PqzKeyVersionRecord. ``stored``: the UA's
    stored versions as ``(version, pqz_key_hash)`` (the chain's ``pqzKeyAt``), read first: version 0 (UAPqzKeySet: a new key gets a new
    version), a version other than latest + 1 or no version 0 (UAPqzKeyVersion), a key a stored version holds (UAKeyInUse)."""
    if not _holds(kind, key_data, inner):
        raise UAError("UAPqzHolder", f"0x{kind:04x} may not hold a PQZ key")
    if not 0 <= version < 1 << 64:
        raise UAError("UAPqzKeyVersion", str(version))
    if version == 0:
        raise UAError("UAPqzKeySet", "version 0 is write-once: a new key gets a new version")
    versions = [v for v, _ in stored]
    if 0 not in versions or version != max(versions) + 1:
        raise UAError("UAPqzKeyVersion", str(version))
    kh = _pqz_key_hash_of(pqz_key)
    if any(bytes(h) == kh for _, h in stored):
        raise UAError("UAKeyInUse", "a stored version holds this key")
    pop_hash = _proof_hash_of(pqz_pop, pqz_pop_hash)
    if not any(pop_hash):
        raise UAError("UAPqzPopHash", "a PQZ key record needs its proof hash")
    vd = pqz_key_version_digest(ua, version, kh)
    rd = pqz_key_version_record_digest(ua, version, kh, pop_hash)
    tag = purpose_tag("pqz-key")
    msg = ua_message(kind, tag, rd)
    return PqzKeyVersionRecord(
        kh, pop_hash, vd, rd, msg, ua_message(0x0142, tag, vd), member_digest(ua, msg) if kind == 0x0120 else None
    )


def is_portable_purpose(purpose_tag_bytes):
    """POP_V2, KEM, PQZ_KEY, MEMBERSHIP. Under these, and under the portable record purposes this predicate does not list
    (ua-rs ``portable_record_purposes``, clientkeys ``PORTABLE_RECORD_TAGS``: ``pqz-scoped-key`` and ``payment-kem``, ZAP-0054's
    payment KEM record and payment request) and under ``msig-update``, a code-less native msig member signs the record's
    typed digest itself (eth_signTypedData_v4, 65-byte r ‖ s ‖ v; a contract member answers ERC-1271 over it; TS-D4).
    ``False`` here alone does not mean UAAuth."""
    return bytes(purpose_tag_bytes) in (
        POP_V2_TAG,
        purpose_tag("kem"),
        purpose_tag("pqz-key"),
        purpose_tag("membership"),
    )


def _address_word(a):
    return bytes(12) + _sized(a, 20, "registry")


def ua_auth_domain_separator(generation, chain_id, registry, chain_uid):
    return keccak256(
        DOMAIN_TYPEHASH,
        NAME_HASH,
        keccak256(str(int(generation)).encode()),
        int(chain_id).to_bytes(32, "big"),
        _address_word(registry),
        _sized(chain_uid, 32, "chainUid"),
    )


def ua_auth_digest(generation, chain_id, registry, chain_uid, ua, purpose, digest):
    """EIP-712 digest of ``UAAuth(ua, purpose, digest)`` under the registry's domain: what native signers sign,
    except that under the portable purposes (``is_portable_purpose``, and the portable record purposes it does not list:
    ``pqz-scoped-key``, ``payment-kem``, and ``msig-update``) a code-less native msig member signs the record's typed
    digest instead (CTR-MTX-0014, TS-D4)."""
    s = keccak256(
        UAAUTH_TYPEHASH, _sized(ua, 32, "ua"), _sized(purpose, 32, "purposeTag"), _sized(digest, 32, "digest")
    )
    return keccak256(b"\x19\x01", ua_auth_domain_separator(generation, chain_id, registry, chain_uid), s)


def member_digest(structure_ua, ua_msg):
    return keccak256(_sized(structure_ua, 32, "structureUa"), _sized(ua_msg, 32, "uaMsg"))


_ID = re.compile(r"0x([0-9a-fA-F]{40}|[0-9a-fA-F]{64})")


def canonical_id(text):
    """Lower-case hex; a 32-byte id with the top 96 bits zero is written as its 20-byte native id (CTR-UA-0003)."""
    m = _ID.fullmatch(text) if isinstance(text, str) else None
    if not m:
        raise UAError("UAIdFormat", repr(text))
    h = m.group(1).lower()
    return "0x" + (h[24:] if len(h) == 64 and h.startswith("0" * 24) else h)


_ID32 = re.compile(r"0x([0-9a-fA-F]{64})")


def id_display(id, kind=0):
    """How a client shows a bytes32 id before the user signs (ua-mtx-merge spec §6, MD-9): the EIP-55 address of an id in the
    native space (top 96 bits zero, CTR-UA-0003), else the URN ``urn:scaas:ua:v1:<kind name>:<hex32>`` (NET-ALL-0021) under ``kind``,
    the id's registry kind (0 = none known: refused, never an address). ``id`` is ``0x`` + 64 hex digits."""
    m = _ID32.fullmatch(id) if isinstance(id, str) else None
    if not m:
        raise UAError("UAIdFormat", repr(id))
    h = m.group(1).lower()
    if h.startswith("0" * 24):
        a = h[24:]
        d = keccak256(a.encode()).hex()
        return "0x" + "".join(c.upper() if int(d[i], 16) >= 8 else c for i, c in enumerate(a))
    k = kind_info(kind)
    if k[2]:
        raise UAError("UAKindNotDerived", k[1])
    return "urn:scaas:ua:v1:%s:%s" % (k[1], h)


def msig_pqz_eligible(key_data, inner=None):
    """True when the classical members of an msig weigh less than its threshold (CTR-PQZ-0012): a member is PQ if its kind is in
    0x0130-0x0135, or it is an msig that is PQ-eligible itself. ``inner``: an msig member's key data by its 0x-hex id, the record's; none,
    or an inner that holds an msig (two levels only), is UAMemberUnknown: the key data alone does not show it."""
    d = _bytes(key_data)
    _need(len(d) >= 4 and len(d) == 4 + 36 * int.from_bytes(d[2:4], "big"), "length")

    def pq(o):
        k = int.from_bytes(d[o : o + 2], "big")
        if k != 0x0120:
            return 0x0130 <= k <= 0x0135
        kd = inner(_hx(d[o + 2 : o + 34])) if inner else None
        if kd is None:
            raise UAError("UAMemberUnknown", _hx(d[o + 2 : o + 34]))
        return msig_pqz_eligible(kd)

    classical = sum(int.from_bytes(d[o + 34 : o + 36], "big") for o in range(4, len(d), 36) if not pq(o))
    return classical < int.from_bytes(d[:2], "big")


def inner_digest(inner, md):
    """``md_I = member_digest(I, ua_message(MSIG, member, md_U))``: what the members of the inner msig sign for its slot in an outer whose
    member digest is ``md``, purpose ``member`` whatever the outer's."""
    return member_digest(inner, ua_message(0x0120, purpose_tag("member"), md))


def encode_msig(threshold, members):
    """``u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight)``; members as (kind, id, weight)."""
    out = threshold.to_bytes(2, "big") + len(members).to_bytes(2, "big")
    for kind, member_id, weight in members:
        out += kind.to_bytes(2, "big") + _sized(member_id, 32, "member id") + weight.to_bytes(2, "big")
    return out


# ----- key-data validation (accounts.md §1.6 "Validation at registration") -----

SECP_P = 2**256 - 2**32 - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
ED_P = 2**255 - 19
ED_D = (-121665 * pow(121666, -1, ED_P)) % ED_P
ED_SQRT_M1 = pow(2, (ED_P - 1) // 4, ED_P)
BN_P = _bn.field_modulus
BN_R = _bn.curve_order
BLS_P = _bls.field_modulus
BLS_R = _bls.curve_order


def _int(b):
    return int.from_bytes(b, "big")


def _secp_xy(d):
    x, y = _int(d[:32]), _int(d[32:])
    _need(x < SECP_P and y < SECP_P, "range")
    _need(y * y % SECP_P == (pow(x, 3, SECP_P) + 7) % SECP_P, "curve")


def _secp_x(x):
    _need(x < SECP_P, "range")
    rhs = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(rhs, (SECP_P + 1) // 4, SECP_P)
    _need(y * y % SECP_P == rhs, "curve")


def _secp_compressed(b):
    _need(b[0] in (2, 3), "prefix")
    _secp_x(_int(b[1:33]))


def _p256(xy):
    x, y = _int(xy[:32]), _int(xy[32:64])
    _need(x < P256_P and y < P256_P, "range")
    _need((y * y - (x * x * x - 3 * x + P256_B)) % P256_P == 0, "curve")


def _ed_add(p, q):
    """Affine twisted Edwards addition, a = −1 (complete for ed25519)."""
    (x1, y1), (x2, y2) = p, q
    t = ED_D * x1 * x2 * y1 * y2 % ED_P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, ED_P) % ED_P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, ED_P) % ED_P)


def _ed25519(b):
    v = int.from_bytes(b, "little")
    sign, y = v >> 255, v & ((1 << 255) - 1)
    _need(y < ED_P, "range")
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_P) % ED_P
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P:
        x = x * ED_SQRT_M1 % ED_P
    _need((x * x - x2) % ED_P == 0, "curve")
    _need(not (x == 0 and sign), "sign")
    if x & 1 != sign:
        x = ED_P - x
    p = (x, y)
    for _ in range(3):
        p = _ed_add(p, p)
    _need(p != (0, 1), "small-order")


def _bn_g1(b):
    x, y = _int(b[:32]), _int(b[32:64])
    _need(x < BN_P and y < BN_P, "range")
    _need(x or y, "identity")
    _need((y * y - x * x * x - 3) % BN_P == 0, "curve")


def _bn_g2(b):
    xi, xr, yi, yr = (_int(b[32 * i : 32 * i + 32]) for i in range(4))
    _need(max(xi, xr, yi, yr) < BN_P, "range")
    _need(xi or xr or yi or yr, "identity")
    pt = (_bn.FQ2([xr, xi]), _bn.FQ2([yr, yi]), _bn.FQ2.one())  # EIP-197: imaginary part first
    _need(_bn.is_on_curve(pt, _bn.b2), "curve")
    _need(_bn.is_inf(_bn.multiply(pt, BN_R)), "subgroup")


def _bls_fp(b):
    _need(b[:16] == bytes(16), "padding")
    v = _int(b[16:64])
    _need(v < BLS_P, "range")
    return v


def _bls_g1(b):
    x, y = _bls_fp(b[:64]), _bls_fp(b[64:128])
    _need(x or y, "identity")
    pt = (_bls.FQ(x), _bls.FQ(y), _bls.FQ.one())
    _need(_bls.is_on_curve(pt, _bls.b), "curve")
    _need(_bls.is_inf(_bls.multiply(pt, BLS_R)), "subgroup")


def _bls_g2(b):
    x0, x1, y0, y1 = (_bls_fp(b[64 * i : 64 * i + 64]) for i in range(4))
    _need(x0 or x1 or y0 or y1, "identity")
    pt = (_bls.FQ2([x0, x1]), _bls.FQ2([y0, y1]), _bls.FQ2.one())  # EIP-2537: c0 first
    _need(_bls.is_on_curve(pt, _bls.b2), "curve")
    _need(_bls.is_inf(_bls.multiply(pt, BLS_R)), "subgroup")


def _u16(d, o):
    _need(len(d) >= o + 2, "length")
    return (d[o] << 8) | d[o + 1]


def _musig2(d, check, size):
    n = _u16(d, size)
    _need(2 <= n <= 16, "n")
    _need(len(d) == size + 2 + n * size, "length")
    check(d[:size])
    for i in range(n):
        o = size + 2 + i * size
        check(d[o : o + size])
        if i:
            _need(d[o - size : o] < d[o : o + size], "order")


def _frost(d, check, size, order):
    t, n = _u16(d, size), _u16(d, size + 2)
    _need(2 <= t <= n <= 16, "threshold")
    per = (t + 1) * size + 32
    _need(len(d) == size + 4 + n * per, "length")
    check(d[:size])
    for i in range(n):
        o = size + 4 + i * per
        for j in range(t + 1):  # t commitments, then R_i
            check(d[o + j * size : o + (j + 1) * size])
        _need(_int(d[o + (t + 1) * size : o + per]) < order, "scalar")


def _msig(d, hedera_native):
    threshold, count = _u16(d, 0), _u16(d, 2)
    _need(1 <= count <= 16, "count")
    _need(len(d) == 4 + 36 * count, "length")
    total = 0
    for i in range(count):
        o = 4 + 36 * i
        kind, member_id, weight = _u16(d, o), d[o + 2 : o + 34], _u16(d, o + 34)
        _need(is_member(kind, hedera_native), "member-kind")
        _need(weight >= 1, "weight")
        _need(is_native(kind) == (member_id[:12] == bytes(12)), "member-id")
        if i:
            _need(d[o - 34 : o - 2] < member_id, "order")
        total += weight
    _need(1 <= threshold <= total, "threshold")


def _bls_g2_bytes(pt):
    x, y = _bls.normalize(pt)
    return b"".join(
        bytes(16) + int(c).to_bytes(48, "big") for c in (x.coeffs[0], x.coeffs[1], y.coeffs[0], y.coeffs[1])
    )


def _bls_multi(d):
    """bls12381-multi (spec 2026-11-19-bls12381-multi §2), in its order: length, n (2..64), weights (>= 1, summed unbounded), t
    (1 <= t <= the sum); every member key a valid G2 key (canonical, on the curve, in the subgroup, not the identity), strictly
    increasing; apk byte-equal to the sum of the keys and not the identity."""
    _need(len(d) >= 260, "length")
    n = _u16(d, 258)
    _need(2 <= n <= 64, "n")
    _need(len(d) == 260 + 258 * n, "length")
    weights = [_u16(d, 516 + 258 * i) for i in range(n)]
    _need(all(w >= 1 for w in weights), "weight")
    t = _u16(d, 256)
    _need(1 <= t <= sum(weights), "threshold")
    acc = None
    for i in range(n):
        o = 260 + 258 * i
        k = d[o : o + 256]
        _bls_g2(k)
        if i:
            _need(d[o - 258 : o - 2] < k, "order")
        x0, x1, y0, y1 = (_int(k[64 * j + 16 : 64 * j + 64]) for j in range(4))
        pt = (_bls.FQ2([x0, x1]), _bls.FQ2([y0, y1]), _bls.FQ2.one())
        acc = pt if acc is None else _bls.add(acc, pt)
    _need(not _bls.is_inf(acc), "identity")
    _need(d[:256] == _bls_g2_bytes(acc), "apk")


def bls_multi_compress(key_data):
    """``d -> s`` (spec §2): each 64-byte limb without its 16 zero bytes; the registry's stored form after the 32-byte ``ua``."""
    d = _bytes(key_data)
    _need(len(d) >= 260 and len(d) == 260 + 258 * _u16(d, 258), "length")
    out = bytearray()
    for i in range(_u16(d, 258) + 1):
        o = 0 if i == 0 else 260 + 258 * (i - 1)
        for j in range(4):
            limb = d[o + 64 * j : o + 64 * j + 64]
            _need(limb[:16] == bytes(16), "padding")
            out += limb[16:]
        out += d[o + 256 : o + 260] if i == 0 else d[o + 256 : o + 258]
    return bytes(out)


def bls_multi_expand(s):
    """``s -> d`` (spec §2): a 16-byte zero prefix per 48-byte limb."""
    s = _bytes(s)
    _need(len(s) >= 196 and len(s) == 196 + 194 * _u16(s, 194), "length")
    out = bytearray()
    for i in range(_u16(s, 194) + 1):
        o = 0 if i == 0 else 196 + 194 * (i - 1)
        for j in range(4):
            out += bytes(16) + s[o + 48 * j : o + 48 * j + 48]
        out += s[o + 192 : o + 196] if i == 0 else s[o + 192 : o + 194]
    return bytes(out)


def _fndsa(d, head, n):
    """head ‖ n × 14-bit h_i, each < q: 0x09, n = 512 (fndsa512); 0x0A, n = 1,024 (fndsa1024)."""
    _need(d[0] == head, "header")
    bits = int.from_bytes(d[1:], "big")
    for i in range(n):
        _need((bits >> ((len(d) - 1) * 8 - 14 * (i + 1))) & 0x3FFF < 12289, "coefficient")


def validate_key_data(kind, key_data, hedera_native=False):
    """Raises UAError('UAKeyData') unless key_data is the unique canonical encoding of a valid key or structure."""
    k = _derived(kind)
    d = _bytes(key_data)
    if k[3]:
        _need(len(d) in k[3], "length")
    if kind == 0x0100:
        _p256(d[:64])
    elif kind == 0x0101:
        _p256(d)
    elif kind == 0x0102:
        _ed25519(d)
    elif kind == 0x0103:
        _secp_x(_int(d))
    elif kind == 0x0104:
        _bn_g1(d)
    elif kind in (0x0105, 0x0141):
        _bls_g1(d)
    elif kind == 0x0106:
        _bls_g2(d)
    elif kind == 0x0107:
        _bn_g2(d)
    elif kind == 0x0108:
        _secp_xy(d)
    elif kind == 0x0110:
        _musig2(d, _secp_compressed, 33)
    elif kind == 0x0111:
        _frost(d, _secp_compressed, 33, SECP_N)
    elif kind == 0x0112:
        _musig2(d, _bn_g1, 64)
    elif kind == 0x0113:
        _frost(d, _bn_g1, 64, BN_R)
    elif kind == 0x0120:
        _msig(d, hedera_native)
    elif kind == 0x0121:
        _bls_multi(d)
    elif kind == 0x0132:
        _fndsa(d, 0x09, 512)
    elif kind == 0x0135:
        _fndsa(d, 0x0A, 1024)
    # mldsa44/65/87, slhdsa128s: the length is the whole check


# ----- the registry's explicit arguments (typed-signing R1 / R1b: TS-D10 … TS-D13; owner KEM rulings 2026-10-31) -----
# Named JSON as clientkeys registrationArgs and the node job API: bytes as 0x-hex, numbers as ints.


def _hx(b):
    return "0x" + bytes(b).hex()


def _hb(h):
    return bytes.fromhex(h[2:])


_ZW = _hx(bytes(32))
REGISTER_CALLDATA_LIMIT = (
    (1 << 24) - 15_000
) // 64  # the largest calldata whose EIP-7976 floor fits the 2^24 cap: 261,909 B


def kem_key_of(kem_pk):
    """``KemKey{scheme, mlkemEk, x25519}`` (TS-D11) of ``kem_pk = scheme ‖ ek ‖ x25519``; None / b'' = the empty key; a
    malformed key is refused as the registry does (``kem_record_hash``: UAKemScheme, UAKemKeyLength, UAKemCheck)."""
    pk = _bytes(kem_pk) if kem_pk is not None else b""
    if not pk:
        return {"scheme": 0, "mlkemEk": "0x", "x25519": _ZW}
    kem_record_hash(bytes(32), 0, pk)
    return {"scheme": pk[0], "mlkemEk": _hx(pk[1:-32]), "x25519": _hx(pk[-32:])}


def msig_structure(key_data):
    """CTR-UA-0009 key data as ``MsigStructure{threshold, members: MsigMember{kind, id, weight}[]}`` (TS-D10)."""
    d = _bytes(key_data)
    _need(len(d) >= 4 and len(d) == 4 + 36 * _u16(d, 2), "length")
    return {
        "threshold": _u16(d, 0),
        "members": [
            {"kind": _u16(d, o), "id": _hx(d[o + 2 : o + 34]), "weight": _u16(d, o + 34)} for o in range(4, len(d), 36)
        ],
    }


def typed_key(kind, key_data):
    """R1b (TS-D13): ``WebAuthnKey{x, y, rpIdHash}`` (0x0100), ``MuSig2Key{aggKey, memberKeys}`` (0x0110 / 0x0112) or
    ``FrostKey{groupKey, threshold, members: FrostMember{commitments, r, z}[]}`` (0x0111 / 0x0113) of packed key data (points
    of 33 B on secp256k1, 64 B on bn254); None for any other kind. The registry assembles the same bytes (same id)."""
    d = _bytes(key_data)
    at = lambda o, n: _hx(d[o : o + n])
    if (
        kind == 0x0121
    ):  # BlsMultiKey{aggKey, threshold, members: BlsMultiMember{key, weight}[]} (spec 2026-11-19-bls12381-multi §2)
        n = _u16(d, 258)
        _need(len(d) == 260 + 258 * n, "length")
        return {
            "aggKey": at(0, 256),
            "threshold": _u16(d, 256),
            "members": [{"key": at(260 + 258 * i, 256), "weight": _u16(d, 516 + 258 * i)} for i in range(n)],
        }
    if kind == 0x0100:
        _need(len(d) == 96, "length")
        return {"x": at(0, 32), "y": at(32, 32), "rpIdHash": at(64, 32)}
    s = {0x0110: 33, 0x0111: 33, 0x0112: 64, 0x0113: 64}.get(kind)
    if s is None:
        return None
    if kind in (0x0110, 0x0112):
        n = _u16(d, s)
        _need(len(d) == s + 2 + n * s, "length")
        return {"aggKey": at(0, s), "memberKeys": [at(s + 2 + i * s, s) for i in range(n)]}
    t, n = _u16(d, s), _u16(d, s + 2)
    per = (t + 1) * s + 32
    _need(len(d) == s + 4 + n * per, "length")
    return {
        "groupKey": at(0, s),
        "threshold": t,
        "members": [
            {"commitments": [at(o + j * s, s) for j in range(t)], "r": at(o + t * s, s), "z": at(o + (t + 1) * s, 32)}
            for o in (s + 4 + i * per for i in range(n))
        ],
    }


def _member_sigs(members):
    return [
        {"index": int(i), "members": [{"index": int(j), "sig": _hx(x)} for j, x in inner], "sig": _hx(s or b"")}
        for i, inner, s in members
    ]


def ua_sig(key_data=b"", signature=b"", members=()):
    """``UASig{keyData, signature, members}`` (TS-D12) of ``requireAuthorized`` / ``setKemKey`` / ``setPqzKey``: native —
    ``signature``; a derived single key — ``key_data`` (empty for the stored kinds) + ``signature``; an msig — ``members`` as
    (index, inner, sig) tuples: a signing member's ``inner`` is empty; an msig member's holds its (index, sig) slots, ``sig`` empty.
    A portable record's signature never has ``key_data``."""
    return {"keyData": _hx(key_data or b""), "signature": _hx(signature or b""), "members": _member_sigs(members)}


def encode_inner_sigs(members):
    """``abi.encode(InnerSig[])`` of (index, sig) tuples: what ``UAMemberSig`` carries for an msig slot."""
    tails = [_word(int(i)) + _word(64) + _word(len(s)) + bytes(s) + bytes(-len(s) % 32) for i, s in members]
    heads, at = [], 32 * len(tails)
    for t in tails:
        heads.append(_word(at))
        at += len(t)
    return _word(32) + _word(len(tails)) + b"".join(heads) + b"".join(tails)


def replayed_member_sig(key_data, index, stored):
    """The (index, inner, sig) slot a copy sends to ``acceptMembership`` from the bytes of its ``UAMemberSig`` alone, which hash to ``memberSigHashOf(ua, index)`` (CTR-UA-0037): an msig slot's
    stored bytes are ``abi.encode(InnerSig[])``, canonical, at most 16, followed by that member's version tag (CTR-UA-0074: 8 bytes
    big-endian, >= 1, when the length is 8 mod 32), which comes back as sig; a signing slot's its sig. UAUnauthorized otherwise."""
    members, b = msig_structure(key_data)["members"], bytes(stored)
    refused = UAError("UAUnauthorized", f"slot {index}")
    if not 0 <= index < len(members):
        raise refused
    if members[index]["kind"] != 0x0120:
        return index, [], b
    b, tag = (b[:-8], b[-8:]) if len(b) % 32 == 8 else (b, b"")
    if tag and not any(tag):
        raise refused
    w = lambda o: int.from_bytes(b[o : o + 32], "big")
    if len(b) < 64 or w(0) != 32 or w(32) > 16:
        raise refused
    inner = []
    for j in range(w(32)):
        u = 64 + w(64 + 32 * j)
        o = u + w(u + 32) + 32
        inner.append((w(u), b[o : o + w(o - 32)]))
    if any(i > 0xFFFF for i, _ in inner) or encode_inner_sigs(inner) != b:
        raise refused
    return index, inner, tag


def set_kem_key_args(ua, version, kem_pk, sig):
    """``setKemKey(ua, version, KemKey, UASig)``; ``sig`` a ua_sig (empty for the version-0 hash-commit fill); no key is no call."""
    if not kem_pk:
        raise UAError("UAKemKeyLength", "0")
    return {"ua": _hx(_sized(ua, 32, "ua")), "version": int(version), "kem": kem_key_of(kem_pk), "sig": sig}


def set_pqz_key_args(ua, pqz_key, pqz_pop_hash, sig):
    """``setPqzKey(ua, pqzKey, pqzPopHash, UASig)``."""
    return {
        "ua": _hx(_sized(ua, 32, "ua")),
        "pqzKey": _hx(_bytes(pqz_key)),
        "pqzPopHash": _hx(_sized(pqz_pop_hash, 32, "pqzPopHash")),
        "sig": sig,
    }


def set_pqz_key_version_args(ua, version, pqz_key, pqz_pop_hash, sig):
    """Group 3g: ``setPqzKey(ua, version, pqzKey, pqzPopHash, UASig)``; version 0 is set_pqz_key_args' row."""
    return {
        "ua": _hx(_sized(ua, 32, "ua")),
        "version": version,
        "pqzKey": _hx(_bytes(pqz_key)),
        "pqzPopHash": _hx(_sized(pqz_pop_hash, 32, "pqzPopHash")),
        "sig": sig,
    }


def _tail(h):  # a `bytes` tail: length word + data padded to 32
    return 32 + -(-(len(h) - 2) // 64) * 32


def _bytes_arr(xs):  # a `bytes[]` tail
    return 32 + sum(32 + _tail(x) for x in xs)


def _kem_len(k):
    return 96 + _tail(k["mlkemEk"])


def _member_sigs_len(ms):
    inner = lambda l: 32 + sum(32 + 64 + _tail(x["sig"]) for x in l)
    return 32 + sum(32 + 96 + inner(m["members"]) + _tail(m["sig"]) for m in ms)


def _ua_sig_len(s):
    return 96 + _tail(s["keyData"]) + _tail(s["signature"]) + _member_sigs_len(s["members"])


def _payment_kems_len(es):
    # ZAP-0054 (Task 25c): a `UAPaymentKemAttr[]` tail: per entry its offset, (family, version, kem, sig) heads,
    # both tails
    return 32 + sum(32 + 128 + _kem_len(e["kem"]) + _ua_sig_len(e["sig"]) for e in es or ())


def _attrs_len(a):
    return 160 + _tail(a["pqzKey"]) + _kem_len(a["kem"]) + _payment_kems_len(a.get("paymentKems"))


def registry_calldata_length(entry, a):
    """The ABI calldata length (selector included) of a ``register`` / ``registerMsig`` / ``registerWebAuthn`` /
    ``registerMuSig2`` / ``registerFrost`` / ``setKemKey`` call from its named arguments, as clientkeys registryCalldataLength."""
    if entry == "setKemKey":
        return 4 + 128 + _kem_len(a["kem"]) + _ua_sig_len(a["sig"])
    if entry == "registerMsig":
        return (
            4
            + 128
            + 96
            + 96 * len(a["structure"]["members"])
            + _attrs_len(a["attrs"])
            + _member_sigs_len(a["pop"])
            + _tail(a["pqzPop"])
        )
    rest = _attrs_len(a["attrs"]) + _tail(a["pop"]) + _tail(a["pqzPop"])
    k = a.get("key")
    if entry == "register":
        return 4 + 160 + _tail(a["keyData"]) + rest
    if entry == "registerWebAuthn":
        return 4 + 192 + rest
    if entry == "registerBlsMulti":  # heads 128; key 96 + aggKey + members (offset, key, weight, key bytes)
        return 4 + 128 + 96 + _tail(k["aggKey"]) + 32 + sum(32 + 64 + _tail(m["key"]) for m in k["members"]) + rest
    if entry == "registerMuSig2":
        return 4 + 160 + 64 + _tail(k["aggKey"]) + _bytes_arr(k["memberKeys"]) + rest
    if entry == "registerFrost":
        return (
            4
            + 160
            + 96
            + _tail(k["groupKey"])
            + 32
            + sum(32 + 96 + _bytes_arr(m["commitments"]) + _tail(m["r"]) for m in k["members"])
            + rest
        )
    raise ValueError(f"no calldata length for {entry}")


_TYPED_ENTRY = {
    0x0100: "registerWebAuthn",
    0x0110: "registerMuSig2",
    0x0112: "registerMuSig2",
    0x0111: "registerFrost",
    0x0113: "registerFrost",
    0x0120: "registerMsig",
    0x0121: "registerBlsMulti",
}


def registration_args(
    kind, key_data, pqz_key=None, pqz_pop_hash=None, pqz_pop=None, kem_pk=None, pop=None, kem_commit=None
):
    """The registry call of a registration (TS-D10 … TS-D13), as clientkeys registrationArgs: ``(args, kem_fill)``, ``args``
    the named arguments with ``entry`` — ``register(kind, keyData, attrs, pop, pqzPop)``, ``registerMsig(structure, attrs, pop,
    pqzPop)``, ``registerWebAuthn(key, attrs, pop, pqzPop)`` or ``registerMuSig2`` / ``registerFrost(kind, key, attrs, pop,
    pqzPop)`` — with ``attrs = {pqzKey, pqzPopHash, kem: KemKey, kemPkHash, paymentKems}`` (``paymentKems`` empty). The KEM key
    is version 0 (owner 2026-10-31): in full (``kemPkHash`` 0), or, only when the full call is over REGISTER_CALLDATA_LIMIT (X0: PQZH n2560-kmax16384 with a
    PQZ key) or ``kem_commit=True``, the hash commit (``kem = {scheme, 0x, 0}``, ``kemPkHash = keccak256(kemPk)``) and then
    ``kem_fill = setKemKey(ua, 0, kem, UASig())``, open to anyone (the pop signed the same record). ``kem_commit=False``
    forces the full key. ``pop``: the signer's signature bytes, or for an msig (index, inner, sig) member tuples."""
    key_data = _bytes(key_data)
    has = lambda v: v is not None and len(v) > 0
    if has(kem_pk) and not is_kem_holder(kind):
        raise UAError("UAKemHolder", f"0x{kind:04x} may not hold a KEM key")
    pop_hash = _proof_hash_of(pqz_pop, pqz_pop_hash) if has(pqz_key) or has(pqz_pop_hash) else bytes(32)
    # ZAP-0054 (Task 25c): `paymentKems`, the payment KEM entries at registration; none built here (their path is L3)
    attrs = {
        "pqzKey": _hx(pqz_key or b""),
        "pqzPopHash": _hx(pop_hash),
        "kem": kem_key_of(kem_pk),
        "kemPkHash": _ZW,
        "paymentKems": [],
    }
    entry = _TYPED_ENTRY.get(kind, "register")
    tail = {"attrs": attrs, "pqzPop": _hx(pqz_pop or b"")}
    if entry == "registerMsig":
        args = {"entry": entry, "structure": msig_structure(key_data), **tail, "pop": _member_sigs(pop or ())}
    elif entry in ("registerWebAuthn", "registerBlsMulti"):
        args = {"entry": entry, "key": typed_key(kind, key_data), **tail, "pop": _hx(pop or b"")}
    elif entry == "register":
        args = {"entry": entry, "kind": kind, "keyData": _hx(key_data), **tail, "pop": _hx(pop or b"")}
    else:
        args = {"entry": entry, "kind": kind, "key": typed_key(kind, key_data), **tail, "pop": _hx(pop or b"")}
    full = _bytes(kem_pk) if kem_pk is not None else b""
    commit = kem_commit if kem_commit is not None else registry_calldata_length(entry, args) > REGISTER_CALLDATA_LIMIT
    if not full or not commit:
        return args, None
    args["attrs"] = {
        **attrs,
        "kem": {"scheme": full[0], "mlkemEk": "0x", "x25519": _ZW},
        "kemPkHash": _hx(keccak256(full)),
    }
    return args, set_kem_key_args(ua_of(kind, key_data), 0, full, ua_sig())
