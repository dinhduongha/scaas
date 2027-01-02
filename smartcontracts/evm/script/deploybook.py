#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""NET-EVM-0013 (owner 2026-11-10): a chain's deployment books are named by its key: deployments/<key>.json its book (a
Hedera chain's from DeployHedera.s.sol, its only deploy), <key>-<what>.json a companion (-releases, -t66b-releases,
-zether-e2e, -pqz, …). The key comes from
chain-uids.json by the chain's chain_uid, derived from the RPC's block 0 hash and chain id (NET-ALL-0022); a chain not in the
table needs DEPLOY_NAME (<name>-mainnet | <name>-testnet), else DEPLOY_NAME_REQUIRED, never a chain-id fallback. Every book
starts with key, name, chainId, chainUid (the derived word), network; a reader checks network against the key's suffix (a
key without one, e.g. ethereum-hoodi: its table row's network), else BOOK_NETWORK_MISMATCH. An old book by chain id with
none by the key: BOOK_OLD_NAME (rename it). A book is written in the form of json.dumps(…, indent=2), the header first.
script/DeployBook.sol is the same rule for the forge scripts. A missing or zero block 0 hash: BLOCK0_MISSING.
  python3 -I script/deploybook.py key <chainId> <genesisHash>               the key
  python3 -I script/deploybook.py path <chainId> <genesisHash> [<suffix>]   deployments/<key><suffix> (default .json)
  python3 -I script/deploybook.py chain-uid <genesisHash> <chainId>         the chain's chain_uid (NET-ALL-0022)
  python3 -I script/deploybook.py chain-uid-family <label> <identity hex>   a non-EVM chain's chain_uid (NET-ALL-0022): the
    label one of FAMILY_WIDTH, the identity hex of its raw bytes (base58 / base64 decoded first; Soroban's the SHA-256 of
    the passphrase); else CHAIN_UID_FAMILY_UNKNOWN or CHAIN_UID_IDENTITY_WIDTH
NET-ALL-0025: chain-uids.json as read refuses a row whose chainUid is not chain_uid(genesisHash, chainId) or whose
genesisHash is zero (CHAIN_UID_DERIVATION), two rows with one chainUid (CHAIN_PAIR_TAKEN), a private chain's genesisHash
in another row whatever its chain id (CHAIN_UID_PRIVATE), a row without `private` (CHAIN_ROW_PRIVATE); a chain with no row
whose block 0 is a private row's genesisHash: CHAIN_UID_PRIVATE.
Deploy sets (owner 2026-11-16: option 2, one chain, two deploy sets; NET-EVM-0011 Change): one chain may carry more
than one deploy of the same build, each with its own DEPLOY_SALT, named by a set label (SETS: `mldsa-off`, the deploy with
MLDSA_PRECOMPILE=off and FNDSA_PRECOMPILE=off, the default set; `mldsa-on`, both on; fndsa-precompile FP-11). The chain's one book then holds every set under
`sets.<label>` (the set's own entries, its `releases_json`), and its top level stays the default set's entries
(`default_set`), so a reader without a set reads the default set. An unknown label: DEPLOY_SET_UNKNOWN; a label the book
lacks: DEPLOY_SET_MISSING; a label that is not the deploy's MLDSA_PRECOMPILE or FNDSA_PRECOMPILE: DEPLOY_SET_MISMATCH.
  python3 -I script/deploybook.py set-check <label> [<MLDSA_PRECOMPILE> [<FNDSA_PRECOMPILE>]]   the label known (and the
    deploy's flags its own)
  python3 -I script/deploybook.py set-prev <previous book> <chain_uid> <block 0 hash>   the path when a set deploy keeps
    its sets, `-` when it is another chain's book; this chain's book under the raw block 0 hash: BOOK_SET_CHAIN
  python3 -I script/deploybook.py set-merge <book> <previous book | -> <label> <releases json>   the new set into the book
  python3 -I script/deploybook.py set-book <book> <label> <out>   header + that set's entries in <out> (a reader's book)
  python3 -I script/deploybook.py add <book> <fields json>   the fields (e.g. tx_gas_cap.py --rows-out) into the book
KP-1, KP-2 (spec 2026-12-21-pq-kind-path, docs/networks/evm.md#pq-paths): a table row or a run-time profile may declare
pqPaths, each kind's path; a malformed declaration is CHAIN_ROW_PQ_PATHS (pq_paths), the table's rows when read.
  python3 -I script/deploybook.py pq-paths < <profile>   the run-time profile's declaration checked (deploy.sh evm)
  python3 -I script/deploybook.py both-max-payees   SECOND_AUDITOR_BOTH_MAX_PAYEES checked (SAU-0022)
  python3 -I script/deploybook.py pool-sink <book> <PQZ set> [<label>]   the pool's sink pointer of the chain and set"""

import json
import os
import re
import sys

EVM = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
# that directory holds another `e2e.py` (the chain's), now first on sys.path: a tool that also wants script/pqz/e2e.py
# puts script/pqz ahead of this import or loads it by path (script/pqz/test_set_ctx.py does)
sys.path.insert(0, os.path.join(EVM, "../../pqz-core/nethermind/chain"))
from eth import keccak256  # noqa: E402  stdlib Keccak-256 (genesis-hash.py's)

CHAIN_UID_TAG = b"scaas.chain-uid.v1"
HEADER = ("key", "name", "chainId", "chainUid", "network")


class BookError(SystemExit):
    """A named fail (the message starts with its name); uncaught, it prints the message and exits 1."""


def chain_uid(genesis_hex, chain_id):
    """NET-ALL-0022: keccak256("scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId)) as 0x-hex; `chain_id` an int in
    [0, 2^256). Total: a zero genesis is a word too (the callers refuse a missing block 0)."""
    g = bytes.fromhex(genesis_hex[2:] if genesis_hex[:2].lower() == "0x" else genesis_hex)
    if len(g) != 32:
        raise ValueError(f"genesis hash is {len(g)} bytes, not 32")
    return "0x" + keccak256(CHAIN_UID_TAG + g + chain_id.to_bytes(32, "big")).hex()


# NET-ALL-0022, the non-EVM rule (spec 2026-12-02-chain-uid-derived §9): each family's label and its identity's width in bytes
# (ICP, NET-ICP-0004: the raw 96-byte BLS12-381 G2 root key, the DER form's 37-byte prefix removed)
FAMILY_WIDTH = {
    "soroban": 32,
    "solana": 32,
    "near": 32,
    "algorand": 32,
    "sui": 32,
    "cosmos": 32,
    "aptos": 1,
    "ton": 64,
    "icp": 96,
}


def chain_uid_family(label, identity):
    """NET-ALL-0022, non-EVM: chain_uid(sha256(label ‖ 0x00 ‖ identity), 0) as 0x-hex; `identity` the raw bytes. A label
    outside FAMILY_WIDTH: CHAIN_UID_FAMILY_UNKNOWN; another width than the family's: CHAIN_UID_IDENTITY_WIDTH."""
    import hashlib

    if label not in FAMILY_WIDTH:
        raise BookError(f"CHAIN_UID_FAMILY_UNKNOWN: {label!r} is none of {', '.join(FAMILY_WIDTH)}")
    if len(identity) != FAMILY_WIDTH[label]:
        raise BookError(
            f"CHAIN_UID_IDENTITY_WIDTH: a {label} identity is {FAMILY_WIDTH[label]} bytes, not {len(identity)}"
        )
    g = hashlib.sha256(label.encode() + b"\0" + identity).hexdigest()
    return chain_uid("0x" + g, 0)


# fndsa-precompile FP-9, NET-EVM-0015: a kind's own precompile address (DeployBase._pqOwn)
OWN_PRECOMPILES = {
    "mldsa44": 0x5CAA0012,
    "mldsa65": 0x5CAA0013,
    "mldsa87": 0x5CAA0014,
    "fndsa512": 0x5CAA0015,
    "fndsa1024": 0x5CAA0016,
}


def _own_precompiles(r):
    """FP-9's profile fields of a row, when present: keepsOwnPrecompiles a bool; ownPrecompiles.<kind> exactly an address
    (the kind's own) and an activation (a timestamp, an integer >= 0)."""
    k = r.get("keepsOwnPrecompiles")
    if k is not None and not isinstance(k, bool):
        raise BookError(f"CHAIN_ROW_PRECOMPILES: {r.get('key')}'s keepsOwnPrecompiles is not true | false")
    own = r.get("ownPrecompiles", {})
    if not isinstance(own, dict):
        raise BookError(f"CHAIN_ROW_PRECOMPILES: {r.get('key')}'s ownPrecompiles is not an object")
    for name, e in own.items():
        a = e.get("activation") if isinstance(e, dict) else None
        if (
            name not in OWN_PRECOMPILES
            or set(e) != {"address", "activation"}
            or not isinstance(e["address"], str)
            or int(e["address"], 16) != OWN_PRECOMPILES[name]
            or not isinstance(a, int)
            or isinstance(a, bool)
            or a < 0
        ):
            raise BookError(
                f"CHAIN_ROW_PRECOMPILES: {r.get('key')}'s ownPrecompiles.{name}: the kind's own address and an activation "
                "timestamp (fndsa-precompile FP-9)"
            )


# spec 2026-12-21-pq-kind-path KP-1, KP-2 (evm.md#pq-paths): a row's or a run-time profile's `pqPaths`. The kinds and
# each kind's two path names, as data the chain step (pq_verifiers.py) and DeployBase's comparison (UADeploy.t.sol, --ffi)
# read
PQ_KINDS = ("mldsa44", "mldsa65", "mldsa87", "fndsa512", "fndsa1024")
PQ_SOFTWARE = {
    "mldsa44": "cache",
    "mldsa65": "cache",
    "mldsa87": "cache",
    "fndsa512": "solidity",
    "fndsa1024": "solidity",
}
PQ_PRECOMPILE = "precompile"


class _Obj(dict):
    """A JSON object that remembers the keys its text repeated (json keeps the last value and says nothing)."""

    dups = ()


def _pairs(pairs):
    o = _Obj(pairs)
    seen, dups = set(), []
    for k, _ in pairs:
        if k in seen and k not in dups:
            dups.append(k)
        seen.add(k)
    o.dups = tuple(dups)
    return o


def loads(text):
    """JSON text whose objects remember a repeated key (`pq_paths` refuses one under `pqPaths`): the table's and a run-time
    profile's reader."""
    return json.loads(text, object_pairs_hook=_pairs)


def runtime_profile_text(text):
    """Review A-4, D-4: a run-time profile's text (PQ_TEST_PROFILE's content) read and checked, for every reader of it: an
    empty text is no profile (None); any other that is no JSON object is PQ_PROFILE_JSON (it was dropped silently, the
    flags deciding); an object goes through `runtime_profile`. Returns the object."""
    if not text.strip():
        return None
    try:
        p = loads(text)
    except ValueError:
        p = None
    if not isinstance(p, dict):
        raise BookError("PQ_PROFILE_JSON: the run-time profile is not a JSON object")
    runtime_profile(p)
    return p


def runtime_profile(p):
    """A run-time profile (PQ_TEST_PROFILE): keyed to one chain by its genesisHash, 32 bytes of 0x-hex, else
    PQ_PROFILE_GENESIS (a profile with an empty or short one matches no chain and would be dropped silently, the flags
    deciding); then its pqPaths as a table row's (KP-2)."""
    g = p.get("genesisHash")
    if not (isinstance(g, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", g)):
        raise BookError(f"PQ_PROFILE_GENESIS: the run-time profile's genesisHash is {g!r}, not 32 bytes of 0x-hex")
    pq_paths(p, "run-time profile")


def pq_paths(r, where=None):
    """KP-1, KP-2: a profile row (a table row or a run-time profile) without `pqPaths` passes untouched; with it, each
    malformed declaration is refused CHAIN_ROW_PQ_PATHS, naming the row (`where`, else its key) and the case: not an
    object; a kind missing; a key that is no kind; a path not one of the kind's two; a precompile without a 20-byte
    non-zero address or without its source; a software path with an address; two kinds at one address (case ignored);
    pqPaths beside keepsOwnPrecompiles or ownPrecompiles; a key repeated at any level of pqPaths, pqPaths itself
    repeated on the row included (a text read by `loads`). A declared address equal to a Draft EIP's number passes (owner 2026-12-21, the spec's §10 item 3)."""
    if "pqPaths" not in r:
        return
    name = where or r.get("key")

    def no(case):
        raise BookError(f"CHAIN_ROW_PQ_PATHS: {name}: {case} (spec 2026-12-21-pq-kind-path KP-2)")

    if "pqPaths" in getattr(r, "dups", ()):  # review V-7: a second declaration would replace the first silently
        no("the row repeats the key pqPaths")

    p = r["pqPaths"]
    if not isinstance(p, dict):
        no("pqPaths is not an object")
    if "keepsOwnPrecompiles" in r or "ownPrecompiles" in r:
        no("pqPaths beside keepsOwnPrecompiles or ownPrecompiles")
    for o, at in [(p, "pqPaths")] + [(p[k], f"pqPaths.{k}") for k in p if isinstance(p[k], dict)]:
        if getattr(o, "dups", ()):
            no(f"{at} repeats the key {o.dups[0]}")
    for k in p:
        if k not in PQ_KINDS:
            no(f"{k} is no kind ({', '.join(PQ_KINDS)})")
    seen = {}
    for k in PQ_KINDS:
        if k not in p:
            no(f"{k} missing (a row declares all five kinds)")
        e = p[k]
        if not isinstance(e, dict):
            no(f"{k} is not an object")
        path = e.get("path")
        if path not in (PQ_PRECOMPILE, PQ_SOFTWARE[k]):
            no(f"{k}.path {path!r} is not {PQ_PRECOMPILE} or {PQ_SOFTWARE[k]}")
        if path != PQ_PRECOMPILE:
            if "address" in e:
                no(f"{k}: the software path {path} with an address")
            continue
        a = e.get("address")
        if not (isinstance(a, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", a) and int(a, 16) != 0):
            no(f"{k}: precompile without a 20-byte non-zero address")
        if not (isinstance(e.get("source"), str) and e["source"]):
            no(f"{k}: precompile without its source")
        if a.lower() in seen:
            no(f"{seen[a.lower()]} and {k} at one address {a}")
        seen[a.lower()] = k


def table():
    """chain-uids.json, checked (NET-ALL-0022, NET-ALL-0025): every row says `private` (true: a chain SCaaS runs), its chainUid
    is the derived word of its genesisHash (not zero) and chainId, no two rows share a chainUid, and a private chain's
    genesisHash is in no other row, whatever that row's chain id (public chains may share one)."""
    with open(os.path.join(EVM, "chain-uids.json")) as f:
        t = loads(f.read())
    seen = {}
    for r in t["chains"]:
        pq_paths(r)  # KP-2: before anything is sent (the deploy runs the table check first)
        if not isinstance(r.get("private"), bool):
            raise BookError(f"CHAIN_ROW_PRIVATE: {r.get('key')} in chain-uids.json has no private (true | false)")
        g = r["genesisHash"].lower()
        if int(g, 16) == 0 or r["chainUid"].lower() != chain_uid(g, r["chainId"]):
            raise BookError(
                f"CHAIN_UID_DERIVATION: {r['key']}'s chainUid is not chain_uid(genesisHash, chainId) of a non-zero "
                "genesisHash (NET-ALL-22; write it with deploybook.py chain-uid)"
            )
        _own_precompiles(r)
        uid = r["chainUid"].lower()
        if uid in seen:
            raise BookError(f"CHAIN_PAIR_TAKEN: {r['key']} repeats the chainUid of {seen[uid]} (NET-ALL-25)")
        seen[uid] = r["key"]
    for r in t["chains"]:
        other = [o["key"] for o in t["chains"] if o is not r and o["genesisHash"].lower() == r["genesisHash"].lower()]
        if r["private"] and other:
            raise BookError(
                f"CHAIN_UID_PRIVATE: the private chain {r['key']}'s genesis is also {', '.join(other)}'s (NET-ALL-25)"
            )
    return t


def rows():
    return table()["chains"]


def _block0(chain_id, genesis):
    """The RPC's block 0 hash as given, lower-case; a missing or zero one refused (the caller's check, NET-ALL-0022)."""
    g = (genesis or "").lower()
    if not re.fullmatch(r"0x[0-9a-f]{64}", g) or int(g, 16) == 0:
        raise BookError(f"BLOCK0_MISSING: the RPC gave no block 0 hash for chain {int(chain_id)} ({genesis!r})")
    return g


def row(chain_id, genesis):
    """The chain-uids.json row of the chain with this chain id and block 0 hash (its chainUid the derived word), else None."""
    uid = chain_uid(_block0(chain_id, genesis), int(chain_id))
    return next((r for r in rows() if r["chainUid"].lower() == uid), None)


def resolve(chain_id, genesis, env=os.environ):
    """(key, name, network) of the chain (chainId, block 0 hash `genesis`): its row by the derived chain_uid (NET-ALL-0022);
    with no row, a private chain's genesis refused (CHAIN_UID_PRIVATE), else DEPLOY_NAME."""
    cid, dn = int(chain_id), env.get("DEPLOY_NAME", "")
    hit, g = row(cid, genesis), genesis.lower()
    rs = rows()
    if hit is not None:
        if dn and dn != hit["key"]:
            raise BookError(
                f"DEPLOY_NAME_MISMATCH: DEPLOY_NAME={dn}, but this chain is {hit['key']} in chain-uids.json"
            )
        return hit["key"], hit["name"], hit["network"]
    if any(dn == r["key"] for r in rs):
        raise BookError(f"DEPLOY_NAME_TAKEN: {dn} names another chain in chain-uids.json")
    for r in rs:
        if r["private"] and r["genesisHash"].lower() == g:
            raise BookError(
                f"CHAIN_UID_PRIVATE: chain {cid} has the genesis of the private chain {r['key']} ({r['chainId']}); a chain we "
                "run that forks is a new chain with its own genesis (NET-ALL-25)"
            )
    if not dn:
        raise BookError(
            f"DEPLOY_NAME_REQUIRED: chain {cid} ({g[:10]}…) is not in chain-uids.json; set "
            "DEPLOY_NAME=<name>-testnet or <name>-mainnet (NET-EVM-13)"
        )
    if not re.fullmatch(r"[a-z0-9-]+-(mainnet|testnet)", dn):
        raise BookError(f"DEPLOY_NAME_INVALID: {dn!r} is not <name>-mainnet or <name>-testnet ([a-z0-9-])")
    return dn, dn, dn.rsplit("-", 1)[1]


def network_of(key):
    """The network a key names: its suffix, else its chain-uids.json row's (a second testnet keeps its own name)."""
    m = re.fullmatch(r".+-(mainnet|testnet)", str(key))
    if m:
        return m.group(1)
    for r in rows():
        if r["key"] == key:
            return r["network"]
    raise BookError(f"BOOK_KEY_INVALID: {key!r} ends in neither -mainnet nor -testnet and is not in chain-uids.json")


def header(key, name, chain_id, uid, network):
    """A book's first fields (a writer puts its own after them); `uid` the chain's derived chain_uid (NET-ALL-0022)."""
    return {"key": key, "name": name, "chainId": int(chain_id), "chainUid": uid.lower(), "network": network}


def check(book, where):
    """A book as read: its header there, its network the key's."""
    miss = [f for f in HEADER if f not in book]
    if miss:
        raise BookError(f"BOOK_HEADER_MISSING: {where} has no {', '.join(miss)} (a book from before NET-EVM-13)")
    if book["network"] != network_of(book["key"]):
        raise BookError(
            f"BOOK_NETWORK_MISMATCH: {where}: network {book['network']!r}, key {book['key']} "
            f"({network_of(book['key'])})"
        )
    return book


def load(path):
    """The book at `path` (relative to smartcontracts/evm, or absolute), checked."""
    return check(json.load(open(os.path.join(EVM, path))), path)


def find(chain_id, genesis, suffix=".json", env=os.environ):
    """deployments/<key><suffix> of the chain (chain id, block 0 hash); BOOK_OLD_NAME when only
    deployments/<chainId><suffix> is there (no silent fallback: the operator renames it)."""
    key = resolve(chain_id, genesis, env)[0]
    new, old = f"deployments/{key}{suffix}", f"deployments/{int(chain_id)}{suffix}"
    if not os.path.exists(os.path.join(EVM, new)) and os.path.exists(os.path.join(EVM, old)):
        raise BookError(
            f"BOOK_OLD_NAME: {old} is named by chain id; rename it to {new} and give it its header (NET-EVM-13)"
        )
    return new


SETS = {"mldsa-off": "off", "mldsa-on": "on"}  # label -> the deploy's MLDSA_PRECOMPILE and FNDSA_PRECOMPILE
DEFAULT_SET = "mldsa-off"


def set_label(label, mode=None, fndsa=None):
    """A known set label; with `mode` (the deploy's MLDSA_PRECOMPILE) and `fndsa` (its FNDSA_PRECOMPILE), each default on,
    the label's own value: a label fixes both flags (fndsa-precompile FP-11, "The deploy sets")."""
    if label not in SETS:
        raise BookError(f"DEPLOY_SET_UNKNOWN: {label!r} is not a deploy set ({', '.join(SETS)})")
    for name, v in (("MLDSA_PRECOMPILE", mode), ("FNDSA_PRECOMPILE", fndsa)):
        if v is not None and (v or "on") != SETS[label]:
            raise BookError(f"DEPLOY_SET_MISMATCH: set {label} is {name}={SETS[label]}, the deploy's is {v or 'on'}")
    return label


def set_prev(prev, uid, block0):
    """Whether a set deploy keeps the sets of `prev`, the book found under the chain's key before it; `uid` the chain's
    chain_uid, `block0` its raw block 0 hash. True: this chain's book. False: another chain's (a local chain restarted
    under one key), not kept. This chain's book under the old word, the raw block 0 hash (before NET-ALL-0022's derivation):
    BOOK_SET_CHAIN, its sets are not this word's; the deploy stops before anything is sent."""
    w = str(prev.get("chainUid", "")).lower()
    if w == block0.lower():
        raise BookError(
            f"BOOK_SET_CHAIN: the previous book {prev.get('key')} is under the raw block 0 hash {w[:10]}…, the word before "
            f"NET-ALL-22 (now {uid[:10]}…); set it aside first"
        )
    return w == uid.lower()


def set_merge(new, prev, label, releases):
    """The book after a deploy of set `label`: `new` (forge's book of this deploy, flat) under `sets.<label>`, beside the
    sets of `prev` (the chain's book before it, or None); the top level the default set's entries (else this set's)."""
    set_label(label)
    check(new, "the new book")
    sets = {}
    if prev is not None:
        check(prev, "the previous book")
        if (prev["key"], prev["chainUid"]) != (new["key"], new["chainUid"]):
            raise BookError(
                f"BOOK_SET_CHAIN: the previous book is {prev['key']} {prev['chainUid'][:10]}…, the new "
                f"{new['key']} {new['chainUid'][:10]}…"
            )
        sets = dict(prev.get("sets") or {})
    body = {k: v for k, v in new.items() if k not in HEADER and k not in ("sets", "default_set")}
    sets[label] = dict(body, set=label, releases_json=releases)
    top = DEFAULT_SET if DEFAULT_SET in sets else label
    out = {k: new[k] for k in HEADER}
    out["default_set"] = top
    out.update({k: v for k, v in sets[top].items() if k not in ("set", "releases_json")})
    out["sets"] = sets
    return out


def set_book(book, label):
    """A reader's book of set `label`: the header and that set's entries."""
    set_label(label)
    check(book, "the book")
    if label not in (book.get("sets") or {}):
        raise BookError(
            f"DEPLOY_SET_MISSING: the book has no set {label} (sets: {', '.join(book.get('sets') or {}) or 'none'})"
        )
    out = {k: book[k] for k in HEADER}
    out.update(book["sets"][label])
    return out


def pool_sink(book, pqz_set, label=None):
    """The PQZ pool's sink key pointer of this book's chain at PQZ parameter set `pqz_set` (PQP-0005; pqz-pool L2 Task 27:
    `DeployBase._poolSink` writes `pqz_pool_sink_<set>`, one pointer per chain and set), in deploy set `label` (default:
    the top level, the default set's). None stored: POOL_SINK_MISSING."""
    b = set_book(book, label) if label else book
    v = b.get(f"pqz_pool_sink_{pqz_set}")
    if not v or int(v, 16) == 0:
        raise BookError(f"POOL_SINK_MISSING: the book {book.get('key')} holds no sink pointer of set {pqz_set}")
    return v


# A later generation's book fields (spec 2026-11-19-registry-verify-only-kinds §9, F14; plan Task 13): DeployBase's later-generation
# mode writes the registry's own (address, generation, predecessor, code hash, libraries with their code hashes, tx_gas_cap,
# gen_pqz, verify_only); the deploy adds the tx-cap probe's rows (script/tx_gas_cap.py) and the owner overrides with reasons.
GEN_FIELDS = (
    "ua_registry",
    "ua_registry_generation",
    "ua_registry_predecessor",
    "ua_registry_codehash",
    "ua_registry_libraries",
    "tx_gas_cap",
    "tx_gas_cap_probe_rows",
    "gen_pqz",
    "verify_only",
    "owner_overrides",
)
VERIFY_ONLY_FIELDS = ("kind", "verifier", "cap", "keyForm", "precompile", "eip", "status", "probe_rows_hash")


def both_max_payees(env=os.environ):
    """SAU-0022: the most payees with both auditors of the PQZ releases a run deploys, SECOND_AUDITOR_BOTH_MAX_PAYEES: 1, 2, 4
    (the default) or 8, as KindModules.sol `checkedBothMaxPayees` and the implementations; every script asks it before its
    first send. Another value, an empty one too: SECOND_AUDITOR_BOTH_MAX_PAYEES."""
    v = env.get("SECOND_AUDITOR_BOTH_MAX_PAYEES", "4")
    if v not in ("1", "2", "4", "8"):
        raise BookError(f"SECOND_AUDITOR_BOTH_MAX_PAYEES: {v!r} is not 1, 2, 4 or 8 (SAU-0022); nothing sent")
    return int(v)


def gen_fields(book, gen):
    """`book` with a generation's fields `gen` (each of GEN_FIELDS) set over it."""
    out = dict(book)
    out.update({k: gen[k] for k in GEN_FIELDS if k in gen})
    return out


def gen_check(book, where):
    """A later generation's book as read: every field of GEN_FIELDS and of each verify-only entry, else BOOK_GEN_FIELD."""
    miss = [k for k in GEN_FIELDS if k not in book]
    vo = book.get("verify_only") or {}  # keyed by the kind (forge's JSON writer keeps no array of objects)
    miss += [f"verify_only.{i}.{k}" for i, e in vo.items() for k in VERIFY_ONLY_FIELDS if k not in e]
    if miss:
        raise BookError(f"BOOK_GEN_FIELD: {where} has no {', '.join(miss)}")
    return True


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["key"] and len(a) == 3:
        print(resolve(a[1], a[2])[0])
    elif a[:1] == ["path"] and len(a) in (3, 4):
        print(find(a[1], a[2], *a[3:]))
    elif a[:1] == ["chain-uid"] and len(a) == 3:  # chain-uid <genesisHash> <chainId>: the derived word (NET-ALL-0022)
        print(chain_uid(a[1], int(a[2], 0)))
    elif a[:1] == ["chain-uid-family"] and len(a) == 3:  # chain-uid-family <label> <identity hex>: the non-EVM word
        print(chain_uid_family(a[1], bytes.fromhex(a[2][2:] if a[2][:2].lower() == "0x" else a[2])))
    elif a[:1] == ["set-check"] and len(a) in (2, 3, 4):
        print(set_label(a[1], *a[2:]))
    elif a[:1] == ["set-prev"] and len(a) == 4:
        print(a[1] if set_prev(json.load(open(a[1])), a[2], a[3]) else "-")
    elif a[:1] == ["set-merge"] and len(a) == 5:
        new = json.load(open(a[1]))
        prev = None if a[2] == "-" else json.load(open(a[2]))
        out = set_merge(new, prev, a[3], a[4])
        with open(a[1], "w") as f:
            json.dump(out, f, indent=2)
            f.write("\n")
    elif a[:1] == ["add"] and len(a) == 3:  # add <book> <fields json>: the fields at the book's top level
        out = check(json.load(open(a[1])), a[1])
        out.update(json.load(open(a[2])))
        with open(a[1], "w") as f:
            json.dump(out, f, indent=2)
            f.write("\n")
    elif a[:1] == ["pq-paths"] and len(a) == 1:  # KP-2: the run-time profile's text on stdin (deploy.sh evm)
        try:
            runtime_profile_text(sys.stdin.read())
        except BookError as e:
            sys.exit(f"[deploy] FAIL {e}; nothing sent")
    elif a == ["both-max-payees"]:
        print(both_max_payees())
    elif a[:1] == ["pool-sink"] and len(a) in (3, 4):
        print(pool_sink(json.load(open(a[1])), *a[2:]))
    elif a[:1] == ["set-book"] and len(a) == 4:
        out = set_book(json.load(open(a[1])), a[2])
        with open(a[3], "w") as f:
            json.dump(out, f, indent=2)
            f.write("\n")
    else:
        sys.exit(__doc__)
