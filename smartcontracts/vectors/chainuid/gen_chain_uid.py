#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""NET-ALL-22 KAT: writes chain_uid.json beside this file (spec 2026-12-02-chain-uid-derived §3).
  python3 -I smartcontracts/vectors/chainuid/gen_chain_uid.py                  a second run leaves `git diff` empty
  python3 -I smartcontracts/vectors/chainuid/gen_chain_uid.py --check [FILE]   writes nothing: regenerates in memory and
                                                                               compares with chain_uid.json (or FILE), rc 1
                                                                               and the first differing line on a difference
Positive rows {name, genesisHash, chainId, chainUid} through deploybook.chain_uid (the one Python helper); negative rows
{name, mistake, genesisHash, chainId, wrongChainUid}: the word a reader computes for one named mistake, over the inputs of a
positive row. Every value is 0x + 64 hex digits (chainId the 32-byte big-endian word)."""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EVM = os.path.join(HERE, "../../evm")
sys.path.insert(0, os.path.join(EVM, "script"))
import deploybook  # noqa: E402
from deploybook import CHAIN_UID_TAG as TAG, chain_uid, chain_uid_family, keccak256  # noqa: E402

TABLE = (
    "scaas-testnet",
    "ethereum-mainnet",
    "etc-mainnet",
    "avalanche-mainnet",
    "avalanche-testnet",
    "hedera-testnet",
    "celo-testnet",
    "polkadot-hub-mainnet",
)
TEST_GENESIS = "0x" + "5c" * 32  # a fixed test word, no chain's
WIDTH = (
    ("width-0", 0),
    ("width-2^32+1", 2**32 + 1),
    ("width-2^53+1", 2**53 + 1),
    ("width-2^64-1", 2**64 - 1),
    ("width-2^64", 2**64),
    ("width-2^255", 2**255),
    ("width-2^256-1", 2**256 - 1),
)

# Computed outside the helper (cast keccak, pycryptodome, eth_hash; spec §3): the file is anchored to them.
LITERALS = {
    ("0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2", 22779): (
        "0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19"
    ),
    ("0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3", 1): (
        "0x30ef9194d58ca45f21ebd08da34a1da098dc84ed0c04848941baece35585c053"
    ),
    ("0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3", 61): (
        "0x155ce1e58fff29a95f2e524ccc5d58e14005c5a5df827e55d68aab8041f90f13"
    ),
}


def w(n):
    return "0x" + n.to_bytes(32, "big").hex()


def b(h):
    return bytes.fromhex(h[2:])


def k(*parts):
    return "0x" + keccak256(b"".join(parts)).hex()


def u256(n):
    return n.to_bytes(32, "big")


def abi_encode(g, n):  # abi.encode(string tag, bytes32 g, uint256 n)
    return u256(0x60) + g + u256(n) + u256(len(TAG)) + TAG.ljust(32, b"\0")


MISTAKES = {  # name -> (word of the mistake for (genesis bytes, chain id int), positive row it applies to)
    "raw-genesis": lambda g, n: "0x" + g.hex(),
    "sha3-256": lambda g, n: "0x" + hashlib.sha3_256(TAG + g + u256(n)).hexdigest(),
    "no-tag": lambda g, n: k(g, u256(n)),
    "tag-without-v1": lambda g, n: k(b"scaas.chain-uid", g, u256(n)),
    "tag-nul-terminated": lambda g, n: k(TAG, b"\0", g, u256(n)),
    "tag-length-prefixed": lambda g, n: k(bytes([len(TAG)]), TAG, g, u256(n)),
    "abi-encode": lambda g, n: k(abi_encode(g, n)),
    "fields-swapped": lambda g, n: k(TAG, u256(n), g),
    "chain-id-little-endian": lambda g, n: k(TAG, g, n.to_bytes(32, "little")),
    "chain-id-8-bytes": lambda g, n: k(TAG, g, n.to_bytes(8, "big")),
    "chain-id-low-32-bits": lambda g, n: k(TAG, g, u256(n & 0xFFFFFFFF)),
    "chain-id-through-f64": lambda g, n: k(TAG, g, u256(int(float(n)))),
    "chain-id-low-64-bits": lambda g, n: k(TAG, g, u256(n & (2**64 - 1))),
}
ON = {
    "chain-id-low-32-bits": "width-2^32+1",
    "chain-id-through-f64": "width-2^53+1",
    "chain-id-low-64-bits": "width-2^64",
}


# NET-ALL-22, non-EVM (spec §9 "Known answer"): identity 00 01 … 1f under solana and near, computed outside the helper
FAMILY_KAT = bytes(range(32))
FAMILY_LITERALS = {
    "solana": "0x6e535a2187d121e2de7435660d0362247b9c298a748da5e113f3ead96029ca71",
    "near": "0xadd4cb9389d411f7b216da5cdf409931b38ab9be282398100e5ff95a00c2c6ae",
}
ROOT = os.path.join(HERE, "../..")


def family_identities():
    """The `family` section's positive inputs (plan T7a): the two known answers; Soroban's network id from the standalone
    passphrase of families/soroban.json; NEAR's and Algorand's test genesis words from their family vector files; one
    test identity for each of Sui, Cosmos, Aptos (1 byte) and GRAM (64 bytes)."""
    sor = json.load(open(os.path.join(ROOT, "vectors/families/soroban.json")))
    pp = {v["passphrase"] for v in _walk(sor) if isinstance(v, dict) and "passphrase" in v}
    assert pp == {"Standalone Network ; February 2017"}, pp
    (passphrase,) = pp
    near = {
        v["network"]
        for v in _walk(json.load(open(os.path.join(ROOT, "near/vectors/near-vectors.json"))))
        if isinstance(v, dict) and "network" in v
    }
    algo = {
        v["network"]
        for v in _walk(json.load(open(os.path.join(ROOT, "algorand/vectors/algorand-vectors.json"))))
        if isinstance(v, dict) and "network" in v
    }
    assert len(near) == 1 and len(algo) == 1, (near, algo)
    return [
        ("solana-kat", "solana", FAMILY_KAT),
        ("near-kat", "near", FAMILY_KAT),
        ("soroban-standalone", "soroban", hashlib.sha256(passphrase.encode()).digest()),
        ("near-vectors", "near", b(near.pop())),
        ("algorand-vectors", "algorand", b(algo.pop())),
        # review F-2: one row per remaining label the helpers serve, at the family's width (test identities, no chain's)
        ("sui-kat", "sui", FAMILY_KAT),
        ("cosmos-kat", "cosmos", FAMILY_KAT),
        ("aptos-kat", "aptos", b"\x04"),
        ("ton-kat", "ton", bytes(range(64))),
    ]


def _walk(v):
    yield v
    if isinstance(v, dict):
        for x in v.values():
            yield from _walk(x)
    elif isinstance(v, list):
        for x in v:
            yield from _walk(x)


def family_section():
    for label, want in FAMILY_LITERALS.items():
        assert chain_uid_family(label, FAMILY_KAT) == want, label
    rows = [
        {"name": n, "family": f, "identity": "0x" + i.hex(), "chainUid": chain_uid_family(f, i)}
        for n, f, i in family_identities()
    ]
    i = FAMILY_KAT
    z = u256(0)

    def h(*parts):
        return hashlib.sha256(b"".join(parts)).digest()

    mistakes = [  # (name, mistake, family the reader is handed, wrong word)
        ("solana-kat/other-family", "other-family", "solana", FAMILY_LITERALS["near"]),
        ("near-kat/other-family", "other-family", "near", FAMILY_LITERALS["solana"]),
        ("solana-kat/no-label", "no-label", "solana", k(TAG, i, z)),
        ("solana-kat/label-without-separator", "label-without-separator", "solana", k(TAG, h(b"solana", i), z)),
        ("solana-kat/sha256-of-identity-only", "sha256-of-identity-only", "solana", k(TAG, h(i), z)),
        ("solana-kat/label-upper-case", "label-upper-case", "solana", k(TAG, h(b"SOLANA\0", i), z)),
    ]
    negs = []
    for name, mistake, f, wrong in mistakes:
        assert wrong != chain_uid_family(f, i), mistake
        negs.append({"name": name, "mistake": mistake, "family": f, "identity": "0x" + i.hex(), "wrongChainUid": wrong})
    return {
        "description": (
            "NET-ALL-22, non-EVM: chain_uid = chain_uid(sha256(label || 0x00 || identity), 0), label the family id "
            "(soroban, solana, near, algorand, sui, cosmos, aptos, ton), identity the family's raw bytes as 0x hex. Checked "
            "only through the family helper (scaas_ua::chain_uid_family, deploybook.chain_uid_family): a positive row's "
            "word is chainUid; a negative row's word for its family and identity is not wrongChainUid."
        ),
        "positive": len(rows),
        "negative": len(negs),
        "rows": rows,
        "negatives": negs,
    }


def main():
    for (g, n), want in LITERALS.items():
        assert chain_uid(g, n) == want, (g, n)
    by_key = {r["key"]: r for r in deploybook.rows()}
    rows = []
    for key in TABLE:
        r = by_key[key]
        g = r["genesisHash"].lower()
        rows.append({"name": key, "genesisHash": g, "chainId": w(r["chainId"]), "chainUid": chain_uid(g, r["chainId"])})
    for name, n in WIDTH:
        rows.append(
            {"name": name, "genesisHash": TEST_GENESIS, "chainId": w(n), "chainUid": chain_uid(TEST_GENESIS, n)}
        )
    rows.append({"name": "zero-genesis", "genesisHash": w(0), "chainId": w(22779), "chainUid": chain_uid(w(0), 22779)})
    pos = {r["name"]: r for r in rows}
    negs = []
    for mistake, f in MISTAKES.items():
        r = pos[ON.get(mistake, "scaas-testnet")]
        g, n = b(r["genesisHash"]), int(r["chainId"], 16)
        wrong = f(g, n)
        assert wrong != r["chainUid"], mistake
        negs.append(
            {
                "name": f"{r['name']}/{mistake}",
                "mistake": mistake,
                "genesisHash": r["genesisHash"],
                "chainId": r["chainId"],
                "wrongChainUid": wrong,
            }
        )
    out = {
        "description": (
            'NET-ALL-22: chain_uid = keccak256("scaas.chain-uid.v1" || genesisHash || uint256(chainId)). Written by '
            "gen_chain_uid.py; every value 0x + 64 hex digits, chainId the 32-byte big-endian word. A reader checks every "
            "row: a positive row's word is chainUid; a negative row's word for its inputs is not wrongChainUid (the word of "
            "the named mistake)."
        ),
        "positive": len(rows),
        "negative": len(negs),
        "rows": rows,
        "negatives": negs,
        "family": family_section(),
    }
    text = json.dumps(out, indent=2) + "\n"
    path = os.path.join(HERE, "chain_uid.json")
    if sys.argv[1:2] == ["--check"]:
        path = sys.argv[2] if len(sys.argv) > 2 else path
        have = open(path).read()
        if have != text:
            pairs = zip(have.splitlines(), text.splitlines())
            n = next((i for i, (x, y) in enumerate(pairs, 1) if x != y), "the last")
            sys.exit(f"gen_chain_uid.py --check: FAIL {path} is not the generator's output (line {n})")
        print(f"gen_chain_uid.py --check: ok ({len(rows)} positive, {len(negs)} negative)")
        return
    if sys.argv[1:]:
        sys.exit(f"gen_chain_uid.py: unknown argument {sys.argv[1]!r} (only --check [FILE])")
    with open(path, "w") as f:
        f.write(text)
    print(f"chain_uid.json: {len(rows)} positive, {len(negs)} negative")


if __name__ == "__main__":
    main()
