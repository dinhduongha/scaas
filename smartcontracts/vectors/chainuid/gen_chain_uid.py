#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""NET-ALL-22 KAT: writes chain_uid.json beside this file (spec 2026-12-02-chain-uid-derived §3).
  python3 -I smartcontracts/vectors/chainuid/gen_chain_uid.py      a second run leaves `git diff` empty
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
from deploybook import CHAIN_UID_TAG as TAG, chain_uid, keccak256  # noqa: E402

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


def main():
    for (g, n), want in LITERALS.items():
        assert chain_uid(g, n) == want, (g, n)
    by_key = {r["key"]: r for r in deploybook.rows()}
    rows = []
    for key in TABLE:
        r = by_key[key]
        g = r["chainUid"].lower()  # the raw genesis hash until the table carries genesisHash (plan T3)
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
    }
    with open(os.path.join(HERE, "chain_uid.json"), "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"chain_uid.json: {len(rows)} positive, {len(negs)} negative")


if __name__ == "__main__":
    main()
