#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The precompile path's verify gas row (fndsa-precompile FP-11; CTR-UA-0065): the SDK's per-chain row keyed by chain (the
table it goes in), registry address and signer kind, `line.path` `precompile`; the unkeyed row stays the Solidity figure,
so an `off` registry on the same chain is never under-quoted. A row is published only when the named registry's
`verifierOf(kind)`, read on chain through the node list (ARCH-POS-0015; pq_verifiers.read: one pinned block, a failover
restarts the read), equals the measured wrapper; a difference refuses the row by name (GAS_ROW_CROSSED). No row from a
local run (GAS_ROW_LOCAL). No gas figure in SDK code: the row is release data.
  python3 -I script/onchain/gas_rows.py <rpc>[,<rpc>…] <chain key> <registry> <kind> <wrapper> <gas> <sig bytes>
prints the row (JSON) or the refusal. UNAUDITED tooling."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import forkcheck as F  # noqa: E402
import pq_verifiers as PV  # noqa: E402

VERIFIER_OF = "8bfa25cf"  # verifierOf(uint16)
LOCAL = ("local-", "anvil")


class RowError(Exception):
    pass


def verifier_of(nodes, registry, kind):
    """`registry.verifierOf(kind)` at one pinned block through the node list."""

    def body(call, tag, head):
        r = call("eth_call", [{"to": registry, "data": "0x" + VERIFIER_OF + f"{kind:064x}"}, tag])
        return {"verifier": "0x" + F.data(r)[-40:]}

    try:
        return PV.read(nodes, False, body)["verifier"]
    except SystemExit as e:
        raise RowError(f"GAS_ROW_READ: {e.code}") from None


def keyed_row(nodes, chain_key, registry, kind, wrapper, gas, sig_bytes):
    if chain_key.startswith(LOCAL):
        raise RowError(f"GAS_ROW_LOCAL: {chain_key} is a local run; no row is published from it")
    got = verifier_of(nodes, registry, kind)
    if got.lower() != wrapper.lower():
        raise RowError(
            f"GAS_ROW_CROSSED: registry {registry} answers verifierOf({kind:#06x}) = {got}, not the measured wrapper {wrapper}"
        )
    return {
        "signer": kind,
        "gas": gas,
        "sig_bytes": sig_bytes,
        "margin": 0,
        "per_item": None,
        "line": {"registry": registry.lower(), "path": "precompile", "depth": 0, "write": False},
    }


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) != 7:
        sys.exit(__doc__)
    try:
        row = keyed_row(
            [F.http_node(u) for u in a[0].split(",") if u], a[1], a[2], int(a[3], 0), a[4], int(a[5]), int(a[6])
        )
    except RowError as e:
        sys.exit(f"[gas-rows] FAIL {e}")
    print(json.dumps(row))
