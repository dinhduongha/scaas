#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The constructor arguments of an OpenFactory token release, from its deploy transaction (verify-blockscout.sh; pqz-pool L2
review G-5): `OpenFactory._deploy` creates `initcode ‖ abi.encode(factory, implArgs)`, both in the call's data.
usage: release_tail.py <factory>   the input of `deployTokenImplementation` on stdin; prints `<kind> <version> <tail hex>`.
Another call is refused by name (exit 1): a release sent through another contract has its input elsewhere. UNAUDITED."""

import re
import sys

# deployTokenImplementation(uint8,uint64,uint16,bytes,bytes,bytes32)
SELECTOR = "8a69f76c"


def tail(factory, data):
    """(kind, version, `abi.encode(factory, implArgs)` as hex without 0x) of the release call `data`."""
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", factory):
        raise SystemExit(f"RELEASE_TAIL: not an address: {factory}")
    h = data.strip().removeprefix("0x").lower()
    if h[:8] != SELECTOR:
        raise SystemExit(f"RELEASE_TAIL: not a deployTokenImplementation call (selector 0x{h[:8]})")
    b = bytes.fromhex(h[8:])

    def word(at):
        if at + 32 > len(b):
            raise SystemExit("RELEASE_TAIL: the call's data is cut short")
        return int.from_bytes(b[at : at + 32], "big")

    at = word(4 * 32)  # implArgs, the fifth argument
    n = word(at)
    args = b[at + 32 : at + 32 + n]
    if len(args) != n:
        raise SystemExit("RELEASE_TAIL: the call's data is cut short")
    enc = int(factory, 16).to_bytes(32, "big") + (64).to_bytes(32, "big") + n.to_bytes(32, "big")
    return word(0), word(32), (enc + args + bytes(-n % 32)).hex()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(*tail(sys.argv[1], sys.stdin.read()))
