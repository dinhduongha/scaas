#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""chain-uid-derived T3 (spec 2026-12-02-chain-uid-derived §5): the one-time rewrite of chain-uids.json to the derived word.
Each row gains `genesisHash` (its old `chainUid`, block 0's hash) and its `chainUid` becomes the word that
`deploybook.py chain-uid <genesisHash> <chainId>` prints (the command itself, run per row; no hand edit); the kind lists
and their notes go; `description`, `method` and `privateNote` say what each field is. The same words go into
src/chains/<key>/README.md. Run once from smartcontracts/evm on a table without `genesisHash`; a second run refuses.
  python3 -I script/chainuid/migrate_table.py"""

import json
import re
import subprocess
import sys

T = "chain-uids.json"


def derived(g, cid):
    out = subprocess.run(
        [sys.executable, "-I", "script/deploybook.py", "chain-uid", g, str(cid)],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


def main():
    t = json.load(open(T))
    if any("genesisHash" in r for r in t["chains"]):
        sys.exit("chain-uids.json already carries genesisHash: nothing to migrate")
    for i, r in enumerate(t["chains"]):
        g = r["chainUid"].lower()
        row = {}
        for k, v in r.items():
            if k == "chainUid":
                row["genesisHash"] = g
                row["chainUid"] = derived(g, r["chainId"])
            else:
                row[k] = v
        t["chains"][i] = row
    for k in ("homeChainKinds", "otherKinds", "otherKindsNote", "homeChainKindsNote"):
        t.pop(k)
    t["description"] = (
        "Live EVM chains (and Hedera) queried from public RPCs; each value matched on two sources unless noted. Per row: "
        "genesisHash is block 0's hash as the chain's EVM RPC reports it (eth_getBlockByNumber 0x0), and chainUid is "
        'the chain\'s chain_uid, keccak256("scaas.chain-uid.v1" || genesisHash || uint256(chainId)) (NET-ALL-22), '
        "written by `python3 -I script/deploybook.py chain-uid <genesisHash> <chainId>`, never by hand "
        "(CHAIN_UID_DERIVATION). One chainUid identifies one chain: ETH/ETC and Avalanche/Fuji share a genesisHash and "
        "get two words."
    )
    t["method"] = (
        'eth_chainId + eth_getBlockByNumber("0x0").hash = genesisHash (a row\'s note names another source); chainUid '
        "derived from both (deploybook.py chain-uid)"
    )
    t["privateNote"] = (
        "NET-ALL-25: every row's `private` is true for a chain SCaaS runs (its genesis carries a unique extraData nonce, "
        "and its genesisHash is in no other row, whatever that row's chain id: CHAIN_UID_PRIVATE), false for a public "
        "chain (public chains may share a genesisHash; their chain ids give them two chainUid words). No two rows share "
        "a chainUid (CHAIN_PAIR_TAKEN)."
    )
    with open(T, "w") as f:
        json.dump(t, f, indent=2)
        f.write("\n")
    for r in t["chains"]:
        p = f"src/chains/{r['key']}/README.md"
        try:
            s = open(p).read()
        except FileNotFoundError:
            continue
        if "chain_uid" not in s:  # gnosis-mainnet's page names no chain_uid
            continue
        old = re.compile(
            r"chain id \*\*(\d+)\*\*, chain_uid\n`(0x[0-9a-f]{64})`, network `(\w+)`\. A chain is \(chainId, chain_uid\) "
            r"\(NET-ALL-22\)\."
        )
        m = old.search(s)
        if m:
            assert int(m.group(1)) == r["chainId"] and m.group(2) == r["genesisHash"], p
            s = old.sub(
                f"chain id **{r['chainId']}**, genesis hash\n`{r['genesisHash']}`, chain_uid `{r['chainUid']}` "
                f"(derived, NET-ALL-22), network `{m.group(3)}`.",
                s,
            )
            s = s.replace(
                ": the chain id separates them (NET-ALL-25)",
                ": their chain ids give them two chain_uid words (NET-ALL-22)",
            )
        elif r["key"] == "scaas-testnet":
            old = "`0x4fae5254…1ab2` from that reset (`chain_uid`, computed,"
            assert old in s, p
            s = s.replace(
                old,
                f"`{r['genesisHash'][:10]}…{r['genesisHash'][-4:]}` from that reset, chain_uid "
                f"`{r['chainUid'][:10]}…{r['chainUid'][-4:]}` (derived, NET-ALL-22; computed,",
            )
        else:
            sys.exit(f"{p}: no chain_uid line in the known form")
        open(p, "w").write(s)


if __name__ == "__main__":
    main()
