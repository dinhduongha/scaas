### NODE-GW-0005 — Gateway info route, CORS, error contract
- old: R159(gateway) · status: current · owner: no · date: 2026-10-06 · normative: node/gateway.md#NODE-GW-0005 · superseded-by: —

**Why.** Clients discover what a gateway serves before they sign.
**Source.** [history/specs/2026-10-06-scaas-app-design.md](../history/specs/2026-10-06-scaas-app-design.md) line 113.

Change (2027-01-01, controller calls; owner: no, the owner may override; status: BUILT, UNAUDITED): `GET /v1/gateway` is served, and announces only what the node does. (1) Routes are `op`, `ua-metatx` and, with a venue, `dex` on an EVM chain, `ops` on a family chain; `metatx` never. (2) `max_valid_for_secs` only on a family chain, whose door enforces it. (3) Of the lanes, only the address a DEX order binds. (4) `dex.address` stays until the DEX list is built; `relayer_fee_policy` is gone. (5) `chain_uid` is the word the node derived, on every announced chain; Soroban's from the network id its endpoint named; a family `/v1/ops` refuses is not announced. (6) A chain read once in the process stays announced while its RPC is down; one never read is left out ([gateway.md](../node/gateway.md#NODE-GW-0005)).

Change (2027-01-02, review of the above, controller's; owner: no; status: BUILT, UNAUDITED): each market of a venue names its maker and taker fee rates; the announce waits for an identity only, never for the order book; any Soroban endpoint may name the network.
