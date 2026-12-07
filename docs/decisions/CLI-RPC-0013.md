### CLI-RPC-0013 — Arweave reads: a gateway list, the caller's check, every attachment read feeds a decryption
- old: — · status: current · owner: no · date: 2026-11-21 · normative: clients/scaas-rpc.md#CLI-RPC-0013 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0013).) Gateways as CLI-RPC-0002 lists, identity by `GET /info`; `data(id, len, purpose, check)` streamed within the exact length, an announced other length refused unread, no `Range`, a per-platform cap, a body failing the check is that gateway's failure; failover or strict majority by SHA-256; discovered gateways never alone (CLI-RPC-0006); `status` by GraphQL, bounded; `settled` = a strict majority of at least two gateways of different operators, a block at least `depth` below the tip, and the bytes read back.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** ARCH-POS-0015 applied to gateways; the check is cheap (controller call C12).
**Cost if wrong.** A gateway serving chosen bytes to a decryption, or an unbounded body.
**Source.** [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) and its [plan](../superpowers/plans/2026-11-21-avax-polkadot-arweave.md); owner rulings and controller calls in [ARCH-POS-0019](ARCH-POS-0019.md) and [ARCH-POS-0020](ARCH-POS-0020.md).
Change (2026-11-21, the spec's revision 2 after Fable's review; controller call, ARCH-POS-0020 C16, C17; owner: no): old, `data(id, max_bytes, …)` read to the bound and "settled" when one gateway shows a block height under the list's policy (failover by default); new, the exact length streamed and the platform cap (review F5), and settlement by agreement, depth and the bytes, so the threat table and this rule agree (review F4).
