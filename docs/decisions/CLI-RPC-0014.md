### CLI-RPC-0014 — Arweave uploads: the same signed item to a bundler list, no keys, never final
- old: — · status: current · owner: no · date: 2026-11-21 · normative: clients/scaas-rpc.md#CLI-RPC-0014 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0014).) `upload(item, paid_by)` parses the header within bounds (types 2, 3, 4), computes the id locally, posts the same bytes; a receipt for another id is a refusal; HTTP 402 is `PaymentRequired`; merged as CLI-RPC-0008; `paid_by` sent as `x-paid-by` to that bundler only.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** CLI-RPC-0008's send rule; a Turbo receipt is acceptance, not retrieval (controller call C11).
**Cost if wrong.** A bundler receipt for other bytes taken as an upload.
**Source.** [spec](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md) and its [plan](../superpowers/plans/2026-11-21-avax-polkadot-arweave.md); owner rulings and controller calls in [ARCH-POS-0019](ARCH-POS-0019.md) and [ARCH-POS-0020](ARCH-POS-0020.md).
Change (2026-11-21, the spec's revision 2 after Fable's review; controller call, ARCH-POS-0020 C20; owner: no): settlement read through CLI-RPC-0013's `settled`; the crate re-sends nothing, the SDK's bounded re-post being the one exception to CLI-RPC-0008 (review F4, F14).
