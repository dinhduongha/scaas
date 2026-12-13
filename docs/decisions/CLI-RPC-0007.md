### CLI-RPC-0007 — Every answer is bounded by length and depth before it is decoded
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-rpc.md#CLI-RPC-0007 · superseded-by: —

**Rule.** (Summary; normative [scaas-rpc.md](../clients/scaas-rpc.md#CLI-RPC-0007).) Chunked read to the call's cap (16 MiB default), the EVM providers' answers included through the crate's own transport under alloy; a flat depth scan (64), then one parse; family binary decoders keep their caps; an oversized or deep answer is the endpoint's failure; a log range in at most about 25 requests.
**Status.** BUILT for EVM (plan T2, T4: through `EvmPool`'s bounded transport) and for the Hedera, Soroban, Solana, NEAR, Algorand, Aptos, Sui, Cosmos and TON family clients (T14–T22). UNAUDITED.
**Why.** An unbounded decode of an endpoint's answer can exhaust memory or the stack of the whole process. 16 MiB is the reference reader's `MAX_ANSWER`; the depth scan is `ua-rs`'s, exposed as `depth_within` (CLI-RPC-0050). Fable F5: alloy's `connect_reqwest` reads the whole body.
**Cost if wrong.** One hostile endpoint stops every chain the process serves.
**Source.** Fable review 2026-11-17 F5, F20; [spec](../superpowers/specs/2026-11-17-scaas-rpc.md) §5.2, §7; the adapter survey of 2026-11-17 (spec §5.3).
