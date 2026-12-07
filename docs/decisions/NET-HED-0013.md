### NET-HED-0013 — Mesh sig_kind hedera_ed25519 verified locally
- old: R6-11 · status: current · owner: no · date: 2026-10-07 · normative: networks/hedera.md#NET-HED-0013 · superseded-by: —

**Why.** As built, `sig_kind` is only `eoa`/`erc1271` and `check_evm` returns `Ok` for every non-EOA intent (`mesh/digest.rs:193-195`), so garbage intents force every peer to simulate.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 308.
