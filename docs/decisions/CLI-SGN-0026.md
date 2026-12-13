### CLI-SGN-0026 — One connector implementation in clientkeys
- old: R266 · status: current · owner: yes · date: 2026-10-06 · normative: clients/signers-clientkeys.md#CLI-SGN-0026 · superseded-by: —

**Rule.** One connector implementation in clientkeys, shared by the app and every portal.
**Why.** Owner decision; the existing connectors were tested but never wired into a flow.
**Cost if wrong.** clientkeys gains browser glue. SPECIFIED (as built, the portal connectors are seven node-tested scripts that nothing loads; the portal's payment script is EVM only — EIP-6963, EIP-1193 fallback, the WalletConnect seam, `eth_signTypedData_v4`, the `wallet_kind` hint — and reads `start.typed_data.message.validUntil`, which a non-EVM start lacks; the issuer side is already family-ready: `{family, valid_until, payload_hex, digest, …terms}` plus `public_key`).
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 254.
