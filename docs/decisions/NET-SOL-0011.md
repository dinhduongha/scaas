### NET-SOL-0011 — Raw and OCMS v1; passkey b64url digest
- old: RS12-9(formats) · status: current · owner: no · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0011 · superseded-by: —

**Rule.** ed25519 is accepted as a raw message or an off-chain message v1; a passkey challenge is `base64url(digest)`.
**Why.** Off-chain message v1 is the format hardware wallets sign and is recommended when the wallet supports it, with raw messages as the fallback; an 80-byte raw text can never parse as a valid transaction, so the two never collide.
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 708.
