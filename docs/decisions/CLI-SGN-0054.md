### CLI-SGN-0054 — The caller's half of the guard on raw native signing
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/signers-clientkeys.md#CLI-SGN-0054 · superseded-by: —

**Rule.** (Summary; normative [signers-clientkeys.md](../clients/signers-clientkeys.md#CLI-SGN-0054).) A raw digest or message is signed only when the caller built it in-process from a transaction of named fields, showed the decoded transaction first, never with a UA key or SCaaS kind, never an EVM transaction hash or 7702 authorization raw, one key per network; an off-chain message only inside the chain's own envelope.
**Status.** SPECIFIED: a documented obligation of every caller; the library half, CLI-UAL-0044, is BUILT. UNAUDITED.
**Why.** TODO 8c (5), owner 2026-11-17: the preimage only from a transaction the app built in-process, the user reviews the decoded transaction first, raw signing only on native keys. A library cannot see where its bytes came from, so this half is the caller's. Controller clause (CLI-UAL-0063): item (5), off-chain messages only inside the chain's envelope (ed25519 and sr25519 have no domain separation of their own).
**Cost if wrong.** A blind signature over a preimage someone else chose authorizes a transfer the user never saw.
**Source.** TODO 8c (5); CLI-SGN-0040; [native spec](../superpowers/specs/2026-11-17-ua-rs-native.md) §9; Fable review `20261117-11-fable-fable-high-spec.md` (F1–F24, kept outside the repository; spec §18) F18.
