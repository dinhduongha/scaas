### CLI-SGN-0018 — Device binding relaxes nothing
- old: R256 · status: current · owner: no · date: 2026-10-06 · normative: clients/signers-clientkeys.md#CLI-SGN-0018 · superseded-by: —

**Rule.** Device binding relaxes nothing.
**Why.** WebCrypto keys are not hardware-backed on Chromium and Firefox (the key bytes sit in the chain profile's IndexedDB files), so the gain is narrow and the claims must stay honest.
**Source.** [history/specs/2026-10-06-signers-followups.md](../history/specs/2026-10-06-signers-followups.md) line 144.
