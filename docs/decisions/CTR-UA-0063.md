### CTR-UA-0063 — Verify-only adds no message form: no cross-generation replay
- old: — · status: current · owner: no · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0063 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0063).) `ua_msg` names no registry or generation; `uaAuthDigest` is signed only by native ids and native `msig` members, never verify-only; the portable digests name no registry.
**Status.** Holds on the code (no change).
**Why.** The review checked the message forms against the code.
**Cost if wrong.** A message form that named the generation would split signatures between generations.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (§8, follows from the code).
