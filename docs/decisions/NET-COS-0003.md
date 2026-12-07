### NET-COS-0003 — Cosmos passkey bound to rpIdHash, origin and UV
- old: CR-R3-1(cosmos-binding) · status: current · owner: yes · date: 2026-10-07 · normative: networks/cosmos.md#NET-COS-0003 · superseded-by: —

**Why.** As built the decoder checks only the UP flag (`ad[32] & 0x01`) and `type`/challenge by substring `contains` (`cosmos/metaop/src/lib.rs:130-148`; `metaop/src/lib.rs:131-144`; no low-s check before `secp256r1_verify`, `cosmos/metaop/src/lib.rs:147`), with no rpIdHash, origin, UV or low-s check, so any page that can obtain an assertion for the rpId (sibling subdomain, related origin, delegated iframe) signs any `MetaOp`. The low-s check closes signature malleability (the digest identity never depended on the signature).
**Cost if wrong.** Cosmos dev passkey accounts change.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 630.
