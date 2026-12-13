### NET-APT-0003 — Account keys, origins, three admin paths
- old: RS11-3 · status: current · owner: no · date: 2026-10-07 · normative: networks/aptos.md#NET-APT-0003 · superseded-by: —

**Rule.** An Aptos Account holds ≤ 8 ed25519 and WebAuthn P-256 keys and ≤ 8 origins; the first key must match the owner's live authentication key; three administration paths.
**Why.** Checking the first key against the owner's live authentication key stops an attacker from opening the victim's Account first with a wrong key. Rotating the native wallet key never touches the Account's keys, so several keys and a guardian with a 2-day delay keep the Account from being bricked.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 22.
