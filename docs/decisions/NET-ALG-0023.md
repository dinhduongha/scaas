### NET-ALG-0023 — Algorand clients: relay_ref target is the app address
- old: — · status: current · owner: no · date: 2026-10-29 · normative: networks/algorand.md#NET-ALG-0023 · superseded-by: —

**Rule.** Task 18 (controller 2026-10-29): digest = sha256 of the full labelled encoding; `relay_ref` target = the
target app's address bytes; `buildRelayFee` needs the target app; nonce 0 enforced; the passkey assertion checks as
NEAR's. An Algorand-side P-256 verify test of `passkeyAssertion` is missing (shared code, NEAR's test covers it).
Status: BUILT (`3ec86cfe`, `1c7344b4`).
**Why.** The router's `ref` names the target by its app address (spec §4.8).
**Cost if wrong.** A client and vector change.
**Source.** near-algorand Task 18 report and review.
