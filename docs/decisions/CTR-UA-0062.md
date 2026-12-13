### CTR-UA-0062 — Verify-only equivalence modulo gas, never laxer, every difference to the owner
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0062 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0062).) Same verdict as the holder's path for the same key, message and signature with enough gas; any difference stops that kind's verify-only deploy and goes to the owner with its rows; eligibility needs the kind's edge-class list with vectors and a mutant per class; tests (a) – (f) and the form-1 layout equality.
**Status.** BUILT for ML-DSA (`6c558f1dd`, `de05b0789`); no difference found. The ACVP / Wycheproof rows and the verdicts on a real precompile run in the deploy's differential probe (`53d4ad79d`). UNAUDITED.
**Why.** Gen 2 is never laxer than the holder (owner R5).
**Cost if wrong.** A missed edge class lets a precompile accept a malleated or forged signature in every consumer bound to that generation.
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058) (R5, P1).

Controller calls (owner auto-run 2026-11-19, not owner rulings): the ACVP and Wycheproof sets carry no `ua_msg` framing, so they are not in the forge suite (against the stand-in they would compare the holder's code with itself); §7 (c) on KAT keys needs their PoP, which the vectors do not carry, so the routing per entry is covered by `UARegistryVerifyOnly.t.sol`.
