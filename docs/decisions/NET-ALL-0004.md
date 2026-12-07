### NET-ALL-0004 — One WebAuthn grammar for every family
- old: CR-R3-1(grammar), RS4-2 · status: current · owner: no · date: 2026-10-07 · normative: networks/README.md#NET-ALL-0004 · superseded-by: —

**Rule.** One WebAuthn rule and one bounded `clientDataJSON` grammar for every family.
**Why.** Verifiers had drifted apart: on Cosmos any page that could get an assertion for the rpId (a sibling subdomain, a related origin, a delegated iframe) could sign any operation, GRAM accepted any origin extending the stored one as a prefix, and elsewhere a cross-origin iframe yields assertions that carry the relying party's origin.
**Cost if wrong.** Cosmos dev passkey addresses change.
**Source.** [history/specs/2026-10-03-blockchain-round3-design.md](../history/specs/2026-10-03-blockchain-round3-design.md) line 630; [history/plans/2026-10-03-r3-passkey-seed.md](../history/plans/2026-10-03-r3-passkey-seed.md) line 15.
