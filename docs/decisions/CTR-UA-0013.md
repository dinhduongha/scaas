### CTR-UA-0013 — No key rotation inside a UA
- old: R302, RS2-9, UA:Q1 · status: current · owner: yes · date: 2026-10-06 · normative: contracts/accounts.md#CTR-UA-0013 · superseded-by: —

**Why.** A UA is immutable: new key data is a new UA; rotation moves funds. A rotatable policy kind was rejected for v1 because it brings back an admin-like mutable record.
**Cost if wrong.** Membership changes of a corporate `msig` require moving funds (superseded for `msig` by CTR-UA-0044, below).
**Source.** `history/specs/2026-10-06-universal-account-design.md:202`, `history/specs/2026-10-03-zether-design.md:597`, `history/specs/2026-10-06-universal-account-design.md:1385`
Change (2026-11-06, owner rulings O1–O7, R1–R6; group 3g, CTR-UA-0042): **the PQZ key attribute is versioned, not rotated in place.** The UA stays immutable (no key rotation inside a UA); its PQZ key gains versions v ≥ 1, each added once and never replacing an earlier one, and the holder migrates its balance to the new version. Status: BUILT on EVM (T51 `3f80f072`, T54).
Change (2026-11-14, owner, TODO 3ze, [CTR-UA-0044](CTR-UA-0044.md)): **an `msig`'s members change in place**: the id stays the first structure's, a quorum disables and appends slots per registry, no funds move. Single keys keep this rule. Status: BUILT on EVM (branch `msig-members`).
