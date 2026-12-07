### CTR-UA-0015 — Registry is monotonic and admin-free
- old: R304 · status: current · owner: no · date: 2026-10-06 · normative: contracts/accounts.md#CTR-UA-0015 · superseded-by: —

**Why.** A monotonic, admin-free registry lets tokens rely on a record forever and nobody can repoint a key. Rejected: the early shared-registry sketch (`SchnorrPublicKey {x, y}`, `register(x, y, sig)`, `schnorrAddress = keccak256(abi.encodePacked(x, y))`) — corrected to kind-tagged ids, a PoP with domain tag, chain and registry, on-curve and subgroup checks, and no upgrade path.
**Cost if wrong.** A compromised derived key is handled like a compromised EOA: move funds.
**Source.** `history/specs/2026-10-06-universal-account-design.md:215`
Change (2026-11-06, group 3g, CTR-UA-0042): **the later additive writes are per key version.** Old: "a PQZ key to a record without one (`setPqzKey`, once)", "the PQZ proof (`storePqzPop`)". New: `setPqzKey(ua, version, …)` adds each `(ua, version)` once and `storePqzPop(ua, version, pqzPop)` the proof of a version; nothing is changed or removed, so the registry stays monotonic. Status: BUILT on EVM (T51 `3f80f072`, T54).
