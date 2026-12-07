### CTR-GEN-0002 — Value-holding programs immutable from deploy
- old: CR-R3-11, UD:§20.2, owner:2026-10-07:immutable · status: current · owner: yes · date: 2026-10-07 · normative: contracts/README.md#CTR-GEN-0002 · superseded-by: —

**Why.** Users can verify once what a program does and rely on it forever; an upgrade key is an admin key over every balance. Rejected alternatives: UUPS/ERC-1822 proxies "for all contracts", `ReentrancyGuardUpgradeable` + an admin `Pausable` on every function, and "delegate to share code, support many versions": versions are new implementations behind immutable clones, and a registry must never be upgradeable.
**Cost if wrong.** A bug is permanent for that deployment; the remedy is a new deployment plus voluntary migration, so audits and the deploy gate must precede real funds.
**Source.** `history/specs/2026-10-03-blockchain-round3-design.md:714`, `research/_USER-DECISIONS.md:1140`, `history/SCaaS-2026-10-07.md:40`. Owner, for the Aptos, Sui and Solana programs: immutable as soon as deployed.
