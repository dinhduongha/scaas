### CTR-PQV-0010 — `PqVault` recovery from state alone through paged, bounded views
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0010 · superseded-by: —

**Rule.** Owner 2026-11-17, V1 (state-only recovery, as CTR-CHAT-0014): `vaultsOf`, `vaultOf`, `epochsOf`, `latestEpoch`, `epochOf`, `wrapAt`, `itemsOf`, `itemOf`, `versionAt`, `latestRange`, `batchOf`; pages never revert and are clamped.
**Why.** A new device needs only the seed (and the passphrase) and the chain.
**Cost if wrong.** A reader trusts its RPC nodes for completeness; ARCH-POS-0015 lists and the highest version seen bound the damage.
**Source.** owner 2026-11-17 (V1); spec `superpowers/specs/2026-11-17-pqvault.md` §5.9. Status: SPECIFIED.
