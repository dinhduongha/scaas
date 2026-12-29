### CTR-PQV-0009 — `PqVault` `createItems`: one signature over a list of items, sized by the client to its chain
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0009 · superseded-by: —

**Rule.** Owner 2026-11-17, V6: a batch entry point, its own operation, the EIP-712 struct holding the items; each item of one vault, epoch and author; the client keeps `(regular + state) × 1.05` within the block gas limit (EIP-8037) and regular under 2^24 where EIP-7825 applies.
**Why.** One verifier run per batch: a 500-item import ≈ 0.8 G gas against ≈ 1.95 G one record each (FN-DSA-512, research §8.2).
**Cost if wrong.** A batch over the chain's limits fails whole; the client re-sizes it.
**Source.** owner 2026-11-17 (V6); spec `superpowers/specs/2026-11-17-pqvault.md` §5.8. Status: SPECIFIED.
