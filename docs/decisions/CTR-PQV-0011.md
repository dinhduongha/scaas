### CTR-PQV-0011 — Every `PqVault` write is relayable by anyone, with a fee of 0 too
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0011 · superseded-by: —

**Rule.** The owner's rule that every state-changing write is relayable, fee 0 too, applied to `PqVault`: no record carries a fee, deadline or submitter; seven signed writes and the unsigned `addVaultWraps`, whose relay policy is the node's.
**Why.** The subject signs; a relayer can refuse or delay, never forge or alter.
**Cost if wrong.** An unsigned write may find no relayer; its sender submits it itself.
**Source.** the rule of 2026-10-20 (every `mtx*` write relayable), CTR-CHAT-0019's precedent; spec `superpowers/specs/2026-11-17-pqvault.md` §5.13. Status: SPECIFIED.
