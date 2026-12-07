### CTR-PQV-0004 — `PqVault` ids hash the signer and a nonce; nonces are per-scope bitmaps: vault, epoch, item
- old: — · status: current · owner: no · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0004 · superseded-by: —

**Rule.** Controller call: `vaultId`, `epochId`, `itemId`, `batchId` hash a `scaas/pqvault/v1/…` tag, the scope's ids and the signer's nonce; three scopes, vault `(creator)`, epoch `(vaultId, author)` for rekeys, leaves and removals, item `(vaultId, author)` for items, edits and batches; bitmaps as PqChat's (any order, never locked, checked after the signature).
**Why.** PqChat's scheme, reviewed; a batch and its items share one scope so their ids never collide.
**Cost if wrong.** A client reusing a nonce loses that record (`PqVaultNonceUsed`) and signs again.
**Source.** controller, 2026-11-17; spec `superpowers/specs/2026-11-17-pqvault.md` §5.3. Status: SPECIFIED.

Change (controller, 2026-11-17, the Fable review r2 of 2026-11-17 (`scratchpad/pqvault-review/20261117-17-fable-fable-high-spec-r2.md`, kept outside the tracked files), finding R5; status: SPECIFIED): old, `vaultId = keccak256(tag, creator, nonce)`; new, `vaultId = keccak256(tag, creator, nonce, mode, homeChain, homeVaultContract)`, so vaults of one creator and nonce in other modes or at other homes have other ids (and so do their epochs and items); a client draws the creation nonce as 64 random bits. Why: ids that coincide across modes and homes left replay safety resting on one mode read, and a public mode-0 record replayed as a replica could burn a nonce the user picks for a mode-1 vault.
