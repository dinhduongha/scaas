### CTR-PQV-0017 — The PqVault mode: a signed field fixed at creation, two domains, one check, a chain-bound vault at home only
- old: — · status: current · owner: no · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0017 · superseded-by: —

**Rule.** Controller calls (VC21–VC23): `uint8 mode` in `PqVaultCreate` (0 portable, 1 chain-bound; other values `PqVaultShape`), `modes[vaultId] = 1` in state for mode 1; mode 0 in `DS_V` with `salt = keccak256("scaas.pqvault.v1")` through `requirePortableApp`, mode 1 in `DS_B` (`chainId`, `verifyingContract`) through `requireAuthorized`, both under PqVault's app purpose; one internal check for all seven signed writes; a mode-1 vault names this instance as its home; clients create mode 0 unless the user picks mode 1 or the registry lacks `requirePortableApp`.
**Status.** SPECIFIED, nothing built. UNAUDITED.
**Why.** A signed field cannot be flipped; one check keeps the domain choice in one place; ids can coincide across instances, so a wrong mode read could admit a replayed record, which the vectors and mutants guard.
**Cost if wrong.** A mode-1 createVault writes one more slot (97,920 state gas); a mode-0 record type with the `mode` field is a new typehash.
**Source.** controller, 2026-11-17; spec `superpowers/specs/2026-11-17-pqvault.md` §5.2, §5.15.

Change (controller, 2026-11-17, the Fable review r2 of 2026-11-17 (`scratchpad/pqvault-review/20261117-17-fable-fable-high-spec-r2.md`, kept outside the tracked files), findings R5, R10, R11; status: SPECIFIED): the mode is bound into `vaultId` (CTR-PQV-0004's Change); the one check takes the vault from the stored epoch (for an edit, the item) and requires the record's `vaultId` to equal it before reading the mode, with a mutant per write; the clause "or the chain's registry lacks `requirePortableApp`" of the default is withdrawn (mode 1 on the user's choice only), since every registry from the freeze carries the entry and a node's answer must not pick the mode.
