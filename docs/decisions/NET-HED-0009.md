### NET-HED-0009 — HederaMetaToken HIP-632 for 64-byte signatures
- old: R6-2 · status: current · owner: no · date: 2026-10-03 · normative: networks/hedera.md#NET-HED-0009 · superseded-by: —

**Rule.** `HederaMetaToken` verifies a 64-byte signature from an account without code through HIP-632 `isAuthorizedRaw`; a precompile revert means "not authorised"; everything else is `MetaToken`.
**Why.** A 64-byte signature is never ECDSA here (OpenZeppelin 5.2 `tryRecover` takes only 65 bytes) and the precompile itself classifies by length, so the branch is unambiguous; the precompile binds the key to the account from Hedera state, so a public key sent by the client never grants authority.
**Source.** [history/specs/2026-10-03-net-hedera.md](../history/specs/2026-10-03-net-hedera.md) line 291.
