### CLI-PQC-0013 — Every read that chooses an encryption key, a recipient or an epoch, or feeds a decryption, is a trusted read
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/pqchat-core.md#CLI-PQC-0013 · superseded-by: —

**Rule.** (Summary; normative [pqchat-core.md](../clients/pqchat-core.md#CLI-PQC-0013).) `kemKeyOf`, `kemKeyAt`, `checkedOf`, `memberAccepted`, `latestEpoch`, `epochsOf`, `childOf`, `removedIn`, the factory listing, the signer's registry record, and the reads of wraps, `sealedInfo`, `messageAt` and `storedRange` are made under `Purpose::FeedsDecryption` (CLI-RPC-0006): never a discovered endpoint alone, a named or default endpoint in a strict-majority group; the recipient key inside the SDK's KEM wrap too; the highest KEM version seen is kept, a lower one refused.
**Status.** SPECIFIED. UNAUDITED.
**Why.** The contract cannot tell that a wrap was made to the registered key, nor that a client sends under the current epoch: one lying endpoint could otherwise choose the key `K` is wrapped to, or keep a client sending under the epoch before a removal.
**Cost if wrong.** A whole session read by whoever answers `kemKeyOf` first.
**Source.** coordinator call K1, 2026-11-17, on Fable's review of `3a5ece097` (K1, P1); the owner may override; a request to the `scaas-rpc` spec to widen CLI-RPC-0006's wording ([spec](../superpowers/specs/2026-11-17-pqchat-core.md) §13).

Change (owner 2026-11-23, CLI-PQC-0015; status: BUILT on branch `pqchat-sigs`, UNAUDITED): `sigStore`, the kept signatures and the leave records (`sessionSig`, `epochSig`, `leaveCount`, `leaveAt`, `leaveSig`, `removalSig`, `messageSig`) are trusted reads too; spec §5 R2 names them.
