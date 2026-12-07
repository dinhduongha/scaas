### CLI-PQV-0019 — PqVault `file` items on Arweave before the pre-freeze tag; the item signed only after one gateway read passed
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: clients/pqvault-core.md#CLI-PQV-0019 · superseded-by: —

**Rule.** (Summary; normative [pqvault-core.md](../clients/pqvault-core.md#CLI-PQV-0019).) PqVault's `file` items are built on
Arweave before the pre-freeze tag, as spec 2026-11-21-avax-polkadot-arweave §7.10 (C14) states: the SDK's `seal_for_arweave`,
`upload_file`, `fetch_file` and `open_file` with PqVault's app root key; the item naming the object is signed only after one
gateway read passed the `ctSha256` check; files are fetched on the user's action only. O4 stays: no Arweave message store kind.
**Status.** BUILT, UNAUDITED (branch `pqvault-files`).
**Why.** A vault holds documents too large for the 16 KiB item; one upload path for PqChat and PqVault.
**Cost if wrong.** A vault item naming an object nobody can read, or a file fetched before the user asked.
**Source.** Owner ruling 2026-11-28 (relayed by the coordinator); [C14](../superpowers/specs/2026-11-21-avax-polkadot-arweave.md).
