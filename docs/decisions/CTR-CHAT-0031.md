### CTR-CHAT-0031 — `PqChat` topics: the views return each version's nonce
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: contracts/pqchat.md#CTR-CHAT-0031 · superseded-by: —

**Rule.** Owner 2026-11-27 (G5): `entryOf` and `entryRows` return the latest version's `nonce`, `versionAt` that version's, so the typed digest of any version, the `contentHash` a `ref` may pin (CTR-CHAT-0016), is rebuilt from state.
**Why.** Without the nonce a pinned `contentHash` could not be checked (`pqchat-core` reported `HashUnchecked`).
**Cost if wrong.** A view only.
**Source.** owner 2026-11-27; research §1, §8. It replaces the owner's Change of 2026-11-22 under CLI-PQC-0008 that left the nonce view for the release after the audit: the view is in this release, before the 8b-6 reset. Status: BUILT on branch `pqchat-g125` (EVM; `pqchat-core` decodes it), UNAUDITED; the digest check in `pqchat-core`'s `resolve_ref` is not built yet (`HashUnchecked` stays).
