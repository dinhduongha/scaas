### CTR-PQZ-0032 — No version word in a PQZ statement or transcript
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: contracts/pq-zero-knowledge.md#CTR-PQZ-0032 · superseded-by: —

**Rule.** The statement and the transcript carry no key-version word: the statement binds the key bytes; the `proofSystemId` is unchanged; migration confidentiality assumes honest, independent keys.
**Status.** BUILT by absence: the pqz vectors' statements are unchanged (J8, checked by the vectors).
**Why.** A version word would change every relation and need a new `proofSystemId` and a full gate for nothing the key bytes do not already bind.
**Cost if wrong.** Two versions with the same key bytes would be indistinguishable to a proof; closed by the registry's per-UA marker and the token's pairwise `KeyReused`.
**Source.** Owner 2026-11-06; spec `superpowers/specs/2026-11-06-pqz-key-versions.md` §4, §12 (KV-13); research §7.3 (R1: no `keyVersion` in `PqzAuth`).
