### CLI-SGN-0043 — The UA KEM key is derived per UA and version; only `ss` reaches a caller
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/signers-clientkeys.md#CLI-SGN-0043 · superseded-by: —

**Why.** Derivation (Q2) lets a user restore the key from the phrase like every other key, and makes CTR-UA-0032's one-key-per-version rule hold by construction. `ss` to callers (Q6): a client core builds its own wrap KEK from it while `dk` and `sk_X` stay inside. `be64 version`: owner 2026-11-05.
**Cost if wrong.** A deleted version can be regenerated, so deleting it bounds nothing; an owner who wants that needs a random key in the vault. The handle is a decapsulation oracle, so a binding must not expose it to page scripts.
**Status.** BUILT: clientkeys T1b `f770b6b6`, vectors `kem.json`; `ua-rs` T7 `4629d4fa`; ACVP ML-KEM-1024 and RFC 7748 (T1c `68c585e4`). UNAUDITED.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §6.1, §6.2, §14 Q2, Q6.
Change (2026-12-16, zether-pool L3 Task 27; status: BUILT on branch `zether-pool-l3-build`, Task 9 `d71740420`, UNAUDITED): the pool's payment KEM key ([ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054)) uses this scheme from ZAP-0054's own seed path; the `KemHolder` restriction is lifted for that key only, the chat KEM key keeps it.
Change (2026-12-24, pqz-pool L3 Task 25; status: BUILT, Task 4 `e6f6d2d56`, UNAUDITED): payment KEM family 2 (`pqz-pool`) is built on the same path; the rows are `pqz-pool/<set>/seeds.json`.
