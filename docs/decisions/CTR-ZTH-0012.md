### CTR-ZTH-0012 — No AEAD memo; client decrypts by BSGS
- old: RS2-13 · status: current · owner: no · date: 2026-10-05 · normative: contracts/zether.md#CTR-ZTH-0012 · superseded-by: —

**Why.** No AEAD memo: the client decrypts balances itself with BSGS, so no extra ciphertext format needs securing.
**Cost if wrong.** A memo would be a second encryption to audit and key-manage.
**Source.** `history/specs/2026-10-03-zether-design.md:603`
