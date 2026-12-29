### CTR-ZTH-0019 — Configurable client BSGS plus device balance cache
- old: RS-NV64-2, ZL:D4, ZL:D5 · status: current · owner: yes · date: 2026-10-07 · normative: contracts/zether.md#CTR-ZTH-0019 · superseded-by: —

**Why.** Client BSGS is configurable and a device balance cache avoids repeated discrete logs.
**Cost if wrong.** A fixed BSGS table either wastes memory or fails on large balances.
**Source.** `history/specs/2026-10-03-zether-design.md:644`, `history/specs/2026-10-05-zether-limits.md:16`, `history/specs/2026-10-05-zether-limits.md:17`
Change (2026-12-02, core L0 review 2026-12-02; the review table and work order approved by the owner 2026-12-02; M12, text only): the reader `zether-read-balance` is described as built: it decrypts only a ciphertext it rebuilt from storage words read under the reading-layer requirements of the no-decryption-oracle spec, from the holder's named nodes (ARCH-POS-0015: failover, or `--rpc-agree`), or the holder's cache box; a pasted ciphertext (`--ct`) only under `hazmat`; the retired `eth_call` / `"verified"` model is gone.
