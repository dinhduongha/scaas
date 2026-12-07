### CTR-ZTH-0043 — Disclosure in a stateless ZetherDisclosure
- old: — · status: current · owner: yes · date: 2026-10-08 · normative: contracts/zether.md#CTR-ZTH-0043 · superseded-by: —

Change (2026-10-27): owner ruling 2026-10-27, C0-3 — `ZetherDisclosure` reads `R` from the token's state (`transferEntry`) for every entry; `verifyTransferAmount(token, entryRef, index, amount, kind, opening)` and `transferCiphertext(token, entryRef, index)` take no `bundles`. Status: **done** (review2 T5, branch `review2-fix`; no `proofSystemId` change: the mode is in `opTag`, the statement is unchanged).

**Why.** `verifyTransferAmount` and `transferCiphertext` move out of the token into one stateless contract (no admin, no upgrade, every token and curve); the token keeps `transferEntry` and the implementation-immutable `disclosure()`. It takes 2,972 B off `ZetherToken`; the challenge binds the token address.
**Cost if wrong.** Left in the token, disclosure keeps it further over EIP-170 (still 4,363 B over after the split); a mutable disclosure contract could change what an opening proves.
**Source.** `history/specs/2026-10-08-zether-multi-recipient-design.md` §2 (Z13), §5, §7.

Change (owner 2026-11-17, [CTR-ZTH-0095](../contracts/zether.md#CTR-ZTH-0095); status: BUILT at `eb05597c8` (set-auditor plan A1-A8; matrix rows A9 `db10fdd09`), UNAUDITED): for `AUDITOR` the contract reads `auditorKeyOf(entryRef)`, the key of the entry's auditor epoch, instead of `auditorKey()`; the other kinds are unchanged. A new deployment, named by each new release's `disclosure()`; nothing deployed is upgraded.
