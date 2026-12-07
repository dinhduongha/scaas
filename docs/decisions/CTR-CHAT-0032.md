### CTR-CHAT-0032 — `PqChat` has no `fallback`: the 13 tree views are declared in its ABI; the signed-record step is the linked library `PqChatLib`
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: contracts/pqchat.md#CTR-CHAT-0032 · superseded-by: —

**Rule.** Owner 2026-11-27/28 under ARCH-POS-0029:
- **Views and fallback.** `PqChat` implements `IPqChatTreeViews`. Its 13 views are declared in `PqChat`'s ABI and their
  selectors are unchanged. The two caps are constants in `PqChat`; the 11 others are forwarded by `DELEGATECALL` to the
  read-only body module `PqChatTreeViews`. `fallback()` is removed.
- **Why a module for the views.** They read the tree through `PqGroupTree`'s and `PqChatCore`'s internal, overridable hooks,
  which a library cannot inherit (controller call).
- **The size split (owner: yes).** Declaring the views alone would make the release 36,022 B, over the plain form's T-1 line
  of 35,286 B (the release transaction would ask more than 60 M). So the signed-record step of `createSession`, `rekey` and
  `postMessage` moves into the linked external library `PqChatLib`: the signer's portable signature over the record's
  typed digest, and `abi.encode(record)`.
- **How the library is called.** `PqChat` forwards the entry's own calldata under the library selector by `DELEGATECALL`,
  nothing appended. The library reads the registry from the instance's own code (`ChainEnvCode`), touches no storage and
  emits nothing. The check order is unchanged: shapes, signature, nonce, store.
- **The env.** The class env pins the library first (the release's link closure), then the four modules.
**Why.** ARCH-POS-0029: every entry visible in the ABI, and the split in a library whose address a verified source shows.
**Cost if wrong.** One more `DELEGATECALL` per session, rekey and message write. The library's address is in the release's
code, so a new library means a new release.
**Source.** Owner rulings 2026-11-27 (no fallback, the library preferred) and 2026-11-27/28 (the split approved); sizes
measured 2026-11-28 (contracts/pqchat.md §12). Status: BUILT on branch `pqchat-no-fallback`, UNAUDITED.

Change (owner: yes, 2026-11-28): the library is named `PqChatLib` (`src/pqchat/PqChatLib.sol`), first built as
`PqChatRecordLib`. The rename moves no bytecode: every contract's runtime and init code and the library's own code are
unchanged, and so is its CREATE2 address.
