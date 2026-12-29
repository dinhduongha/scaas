<a id="ARCH-POS-0029"></a>
### ARCH-POS-0029 — No `fallback()` routing: every callable entry is declared in its contract's ABI; a size split prefers a linked external library
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: decisions/ARCH-POS-0029.md#ARCH-POS-0029 · superseded-by: —

**Rule.**
- **No routing `fallback()`.** No contract routes a call by `fallback()`. Every entry a user can call is a function declared
  in the contract's own ABI, so the contract's verified source lists it (Blockscout shows each one).
- **A size split prefers an external library.** The library is linked and its address shows on the verified contract. A body
  module is used only where a library does not fit (for example, code that needs the contract's internal, overridable hooks),
  and then behind declared forwarders.
- **What is not routing.** An empty `receive()` that only accepts the native coin (`SmartKeyAccount`, `MandateWallet`,
  `RescueVault`; TON's `receive()` top-ups); TON's `bounced` handlers; declared forwarders into linked libraries (the
  `UARegistry` `_lib` / `_libRaw` entries, `ZetherLayer`'s `_lib`).
**Status.** BUILT for `PqChat` ([CTR-CHAT-0032](../contracts/pqchat.md#CTR-CHAT-0032), branch `pqchat-no-fallback`), UNAUDITED. A
scan of every EVM source found `PqChat.fallback()` the only routing fallback.
**Why.** A user, a block explorer and an auditor see every entry in the ABI and every linked library's address; nothing runs
through an entry the ABI does not name.
**Cost if wrong.** A declared forwarder costs runtime bytes in the contract, the return encoder of each declared function
included; a contract near its size line needs a split, which is the owner's call (`PqChat`: owner 2026-11-28).
**Source.** Owner rulings 2026-11-27 (the three rules above) and 2026-11-27/28 (the library split of `PqChat` approved).

Change (owner: yes, 2026-11-28): the rule stands in `AGENTS.md`, "Smart contracts (EVM)", beside the library-split
bullet: no `fallback()` routing; every callable entry is declared in the contract's ABI; a size split is a linked external
library first, a body module only behind declared forwarders.
