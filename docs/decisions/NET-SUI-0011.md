### NET-SUI-0011 — forward never returns to removed key
- old: RS7-10 · status: current · owner: no · date: 2026-10-07 · normative: networks/sui.md#NET-SUI-0011 · superseded-by: —

**Why.** As built `owner` never changes and `forward` is permissionless (`meta.move:257-261`), so after the owner removes a leaked first key (the main reason for key removal and recovery), anyone can forward objects sent to the account id (e.g. a `Coin<U>` of another type) to the leaked key's address. `Mandate.forward` (`mandate.move:118-120`) is not affected: a mandate's owner is the native address that created it. SPECIFIED. Move tests: remove the first key ⇒ `forward` aborts; `forward_signed` with a current key ⇒ sent to the right `to`.
**Source.** [history/specs/2026-10-03-net-sui.md](../history/specs/2026-10-03-net-sui.md) line 291.
