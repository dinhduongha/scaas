<a id="CLI-TUI-0034"></a>
### CLI-TUI-0034 — The means of gas-fee accounts: two lists of key references in the client's own configuration, the payer field's order, one payer an operation
- old: — · status: current · owner: no · date: 2026-12-27 · normative: decisions/CLI-TUI-0034.md#CLI-TUI-0034 · superseded-by: —

**Rule.** (1) Two lists: a family's, which holds on every chain of the family, one added later included, and a chain's
own, which replaces it there; an empty chain list means none on that chain. With no list for a chain the payer field
is as before. (2) An entry is the SDK's key reference of a native or imported key of the user's keystore; an address
without a key is refused, and an entry whose key cannot be opened now is listed, marked and never chosen. (3) The
lists are kept in the client's own configuration, apart for each user profile, and hold no secret; not in the SDK's
state, the profile's settings or an export. (4) In the payer field the listed accounts come first in the list's order
and the accounts offered before follow; the field's rules stand over that order (the default is the first whose
balance is above 0; a balance not read is never 0). (5) A list changes the sender only: the operation's fields, token
fee and digest are the same with and without it, and the path's default stays `Auto`. (6) One payer an operation: it
is in the quote and confirmed before the signature; the client never moves an operation to a second account by itself,
and a resend keeps the row's payer unless the user picks another on the resend's quote. (7) A send of the chain's coin
and a call to an outside token have no payer field: the holding account sends and pays. (8) A withdrawal from an
anonymity pool keeps the gateway as its default whatever the lists hold, and the client never fills the SDK's
confirmation of the payer's link. EVM is the family with a payer field today.
**Status.** SPECIFIED, nothing built.
**Why.** The research note's proposals, settled so that the lists add an order to the payer field that exists and no
second mechanism: nothing below the client changes, and with no list nothing changes at all.
**Cost if wrong.** The same signed operation sent from two accounts, the second paying gas for nothing; a default that
moves to an account the user did not pick; a pool withdrawal linked to the user's usual account without the user's
word.
**Source.** Calls of this spec, 2026-12-27 (owner: no, the owner may override); [research](../research/2026-12-26-gas-fee-accounts.md) §3 to §6; [spec](../superpowers/specs/2026-12-27-gas-fee-accounts-chat-chains.md) §3, §5, and §6 for what is left out because it needs code below the client layer.
