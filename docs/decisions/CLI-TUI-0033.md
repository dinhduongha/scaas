<a id="CLI-TUI-0033"></a>
### CLI-TUI-0033 — Gas-fee accounts: native accounts the user names to pay the gas of the user's transactions; optional, several a chain, one list for a chain family
- old: — · status: current · owner: yes · date: 2026-12-27 · normative: decisions/CLI-TUI-0033.md#CLI-TUI-0033 · superseded-by: —

**Rule.** An end-user client (`scaas-tui`, scaas-app) lets the user name native accounts that pay the gas of the
transactions the client sends for the user on a chain. It is optional: with none named, gas is paid as before. A chain
may have several such accounts. A list may be named once for a chain family and then holds on every chain of it (EVM:
one key has the same address on each chain). The accounts pay gas, in the chain's coin, for any transaction (tokens,
chat, vault, registry); never a token fee, which a signed operation pays in the token and which stays as it is. It is
a matter of the client layer: no contract, no node and no SDK operation changes, and the SDK gains no rule beyond the
paying account it already takes as an argument.
**Status.** SPECIFIED, nothing built.
**Why.** A user who keeps coin on a few accounts chooses which of them pays, once, and not form by form; a payer other
than the signer already works call by call.
**Cost if wrong.** A client that pays from an account the user did not name, or that takes a token fee for a gas
payment.
**Source.** Owner direction 2026-12-26 (gas-fee accounts are optional; several per chain; one choice may apply to a whole chain family; they pay the gas of any transaction, never a token fee; client layer only); [research](../research/2026-12-26-gas-fee-accounts.md) §1; [spec](../superpowers/specs/2026-12-27-gas-fee-accounts-chat-chains.md) §3. The means: [CLI-TUI-0034](CLI-TUI-0034.md).
