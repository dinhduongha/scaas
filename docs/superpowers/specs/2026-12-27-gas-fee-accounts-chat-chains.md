# Gas-fee accounts, and the chains of a PqChat session and of its messages

**Status:** SPECIFIED, nothing built. Date 2026-12-27. Not reviewed. It is a rule of the client layer only: `scaas-tui`
and scaas-app. No contract, no node and no SDK operation changes, and the SDK gains no rule: it already takes the
paying account as an argument.

**Goal.** A user may name native accounts that pay the gas of the user's own transactions, on one chain or once for
a chain family. A chat's user chooses the chain of the session and the chain of its messages.

**Source.** The owner's direction of 2026-12-26, recorded with the state of the code in
[research/2026-12-26-gas-fee-accounts.md](../../research/2026-12-26-gas-fee-accounts.md) and
[research/2026-12-26-pqchat-session-and-store-chains.md](../../research/2026-12-26-pqchat-session-and-store-chains.md).
The notes' open proposals are settled below by controller calls of 2026-12-27, each in a means rule (owner: no, the
owner may override). Read at `dev` `89f02cfa2` and, for the terminal client, at branch `scaas-tui` `b5c5c1fa3` (not merged);
nothing was run.

## 1. Rules

| Id | Rule | Owner |
|---|---|---|
| [CLI-TUI-0033](../../decisions/CLI-TUI-0033.md) | Gas-fee accounts: optional, several a chain, one list for a chain family, gas of any transaction and never a token fee, client layer only | yes |
| [CLI-TUI-0034](../../decisions/CLI-TUI-0034.md) | The means: two lists of key references in the client's own configuration, the payer field's order, one payer an operation | no |
| [CLI-PQC-0033](../../decisions/CLI-PQC-0033.md) | The user chooses the session's chain and the messages' chain, the same by default, a test chain as any other; on EVM a message is in contract state or SSTORE2 | yes |
| [CLI-PQC-0034](../../decisions/CLI-PQC-0034.md) | The means: two chain fields, the two store entries, no warning and no question, the payer by the write's chain | no |

The rule text is in the entries. This page holds what each needs from the code that exists, its properties and its
tests.

## 2. What exists (read, not run)

| Part | State |
|---|---|
| The SDK's paths that take a payer | BUILT: `SubmitPath::Auto { payer }` and `SelfRelay { payer }` (an EVM key of the keystore, by its `KeyRef`), the registry writes, an application's call (`prepare_app_call`: the chat's and the vault's writes) |
| A payer field in the terminal client | BUILT on branch `scaas-tui`, not in `dev`: a list of the open seed's native EVM accounts and its EVM imports, each with its balance on the write's chain; the default is the first whose balance is above 0, one below the last quote's maximum cost is marked, a changed payer is a new review |
| The chat core's chain stores | BUILT: a `chain` entry (a `PqChat` instance its chain's factory lists) and a `chainstore` entry (the `PqChatStore` at the address the chain's release data pins), on a chain other than the session's too; one payer a send |
| The contracts | BUILT: `storeMessage` keeps the payload in state ([CTR-CHAT-0013](../../contracts/pqchat.md#CTR-CHAT-0013)), `PqChatStore` in one SSTORE2 blob ([CTR-CHAT-0022](../../contracts/pqchat.md#CTR-CHAT-0022)); no log mode, a device recovers from state alone ([CTR-CHAT-0014](../../contracts/pqchat.md#CTR-CHAT-0014)) |
| A pool withdrawal sent by the user's own account | BUILT in the SDK: refused without the confirmation that names the link (`ConfirmationMissing`) |

## 3. Gas-fee accounts: properties (CLI-TUI-0033, CLI-TUI-0034)

1. **None named, nothing changes.** With no list for a write's chain, the payer field, the path and the bytes handed
   to the SDK are those of a client without this rule.
2. **Two lists.** A family's list holds on every chain of the family, one added later included; a chain's own list
   replaces it there, and an empty one means none on that chain. EVM is the family with a payer field today; another
   family joins when its forms have one, by the same two lists.
3. **An entry is a key reference**, the SDK's, of a native or an imported key in the user's keystore. An address
   without a key is refused at entry. An entry whose key cannot be opened now (its seed locked, an import not
   unlocked) is listed, marked and never chosen. The lists hold no secret.
4. **Where they are kept.** In the client's own configuration, apart for each user profile where the client has
   profiles. Not in the SDK's state, not in the profile's settings and not in a profile's export.
5. **The payer field.** The listed accounts come first, in the list's order; the accounts the field offered before
   follow. Its rules stand over that order: the default is the first whose balance is above 0, a balance not read is
   shown as not read and never as 0, and the user may pick any of them for one write.
6. **Gas only.** A list changes which account sends, never what is signed for the subject: the operation's fields,
   its token fee and its digest are the same with a list and without one. The path's default stays `Auto`, a gateway
   where the chain profile has one that takes the entry.
7. **One payer an operation.** The payer is in the quote and confirmed before the signature, and a changed payer is
   a new review. The client never moves an operation to a second account by itself, not on a refused quote and not
   on a transaction that does not land; a resend keeps the row's payer unless the user picks another on the resend's
   quote. The same signed operation sent from two accounts lands once, and the other transaction pays its gas for
   nothing.
8. **What it does not pay.** A send of the chain's coin and a call to an outside token are sent by the account that
   holds the asset, and on EVM the sender pays: those forms have no payer field.
9. **Privacy.** A gas-fee account is public on every transaction it pays; the quote's line that the payer is linked
   on chain to the subject stands for each. A withdrawal from an anonymity pool keeps the gateway as its default
   whatever the lists hold, and the confirmation of the link that the SDK asks of a self-relayed one is the user's:
   the client never fills it.

## 4. The chat's chains: properties (CLI-PQC-0033, CLI-PQC-0034)

1. **Two chain fields at creation:** the session's chain, and the messages' chain, which shows the session's chain
   and follows it until the user sets it. The same form serves a rekey that changes the store.
2. **The default list is one chain store on the session's chain:** a `chain` entry that names the session's own
   `PqChat` instance. Any other store, a Matrix room included, is the user's addition under the session spec's P27,
   whose "default" is the read order when a Matrix room is listed and is not changed.
3. **Another chain for the messages:** a `chainstore` entry at the address the chain's release data pins, or a `chain`
   entry for an instance the user names. A chain with neither is not offered for messages.
4. **State or SSTORE2 only.** Those two entries are the only chain stores a client lists, and both keep the payload
   in contract state or in an SSTORE2 blob. A client offers no store that keeps a message only in calldata or in a
   log.
5. **A test chain is a chain.** It is offered in the same list, with no step, no question and no warning of its
   own; its messages may go with the chain, which is the user's choice. The sentence of P27 that had the client say
   so goes; the chat core's read of a session's test-chain stores stays, and no client is held to call it.
6. **Coin is the user's matter.** No balance is asked for and no text warns of a lack of coin when a chain is
   chosen. The consent to the spend of a chain store, with its figure a message
   ([CLI-PQC-0006](../../clients/pqchat-core.md#CLI-PQC-0006)), stays as it is, and a write its payer cannot pay is
   the SDK's refusal at the quote, by its code.
7. **The payer follows the write's chain:** a session write takes the payer field of the session's chain, a message
   write that of the messages' chain (§3). A send has one payer, as the chat core takes one.

## 5. Tests

Client tests over the SDK's fake chain and the view model's fixtures; names are for the implementer to choose.

| Rule | Test |
|---|---|
| §3.1 | no list: the payer field's rows, its default and the request handed to the SDK equal a recorded run without the rule |
| §3.2 | a chain's list replaces the family's; an empty one gives the field of §3.1; a chain profile added after the list was written takes the family's |
| §3.3 | an address with no key is refused when entered; an entry of a locked seed is drawn marked and cannot be confirmed; the stored lists hold key references and nothing else |
| §3.5 | the listed accounts lead in order; the default skips a listed account at balance 0 and takes the next above 0; a balance not read is drawn as not read |
| §3.6 | one operation prepared with a list and without one: the same digest, the same token fee; the path asked of the SDK is `Auto` in both |
| §3.7 | a quote refused for the payer leaves the payer chosen and shows the code; a resend's quote names the row's payer |
| §3.8 | the native send's form and an outside token's form draw no payer field with a list set |
| §3.9 | a pool withdrawal with a list set asks the gateway path first; self-relayed with no confirmation of the link it is `ConfirmationMissing` |
| §4.1, §4.2 | a session created with the fields untouched lists one `chain` entry, the session's instance; the messages' field follows a changed session chain until it is set |
| §4.3 | another chain gives a `chainstore` entry at the pinned address; a chain with no pinned store and no named instance is absent from the field |
| §4.5, §4.6 | the screens of a creation on a test chain equal those on another chain, line for line but for the chain's name; no line names a balance |
| §4.7 | a message write's payer field is built from the messages' chain's list, a session write's from the session's |
| §4 | on two local chains, the session on one and the store on the other: send, read, restore from the recovery phrase, replace the store by a rekey |

Mutants, one change each: a family's list applied where the chain's list is empty; a family's list not applied to a
chain added later; the default moved to the next account after a refused quote; the payer changed on a resend; a
list that sets the path to `SelfRelay`; the default store on another chain than the session's; a confirmation step
added for a `-testnet` chain; a store write's payer taken from the session's chain.

## 6. Not in this spec

Each would need code below the client layer, so none is specified here:

- one list seen by two clients of one user profile: a field of the profile's settings;
- gas-fee accounts on a family whose forms have no payer field: that family's send path in the SDK;
- a payer for each store of a session that lists stores on several chains: the chat core's send;
- a `PqChatStore` on a public chain: its deployment and its pins in the release data.
