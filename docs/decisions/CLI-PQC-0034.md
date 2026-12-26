<a id="CLI-PQC-0034"></a>
### CLI-PQC-0034 — The means of the chat's chain choice: two chain fields, the two store entries, no warning and no question, the payer by the write's chain
- old: — · status: current · owner: no · date: 2026-12-27 · normative: decisions/CLI-PQC-0034.md#CLI-PQC-0034 · superseded-by: —

**Rule.** (1) The creation form has two chain fields; the messages' chain shows the session's and follows it until the
user sets it. The same form serves a rekey that changes the store. (2) The default store list is one `chain` entry
naming the session's own `PqChat` instance; any other store, a Matrix room included, is the user's addition under the
session spec's P27, whose "default" (the read order when a Matrix room is listed) is not changed. (3) Messages on
another chain go to a `chainstore` entry at the address that chain's release data pins, or to a `chain` entry for an
instance the user names; a chain with neither is not offered. (4) Those two entries are the only chain stores a client
lists: both keep the payload in contract state or an SSTORE2 blob. (5) A test chain is offered in the same list with
no step, question or warning of its own. P27's sentence that the client says a test-chain store may be retired goes;
the chat core's read of a session's test-chain stores stays, and no client is held to call it. (6) No balance is asked
for and nothing warns of a lack of coin; the consent to a chain store's spend
([CLI-PQC-0006](../clients/pqchat-core.md#CLI-PQC-0006)) stays, and a write its payer cannot pay is the SDK's refusal
at the quote. (7) A session write takes the payer field of the session's chain and a message write that of the
messages' chain ([CLI-TUI-0034](CLI-TUI-0034.md)); a send has one payer.
**Status.** SPECIFIED, nothing built.
**Why.** The chat core and the contracts already serve a store on another chain; the choice needs two fields and a
default, and the owner's direction removes a question instead of adding one.
**Cost if wrong.** A default that sends messages to a chain the user did not see; a store kind added later that keeps
a message only in a log.
**Source.** Calls of this spec, 2026-12-27 (owner: no, the owner may override); [research](../research/2026-12-26-pqchat-session-and-store-chains.md) §2 to §5; [spec](../superpowers/specs/2026-12-27-gas-fee-accounts-chat-chains.md) §4, §5.
