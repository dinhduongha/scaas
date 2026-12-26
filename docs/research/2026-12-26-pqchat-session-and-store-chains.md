> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# PqChat: the session on one chain, the messages on another (2026-12-26)

The owner's direction of 2026-12-26 on where a chat session and its messages are kept, with what is built and what is
missing. Paying for the writes is a separate subject for all transactions:
[2026-12-26-gas-fee-accounts.md](2026-12-26-gas-fee-accounts.md). Status: **research**; no rule, no code. Tags as in that note:
[owner], [code] (at `dev` `2e30d0963`), [docs], [knowledge], [estimate], [proposal].

## 1. The direction [owner]

- The user chooses the chain of the **session** (keys, members, epochs) and the chain of the **messages**. The default is
  the same chain for both.
- Both may be test chains. That is the user's choice; a client neither forces a long-lived chain nor questions it.
- Messages kept on a test chain may disappear with that chain. This is accepted, in the way of an ephemeral chat.
- On EVM a message is kept in **contract state or SSTORE2**, never only in calldata or a log.
- Coins for the fees on such a chain are the user's own matter.

## 2. Why two chains work [docs]

- The session's home holds the wraps and the member list; its encrypted `sealedInfo` lists the message stores, so the home
  chain does not show where the messages are.
- A store takes any payload from anyone, unsigned. A reader checks each envelope against the session: the sender's
  signature and membership at the home, the counter, the content binding ([pqchat-core.md](../clients/pqchat-core.md)). The store's chain is not trusted for
  who wrote what.
- The list may change at a rekey, so a store that is gone is replaced by one transaction at the home.

## 3. Reinstall

With the recovery phrase, a new device finds its sessions at the home from contract state, opens its own wraps, then reads
the messages from the listed chain stores and decrypts them. **A reinstall loses no history** while both chains keep their
state. If the store's chain is wiped, its messages are lost and the session continues; if the home is wiped, the session and
its wraps are lost, and messages kept elsewhere can no longer be opened from the phrase alone.

## 4. What exists [code]

| Part | State |
|---|---|
| `PqChatStore` ([CTR-CHAT-0022](../contracts/pqchat.md#CTR-CHAT-0022)) | BUILT: one SSTORE2 blob of at most 24,576 B a message; no owner, no signature check; the same address on every chain of a build |
| `chainstore` entry in pqchat-core, on a chain other than the home | BUILT; the chain-backed test runs on one local chain (`chain_chainstore.rs`) |
| A deployed `PqChatStore` on a public chain | none known |
| Run over two real chains | not done |
| Hedera HCS store | SPECIFIED; the client refuses it (`StoreUnsupported`) |
| Soroban, ICP stores | nothing |

`storeMessage` costs, regular + state gas ([pqchat.md](../contracts/pqchat.md)): 4,425,858 for a 2,400 B envelope at a new hint, 8,663,618 for 5,100 B. At a gas
price of 1 gwei, taken only as an example, that is about 0.0044 and 0.0087 of the chain's coin.

## 5. Differences from the present text

- UA-7 P27 has the client say that a test-chain store may be retired when a user lists one, and `test_chain_stores` in
  pqchat-core returns those stores for that warning. The direction above asks for no such question. A spec decides whether it
  becomes plain information or goes.
- UA-7 P27 makes Matrix the default when listed. "The same chain" as the default for messages has to be placed beside that rule.
- The per-session consent to chain-store gas ([CLI-PQC-0006](../clients/pqchat-core.md#CLI-PQC-0006)) is about spending, not about the chain's kind; nothing here asks to
  drop it.

## 6. Soroban as a store [knowledge]

Soroban has temporary storage: an entry has a lifetime and the network removes it when that ends, at a lower rent than a
persistent entry. That is close to an ephemeral chat without a test chain. It needs a store contract, a client path and
measured prices; none exists. Removal by a chain is not secrecy: anyone may have copied the ciphertext before.

## 7. If it is built [proposal]

1. Deploy `PqChatStore` on Sepolia by its script, verify it, and add its pins to the chain's release data.
2. The client's choice of the two chains, default the same.
3. A run with the home on one chain and the store on another: send, read, reinstall from the phrase, replace the store by a rekey.
4. Then a Soroban store with temporary entries, measured first.
