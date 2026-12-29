> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Gas-fee accounts: native accounts the user chooses to pay the gas fee (2026-12-26)

The owner's direction of 2026-12-26, with what the code has today and what a spec must settle. It covers **every
transaction** an end-user client sends itself, not one application; the chat's own part is in
[2026-12-26-pqchat-session-and-store-chains.md](2026-12-26-pqchat-session-and-store-chains.md). Status: **research**; no
rule, no code. Tags: [owner] = the owner's direction; [code] = read in the tree at `dev` `2e30d0963`; [docs] = stated by the
linked doc; [knowledge] = general knowledge, not checked for this note; [proposal] = this note's, open.

## 1. The direction [owner]

- **"Fee" here is the gas fee**, paid to the chain in its native coin. It is never the token fee, which a signed operation pays
  in the token to a relayer or a payee and which stays as it is.
- A user may name native accounts that pay the gas fee of the user's transactions on a chain.
- It is **optional**: with none named, gas is paid as today.
- A chain may have **several** such accounts, not one.
- The user can also name accounts once **for every chain of a family** (EVM: one key has the same address on each chain).
- It is configured by the user, and serves all transactions (tokens, chat, vault, registry), not chat alone.
- It is a matter of the **client on top** (`scaas-tui`, the app), not of the contracts, the node or the SDK's operations.

## 2. Today [code]

| Path | Who pays the gas fee |
|---|---|
| Relayed (a gateway) | the relayer's lane (the subject may owe it a token fee, 0 included: another matter) |
| Self-relay of a signed operation, EVM | `SubmitPath::SelfRelay { payer }`: the native account the caller names |
| Self-relay, Soroban | `SorobanPath::SelfRelay { payer }`, the same |
| An application's contract call (`prepare_app_call`; the chat's writes) | the `payer` argument of the call |
| A native coin send, a call to an outside token | the sending account itself |

So a payer other than the signer already works, call by call, and the SDK needs no new operation: the client picks a payer
from the user's list and passes it. What is missing is the list itself and its screen, in each client.

## 3. What it can and cannot cover

- **An operation authorised by a signature in its arguments** (every `mtx*` entry, `storeMessage`, registry entries by
  `UASig`): any native account can send it, so a gas-fee account can pay. A signed operation that binds a relayer must name the
  gas-fee account that will send it, and the choice is then fixed by the signature.
- **The one gap on EVM: assets held by another plain account.** Take a gas-fee account `F` and a second plain account `A` that
  holds ETH or an outside token such as USDC. Moving those out of `A` is a transaction `A` itself has to send, and on EVM the
  sender pays (there is no EIP-7702 here), so `F` cannot pay for it. Nothing special happens when `F` sends its own assets,
  nor for any asset held by a UA, whose operations are signed and sent by `F`.
- **Other families** separate signer and payer in the protocol, so there a gas-fee account could pay in that case too:

| Family | Means | Source |
|---|---|---|
| Solana | the first signer is the fee payer | [solana.md](../networks/solana.md) |
| Aptos | fee-payer transactions (AIP-39) | [aptos.md](../networks/aptos.md) |
| Sui | sponsored transactions | [networks README](../networks/README.md) |
| Soroban | fee-bump | [networks README](../networks/README.md) |
| Cosmos | `x/feegrant` | [cosmos.md](../networks/cosmos.md) |
| Algorand | fee pooling in an atomic group | [algorand.md](../networks/algorand.md) |
| GRAM | wallet W5 | [networks README](../networks/README.md) |
| NEAR | a delegate action sent by another account (NEP-366) | [knowledge] |
| Hedera | the transaction's payer account signs beside the others | [knowledge] |

  [NET-ALL-0002](../networks/README.md#NET-ALL-0002) uses these features only so that a relayer pays. A user's own gas-fee account is
  a new use of them, which a spec has to allow by name.

## 4. Several accounts on one chain [proposal]

- Two levels: a list for the family, applied to all its chains, chains added later included; and a list for one chain, which
  replaces the family's there (an empty one turns gas-fee accounts off on that chain). Neither: today's behaviour.
- A list is ordered: the first is the default, and the user can pick another for one transaction.
- A family list holds accounts, not balances: each chain needs its own coin on the account, and a chain where it has none is
  reported at the quote. For EVM the list takes plain key accounts (EOAs); a contract wallet may not exist at that
  address on another chain.
- The payer is shown in the quote and confirmed before the signature, as now. A client does not move to another account
  after that confirmation without asking.
- **One operation, one payer at a time.** The same signed operation sent from two accounts lands once; the other transaction
  fails and still costs its fee. So a second account takes over only after the first transaction is known not to land.
- Several accounts also help throughput: an EVM account's transactions are ordered by its nonce, so one stuck transaction
  holds back every later one of that account, not those of another. Where two applications share a profile, one place must hand
  out the nonces of an account.
- A gas-fee account needs a key this client can sign with; a watch-only account cannot be one.

## 5. Privacy

- A gas-fee account is public on every transaction it pays, so it links them all to one user.
- **Anonymity pool withdrawals:** a withdrawal sent by a user's usual gas-fee account is linked to that user, whatever the proof
  hides. [proposal] The default there stays the relayer; a gas-fee account is used only when the user picks it for that withdrawal.
- An account used for a whole family links the user across all its chains, not only within one.
- Several accounts let a user keep purposes apart (for example one for chat).

## 6. For the spec

1. Where the list is kept. [proposal] In the client's own configuration. Only if two clients that share a user profile must
   see the same list does it belong in the profile's settings.
2. Whether an entry can be limited to a purpose (an application or a kind of transaction), or only ordered.
3. What happens when the first account cannot cover the quote's maximum cost: refuse and name it, or offer the next one.
4. When a client that can use both prefers the gateway and when the gas-fee account.
5. Whether the family level is offered for every family. An EVM address is the same on each chain; elsewhere the same key may
   have a different address form per network (Cosmos prefixes) or an account that must first exist (Stellar, NEAR). [knowledge]
6. The families' order; EVM and Soroban have the self-relay path today.
7. Limits per account (a spending cap), if any.
