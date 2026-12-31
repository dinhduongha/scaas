# SCaaS documentation

**SCaaS: the smart contracts are the API services; `scaas-node` is the open relayer and indexer anyone can run in
front of them.**

> [!NOTE]
> This page is the entry point: the product introduction first, then the doc map. It is not normative; the rules
> live in the component docs, and every rule's id, aliases and rationale are in [decisions.md](decisions.md). The idea
> from the ground up, with diagrams, is in the [project README](../README.md).

**Contents**

| Product | Finding your way | Rules |
|---|---|---|
| 1. [What SCaaS is](#1-what-scaas-is) | 5. [How to start](#5-how-to-start) | 8. [Precedence](#precedence) |
| 2. [Who it is for](#2-who-it-is-for) | 6. [Reading order](#6-reading-order) | 9. [Status tags](#status-tags) |
| 3. [What it offers](#3-what-it-offers) | 7. [Map](#7-map) | 10. [Ids, aliases and history](#10-ids-aliases-and-history) |
| 4. [Deployment shapes](#4-deployment-shapes) | | 11. [Checks](#11-checks) |

## 1. What SCaaS is

**In SCaaS the smart contracts themselves are the API services.** A payment, a spending mandate, a token, a wrapper
around an existing token, a DEX order, a sealed-bid tender, a vesting schedule, a dividend distribution or a
confidential transfer is a function of a contract. The contract checks the subject's signature, nonce, expiry and
limits on every call, and it is immutable from the moment it is deployed: nobody, including the people who wrote it,
can change what it does, and nobody can move a user's funds beyond the bounded, published powers listed in
[contracts/README](contracts/README.md#admin-powers-complete-list).

ERPs, web portals, mobile apps and AI agents call these contracts the way they call any API. The difference from an
ordinary web API is who authorizes a valuable write: **the subject signs it on its own device** (a passkey or a wallet
key), and a server only carries the signed write to the chain and reads the result back.

**Anyone can run `scaas-node` as a relayer, with their own policies.** The node is the open infrastructure in front of
the contracts: it accepts signed intents, pays their gas, journals every submission, waits for finality and serves
finalized facts back as feeds. Each operator decides what to accept, what to charge, what to sponsor, whom to peer
with and how to monitor. Operators are independent of each other and of SCaaS; the guarantees (signatures, nonces,
contract rules) never depend on any of them. A relayer can refuse or delay a request, never forge or alter one —
and the subject can always go to another relayer, or submit itself.

**The parts.** Contract families: gasless meta-transactions, tokens, accounts, mandates, a DEX, tenders, an asset
suite and the confidential layer. The node (`scaas-node`). Clients: signers, wallet connectors, the SDK, the node console.

**The EVM token model.** One base tree serves every token.

<p align="center"><img src="assets/token-tree.svg" width="860" alt="EVM token tree: MetaTxBase, ERC20MetaTx, MetaTokenBase, then six kinds: NORMAL and WRAPPED, NORMAL_ZETHER and WRAPPED_ZETHER, NORMAL_PQZ and WRAPPED_PQZ, the confidential four unaudited; external libraries GovernanceLib, WrappedLib, HederaLib, TradeLib, ZetherLib and the four PQZ libraries, all built."></p>

- **Kinds.** A token has one of six kinds: `NORMAL` (a plain issuer token), `WRAPPED` (a wrapper of one to eight
  legs, each an ERC-20 or the native coin), the same two with classical Zether, `NORMAL_ZETHER` and
  `WRAPPED_ZETHER`, and the same two with PQZ, `NORMAL_PQZ` and `WRAPPED_PQZ` ([CTR-TOK-0021](contracts/token-wrappers.md#CTR-TOK-0021)). The confidential kinds are built and unaudited, PQZ on the SCaaS testnet; the
  combined kinds 6 and 7 were dropped ([pq-zero-knowledge.md](contracts/pq-zero-knowledge.md)).
- **Signing is not a kind.** Every token accepts the same intents from an EOA, a `SmartKeyAccount` (ERC-1271) or a
  Universal Account of any signing kind, post-quantum included, through the UA ledger in the token base
  ([CTR-UA-0018](contracts/accounts.md#CTR-UA-0018), [CTR-UA-0023](contracts/accounts.md#CTR-UA-0023)).
- **Features** are chosen at creation and never set later (disableable flags can be cleared): `PAYABLE`, `MINTABLE`,
  `BURNABLE`, `RATE_ADJUSTABLE`, `WRAP_DISABLEABLE`, and for regulated tokens `FREEZE`, `FORCE`, `PAUSE`, `ALLOWLIST`;
  SPECIFIED for build 3zb + 3zc: `BURNER` (only a role holder burns its own units, [CTR-GOV-0029](decisions/CTR-GOV-0029.md)) and
  `SUPPLY_CAP_ADJUSTABLE` (wrapped supply caps, [CTR-GOV-0030](decisions/CTR-GOV-0030.md)).
- **Owner.** One owner administers a token, grants roles and may renounce
  ([CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022)). An open factory creates tokens and DEX clones. One governance layer, `GovernanceBase`, holds owner, bits, holders, grants and the delay on every token kind and the DEX; every identity is a UA id, and a UA governs through the chain's `GovernanceRouter` (BUILT on branch `governance`, EVM; [contracts/README.md](contracts/README.md#governance), [CTR-GOV-0001](decisions/CTR-GOV-0001.md)).

## 2. Who it is for

- **Businesses that settle with partners** — brands, distributors, suppliers, marketplaces — that want payments,
  mandates and settlement on chain without giving any server the power to move funds.
- **Issuers of loyalty points, stablecoin wrappers and regulated assets** — tokens with transparent rules, an open
  factory and, where needed, regulated features with issuer and compliance roles.
- **ERP and back-office teams** that need on-chain payments booked only once final, with idempotent submission and
  reconciliation built in.
- **Application and wallet developers** who want passkey sign-in-and-sign, gasless transactions for their users, and
  one signing model across many chains.
- **AI agents and automated workflows** that must act within signed, capped, revocable authority, and leave a
  tamper-evident trail.
- **Node operators** — from a company running its own relayer to a consortium of members or an open public relayer.

## 3. What it offers

| Area | What you get | Read |
|---|---|---|
| Gasless meta-transactions | Users sign typed data; a relayer submits and pays the gas fee; 2D nonces and lanes so one stuck operation never blocks another; token-fee policies from none (B2B, token fee 0) to a token fee the subject signs ([gas fee and token fee](../README.md#fee-terms)) | [contracts/metatx.md](contracts/metatx.md) |
| Tokens and wrappers | Issuer tokens and wrappers of one to eight underlying legs (ERC-20 or the native coin) at fixed or adjustable rates; features chosen at creation; an open factory of immutable clones; contract-only allowances | [contracts/token-wrappers.md](contracts/token-wrappers.md) |
| Accounts | Universal Account: one account identifier derived from any key type (secp256k1, ed25519, P-256, BLS, post-quantum…), registered per chain with proof of possession, registration relayable; `SmartKeyAccount` with many keys (ERC-1271); passkey-controlled smart accounts with guardians and recovery | [contracts/accounts.md](contracts/accounts.md) |
| Mandates | `MandateWallet`: per-payment and per-period caps, approved payees and expiry | [contracts/mandates.md](contracts/mandates.md) |
| Payments | Payment references, idempotent submission, booking once final | [integration.md](integration.md) |
| Trading | A signed-order, price-time order book; settlement in one transaction; managed markets for regulated assets; DEX clones from the open factory | [contracts/dex.md](contracts/dex.md), [node/dex-venue.md](node/dex-venue.md) |
| Procurement | Sealed-bid tenders with deposits, commit/reveal and refunds | [contracts/tender.md](contracts/tender.md) |
| Asset tokenization | Regulated tokens, vesting and streaming, distributions, corporate actions, templates | [contracts/asset-suite.md](contracts/asset-suite.md) |
| Confidential amounts | Zether: identities visible, amounts and balances hidden; shield, multi-recipient transfer with decoys, unshield; disclosure to an auditor through four openings. PQZ, the post-quantum line, is built and runs on the SCaaS testnet; a public chain needs its lattice precompile. Both are unaudited and on EVM only | [contracts/zether.md](contracts/zether.md), [contracts/pq-zero-knowledge.md](contracts/pq-zero-knowledge.md) |
| Many chains | Eight families — EVM (in three tiers, [NET-EVM-0020](networks/evm.md#NET-EVM-0020)), Cosmos, Soroban (Stellar, Pi Network), Move (Aptos, Sui), GRAM, Solana, NEAR, Algorand — with one relaying model; the depth differs per family, see the root [README](../README.md#3-contracts-what-is-built-on-what) | [networks/README.md](networks/README.md) |
| The node | Job API for server-side clients, a public gateway, finality-gated event feeds, gas breakers, sponsorship policies, an admin API with built-in users or OIDC | [node/README.md](node/README.md) |
| Relayer mesh | Relayers that share intents with admitted partners or an open gossip network; private chains never leave the admitted set | [node/mesh.md](node/mesh.md), [node/gossip.md](node/gossip.md) |
| Operations | SLOs, metrics and alerts, FinOps usage reports, incident runbooks, backup and disaster recovery | [node/ops.md](node/ops.md), [node/runbooks.md](node/runbooks.md) |
| Client software | Passkey and seed-vault signers, wallet connectors, the node console (the end-user app is scaas-app, its own repository) | [clients/signers-clientkeys.md](clients/signers-clientkeys.md), [clients/app.md](clients/app.md) |
| ERP integration | Outbox, push and sync, payment references, reconciliation, data protection by design | [integration.md](integration.md) |

What SCaaS is **not**: a custodian, a mixer, a database replacement, an upgradeable platform, a token gatekeeper or a
single-ERP product ([architecture.md](architecture.md#what-scaas-is-not)).

## 4. Deployment shapes

- **Public chains** — your relayer, partners' relayers and open relayers serve the same contracts; nothing is hidden
  except what Zether hides.
- **Private or permissioned chain** — your own nodes and admitted peers only; intents never reach the public.
- **Consortium** — every member runs a node; members exchange intents over pinned, authenticated links.

See [architecture.md](architecture.md#chain-profiles).

## 5. How to start

1. **Understand the model** — read [architecture.md](architecture.md): the authority model (who signs), the service
   model (write out, read in, finality), and the trust model.
2. **Pick your path:**

   | You are | Read |
   |---|---|
   | Integrating an ERP or back office | [integration.md](integration.md) — onboarding, pushing jobs, feeds, reconciliation, the integration checklist; one worked connector in [integration-odoo-example.md](integration-odoo-example.md) |
   | Running a node | [node/README.md](node/README.md) → [node/store.md](node/store.md) (configuration) → [node/runbooks.md](node/runbooks.md) (production gates, backup, incidents) |
   | Building a wallet or app | [clients/signers-clientkeys.md](clients/signers-clientkeys.md) and [clients/scaas-sdk.md](clients/scaas-sdk.md) |
   | Reviewing or deploying contracts | [contracts/README.md](contracts/README.md) (immutability, admin powers, production gates) and the network page of your chain under [networks/](networks/README.md) |

3. **Check the status tags** — every section says whether it is BUILT, SPECIFIED or PLANNED
   ([status tags](#status-tags)). Confidential-amount contracts stay behind their production gate until an
   AI audit round covers them ([ARCH-POS-0014](decisions/ARCH-POS-0014.md)). The built code still has some older lines; the component docs mark them **Transitional (BUILT)**.
4. **Look up why** — every rule links to its entry, the file `decisions/<ID>.md` listed in [decisions.md](decisions.md), with the reason and the cost of
   getting it wrong.
5. **Build and test** — `smartcontracts/scripts/{build,test}.sh <family>`; docs check:
   `python3 scripts/docs_check.py check`.

## 6. Reading order

0. [../README.md](../README.md) — the idea from the ground up: a smart chain as infrastructure, contracts as API
   services, meta-transactions and fee models, open relayers, Zether and PQ Zether.
1. This page — what SCaaS is, who it is for, how to start.
2. [architecture.md](architecture.md) — positioning, authority model, service model, components, trust model,
   families, economics, data protection, glossary.
3. The component docs for your role (map below). Integrators: [integration.md](integration.md). Node operators:
   [node/README.md](node/README.md) then [node/runbooks.md](node/runbooks.md). Contract reviewers:
   [contracts/README.md](contracts/README.md). Wallet and app developers: [clients/](clients/signers-clientkeys.md). Game and loyalty builders: [guides/item-economies.md](guides/item-economies.md) (items as tokens, crafting recipes).
4. [decisions.md](decisions.md) — why each rule holds, and the old-id alias index.

## 7. Map

One table per area; ids in brackets are the rule prefixes each area owns.

### Overview

| Doc | Covers |
|---|---|
| [architecture.md](architecture.md) | How the parts fit and why: contract layer, node roles, topology, sequence diagrams, trust model |
| [decisions.md](decisions.md) | The register: every ruling, its old ids, owner flag and rationale; `ARCH-POS` system-wide positions; `CTR-GOV` governance: BUILT on branch `governance` (EVM), the regulated implementations SPECIFIED, other families PLANNED |
| [review.md](review.md) | How a spec or code review is run: the thirteen dimensions every brief covers, the areas (per layer, cross-layer, cryptography, adversarial), brief and report format ([ARCH-POS-0022](review.md#ARCH-POS-0022)) |
| [audit/](audit/README.md) | The pre-freeze AI audit ([ARCH-POS-0014](decisions/ARCH-POS-0014.md)): the plan, the 35 units and their dimension coverage, the self-contained prompts anyone can rerun on the tag (results and the ledger stay local) |

### Contracts (`CTR-*`)

| Doc | Covers |
|---|---|
| [README](contracts/README.md) | Immutability, admin powers, production gates, build pins |
| [metatx.md](contracts/metatx.md) | `MetaTransaction` / `MetaTransfer`, lanes, `mtxExecute`, fees, names, payment metadata and records, service pull |
| [token-wrappers.md](contracts/token-wrappers.md) | Token tree and kinds, features and owner, libraries, rates and reserve, factory: index, class catalogue, chain-neutral releases |
| [accounts.md](contracts/accounts.md) | Native accounts, Universal Account registry, `SmartKeyAccount` |
| [mandates.md](contracts/mandates.md) | `MandateWallet`: delegated payments without allowances |
| [dex.md](contracts/dex.md) | `TradeOrder`, the DEX, AMM exchange path, `DexPuller` |
| [tender.md](contracts/tender.md) | Sealed-bid tender |
| [asset-suite.md](contracts/asset-suite.md) | Regulated flags, vesting, distributions, `ExchangeOffer`, templates |
| [zether.md](contracts/zether.md) · [pq-zero-knowledge.md](contracts/pq-zero-knowledge.md) | Classical Zether; PQZ: shield / transfer / unshield, proofs, disclosure (PQZ also: verifier mode, key versions, proof path) |
| [pqchat.md](contracts/pqchat.md) | `PqChat`: post-quantum chat sessions, epochs, messages, public topics |
| [pqvault.md](contracts/pqvault.md) | `PqVault`: post-quantum notes and passwords in contract state (SPECIFIED) |
| [settlement.md](contracts/settlement.md) | Map of every settlement kind: entry points, who checks what, fees, finality |

### Node (`NODE-*`)

| Doc | Covers |
|---|---|
| [README](node/README.md) | Roles, listeners, invariants |
| [store.md](node/store.md) | Jobs, feeds, configuration, audit tables |
| [job-api.md](node/job-api.md) | Server-side job intake, cancel, call tables |
| [submit-lanes.md](node/submit-lanes.md) | Lease, simulate, sign, broadcast, replace |
| [indexer-feeds.md](node/indexer-feeds.md) | Finality, normalized events, feeds |
| [gateway.md](node/gateway.md) | Public intake of signed intents |
| [admin-auth.md](node/admin-auth.md) | Admin endpoints and authentication |
| [sponsorship.md](node/sponsorship.md) | Who pays gas, sponsor rules |
| [dex-venue.md](node/dex-venue.md) | Order book, matching, settle jobs, `OrderRouter` |
| [mesh.md](node/mesh.md) · [gossip.md](node/gossip.md) | Relayer mesh envelope, acceptance, gossip |
| [ops.md](node/ops.md) · [runbooks.md](node/runbooks.md) | Operations, alerts, runbooks |
| [threat-model.md](node/threat-model.md) | Node threat model |

### Networks (`NET-*`)

| Doc | Covers |
|---|---|
| [README](networks/README.md) | Common model, chain identity (`chain_uid`), signing domains, passkeys, availability |
| [chain-support.md](networks/chain-support.md) · [key-schemes.md](networks/key-schemes.md) | What each chain supports; the UA kinds by signature and key scheme, beside Sui, Cellframe and the families' native schemes |
| [evm.md](networks/evm.md) · [hedera.md](networks/hedera.md) | EVM chains and their tiers; Hedera (tier 3, not yet eligible) |
| [cosmos.md](networks/cosmos.md) · [soroban.md](networks/soroban.md) · [ton.md](networks/ton.md) | CosmWasm, Stellar / Pi, GRAM |
| [sui.md](networks/sui.md) · [aptos.md](networks/aptos.md) · [solana.md](networks/solana.md) | Move families and Solana |
| [near.md](networks/near.md) | NEAR |
| [algorand.md](networks/algorand.md) | Algorand |
| [icp.md](networks/icp.md) | Internet Computer (ICP): SPECIFIED; BUILT: the `chain_uid` rows and the native kind (T1) |

### Clients (`CLI-*`) and integration (`INT-*`)

| Doc | Covers |
|---|---|
| [signers-clientkeys.md](clients/signers-clientkeys.md) | Signers, key vault, what a wallet checks before signing |
| [ua-libraries.md](clients/ua-libraries.md) | UA identity layer in Solidity, JS, Rust, Python, Go, C#; C, C++, QML and Dart bindings |
| [app.md](clients/app.md) | The node console |
| [stack.md](clients/stack.md) | Client stack: which client crate depends on which (graph and the rules it keeps) |
| [scaas-rpc.md](clients/scaas-rpc.md) | The shared network crate: endpoint lists, failover and strict-majority reads, sends to several nodes, the scaas-node client (BUILT on branch `scaas-sdk`: EVM, the verifier, the node's families; the rest SPECIFIED) |
| [scaas-sdk.md](clients/scaas-sdk.md) | The one API apps call: several seeds in a vault v1 keystore, accounts, operations, confidential tokens, chat, generated bindings (SPECIFIED) |
| [scaas-cli.md](clients/scaas-cli.md) | The command line `scaas` over `scaas-sdk`: one command per SDK call, confirm before signing or submitting, secrets by descriptor or terminal, pinned profiles, JSON output and exit codes (BUILT; user profiles and `SignReview` PLANNED) |
| [scaas-tui.md](clients/scaas-tui.md) | The terminal front-end over `scaas-sdk`: review before signing, terminal secret handling, endpoints, accessibility, the vault and public topics (BUILT in part on branch `scaas-tui`, the chat SPECIFIED; UNAUDITED) |
| [pqchat-core.md](clients/pqchat-core.md) | The PqChat client core, an app core above `scaas-sdk`: key handles only, PqChat records through the SDK's named entries, the app's Matrix client as its store, recovery from contract state (SPECIFIED) |
| [pqvault-core.md](clients/pqvault-core.md) | The PqVault client core, an app core above `scaas-sdk`: its API, items typed by one secret table (`Plain` / `Secret` fields), every write signed only after the user's confirm, and the PqVault client rules CLI-PQV-0001 to CLI-PQV-0012 (BUILT, UNAUDITED) |
| [QR payloads (spec)](superpowers/specs/2026-11-28-qr-payloads.md) | QR codes in every client through one crate, `scaas-qr`: receive and payment requests, signed operations handed to the party that pays the gas, device links; one typed canonical form and a `scaas:` URI, the split by meaning (info QR, signature parts, pinned bulk), PNG / SVG / APNG / text exports, safety on scan; rules CLI-QR-0001 to 0008 (SPECIFIED, nothing built) |
| [scaas-matrix.md](clients/scaas-matrix.md) | The Matrix client crate for every chat front-end: one client per open user profile, the store key from the profile, private defaults, Matrix rooms and PqChat rooms apart, the PqChat transport over the same client (BUILT; UNAUDITED) |
| [integration.md](integration.md) | Connecting any ERP or back office |
| [integration-odoo-example.md](integration-odoo-example.md) | One worked ERP connector (example only) |

### Not normative

| Where | What |
|---|---|
| [history/README.md](history/README.md) | Frozen designs, the original requirements note and its [trace](history/blockchain-trace.md), the old-id inventory (read-only) |
| `research/` | Background and rationale only; `research/governance/` holds the permission model, its gaps, the measurement and the comparison |

## <a id="precedence"></a>8. Precedence

When two sources disagree, the higher one wins ([ARCH-POS-0001](decisions/ARCH-POS-0001.md)):

1. **Owner rulings** — entries of [decisions/](decisions.md) (one file per rule, listed in the index) with `owner: yes`. They override everything below,
   including code that has not caught up.
2. **Component docs** — `node/`, `contracts/`, `networks/`, `clients/`, `integration.md`, each for its own subject.
3. **Code** — for pinned byte formats only (typehashes, KAT and conformance vectors). A difference between code and an
   owner ruling is a bug in the code.
4. **History** — `history/` (frozen designs and their review dispositions).
5. **Research** — `research/`, background only.

[architecture.md](architecture.md) and this page define no rules.

## <a id="status-tags"></a>9. Status tags

Every section of a component doc carries one tag:

| Tag | Meaning |
|---|---|
| **BUILT** | Code exists in this repository with tests; the text describes what the code does. |
| **SPECIFIED** | The rules are fixed here; code does not exist yet, or only partly. |
| **PLANNED** | Direction and constraints only; details are not fixed yet. |

Where something is partly built, the tag names the built part and the rest separately. Where BUILT code still differs
from the target, a short **Transitional (BUILT)** paragraph says what runs today and what removes it.

## 10. Ids, aliases and history

- Each rule is defined once, at an HTML anchor carrying its id in its component doc; other docs link it
  (`node/job-api.md#NODE-JOB-0004`) and never restate it. Ids are `<AREA>-<TOPIC>-<NN>`, never renumbered.
- Ids used before 2026-10-07 still appear in code comments. They resolve through the alias index at the end of
  [decisions.md](decisions.md#alias-index), or from a shell (old id in, new id, status and link out):
  ```bash
  python3 scripts/docs_check.py resolve R91
  ```

  Section references in code comments (`§5.2` of a design) point into the frozen copies under `history/specs/`;
  [history/README.md](history/README.md) maps the old short names to files.
- New design work starts as a draft under `superpowers/specs/` with provisional ids; on acceptance its rules move
  into the component docs, real ids are allocated in decisions.md, and the draft moves to `history/specs/`.

## 11. Checks

| Command | Verifies |
|---|---|
| `python3 scripts/docs_check.py check` | The register (every old id covered, every current id defined exactly once), links, the absence of old ids and client-specific names in current docs, the research banners, and that diagrams are Mermaid (C11: an ASCII-art block must become `` ```mermaid ``, or `` ```text `` when it is a layout or pseudocode) |
| `python3 scripts/docs_check.py facts check` | That every fact of the frozen sources landed in a current doc or is classified as history |
| `python3 scripts/docs_check.py paths` | That no tracked text file outside `legacy/` holds a machine path (a home directory, a Claude session's `/tmp` dir): write `<repo>/` for the repository root, `~/` for a path under a home directory |
| `python3 scripts/test_docs_check.py` | The checker itself |
