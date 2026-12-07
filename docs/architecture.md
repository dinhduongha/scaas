# SCaaS architecture overview

> [!NOTE]
> **Not normative.** This page explains how the parts of SCaaS fit together and why. It defines no rules: every rule
> it mentions is defined once in a component doc (linked) and its rationale is in [decisions.md](decisions.md).
> Where this page and a component doc disagree, the component doc wins ([ARCH-POS-0001](decisions.md#ARCH-POS-0001)).
> For the product introduction, the doc map and reading order see [README.md](README.md).

**Contents**

| Section | Subsections |
|---|---|
| 1. [Positioning](#positioning) | [Authority model](#authority-model) · [What SCaaS is not](#what-scaas-is-not) · [Chain profiles](#chain-profiles) |
| 2. [Service model](#service-model) | |
| 3. [Components](#components) | [Layers](#layers) |
| 4. [Contract layer](#contract-layer) | [EVM token tree](#evm-token-tree) · [Meta-transactions](#meta-transactions) · [Accounts and keys](#accounts-and-keys) · [Confidential balances](#confidential-balances) · [Trading](#trading) · [Non-EVM families](#non-evm-families) |
| 5. [Node layer](#node-layer) | [Node roles](#node-roles) · [Topology](#topology) |
| 6. [Data flows](#data-flows) | [Client payment](#client-payment) · [Gasless transfer through door A](#gasless-transfer-through-door-a) · [DEX order to settlement](#dex-order-to-settlement-target-p2) · [UA registration by a relayer](#universal-account-registration-submitted-by-a-relayer-specified) · [Confidential wrap-shield, transfer, unshield-unwrap](#confidential-wrap-shield-multi-recipient-transfer-unshield-unwrap-target-p3) · [Disclosure by `SENDER_CP`](#disclosure-by-sender_cp) · [Mesh](#mesh-specified-transports) |
| 7. [Trust model](#trust-model) | [Authority after deployment](#authority-after-deployment) |
| 8. [Families](#families) | |
| 9. [Economics](#economics) | |
| 10. [Data protection](#data-protection) | |
| 11. [Glossary](#glossary) | |

<a id="positioning"></a>
## 1. Positioning

**SCaaS (SmartContract as a Service) means that the smart contracts themselves are the API services that run the
business services.** Payments, mandates, tokens and wrappers, the DEX, sealed-bid tenders, vesting, distributions and
confidential transfers are contract functions: code per network family that is immutable from the moment it is
deployed ([CTR-GEN-0002](contracts/README.md#CTR-GEN-0002)), deployed as EIP-1167 clones from an open factory on EVM and
as equivalent modules or programs elsewhere, and that checks the subject's signature, nonce, expiry and limits on
every call. ERPs, portals, mobile apps and AI agents call them the way they call any API. The contracts are the
product; everything else is a way to reach them:

- **Smart contracts** (`smartcontracts/`) — **the product.** One code base per network family: EVM (in three tiers,
  [NET-EVM-0020](networks/evm.md#NET-EVM-0020); Hedera, tier 3, is a per-chain variant of the code), Cosmos, Soroban, Move (Aptos, Sui), GRAM and Solana ([networks/README.md](networks/README.md)).
  On EVM: the token tree — one meta-transaction base, kinds by code, features chosen at creation
  ([CTR-TOK-0021](contracts/token-wrappers.md#CTR-TOK-0021), [CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022)) — the
  open factory, the DEX ([contracts/dex.md](contracts/dex.md)), accounts and mandates (Universal Account registry,
  `SmartKeyAccount`, `MandateWallet`; [contracts/accounts.md](contracts/accounts.md)), confidential balances
  ([contracts/zether.md](contracts/zether.md)), tender and the asset suite. Contract-level details:
  [§4 Contract layer](#contract-layer).
- **`scaas-node`** — infrastructure, not the product. **Anyone can run it**, and it doubles as a relayer: it submits
  subject-signed intents and pays their gas, journals every submission, indexes the chain, waits for finality and
  serves finalized facts back ([node/README.md](node/README.md)). How a node operates is up to whoever runs it: each
  operator sets its own acceptance, fee, sponsorship, denylist, gossip and peer policies and its own SLOs and
  monitoring. Operators are independent; the protocol guarantees (contract rules, signatures, nonces) do not depend on
  any of them, and the shipped defaults and the `scaas/ops` bundle are recommendations
  ([NODE-OPS-0015](node/ops.md#NODE-OPS-0015)).
- **Client-side signers** — `clientkeys` (passkey signer, 24-word seed vault, extension wallets) so that the subject
  signs on its own device ([clients/signers-clientkeys.md](clients/signers-clientkeys.md)).
- **`zether-prover`** — proofs for classical confidential amounts ([contracts/zether.md](contracts/zether.md)); the PQZ
  prover is `pqz-core/ffi` (feature `prove`, [contracts/pq-zero-knowledge.md](contracts/pq-zero-knowledge.md#CTR-PQZ-0018)).
- **The console and dApp** (`clients/app/`) — wallets, payments, DEX, Zether and node administration
  ([clients/app.md](clients/app.md)).

SCaaS depends on no ERP. Every ERP is one client of the node's job API, and every node is "standalone"
([ARCH-POS-0005](decisions.md#ARCH-POS-0005), [integration.md](integration.md)).

<a id="use-cases"></a>**Use cases.** Loyalty and rewards, B2B settlement between a brand and its distributors or
suppliers, and end-user payments — all three configurable from the first deployment; the technical focus is
meta-transactions, confidential amounts and stablecoins ([ARCH-POS-0006](decisions.md#ARCH-POS-0006)).

<a id="authority-model"></a>
### 1.1 Authority model

The difference between SCaaS and IaaS or BaaS is **who signs a valuable write**. In IaaS and BaaS the service is the
operator's server; in SCaaS the service is the contract, and a node only carries signed writes to it and reads facts
back. The three columns below:

- **IaaS**: cloud VM (e.g. EC2, Compute Engine) — the app issues JWTs, the server signs.
- **BaaS**: hosted backend (e.g. Supabase, Firebase) — the backend's auth issues JWTs, the server writes; row-level
  security reads `auth.uid()`.
- **SCaaS** — the client signs every valuable create/update.

| Criterion | IaaS | BaaS | SCaaS |
|---|---|---|---|
| Who signs a write | The application server; the client holds a server-signed JWT and the server writes on its behalf | The backend's auth service signs the JWT; the database executes; row-level security checks the `uid` | **The subject**: its device signs each operation with a passkey (WebAuthn P-256) or a wallet key. The relayer pays gas and holds no subject key |
| Trust root | The operator, the cloud provider (IAM, hypervisor), anyone holding the JWT signing key | The operator plus the project owner holding the JWT secret or the `service_role` key | The subject's authenticator or secure element, chain consensus, and contract code that is immutable at deploy on every family (no upgrade key in the trust root) |
| Who can forge a subject's write | Anyone with the JWT signing key, direct database write access or a compromised server/IAM — indistinguishable from the subject | Anyone with the JWT secret (mints any `uid`) or the `service_role` key (bypasses row-level security) | **Nobody without the subject's private key.** An operator or relayer can only refuse or delay (censorship, liveness); other relayers, or the subject or payee submitting itself, counter that |
| Non-repudiation | None: the server writes the log and can write any line | None, for the same reason | Per operation: a domain-separated signature with nonce and expiry, publicly verifiable forever |
| Audit trail | Application logs and cloud audit logs held by the operator | Database and platform logs held by the operator | An append-only distributed ledger; the ERP is a read-in replica ("Land") **through its node** |
| Authorization enforcement | Application code (an endpoint is easy to miss) | Row-level security (central, but the `service_role` key and policy bugs bypass it) | Immutable contract code checks signature, nonce, expiry and limits on **every** call; **no admin can move a subject's funds**, except the bounded, creation-time powers listed below |
| Revocation and rotation | Easy: short TTL, deny lists, rotate server keys | Easy: rotate the JWT secret, revoke refresh tokens | Harder: on-chain key rotation in a smart account; several passkeys or guardians for device loss ([contracts/accounts.md](contracts/accounts.md)) |
| Write latency and cost | Milliseconds; compute and database cost | Milliseconds; plan-based | Chain finality (seconds to minutes); gas per write, sponsored by a relayer ([Economics](#economics)) |
| Reads | Served by the server | Served by the backend with row-level security | **Unsigned**: through the node feeds, an indexer or the ERP, with ordinary JWT or session auth. Only valuable writes need client signatures |
| Land (booking into the ERP) | — | — | The ERP trusts **its own node** and, through it, the **RPC quorum**: an event is booked only when at least `quorum` independent providers return the same event set for a final range ([NODE-IDX-0001](node/indexer-feeds.md#NODE-IDX-0001)); `quorum = 1` is single-provider trust, and a compromised node can lie on `/v1/events`. "Verifiable without trusting a server" holds for **signatures**, not automatically for ERP bookings |
| Privacy | Data inside the operator's infrastructure | Same | Public ledger: both parties' identities are visible by design; amounts and balances can be hidden with Zether |
| Typical failure | A leaked JWT signing key or IAM credential = every user impersonated | A leaked JWT secret or `service_role` key = every user impersonated | A leaked key of **one** subject = only that subject, bounded by its mandate limits; a lost relayer = delay, never loss; no upgrade key exists to leak; a leaked admin key reaches only the bounded powers below, never subject balances outside the regulated class |

**Admin-power exceptions.** The complete list is in [contracts/README.md](contracts/README.md#admin-powers-complete-list);
each power is public, set at creation or bounded, and none moves a subject's balance except the regulated class's
forced transfer against a recorded order. Among them:

- a token's optional `owner`, a UA id in `GovernanceBase` ([CTR-GOV-0001](decisions.md#ctr-gov-0001--governancebase-on-every-token-kind-and-the-dex)), who only administers (grants and revokes the
  roles of the flags chosen at creation, under `grantDelay` when it adds or widens, disables a flag that was not locked,
  renounces; [CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022)), and the role
  holders of those flags, such as the `rateAdmin` (step-capped, timelocked rate changes) and the `guardian` (only
  `disableWrap`) ([CTR-TOK-0010](contracts/token-wrappers.md#CTR-TOK-0010));
- the `SCaaSDex` `owner` and the holders of its bits `LISTING` (markets, exchange targets, listed-only mode) and
  `FEE_ROUTING` (the split of each order's signed fee between relayer and treasury) — never the amount,
  [CTR-DEX-0003](contracts/dex.md#CTR-DEX-0003));
- the admin `mint` of the standalone non-EVM tokens on Soroban, GRAM and CosmWasm (a supply power, not a balance power);
- the GRAM DEX admin `WithdrawFees` (fees only; bounced payouts are claimed by their owners, [NET-TON-0003](networks/ton.md#NET-TON-0003));
- the market admins of the other DEX programs (Soroban, Sui `AdminCap`, which also sets the network once, Aptos,
  which may also sweep assets sent by mistake to its own objects, and Solana `Config.admin`: market listing and fees);
- the `issuer`/`compliance` roles of regulated tokens (only that class, against a recorded order, [CTR-AS-0017](contracts/asset-suite.md#CTR-AS-0017)).

The Cosmos DEX holds no balances between transactions, so it has no `Sweep` ([NET-COS-0004](networks/cosmos.md#NET-COS-0004)).
There is **no upgrade key** on any family.

Design consequences:

1. **Scope of client signatures.** Every valuable create or update — transfer, payment, DEX order, tender bid,
   granting or changing authority, registering a key — carries the subject's signature. The server never holds a key
   to sign for a subject. The one exception is a custodial or delegated wallet that the subject or its organization
   **explicitly** entrusted, with limits and an approval log ([INT-ERP-0002](integration.md#INT-ERP-0002),
   [CTR-ACC-0006](contracts/mandates.md#CTR-ACC-0006), [INT-ERP-0008](integration.md#INT-ERP-0008)). The node signs
   client-built `call` jobs (whose own authorization lives in the calldata) only when target and selector are in its
   call table ([NODE-JOB-0001](node/job-api.md#NODE-JOB-0001)).
2. **Passkeys** (WebAuthn, P-256) sign `authenticatorData ‖ SHA-256(clientDataJSON)` whose `challenge` is the typed
   digest of the operation (EIP-712 on EVM, the family digest elsewhere). Verifiers check `type`, `challenge`,
   `rpIdHash`, `origin` (exact), the UP and UV flags and low-`s`, with **one `clientDataJSON` grammar and one shared
   vector file for every family** ([NET-ALL-0004](networks/README.md#NET-ALL-0004)).
3. **UX.** One biometric or PIN per signature; related operations are batched under one signature over a Merkle root
   of their digests ([CTR-ACC-0008](contracts/accounts.md#CTR-ACC-0008)).
4. **Anti-lock.** Subject signatures use **contract-level lanes and nonces**, never the subject's account sequence,
   so a stuck operation on one contract never blocks the subject elsewhere ([NET-ALL-0002](networks/README.md#NET-ALL-0002)).
5. **Reads, reports and workflow** keep using JWT or session auth as in IaaS/BaaS. SCaaS is the layer for write
   authority and value; it does not replace the application database.

<a id="what-scaas-is-not"></a>
### 1.2 What SCaaS is not

| Not | Why |
|---|---|
| A custodian | Relayer lanes hold gas only; the DEX holds no balances between transactions; subject funds stay in subject-controlled accounts or wallet contracts |
| A mixer | The identities of both parties are always visible; only amounts and balances can be hidden ([contracts/zether.md](contracts/zether.md)) |
| A database replacement | Business data stays in the client's system of record; only commitments, settlements and the minimum identity linkage go on chain ([Service model](#service-model)) |
| An upgradeable platform | No proxy upgrade on any contract that holds value; **immutable at deploy on every family** (EVM clones; Aptos `upgrade_policy = "immutable"`; Sui `make_immutable` on the `UpgradeCap` in the deploy run; Solana upgrade authority `None` after `initialize`; Cosmos instantiated `--no-admin`; GRAM and Soroban as built). Each family's deploy script fails if the result is still upgradeable, and the node holds such a chain `halted` with `PROGRAM_UPGRADEABLE` ([CTR-GEN-0002](contracts/README.md#CTR-GEN-0002), [NODE-STO-0007](node/store.md#NODE-STO-0007)). New behaviour = a new version plus voluntary migration |
| A token gatekeeper | The factory is open; provenance replaces allowlists. Controlled (regulated) tokens are an explicit creation-time choice, flags 5–9 on one regulated implementation per kind, not built ([CTR-AS-0017](contracts/asset-suite.md#CTR-AS-0017); [contracts/token-wrappers.md](contracts/token-wrappers.md), [contracts/asset-suite.md](contracts/asset-suite.md)) |
| A hosted node service | The node is infrastructure anyone can run; operators are independent, set their own policies and can only refuse or delay, never forge |
| A single-ERP product | Any ERP integrates through the same job API ([integration.md](integration.md)) |
| A market maker or profit-seeking relayer market | Relayer economics are cost recovery between parties with aligned interests; token fee 0 is the B2B default ([Economics](#economics)) |

<a id="chain-profiles"></a>
### 1.3 Chain profiles

| Chain profile | Chains | Mesh | Typical relayers | Data exposure |
|---|---|---|---|---|
| **Public** (`profile = public`) | Public networks (EVM chains by tier, [NET-EVM-0020](networks/evm.md#NET-EVM-0020); Cosmos chains, Sui, Aptos, GRAM, Solana, Stellar, Pi Network) | Open mesh (gossip, opt-in per chain, policy and job) plus the pull bus for partners | Issuer, distributors, partners, third-party open relayers | The ledger is public; private windows and the per-job bus scope control what is offered to peers ([INT-ERP-0015](integration.md#INT-ERP-0015)) |
| **Private / PoA** (`profile = private`, the default) | A permissioned chain (reference: SCaaS testnet, Nethermind, Clique, one signer, forks through Fusaka, base fee 0; [networks/evm.md](networks/evm.md)) | No gossip, ever; pull bus only to admitted private peers, served by the origin only, over PQ-protected carriers | The operator's own nodes and admitted private peers | Chain-local; intents never leave the admitted set ([NODE-MESH-0006](node/mesh.md#NODE-MESH-0006), [NODE-MESH-0012](node/mesh.md#NODE-MESH-0012)) |
| **Consortium** | A permissioned or public chain shared by members | Pull bus between admitted members (SPKI-pinned mTLS or QUIC), optionally gossip for public chains | Each member runs a node | Per-job `bus_scope`: `restricted` (default), `open` (admitted peers) or `public` (also the open mesh) |

The single-node relayer that serves all three chain profiles without a mesh is BUILT; the mesh transports are SPECIFIED
([node/mesh.md](node/mesh.md), [node/gossip.md](node/gossip.md)).

Here a chain profile is the node's setting for a chain (its `profile` field, the mesh's signed `chain_profile`), public or private.
The SDK's and the CLI's chain profile is another thing: a chain's pinned data, its identity, endpoints and contracts
([scaas-sdk.md §10](clients/scaas-sdk.md#10-chain-profiles-and-native-chains)).

<a id="service-model"></a>
## 2. Service model

**Dual loop: write out (anchor or settle), read in (land).**

```mermaid
flowchart TB
    subgraph OUT["1 · Write out (anchor / settle)"]
        direction LR
        S["Subject<br/>signs"] --> OB["Client<br/>outbox"] --> JA["Node<br/>job API"] --> SIM["Simulate"] --> JR["Journal"] --> BC["Broadcast"]
    end
    CH[("Chain")]
    subgraph IN["2 · Read in (land)"]
        direction LR
        RPC["Chain<br/>RPC"] --> FG["Finality gate<br/>+ RPC quorum"] --> NE["Normalized<br/>events"] --> FD["Feed<br/>/v1/events"] --> CA["Client<br/>applies"] --> BK["ERP<br/>book"]
    end
    OUT --> CH --> IN
```

The finality gate is `depth`, `tag` or `instant` per family, plus agreement across a quorum of RPC endpoints.

| | Write out | Read in |
|---|---|---|
| Initiator | User, agent, workflow, ERP action | Node indexer |
| Pipeline | Client outbox → push (`POST /v1/jobs`) → accept checks → lease → simulate → journal (`signed`) → broadcast → follow | `final_head` → quorum hash → `getLogs` or family scan → normalized events → `feed_item(range)` → client sync |
| Controls | Idempotency key, namespace grants, registered tokens, signed fields read from the payload ([NODE-LANE-0016](node/submit-lanes.md#NODE-LANE-0016)), normalization of unbound fields ([NODE-LANE-0010](node/submit-lanes.md#NODE-LANE-0010)), the `call` target table, value-out and deposit caps ([NODE-LANE-0017](node/submit-lanes.md#NODE-LANE-0017), [NODE-LANE-0018](node/submit-lanes.md#NODE-LANE-0018)), simulation gate, gas breakers and the per-subject grief score ([NODE-LANE-0013](node/submit-lanes.md#NODE-LANE-0013)–[NODE-LANE-0015](node/submit-lanes.md#NODE-LANE-0015)) | Finality mode plus an RPC quorum over the event set ([NODE-IDX-0001](node/indexer-feeds.md#NODE-IDX-0001)), contiguous ranges, dedup by `(chain, tx_hash, log_index)` |
| Hard rule | No broadcast without a committed journal entry ([NODE-GEN-0002](node/README.md#NODE-GEN-0002)) | **No business booking before the finality gate** ([NODE-GEN-0008](node/README.md#NODE-GEN-0008)) |

Three properties distinguish a contract call from an ordinary API call:

1. **Two-phase result.** An HTTP 200, a `tx_hash` or a mined receipt is not the result. The result is the finalized
   event (`PaymentSettled`, `MetaTransactionExecuted`, …) delivered on `/v1/events`.
2. **Permanent publication.** Calldata is public forever; only data that passes the four-condition test below may be
   put in a payload.
3. **No in-place rollback.** Reversal is a new compensating transaction (refund, burn, counter-transfer).

**The four-condition test for anchoring a commitment.** Data may be anchored on chain only if all four hold
([integration.md](integration.md#data-protection)):

1. **Commitment only.** No plaintext amounts outside value transfers, no account numbers. **Recommended:** commitments
   only; a business document number, tax id or party name in clear is not recommended and never refused by the contracts:
   the payment metadata may carry it (`payNo`, schema 1 or 2) at the payer's choice, with the wallet's warning; schema 4
   for private data ([ARCH-POS-0017](decisions.md#ARCH-POS-0017), owner O5). Business documents are referenced by an
   unlinkable value: a payment `entryRef` is the commitment of its `PayMeta`, salted with 32 random bytes
   ([CTR-MTX-0003](contracts/metatx.md#CTR-MTX-0003)); other anchored records use a salted commitment such as
   `keccak256(salt ‖ payload)` with a per-record salt (current formats: [INT-ERP-0023](integration.md#INT-ERP-0023)).
2. **Separable, destroyable salt.** Each salt is 256-bit CSPRNG output, stored off chain in the client's secret store,
   keyed by the record. Deleting the salt makes the on-chain value permanently unlinkable (crypto-shredding).
3. **Corporate anchor address.** Commitments are published from one address per legal entity, never from
   per-counterparty addresses that would reveal a relationship graph.
4. **Batching for high-frequency streams.** Delivery proofs, decision logs and similar records are committed as a
   periodic Merkle root (hourly or daily), hiding business cadence.

Value transfers necessarily show sender, receiver and amount on public chains (the transparent mode); hiding amounts
uses Zether; hiding the relationship itself is out of scope by design ("not a mixer").

**Two-phase saga vs one-transaction atomic settlement.**

| | Two-phase saga (client-led) | One-transaction atomic settlement (SCaaS-led) |
|---|---|---|
| Use | Bridging to off-chain systems: bank rails, payment gateways, physical delivery, approvals | Token payments, DEX trades, mandates, tender deposits and refunds, loyalty |
| Mechanism | Client state machine with compensation steps; the on-chain step is one leg | Contract atomicity: all legs in one transaction or none |
| Failure | Can stall between phases; needs timeouts and compensation jobs | **Token fee collected ⇔ operation completed**; any failure reverts everything and the nonce is not consumed |
| Latency | Bound by the slowest party (seconds to days) | One inclusion plus finality |
| Risk control | Maker-checker, compensations | `validUntil`, lane nonces, mandate caps, price limits signed by the subject |

When every leg is on chain, use one-transaction settlement. When a leg is off chain, anchor the on-chain leg **after**
the off-chain leg is irrevocable, or give the saga a funded on-chain compensation path. Atomic settlement is BUILT for
payments (a `MetaTransfer` with `entryRef`), the DEX (`SCaaSDex.mtxSettle`, one taker against several makers, each leg
verified by its sell token) and mandates (`MandateWallet.payUnderMandate`,
named `mtxPayUnderMandate`); generic saga orchestration is a client concern.

**Anchoring as proof of action.** For automated agents and workflows the anchor gives a tamper-evident proof that a
decision or commitment existed at a time, without publishing it; the relayers make agent payments frictionless (the
agent signs, a relayer pays gas); Zether keeps commercial amounts confidential while disclosure keeps them auditable.

<a id="components"></a>
## 3. Components

<a id="layers"></a>
### 3.1 Layers

Every change that adds or changes an entry point is specified, reviewed and built **bottom-up through these layers**,
each layer clean before the one above it; the rule is [ARCH-POS-0022](review.md#ARCH-POS-0022) (layer coverage, owner
2026-12-01). A layer above the SDK may stay a frame until it is built; no layer is built while its spec is missing.

```mermaid
flowchart BT
  L0["L0 core math<br/>pqz-core · zether-prover"]
  L1["L1 verification<br/>precompile (pqz-core/nethermind) · EIP-2537 for Zether"]
  L2["L2 contracts<br/>EVM and each family"]
  L3["L3 signers<br/>ua-rs and the other ua-*"]
  L4["L4 SDK<br/>scaas-sdk"]
  L5["L5 app cores<br/>pqvault-core · pqchat-core"]
  L6["L6 CLI and bindings<br/>scaas-cli · UniFFI · FRB"]
  L7["L7 clients<br/>scaas-app · scaas-tui"]
  N["node (side service)<br/>scaas-node"]
  V["verifier service (side service)<br/>scaas-pqz-verifier"]
  X["across every layer<br/>vectors + clientkeys · deploy, catalogue, gas rows"]
  L1 --> L0
  L2 --> L1
  L3 --> L2
  L4 --> L3
  L5 --> L4
  L6 --> L5
  L7 --> L6
  N -. relays and indexes .-> L2
  L4 -. calls .-> N
  V -. runs L0 verify .-> L0
  L2 -. checks its signed verdicts .-> V
  L4 -. asks for verdicts .-> V
  X -.- L0
  X -.- L2
  X -.- L4
```

| Layer | What it is | Where | Builds on |
|---|---|---|---|
| L0 core math | relations and circuits, statement builders, transcripts, hash constants, parameter sets; prove and verify | `pqz-core` (`pqzl`, `pqzh`, `stmt`, `ffi`, `params/sets`), `clients/zether-prover` | — |
| L1 verification | where a proof or signature is checked on the chain: the precompiles SCaaS ships (`PQZ` in `PRECOMPILE` mode, ML-DSA) and the standard chain precompiles SCaaS requires (`0x01`–`0x08`; EIP-2537 for Zether and the BLS UA kinds) or uses where the chain has it (P256VERIFY, optional); the contracts that call them are L2 ([ARCH-POS-0039](decisions.md#ARCH-POS-0039)) | `pqz-core/nethermind`; the chain's own precompiles | L0's verify |
| L2 contracts | the tokens, registry, governance, DEX — the authority for every rule they enforce | `smartcontracts/evm/`, `smartcontracts/{soroban,solana,near,algorand,move,ton,cosmos}/` | L1 |
| L3 signers | keys, seeds, typed signing of every entry; `ua-rs` is the one signer from the SDK down | `clients/ua-rs`, `clients/ua-{c,cxx,qt,cs,py,go,dart,dart-frb}` | L2's typed structs |
| L4 SDK | one call per operation, quotes and gas rows, records, reads over RPC lists | `clients/scaas-sdk`, `clients/scaas-rpc`, `clients/scaas-profile` | L3 |
| L5 app cores | application logic above the SDK | `clients/pqvault-core`, `clients/pqchat-core`, `clients/scaas-matrix` | L4 |
| L6 CLI and bindings | one CLI command per SDK call; the SDK in every language | `clients/scaas-cli`, the SDK's bindings | L4, L5 |
| L7 clients | end-user programs | scaas-app, scaas-tui | L6 |
| node | the open relayer and indexer in front of the contracts | `scaas-node` | L2 (a side service) |
| verifier service | checks a proof off the chain and signs a verdict the contracts check (`OFFCHAIN` mode); a separate service run outside the stack, like the node ([ARCH-POS-0039](decisions.md#ARCH-POS-0039)) | `scaas-pqz-verifier` | L0's verify; its verdicts are checked by L2 (a side service) |
| across every layer | the one source of bytes; how a release ships | `smartcontracts/vectors/` with `clients/clientkeys`; deploy scripts, the factory catalogue, the gas tables | — |

<details>
<summary><b>Every component</b> — path, role and status (EVM, Hedera and non-EVM contracts, scripts, node, store, prover, clients, CI)</summary>

| Component | Path | Role | Status |
|---|---|---|---|
| EVM contracts | `smartcontracts/evm/` (Foundry; `src/{account,chains,common,confidential,dex,factory,governance,hedera,metatx,pqz,trade,ua,wallet,zether}`) | Target: the token tree `MetaTxBase` → `ERC20MetaTx` → `MetaTokenBase` → kinds `NORMAL`, `WRAPPED`, `NORMAL_ZETHER`, `WRAPPED_ZETHER` ([CTR-TOK-0021](contracts/token-wrappers.md#CTR-TOK-0021)); the libraries `TradeLib`, `GovernanceLib`, `WrappedLib`, `ZetherLib`, `HederaLib`, with pay inline behind the `PAYABLE` flag in `MetaTokenBase` (no `PayLib`; [CTR-TOK-0024](contracts/token-wrappers.md#CTR-TOK-0024)); `OpenFactory` for tokens and DEX clones ([CTR-TOK-0025](contracts/token-wrappers.md#CTR-TOK-0025)); `SCaaSDex`; `MandateWallet`; `SmartKeyAccount`; `UARegistry` (`src/ua/`); the Zether verifiers (bn254, BLS12-381), `ZetherDisclosure`, `ZetherStatements`. Build profiles `scaas-testnet`, `zether`, `gnosis`, `celo` | BUILT (P1a–P1e): `MetaTxBase` → `ERC20MetaTx` → `MetaTokenBase`, kind `NORMAL` = `NormalToken`, kind `WRAPPED` = `WrappedToken` (1–8 legs, native-coin leg) + `WrappedLib`, `AdminLib` (since the governance build `GovernanceBase` / `GovernanceLib` and the chain's `GovernanceRouter`, branch `governance`), `HederaLib`, and `OpenFactory` with `createToken`/`TokenConfig`; `TradeLib` and the `SCaaSDex` clone (P2), the `*_ZETHER` kinds and `ZetherLib` (P3), `MandateWallet` and `SmartKeyAccount` (P4); the v1 line, the old `ZetherToken` and the typed structs in `legacy/` (P3–P5). SPECIFIED: `PqzToken` |
| Hedera contracts | the EVM implementations | No separate contracts: the EVM implementations deployed with `IS_HEDERA` (HIP-632 signatures, fail-closed HTS checks; [CTR-TOK-0023](contracts/token-wrappers.md#CTR-TOK-0023)) | code BUILT (P1c–P1d) and kept unchanged; nothing deployed on Hedera, a tier-3 chain ([NET-EVM-0020](networks/evm.md#NET-EVM-0020)): `IS_HEDERA` is an immutable of every implementation; `HederaLib` (`smartcontracts/evm/src/hedera/`) holds the HIP-632 path, and the HTS association is called from `WrappedLib` init; the Hedera wrapper children are deleted (the v1 `HederaMetaToken` is in `legacy/p5/`) |
| Cosmos contracts | `smartcontracts/cosmos/` (CosmWasm workspace) | `scaas-token` (CW20 + meta-op), `scaas-mandate`, `scaas-dex`, shared `scaas-metaop` | BUILT |
| Soroban contracts | `smartcontracts/soroban/` | SEP-41 token + `pay`, mandate, DEX; native auth as the meta-tx (Stellar and Pi Network) | BUILT |
| Move contracts | `smartcontracts/move/{aptos,sui}/` | Package `scaas`: `meta` (per-subject account + lanes), mandate, DEX | BUILT |
| GRAM contracts | `smartcontracts/ton/` (Tolk) | Jetton master/wallet with public key + lanes (`SignedTransfer`), mandate, escrow DEX | BUILT |
| Solana program | `smartcontracts/solana/` (Anchor) | Program `scaas`: subject account PDA, `LanePda`, mandate, DEX | BUILT |
| Build and test scripts | `smartcontracts/scripts/{build,test,deploy,devnet}.sh <family>`; `scripts/capped` | One entry point per family; heavy runs capped at 4 GB, one at a time | BUILT |
| `scaas-node` | `scaas-node/` | Rust relayer: gateway, submit lanes, indexer, drift, DEX venue, admin; mesh envelope library | BUILT with the legacy pull job source; store, job API, admin auth and gateway additions SPECIFIED; mesh transports SPECIFIED ([node/README.md](node/README.md)) |
| Node store | (in `scaas-node`) | Jobs, feeds, configuration authority, credentials, audit, DEX book, mesh tables; SQLite, PostgreSQL or MySQL | SQLite store BUILT; the rest SPECIFIED ([node/store.md](node/store.md)) |
| `zether-prover` | `clients/zether-prover/` (Rust, `cdylib` + `rlib`, WASM) | Key generation (EIP-2333 paths), ElGamal, Σ-protocol + Bulletproofs (n = 64), disclosure openings, BSGS, `zether-cli`, `zether-read-balance` | BUILT (unaudited); no PQ code: the PQZ prover is `pqz-ffi`'s feature `prove` ([CTR-PQZ-0018](contracts/pq-zero-knowledge.md#CTR-PQZ-0018)) |
| `clientkeys` | `clients/clientkeys/` (ESM, `@noble` / `@scure`) | Passkey signer, 24-word seed vault, Zether keys and balance cache | BUILT (EVM-centric; seed vault v2); the device-bound vault v3, non-EVM signers, `fam/*`, `wallets/*` and `UAKey` SPECIFIED ([clients/signers-clientkeys.md](clients/signers-clientkeys.md)) |
| `clients/app/` | `scaas/clients/app/` (React + Vite) | Console and dApp over every family: contracts, wallets, DEX book, Zether, node administration (built-in login or OIDC) | SPECIFIED ([clients/app.md](clients/app.md)) |
| ERP connectors | in the client's codebase | Outbox, push and sync jobs, payment provider, portal, DEX accounting | one worked example: [integration-odoo-example.md](integration-odoo-example.md) |
| CI | `.github/workflows/ci.yml` (`scaas-ci`) | forge tests (OpenZeppelin v5.7.0 (`cab19933`) and forge-std v1.17.0 (`f3dae6e6`), pinned by commit, sha256 and tree id in `scripts/vendor.sh`, `vendor/`), `scaas-testnet` build, cargo clippy `-D warnings`, cargo test, EVM end-to-end on anvil; one `contract-<family>` job per on-chain family ([CTR-GEN-0001](contracts/README.md#CTR-GEN-0001)) | BUILT; non-EVM end-to-end on localnets local only |

</details>

**Target and built.** The contract sections below describe the target that the component docs specify. The built EVM
code has the P1 base, the kinds, the DEX clone, `MandateWallet` and `SmartKeyAccount` on the base (P1–P4), and the node
and clientkeys on that ABI (P5); the older lines are in `legacy/` (the old `ZetherToken` in `legacy/p3/`, the typed
structs in `legacy/p4/`, the v1 line in `legacy/p5/`); every component doc says what is built in a *Transitional (BUILT)*
note naming the phase ([contracts/token-wrappers.md](contracts/token-wrappers.md#transitional-built-tokens),
[contracts/metatx.md](contracts/metatx.md#transitional-built)). Nothing is deployed, so the target replaces the built
lines in place; there is no migration between them.

<a id="contract-layer"></a>
## 4. Contract layer

The contracts are the product ([Positioning](#positioning)), so most of the design work sits here. Four pressures
shape every EVM contract: code is **immutable** once deployed, so every power must be visible at creation and can
only shrink afterwards; a contract is limited to **24,576 bytes** (EIP-170), so features cannot all live in one
bytecode; subjects hold **no gas**, so every write must be relayable without giving the relayer any authority; and
amounts may need to be **private yet auditable**. The subsections show how each part answers them. Rules live in the
linked docs; this page only explains the fit.

<a id="evm-token-tree"></a>
### 4.1 EVM token tree

```mermaid
classDiagram
    MetaTxBaseCore <|-- UAMetaTxBaseCore
    UAMetaTxBaseCore <|-- ERC20MetaTx
    ERC20MetaTx <|-- MetaTokenBase
    GovernanceBaseCore <|-- MetaTokenBase
    MetaTokenBase <|-- NormalTokenCore
    MetaTokenBase <|-- WrappedTokenCore
    MetaTokenBase <|-- ZetherLayer
    MetaTokenBase <|-- PqzLayer
    MetaTokenBase <|-- RegulatedBase
    NormalTokenCore <|-- NormalToken : 0 NORMAL
    WrappedTokenCore <|-- WrappedToken : 1 WRAPPED
    NormalTokenCore <|-- NormalZetherToken : 2 NORMAL_ZETHER
    ZetherLayer <|-- NormalZetherToken
    WrappedTokenCore <|-- WrappedZetherToken : 3 WRAPPED_ZETHER
    ZetherLayer <|-- WrappedZetherToken
    NormalTokenCore <|-- NormalPqzToken : 4 NORMAL_PQZ
    PqzLayer <|-- NormalPqzToken
    WrappedTokenCore <|-- WrappedPqzToken : 5 WRAPPED_PQZ
    PqzLayer <|-- WrappedPqzToken
    RegulatedBase <|-- RegulatedKinds : 8 to 13
    class MetaTxBaseCore {
        <<abstract>>
        MetaTransaction, lanes, SigCheck
        mtxExecute, mtxBatch, cancelNonce
    }
    class UAMetaTxBaseCore {
        <<abstract>>
        UA signer, UAEnvelope
    }
    class ERC20MetaTx {
        <<abstract>>
        ERC-20, MetaTransfer, token fee, UA ledger
    }
    class GovernanceBaseCore {
        <<abstract>>
        admin, holder bits, grants
    }
    class MetaTokenBase {
        <<abstract>>
        features, provenance, pay if PAYABLE
    }
    class ZetherLayer {
        <<abstract>>
        classical confidential balances
    }
    class PqzLayer {
        <<abstract>>
        post-quantum confidential balances
    }
    class RegulatedBase {
        <<abstract>>
        freeze, force, pause, lists, compliance
    }
    class RegulatedKinds {
        8 NORMAL_REGULATED
        9 WRAPPED_REGULATED
        10 NORMAL_ZETHER_REGULATED
        11 WRAPPED_ZETHER_REGULATED
        12 NORMAL_PQZ_REGULATED
        13 WRAPPED_PQZ_REGULATED
    }
```

*The built tree on `dev` ([CTR-TOK-0021](contracts/token-wrappers.md#CTR-TOK-0021), [CTR-MTX-0007](contracts/metatx.md#CTR-MTX-0007)):
every kind of `OpenFactory.TokenKind` (6 and 7 are retired and never reused); each regulated kind `<Kind>RegulatedToken`
adds `RegulatedBase` to the core of its unregulated kind (for example `NormalPqzRegulatedTokenCore` is
`NormalPqzTokenCore` + `RegulatedBase`). The libraries (`TradeLib`, `GovernanceLib`, `WrappedLib`, `ZetherLib`,
`HederaLib`; [CTR-TOK-0024](contracts/token-wrappers.md#CTR-TOK-0024)) are left out of the picture.*

One base serves every SCaaS contract: `MetaTxBase` carries the signed call, the nonce lanes and the one signature
check (`SigCheck`, [CTR-MTX-0025](contracts/metatx.md#CTR-MTX-0025)), so `MandateWallet`, `SmartKeyAccount` and
third-party contracts are gasless in the same way as tokens ([CTR-MTX-0022](contracts/metatx.md#CTR-MTX-0022)).
`ERC20MetaTx` adds what only a balance holder can do (the typed transfer, a token fee, the UA ledger), and
`MetaTokenBase` adds trade, pay and administration. Every token is made by `OpenFactory` as an EIP-1167 clone of a
registered implementation, initialized in the same call, and answers its own provenance
([CTR-TOK-0025](contracts/token-wrappers.md#CTR-TOK-0025), [CTR-TOK-0017](contracts/token-wrappers.md#CTR-TOK-0017)).

| Kind | `PAYABLE` | `MINTABLE` | `BURNABLE` | `RATE_ADJUSTABLE` | `WRAP_DISABLEABLE` | `RESCUABLE` | `FREEZE`, `FORCE`, `PAUSE`, `ALLOWLIST`, `DENYLIST` |
|---|---|---|---|---|---|---|---|
| `NORMAL` | yes | yes | yes | — | — | yes | refused (`FeatureNotBuilt`): kind 8 `NORMAL_REGULATED`, not built |
| `WRAPPED` | yes | as a hybrid (`maxSupply ≠ 0`) | — | yes | yes | yes | refused (`FeatureNotBuilt`): kind 9 `WRAPPED_REGULATED`, not built |
| `NORMAL_ZETHER` | yes | yes | yes | — | — | yes | refused (`FeatureInvalidForKind`) |
| `WRAPPED_ZETHER` | yes | as a hybrid | — | yes | yes | yes | refused (`FeatureInvalidForKind`) |

*Valid features per kind: the "Valid kinds" column of [CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022) and
`validBits()`; `RESCUABLE` is set at creation iff `rescueTo ≠ 0`, `MINTABLE` on a wrapped kind iff `maxSupply ≠ 0`; the bit table and its disclosure sentences are `smartcontracts/vectors/governance/governance_bits.json`.
Build 3zb + 3zc (BUILT, branch `burner-wrap-caps`): bit 30 `BURNER` on every Normal kind, exclusive
with `BURNABLE` (only a role holder burns, its own balance, within its grant: [CTR-GOV-0029](decisions.md#CTR-GOV-0029)); bit 31
`SUPPLY_CAP_ADJUSTABLE` on every wrapped kind (`maxSupply` and the wrap cap `maxWrapSupply` changeable by the admin after
`grantDelay`; every wrapped kind counts `totalWrapped()`: [CTR-GOV-0030](decisions.md#CTR-GOV-0030)).
The regulated flags 5–9 live on one regulated implementation per kind, never per feature
([CTR-GOV-0003](decisions.md#ctr-gov-0003--a-plain-transfer-stays-0-one-regulated-implementation-per-kind-never-per-feature),
[CTR-AS-0017](contracts/asset-suite.md#CTR-AS-0017)); the regulated confidential kinds follow
[CTR-GOV-0017](decisions.md#ctr-gov-0017--regulated-confidential-kinds-the-rules). The PQZ kinds take the same row as their
Zether counterparts. Governance BUILT on branch `governance` (T3 `7825361b` to T10b `ac29de05`); regulated kinds SPECIFIED.*

**Why kinds are code and features are flags.** EIP-170 caps every implementation at 24,576 bytes, and the built
Zether kinds are already over it ([CTR-ZTH-0046](contracts/zether.md#CTR-ZTH-0046)): one contract per combination of
features would not fit, and one contract with everything would not either. So the large, structural differences
(underlying legs or not, a confidential layer or not) are separate implementations, each audited for only what it
holds, while the small switches are bits chosen at creation; the code behind each switch exists once, in an external
library shared by every implementation, inside a per-implementation size budget
([CTR-TOK-0024](contracts/token-wrappers.md#CTR-TOK-0024)). A creator therefore gets "one leg, pay off, rate fixed" without
anyone writing a class for it.

**Why the owner can only give things up.** There is no upgrade key, so the flags a token is born with are the most it
can ever do: an optional `owner` grants and revokes the roles of those flags (adding or widening a holder takes two
calls within `[eta, eta + grantDelay]`), may clear a flag that was not locked, and may renounce, after which nobody
administers the token (`renounceAdmin` reverts while a bit that is not locked has a live root, so the admin revokes
them first; a locked bit's holders survive it); a role holder exercises only its flag, within its `Grant` if limited
([CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022), [CTR-TOK-0010](contracts/token-wrappers.md#CTR-TOK-0010)).
Wallets read `features()`, `lockedFeatures()`, `owner()`, the role holders and `grantOf`, so a holder can see the whole power set before
accepting a token. Hedera is not a creator's choice but a per-chain parameter of each implementation (`IS_HEDERA`,
[CTR-TOK-0023](contracts/token-wrappers.md#CTR-TOK-0023)); a wrapper leg may be the native coin
([CTR-TOK-0026](contracts/token-wrappers.md#CTR-TOK-0026)).

<a id="meta-transactions"></a>
### 4.2 Meta-transactions

```mermaid
flowchart LR
    SUB["Subject<br/>signs EIP-712 typed data"]
    SUB -->|"MetaTransfer<br/>transfer or payment"| SUBM
    SUB -->|"MetaTransaction<br/>any allowlisted function"| SUBM
    SUBM["Submitter pays the gas fee<br/>company relayer, open relayer or payee"]
    SUBM -->|"mtxExecuteTransfer"| TOK["Token<br/>moves its own balance"]
    SUBM -->|"mtxExecute"| SELF["Any MetaTxBase contract<br/>runs a self-call"]
    TOK -.->|"optional token fee"| SUBM
    SELF -.->|"token fee NONE outside tokens"| OFF["Gas fee booked off chain"]
```

*Two signed structs, one relayer path; the contract itself checks relayer binding, expiry, lane nonce and signature
before anything runs ([CTR-MTX-0017](contracts/metatx.md#CTR-MTX-0017), [CTR-MTX-0023](contracts/metatx.md#CTR-MTX-0023)).*

Subjects hold no gas, and many never will (a loyalty member, a supplier's clerk, an AI agent). So the subject signs
and anyone may submit: a relayer pays the gas fee and can delay or refuse an intent but never change it. The signature
is checked inside the contract it targets — the EIP-712 `verifyingContract` is that contract, and the domain `salt`
is the chain's `chain_uid` ([NET-ALL-0022](networks/README.md#NET-ALL-0022)) — so there is no trusted forwarder and no
bundler between the subject and its funds ([CTR-MTX-0016](contracts/metatx.md#CTR-MTX-0016)).

There are two signed structs because wallets must show what is signed. A transfer or payment is a typed
`MetaTransfer` that a wallet displays field by field ("send `value` to `to`", with `entryRef` for a payment); anything
else is a generic `MetaTransaction` whose `data` is a call of one of the contract's **own** functions, from a fixed
selector allowlist ([CTR-MTX-0019](contracts/metatx.md#CTR-MTX-0019)). The self-call runs first and the token fee is charged
after, so a failed operation costs the subject nothing. Each subject has independent **lanes** (2D nonces), so a stuck
payment never blocks an unrelated one, and a payment request derives its own lane so it can be paid at most once
([CTR-MTX-0003](contracts/metatx.md#CTR-MTX-0003)).

Who pays is a commercial choice, not a contract change. The submitter always pays the gas fee; a token fee, signed in the
intent and paid in the token, is how a relayer is paid back ([gas fee and token fee](../README.md#fee-terms)): the company
relayer with token fee 0 (the B2B default), a token fee to an open relayer, the payee submitting the payer's signed cheque
itself, or the payee co-signing to pay the token fee ([payers](contracts/metatx.md#payers), [payee fee](contracts/metatx.md#payee-fee)). A sponsorship
policy is node configuration ([node/sponsorship.md](node/sponsorship.md)).

<a id="accounts-and-keys"></a>
### 4.3 Accounts and keys

```mermaid
flowchart LR
    subgraph DEV["Keys on the subject's device"]
        K1["secp256k1 key"]
        K2["Passkey P-256"]
        K3["ed25519, Schnorr, BLS,<br/>multisig, PQ, Zether keys"]
    end
    NAT["Native account<br/>EOA address"]
    UA["Universal Account<br/>32-byte id"]
    SKA["SmartKeyAccount<br/>ERC-1271, many keys"]
    MW["MandateWallet<br/>holds the payer's funds"]
    REG["UARegistry"]
    GUA["Guardian"]
    DEL["Delegate"]
    T["Token or any<br/>MetaTxBase contract"]
    K1 --> NAT & SKA
    K2 --> UA & SKA
    K3 --> UA
    REG -.->|"record with PoP"| UA
    GUA -.->|"recovery after a delay"| SKA
    NAT -->|"owns"| MW
    DEL -->|"pays within the caps"| MW
    NAT -->|"signs as itself"| T
    UA -->|"UA meta-tx"| T
    SKA -->|"ERC-1271"| T
    MW -->|"pays as the wallet"| T
```

*Who signs for whom: a key signs for a native account, a Universal Account or a `SmartKeyAccount`; a delegate signs
for a `MandateWallet` within caps its owner set.*

An account is whoever can produce a valid signature, and SCaaS has three forms ([contracts/accounts.md](contracts/accounts.md)).
A **native account** is what the chain already understands, and never registers. A **Universal Account** is the
default for subjects: a 32-byte id derived from key data, so any key type works on any family without a contract per
user ([universal-account](contracts/accounts.md#universal-account)). Because a token must know how to verify such a
key, the id is registered once per chain in the admin-free UA registry (`UARegistry`) with a proof of possession that
binds the id, its attributes (the PQZ key and the KEM record) and the PQZ proof hash — no chain, no registry and not the caller (UA-8: the
same registration is valid on every chain), so a relayer can submit the registration and
onboarding is gasless ([CTR-UA-0007](contracts/accounts.md#CTR-UA-0007)).

A UA never rotates: its key is its identity ([CTR-UA-0013](contracts/accounts.md#CTR-UA-0013)). A subject that needs a
stable address across key changes, guardian recovery or compatibility with contracts that only understand `address`
uses a **`SmartKeyAccount`**, an ERC-1271 contract with several keys whose key management is itself a meta-transaction
([CTR-ACC-0011](contracts/accounts.md#CTR-ACC-0011), [CTR-ACC-0010](contracts/accounts.md#CTR-ACC-0010)). Delegated payment
is not an account form: a **`MandateWallet`** holds the payer's funds and lets a delegate pay approved payees within
per-payment and per-period caps, revocable at once. It replaces an allowance: a bug in one mandate reaches only
the funds in that wallet, and the payer pays no gas for an `approve` ([CTR-ACC-0006](contracts/mandates.md#CTR-ACC-0006)).

<a id="confidential-balances"></a>
### 4.4 Confidential balances

```mermaid
flowchart LR
    U["Underlying leg<br/>ERC-20 or native coin"]
    subgraph TOK["WrappedZetherToken"]
        P["Public balance<br/>ERC-20"]
        S["Shielded balance<br/>acc and pending per UA"]
    end
    V["Zether verifier<br/>bn254 or BLS12-381"]
    R["UARegistry"]
    ST["ZetherStatements"]
    D["ZetherDisclosure"]
    U -->|"wrap"| P
    P -->|"unwrap"| U
    P -->|"mtxShield"| S
    S -->|"mtxUnshield"| P
    U -->|"mtxWrapShield"| S
    S -->|"mtxUnshieldUnwrap"| U
    S -->|"mtxConfidentialTransfer, M legs"| S
    S -.->|"verify proof"| V
    S -.->|"requireAuthorized"| R
    ST -.->|"reads account state"| S
    D -.->|"reads transfer entry"| S
```

*Public and shielded paths of a confidential kind ([CTR-ZTH-0044](contracts/zether.md#CTR-ZTH-0044),
[CTR-ZTH-0045](contracts/zether.md#CTR-ZTH-0045)); `NORMAL_ZETHER` has only shield and unshield.*

Businesses need amounts hidden from competitors and visible to their auditor; identities stay public by design ("not
a mixer"). The confidential kinds therefore add a **layer over the public balance** instead of a separate token: the
public ERC-20 balance works as on any token, value enters the shielded balance from it or straight from an
underlying leg, and leaves the same two ways. The reserve invariant counts the shielded supply, and no minter can
create shielded value ([CTR-ZTH-0044](contracts/zether.md#CTR-ZTH-0044)). A shielded transfer has `M` recipient legs
under one proof; the sender may add **decoys** that receive an encryption of 0 so an observer cannot tell the real
recipient ([CTR-ZTH-0037](contracts/zether.md#CTR-ZTH-0037)).

Audit is a set of **openings**, not a backdoor. The sender can prove one leg's amount with `SENDER_CP` without
revealing the randomness that would open every leg, decoys included; a recipient opens its own leg; an optional
auditor key — best held as a k-of-n threshold key — reads the per-transfer auditor ciphertext and nothing else, and a
sender may leave the auditor out of a transfer, visibly, when the token's immutable `auditorMode` is OPTIONAL ([CTR-ZTH-0040](contracts/zether.md#CTR-ZTH-0040),
[CTR-ZTH-0041](contracts/zether.md#CTR-ZTH-0041), [CTR-ZTH-0042](contracts/zether.md#CTR-ZTH-0042)). How much of each
transfer is stored is fixed per token (`disclosureMode` BUNDLE or COMPACT, specified) and chosen per call within it (
[CTR-ZTH-0038](contracts/zether.md#CTR-ZTH-0038)).

Verification and disclosure sit **outside** the token: one verifier per curve, the stateless `ZetherDisclosure` and
`ZetherStatements` serve every Zether token ([CTR-ZTH-0043](contracts/zether.md#CTR-ZTH-0043),
[CTR-ZTH-0046](contracts/zether.md#CTR-ZTH-0046)). That keeps each token under EIP-170 and gives a checker one canonical
contract to call. Confidential kinds refuse the regulated flags today ([CTR-ZTH-0047](contracts/zether.md#CTR-ZTH-0047); their regulated forms follow [CTR-GOV-0017](decisions.md#ctr-gov-0017--regulated-confidential-kinds-the-rules)), and
classical Zether is open on every chain with the BLS12-381 precompiles, unaudited, behind the per-chain kind gate ([CTR-ZTH-0052](contracts/zether.md#CTR-ZTH-0052)).

<a id="trading"></a>
### 4.5 Trading

The order book lives in the node; on chain a DEX call matches or routes signed orders, pays every party in the same
call and ends holding nothing ([CTR-DEX-0001](contracts/dex.md#CTR-DEX-0001); sequence 3 in [Data flows](#data-flows)).
A SCaaS token needs **no allowance** to trade: the signer's `TradeOrder` names the one DEX that may pull its funds,
and the sell token itself checks the signature and the signed price limit before moving exactly the fill into that
DEX ([CTR-DEX-0013](contracts/dex.md#CTR-DEX-0013), [CTR-DEX-0015](contracts/dex.md#CTR-DEX-0015)). The order has no maker
or taker role, so the same signature can rest in the node's book or take, and the same orders can be executed against
AMM pools instead of makers, with the surplus above each signed limit paid to its signer
([exchange settlement](contracts/dex.md#exchange)). A leg in an outside token is checked by the DEX and pulled through
the separate `DexPuller`, so the DEX itself never holds a user allowance ([CTR-DEX-0022](contracts/dex.md#CTR-DEX-0022)).

Each `SCaaSDex` is a clone made by the same factory, with an `owner` set at creation
([CTR-DEX-0024](contracts/dex.md#CTR-DEX-0024)). The factory's `isDex` is **advisory**: wallets and the node use it to
warn about or refuse an unknown DEX, but tokens never consult it, so the factory registrar gains no power over trades
([CTR-DEX-0019](contracts/dex.md#CTR-DEX-0019)). The fee rate is in each signed order; a holder of `FEE_ROUTING` decides only who
shares it ([CTR-DEX-0003](contracts/dex.md#CTR-DEX-0003)).

<a id="non-evm-families"></a>
### 4.6 Non-EVM families

The other families implement the same three pieces — token, mandate, DEX — in their own idiom
([common model](networks/README.md#model)); the target signed kinds are `MetaCall` and `MetaTransfer` everywhere
([NET-ALL-0026](networks/README.md#NET-ALL-0026)).

| Family | Meta-tx mechanism (BUILT) | Account model | DEX settlement | Confidential |
|---|---|---|---|---|
| EVM, Hedera (reference) | `MetaTransaction` / `MetaTransfer` in the contract (EIP-712, `salt = chain_uid`) | native EOA or ERC-1271, Universal Account ledger in the token, `SmartKeyAccount` | `SCaaSDex` clone, token-verified `TradeOrder`s | Zether kinds (development chains); PQ Zether on the SCaaS testnet ([contracts/pq-zero-knowledge.md](contracts/pq-zero-knowledge.md)) |
| Cosmos | contract-level `Relay{payload, auth}` | CW20 balances per account; passkey owners as UA ids ([NET-ALL-0021](networks/README.md#NET-ALL-0021)) | CW20 `TransferFrom` under an allowance to the DEX contract | none |
| Soroban (Stellar, Pi) | native Soroban authorization entries (nonce + ledger expiry) | native accounts or a custom account (`__check_auth`) | two `require_auth` in one call | none |
| Move — Aptos | contract-level, one `Account` object per owner with lanes | the `Account` object holds any asset | legs moved inside one transaction | none |
| Move — Sui | contract-level, shared `Account<T>` per subject with lanes | the `Account<T>` holds the coin | two `Account<T>` legs | none |
| GRAM | custom jetton wallet verifies `SignedOp` (cells) | the jetton wallet carries the public key and lanes | escrow (holds funds briefly; no `transferFrom`) | none |
| Solana | program-level, `SmartKeyAccount` PDA + `LanePda`; signature through the precompile instruction | the PDA owns SPL token accounts | DEX program | none |

*Details per family: [networks/README.md](networks/README.md#families-and-chains),
[DEX per family](networks/README.md#dex-per-family), [availability](networks/README.md#availability).*

<a id="node-layer"></a>
## 5. Node layer

The node carries signed writes to the contracts and finalized facts back; it never holds a subject key
([node/README.md](node/README.md)).

<a id="node-roles"></a>
### 5.1 Node roles

One binary; modules are switched in configuration ([node/README.md](node/README.md#roles)). Shapes: full node (all
roles), mesh relayer (submit + mesh), forwarder (mesh only) — every shape is ERP-free.

| Role | What it does | Listener |
|---|---|---|
| **gateway** (door A) | Public intake of signed meta-txs and DEX orders from anyone: normalize, simulate, enqueue ([node/gateway.md](node/gateway.md)) | `[modules] gateway_bind` (default `127.0.0.1:8547`); auth `none` (loopback only), `bearer` or `hmac` ([NODE-GW-0002](node/gateway.md#NODE-GW-0002)) |
| **job API** | External server-side clients push jobs, cancel, read feeds, push watch lists and token subsets ([node/job-api.md](node/job-api.md)) | `[api] bind` (default `127.0.0.1:8548`), HMAC per API key ([NODE-JOB-0005](node/job-api.md#NODE-JOB-0005)) |
| **submit** | Per-chain lanes: lease → simulate → journal → sign → broadcast → follow → replace or gap-fill; consumption checks ([node/submit-lanes.md](node/submit-lanes.md)) | — |
| **indexer** | Finality gate + RPC quorum → normalized events → `feed_item(range)`; drift reports ([node/indexer-feeds.md](node/indexer-feeds.md)) | — |
| **dex venue** | Price-time order book per market (limit, IOC, FOK, partial fills), settle jobs, final-event watcher; the book lives in the node store ([NODE-DEX-0014](node/dex-venue.md#NODE-DEX-0014)) | gateway `/v1/dex/*` |
| **mesh** | Envelope `scaas-intent/1.2`, acceptance policy, exclusivity, pull bus, gossip, landed hints, announces, DEX book replication ([node/mesh.md](node/mesh.md), [node/gossip.md](node/gossip.md)); the envelope library is BUILT with 43 conformance vectors | `[mesh] bind` (HTTPS mTLS), `[gossip] listen` (QUIC/TCP) |
| **admin** | `/healthz`, `/readyz`, `/metrics` (open); `/v1/admin/*` (roles) ([node/admin-auth.md](node/admin-auth.md)) | `[modules] admin_bind` (default `127.0.0.1:9108`); optional separate `[modules] metrics_bind` |

<a id="topology"></a>
### 5.2 Topology

```mermaid
flowchart TB
    subgraph CALLERS["Callers"]
        direction LR
        ADMINS["Admins<br/>app/ · automation · shell"]
        ERP["ERP / back office<br/>push job · sync job"]
        PUB["Wallets, app,<br/>partners, agents"]
        PEER["Admitted peers<br/>and open mesh"]
    end
    subgraph NODE["scaas-node"]
        direction LR
        AAPI["Admin API"]
        JAPI["Job API"]
        GW["Gateway"]
        MESH["Mesh / gossip"]
    end
    STORE[("Store")]
    LANES["Lanes"]
    IDX["Indexer"]
    CHAINS[("Chain RPCs")]
    ADMINS -->|"JWT / OIDC"| AAPI
    ERP -->|"HMAC key"| JAPI
    PUB -->|"public"| GW
    PEER -->|"mTLS · QUIC · gossip"| MESH
    AAPI --> STORE
    JAPI --> STORE
    GW --> STORE
    MESH --> STORE
    STORE --> LANES -->|"submit"| CHAINS
    CHAINS -->|"index"| IDX --> STORE
```

| Caller | Enters through | Endpoint or transport | Authentication |
|---|---|---|---|
| `clients/app/` (React + Vite) | admin API | login / session | JWT (built-in users, or an optional OIDC IdP) |
| Automation | admin API | admin endpoints | OIDC client credentials |
| Host shell | the store directly | `scaas-node admin …` (the CLI writes the store) | host access |
| ERP or back office, push job (outbox) | job API | `POST /v1/jobs`, cancel, `PUT /v1/watch`, `/v1/tokens` | API key (HMAC) |
| ERP or back office, sync job | job API | `GET /v1/jobs?cursor=`, `GET /v1/events?cursor=` | API key (HMAC) |
| Wallets, app, partners, agents | gateway | `/v1/metatx`, `/v1/ops`, `/v1/ua-*`, `/v1/dex/*` | the subject's signature in each intent |
| Admitted peers | mesh | HTTPS mTLS (X25519MLKEM768) `/v1/mesh/*`; QUIC `/scaas/bus/1.2` | pinned peer keys |
| Open mesh | gossip | libp2p gossipsub over QUIC (PQ) or TCP+Noise | per-message validation |
| Prometheus | metrics listener | `/healthz`, `/readyz`, `/metrics` (scrape) | — |

The store holds `job`, `job_event`, `feed_item`, `chain`, `token`, `lane`, `namespace`, keys, audit, `dex_*`,
`intent` and `gossip_*`; lanes (`submit` / `lane_runner`) send to the EVM, Hedera, Cosmos, Soroban, Aptos, Sui, GRAM
and Solana RPCs, and the indexer reads them back.

Transitional (BUILT): today the node pulls work from one ERP and writes indexed ranges back to it; a per-chain switch
moves each chain to the push model, and the pull path is removed in one step afterwards
([NODE-JOB-0010](node/job-api.md#NODE-JOB-0010), [node/runbooks.md](node/runbooks.md#cutover)).

<a id="data-flows"></a>
## 6. Data flows

Each flow is a caption plus a sequence diagram; the participants are named as in the component docs. Diagrams show
the target; the caption says what is built.

<a id="client-payment"></a>
### 6.1 Client payment

The subject signs on its device, the client's outbox pushes the intent to its own node, and the client books the
payment only from the finalized feed ([INT-ERP-0018](integration.md#INT-ERP-0018),
[NODE-GEN-0008](node/README.md#NODE-GEN-0008)); built: the payment `MetaTransfer` and `mtxPay` on `MetaTokenBase` (P1b–P5).

```mermaid
sequenceDiagram
    participant DEV as Subject device
    participant ERP as Client app (ERP)
    participant JOB as Node job API
    participant LANE as Submit lane
    participant TOK as Token
    participant IDX as Indexer and feed
    ERP->>DEV: MetaTransfer typed data (entryRef, validUntil)
    DEV-->>ERP: signature (passkey or wallet key)
    ERP->>ERP: verify, write the outbox row in the business transaction
    ERP->>JOB: POST /v1/jobs (idempotency key)
    JOB->>JOB: recompute the digest, token registered, normalize unbound fields
    JOB->>LANE: job accepted
    LANE->>LANE: lease, simulate, journal signed, broadcast
    LANE->>TOK: mtxExecuteTransfer(t, sig)
    TOK-->>TOK: PaymentSettled(entryRef)
    IDX->>TOK: logs of the final range, RPC quorum
    IDX-->>ERP: GET /v1/events range item with PaymentSettled
    ERP->>ERP: book the payment
```

<a id="gasless-transfer-through-door-a"></a>
### 6.2 Gasless transfer through door A

Anyone posts a signed intent to the public gateway, which simulates before it queues
([NODE-GW-0001](node/gateway.md#NODE-GW-0001), [node/gateway.md](node/gateway.md)); built for EVM with the built digest
name `metaTxDigest`.

```mermaid
sequenceDiagram
    participant W as Wallet or partner
    participant GW as Node gateway
    participant LANE as Submit lane
    participant TOK as Token
    participant IDX as Indexer
    W->>GW: POST /v1/metatx (chain, token, m, signature)
    GW->>GW: breaker, strict parse, normalize unbound fields
    GW->>TOK: simulate the call
    TOK-->>GW: success
    GW->>GW: intent_id = mtxDigest, insert a job in ~gateway
    GW-->>W: 202 queued, intent_id
    LANE->>LANE: lease, journal signed, broadcast
    LANE->>TOK: mtxExecuteTransfer(m, signature)
    TOK->>TOK: relayer, expiry, lane nonce, signature, fee
    TOK-->>TOK: Transfer, MetaTransactionExecuted(digest)
    IDX->>TOK: read the final range
    W->>GW: GET /v1/intents/intent_id
    GW-->>W: job state
```

<a id="dex-order-to-settlement-target-p2"></a>
### 6.3 DEX order to settlement (target, P2)

Role-free `TradeOrder`s rest in the node's book and settle in one call that pays every party
([CTR-DEX-0015](contracts/dex.md#CTR-DEX-0015), [node/dex-venue.md](node/dex-venue.md)); built (P2b–P5): `mtxSettle`,
`LegSettled` / `MatchFailed`.

```mermaid
sequenceDiagram
    participant MK as Maker wallet
    participant TK as Taker wallet
    participant VEN as Node gateway and venue
    participant LANE as Submit lane
    participant DEX as SCaaSDex
    participant ST as Sell token (SCaaS)
    participant PUL as DexPuller
    MK->>VEN: POST /v1/dex/orders (TradeOrder, sig)
    VEN->>VEN: rest in the book, price-time priority
    TK->>VEN: POST /v1/dex/orders (TradeOrder, sig)
    VEN->>VEN: match one taker against its makers
    VEN->>LANE: settle job (call)
    LANE->>DEX: mtxSettle(settlements)
    DEX->>ST: mtxTrade(order, sig, fill) per SCaaS leg
    ST->>ST: signature, expiry, nonce, signed price limit
    ST-->>DEX: transfer the fill into the DEX
    DEX->>PUL: pull(token, from, fill) per outside-token leg
    DEX->>DEX: pay destinations, fee split, refunds, balances unchanged
    DEX-->>VEN: LegSettled, seen by the final-event watcher
    VEN-->>MK: fill on the book feed
```

On non-EVM families settlement is bound to the relayer, and the venue re-checks the on-chain market every poll
([DEX per family](networks/README.md#dex-per-family)). Orders the book cannot match may instead be exchanged against
AMM pools with `mtxExchange` ([CTR-DEX-0020](contracts/dex.md#CTR-DEX-0020)).

<a id="universal-account-registration-submitted-by-a-relayer-specified"></a>
### 6.4 Universal Account registration submitted by a relayer (SPECIFIED)

The proof of possession binds the id, its attributes and the PQZ proof hash — no chain, no registry and not the caller — so
the gateway can pay for it, and anyone can copy the same registration to another chain ([CTR-UA-0007](contracts/accounts.md#CTR-UA-0007), [NODE-GW-0003](node/gateway.md#NODE-GW-0003)).

```mermaid
sequenceDiagram
    participant APP as Client app (clientkeys)
    participant GW as Node gateway
    participant LANE as Submit lane
    participant REG as UARegistry
    participant VER as Kind verifier
    APP->>APP: ua = uaOf(kind, keyData)
    APP->>APP: portable PoP over registrationDigest (no chain context, the same pop serves every chain)
    APP->>APP: the key signs the PoP
    APP->>GW: POST /v1/ua/register (chain, kind, keyData, attrs, pop, pqzPop?)
    GW->>GW: recompute the id, not yet registered, PoP of cheap kinds
    GW->>LANE: call job in ~gateway to chain.ua_registry
    GW-->>APP: 202 queued
    LANE->>REG: register(kind, keyData, attrs, pop, pqzPop)
    REG->>VER: verify the PoP, capped staticcall
    VER-->>REG: valid
    REG->>REG: store the record and every field, UARegistered(ua, kind, keyData, attrs, popHash, pqzPop, checked)
    APP->>REG: registrationOf(ua), checkedOf(ua)
```

The same call, with the same bytes, registers the UA on any other chain (anyone submits it; [CTR-UA-0031](contracts/accounts.md#CTR-UA-0031)).

<a id="confidential-wrap-shield-multi-recipient-transfer-unshield-unwrap-target-p3"></a>
### 6.5 Confidential: wrap-shield, multi-recipient transfer, unshield-unwrap (target, P3)

Value enters the shielded balance straight from an underlying leg and leaves straight to one
([CTR-ZTH-0045](contracts/zether.md#CTR-ZTH-0045), [CTR-ZTH-0037](contracts/zether.md#CTR-ZTH-0037)); built (P3) on development
chains only: `WrappedZetherToken` (`mtxWrapShield`, `mtxUnshieldUnwrap`; plan 5h names), Zether ops relayed through `mtxExecute`,
and `ITransferDisclosure`.

```mermaid
sequenceDiagram
    participant SND as Sender (clientkeys, zether-prover)
    participant RLY as Node (relayer)
    participant TOK as WrappedZetherToken
    participant STM as ZetherStatements
    participant VER as Zether verifier
    participant RCV as Recipient
    SND->>RLY: MetaTransaction mtxWrapShield(u, amountIn, ua)
    RLY->>TOK: mtxExecute(m, sig)
    TOK->>TOK: pull leg u at its rate, credit pending of ua
    SND->>STM: transferStatement(token, ...)
    SND->>SND: prove M legs (real and decoys) under one proof
    SND->>RLY: MetaTransaction mtxConfidentialTransfer(payload, proof, "", beneficiary, "")
    RLY->>TOK: mtxExecute(m, sig)
    TOK->>VER: verify the proof (no authSig: the proof of x is the authorization)
    TOK->>TOK: debit the sender, credit each leg, store the bundle hash
    RCV->>TOK: mtxRollOver (direct, anyone), then decrypt off chain
    RCV->>RLY: MetaTransaction mtxUnshieldUnwrap(..., (u, recipient, amount, minOut))
    RLY->>TOK: mtxExecute(m, sig)
    TOK->>VER: verify the unshield proof
    TOK-->>RCV: pay leg u, nothing minted
```

<a id="disclosure-by-sender_cp"></a>
### 6.6 Disclosure by `SENDER_CP`

The sender proves one leg's amount without handing over `s`; the checker verifies off chain or through the stateless
`ZetherDisclosure`, and no attestation is written ([CTR-ZTH-0040](contracts/zether.md#CTR-ZTH-0040),
[CTR-ZTH-0043](contracts/zether.md#CTR-ZTH-0043), [CTR-ZTH-0039](contracts/zether.md#CTR-ZTH-0039)).

```mermaid
sequenceDiagram
    participant SND as Sender (clientkeys)
    participant CHK as Checker (auditor or counterparty)
    participant TOK as Zether token
    participant DSC as ZetherDisclosure
    SND->>SND: rebuild s from the seed and the on-chain sendCounter
    SND->>SND: SENDER_CP opening of leg j (A1, A2, z)
    SND->>CHK: token, entryRef, j, amount, opening
    alt off chain
        CHK->>TOK: R from transferEntry(entryRef) (stored in state)
        CHK->>CHK: zether-prover verify_opening on leg j
    else through ZetherDisclosure
        CHK->>TOK: disclosure()
        CHK->>DSC: verifyTransferAmount(token, entryRef, j, amount, SENDER_CP, opening)
        DSC->>TOK: transferEntry(entryRef), verifier(), auditorKey()
        DSC->>DSC: DLEQ on leg j (R read from the stored blob)
        DSC-->>CHK: true or false (a view)
    end
    CHK->>CHK: record the result in its own books
```

<a id="mesh-specified-transports"></a>
### 6.7 Mesh (SPECIFIED transports)

The origin wraps a bus-eligible intent in `scaas-intent/1.2`, signs `hub.sig`, optionally assigns `exclusive` → peers
pull (bus) or receive (gossip) → acceptance levels L0–L3 → store → scheduler → a job in the `~mesh` namespace →
submit. Landed hints trigger consumption reads ([node/mesh.md](node/mesh.md)).

<a id="trust-model"></a>
## 7. Trust model

| Boundary | Crossing | Control |
|---|---|---|
| Subject device ↔ everything | Signatures only; keys never leave the device (seed, passkey, Zether secret `x`) | [CTR-ACC-0008](contracts/accounts.md#CTR-ACC-0008), [CLI-SGN-0011](clients/signers-clientkeys.md#CLI-SGN-0011), [CLI-SGN-0010](clients/signers-clientkeys.md#CLI-SGN-0010) |
| Client ↔ node job API | HMAC per API key, namespace-scoped, idempotent; API keys only for external **server-side** clients, never in browser, mobile or desktop apps or extensions | [NODE-JOB-0004](node/job-api.md#NODE-JOB-0004), [NODE-JOB-0005](node/job-api.md#NODE-JOB-0005), [NODE-ADM-0006](node/admin-auth.md#NODE-ADM-0006) |
| Operator ↔ node admin | Built-in users (Argon2id) or optional OIDC; roles; audit. Configuration automation uses OIDC client credentials or the host CLI | [node/admin-auth.md](node/admin-auth.md) |
| Anyone ↔ gateway | Optional bearer or HMAC; body cap 64 KiB; concurrency 32; simulate before queueing; reverse-proxy rate limit | [NODE-GW-0002](node/gateway.md#NODE-GW-0002) |
| Node ↔ peers | Bus: SPKI-pinned mTLS or QUIC, admission per request; gossip: scoring, rate limits, validation | [NODE-MESH-0003](node/mesh.md#NODE-MESH-0003), [NODE-GSP-0002](node/gossip.md#NODE-GSP-0002), [NODE-GSP-0007](node/gossip.md#NODE-GSP-0007) |
| Node ↔ chain | Simulation gate; finality gate = at least `quorum` independent endpoints agree on the final head **and on the normalized event set** of every range, else no ingest and `/readyz` red; `quorum = 1` is single-provider trust, reported at start and as `scaas_finality_quorum{chain}`; breakers | [NODE-IDX-0001](node/indexer-feeds.md#NODE-IDX-0001), [NODE-IDX-0002](node/indexer-feeds.md#NODE-IDX-0002), [NODE-LANE-0005](node/submit-lanes.md#NODE-LANE-0005) |
| Contract ↔ caller | Signature, lane nonce, expiry, `mode`, fee cap, contract-only allowance | [contracts/metatx.md](contracts/metatx.md), [CTR-TOK-0001](contracts/token-wrappers.md#CTR-TOK-0001) |
| Node ↔ secrets | TOML and keystores only; the store holds no secret | [NODE-STO-0003](node/store.md#NODE-STO-0003) |

The node is trusted for **liveness and for the truth of the event feed it serves** (a compromised node can lie on
`/v1/events`). It is never trusted with subject funds or subject keys. The event-set quorum bounds what one dishonest
RPC provider can inject (a provider sees pending payments through the node's own simulate calls); it does not bound a
compromised node — a second independent event source is PLANNED ([node/indexer-feeds.md](node/indexer-feeds.md#limitations)).

**Two key axes.** Authorization keys and confidentiality keys are separate:

| Axis | Key | Purpose | Custody |
|---|---|---|---|
| `auth_custody` | secp256k1 / ed25519 / P-256 signing keys | Authorizes spending (EIP-712, family `MetaCall`/`MetaTransfer`, WebAuthn) | The subject's device (passkey, seed vault) or wallet extension; for explicitly entrusted custodial or delegated wallets, a KMS/HSM (FIPS 140-3 Level 3) behind the custody adapter (PLANNED) |
| `conf_custody` | Zether secret `x` (bn254 or BLS12-381); PQ Zether 32-byte leaf | Decrypts balances, builds proofs | The subject's device (seed path ending `…/7`; the PQ leaf sealed in the key worker); for organizations a threshold-MPC or enclave key oracle with a narrow interface (`zk_mul_by_x(points, ctx)`, `zk_nonce_commit`, `zk_response`) — commercial HSMs do not support these curves (PLANNED) |

Leaking one axis does not compromise the other: a leaked signing key cannot read balances; a leaked `x` cannot move
funds (except for `SELF_SCHNORR` accounts). Relayer lane keys are a third, unrelated class (gas only,
[node/submit-lanes.md](node/submit-lanes.md)). The node never needs `x` ([clients/signers-clientkeys.md](clients/signers-clientkeys.md#custody-axes)).

**Key management of the relayer.** Lane keys sign outer transactions only (the `Signer` seam has a local signer
today; KMS/HSM signers plug in behind it); environment-variable key custody (`env:`) is for development only. A
payment request is pinned by the typed-data domain (`chainId`, `verifyingContract`, and — specified — `salt =
chain_uid`, derived from the genesis hash and the chain id) and expires at `validUntil`; a subject can revoke an unused signature with
`cancelMetaNonce(batch)` (specified name `cancelNonce`). On private chains the B2B token-fee mode is `NONE`
with `MODE_RESTRICT_RELAYER` and `fee = 0`; on public chains the gateway also accepts intents paying a token fee from anyone.

<a id="authority-after-deployment"></a>
### 7.1 Authority after deployment

No contract has an upgrade key, so what each party can still do after deployment is fixed at creation and public.
The table is a map of the [complete admin-power list](contracts/README.md#admin-powers-complete-list) for the EVM
target; the rules are at the linked anchors.

| Who | Can | Cannot | Rule |
|---|---|---|---|
| Factory registrar (multisig before mainnet) | register implementation versions, deprecate a version (marks, never blocks), enable Zether on development chains | touch any token or DEX, change a deployed implementation, stop a token from working | [CTR-TOK-0018](contracts/token-wrappers.md#CTR-TOK-0018), [CTR-TOK-0025](contracts/token-wrappers.md#CTR-TOK-0025) |
| Token `owner` (optional, a UA id; 0 = none) | grant (two calls under `grantDelay` when adding or widening), limit by a `Grant`, and revoke the roles of the flags set at creation, clear a flag that was not locked, transfer or renounce ownership | set a flag, act on a flag without holding the role, touch a reserve, renounce while an unlocked bit has a live root | [CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022), [CTR-GOV-0001](decisions.md#ctr-gov-0001--governancebase-on-every-token-kind-and-the-dex) |
| Token role holders (`minter`, `rateAdmin`, `guardian`; `issuer`, `compliance` on the regulated implementations, not built; `burner`, SPECIFIED build 3zb + 3zc) | the power of their flag only, within their `Grant`, each direct call with the token's chain word ([CTR-GOV-0028](decisions.md#CTR-GOV-0028)'s Change, SPECIFIED): mint to a public balance (a hybrid's minted units are unbacked, under `maxSupply`), burn its own balance (`BURNER`), a timelocked rate step, disable wrap, and on the regulated implementations freeze, forced transfer against a recorded order, bounded pause; a delegable holder grants narrower leaves | mint into a shielded balance, touch a reserve, move balances outside `FORCE` or `MODERATE` (public balances only), upgrade | [CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022), [CTR-AS-0017](contracts/asset-suite.md#CTR-AS-0017) |
| DEX `owner` and holders of `LISTING`, `FEE_ROUTING` | list or delist a market, list exchange targets, switch listed-only mode (`LISTING`); set the fee split (`FEE_ROUTING`) | touch funds, change a signed fee amount, pause the whole DEX | [CTR-DEX-0003](contracts/dex.md#CTR-DEX-0003) |
| Anyone, `rescue` | move what a token or a `DexPuller` does not owe to its immutable `rescueTo` | choose the destination, touch a leg's reserve | [CTR-GOV-0006](decisions.md#ctr-gov-0006--rescue-to-an-immutable-rescueto) |
| `GovernanceRouter` (one per chain and UA registry; no owner, holds nothing) | relay a subject's signed owner or holder op (typed `mtx<Op>` / `ua<Op>`, fee 0) to the target it names, naming the subject only for that call | act without the subject's signature, run a generic call, hold a balance | [CTR-GOV-0015](decisions.md#ctr-gov-0015--no-operator-delay-on-a-governance-holder) |
| Auditor (ideally a k-of-n threshold key) | read the per-transfer auditor ciphertext `C_aud` of transfers that include it, give an `AUDITOR` opening | read anyone's balance (`acc`, `pending`), read a transfer whose sender left it out | [CTR-ZTH-0041](contracts/zether.md#CTR-ZTH-0041), [CTR-ZTH-0042](contracts/zether.md#CTR-ZTH-0042) |
| Relayers and nodes | submit, delay or refuse an intent; choose the fee recipient where the intent leaves it unbound | change any signed field, move funds, sign for a subject | [CTR-MTX-0017](contracts/metatx.md#CTR-MTX-0017), [NODE-LANE-0016](node/submit-lanes.md#NODE-LANE-0016) |
| `UARegistry`, `ZetherDisclosure`, `ZetherStatements` | nobody administers them | — | [CTR-UA-0015](contracts/accounts.md#CTR-UA-0015), [CTR-ZTH-0043](contracts/zether.md#CTR-ZTH-0043) |

<a id="families"></a>
## 8. Families

SCaaS groups chains into six families, each with one contract code base and one node adapter
([ARCH-POS-0002](decisions.md#ARCH-POS-0002)): `evm` (EVM chains including Hedera), `cosmos`, `soroban` (Stellar, Pi
Network), `move` (`aptos`, `sui`), `ton` and `solana`. Contract-level meta-transactions are the default on every
family; open relayers form the mesh. How each family realises the meta-tx, the account, the DEX and confidentiality
is summarised in [Non-EVM families](#non-evm-families); per-family detail, the head-of-line table and the availability
matrices are in [networks/README.md](networks/README.md).

<a id="economics"></a>
## 9. Economics

**Break-even of a relayer earning token fees** (an order-of-magnitude argument): a meta-tx on Gnosis costs about $0.00015 of
gas; at a 10× markup the margin is about $0.0015 per transaction; a relayer with an SLA RPC, a small VPS and gas float
costs about $45–70 per month, so break-even is about $60 / $0.0015 = **40,000 transactions per month**. Most
enterprises do not reach this early. Hence:

1. Relayers are run by parties with an aligned business interest (issuer, distributors, partners, the payee), not by a
   fee market. The only in-protocol reward is the intent's own token fee (`fee` / `feeRecipient`): no mesh sponsorship pool, no
   forwarder pay, no stake ([NODE-MESH-0005](node/mesh.md#NODE-MESH-0005)). The opt-in `SponsorshipPool` is an application
   contract, not a mesh reward ([NODE-SPN-0004](node/sponsorship.md#NODE-SPN-0004)).
2. **B2B default token fee 0** (`MODE_FEE_NONE` + `MODE_RESTRICT_RELAYER` to the company relayer,
   [INT-ERP-0006](integration.md#INT-ERP-0006)): the gas fee is an operating expense of the company relayer, booked per
   transaction. `MODE_FEE_NONE` is also the cheapest mode (about 8,300 gas less than a meta-tx taking a token fee).
3. Payee-side relaying removes the relayer dependence for incoming payments.
4. A sponsorship policy (gas subsidy for qualifying inbound payments) is a node policy row, never a contract feature
   ([node/sponsorship.md](node/sponsorship.md)).
5. The relayer fee-spread metric (SLI W3B-06) may be negative by design ([node/ops.md](node/ops.md)).

<a id="data-protection"></a>
## 10. Data protection

SCaaS takes no position on any one country's law ([ARCH-POS-0004](decisions.md#ARCH-POS-0004)). Deployments map these
technical controls to their own regime (GDPR-class: lawful basis, minimization, erasure, retention, cross-border
transfer, processor agreements):

1. **No personal data on chain, recommended.** On chain go addresses, amounts (or ciphertexts), salted `entryRef`s,
   digests and commitments. Names, document numbers, tax ids, order numbers or free text are not recommended: a warning,
   not a ban ([ARCH-POS-0017](decisions.md#ARCH-POS-0017), owner O5). A payer may put them in a payment's metadata in clear
   (`payNo`, schema 1 or 2), where they are public and searchable forever, and wallets warn before signing; schema 4 (an
   encrypted body) for private data. Factual point: the transaction carries `from` and `to` in clear, so a holder of the
   document who learns something identifying the payment can link the payer's address to the payer. A CI guard on
   calldata types (allow `address`, `bool`, `uint*`, `int*`, `bytes32`, `bytes32[]`; deny `string` and `bytes` except
   declared proof and signature fields and the declared `PayMeta.payNo` and `PayMeta.body`) is PLANNED.
2. **Linkage off chain.** The mapping address ↔ party lives in the client's system of record and can be erased there.
3. **Minimized node state.** The node store keeps payloads (payer, payee, amounts) only as long as needed
   (`job_retention_secs`: 30 days for terminal jobs; feeds 7 days); backups are encrypted, file mode 0600 or database
   grants ([node/store.md](node/store.md)).
4. **Logs carry no payloads** ([node/ops.md](node/ops.md)).
5. **Private chains and private bus scope** for data that must not reach third parties ([Chain profiles](#chain-profiles)).

Crypto-shredding, disclosure for reconciliation and the land gate are in
[integration.md](integration.md#data-protection).

<a id="glossary"></a>
## 11. Glossary

<details>
<summary><b>Terms</b> — subject, intent, relayer, lane, namespace, finality gate, UA, kind, feature flag, opening and more</summary>

| Term | Meaning |
|---|---|
| **Subject** | The party whose value moves or whose authority is exercised: a person, a company, an AI agent, a device. Subjects sign; nobody signs for them. |
| **Intent** | A subject-signed, domain-separated authorization of exactly one operation on exactly one contract (a meta-transaction on EVM, a `MetaCall`/`MetaTransfer` elsewhere). Valid until `validUntil`; executes at most once. |
| **Envelope** | The wire wrapper of an intent between nodes: `scaas-intent/1.2` JSON with the family body, `intent_id`, origin signature `hub.sig`, optional `exclusive`, `hop_count` ([node/mesh.md](node/mesh.md#envelope)). |
| **`intent_id` / digest** | The 32-byte digest the contract computes and emits in `MetaTransactionExecuted.digest` (EVM: EIP-712 `_hashTypedDataV4`; other families: their family digest). The dedup key everywhere ([NODE-MESH-0008](node/mesh.md#NODE-MESH-0008)). |
| **Relayer** | A process holding gas-paying keys that submits subject intents as outer transactions. It cannot alter an intent; it can only submit, delay or refuse it. |
| **Node** | `scaas-node`, the Rust process that runs the relayer roles ([Node roles](#node-roles)). |
| **Lane** | One gas-paying relayer account on one chain (derived from a mnemonic at a BIP-44 account index, or a raw key), with its own outer nonce or sequence; a stuck lane never blocks another. Also the subject-side 2D nonce space: a **subject lane** = `(from, batch)` on EVM, `(subject, lane)` elsewhere ([NET-ALL-0002](networks/README.md#NET-ALL-0002)). |
| **Outer nonce** | The chain-level nonce or sequence of a relayer lane account; journaled before broadcast ([NODE-LANE-0004](node/submit-lanes.md#NODE-LANE-0004)). |
| **Family** | A group of chains sharing one contract code base and one node adapter: `evm` (incl. `hedera`), `cosmos`, `soroban`, `move` (`aptos`, `sui`), `ton`, `solana`. |
| **Chain** | One network, keyed by `chain_key = family:network` (`evm:100`, `hedera:296`, `sui:mainnet`, `aptos:1`, `ton:-239`, `solana:<genesis>`, `cosmos:<chain-id>`, `soroban:pubnet`). CAIP-2 is a display field only ([INT-ERP-0010](integration.md#INT-ERP-0010)). |
| **Chain profile** | `public` or `private` per chain; default `private` (fails closed). Private-chain intents never leave admitted private peers and never touch gossip. |
| **Namespace** | The node's tenant unit (`[a-z0-9-]{3,40}`; reserved `~gateway`, `~mesh`, `~dex`): granted chains, token subset, external-client API keys, quotas. The node has no notion of "company" ([NODE-JOB-0003](node/job-api.md#NODE-JOB-0003)). |
| **Store** | The node's durable state: jobs, job events, index ranges, configuration, key metadata, audit log, DEX book, mesh tables. SQLite, PostgreSQL or MySQL; one owner process per store ([NODE-STO-0004](node/store.md#NODE-STO-0004), [NODE-STO-0006](node/store.md#NODE-STO-0006)). |
| **Job** | A unit of submission work in the store (`metatx`, `call`, `signed_op` or `tombstone`), identified by `uid` and by its idempotency tuple ([NODE-JOB-0002](node/job-api.md#NODE-JOB-0002), [NODE-JOB-0004](node/job-api.md#NODE-JOB-0004)). |
| **Outbox** | The client-side table where a business transaction records "this must go on chain", committed atomically with the business change; the client pushes outbox rows to the node ([INT-ERP-0018](integration.md#INT-ERP-0018)). |
| **Feed** | A cursor-paged change log served by the node: `/v1/jobs` (job state changes) and `/v1/events` (finalized chain ranges, balances, DEX items) ([NODE-IDX-0004](node/indexer-feeds.md#NODE-IDX-0004), [NODE-IDX-0005](node/indexer-feeds.md#NODE-IDX-0005)). |
| **Anchor** | Write-out direction: publishing a commitment or settling value on chain. |
| **Land** | Read-in direction: a finalized on-chain fact delivered to a system of record. Nothing lands before the finality gate. |
| **Settlement** | A transfer of value whose on-chain execution completes a business obligation (payment, trade, tender award). |
| **`entryRef`** | The 32-byte reference carried by a payment op and emitted in `PaymentSettled`; links an on-chain payment to a business document; 32 random bytes ([CTR-MTX-0003](contracts/metatx.md#CTR-MTX-0003)). Some requirement texts call it `payId`. |
| **Finality gate** | The rule that decides when a block range is final: `depth` (n confirmations), `tag` (`finalized`) or `instant` (BFT families), plus a quorum of independent RPC endpoints returning the same event set ([NODE-IDX-0002](node/indexer-feeds.md#NODE-IDX-0002)). |
| **Consumed** | Job state: the subject nonce moved past the intent's nonce through a transaction this node did not land (or has not attributed yet). Never a failure by itself ([NODE-LANE-0009](node/submit-lanes.md#NODE-LANE-0009)). |
| **UA** | Universal Account: an account identifier derived from key data, an EOA generalised to every signature scheme — the native address for a chain's native accounts (never registered), otherwise `keccak256(keccak256(kind_tag) ‖ key_data)` (32 bytes, kind-tagged, top 96 bits non-zero), registered per chain with a portable proof of possession that binds the UA, its attributes (PQZ key, KEM record) and the PQZ proof hash — no chain, registry or caller, so registration is relayable and copyable to any chain (UA-8) ([contracts/accounts.md](contracts/accounts.md)). The built registry uses the Zether-only `keccak256(encodedY)` form until the UA registry replaces it ([CTR-UA-0022](contracts/accounts.md#CTR-UA-0022)). |
| **Mandate** | An on-chain spending authorization held by a subject's wallet contract (`MandateWallet`): delegate, per-payment and per-period caps, payees, expiry, revocation ([CTR-ACC-0006](contracts/mandates.md#CTR-ACC-0006)). |
| **Kind** | The implementation a token is cloned from, chosen at creation: `NORMAL`, `WRAPPED` (1–8 legs), `NORMAL_ZETHER`, `WRAPPED_ZETHER`; the post-quantum kinds are reserved ([CTR-TOK-0021](contracts/token-wrappers.md#CTR-TOK-0021)). Code, not a setting. |
| **Feature flag** | A bit of a token's `features`, chosen at creation (`PAYABLE`, `MINTABLE`, `BURNABLE`, `RATE_ADJUSTABLE`, `WRAP_DISABLEABLE`, `RESCUABLE`, the regulated `FREEZE`, `FORCE`, `PAUSE`, `ALLOWLIST`, `DENYLIST`; SPECIFIED for build 3zb + 3zc: `BURNER`, `SUPPLY_CAP_ADJUSTABLE`); per flag locked or disableable, never set later ([CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022)). |
| **Owner** | A token's or a DEX's optional administrator, a UA id: grants and revokes the roles of its flags, may clear an unlocked flag, may renounce for good; it acts on a flag only through a role ([CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022), [CTR-GOV-0001](decisions.md#ctr-gov-0001--governancebase-on-every-token-kind-and-the-dex)). |
| **Role holder** | A UA id granted the role of a flag (`minter`, `rateAdmin`, `guardian`, `issuer`, `compliance`), whole or within a `Grant`; it can use only that flag's power and keeps the role after the owner renounces ([CTR-TOK-0022](contracts/token-wrappers.md#CTR-TOK-0022)). |
| **Shield / unshield** | Moving value into or out of a confidential token's shielded (encrypted) balance, from or to the public balance (`mtxShield`, `mtxUnshield`) or straight from or to an underlying leg (`mtxWrapShield`, `mtxUnshieldUnwrap`) ([CTR-ZTH-0045](contracts/zether.md#CTR-ZTH-0045)). |
| **Decoy** | A recipient leg of a confidential transfer that receives an encryption of 0, added by the sender to hide the real recipient ([CTR-ZTH-0037](contracts/zether.md#CTR-ZTH-0037)). |
| **Opening** | Data that proves the amount of one confidential transfer leg to a checker without revealing a key: `SENDER_S`, `RECEIVER_X`, `AUDITOR`, `SENDER_CP` ([CTR-ZTH-0040](contracts/zether.md#CTR-ZTH-0040)). |
| **`chain_uid`** | `keccak256("scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId))`: one word identifies a chain (a chain id or a genesis hash alone is not unique), and it is the `salt` of every SCaaS signing domain ([NET-ALL-0022](networks/README.md#NET-ALL-0022); BUILT 2026-12-02 for EVM and Hedera). |

</details>
