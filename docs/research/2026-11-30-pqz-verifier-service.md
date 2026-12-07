> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The PQZ verifier as a service: routing fields, filters, stores and prior art (research, 2026-11-30)

Written 2026-11-30 for the owner's ruling CTR-PQZ-0081 (the off-chain PQZ verifier as a service with a direct and an
external-store transport), before its spec (`docs/superpowers/specs/2026-11-30-pqz-verifier-service.md`). The owner asked
for careful study first. **This is research, not a spec and not a rule: nothing is decided here.** Every proposal below
is for the owner to accept or change. Code it names is **UNAUDITED** ([ARCH-POS-0014](../decisions.md#ARCH-POS-0014)).
Figures are tagged [measured] (file named), [cited] (source named) or [estimate].

**Contents**

1. [Starting point: what is built](#1-starting-point-what-is-built)
2. [Routing and filtering fields](#2-routing-and-filtering-fields)
3. [A verifier's configuration as a filter](#3-a-verifiers-configuration-as-a-filter)
4. [Prior art](#4-prior-art)
5. [Store backends](#5-store-backends)
6. [Threats of the routing fields](#6-threats-of-the-routing-fields)
7. [Findings the spec must carry](#7-findings-the-spec-must-carry)
8. [Open questions for the owner](#8-open-questions-for-the-owner)
9. [Sources](#9-sources)

## 1. Starting point: what is built

- **The verdict** ([CTR-PQZ-0029](../contracts/pq-zero-knowledge.md#CTR-PQZ-0029), BUILT): `PqzVerdict(address token, uint256
  chainId, bytes32 proofSystemId, bytes32 statementHash, bytes32 proofHash, uint32 pqzVerifierEpoch, uint64 validUntil)`,
  typed EIP-712 in the token's domain (`"SCaaS PqzToken"`, `"1"`, chain id, token, salt `chainUid`), signed by the verifier UA
  under `PURPOSE_PQZ_VERDICT` and checked by the token through `IUARegistry.requireAuthorized`. The token recomputes
  `statementHash` and `proofHash` itself. The verdict is therefore self-authenticating: whoever carries it can withhold it,
  never forge or alter it.
- **The statement binds the op** ([§7.7](../contracts/pq-zero-knowledge.md#77-statement-layout)): its 640-byte header carries,
  in clear, `opTag` (word 0), `proofSystemId` (32), `chainId` (64), `token` (96), `registry` (128), `fromUA` (160), `toUA`
  (192), `beneficiaryUA` (224), `fee` with the verifier fee (256), `amount` and `recipient` of a burn (288, 320),
  `sendCounter` (352), `validUntilBlock` (416), `auditorOn` (448), `chainUid` (512), `envelopeBinding` (544). So every routing
  field a request could carry is either a word of its statement, a value of the token's state, or the verifier's own
  configuration: the request's copy of a field is a hint for early refusal, never an input to what is signed.
- **The verifier UA** ([CTR-PQZ-0028](../contracts/pq-zero-knowledge.md#CTR-PQZ-0028)): a native EOA, `secp256k1`, `p256`,
  `webauthn-p256`, `mldsa44`, `mldsa65`, or a one-level k-of-n `msig` of those kinds. The token freezes the verifier's shape
  (`pqzVerifierShape`, an `msig`'s threshold, members, weights and accepted flags) at assignment and refuses
  `PqzVerifierChanged()` when it moves.
- **The reference service** `scaas-pqz-verifier` (BUILT, T48; `scaas-pqz-verifier/README.md`): one process per chain, pinned
  `chain_id`, `chain_uid`, `registry`, `registry_generation`; releases mapped to a set; `POST /v1/pqz-verdict` and
  `POST /v1/pqz-verdict/probe`; synchronous, nothing stored; `validUntil = now + valid_minutes` chosen by the service;
  bounds by body length, JSON depth 4, a per-address rate limit, a bounded queue and concurrency; named refusal codes
  (`FOREIGN_REGISTRY`, `NOT_OFFCHAIN`, `EPOCH_MISMATCH`, `FEE_WORD_MISMATCH`, `STATEMENT_MISMATCH`, `VERDICT_ZERO`, …).
- **The node** ([NODE-JOB-0022](../node/job-api.md#NODE-JOB-0022), BUILT): keyless; carries a verdict a job brings or fetches
  one from `[pqz_verifier] endpoints` in order, with a timeout and a response size limit.
- **Sizes** [cited, `pqz-core/params/sets/*/set.toml`, pq-zero-knowledge.md]: a PQZL proof at most 98,304 B; a PQZH proof at
  most 327,680 B (`MAX_PROOF_PQZH`); a statement 50,048 B (burn) to 83,072 B (transfer with auditor) at `n2304-kmax4096`; the
  pool's `R_NOTE_IN` proof ≈ 210–230 KB [estimate, ARCH-POS-0031 on branch `pqz-anonymity`]. A request is thus ≈ 150 KB (PQZL)
  to ≈ 410 KB (PQZH) of binary payload, about twice that as hex JSON.
- **The sealed box** (`clients/ua-rs/src/wallet/seal.rs`, BUILT): `seal(kemPk, purpose, aad, pt)` with the CTR-UA-0032 scheme 1
  (ML-KEM-1024 + X25519), HKDF-SHA256 over the shared secret, AES-256-GCM with a single-use key, `pt` at most 1 MiB
  (`MAX_PT`). It authenticates no sender.
- **The pool** (ARCH-POS-0031's Change of 2026-11-30, branch `pqz-anonymity`): every pool proof is PQZH; on a chain without the
  precompile an `OFFCHAIN` pool token admits them by its verifier's verdict, so `scaas-pqz-verifier` must verify the new
  PQZH relations. The withdraw's authority is the proof of `nk` alone, with no UA signature.

## 2. Routing and filtering fields

Readers: **V** the verifier (or an `msig` member), **S** the store or a transport, **C** the client, **N** a relayer or the
node. Place: **clear** (a header the store can index), **sealed** (inside the request encrypted to the recipient), **both**
(the clear copy is bound as AEAD associated data, so a store that edits it makes the envelope fail to open).

| Field | Readers | Place | What it leaks to S | The verifier's check against chain state (never trusting the request) |
|---|---|---|---|---|
| format `v` | S, V, C | clear | nothing | equal to a version it implements |
| `envelopeId` (`keccak256` of the sealed bytes, the spec's C4; first proposed random) | S, V, C | clear | nothing by itself | none: a mailbox key; dedup happens on `requestId` after opening |
| `recipient` (the verifier UA, or the `msig` member UA) and `recipientKeyVersion` | S, V | clear | which verifier (hence which tokens) gets work, when | a key version it holds in its own signed descriptor (§7 F-4); a member: its slot in `msigOf(verifier)`, enabled and accepted |
| `expiresAt` (the request's expiry, unix s) | S, V | clear | timing | `now ≤ expiresAt ≤ now + request_max_secs` (local clock) |
| `family` | V | both, or sealed | the chain family | equal to the process's family; only EVM has `OFFCHAIN` PQZ tokens (pq-zero-knowledge.md §9.6) |
| `chainId` | S, V, C | both | the chain | the pinned `chain_id`; every RPC endpoint answers it ([ARCH-POS-0015](../decisions.md#ARCH-POS-0015) Changes); statement word 64; the verdict's domain |
| `chainUid` | S, V, C | both | the chain (a shared genesis, e.g. C-Chain and Fuji, is told apart only with `chainId`, [NET-ALL-0025](../decisions.md#net-all-0025--a-chain-we-run-that-forks-becomes-a-new-chain-no-two-chain-profiles-share-chainid-chain_uid)) | the pinned `chain_uid`; the token's `ChainEnv` in its clone code ([CTR-TOK-0029](../contracts/token-wrappers.md#CTR-TOK-0029)); statement word 512 |
| `registry` | V | sealed | — | pinned; the token's `ChainEnv`; statement word 128 |
| `token` | V | sealed | (if clear: which token is used, before inclusion) | statement word 96; an EIP-1167 proxy whose target is a configured release |
| `release` (the implementation) | V | sealed | the token kind | the proxy's target, read from code, equal to it and listed in the configuration |
| `set` and `setDigest` | V | sealed | — | the configured set of that release; the token's `pqzSet()` equals the set's `SET_DIGEST` ([CTR-PQZ-0042](../contracts/pq-zero-knowledge.md#CTR-PQZ-0042)) |
| `proofSystemId` | V | sealed | (if clear: PQZL vs PQZH, i.e. a normal debit vs a pool op) | the token's `proofSystemId()` (PQZL, `PQZL_SPLIT_ID` with the sealed opening) or the pool relation's PQZH id; statement word 32 |
| `op` (class, entry, named arguments) | V | sealed | (if clear: an exit vs a transfer) | `opTag` (word 0); the token's own statement view, called with the named arguments at the request's block, rebuilds exactly the statement bytes |
| `pqzVerifierEpoch` | V | sealed | — | `pqzVerifyConfig()` at the request's block; the token names this verifier (or its `msig`) and its shape is unchanged |
| `subject` and its signature | V | sealed | (if clear: who pays, before inclusion) | `subject` equals the statement's `fromUA` (a disclosure: the owner of the disclosed kind; a pool withdraw: the relayer or the recipient, §8 Q1); the signature (a debit: the op's own `pqzAuth`, owner Q2; else a typed request) checked by an `eth_call` of `requireAuthorized(subject, purpose, digest, sig)` on the registry |
| `verifierFee` | V | sealed | — | the token's current fee; the statement's `fee` word includes it (`FEE_WORD_MISMATCH`, [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036)) |
| `verdictValidUntil` | V | sealed | — | `now < verdictValidUntil ≤ now + valid_max_secs` (local clock); the verdict carries it |
| `validUntilBlock` | V | inside the statement (word 416) | — | at or above the request's block |
| `requestId = keccak256(abi.encode(token, statementHash, proofHash))` | V, C, N | sealed | (if clear: after inclusion anyone links the store row to the on-chain op, its timing and the client's network address) | recomputed from the bytes; never taken from the request |
| sizes (the envelope's length) | S | clear by nature | PQZL vs PQZH, transfer vs burn, auditor on or off | the statement's length is one of the set's lengths; the proof at most `MAX_PROOF(id)`; the store sees padded buckets only (§7 F-6) |
| `replySecret` (one per recipient, symmetric; first proposed as a one-time KEM key `replyKey`) | V | sealed | — | none needed: the result is self-authenticating |

**What each reader needs.** The store needs only `recipient` (so each verifier lists its own), `expiresAt` (so it can drop
rows) and the envelope's length (it cannot avoid it). A verifier that serves several chains through one store also wants
`chainUid` and `chainId` in clear, so its pollers can split work before opening anything; the owner's direction ("the
request carries chain / `chainUid` and the like, so a verifier can filter") is met by placing them in both. Everything a
store could use to link a request to a person or a token (`token`, `subject`, `requestId`, `op`, `proofSystemId`) is
sealed. A client needs the recipient's descriptor (its key and endpoints) and the token's verifier, read from chain.

**Every field is re-derived.** The verifier signs a digest it builds from its pinned values and the chain's answers
(today's Fable C-1 rule): the token, the chain id and `chainUid` from its configuration and the token's code, `proofSystemId`
from the token, `statementHash` from the bytes the token's view rebuilds, `proofHash` from the bytes, the epoch from
`pqzVerifyConfig()`. A wrong routing field can only make the verifier refuse early; it can never change what is signed.

## 3. A verifier's configuration as a filter

A verifier serves a set of **(chain, registry, release, set, op class)** rows; anything else is refused by name before any
heavy work. Today one process pins one chain, one registry generation and a release → set map; the service form keeps
that and adds the op classes, the proof systems and the stores it polls. The order is cheapest first, and the proof check
is always last:

1. **Envelope** (store path): the `recipient` and `recipientKeyVersion` are its own, the length within the bound, `expiresAt`
   in range; otherwise the row is skipped without being opened.
2. **Open**: KEM decapsulation and AEAD open under the clear header as associated data (≈ 0.1–0.3 ms [estimate]); an envelope
   that does not open is dropped and nothing is written back (the sender already knows whether its own envelope is well
   formed: ARCH-POS-0013's Change on the KEM).
3. **Decode**: named fields, length and depth bounded before parsing.
4. **Route**: the sealed copies of the clear fields equal the clear ones; `family`, `chainId`, `chainUid`, `registry` equal
   the served row; `release` listed; `set`, `proofSystemId` and `op` class served.
5. **Subject**: the subject is the statement's party; its signature verifies (one registry `eth_call`); a per-subject quota.
6. **Chain reads**: the token's code and `ChainEnv`, `pqzVerifyConfig()`, the statement view, the fee, the keys
   ([CTR-PQZ-0030](../contracts/pq-zero-knowledge.md#CTR-PQZ-0030)), under the RPC policy (failover or strict majority).
7. **Proof**: `pqz-offchain` on the rebuilt statement and the proof.

**Several verifiers, one store.** Each verifier lists rows by its own `recipient`; an `msig` verifier's request is sealed once
per member, each member listing its own rows. A store index on `(recipient, expiresAt)` serves every list; an index on
`chainUid` adds a split for multi-chain operators. What the store learns is the traffic pattern per recipient: how many
requests, when, of which size bucket. A verifier that serves many tokens hides more; one that serves one token tells the
store when that token is used. That is the price of a shared mailbox and the reason the clear header stays minimal.

## 4. Prior art

Primary sources fetched on 2026-11-30 (URLs in §9); a claim not seen on a fetched primary page is marked [unconfirmed].

### 4.1 Off-chain signature collection for a multisig: Safe's transaction service

- **Routing** by the Safe's address in the path (`safes/<address>/multisig-transactions/`,
  `multisig-transactions/<safe_tx_hash>/confirmations/`); **one service per chain** ("a dedicated infra for that network",
  README) [cited].
- **Dedup** by `safeTxHash`: on a proposal the server rebuilds the hash from the named fields and refuses a mismatch with the
  client's `contractTransactionHash`; a confirmation is looked up by the hash in the path; a duplicate owner signature and an
  executed transaction are refused; stores are idempotent (`get_or_create`) [cited, `serializers.py`].
- **Authentication**: the server recovers every signer itself and requires an owner (a delegate may only propose); the
  contract checks the signatures again at execution, so the service can hide or delay confirmations, never forge one [cited
  for the server checks; the on-chain re-check is the Safe contract's, unconfirmed from a fetched page].
- **Bounds**: per-plan API keys (5 requests/s and 50,000 a month on one plan; 429 beyond) [cited].
- **Metadata**: everything is public (the Safe, target, value, data, nonce, signers).
- **For us**: the closest model of the `msig` part collection. It shows the rule "rebuild the digest from named fields, never
  trust the client's hash"; we differ by keeping requests sealed and by letting anyone assemble.

### 4.2 Relayer and bundler request flows

- **ERC-4337** (EIP-4337, EIP-7769): `eth_sendUserOperation(userOp, entryPoint)`; the id `userOpHash` hashes the op (without
  its signature), the entry point and the chain id, so an op cannot be replayed on another chain or entry point;
  `eth_getUserOperationByHash` and `…Receipt` fetch by id [cited]. **ERC-7562** bounds by entity reputation (`opsSeen`,
  `opsIncluded`, decayed hourly; throttled at `opsSeen/10 > opsIncluded + 10`, banned at `+ 50`; an unstaked sender at most 4
  ops in the mempool) [cited]. The **shared mempool** names a mempool by the CID of its rule file and gossips ops with a 1 MiB
  message cap, dropping peers of another chain id [cited, bundler-spec].
- **Flashbots** `eth_sendBundle`: requests signed in a header (`X-Flashbots-Signature: <address>:<sig>`, EIP-191 over the
  body's keccak) by a key that is a reputation identity only; expiry by `blockNumber`, `minTimestamp`, `maxTimestamp`;
  replacement by `replacementUuid`; 100 transactions and 300,000 B per bundle [cited]. **MEV-Share** lets the sender choose
  which hints (hash only, calldata, logs, selector, contract) are shared [cited]: explicit, sender-chosen public metadata.
- **OpenZeppelin Relayer** routes by `relayer_id`, authenticates by a bearer API key and signs with its own key [cited];
  Gelato's fields [unconfirmed, page not fetched].
- **For us**: id = hash over the payload and its chain binding (our `requestId` with the verdict's domain); requests
  authenticated by a requester key that holds nothing (our request authentication, VS-0003 of the spec); reputation and per-entity
  quotas as the model for the subject quota; sender-chosen minimal clear metadata (our clear header).

### 4.3 Prover and verifier markets, attestation networks

- **Succinct Prover Network**: the requester signs a request with a nonce, the program's key hash, a deadline, limits and
  a `domain` against cross-network replay; each step (auctioneer, executor, prover) signs its part; a verifier signs an
  attestation that a proof is valid; processed request ids are stored against replay [cited, `PROTOCOL.md`]. The closest
  analogue of our verdict, with a single trusted verifier and no failover list.
- **Boundless**: `RequestId = client address << 32 | index` (so ids never collide across clients); the request is typed
  EIP-712 (`ProofRequest(…)`); the offer carries a lock timeout and a hard expiry; fulfilment is verified on chain and a
  `fulfilled` flag stops double payment [cited, contract sources; docs site not reachable].
- **EigenLayer BLS aggregation**: a task carries its quorum and `timeToExpiry`; each operator's signature is checked against
  its registered key, grouped by response digest, and the task closes when the signed stake reaches the threshold; one
  aggregator posts the result [cited, `blsagg.go`]. A single aggregator is a liveness point, not a safety one.
- **Chainlink OCR2** `transmit`: exactly `f + 1` unique signers recovered on chain, the `configDigest` binding chain,
  contract and configuration; only listed transmitters submit [cited, `OCR2Base.sol`].
- **For us**: k-of-n parts over one digest, assembled by anyone, re-checked by the contract (our registry's `msig` arm);
  all of them fix the payload before signers sign, which is why our request must fix `validUntil` (research F-1).

### 4.4 Untrusted mailboxes

- **Nostr** (NIP-01): an event id is sha256 of its canonical serialization, signed by its author; a relay can drop or hide,
  never alter; clients read many relays; NIP-40 expiry is advisory (relays may keep expired events); NIP-59 gift wrap hides
  all but the recipient tag [cited]. The same shape as our store: self-authenticating rows, recipient-only clear metadata,
  many relays, deletion not guaranteed.

### 4.5 Supabase row-level security, realtime, function secrets

- RLS policies per operation and role (`anon`, `authenticated`), `auth.uid()`; the `service_role` and secret keys bypass
  RLS ("never use a secret key in the browser") [cited].
- Realtime Postgres Changes are authorized per subscriber by RLS, but DELETE events are not filtered by RLS; Broadcast is
  advised above about 3,000 subscribers [cited].
- Edge Function secrets are environment variables readable by the project's owners and admins; functions always receive the
  service-role key [cited]. Hence F-8: no verifier key in a store function.

### 4.6 What fits ARCH-POS-0013, ARCH-POS-0015 and the open node

| Pattern | Fits | Note |
|---|---|---|
| server rebuilds the digest from named fields (Safe) | yes | our verifier and client rebuild `PqzVerdict`; never a submitted hash |
| id over payload + chain binding (4337, Succinct `domain`) | yes | `requestId` + the verdict's domain |
| requester key that holds nothing (Flashbots) | yes | the request's authentication admits it, authorizes nothing |
| reputation and quotas per entity (ERC-7562) | yes | the subject quota |
| one aggregator or one service per chain (EigenLayer, Safe) | partly | a liveness point; we add lists (ARCH-POS-0015) and let anyone assemble |
| relayer that holds an operator key (OZ Relayer) | no, as a verifier | fits only as a gas-only lane, which the node already is |
| store functions holding secrets (Supabase) | no | the operator reads them; F-8 |
| a store that decrypts for the reader | no | a decryption service on someone else's ciphertext is the oracle ARCH-POS-0013 forbids, and it would hold the verifier's key |
| relays that can censor but not forge (Nostr) | yes | the model of the store |

## 5. Store backends

The store holds temporary data only: requests and results until they expire. Owner 2026-11-30: it is an option per
deployment and per client (a configured list with failover), and Arweave, another chain and a public topic may serve on
their testnets. Sizes used below: a request ≈ 190–400 KB binary (a PQZH proof up to 327,680 B plus a statement), a result
≈ 5 KB. Under the spec's envelope (named JSON fields with hex bytes, padded to buckets) a request is 256 KiB to 1 MiB on the
wire, up to ≈ 2.6× the binary figure: every cost per byte below scales with it (§8 Q7). Prices fetched 2026-11-30 from the
pages in §9; overage list prices unless said.

### 5.1 By criterion

Table A: the hosted and self-run backends.

| Criterion | Supabase (`postgrest`) | Cloudflare (Workers + KV / D1 / R2 / Durable Objects) | Self-hosted, or the node | PqChat public topic |
|---|---|---|---|---|
| Availability, censorship | one operator; it can drop or delay rows | one operator, global edge; same | the operator's machine; a node operator may run it for everyone | the chain's; nobody moderates (CTR-CHAT-0015) |
| Cost per request / result | ≈ $7.6·10⁻⁵ / ≈ $3.4·10⁻⁶ (egress-bound) [estimate] | R2 ≈ $5.4·10⁻⁶ / ≈ $5.2·10⁻⁶; KV ≈ $1.8·10⁻⁵ / ≈ $1.1·10⁻⁵; D1 ≈ $1.4·10⁻⁵ / ≈ $4·10⁻⁶; DO ≈ $8.3·10⁻⁶ / ≈ $6·10⁻⁶ [estimate] | bandwidth and disk only (§5.2) | a 400 KB request does not fit one transaction; a 5 KB result ≈ 1.3–1.4 M gas in state [estimate: 64 B⁻¹ calldata + SSTORE2] |
| Latency | ms (query), push by Realtime [unconfirmed] | ms; KV up to 60 s across regions [cited] | ms on a LAN | a block |
| Write authentication | RLS per role; service-role bypass | the Worker's own code | the mailbox's own (VS-0037 of the spec) | a UA signature per post; any registered UA posts |
| What it sees | headers, blob sizes, timing, client IPs | same | same | everything is public |
| Public / permanent | private, deletable | private, deletable | private, deletable | public, permanent contract state |
| Expiry, deletion | no native TTL; `pg_cron` delete [cited] | KV TTL (≥ 60 s), R2 lifecycle (≤ 24 h lag), DO alarms [cited] | its own | none |
| Size limits | field 1 GB; Storage 50 MB Free, more on Pro; Realtime payload 256 KB–3 MB [cited] | KV value 25 MiB; D1 row 2 MB, DB 10 GB; R2 object 5 GiB per PUT; DO value 8 MB [cited] | its own | bounded by the transaction (EIP-8037, 2^24) |
| Indexing by routing fields | SQL index on `(recipient, expiresAt)` | KV prefix list (1,000 keys per call); D1 / DO SQL; R2 prefix | SQL | the topic's entries in order; no per-recipient index |
| `msig` parts | yes (one row per member) | yes | yes | possible, public |
| Operations burden | low (hosted) | low (hosted), code in a Worker | a server, backups not needed (temporary data) | none beyond gas |
| Rules fit | no vendor in core code: an adapter by protocol; RLS a second guard; no key in functions | same; no secret in the Worker | the node is open: its guarantee in its own spec | the topic is unencrypted by design: only sealed rows could go there; permanent state for temporary data |

Table B: the public and permanent backends, mainnet and testnet.

| Criterion | Arweave mainnet (L1, or Turbo bundling) | Arweave testnet | A chain, mainnet (calldata, events, blobs, state) | A chain testnet (Sepolia, Hoodi, the SCaaS testnet) | DHT (libp2p Kademlia) | IPFS with pinning |
|---|---|---|---|---|---|---|
| Availability, censorship | many gateways and bundlers; a gateway may not index an item [cited, ar.io] | the ar.io sandbox (on Solana devnet): "shared, wipeable", rate-limited [cited]; ArLocal is local only and archived since 2025-05-15 [cited]; no official long-lived L1 testnet found [unconfirmed] | the chain's | no availability or retention guarantee; announced sunsets | peers; no guarantee | the pinning provider plus any peer |
| Cost per request / result | L1: 0.006513 AR / 0.003277 AR (one 256 KiB chunk minimum) [cited, `/price`]; Turbo: ≈ $0.0165 / ≈ $0.000236, results free up to 105 KiB within a 10 MiB lifetime allowance per wallet and per subnet [cited, Turbo `/v1/info`] | free: items ≤ 5 MiB, 100 MiB lifetime per wallet and per /24 [cited] | blobs: 4 blobs per 400 KB; calldata 15.97 M gas under EIP-7623, 25.62 M under EIP-7976 [estimate from the EIP formulas] | faucet gas: Alchemy's Sepolia faucet 0.1 ETH per 24 h [cited]; at the day's blob fee ≈ 0.0083 SepoliaETH per request, so ≈ 12 requests a day per funded address [estimate] | no fee | Pinata ≈ $1.5·10⁻⁴ / ≈ $4·10⁻⁵; Filebase ≈ $2.3·10⁻⁵ / ≈ $5·10⁻⁶ [estimate] |
| Latency | seconds to minutes [unconfirmed] | same [unconfirmed] | a block (≈ 12 s on Ethereum) [unconfirmed] | a block | seconds [unconfirmed] | seconds; push by pubsub, missed when offline [unconfirmed] |
| Write authentication | each item signed by its upload key; anyone writes | same | the sender's key | same | none per record beyond the key | the provider's API key |
| What it sees | everything public: tags searchable by GraphQL [cited] | public while it exists | public | public while it exists | public to whoever has the key | public to whoever has the CID |
| Public / permanent | public and **permanent**: a sealed request stays for ever (harvest now, decrypt later) | public; wiped | blobs public ≈ 18 days; calldata and events permanent | public; the chain's sunset or reset is the expiry | public; records expire (48 h) [cited] | public; unpinned data is collected, copies may persist |
| Expiry, deletion | none | the sandbox's purge | blobs ≈ 18 days (4,096 epochs) [cited]; else none | Holesky ended 2025-09-30, Sepolia's end of life given as 2026-09-30 by the EF in 2025 and proposed for 2027 later [cited, proposal unconfirmed as final], Hoodi 2028-09-30 [cited]; the SCaaS testnet resets | 48 h unless republished | unpin; no guarantee copies vanish |
| Size limits | 10–12 MiB per transaction; ANS-104 tags ≤ 4 KB total [cited] | 5 MiB per free item, 10 MiB hard [cited] | a 400 KB request does not fit one transaction under EIP-7976 and 2^24 (at most 261,815 B) [estimate]; 6 blobs per transaction [cited] | same | 65 KiB value, 16 KiB packet in rust-libp2p's defaults [cited]: a request does not fit | none stated |
| Indexing by routing fields | GraphQL by tag, owner, height [cited]; a tag in clear is public | same | logs by topic | same | by key only | none: an external index |
| `msig` parts | yes, by a tag per `resultId` | yes | yes, as events | yes | results only | results only |
| Operations burden | credits per writer | none | gas per writer | faucet funding per writer, a churn of sunsets | peers online | an account |
| Rules fit | results only by default (permanent); reuses CLI-UAL-0064 / CLI-RPC-0013 | testing only | never contract state; permanent calldata for temporary data | testing; no gas price 0 assumed | requests do not fit | results only |

### 5.2 Cost at scale

Per day, a single-key verifier, each request written once and read twice, each result written once and read once, rows
kept one day; an `msig` verifier multiplies the request rows by the members asked and the result rows by the parts. Binary
sizes (400 KB, 5 KB); the hex envelope multiplies the per-byte terms by up to 2.6. All [estimate] from the cited unit prices. The
client polls a result until it exists (spec VS-0038), and a miss is billed like a hit on R2 and KV: at a 2 s poll over a proof
check of several seconds the result-read term is several times the figure below; it does not change the ranking.

| Backend | 1,000 / day | 100,000 / day | 10,000,000 / day | Arithmetic (per 30-day month) |
|---|---|---|---|---|
| Supabase Pro | ≈ $25 / month (the base; within its quotas) | ≈ $220 / month | ≈ $22,400 / month | egress 2 × requests: 24 GB, 2,400 GB, 240,000 GB at $0.09/GB over 250 GB; Storage over 100 GB at $0.0213; Realtime over 5 M at $2.50/M |
| Cloudflare R2 + Workers | ≈ $11 / month | ≈ $43 / month | ≈ $3,540 / month | PUT and LIST $4.50/M, GET $0.36/M, storage $0.015/GB-month, egress free, Workers $5 base + $0.30/M over 10 M; one poller listing every 2 s ≈ 1.3 M LIST a month ≈ $5.8 |
| Cloudflare KV | ≈ $6.5 / month | ≈ $96 / month | ≈ $8,400 / month | writes and deletes $5/M, reads $0.50/M, lists $5/M, storage $0.50/GB-month, with the plan's included quotas |
| Arweave via Turbo, requests and results | ≈ $16.7 / day (≈ $500 / month) | ≈ $1,670 / day | ≈ $167,000 / day | $0.0165 per request + $0.000236 per result, at Turbo's quoted $44.16 / GiB [cited] |
| Arweave via Turbo, results only | ≈ $0.24 / day (the first ≈ 2,000 results free per wallet) | ≈ $24 / day (≈ $710 / month) | ≈ $2,360 / day | $0.000236 per result |
| Arweave L1, results only | ≈ $7.1 / day | ≈ $710 / day | ≈ $71,000 / day | 0.003277 AR per item at $2.17 / AR [the rate unconfirmed]: the 256 KiB minimum makes small items dear on L1 |
| Self-hosted, or the node | one small server | 80 GB / day egress (≈ 2.4 TB / month): within many servers' included traffic [unconfirmed] | ≈ 8 TB / day egress (≈ 0.75 Gbit/s average), ≈ 4 TB live disk: a dedicated server with an unmetered port, or $12,000–21,600 / month at $0.05–0.09/GB cloud egress [unconfirmed prices] | bandwidth dominates; CPU of a mailbox is negligible |
| A chain testnet | ≈ 83 faucet-funded addresses a day by Sepolia blobs | not by faucets | not at all | ≈ 12 requests per address per day; Ethereum's blob space (≈ 14 target blobs per block since BPO2 [cited]) is ≈ 100,000 blobs a day, ≈ 25,000 requests if a mailbox took all of it [estimate] |

**What the cost brings.** Arweave's price is for permanence: ≈ $44 per GiB once. A mailbox keeps data for minutes to days,
where Cloudflare R2 costs about $0.0005 per GiB-day and no egress, so for requests Arweave is the dearest option at every
volume, about 230× Supabase and over 1,000× R2 at 100,000 a day (≈ $50,000 against ≈ $220 and ≈ $43 a month). For results alone Turbo's per-item fee ($0.00002) and per-byte
price stay small in absolute terms ($710 a month at 100,000 a day) but are still above a database's. **The owner's premise
that Arweave's fees are low holds for small items under its free allowance and for permanent data; it does not hold for a
temporary mailbox of proof-sized requests.** What Arweave does buy is not price: no operator account, many gateways and
bundlers, censorship resistance, public verifiability of what a verifier answered, and no deletion. The last is a cost for
requests (a sealed request stays for ever, so its secrecy rests on the hybrid KEM for ever: harvest now, decrypt later) and
harmless for results under the spec's symmetric seal (AES-256 under a 32-byte secret only the client and the writer hold).
A database or KV store can expire and delete; Arweave cannot.

**Throughput is the verifier's, not the store's.** At 10 M requests a day (≈ 116 a second) the verifier must check that many
PQZ proofs; the mailbox is the cheap part. No calibration is made here (owner rule); the figure only says where the
bottleneck sits.

### 5.3 A split design

One option, as the owner suggested: **requests by a deletable store or direct, results on Arweave.**

- Requests: the direct transport, or a store that expires and deletes (an `http` mailbox, Supabase, Cloudflare); never
  permanent.
- Results: small (≈ 5 KB), sealed under the request's `replySecret` (unlinkable to the request row and to the op), each as
  an ANS-104 item signed by the writer's upload key and built by `ua-rs` (CLI-UAL-0064), uploaded to a list of bundlers and
  read from a list of gateways through `scaas-rpc` (CLI-RPC-0013), found by one tag holding `resultId`. The repo's Arweave
  spec (2026-11-21, Part D) fixes everything but the tag (its files carry no tags) and the upload key's derivation per
  result instead of per file.
- Gains: results survive a store's operator, an `msig`'s members need no shared database for their parts, and anyone can
  read a member's answer. Costs: Turbo credits per writer ($0.000236 a result past the free allowance), confirmation latency
  [unconfirmed], a public permanent record of how many results each writer wrote and when.
- Testnet variant: the ar.io sandbox (free items up to 5 MiB, wiped) for integration tests only.

### 5.4 Proposal (for the owner; not decided)

1. **Specify first:** the `http` mailbox API (one small REST contract, run self-hosted, by a node operator as a service of
   its own, or as a Cloudflare Worker, so Cloudflare needs no vendor adapter), and the `postgrest` adapter (Supabase, RLS
   as the second guard). Both expire and delete, index by recipient, and carry `msig` parts.
2. **Next, as an option:** results on Arweave (§5.3), reusing CLI-UAL-0064 and CLI-RPC-0013; testnet runs on the ar.io sandbox.
3. **Later or not at all:** a chain (mainnet or testnet), a DHT, IPFS with pinning, a PqChat public topic: each is public,
   most are permanent, a DHT and a chain cannot take a proof-sized request, and a topic is permanent contract state.

## 6. Threats of the routing fields

| # | Threat | Answer |
|---|---|---|
| T-1 | A request replayed to another chain, token or registry | The verdict binds the token and chain id in its domain, `chainUid` as the salt, `statementHash` (which binds op, chain, token, registry, parties, amounts, keys, `validUntilBlock`) and `proofHash`; a verifier on another chain refuses by its pinned values; a verdict made for one token fails `PqzVerdictMismatch(0)` on another. The request's own copy of the routing fields adds no binding the verdict lacks; it only lets the verifier refuse earlier. Shared-genesis chains are told apart by the chain id in the domain (NET-ALL-0025). |
| T-2 | A store edits a clear field to misroute a request (another verifier, another chain, an earlier expiry) | The clear header is the AEAD's associated data: an edited header does not open. A request sealed to verifier A cannot be opened by B. |
| T-3 | A store hides or reorders rows by a clear field (one verifier, one chain, a size bucket) | It can; it cannot forge. Clients put the same envelope into several stores and the direct endpoints (ARCH-POS-0015's list, failover), read their own row back to see it was kept, and fail over at a timeout. |
| T-4 | Metadata linkage: the store links timing, size, recipient and the writer's network address to the op once it lands | The clear `requestId` would make this exact (anyone computes it from the landed calldata), so the row key is an `envelopeId` (the spec: `keccak256` of the sealed bytes) and `requestId` is sealed; sizes are padded to buckets; the writer's network address is outside this design (a client may write through a relayer or the node). The verifier itself sees everything, as it does today. |
| T-5 | Harvest now, decrypt later from a public or permanent store | The seal is hybrid (ML-KEM-1024 + X25519). Most of a request becomes public anyway when its op lands (statement, proof); what stays private only by the seal is the subject's request signature, abandoned ops and above all **disclosure requests** (`verifyTransferAmount` is a view, never on chain). A permanent store keeps them as long as the hybrid KEM holds. |
| T-6 | A flood of envelopes to a verifier's mailbox | Anyone can write a request row; the verifier's cost before any RPC is one decapsulation; after opening, the subject's signature is checked before the chain reads and the proof; quotas per subject and per store; `expiresAt` bounds the backlog. |
| T-7 | A stored result replayed: an expired verdict, one at an old epoch, one for another request | The client rebuilds the verdict digest from its own request and checks the signature, the epoch against `pqzVerifyConfig()` and `validUntil` against its clock; the token checks all of it again. |
| T-8 | A verifier asked to sign the same request twice (or a store that triggers it) | Harmless: each verdict is over the same statement, which fits one transaction once (`sendCounter`, `validUntilBlock`); a second verdict lets nothing new happen. |
| T-9 | The verifier as a decryption oracle | It holds no PQZ or Zether key and applies none; the only decryption is its own KEM decapsulation of a sealed request, outside ARCH-POS-0013 by its Change of 2026-11-13; its reaction (process or drop) depends only on whether the envelope is well formed, which its sender knows. A store function that opened envelopes would hold the verifier's KEM secret: refused (§7 F-8). |
| T-10 | The subject's signature names the withdrawer of an anonymity pool to the verifier | A pool withdraw has no UA authority by ARCH-POS-0031; a request signed by the note's owner would undo the pool's unlinkability towards the verifier (§8 Q1). |
| T-11 | A store's own functions sign or hold keys | The verifier's signing key never lives in the store or its functions (CTR-PQZ-0081); prior art agrees: a hosted function's secrets are readable by the store's operator (Supabase's Edge Function secrets, §4.5). |

## 7. Findings the spec must carry

Where the spec differs, the spec and its §12 answers (owner 2026-11-30) win: a debit's request is authenticated by the op's
own `pqzAuth` (F-5 superseded), `envelopeId = keccak256(sealed)` (F-7), results are sealed under a symmetric reply secret
per recipient (F-9), Cloudflare is specified first (§5.4), both encodings are accepted (§8 Q7).

- **F-1, the verdict's `validUntil` must be fixed by the request for an `msig` verifier.** Every field of `PqzVerdict` is
  deterministic except `validUntil`, which the reference service picks (`now + valid_minutes`). Members that verify on their
  own would sign different digests that no assembly can combine. So the request carries `verdictValidUntil`, each member
  checks it against its own cap, and a result is keyed by `(requestId, verdictValidUntil)`.
- **F-2, a member's key rotation moves the token's frozen shape.** `pqzVerifierShape` hashes the `msig`'s members and accepted
  flags; a derived member's id comes from its key, so rotating a member's signing key is an `updateMsig`
  ([CTR-UA-0044](../contracts/accounts.md#CTR-UA-0044)), which changes the shape: every `OFFCHAIN` check of the token then refuses
  `PqzVerifierChanged()` until a verifier transfer re-assigns, after the notice period, and a **fixed** verifier can never
  rotate a member without freezing the token. The service cannot change this; it can only say it and keep its transport
  keys (KEM keys in descriptors) rotatable without any chain write.
- **F-3, the `msig` assembly rule is the registry's.** `requireAuthorized`'s `msig` arm (`UARegistry._msig`) takes
  `MemberSig`s in strictly increasing index order, only enabled and accepted slots, and stops at the threshold (a part after
  the threshold fails). An assembler sorts the parts, keeps the smallest prefix whose weight reaches the threshold, and
  builds `UASig{keyData: "", signature: "", members}`. The verifier `msig` is one level (CTR-PQZ-0028), so every part is a
  signing member's `MemberSig{index, [], sig}`.
- **F-4, the verifier's request key must be its own, outside the registry.** A request is encrypted to a KEM key, but most
  verifier kinds hold no KEM record (CTR-UA-0032: single PQ signing kinds only; an `msig` never; a native EOA never). The
  three-key model already uses purpose-bound KEM keys outside CTR-UA-0032 (the opening KEM key, K3-0006b). The lightest form is a
  **signed descriptor**: the verifier UA (or each `msig` member) signs a typed record naming its KEM key, key version,
  chain, endpoints and stores, checked by a registry `eth_call`; it rotates with a new version and no chain write. An
  on-chain record is the alternative (§8 Q3).
- **F-5, the subject's signature should bind the proof** (superseded: owner Q2 reuses `pqzAuth`, which binds the proof from
  round gas-8037's release, the only release ever deployed (owner Q9), so no failed-proof bound remains, spec VS-0006). A signature that binds only the statement (the op's `pqzAuth`)
  lets whoever saw it (a relayer, a store reader of the direct path) send many requests with junk proofs under the
  subject's name and spend the subject's quota; a typed request that binds `requestId` (hence `proofHash`) cannot be
  reused that way. The node then needs the request signature in the job to fetch a verdict (§8 Q2).
- **F-6, pad the envelope.** The length separates PQZL from PQZH and an auditor-on transfer from a burn; a few fixed buckets
  hide that from the store at a bandwidth cost of at most one bucket step.
- **F-7, the store row key is not the request id.** The owner's request id (hash of token, `statementHash`, `proofHash`)
  is the verifier's and client's dedup key; as a clear store key it would link the row to the landed op for anyone (T-4).
  An `envelopeId` per envelope (the spec: `keccak256` of the sealed bytes) keeps the store's view to "a blob and its id" as
  CTR-PQZ-0081 says.
- **F-8, nothing in the store opens or signs.** Supabase Edge Functions receive the service-role key and the operator
  reads their secrets [cited, §4.5]; a store function that decrypted requests would need the verifier's KEM secret, and one
  that signed would need its signing key. The store only keeps and lists bytes.
- **F-9, results need no store-side trust.** A result row carries the verdict sealed under the
  client's reply secret for that writer (the spec's VS-0012; first proposed as a one-time KEM key); the
  client checks the signature against the chain. Store-side write rules (each verifier writes only result rows naming
  itself) are a second guard against junk rows, never the guard.

## 8. Open questions for the owner

Only those the rules do not answer; the spec's §12 carries the same list with its proposals. **All eight are answered
(owner 2026-11-30); the answers are in the spec's §12 and CTR-PQZ-0081's Change** (Q2: the op's `pqzAuth`; Q4: Cloudflare
first; Q6: permanent stores an option, never for a disclosure request; Q7: both encodings; Q8: results on Arweave). The
spec's own Q9 and Q10 are answered too (owner 2026-11-30): no release without `PqzAuth.proofHash` is ever deployed, so the
failed-proof bound is removed; an oversized disclosure request is refused by name, with no unsealed fallback.

1. **Q1, the pool withdraw's request subject.** A withdraw has no UA authority (ARCH-POS-0031); who signs its request? Proposal:
   the relayer the context word binds, else the recipient; never the note's owner (T-10).
2. **Q2, the subject's signature.** A new typed request (binds the proof, F-5) beside `pqzAuth`, a second signature (for an
   `msig` subject, in the same member round), or the op's own `pqzAuth` reused for debits (no second signature, but a seen
   `pqzAuth` lets anyone spend the subject's quota with junk proofs)? Proposal: the typed request.
3. **Q3, where the request key lives.** A signed off-chain descriptor (F-4), or an on-chain record (a registry change)?
   Proposal: the descriptor.
4. **Q4, which adapters first.** §5.4: `http` and `postgrest` first, results on Arweave next, the rest later.
5. **Q5, `msig` member rotation** freezes the token until a verifier transfer through the notice (F-2). Accept and document,
   or a later contract change?
6. **Q6, permanent stores for requests.** Allowed at all? Proposal: not by default; never for a disclosure request (T-5).
7. **Q7, the envelope's encoding.** Hex inside JSON, as every node API, doubles a request (≈ 820 KB for PQZH, padded to
   1 MiB); base64 would cost ≈ 1.33×. The spec keeps hex (one style); every per-byte cost of §5.2 scales with this choice.
8. **Q8, Arweave's role.** §5.2 finds Arweave dearer than a database for this temporary data at every volume; is the split
   design (§5.3) still wanted for its censorship resistance and public record, or only as a later option?

## 9. Sources

Repository: [CTR-PQZ-0081](../decisions.md#ctr-pqz-0081--the-pqz-verifier-runs-as-a-service-with-two-transports-direct-and-an-external-store-as-a-mailbox); CTR-PQZ-0028 to CTR-PQZ-0030, CTR-PQZ-0036, CTR-PQZ-0042 and §7.7 in
[pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md); CTR-UA-0032, CTR-UA-0037, CTR-UA-0038, CTR-UA-0044 in
[accounts.md](../contracts/accounts.md); `smartcontracts/evm/src/ua/UARegistry.sol` (`_msig`, `_memberOk`); spec 3f
(`superpowers/specs/2026-11-06-attested-verify.md` §2, §11); the three-key spec (`superpowers/specs/2026-11-13-pqz-three-keys.md`
K3-0006b); the Arweave spec (`superpowers/specs/2026-11-21-avax-polkadot-arweave.md` §7); `scaas-pqz-verifier/README.md`,
`src/lib.rs`, `src/http.rs`; `clients/ua-rs/src/wallet/seal.rs`; [NODE-JOB-0022](../node/job-api.md#NODE-JOB-0022),
[gateway.md](../node/gateway.md) NODE-GW-0006; ARCH-POS-0031 and its Changes on branch `pqz-anonymity`; `pqz-core/params/sets/*/set.toml`.

Prior art (fetched 2026-11-30):
- Safe: https://github.com/safe-global/safe-transaction-service (README, `history/urls.py`, `history/serializers.py`);
  https://docs.safe.global/core-api/transaction-service-overview; https://docs.safe.global/core-api/api-authentication
- ERC-4337 and related: https://eips.ethereum.org/EIPS/eip-4337; https://eips.ethereum.org/EIPS/eip-7769;
  https://eips.ethereum.org/EIPS/eip-7562; https://github.com/eth-infinitism/bundler-spec/blob/main/p2p-specs/p2p-interface.md
- Flashbots: https://docs.flashbots.net/flashbots-auction/advanced/rpc-endpoint;
  https://docs.flashbots.net/flashbots-mev-share/searchers/understanding-bundles
- OpenZeppelin Relayer: https://github.com/OpenZeppelin/openzeppelin-relayer (README, `src/api/routes/relayer.rs`)
- Succinct: https://github.com/succinctlabs/network (`PROTOCOL.md`); https://docs.succinct.xyz/docs/provers/building-a-prover/api
- Boundless: https://github.com/boundless-xyz/boundless (`contracts/src/types/RequestId.sol`, `Offer.sol`, `ProofRequest.sol`,
  `contracts/src/BoundlessMarket.sol`)
- EigenLayer: https://github.com/Layr-Labs/eigensdk-go (`services/bls_aggregation/blsagg.go`);
  https://github.com/Layr-Labs/incredible-squaring-avs
- Chainlink OCR2: `@chainlink/contracts@1.5.0` `src/v0.8/shared/ocr2/OCR2Base.sol` (via cdn.jsdelivr.net)
- Nostr: https://github.com/nostr-protocol/nips (`01.md`, `11.md`, `40.md`, `44.md`, `59.md`)
- Supabase: https://supabase.com/pricing; https://supabase.com/docs/guides/database/postgres/row-level-security;
  https://supabase.com/docs/guides/realtime/postgres-changes; https://supabase.com/docs/guides/realtime/authorization;
  https://supabase.com/docs/guides/realtime/limits; https://supabase.com/docs/guides/functions/secrets;
  https://supabase.com/docs/guides/storage/uploads/file-limits; https://supabase.com/docs/guides/cron;
  https://www.postgresql.org/docs/current/limits.html

Store backends (fetched 2026-11-30):
- Cloudflare: https://developers.cloudflare.com/workers/platform/pricing/; https://developers.cloudflare.com/kv/platform/pricing/;
  https://developers.cloudflare.com/kv/platform/limits/; https://developers.cloudflare.com/kv/api/write-key-value-pairs/;
  https://developers.cloudflare.com/kv/api/list-keys/; https://developers.cloudflare.com/d1/platform/pricing/;
  https://developers.cloudflare.com/d1/platform/limits/; https://developers.cloudflare.com/r2/pricing/;
  https://developers.cloudflare.com/r2/platform/limits/; https://developers.cloudflare.com/r2/buckets/object-lifecycles/;
  https://developers.cloudflare.com/durable-objects/platform/pricing/; https://developers.cloudflare.com/durable-objects/platform/limits/;
  https://developers.cloudflare.com/durable-objects/api/alarms/
- Arweave: https://arweave.net/price/{bytes} (400,000 B: 6,513,377,005 winston; 5,000 B: 3,276,506,530; 02:40 UTC);
  https://docs.arweave.org/developers/arweave-node-server/http-api;
  https://github.com/ArweaveTeam/arweave-standards/blob/master/ans/ANS-104.md; https://docs.ar.io/build/access/find-data;
  Turbo: https://payment.ardrive.io/v1/price/bytes/{n} (400,000 B: 4,948,311,285 winc; 5,000 B: 70,975,852; 02:46 UTC),
  https://payment.ardrive.io/v1/rates ($44.162 per GiB), https://upload.ardrive.io/v1/info (`freeUploadLimitBytes` 107,520,
  lifetime 10,485,760); https://github.com/ar-io/docs (`content/build/upload/turbo-credits.mdx`, `tagging.mdx`,
  `content/build/testnet/`); the ar.io sandbox `https://upload.services.ar-io.dev/v1/info` (5,242,880 B per item, 104,857,600
  lifetime); https://github.com/textury/arlocal (archived 2025-05-15). The AR to USD rate ($2.17) is from a price aggregator,
  not a primary source [unconfirmed]; Irys's settlement to Arweave [unconfirmed].
- IPFS and libp2p: https://docs.ipfs.tech/concepts/persistence/; https://docs.ipfs.tech/concepts/ipns/;
  https://pinata.cloud/pricing (dated 2026-11-03); https://filebase.com/pricing/;
  https://github.com/libp2p/specs/tree/master/kad-dht; rust-libp2p `protocols/kad` (`record/store/memory.rs`,
  `protocol.rs`, `behaviour.rs`); go-libp2p-kad-dht `amino/defaults.go`; go-libp2p-pubsub `pubsub.go`
- Ethereum: https://eips.ethereum.org/EIPS/eip-4844; https://eips.ethereum.org/EIPS/eip-7691;
  https://eips.ethereum.org/EIPS/eip-7594; https://eips.ethereum.org/EIPS/eip-7918; https://eips.ethereum.org/EIPS/eip-7623;
  https://eips.ethereum.org/EIPS/eip-7976; https://eips.ethereum.org/EIPS/eip-7825;
  https://blog.ethereum.org/2025/11/06/fusaka-mainnet-announcement; https://blog.ethereum.org/2025/03/18/hoodi-holesky;
  https://blog.ethereum.org/2025/09/01/holesky-shutdown-announcement; https://ethereum.org/en/developers/docs/networks/;
  https://ethereum-magicians.org/t/sepolia-testnet-replacement-sunsetting/28647 (a proposal);
  https://www.alchemy.com/faucets/ethereum-sepolia; https://hoodi.ethpandaops.io/; Sepolia's `eth_blobBaseFee` read on a
  public RPC (≈ 15.8 gwei, 2026-11-30)
