# Decisions — ruling register

Every ruling of SCaaS has one entry here: its id, the old ids it replaces (aliases), its status, whether it is an
owner ruling, and **why** it holds. The rule itself is defined once, in the doc named by `normative`, at an anchor
`<a id="ID">`; other docs link that anchor and never restate it. Entries whose `normative` is `decisions/<ID>.md` are
system-wide positions defined in their own file. Precedence between sources is [ARCH-POS-0001](decisions/ARCH-POS-0001.md); the doc map is
[README.md](README.md).

Each entry is its own file `decisions/<ID>.md` (this page is the index: one table per section below), a `###`
heading `<ID> — <title>`, a meta line `- old: … · status: … · owner: yes|no · date: … ·
normative: <file#ID> · superseded-by: …`, then **Rule.** (only where useful as a summary, or for self-defining
entries), **Why.**, **Cost if wrong.** and **Source.** Superseded entries keep one sentence of what they said.

- **Ids** are `<AREA>-<TOPIC>-<NNNN>`: `ARCH-POS` (system-wide), `NODE-*` ([node/](node/README.md)), `CTR-*`
  ([contracts/](contracts/README.md)), `NET-*` ([networks/](networks/README.md)), `CLI-*` ([clients/](clients/app.md)),
  `INT-ERP` / `INT-ODOO` ([integration.md](integration.md)). `0001`–`0079` are current or open, `0080`–`0099` superseded,
  withdrawn or unused. Ids are never renumbered ([ARCH-POS-0007](decisions/ARCH-POS-0007.md)). New text writes four digits; an older form with fewer
  digits (`ARCH-POS-13`) still resolves: `python3 scripts/docs_check.py resolve ARCH-POS-13`.
- **`open`** = an owner question whose stated default is already applied in the normative text.
- **`old:`** lists the ids used before the 2026-10-07 reorganization (`R91`, `RS5-9`, `CR-PD-2`, `SCaaS:N4`, …);
  `CR-PD-1(c)` names one clause of a split ruling. The generated [alias index](#alias-index) at the end maps every old
  id to its new id(s); from a shell: `python3 scripts/docs_check.py resolve R91`.
- **Source** lines point into `history/` (frozen designs) and `research/` (background); both are read-only.
- **A new entry is a new file** `decisions/<ID>.md`; `scripts/decisions_split.py` keeps the tables of this page and the
  files in step (a branch runs it on its own tree before it merges dev).

**Contents**

1. [Architecture and register policy](#1-architecture-and-register-policy)
2. [Node — General](#2-node--general)
3. [Node — Store](#3-node--store)
4. [Node — Job API](#4-node--job-api)
5. [Node — Submit lanes](#5-node--submit-lanes)
6. [Node — Indexer and feeds](#6-node--indexer-and-feeds)
7. [Node — Gateway](#7-node--gateway)
8. [Node — Admin and auth](#8-node--admin-and-auth)
9. [Node — Sponsorship](#9-node--sponsorship)
10. [Node — DEX venue](#10-node--dex-venue)
11. [Node — Mesh](#11-node--mesh)
12. [Node — Gossip](#12-node--gossip)
13. [Node — Operations](#13-node--operations)
14. [Node — Runbooks](#14-node--runbooks)
15. [Node — Threat model](#15-node--threat-model)
16. [Contracts — General](#16-contracts--general)
17. [Contracts — Meta-transactions](#17-contracts--meta-transactions)
18. [Contracts — Token wrappers and factory](#18-contracts--token-wrappers-and-factory)
19. [Contracts — Accounts and mandates](#19-contracts--accounts-and-mandates)
20. [Contracts — DEX](#20-contracts--dex)
21. [Contracts — Sealed-bid tender](#21-contracts--sealed-bid-tender)
22. [Contracts — Asset suite](#22-contracts--asset-suite)
23. [Contracts — Zether (classical)](#23-contracts--zether-classical)
24. [Contracts — Universal Account](#24-contracts--universal-account)
25. [Contracts — Post-quantum Zether](#25-contracts--post-quantum-zether)
26. [Networks — common model](#26-networks--common-model)
27. [Networks — EVM](#27-networks--evm)
28. [Networks — Hedera](#28-networks--hedera)
29. [Networks — Cosmos](#29-networks--cosmos)
30. [Networks — Soroban](#30-networks--soroban)
31. [Networks — Sui](#31-networks--sui)
32. [Networks — Aptos](#32-networks--aptos)
33. [Networks — Solana](#33-networks--solana)
34. [Networks — GRAM](#34-networks--gram)
35. [Networks — NEAR](#35-networks--near)
36. [Networks — Algorand](#36-networks--algorand)
    36a. [Networks — ICP](#36a-networks--icp)
37. [Clients — signers and clientkeys](#37-clients--signers-and-clientkeys)
38. [Clients — SCaaS app](#38-clients--scaas-app)
39. [Clients — UA libraries](#39-clients--ua-libraries)
40. [Clients — network crate (`scaas-rpc`)](#40-clients--network-crate-scaas-rpc)
41. [Clients — application SDK (`scaas-sdk`)](#41-clients--application-sdk-scaas-sdk)
42. [Clients — terminal UI (`scaas-tui`)](#42-clients--terminal-ui-scaas-tui)
43. [Clients — chat app core (`pqchat-core`)](#43-clients--chat-app-core-pqchat-core)
44. [Integration — ERP](#44-integration--erp)
45. [Integration — example connector](#45-integration--example-connector)
46. [Alias index](#alias-index)

## 1. Architecture and register policy

These entries define themselves (`normative: decisions/<ID>.md#<ID>`): they are system-wide positions, and
[architecture.md](architecture.md) and [README.md](README.md) only explain them.

| Id | Title | Status | Owner |
|---|---|---|---|
| [ARCH-POS-0001](decisions/ARCH-POS-0001.md) | Source precedence: owner rulings first | current | yes |
| [ARCH-POS-0002](decisions/ARCH-POS-0002.md) | Family taxonomy | current | yes |
| [ARCH-POS-0003](decisions/ARCH-POS-0003.md) | `scaas` names everywhere | current | yes |
| [ARCH-POS-0004](decisions/ARCH-POS-0004.md) | Market-neutral protocol and docs | current | yes |
| [ARCH-POS-0005](decisions/ARCH-POS-0005.md) | The node is independent of any ERP | current | yes |
| [ARCH-POS-0006](decisions/ARCH-POS-0006.md) | Three use cases from the first wave | current | yes |
| [ARCH-POS-0007](decisions/ARCH-POS-0007.md) | Register policy: open entries, defaults, superseded owner rulings | current | yes |
| [ARCH-POS-0008](decisions/ARCH-POS-0008.md) | Market-specific research stays private | current | yes |
| [ARCH-POS-0009](decisions/ARCH-POS-0009.md) | Work plans stay in history and the TODO list | current | yes |
| [ARCH-POS-0010](decisions/ARCH-POS-0010.md) | Client data platforms are out of scope | current | no |
| [ARCH-POS-0011](decisions/ARCH-POS-0011.md) | Documentation language and structure | current | yes |
| [ARCH-POS-0012](decisions/ARCH-POS-0012.md) | One Rust toolchain for the repository | current | yes |
| [ARCH-POS-0013](decisions/ARCH-POS-0013.md) | Never a decryption oracle | current | yes |
| [ARCH-POS-0014](decisions/ARCH-POS-0014.md) | The audit is an AI audit; labels AI-AUDITED and UNAUDITED | current | yes |
| [ARCH-POS-0015](decisions/ARCH-POS-0015.md) | Every RPC consumer takes a list of nodes | current | yes |
| [ARCH-POS-0017](decisions/ARCH-POS-0017.md) | Business identifiers in clear on chain: not recommended, never refused; wallets warn | current | yes |
| [ARCH-POS-0016](decisions/ARCH-POS-0016.md) | No temporary or machine path in a committed file | current | yes |
| [ARCH-POS-0018](decisions/ARCH-POS-0018.md) | Maximal support: a missing precompile or host function never disables a kind | current | yes |
| [ARCH-POS-0019](decisions/ARCH-POS-0019.md) | Avalanche and Polkadot EVMs join; Arweave stores encrypted files | current | yes |
| [ARCH-POS-0020](decisions/ARCH-POS-0020.md) | Controller calls of the Avalanche, Polkadot and Arweave spec | current | no |
| [ARCH-POS-0021](decisions/ARCH-POS-0021.md) | The PQZ per-set runs go in parallel, one fixed lane per set | current | yes |
| [ARCH-POS-0022](decisions/ARCH-POS-0022.md) | A review covers every dimension of `review.md`, divided into areas | current | yes |
| [ARCH-POS-0023](decisions/ARCH-POS-0023.md) | Every mutant runner goes through `scripts/mutant_guard.py` | current | yes |
| [ARCH-POS-0024](decisions/ARCH-POS-0024.md) | Third-party sources live in `vendor/`, git-ignored, fetched and checked by `scripts/vendor.sh` | current | yes |
| [ARCH-POS-0080](decisions/ARCH-POS-0080.md) | EVM-only, META-only first scope | superseded | no |
| [ARCH-POS-0081](decisions/ARCH-POS-0081.md) | Legal deferred to a separate chapter | superseded | yes |
| [ARCH-POS-0025](decisions/ARCH-POS-0025.md) | Our direct RustCrypto uses on the stack's next generation, before the pre-freeze tag | current | yes |
| [ARCH-POS-0026](decisions/ARCH-POS-0026.md) | The pqz-core full gate runs on CI, only when asked, as a post-check | current | yes |
| [ARCH-POS-0027](decisions/ARCH-POS-0027.md) | No built binaries on GitHub; stores and build-from-source channels are allowed | current | yes |
| [ARCH-POS-0028](decisions/ARCH-POS-0028.md) | Releases of scaas-app, `scaas-tui` and the CLI: own channels for a non-FLOSS licence, store updates only, a signed release manifest | current | yes |
| [ARCH-POS-0029](decisions/ARCH-POS-0029.md) | No `fallback()` routing: every callable entry is declared in its contract's ABI; a size split prefers a linked external library | current | yes |
| [ARCH-POS-0030](decisions/ARCH-POS-0030.md) | Dependencies stay current at the major and minor level (Rust first, every language) | current | yes |
| [ARCH-POS-0031](decisions/ARCH-POS-0031.md) | Anonymity pools for PQZ and Zether: the owner's direction for the research spikes | current | yes |
| [ARCH-POS-0032](decisions/ARCH-POS-0032.md) | A round's end-of-round full matrix runs on CI by manual dispatch; the machine runs only what CI lacks | current | yes |
| [ARCH-POS-0033](decisions/ARCH-POS-0033.md) | Gas under EIP-8037: regular gas against the transaction cap, regular + state against the block; every contract measured again | current | yes |
| [ARCH-POS-0034](decisions/ARCH-POS-0034.md) | Language bindings support a floor version per language, chosen once | current | yes |
| [ARCH-POS-0035](decisions/ARCH-POS-0035.md) | The node and the verifier service are specified separately; client and pool behaviour lives in the pool spec | current | yes |
| [ARCH-POS-0042](decisions/ARCH-POS-0042.md) | Rule indexes by domain and layer; the specs README's layer table points to them | open | no |
| [ARCH-POS-0043](decisions/ARCH-POS-0043.md) | A round's gates per task are minimal; sweeps, pins and other sets run once per group of tasks | current | yes |
| [ARCH-POS-0044](decisions/ARCH-POS-0044.md) | Falcon verify precompiles in the PQZ plugin, and one decider for the deploy of the five PQ verify kinds | current | yes |
| [ARCH-POS-0045](decisions/ARCH-POS-0045.md) | The node and the verifier service deploy as one compose bundle: two images, two containers, the verdict key in the verifier's only | current | yes |
| [ARCH-POS-0046](decisions/ARCH-POS-0046.md) | An EVM chain without EIP-2537 refuses classical Zether; no software BLS12-381 verify is built for it | current | yes |
| [ARCH-POS-0047](decisions/ARCH-POS-0047.md) | A wait caused by what a node answers is a stated limit, never a P0 to P2 finding | current | yes |
| [ARCH-POS-0048](decisions/ARCH-POS-0048.md) | At a set other than the default, a high gas or size figure is not a finding | current | yes |
| [ARCH-POS-0049](decisions/ARCH-POS-0049.md) | A payment is found from contract state; an event or log is an index aid | current | yes |

## 2. Node — General

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-GEN-0001](decisions/NODE-GEN-0001.md) | Node holds no subject funds or keys | current | yes |
| [NODE-GEN-0002](decisions/NODE-GEN-0002.md) | No broadcast without committed journal | current | no |
| [NODE-GEN-0003](decisions/NODE-GEN-0003.md) | No outer nonce abandoned | current | no |
| [NODE-GEN-0004](decisions/NODE-GEN-0004.md) | One live outer tx per intent | current | no |
| [NODE-GEN-0005](decisions/NODE-GEN-0005.md) | No bump after consumption | current | no |
| [NODE-GEN-0006](decisions/NODE-GEN-0006.md) | Never dead because landed elsewhere | current | no |
| [NODE-GEN-0007](decisions/NODE-GEN-0007.md) | Unbound wire values never submitted | current | no |
| [NODE-GEN-0008](decisions/NODE-GEN-0008.md) | Nothing booked before finality | current | no |
| [NODE-GEN-0009](decisions/NODE-GEN-0009.md) | Breakers never block indexing or rescues | current | no |
| [NODE-GEN-0010](decisions/NODE-GEN-0010.md) | One owner process per store | current | no |
| [NODE-GEN-0011](decisions/NODE-GEN-0011.md) | Every paid outer tx metered | current | no |
| [NODE-GEN-0012](decisions/NODE-GEN-0012.md) | Signed fields read from payload | current | no |
| [NODE-GEN-0013](decisions/NODE-GEN-0013.md) | Value out and deposits capped | current | no |
| [NODE-GEN-0014](decisions/NODE-GEN-0014.md) | Intents signature-checked before chain calls | current | no |
| [NODE-GEN-0015](decisions/NODE-GEN-0015.md) | Adapter restart state in store | current | no |
| [NODE-GEN-0016](decisions/NODE-GEN-0016.md) | No upgradeable program, one key per family | current | no |
| [NODE-GEN-0017](decisions/NODE-GEN-0017.md) | One Rust app for the daemon tier | current | yes |
| [NODE-GEN-0018](decisions/NODE-GEN-0018.md) | scaas-node layout: module moves and job seam first | current | yes |
| [NODE-GEN-0080](decisions/NODE-GEN-0080.md) | One Rust node, ERP as control plane | superseded | yes |
| [NODE-GEN-0081](decisions/NODE-GEN-0081.md) | Lane diagram with ERP control plane | superseded | yes |
| [NODE-GEN-0082](decisions/NODE-GEN-0082.md) | ERP addon is control plane, not a node | superseded | yes |

## 3. Node — Store

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-STO-0001](decisions/NODE-STO-0001.md) | Node refuses max_valid_for_secs above horizon | current | no |
| [NODE-STO-0002](decisions/NODE-STO-0002.md) | paused blocks sending, halted blocks indexing | current | no |
| [NODE-STO-0003](decisions/NODE-STO-0003.md) | RPC endpoints only in node config | current | yes |
| [NODE-STO-0004](decisions/NODE-STO-0004.md) | One store always on, one owner | current | yes |
| [NODE-STO-0005](decisions/NODE-STO-0005.md) | Finality, pause, index cursor in node | current | no |
| [NODE-STO-0006](decisions/NODE-STO-0006.md) | SQLite, PostgreSQL or MySQL, storage only | current | yes |
| [NODE-STO-0007](decisions/NODE-STO-0007.md) | Node halts chains with upgradeable programs | current | yes |
| [NODE-STO-0008](decisions/NODE-STO-0008.md) | Paused chain accepts and holds jobs | open | no |
| [NODE-STO-0009](decisions/NODE-STO-0009.md) | Names chosen where sources gave none | open | no |
| [NODE-STO-0010](decisions/NODE-STO-0010.md) | Gas cap warning for confidential tokens | current | no |
| [NODE-STO-0011](decisions/NODE-STO-0011.md) | A pool job's pair, attached request authorizations, retrieval material and verified parts live in the store while a verdict over them can be used | current | no |
| [NODE-STO-0080](decisions/NODE-STO-0080.md) | In-memory gateway queue and DEX book | superseded | no |

## 4. Node — Job API

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-JOB-0001](decisions/NODE-JOB-0001.md) | Call jobs limited to selector/target table | current | yes |
| [NODE-JOB-0002](decisions/NODE-JOB-0002.md) | One journal, node-computed digests | current | no |
| [NODE-JOB-0003](decisions/NODE-JOB-0003.md) | Namespaces are the tenant unit | current | yes |
| [NODE-JOB-0004](decisions/NODE-JOB-0004.md) | Idempotency key and payload hash | current | yes |
| [NODE-JOB-0005](decisions/NODE-JOB-0005.md) | Machine credentials: namespaced HMAC keys | current | no |
| [NODE-JOB-0006](decisions/NODE-JOB-0006.md) | Claim is a CAS inside one owner | current | no |
| [NODE-JOB-0007](decisions/NODE-JOB-0007.md) | Cancel is a node CAS | current | no |
| [NODE-JOB-0008](decisions/NODE-JOB-0008.md) | Relayer-bound jobs pinned to their lane | current | no |
| [NODE-JOB-0009](decisions/NODE-JOB-0009.md) | call jobs are a namespace capability | current | no |
| [NODE-JOB-0010](decisions/NODE-JOB-0010.md) | Per-chain pull/push flag, then removal | current | no |
| [NODE-JOB-0011](decisions/NODE-JOB-0011.md) | Cancel-by-origin tombstones bounded | current | no |
| [NODE-JOB-0012](decisions/NODE-JOB-0012.md) | Empty namespace token subset means none | current | no |
| [NODE-JOB-0013](decisions/NODE-JOB-0013.md) | Live-call uniqueness per namespace | current | no |
| [NODE-JOB-0014](decisions/NODE-JOB-0014.md) | Intake authority re-checked in insert tx | current | no |
| [NODE-JOB-0015](decisions/NODE-JOB-0015.md) | Migrated ERP namespace gets allow_call | open | no |
| [NODE-JOB-0016](decisions/NODE-JOB-0016.md) | Shared namespace via origin.scope | open | no |
| [NODE-JOB-0017](decisions/NODE-JOB-0017.md) | Cancel of published job reports already sent | open | no |
| [NODE-JOB-0018](decisions/NODE-JOB-0018.md) | Tombstone quota and rate defaults | open | no |
| [NODE-JOB-0019](decisions/NODE-JOB-0019.md) | Call table: permissionless selectors, role-holder Safe row | current | yes |
| [NODE-JOB-0020](decisions/NODE-JOB-0020.md) | Meta-tx `data` read through the implementation's selector allowlist | current | yes |
| [NODE-JOB-0021](decisions/NODE-JOB-0021.md) | The node's queue claims by kind: a stopped kind never hides another | current | yes |
| [NODE-JOB-0022](decisions/NODE-JOB-0022.md) | PQZ jobs carry a named pqz_verdict; the node rebuilds the PqzVerdict, relays verdicts and never signs one | current | yes |
| [NODE-JOB-0023](decisions/NODE-JOB-0023.md) | A PQZ job names the key version it debits; stale, reused, unknown, pending and rotated versions are refused by name | current | yes |
| [NODE-JOB-0024](decisions/NODE-JOB-0024.md) | A PQZ debit above the lane's cap on a token storing proofs in its log is held, never reported dead early | current | yes |
| [NODE-JOB-0025](decisions/NODE-JOB-0025.md) | The contract kind service: a third-party service pull, its entries from operator config, equal to the contract's | current | yes |
| [NODE-JOB-0026](decisions/NODE-JOB-0026.md) | The factory's token and DEX creations are relayable node rows; the config is named, the node encodes initArgs | current | yes |
| [NODE-JOB-0027](decisions/NODE-JOB-0027.md) | A generic class's creation is relayable: its init_call bytes, or a known class's named config | current | yes |
| [NODE-JOB-0028](decisions/NODE-JOB-0028.md) | PQZ jobs on an opening token: named opening fields, the holder-signed rollover, refusals by name | current | yes |
| [NODE-JOB-0029](decisions/NODE-JOB-0029.md) | The node sends an ML-DSA key's cache parts before its registration (no-precompile registry) | current | yes |
| [NODE-JOB-0030](decisions/NODE-JOB-0030.md) | Pool jobs: rows equal to the contract's, named fields, paid unsigned jobs, admission per operation, refusals by name | current | no |
| [NODE-JOB-0031](decisions/NODE-JOB-0031.md) | A pool job waits under a named reason, ends dead with POOL_REPROVE only when its proof is unusable, and is consumed by its own record | current | no |
| [NODE-JOB-0032](decisions/NODE-JOB-0032.md) | Dependent pool jobs are accepted with their parent and released once their prerequisite records are canonical; a fee-deferred parent is sent only after its child is checked | current | no |
| [NODE-JOB-0033](decisions/NODE-JOB-0033.md) | The node's cache of scoped-key proof checks is keyed by the registration evidence and bound to a canonical checkpoint | current | no |
| [NODE-JOB-0034](decisions/NODE-JOB-0034.md) | Pool verdicts: built with the entry's proof-system id, renewed by request class, held back while over the cap, fitted before every broadcast | current | no |
| [NODE-JOB-0035](decisions/NODE-JOB-0035.md) | POST /v1/jobs/{uid}/request-auth attaches a depositor's request authorization to a waiting step 2 | current | no |
| [NODE-JOB-0036](decisions/NODE-JOB-0036.md) | An attached authorization is usable while its verifier and epoch are current and it is unexpired or carries a current verdict; when it stops, the job takes a replacement at once | current | no |
| [NODE-JOB-0037](decisions/NODE-JOB-0037.md) | Relay-fee settings per token in a fee file: an operator rate, never a market price | current | yes |
| [NODE-JOB-0080](decisions/NODE-JOB-0080.md) | Node talks to ERP only over json/2 | superseded | no |
| [NODE-JOB-0081](decisions/NODE-JOB-0081.md) | Result queue default, node-configured callbacks | superseded | yes |

## 5. Node — Submit lanes

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-LANE-0001](decisions/NODE-LANE-0001.md) | USD-denominated gas velocity limits | open | yes |
| [NODE-LANE-0002](decisions/NODE-LANE-0002.md) | Legacy pull: signed report idempotent, nonce held | current | no |
| [NODE-LANE-0003](decisions/NODE-LANE-0003.md) | Outer tx keys behind Signer trait | current | yes |
| [NODE-LANE-0004](decisions/NODE-LANE-0004.md) | Never abandon an outer nonce | current | no |
| [NODE-LANE-0005](decisions/NODE-LANE-0005.md) | Circuit breakers never block indexing | current | no |
| [NODE-LANE-0006](decisions/NODE-LANE-0006.md) | ChainAdapter and per-lane runner | current | no |
| [NODE-LANE-0007](decisions/NODE-LANE-0007.md) | Local secp256k1/ed25519 signer, KMS seam | current | no |
| [NODE-LANE-0008](decisions/NODE-LANE-0008.md) | Lane keys: raw key or mnemonic | current | no |
| [NODE-LANE-0009](decisions/NODE-LANE-0009.md) | Consumption check before bump or resend | current | yes |
| [NODE-LANE-0010](decisions/NODE-LANE-0010.md) | Normalize unbound relayer and feeRecipient | current | no |
| [NODE-LANE-0011](decisions/NODE-LANE-0011.md) | A batch is several jobs journaled together | current | no |
| [NODE-LANE-0012](decisions/NODE-LANE-0012.md) | Outer transaction is a store row | current | no |
| [NODE-LANE-0013](decisions/NODE-LANE-0013.md) | Breaker meters what the lane pays | current | no |
| [NODE-LANE-0014](decisions/NODE-LANE-0014.md) | One retry after billed failure, attempt cap | current | no |
| [NODE-LANE-0015](decisions/NODE-LANE-0015.md) | Per-subject grief score, every family | current | no |
| [NODE-LANE-0016](decisions/NODE-LANE-0016.md) | Signed fields read from the payload | current | no |
| [NODE-LANE-0017](decisions/NODE-LANE-0017.md) | Value out per job capped | current | no |
| [NODE-LANE-0018](decisions/NODE-LANE-0018.md) | Lane-funded deposits refunded or bounded | current | no |
| [NODE-LANE-0019](decisions/NODE-LANE-0019.md) | Adapter journals live in the store | current | no |
| [NODE-LANE-0020](decisions/NODE-LANE-0020.md) | One custody key per family | current | no |
| [NODE-LANE-0021](decisions/NODE-LANE-0021.md) | outer_tx row for every signed tx | open | no |
| [NODE-LANE-0022](decisions/NODE-LANE-0022.md) | Node simulates unwrap jobs, never batches them | current | yes |
| [NODE-LANE-0023](decisions/NODE-LANE-0023.md) | Simulation gate before every broadcast | current | no |
| [NODE-LANE-0024](decisions/NODE-LANE-0024.md) | Per-lane in-flight depth: tunable default 16 | current | yes |
| [NODE-LANE-0025](decisions/NODE-LANE-0025.md) | Breaker per (from, selector) for self-calls | current | no |
| [NODE-LANE-0080](decisions/NODE-LANE-0080.md) | Six-member Family enum | superseded | no |

## 6. Node — Indexer and feeds

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-IDX-0001](decisions/NODE-IDX-0001.md) | Finality quorum over normalized event sets | current | no |
| [NODE-IDX-0002](decisions/NODE-IDX-0002.md) | Node decides finality: depth or tag | current | no |
| [NODE-IDX-0003](decisions/NODE-IDX-0003.md) | No reorg handling after hard finality | current | no |
| [NODE-IDX-0004](decisions/NODE-IDX-0004.md) | Change feeds for jobs and events | current | no |
| [NODE-IDX-0005](decisions/NODE-IDX-0005.md) | Event feed items equal ingest arguments | current | no |
| [NODE-IDX-0006](decisions/NODE-IDX-0006.md) | Repeated entryRef: node flags, client checks | current | yes |
| [NODE-IDX-0007](decisions/NODE-IDX-0007.md) | Second independent event source | open | yes |
| [NODE-IDX-0008](decisions/NODE-IDX-0008.md) | The node keeps and serves the bytes of an `msig`'s member signatures | current | yes |
| [NODE-IDX-0009](decisions/NODE-IDX-0009.md) | Doorbell: a signed, content-free ping per API key | current | yes |
| [NODE-IDX-0080](decisions/NODE-IDX-0080.md) | Quorum on one block hash | superseded | no |
| [NODE-IDX-0010](decisions/NODE-IDX-0010.md) | The node indexes a confidential token's auditors and answers three questions from the index | current | no |

## 7. Node — Gateway

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-GW-0001](decisions/NODE-GW-0001.md) | Door A is not a free gas faucet | current | no |
| [NODE-GW-0002](decisions/NODE-GW-0002.md) | Gateway auth bearer or hmac | current | no |
| [NODE-GW-0003](decisions/NODE-GW-0003.md) | Gateway call jobs only for UA registration | current | no |
| [NODE-GW-0004](decisions/NODE-GW-0004.md) | Gateway CORS only with auth none | current | no |
| [NODE-GW-0005](decisions/NODE-GW-0005.md) | Gateway info route, CORS, error contract | current | no |
| [NODE-GW-0006](decisions/NODE-GW-0006.md) | Stable gateway error contract | current | no |
| [NODE-GW-0007](decisions/NODE-GW-0007.md) | Every SCaaS contract bound to the chain's chain_uid | current | no |
| [NODE-GW-0008](decisions/NODE-GW-0008.md) | A job submission's body cap fits the largest PQZ debit, on every chain | current | no |
| [NODE-GW-0080](decisions/NODE-GW-0080.md) | Three intake doors with trust levels | superseded | yes |
| [NODE-GW-0010](decisions/NODE-GW-0010.md) | One gateway route takes the standalone registry writes of a registered UA | superseded | no |
| [NODE-GW-0011](decisions/NODE-GW-0011.md) | The EVM doors are durable: an accepted item is a `~gateway` job row, committed before its answer | current | no |

## 8. Node — Admin and auth

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-ADM-0001](decisions/NODE-ADM-0001.md) | Gossip admin routes and columns | current | no |
| [NODE-ADM-0002](decisions/NODE-ADM-0002.md) | Admin auth: built-in users plus optional OIDC | current | yes |
| [NODE-ADM-0003](decisions/NODE-ADM-0003.md) | OIDC JWT validation rules | current | yes |
| [NODE-ADM-0004](decisions/NODE-ADM-0004.md) | Admin roles and no escalation | current | yes |
| [NODE-ADM-0005](decisions/NODE-ADM-0005.md) | Bootstrap and break-glass via host CLI | current | yes |
| [NODE-ADM-0006](decisions/NODE-ADM-0006.md) | API keys and admin credentials never cross | current | no |
| [NODE-ADM-0007](decisions/NODE-ADM-0007.md) | Hash-chained audit log per mutation | current | no |
| [NODE-ADM-0008](decisions/NODE-ADM-0008.md) | Admin-user mutations never exceed caller | current | no |
| [NODE-ADM-0009](decisions/NODE-ADM-0009.md) | LAST_ADMIN counts built-in users only | open | no |
| [NODE-ADM-0010](decisions/NODE-ADM-0010.md) | App serving with CSP on admin listener | current | no |
| [NODE-ADM-0011](decisions/NODE-ADM-0011.md) | App served only on admin listener | current | no |
| [NODE-ADM-0080](decisions/NODE-ADM-0080.md) | JWS verification on ring | superseded | yes |

## 9. Node — Sponsorship

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-SPN-0001](decisions/NODE-SPN-0001.md) | Sponsorship policy is a node store row | current | yes |
| [NODE-SPN-0002](decisions/NODE-SPN-0002.md) | Budget unit, reservation and rate counters | current | no |
| [NODE-SPN-0003](decisions/NODE-SPN-0003.md) | Sponsorship admin routes and audit | current | no |
| [NODE-SPN-0004](decisions/NODE-SPN-0004.md) | SponsorshipPool opt-in contract, mesh fee-only | current | no |
| [NODE-SPN-0005](decisions/NODE-SPN-0005.md) | The Arweave credit payer: a node service, off by default, anonymous requests behind a gateway credential | current | no |

## 10. Node — DEX venue

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-DEX-0001](decisions/NODE-DEX-0001.md) | Durable off-chain book, price-time, partial fills | current | yes |
| [NODE-DEX-0002](decisions/NODE-DEX-0002.md) | Failed matches attributed by evidence; (as built) fee token limited | current | no |
| [NODE-DEX-0003](decisions/NODE-DEX-0003.md) | No WebSocket; clients poll | current | no |
| [NODE-DEX-0004](decisions/NODE-DEX-0004.md) | DEX watcher has its own cursor | current | no |
| [NODE-DEX-0005](decisions/NODE-DEX-0005.md) | Rounding dust: skip and remove dust makers | current | no |
| [NODE-DEX-0006](decisions/NODE-DEX-0006.md) | OOG ERC-1271 orders are never restored | current | no |
| [NODE-DEX-0007](decisions/NODE-DEX-0007.md) | Committed balance includes unsettled fills | current | no |
| [NODE-DEX-0008](decisions/NODE-DEX-0008.md) | Re-check on-chain market every poll | current | no |
| [NODE-DEX-0009](decisions/NODE-DEX-0009.md) | IOC single maker on Move/Solana | current | no |
| [NODE-DEX-0010](decisions/NODE-DEX-0010.md) | Late settled trade debits restored order | current | no |
| [NODE-DEX-0011](decisions/NODE-DEX-0011.md) | Managed markets: home-bound, eligibility at intake | current | yes |
| [NODE-DEX-0012](decisions/NODE-DEX-0012.md) | DEX book gossip, two order modes | current | yes |
| [NODE-DEX-0013](decisions/NODE-DEX-0013.md) | DEX homes trusted automatically | current | yes |
| [NODE-DEX-0014](decisions/NODE-DEX-0014.md) | DEX book lives in the node store | current | no |
| [NODE-DEX-0015](decisions/NODE-DEX-0015.md) | mtxSettle over role-free TradeOrders; the venue arranges taker and makers | current | yes |
| [NODE-DEX-0016](decisions/NODE-DEX-0016.md) | The venue serves only DEXes on the chain profile's DEX list | current | yes |
| [NODE-DEX-0017](decisions/NODE-DEX-0017.md) | `OrderRouter`: exchange-only intake, book first, AMM routes, fees by role | current | yes |
| [NODE-DEX-0018](decisions/NODE-DEX-0018.md) | The node keeps no surplus: income is the relayer share of the signed fee | current | yes |
| [NODE-DEX-0019](decisions/NODE-DEX-0019.md) | Liquidity plans built by the submitter, relayed as named fields | current | no |
| [NODE-DEX-0020](decisions/NODE-DEX-0020.md) | The venue serves the markets the DEX takes by bit 29; late markets get the start loads | current | no |
| [NODE-DEX-0080](decisions/NODE-DEX-0080.md) | DEX book persisted in ERP | superseded | no |
| [NODE-DEX-0081](decisions/NODE-DEX-0081.md) | Book accepts only own-relayer orders | superseded | no |
| [NODE-DEX-0082](decisions/NODE-DEX-0082.md) | DEX chains run one lane only | superseded | no |
| [NODE-DEX-0083](decisions/NODE-DEX-0083.md) | A DEX settlement job's gas limit is at most 2^24 + a state-gas allowance of 2^24 | current | yes |
| [NODE-DEX-0084](decisions/NODE-DEX-0084.md) | A match that does not fit one job for gas settles its longest clean prefix; a maker rests only with room for an ordinary taker | current | no |

## 11. Node — Mesh

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-MESH-0001](decisions/NODE-MESH-0001.md) | Pull bus for admitted peers | current | yes |
| [NODE-MESH-0002](decisions/NODE-MESH-0002.md) | Commit-ordered bus seq and store id | current | yes |
| [NODE-MESH-0003](decisions/NODE-MESH-0003.md) | mTLS peers pinned by SPKI, Ed25519 | current | yes |
| [NODE-MESH-0004](decisions/NODE-MESH-0004.md) | Origin is in its own round-robin | current | yes |
| [NODE-MESH-0005](decisions/NODE-MESH-0005.md) | Mesh reward is the intent fee only | current | yes |
| [NODE-MESH-0006](decisions/NODE-MESH-0006.md) | Chain profile, default private | current | yes |
| [NODE-MESH-0007](decisions/NODE-MESH-0007.md) | Families on the bus; Soroban out | current | yes |
| [NODE-MESH-0008](decisions/NODE-MESH-0008.md) | intent_id is the contract digest | current | yes |
| [NODE-MESH-0009](decisions/NODE-MESH-0009.md) | Envelope spec scaas-intent/1.2 | current | no |
| [NODE-MESH-0010](decisions/NODE-MESH-0010.md) | Mesh numbers, all config | current | no |
| [NODE-MESH-0011](decisions/NODE-MESH-0011.md) | Multi-process one-binary test topology | current | yes |
| [NODE-MESH-0012](decisions/NODE-MESH-0012.md) | Private rows served only by origin | current | no |
| [NODE-MESH-0013](decisions/NODE-MESH-0013.md) | may_submit needs a registered token | current | yes |
| [NODE-MESH-0014](decisions/NODE-MESH-0014.md) | Missing policy row means forward only | current | yes |
| [NODE-MESH-0015](decisions/NODE-MESH-0015.md) | Bus scope arrives per job | current | yes |
| [NODE-MESH-0016](decisions/NODE-MESH-0016.md) | Verify signatures before any chain call | current | no |
| [NODE-MESH-0017](decisions/NODE-MESH-0017.md) | payee_fee jobs use restricted bus scope | current | no |
| [NODE-MESH-0018](decisions/NODE-MESH-0018.md) | UA intents in scaas-intent/1.3 | current | no |
| [NODE-MESH-0019](decisions/NODE-MESH-0019.md) | Fee-0 intents allowed; acceptance policy decides | current | yes |
| [NODE-MESH-0020](decisions/NODE-MESH-0020.md) | Node is a capability matrix, not modes | current | yes |
| [NODE-MESH-0021](decisions/NODE-MESH-0021.md) | One policy lookup table, static columns | current | yes |
| [NODE-MESH-0022](decisions/NODE-MESH-0022.md) | Open lifecycle questions | open | yes |
| [NODE-MESH-0023](decisions/NODE-MESH-0023.md) | MAX_HOPS = 4 is arbitrary | open | yes |
| [NODE-MESH-0024](decisions/NODE-MESH-0024.md) | Soroban stays on the job API, not the mesh | open | yes |
| [NODE-MESH-0080](decisions/NODE-MESH-0080.md) | R68-R69 left unused | unused | no |
| [NODE-MESH-0081](decisions/NODE-MESH-0081.md) | Mesh SQLite store, ERP control plane | superseded | yes |
| [NODE-MESH-0082](decisions/NODE-MESH-0082.md) | Acceptance policy authoritative in ERP | superseded | yes |
| [NODE-MESH-0083](decisions/NODE-MESH-0083.md) | Open relayer: two modes, two implementations | superseded | yes |
| [NODE-MESH-0084](decisions/NODE-MESH-0084.md) | Relay-only vs network-node modes | superseded | yes |
| [NODE-MESH-0085](decisions/NODE-MESH-0085.md) | Lifecycle common to Rust and ERP nodes | superseded | yes |
| [NODE-MESH-0086](decisions/NODE-MESH-0086.md) | Queue clocks and promote-after window | superseded | yes |
| [NODE-MESH-0087](decisions/NODE-MESH-0087.md) | promote_after vs 300 s ERC-20 expiry | superseded | yes |
| [NODE-MESH-0088](decisions/NODE-MESH-0088.md) | Callback subject registry on public nodes | superseded | yes |

## 12. Node — Gossip

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-GSP-0001](decisions/NODE-GSP-0001.md) | Gossip required alongside the pull bus | current | yes |
| [NODE-GSP-0002](decisions/NODE-GSP-0002.md) | Selectable carriers; admitted peers PQ only | current | yes |
| [NODE-GSP-0003](decisions/NODE-GSP-0003.md) | PQ key exchange via aws-lc-rs, classical identity | current | yes |
| [NODE-GSP-0004](decisions/NODE-GSP-0004.md) | Wire names and topics use scaas and chain_key | current | yes |
| [NODE-GSP-0005](decisions/NODE-GSP-0005.md) | One Ed25519 node key for all identities | current | no |
| [NODE-GSP-0006](decisions/NODE-GSP-0006.md) | Gossip wire is bus JSON, content message-id | current | no |
| [NODE-GSP-0007](decisions/NODE-GSP-0007.md) | Gossip validation pipeline and Reject rule | current | yes |
| [NODE-GSP-0008](decisions/NODE-GSP-0008.md) | Peer scoring and limits | current | no |
| [NODE-GSP-0009](decisions/NODE-GSP-0009.md) | Own Kademlia DHT with dial filter | current | yes |
| [NODE-GSP-0010](decisions/NODE-GSP-0010.md) | Exclusivity over gossip, automatic trust | current | yes |
| [NODE-GSP-0011](decisions/NODE-GSP-0011.md) | Landed hints only trigger a chain read | current | no |
| [NODE-GSP-0012](decisions/NODE-GSP-0012.md) | Signed versioned announce | current | no |
| [NODE-GSP-0013](decisions/NODE-GSP-0013.md) | Anti-entropy sync protocol | current | no |
| [NODE-GSP-0014](decisions/NODE-GSP-0014.md) | Gossip crates and resource budget | current | yes |
| [NODE-GSP-0015](decisions/NODE-GSP-0015.md) | Native UA verification before gossip | current | no |
| [NODE-GSP-0016](decisions/NODE-GSP-0016.md) | Sybil resistance of forward scoring | open | yes |
| [NODE-GSP-0080](decisions/NODE-GSP-0080.md) | rustls ring crypto provider | superseded | no |

## 13. Node — Operations

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-OPS-0001](decisions/NODE-OPS-0001.md) | readyz and metrics on admin port | current | no |
| [NODE-OPS-0002](decisions/NODE-OPS-0002.md) | Gossip metrics | current | no |
| [NODE-OPS-0003](decisions/NODE-OPS-0003.md) | Prometheus metrics, label allowlist | current | no |
| [NODE-OPS-0004](decisions/NODE-OPS-0004.md) | SLOs evaluated outside the node | current | yes |
| [NODE-OPS-0005](decisions/NODE-OPS-0005.md) | Three severities | current | no |
| [NODE-OPS-0006](decisions/NODE-OPS-0006.md) | W3B as the node measures it | current | no |
| [NODE-OPS-0007](decisions/NODE-OPS-0007.md) | Job stage timing metric | current | no |
| [NODE-OPS-0008](decisions/NODE-OPS-0008.md) | Ops watch for registered tokens | current | no |
| [NODE-OPS-0009](decisions/NODE-OPS-0009.md) | Traces without OpenTelemetry SDK | current | no |
| [NODE-OPS-0010](decisions/NODE-OPS-0010.md) | JSON logs, redaction, retention | current | no |
| [NODE-OPS-0011](decisions/NODE-OPS-0011.md) | FinOps measurement and usage_day | current | no |
| [NODE-OPS-0012](decisions/NODE-OPS-0012.md) | Integrity rechecks of index and audit | current | no |
| [NODE-OPS-0013](decisions/NODE-OPS-0013.md) | Capacity rating and label caps | current | no |
| [NODE-OPS-0014](decisions/NODE-OPS-0014.md) | Subject denylist, operator choice | current | yes |
| [NODE-OPS-0015](decisions/NODE-OPS-0015.md) | Operators independent; ops are recommendations | current | yes |
| [NODE-OPS-0016](decisions/NODE-OPS-0016.md) | OPS default numbers approved as stated | current | yes |

## 14. Node — Runbooks

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-RUN-0001](decisions/NODE-RUN-0001.md) | RACI roles | current | no |
| [NODE-RUN-0002](decisions/NODE-RUN-0002.md) | Restore is fixed and starts paused | current | no |
| [NODE-RUN-0003](decisions/NODE-RUN-0003.md) | CLI lane accept-nonce | current | no |
| [NODE-RUN-0004](decisions/NODE-RUN-0004.md) | DR drills scheduled and exported | current | no |
| [NODE-RUN-0005](decisions/NODE-RUN-0005.md) | Incident command by accountable role | current | no |

## 15. Node — Threat model

| Id | Title | Status | Owner |
|---|---|---|---|
| [NODE-SEC-0001](decisions/NODE-SEC-0001.md) | Merge processes, not privileges | current | no |
| [NODE-SEC-0080](decisions/NODE-SEC-0080.md) | Separate DB roles per module | superseded | yes |

## 16. Contracts — General

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-GEN-0001](decisions/CTR-GEN-0001.md) | Separate blockchain CI; forge libs pinned by tag | current | no |
| [CTR-GEN-0002](decisions/CTR-GEN-0002.md) | Value-holding programs immutable from deploy | current | yes |
| [CTR-GEN-0003](decisions/CTR-GEN-0003.md) | Contracts in their own tree per family | current | yes |
| [CTR-GEN-0004](decisions/CTR-GEN-0004.md) | Issuer choices are not protocol decisions | current | yes |
| [CTR-GEN-0005](decisions/CTR-GEN-0005.md) | salt = chain_uid in every SCaaS EIP-712 domain and chain-bound digest | current | yes |
| [CTR-GEN-0006](decisions/CTR-GEN-0006.md) | CREATE2 deployer with a fixed salt for every contract | current | yes |
| [CTR-GOV-0001](decisions/CTR-GOV-0001.md) | GovernanceBase on every token kind and the DEX | current | yes |
| [CTR-GOV-0002](decisions/CTR-GOV-0002.md) | The Grant record in the contract, subject to measuring | current | yes |
| [CTR-GOV-0003](decisions/CTR-GOV-0003.md) | A plain transfer stays +0: one regulated implementation per kind, never per feature | current | yes |
| [CTR-GOV-0004](decisions/CTR-GOV-0004.md) | Two-call grantDelay and holderCount | current | yes |
| [CTR-GOV-0005](decisions/CTR-GOV-0005.md) | A wrapped kind refuses a SCaaS leg with FORCE or MODERATE | current | yes |
| [CTR-GOV-0006](decisions/CTR-GOV-0006.md) | Rescue to an immutable rescueTo | current | yes |
| [CTR-GOV-0007](decisions/CTR-GOV-0007.md) | set_admin and renounce_admin outside the EVM | current | yes |
| [CTR-GOV-0008](decisions/CTR-GOV-0008.md) | MODERATE: later, with flags 5-8 | current | yes |
| [CTR-GOV-0009](decisions/CTR-GOV-0009.md) | Delayed relaxing and RECORD: later, with the asset suite | current | yes |
| [CTR-GOV-0010](decisions/CTR-GOV-0010.md) | Bit bands: 0-127 one meaning, 128-255 per application, none refused | current | yes |
| [CTR-GOV-0011](decisions/CTR-GOV-0011.md) | "+0" on a plain transfer means no new read | current | yes |
| [CTR-GOV-0012](decisions/CTR-GOV-0012.md) | Hybrid underlying: wrap and issuer mint on one token, the reserve can run out | current | yes |
| [CTR-GOV-0013](decisions/CTR-GOV-0013.md) | MODERATE only on public balances | current | yes |
| [CTR-GOV-0014](decisions/CTR-GOV-0014.md) | Bits 13 and 14 stay unallocated; a party fixed at creation holds no bit; no tender rescue | current | yes |
| [CTR-GOV-0015](decisions/CTR-GOV-0015.md) | No operator delay on a governance holder | current | yes |
| [CTR-GOV-0016](decisions/CTR-GOV-0016.md) | Regulated kinds are real enum members before the factory freezes | current | yes |
| [CTR-GOV-0017](decisions/CTR-GOV-0017.md) | Regulated confidential kinds: the rules | current | yes |
| [CTR-GOV-0018](decisions/CTR-GOV-0018.md) | Receiver check: two feature bits, ALLOWLIST and DENYLIST, off by default | current | yes |
| [CTR-GOV-0019](decisions/CTR-GOV-0019.md) | Build first on the SCaaS testnet at a higher code size ceiling; reduce later | current | yes |
| [CTR-GOV-0020](decisions/CTR-GOV-0020.md) | OPERATOR_TRANSFER: bit 22, any holder, the regulated kinds | current | yes |
| [ARCH-POS-0036](decisions/ARCH-POS-0036.md) | Which model writes what: Fable writes every spec, Opus does mechanical work; the reviewer is never the writer | current | yes |
| [ARCH-POS-0037](decisions/ARCH-POS-0037.md) | A review finding is verified by a fresh agent before it is fixed | current | yes |
| [ARCH-POS-0038](decisions/ARCH-POS-0038.md) | The anonymity pool is on by default on an eligible plain confidential token; the pool field has three states | current | yes |
| [ARCH-POS-0039](decisions/ARCH-POS-0039.md) | The verifier service is a side service beside the node, not part of layer L1 | current | yes |
| [ARCH-POS-0040](decisions/ARCH-POS-0040.md) | Every chain family aims at the full confidential set: Zether, the PQ kinds, PQZ and the anonymity pools | current | yes |
| [ARCH-POS-0041](decisions/ARCH-POS-0041.md) | Large generated pin and vector files split by their unit: the measured contract, the source directory, the case | current | yes |
| [CTR-GOV-0021](decisions/CTR-GOV-0021.md) | TAX: bit 23, the regulated kinds, any holder, granted with the issuer seat, not delay-relaxed | current | yes |
| [CTR-GOV-0022](decisions/CTR-GOV-0022.md) | PQZ_PROOF: bit 24, the PQZ kinds, any holder, effect from the next debit, disabling freezes the value | current | yes |
| [CTR-GOV-0023](decisions/CTR-GOV-0023.md) | One admin per contract, a UA, named admin on every contract | current | yes |
| [CTR-GOV-0024](decisions/CTR-GOV-0024.md) | KYC bit 28; ALLOWLIST and DENYLIST lists held in the token; enabled at once | current | yes |
| [CTR-GOV-0025](decisions/CTR-GOV-0025.md) | rescueTo 0 means the constant dev address | current | yes |
| [CTR-GOV-0026](decisions/CTR-GOV-0026.md) | rescue on the chain singletons, to the constant dev address | current | yes |
| [CTR-GOV-0027](decisions/CTR-GOV-0027.md) | The admin's renounce and the release deploys carry the chain word | current | yes |
| [CTR-GOV-0028](decisions/CTR-GOV-0028.md) | Every direct admin entry carries the chain word | current | yes |
| [CTR-GOV-0029](decisions/CTR-GOV-0029.md) | Role BURNER: only a holder burns, its own balance, within its grant | current | yes |
| [CTR-GOV-0030](decisions/CTR-GOV-0030.md) | Wrapped supply caps: maxSupply changeable, maxWrapSupply / totalWrapped, reserveValue | current | yes |
| [CTR-GOV-0031](decisions/CTR-GOV-0031.md) | AUDITOR: bit 32, the confidential kinds, any holder, set at creation only, not delay-relaxed, delay max(noticePeriod, grantDelay) | current | yes |
| [CTR-GOV-0032](decisions/CTR-GOV-0032.md) | Router versions: registrar-approved catalogue rows by default; user routers only in a marked opt-in class | current | yes |
| [CTR-GOV-0033](decisions/CTR-GOV-0033.md) | G1: one router for every registry generation; a derived signer checked on its target's env registry, its nonce keyed by that registry | current | yes |
| [CTR-GOV-0034](decisions/CTR-GOV-0034.md) | Excluding a pool deposit: the token's direct entry `poolExclude`, relayed by a GovernanceRouter op per entry shape | current | yes |
| [CTR-GOV-0035](decisions/CTR-GOV-0035.md) | RELAY_FEE_MIN: bit 33, the minimums of a hidden relayer fee, any holder, a raise after the notice period | current | yes |
| [CTR-GOV-0036](decisions/CTR-GOV-0036.md) | TAX_ACCOUNT: bit 34, the per-seller tax-account mapping of a taxed confidential payment, contract-only, no scalar and no scope | current | yes |
| [CTR-GOV-0037](decisions/CTR-GOV-0037.md) | Every payment names its auditor from the token's auditor list; the default is the auditor assigned to the sender's UA, then to its group, then the shared auditor | current | yes |
| [CTR-GOV-0038](decisions/CTR-GOV-0038.md) | Any role takes any holder; one admin-set holder level per contract: 0 any holder, 1 an msig or a contract, 2 a contract only | current | yes |
| [CTR-GOV-0039](decisions/CTR-GOV-0039.md) | A payer may add a second auditor to a confidential payment: a third party with its own copy on chain; payments with one auditor stay as built | current | yes |

## 17. Contracts — Meta-transactions

Change (2026-11-25, G-7 of the Fable re-review of the review-fix round; controller call; owner: no; status: BUILT on branch `review-fix2-contract`, UNAUDITED): `mtxCancelNonceFor` refuses a target with no code (`TargetHasNoCode`) before anything moves, as an op does in `_call`; old, a keyed cancel for a predicted address ran in the router's own map and its calldata ran again in the keyed map once the factory created the target there, bumping that lane once more. The controller call of 2026-11-24 ("an address with no code" among the targets on the router's own map) is narrowed accordingly. Cost: one code-size read; the keyed cancel 94,086 -> 94,326 gas, on the own map 92,199 -> 92,439, by a native signer 72,445 -> 75,585 (its target's account read cold); the SDK's measured row now names the router itself as its target.

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-MTX-0001](decisions/CTR-MTX-0001.md) | Payment is a MetaTransfer with entryRef ≠ 0 | current | yes |
| [CTR-MTX-0002](decisions/CTR-MTX-0002.md) | Clone domain: implementation name, version 1, clone verifyingContract, salt chain_uid | current | no |
| [CTR-MTX-0003](decisions/CTR-MTX-0003.md) | Random entryRef; pay lane derived from it | current | no |
| [CTR-MTX-0004](decisions/CTR-MTX-0004.md) | Pay-once holds under lane horizon H | current | no |
| [CTR-MTX-0005](decisions/CTR-MTX-0005.md) | Payee fee via payee co-signed UAPayeeFee | current | no |
| [CTR-MTX-0006](decisions/CTR-MTX-0006.md) | Payee-fee shape; every tier of the one base | current | yes |
| [CTR-MTX-0007](decisions/CTR-MTX-0007.md) | One meta-tx tree: MetaTxBase, ERC20MetaTx, MetaTokenBase | current | yes |
| [CTR-MTX-0008](decisions/CTR-MTX-0008.md) | Fee never goes to the payee | current | yes |
| [CTR-MTX-0009](decisions/CTR-MTX-0009.md) | Named meta-tx functions are thin entry points | current | yes |
| [CTR-MTX-0010](decisions/CTR-MTX-0010.md) | mtxPay payId is entryRef, lane on chain | current | yes |
| [CTR-MTX-0011](decisions/CTR-MTX-0011.md) | One intent, one digest; no second typehash for the same struct; batches atomic | current | yes |
| [CTR-MTX-0012](decisions/CTR-MTX-0012.md) | Gasless unwrap is mtxExecute(unwrap) with minOut | current | yes |
| [CTR-MTX-0013](decisions/CTR-MTX-0013.md) | Public fee modes NONE, PERCENT, FIXED; 1 % cap on amount bases | current | yes |
| [CTR-MTX-0014](decisions/CTR-MTX-0014.md) | EIP-712 typed data, not personal_sign | current | yes |
| [CTR-MTX-0015](decisions/CTR-MTX-0015.md) | Two structs, one nonce space; no forwarder; drop feeToken, innerGasLimit; keep mode | current | yes |
| [CTR-MTX-0016](decisions/CTR-MTX-0016.md) | No generic forwarder; the token calls only itself; all or nothing | current | yes |
| [CTR-MTX-0017](decisions/CTR-MTX-0017.md) | mtxExecute runs the signer's calldata on the token itself | current | yes |
| [CTR-MTX-0018](decisions/CTR-MTX-0018.md) | Transient sender and one-shot ticket | current | no |
| [CTR-MTX-0019](decisions/CTR-MTX-0019.md) | Fixed selector allowlist per implementation | current | yes |
| [CTR-MTX-0020](decisions/CTR-MTX-0020.md) | Fee classes per selector: AMOUNT(i) and ABSOLUTE | current | yes |
| [CTR-MTX-0021](decisions/CTR-MTX-0021.md) | mtx names for every signature-authorized entry point | current | yes |
| [CTR-MTX-0022](decisions/CTR-MTX-0022.md) | MetaTxBase: the generic base of every SCaaS contract; fee NONE unless overridden | current | yes |
| [CTR-MTX-0023](decisions/CTR-MTX-0023.md) | The typed path: MetaTransfer through mtxExecuteTransfer | current | yes |
| [CTR-MTX-0024](decisions/CTR-MTX-0024.md) | mtxBatchTransfer beside mtxBatch | current | yes |
| [CTR-MTX-0025](decisions/CTR-MTX-0025.md) | One SigCheck | current | yes |
| [CTR-MTX-0026](decisions/CTR-MTX-0026.md) | Payment metadata by commitment: mtxPayMeta / uaPayMeta | current | yes |
| [CTR-MTX-0027](decisions/CTR-MTX-0027.md) | RelayFeeRouter: token fee for a fee-less call | current | yes |
| [CTR-MTX-0028](decisions/CTR-MTX-0028.md) | A named entry per operation: the signed struct is `from` + the operation's explicit parameters + the envelope | current | yes |
| [CTR-MTX-0029](decisions/CTR-MTX-0029.md) | Every parameter is explicit | current | yes |
| [CTR-MTX-0030](decisions/CTR-MTX-0030.md) | One signed entry per operation: the `ua*` / `mtx*` merge | current | yes |
| [CTR-MTX-0031](decisions/CTR-MTX-0031.md) | The pay entries are the ERP interface: the key adds up, a refund is a reverse payment, lanes are free | current | yes |
| [CTR-MTX-0032](decisions/CTR-MTX-0032.md) | Service pull: a contract's custody by the payer's one signed transfer | current | yes |
| [CTR-MTX-0080](decisions/CTR-MTX-0080.md) | No named mtxPay; accepted gas cost | superseded | no |
| [CTR-MTX-0081](decisions/CTR-MTX-0081.md) | Unconditional pay-once per request | superseded | no |
| [CTR-MTX-0082](decisions/CTR-MTX-0082.md) | Drop GSN gas fields and per-mille setter | superseded | yes |
| [CTR-MTX-0083](decisions/CTR-MTX-0083.md) | Relayer wildcard instead of mode bitmask | superseded | yes |
| [CTR-MTX-0084](decisions/CTR-MTX-0084.md) | Reconcile three struct variants | superseded | yes |
| [CTR-MTX-0085](decisions/CTR-MTX-0085.md) | Transfer and payment as data shapes of the one MetaTransaction | superseded | yes |
| [CTR-MTX-0086](decisions/CTR-MTX-0086.md) | The payee fee: "payee" consistently | current | yes |

## 18. Contracts — Token wrappers and factory

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-TOK-0001](decisions/CTR-TOK-0001.md) | Only contracts call approve, are spenders, or call transferFrom | current | yes |
| [CTR-TOK-0002](decisions/CTR-TOK-0002.md) | Three tiers, one implementation per tier, on ERC20MetaTx | superseded | yes |
| [CTR-TOK-0003](decisions/CTR-TOK-0003.md) | One factory OpenFactory; append-only kinds; chainUid check | current | yes |
| [CTR-TOK-0004](decisions/CTR-TOK-0004.md) | Conversion rate num/den, rounding favours contract | current | no |
| [CTR-TOK-0005](decisions/CTR-TOK-0005.md) | Internal reserve accounting and solvency invariant | current | no |
| [CTR-TOK-0006](decisions/CTR-TOK-0006.md) | Fixed or timelocked adjustable rate at creation | current | yes |
| [CTR-TOK-0007](decisions/CTR-TOK-0007.md) | Multi-underlying any-of with disable-only guardian | current | yes |
| [CTR-TOK-0008](decisions/CTR-TOK-0008.md) | Decimals are display only | current | no |
| [CTR-TOK-0009](decisions/CTR-TOK-0009.md) | NormalToken holder burn, renounceable minter | current | no |
| [CTR-TOK-0010](decisions/CTR-TOK-0010.md) | Only creation-time visible admin exceptions | current | no |
| [CTR-TOK-0011](decisions/CTR-TOK-0011.md) | Fee-on-transfer-out and rebasing underlyings unsupported | current | no |
| [CTR-TOK-0012](decisions/CTR-TOK-0012.md) | Voluntary v2 migration; domain read per token | superseded | no |
| [CTR-TOK-0013](decisions/CTR-TOK-0013.md) | Multi rates adjustable per leg, default off | current | yes |
| [CTR-TOK-0014](decisions/CTR-TOK-0014.md) | Gasless wrap through permit is planned only | superseded | no |
| [CTR-TOK-0015](decisions/CTR-TOK-0015.md) | Open factory: anyone creates tokens | current | yes |
| [CTR-TOK-0016](decisions/CTR-TOK-0016.md) | getWrapper keyed by creator and underlying | current | yes |
| [CTR-TOK-0017](decisions/CTR-TOK-0017.md) | Provenance getters instead of gatekeeping | current | yes |
| [CTR-TOK-0018](decisions/CTR-TOK-0018.md) | Factory is the critical immutable artifact | current | yes |
| [CTR-TOK-0019](decisions/CTR-TOK-0019.md) | Multi wrap checks only its own leg's reserve | current | yes |
| [CTR-TOK-0020](decisions/CTR-TOK-0020.md) | Signature wrap of a SCaaS underlying (mtxWrap) | current | yes |
| [CTR-TOK-0021](decisions/CTR-TOK-0021.md) | One implementation per kind; the token tree | current | yes |
| [CTR-TOK-0022](decisions/CTR-TOK-0022.md) | Features are flags: features, lockedFeatures, owner, roles, disableFeature | current | yes |
| [CTR-TOK-0023](decisions/CTR-TOK-0023.md) | Hedera is IS_HEDERA, not a child contract | current | yes |
| [CTR-TOK-0024](decisions/CTR-TOK-0024.md) | External libraries, ERC-7201 namespaces, size budget | current | yes |
| [CTR-TOK-0025](decisions/CTR-TOK-0025.md) | Creation API: createToken, createTokenUnregistered, TokenConfig, TokenCreated | current | yes |
| [CTR-TOK-0026](decisions/CTR-TOK-0026.md) | A leg may be the native coin | current | yes |
| [CTR-TOK-0027](decisions/CTR-TOK-0027.md) | The factory indexes every contract it creates, in its own state | current | yes |
| [CTR-TOK-0028](decisions/CTR-TOK-0028.md) | The generic catalogue: a new contract class or kind without a factory change | current | yes |
| [CTR-TOK-0029](decisions/CTR-TOK-0029.md) | Chain-neutral releases: one address per release on every chain, the chain's values in each clone's code | current | yes |
| [CTR-TOK-0030](decisions/CTR-TOK-0030.md) | Body modules: every body but the ERC-20 core runs in a DELEGATECALL module of its kind | current | yes |
| [CTR-TOK-0031](decisions/CTR-TOK-0031.md) | Wrap and unwrap limits on the hybrids of the wrapped kinds | current | yes |
| [CTR-TOK-0032](decisions/CTR-TOK-0032.md) | Public wraps: `createPublicWraps` makes the ownerless confidential wraps of an underlying, `publicWraps` reads them | current | yes |
| [CTR-TOK-0080](decisions/CTR-TOK-0080.md) | No EOA approve lockdown | superseded | no |

## 19. Contracts — Accounts and mandates

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-ACC-0001](decisions/CTR-ACC-0001.md) | SmartKeyAccount clones; salt binds key and guardian | current | no |
| [CTR-ACC-0002](decisions/CTR-ACC-0002.md) | Signature is keyIndex, Merkle proof, sig | current | no |
| [CTR-ACC-0003](decisions/CTR-ACC-0003.md) | Guardian recovery adds a key after two days | current | no |
| [CTR-ACC-0004](decisions/CTR-ACC-0004.md) | Authenticator signCount is not checked | current | no |
| [CTR-ACC-0005](decisions/CTR-ACC-0005.md) | 400k ERC-1271 cap only for SmartKeyAccount clones; salted account domain | current | no |
| [CTR-ACC-0006](decisions/CTR-ACC-0006.md) | Delegated payment uses MandateWallet, no allowance | current | yes |
| [CTR-ACC-0007](decisions/CTR-ACC-0007.md) | Signed mandate revocation bound to epoch | current | yes |
| [CTR-ACC-0008](decisions/CTR-ACC-0008.md) | Passkey subjects, Merkle batch, account key lifecycle | current | yes |
| [CTR-ACC-0009](decisions/CTR-ACC-0009.md) | SmartKeyAccount kept as optional option (b) | current | yes |
| [CTR-ACC-0010](decisions/CTR-ACC-0010.md) | SmartKeyAccount key management is a MetaTransaction signed by the account itself | current | yes |
| [CTR-ACC-0011](decisions/CTR-ACC-0011.md) | The multi-key contract account is SmartKeyAccount in every chain family | current | yes |
| [CTR-ACC-0012](decisions/CTR-ACC-0012.md) | A UA may own, delegate and receive under a MandateWallet | current | yes |
| [CTR-ACC-0080](decisions/CTR-ACC-0080.md) | Typed owner and mandate structs (OwnerCall, PayUnderMandate, RevokeMandate) | superseded | yes |

## 20. Contracts — DEX

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-DEX-0001](decisions/CTR-DEX-0001.md) | Complete DEX with token-verified orders and no allowances for SCaaS tokens | current | yes |
| [CTR-DEX-0002](decisions/CTR-DEX-0002.md) | Cancel signatures never expire; per token and per DEX | current | no |
| [CTR-DEX-0003](decisions/CTR-DEX-0003.md) | Admin set once at creation: list markets and set the fee split | current | yes |
| [CTR-DEX-0004](decisions/CTR-DEX-0004.md) | IOC closed on chain at its single pull | current | no |
| [CTR-DEX-0005](decisions/CTR-DEX-0005.md) | FOK is minFill = amount, checked on chain | current | yes |
| [CTR-DEX-0006](decisions/CTR-DEX-0006.md) | Relayer FIXED fee pro-rata, rounds down | superseded | no |
| [CTR-DEX-0007](decisions/CTR-DEX-0007.md) | MetaTxDex kept as unrouted legacy | superseded | no |
| [CTR-DEX-0008](decisions/CTR-DEX-0008.md) | SCaaSDex caps ERC-1271 gas by codehash | current | no |
| [CTR-DEX-0009](decisions/CTR-DEX-0009.md) | Non-EVM settlement bound to the relayer | current | no |
| [CTR-DEX-0010](decisions/CTR-DEX-0010.md) | min_nonce capped by family word width | current | no |
| [CTR-DEX-0011](decisions/CTR-DEX-0011.md) | DEX fee rounds up, once per order per settlement | current | no |
| [CTR-DEX-0012](decisions/CTR-DEX-0012.md) | Managed market venue contract and arbiter | current | yes |
| [CTR-DEX-0013](decisions/CTR-DEX-0013.md) | TradeOrder: one role-free struct for every leg | current | yes |
| [CTR-DEX-0014](decisions/CTR-DEX-0014.md) | Minimum fill: the signer's minFill for every order in a settlement, no protocol floor | current | yes |
| [CTR-DEX-0015](decisions/CTR-DEX-0015.md) | The sell token verifies the order and moves funds only into dex | current | yes |
| [CTR-DEX-0016](decisions/CTR-DEX-0016.md) | mtxSettle: everything through the DEX, balances unchanged | current | yes |
| [CTR-DEX-0017](decisions/CTR-DEX-0017.md) | One signed fee rate; the DEX distributes it per the admin split | current | yes |
| [CTR-DEX-0018](decisions/CTR-DEX-0018.md) | Outside-token legs: the same order, checked by the DEX | current | no |
| [CTR-DEX-0019](decisions/CTR-DEX-0019.md) | dex must be a contract, nothing more (owner-accepted residual risk) | current | yes |
| [CTR-DEX-0020](decisions/CTR-DEX-0020.md) | mtxExchange: TradeOrders executed against AMMs, multi-hop and cycles | current | yes |
| [CTR-DEX-0021](decisions/CTR-DEX-0021.md) | The exchange surplus goes to the signers, on chain | current | yes |
| [CTR-DEX-0022](decisions/CTR-DEX-0022.md) | DexPuller: the DEX holds no user allowance | current | yes |
| [CTR-DEX-0023](decisions/CTR-DEX-0023.md) | What an exchange interaction may call; listed targets by flag or admin mode | current | yes |
| [CTR-DEX-0024](decisions/CTR-DEX-0024.md) | Factory-made DEX clones; the DEX registry is advisory | current | yes |
| [CTR-DEX-0025](decisions/CTR-DEX-0025.md) | UATradeOrder: a UA's order, verified by its token | current | yes |
| [CTR-DEX-0026](decisions/CTR-DEX-0026.md) | UA legs: tagged legs in SCaaSDex, one book | current | yes |
| [CTR-DEX-0027](decisions/CTR-DEX-0027.md) | mtxHybrid / mtxHybridVia: the book and a route in one call; the taker's unsold remainder refunded and its capacity restored | current | yes |
| [CTR-DEX-0028](decisions/CTR-DEX-0028.md) | mtxExchangeBatch: independent plans in one transaction, a failing plan isolated; InteractionFailed wraps a failing interaction | current | yes |
| [CTR-DEX-0029](decisions/CTR-DEX-0029.md) | UniswapExecutor, the reference executor, and the opt-in Uniswap fork test | current | no |
| [CTR-DEX-0030](decisions/CTR-DEX-0030.md) | Liquidity: one signed LiquidityOrder through the DEX, outcomes only | current | yes |
| [CTR-DEX-0031](decisions/CTR-DEX-0031.md) | A received position is bound by a signed, listed reader | current | yes |
| [CTR-DEX-0032](decisions/CTR-DEX-0032.md) | Markets open by default; bit 29 CLOSED_MARKETS closes them | current | yes |
| [CTR-DEX-0080](decisions/CTR-DEX-0080.md) | Fill-or-kill two-leg MetaTxDex settlement | superseded | no |
| [CTR-DEX-0081](decisions/CTR-DEX-0081.md) | DEX fee on received side rounds down | superseded | no |

## 21. Contracts — Sealed-bid tender

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-TND-0001](decisions/CTR-TND-0001.md) | Deposit and commitment are one pay signature | current | no |
| [CTR-TND-0002](decisions/CTR-TND-0002.md) | Commitment hash binds chain, tender and bidder | current | no |
| [CTR-TND-0003](decisions/CTR-TND-0003.md) | Permissionless reveal and withdraw; no bid replacement | current | no |
| [CTR-TND-0004](decisions/CTR-TND-0004.md) | Forfeited deposits go to immutable slashSink | current | no |
| [CTR-TND-0005](decisions/CTR-TND-0005.md) | Public price range; earliest commit wins ties | current | no |
| [CTR-TND-0006](decisions/CTR-TND-0006.md) | Early cancel only; bounded leader disqualification | current | yes |
| [CTR-TND-0007](decisions/CTR-TND-0007.md) | Deposit token from the one factory's registered implementation | current | no |
| [CTR-TND-0008](decisions/CTR-TND-0008.md) | Fixed windows, bond policies, no admin | current | no |

## 22. Contracts — Asset suite

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-AS-0001](decisions/CTR-AS-0001.md) | Regulated module as separate implementations, kinds 5-7 | superseded | yes |
| [CTR-AS-0002](decisions/CTR-AS-0002.md) | Regulated module is a third creation-time exception | current | yes |
| [CTR-AS-0003](decisions/CTR-AS-0003.md) | Issuer and compliance roles; renouncing relaxes | current | yes |
| [CTR-AS-0004](decisions/CTR-AS-0004.md) | Forced transfer only against a recorded order | current | yes |
| [CTR-AS-0005](decisions/CTR-AS-0005.md) | Freeze semantics and bounded freeze duration | current | no |
| [CTR-AS-0006](decisions/CTR-AS-0006.md) | Global pause up to 7 days with cooldown | current | yes |
| [CTR-AS-0007](decisions/CTR-AS-0007.md) | Allowlist through ComplianceRegistry, receivers only | current | no |
| [CTR-AS-0008](decisions/CTR-AS-0008.md) | Regulated checks at the shape step and in _update | current | yes |
| [CTR-AS-0009](decisions/CTR-AS-0009.md) | No regulated power touches reserves, rates or legs | current | yes |
| [CTR-AS-0010](decisions/CTR-AS-0010.md) | One counterfactual VestingGrant clone per grant | current | yes |
| [CTR-AS-0011](decisions/CTR-AS-0011.md) | Merkle distributions from a node-indexed snapshot | current | yes |
| [CTR-AS-0012](decisions/CTR-AS-0012.md) | Splits are migrations through ExchangeOffer | current | yes |
| [CTR-AS-0013](decisions/CTR-AS-0013.md) | ExchangeOffer exact multiples and protected obligations; TradeOrder leg | current | no |
| [CTR-AS-0014](decisions/CTR-AS-0014.md) | Asset templates are off-chain presets | current | yes |
| [CTR-AS-0015](decisions/CTR-AS-0015.md) | Action contracts have no owner or upgrade | current | no |
| [CTR-AS-0016](decisions/CTR-AS-0016.md) | ELIGIBLE_CONTRACT only on pass-through contracts | current | no |
| [CTR-AS-0032](decisions/CTR-AS-0032.md) | Confidential tax configuration on the regulated confidential kinds: terms under bit 23, a tax account per seller under bit 34, `minAmt` under bit 23 | current | yes |

## 23. Contracts — Zether (classical)

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-AS-0017](decisions/CTR-AS-0017.md) | Regulated controls are flags 5-8 on the ordinary kinds | current | yes |
| [CTR-AS-0018](decisions/CTR-AS-0018.md) | mtxPayWithTax on the regulated kinds, public balances only, split by the payer | current | yes |
| [CTR-AS-0019](decisions/CTR-AS-0019.md) | One token-wide PERCENT rate: an increase after the factory's notice period, a decrease at once, floor rounding | current | yes |
| [CTR-AS-0020](decisions/CTR-AS-0020.md) | A threshold UA counts as a contract for bits 6, 7, 10, 21; bits 5 and 22 take any holder | current | yes |
| [CTR-AS-0021](decisions/CTR-AS-0021.md) | A relaxation of a delay-masked bit is one pending per (bit, account), confirmed by its proposer | current | no |
| [CTR-AS-0022](decisions/CTR-AS-0022.md) | A relaxation proposal changes nothing until its confirm | current | no |
| [CTR-AS-0023](decisions/CTR-AS-0023.md) | A freeze's until never decreases except by unfreeze and revokeOrder | current | no |
| [CTR-AS-0024](decisions/CTR-AS-0024.md) | RECORD disabled: no record is live, FORCE stops, revokeOrder runs on the role | current | no |
| [CTR-AS-0025](decisions/CTR-AS-0025.md) | Every fee leg of a token checks its recipient before effects | current | yes |
| [CTR-AS-0026](decisions/CTR-AS-0026.md) | The pause-open set: unwrap x2, unwrapToUA and burn at fee mode NONE, on every path | current | yes |
| [CTR-AS-0027](decisions/CTR-AS-0027.md) | P and F(from) of a meta-tx op run before the pipeline's checks; mtxCancelNonce is a meta-tx op | current | yes |
| [CTR-AS-0028](decisions/CTR-AS-0028.md) | A registry call is a bounded STATICCALL; failure reverts by name; the registry is pinned by codehash | current | no |
| [CTR-AS-0029](decisions/CTR-AS-0029.md) | Hook arguments are raw | current | no |
| [CTR-AS-0030](decisions/CTR-AS-0030.md) | A PQZ refresh is open under FREEZE and PAUSE; its shieldIn parties are still checked | current | no |
| [CTR-AS-0031](decisions/CTR-AS-0031.md) | The allow list and the deny list held in the token | current | no |
| [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | Full classical Zether, unaudited | current | yes |
| [CTR-ZTH-0002](decisions/CTR-ZTH-0002.md) | Classical Zether gated to dev chains 31337/1337 | superseded | no |
| [CTR-ZTH-0003](decisions/CTR-ZTH-0003.md) | No epochs; verifier takes the full statement; fund from the public balance | current | no |
| [CTR-ZTH-0004](decisions/CTR-ZTH-0004.md) | shieldScale is raw units per shielded unit | current | yes |
| [CTR-ZTH-0005](decisions/CTR-ZTH-0005.md) | Inner fee to beneficiary pending; outer fee public | current | yes |
| [CTR-ZTH-0006](decisions/CTR-ZTH-0006.md) | Envelope binding covers envelope fields except data; passed by the ticket | current | no |
| [CTR-ZTH-0007](decisions/CTR-ZTH-0007.md) | Outer FIXED fee uncapped; PERCENT forbidden | current | yes |
| [CTR-ZTH-0008](decisions/CTR-ZTH-0008.md) | ZetherToken on the one meta-tx base | current | yes |
| [CTR-ZTH-0009](decisions/CTR-ZTH-0009.md) | Auditor key immutable, set at initialize | current | no |
| [CTR-ZTH-0010](decisions/CTR-ZTH-0010.md) | Underlying must be an ERC-20 in v1 | superseded | no |
| [CTR-ZTH-0011](decisions/CTR-ZTH-0011.md) | fund and rollOver direct; transfer/burn enveloped | superseded | no |
| [CTR-ZTH-0012](decisions/CTR-ZTH-0012.md) | No AEAD memo; client decrypts by BSGS | current | no |
| [CTR-ZTH-0013](decisions/CTR-ZTH-0013.md) | Direct transferConfidential carries no outer fee | current | no |
| [CTR-ZTH-0014](decisions/CTR-ZTH-0014.md) | Disclosure bundle stored; unsupported underlyings are WrappedLib's rule | current | yes |
| [CTR-ZTH-0015](decisions/CTR-ZTH-0015.md) | Verifier forwards gas to precompiles; simulate first | current | no |
| [CTR-ZTH-0016](decisions/CTR-ZTH-0016.md) | zetherRollOverSigned accepts pendingSeq at least expected | current | no |
| [CTR-ZTH-0017](decisions/CTR-ZTH-0017.md) | zetherRollOverSigned requires a new credit | current | no |
| [CTR-ZTH-0018](decisions/CTR-ZTH-0018.md) | Range bits n_v = n_b = 64, sound | current | yes |
| [CTR-ZTH-0019](decisions/CTR-ZTH-0019.md) | Configurable client BSGS plus device balance cache | current | yes |
| [CTR-ZTH-0020](decisions/CTR-ZTH-0020.md) | Clients and gateway pin canonical verifier and registry | current | no |
| [CTR-ZTH-0021](decisions/CTR-ZTH-0021.md) | Zether envelopes use the base's ERC-1271 cap by codehash | current | no |
| [CTR-ZTH-0022](decisions/CTR-ZTH-0022.md) | Mandatory invariant, subgroup and D_out tests | current | no |
| [CTR-ZTH-0023](decisions/CTR-ZTH-0023.md) | Outer fee recipient equal to token reverts | current | no |
| [CTR-ZTH-0024](decisions/CTR-ZTH-0024.md) | Client balance-cache key includes the chain | current | no |
| [CTR-ZTH-0025](decisions/CTR-ZTH-0025.md) | Public schnorrSign export takes no nonce k | current | no |
| [CTR-ZTH-0026](decisions/CTR-ZTH-0026.md) | MAX_TOTAL_SHIELDED stays 2^54 | current | yes |
| [CTR-ZTH-0027](decisions/CTR-ZTH-0027.md) | Zether runs on the private chain first | open | yes |
| [CTR-ZTH-0028](decisions/CTR-ZTH-0028.md) | Tiered Zether fees leak the amount | open | yes |
| [CTR-ZTH-0029](decisions/CTR-ZTH-0029.md) | Independent open-source disclosure verifier CLI | current | yes |
| [CTR-ZTH-0030](decisions/CTR-ZTH-0030.md) | Derive s from seed via PRF | current | yes |
| [CTR-ZTH-0031](decisions/CTR-ZTH-0031.md) | Fallback: accept stale accSeq for credits only | open | yes |
| [CTR-ZTH-0032](decisions/CTR-ZTH-0032.md) | Production curve for classical Zether tokens | open | yes |
| [CTR-ZTH-0033](decisions/CTR-ZTH-0033.md) | the SCaaS testnet is not a classical-Zether dev chain | superseded | yes |
| [CTR-ZTH-0034](decisions/CTR-ZTH-0034.md) | Zether runs through the generic self-call | current | yes |
| [CTR-ZTH-0035](decisions/CTR-ZTH-0035.md) | fund draws from the caller's public balance | current | yes |
| [CTR-ZTH-0036](decisions/CTR-ZTH-0036.md) | chainUid in every chain-bound Zether digest | current | no |
| [CTR-ZTH-0037](decisions/CTR-ZTH-0037.md) | One transfer to M recipients, one proof; transferConfidential is the multi-recipient transfer | current | yes |
| [CTR-ZTH-0038](decisions/CTR-ZTH-0038.md) | Three transfer entries; the plain name is the mode's default | current | yes |
| [CTR-ZTH-0039](decisions/CTR-ZTH-0039.md) | No on-chain attestation of a disclosed amount | current | yes |
| [CTR-ZTH-0040](decisions/CTR-ZTH-0040.md) | SENDER_CP opening; leg index in every disclosure challenge | current | yes |
| [CTR-ZTH-0041](decisions/CTR-ZTH-0041.md) | Auditor key should be a k-of-n threshold key | current | yes |
| [CTR-ZTH-0042](decisions/CTR-ZTH-0042.md) | The sender may leave the auditor out of one transfer | current | yes |
| [CTR-ZTH-0043](decisions/CTR-ZTH-0043.md) | Disclosure in a stateless ZetherDisclosure | current | yes |
| [CTR-ZTH-0044](decisions/CTR-ZTH-0044.md) | Zether is a layer over the public balance; no underlying of its own | current | yes |
| [CTR-ZTH-0045](decisions/CTR-ZTH-0045.md) | Zether entry points are `zether*` (`pqz*` for PQZ); no register function | current | yes |
| [CTR-ZTH-0046](decisions/CTR-ZTH-0046.md) | Prover views in a stateless ZetherStatements | current | yes |
| [CTR-ZTH-0047](decisions/CTR-ZTH-0047.md) | Regulated flags are refused on confidential kinds | current | yes |
| [CTR-ZTH-0048](decisions/CTR-ZTH-0048.md) | disclosureMode BUNDLE or COMPACT, chosen at initialize | current | yes |
| [CTR-ZTH-0049](decisions/CTR-ZTH-0049.md) | auditorMode NONE, FULL or OPTIONAL, chosen at initialize | current | yes |
| [CTR-ZTH-0050](decisions/CTR-ZTH-0050.md) | Commit-reveal stores a sender memo; the sender recovers from storage alone | current | yes |
| [CTR-ZTH-0051](decisions/CTR-ZTH-0051.md) | The Zether public side from and to the UA ledger | current | yes |
| [CTR-ZTH-0052](decisions/CTR-ZTH-0052.md) | Classical Zether open on every chain with the curve's precompiles | current | yes |
| [CTR-ZTH-0053](decisions/CTR-ZTH-0053.md) | One merged MSM per proof; `ρ` hashes the whole proof; `proofSystemId` stays | current | no |
| [CTR-ZTH-0080](decisions/CTR-ZTH-0080.md) | Range bits 32 and DECRYPT_BOUND 2^40 | superseded | yes |
| [CTR-ZTH-0081](decisions/CTR-ZTH-0081.md) | Zether registry with eight auth schemes and PoP | superseded | yes |
| [CTR-ZTH-0082](decisions/CTR-ZTH-0082.md) | PQ_COMMITMENT verified like SELF_SCHNORR | superseded | no |
| [CTR-ZTH-0083](decisions/CTR-ZTH-0083.md) | Built registry PoP does not bind authority | superseded | no |
| [CTR-ZTH-0084](decisions/CTR-ZTH-0084.md) | Permissionless rollOver proposed as D17 | superseded | yes |
| [CTR-ZTH-0085](decisions/CTR-ZTH-0085.md) | SDK must store every s | superseded | yes |
| [CTR-ZTH-0086](decisions/CTR-ZTH-0086.md) | Implicit rollOver open to everyone | superseded | yes |
| [CTR-ZTH-0087](decisions/CTR-ZTH-0087.md) | Curve D1 = BLS12-381 after preflight | superseded | yes |
| [CTR-ZTH-0088](decisions/CTR-ZTH-0088.md) | D1 and D2 settled on BLS12-381 | superseded | yes |
| [CTR-ZTH-0089](decisions/CTR-ZTH-0089.md) | Curve D1 = bls12_381 | superseded | yes |
| [CTR-ZTH-0090](decisions/CTR-ZTH-0090.md) | Keep implicit rollOver plus public entry points | superseded | yes |
| [CTR-ZTH-0091](decisions/CTR-ZTH-0091.md) | Curve D1 = bn254 for the private phase | superseded | yes |
| [CTR-ZTH-0092](decisions/CTR-ZTH-0092.md) | Keep bn254 verifiers and chain 9000 as is | superseded | yes |
| [CTR-ZTH-0093](decisions/CTR-ZTH-0093.md) | When to reopen the curve decision | superseded | yes |
| [CTR-ZTH-0094](decisions/CTR-ZTH-0094.md) | Zether token bodies run in `ZetherLib` / `ZetherWrappedLib` | current | yes |
| [CTR-ZTH-0095](decisions/CTR-ZTH-0095.md) | A holder of bit 32 replaces the auditor key with the new auditor's proof of possession, after the delay; every audited entry keeps the key of its epoch | current | yes |
| [CTR-ZTH-0054](decisions/CTR-ZTH-0054.md) | The taxed confidential payment on Zether: `Z_TX_TAX` from the confidential balance, the shared rule block proven by shifted and added range proofs | current | yes |
| [CTR-ZTH-0055](decisions/CTR-ZTH-0055.md) | The taxed confidential payment from the Zether pool: `Z_POOL_OUT_TAX`, the hidden withdraw's circuit unchanged, the split proven beside it | current | yes |

## 24. Contracts — Universal Account

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-UA-0001](decisions/CTR-UA-0001.md) | Refuse BLS keys and signatures at infinity | current | no |
| [CTR-UA-0002](decisions/CTR-UA-0002.md) | UA is a key-derived identifier, not a contract | current | yes |
| [CTR-UA-0003](decisions/CTR-UA-0003.md) | 32-byte kind-tagged ids in canonical form | current | yes |
| [CTR-UA-0004](decisions/CTR-UA-0004.md) | keccak256 for ids in every family | current | no |
| [CTR-UA-0005](decisions/CTR-UA-0005.md) | Fixed kind table per registry generation | current | no |
| [CTR-UA-0006](decisions/CTR-UA-0006.md) | Native kinds unregistered; derived kinds register first | current | yes |
| [CTR-UA-0007](decisions/CTR-UA-0007.md) | PoP binds the UA, its attributes and the proof hash (portable, no chain) | current | yes |
| [CTR-UA-0008](decisions/CTR-UA-0008.md) | Rogue-key defence chosen per aggregate kind | current | yes |
| [CTR-UA-0009](decisions/CTR-UA-0009.md) | Structures commit to members; verification goes two levels | current | no |
| [CTR-UA-0010](decisions/CTR-UA-0010.md) | One key one purpose: registry, tags, EOAs | current | yes |
| [CTR-UA-0011](decisions/CTR-UA-0011.md) | keyHash per curve group, not per kind | current | no |
| [CTR-UA-0012](decisions/CTR-UA-0012.md) | Tagged message for every derived-UA signature | current | no |
| [CTR-UA-0013](decisions/CTR-UA-0013.md) | No key rotation inside a UA | current | yes |
| [CTR-UA-0014](decisions/CTR-UA-0014.md) | Each function accepts only the kinds it needs | current | yes |
| [CTR-UA-0015](decisions/CTR-UA-0015.md) | Registry is monotonic and admin-free | current | no |
| [CTR-UA-0016](decisions/CTR-UA-0016.md) | The Zether key is the UA; the PQZ key is an attribute of a PQ signer | current | yes |
| [CTR-UA-0017](decisions/CTR-UA-0017.md) | Verify through registry; large keys stored once | current | no |
| [CTR-UA-0018](decisions/CTR-UA-0018.md) | Derived-UA balances in a separate bytes32 ledger in the base | current | yes |
| [CTR-UA-0019](decisions/CTR-UA-0019.md) | UAMetaTransaction has its own typehash in the token domain | current | yes |
| [CTR-UA-0020](decisions/CTR-UA-0020.md) | Optional VC layer; on-chain anchor deferred | current | yes |
| [CTR-UA-0021](decisions/CTR-UA-0021.md) | Holder binding by account-signed presentation | current | yes |
| [CTR-UA-0022](decisions/CTR-UA-0022.md) | Breaking dev-only migration from Zether registry | current | no |
| [CTR-UA-0023](decisions/CTR-UA-0023.md) | PQ and ed25519 kinds on every EVM chain | current | yes |
| [CTR-UA-0024](decisions/CTR-UA-0024.md) | EIP-7702 EOAs are native; classify by code | current | no |
| [CTR-UA-0025](decisions/CTR-UA-0025.md) | No on-chain registration gate in v1 | current | yes |
| [CTR-UA-0026](decisions/CTR-UA-0026.md) | The UA path splits into UAMetaTransaction and UAMetaTransfer | current | yes |
| [CTR-UA-0027](decisions/CTR-UA-0027.md) | Parity: every native-id operation is open to a registered SIGNING UA | current | yes |
| [CTR-UA-0028](decisions/CTR-UA-0028.md) | A native caller credits a derived UA in one call | current | yes |
| [CTR-UA-0042](decisions/CTR-UA-0042.md) | PQZ key records per (ua, version): version 0 as before, versions v ≥ 1 strictly sequential and signed by the UA, current the highest eligible | current | yes |
| [CTR-UA-0043](decisions/CTR-UA-0043.md) | Scoped PQZ key records per (ua, scope, version) for the offchain-shared and offchain-token key classes, each proven, with an opening KEM key on an opening scope | current | yes |
| [CTR-UA-0044](decisions/CTR-UA-0044.md) | An `msig`'s members change by `updateMsig`, one registry at a time; the id stays the first structure's | current | yes |
| [CTR-UA-0045](decisions/CTR-UA-0045.md) | Apps sign records by two paths, both supported: the open portable app namespace and the chain-bound `requireAuthorized` | current | yes |
| [CTR-UA-0046](decisions/CTR-UA-0046.md) | `requirePortableApp`: `requirePortable`'s checks under a purpose the registry derives from an app id | current | no |
| [CTR-UA-0047](decisions/CTR-UA-0047.md) | `bls12381-multi` (0x0121): key data, id, the stored `ua ‖ s`, no keyHash | current | yes |
| [CTR-UA-0048](decisions/CTR-UA-0048.md) | `bls12381-multi`: members sign `memberDigest(ua, ua_msg)`; two DSTs of the kind's own | current | yes |
| [CTR-UA-0049](decisions/CTR-UA-0049.md) | `bls12381-multi`: every member's PoP over distinct per-member messages, checked on chain at registration | current | yes |
| [CTR-UA-0050](decisions/CTR-UA-0050.md) | `bls12381-multi`: surplus on the verify path, the minimal form on every stored path through `verifyMinimal` | current | yes |
| [CTR-UA-0051](decisions/CTR-UA-0051.md) | `bls12381-multi`: typed `registerBlsMulti`, no KEM or PQZ key, in SIGNING and MEMBER, no update path | current | yes |
| [CTR-UA-0052](decisions/CTR-UA-0052.md) | `bls12381-multi`: gas in two columns, the member cap 64, quoted by `per_item` | current | yes |
| [CTR-UA-0053](decisions/CTR-UA-0053.md) | `bls12381-multi`: byte formats change everywhere at once | current | no |
| [CTR-UA-0054](decisions/CTR-UA-0054.md) | `bls12381-multi`: every family must support the kind; disabled only with the owner's confirmation | current | yes |
| [CTR-UA-0055](decisions/CTR-UA-0055.md) | `bls12381-multi`: member keys are `0x0106`-format, derived on the `0x0121` path | current | no |
| [CTR-UA-0056](decisions/CTR-UA-0056.md) | `bls12381-multi`: the aggregator checks each partial, names a bad one, emits a minimal set by default | current | yes |
| [CTR-UA-0058](decisions/CTR-UA-0058.md) | A later generation may carry a predecessor's single-key kind verify-only, declared in the kind word | current | yes |
| [CTR-UA-0059](decisions/CTR-UA-0059.md) | Every signature-authenticated write is authenticated by the generation that holds the signer's record | current | yes |
| [CTR-UA-0060](decisions/CTR-UA-0060.md) | A consumer check walks once: own verifier where verify-only, else the holder directly; an `msig` fits `txGasCap` | current | yes |
| [CTR-UA-0061](decisions/CTR-UA-0061.md) | A verify-only verifier may use a later precompile only for the same scheme, message and key | current | no |
| [CTR-UA-0062](decisions/CTR-UA-0062.md) | Verify-only equivalence modulo gas, never laxer, every difference to the owner | current | yes |
| [CTR-UA-0063](decisions/CTR-UA-0063.md) | Verify-only adds no message form: no cross-generation replay | current | no |
| [CTR-UA-0064](decisions/CTR-UA-0064.md) | A later generation deploys over the book's latest, refused by name before broadcast; the probe re-run after upgrades | current | yes |
| [CTR-UA-0065](decisions/CTR-UA-0065.md) | The node, indexers, the SDK and clients address the registry line | current | yes |
| [CTR-UA-0066](decisions/CTR-UA-0066.md) | One principle on every family: a later deployment may verify an earlier one's records, writing nothing | current | no |
| [CTR-UA-0067](decisions/CTR-UA-0067.md) | A factory accepts one registry line: the router's registry or a registry whose predecessor chain reaches it | current | yes |
| [CTR-UA-0068](decisions/CTR-UA-0068.md) | No answer from a verify-only verifier falls back to the holder's verdict; an answer 0 refuses | current | yes |
| [CTR-UA-0069](decisions/CTR-UA-0069.md) | A PQ verifier's deploy probes Final and chain-own addresses; a Draft address only under the owner-confirmed flag | current | yes |
| [CTR-UA-0070](decisions/CTR-UA-0070.md) | The registry line: up to 16 generations, one walk `holderOf`, every lookup read where the record is held | current | yes |
| [CTR-UA-0071](decisions/CTR-UA-0071.md) | A record's PQZ attachment lives at its PQZ home: the oldest generation from its holder to the reader with `0x0142` | current | yes |
| [CTR-UA-0072](decisions/CTR-UA-0072.md) | Every generation carries the walked views; the walked interface is frozen; predecessors are trusted fully | current | yes |
| [CTR-UA-0076](decisions/CTR-UA-0076.md) | `fndsa512-multi`: a Falcon-only group kind on one aggregate proof; the core and the precompile are built first | current | yes |
| [CTR-UA-0077](decisions/CTR-UA-0077.md) | `fndsa512-multi`: a member's key is its own registry blob; the group's member list is pages of blob addresses in member-index order | current | yes |
| [CTR-UA-0078](decisions/CTR-UA-0078.md) | The registry carries PQZ rotation lists | current | yes |
| [CTR-UA-0079](decisions/CTR-UA-0079.md) | The registry admits a KEM key by the public key check: FIPS 203 §7.2 and the X25519 rule | current | yes |

## 25. Contracts — Post-quantum Zether

| Id | Title | Status | Owner |
|---|---|---|---|
| [CTR-UA-0073](decisions/CTR-UA-0073.md) | A contract serves the UAs of its env's registry generation and older ones, never later ones | current | yes |
| [CTR-UA-0074](decisions/CTR-UA-0074.md) | Every version of an `msig`'s structure stays readable; an `msig`'s signature names the version it was accepted under | current | yes |
| [CTR-UA-0075](decisions/CTR-UA-0075.md) | Payment KEM records, published payment requests and the entries at registration | current | yes |
| [CTR-UA-0029](decisions/CTR-UA-0029.md) | The registry keeps an on-chain list of the UAs of each kind | current | yes |
| [CTR-UA-0030](decisions/CTR-UA-0030.md) | A UA is one signature-verifying entity; a PQZ key is an attribute of a PQ-signing UA | current | yes |
| [CTR-UA-0031](decisions/CTR-UA-0031.md) | A registration is portable: same bytes on every chain, every field in state, `checked` | current | yes |
| [CTR-UA-0032](decisions/CTR-UA-0032.md) | KEM (chat) key records: signed, versioned, write-once in any order, never revoked | current | yes |
| [CTR-UA-0033](decisions/CTR-UA-0033.md) | The registration event carries `popHash`; `msig` members sign without key data; WebAuthn blobs canonical only | current | yes |
| [CTR-UA-0034](decisions/CTR-UA-0034.md) | Relayer-checked mode: a listed relayer checks what the chain cannot, the record says so, nothing it marks authorises | current | yes |
| [CTR-UA-0035](decisions/CTR-UA-0035.md) | kindName: the registry answers a kind id's name | current | yes |
| [CTR-UA-0036](decisions/CTR-UA-0036.md) | The registry's ABI is explicit: named typed parameters, no packed blob of several fields | current | yes |
| [CTR-UA-0037](decisions/CTR-UA-0037.md) | Listing in an `msig` is no consent: a member accepts, and only accepted members count at verify | current | yes |
| [CTR-UA-0038](decisions/CTR-UA-0038.md) | An `msig` may hold `msig` members; verification goes two levels only | current | yes |
| [CTR-UA-0039](decisions/CTR-UA-0039.md) | `mldsa87` (0x0134): ML-DSA-87 as a UA kind, enabled only through a precompile | current | yes |
| [CTR-UA-0040](decisions/CTR-UA-0040.md) | `fndsa1024` (0x0135): Falcon-1024 (round-3 specification v1.2) as a UA kind, pure Solidity on every EVM chain | current | yes |
| [CTR-UA-0041](decisions/CTR-UA-0041.md) | A UA verifier contract is named for its scheme, without a UA prefix | current | yes |
| [CTR-CHAT-0001](decisions/CTR-CHAT-0001.md) | PqChat (UA-7): Matrix carries messages, the chain holds keys and the control plane; ordered epochs, admins, signed messages, KEM rotation, `msig` expansion, devices, metadata hygiene, calls | current | yes |
| [CTR-CHAT-0002](decisions/CTR-CHAT-0002.md) | `PqChat` is class 3, kind 0 on the factory's generic path; chain values from the clone's `ChainEnv`; `initialize` once by the factory; an owner UA without power | current | yes |
| [CTR-CHAT-0003](decisions/CTR-CHAT-0003.md) | `PqChat` records are typed EIP-712 structs in the portable domain `DS_C`, signed under `PURPOSE_PQCHAT` and checked by `requirePortable` | current | yes |
| [CTR-CHAT-0004](decisions/CTR-CHAT-0004.md) | `PqChat` ids hash the signer and a nonce; nonces are per-scope bitmaps checked after the signature; replacing records carry `seq == stored + 1` | current | yes |
| [CTR-CHAT-0005](decisions/CTR-CHAT-0005.md) | Every accepted `PqChat` record is kept in full in state, in SSTORE2 blobs within the chain's code-size limit; events only notify, three carry the signature's bytes | current | yes |
| [CTR-CHAT-0006](decisions/CTR-CHAT-0006.md) | A `PqChat` session: the creator a member and an admin, KEM-holding members strictly sorted (at least 2), registered admins strictly sorted, the home instance named; the 2-member session is the main case | current | yes |
| [CTR-CHAT-0007](decisions/CTR-CHAT-0007.md) | `PqChat` wraps arrive in chunks: unsigned `addWraps` by anyone against the signed `wrapHashes`; an epoch is complete when its last wrap lands | current | yes |
| [CTR-CHAT-0008](decisions/CTR-CHAT-0008.md) | `PqChat` epochs: `parent + 1` from a complete parent in the same instance; at home the first child to complete takes the parent's slot; replicas store every complete child | current | yes |
| [CTR-CHAT-0009](decisions/CTR-CHAT-0009.md) | A `PqChat` plain rekey keeps the parent's members and admins minus those who left, authored by any member who has not left; any other change needs an admin of the parent | current | yes |
| [CTR-CHAT-0010](decisions/CTR-CHAT-0010.md) | A `PqChat` leave is a signed flag on the epoch, its nonce in the epoch scope; the next epoch may drop the member as a plain rekey | current | yes |
| [CTR-CHAT-0011](decisions/CTR-CHAT-0011.md) | `postMessage`: a member of a complete epoch, the nonce scope `(epochId, sender, device)` over `counter`, one blob, the signature's hash in state and its bytes in the event | current | yes |
| [CTR-CHAT-0012](decisions/CTR-CHAT-0012.md) | The `PqChat` device id is a 16-byte UUID (`bytes16`), v7 or v4 at the client's choice, never parsed | current | yes |
| [CTR-CHAT-0013](decisions/CTR-CHAT-0013.md) | `storeMessage`: an unsigned opaque payload per 8-byte hint, in state; `storedCount`, `storedAt`, `storedRange` at most 16 per page | current | yes |
| [CTR-CHAT-0014](decisions/CTR-CHAT-0014.md) | `PqChat` recovery from state alone: `sessionsOf`, `epochsOf`, `latestEpoch` and paged views; no event and no client list; spam is the client's call | current | yes |
| [CTR-CHAT-0015](decisions/CTR-CHAT-0015.md) | `PqChat` topics: any registered UA creates one; only its owner updates it and grants writers; nothing hidden, no moderation | current | yes |
| [CTR-CHAT-0016](decisions/CTR-CHAT-0016.md) | `PqChat` entries: posts and replies one record; bodies in full in state; edits as versions by the author; a reference to another instance stored as given, never checked | current | yes |
| [CTR-CHAT-0017](decisions/CTR-CHAT-0017.md) | `PqChat` votes: one per UA per entry, changeable; `up` and `down` counts in state | current | yes |
| [CTR-CHAT-0018](decisions/CTR-CHAT-0018.md) | `PqChat` topic lists live in state, append-only, paged as `(ids, total)` | current | yes |
| [CTR-CHAT-0019](decisions/CTR-CHAT-0019.md) | Every `PqChat` write is relayable by anyone, with a fee of 0 too; no record carries a fee, a deadline or a submitter | current | yes |
| [CTR-CHAT-0020](decisions/CTR-CHAT-0020.md) | A `PqChat` admin removes members of an epoch with a signed `remove`; the epoch's child then completes only without them | current | yes |
| [CTR-CHAT-0021](decisions/CTR-CHAT-0021.md) | `PqChatSession` and `PqTopic` name their home instance by `homeChain` and `homeChatContract` | current | yes |
| [CTR-CHAT-0022](decisions/CTR-CHAT-0022.md) | `PqChatStore`: the standalone store, state only, within 24,576 B | current | no |
| [CTR-CHAT-0023](decisions/CTR-CHAT-0023.md) | Every PqChat instance has a signature-storage setting fixed at creation, `none` or `sstore2`, the default `sstore2` | current | yes |
| [CTR-CHAT-0026](decisions/CTR-CHAT-0026.md) | PqChat's TreeKEM mode (`groupMode = 1`) is built now, in minimal scope, in a body module | current | yes |
| [CTR-CHAT-0027](decisions/CTR-CHAT-0027.md) | The tree mode's checks and bounds (controller calls) | current | no |
| [CTR-CHAT-0028](decisions/CTR-CHAT-0028.md) | The tree is app-agnostic: its labels and app scope are parameters, PqChat is one instance | current | yes |
| [CTR-CHAT-0029](decisions/CTR-CHAT-0029.md) | `PqChat` topics: every entry and every edit keeps its block time in the slot it already has | current | yes |
| [CTR-CHAT-0030](decisions/CTR-CHAT-0030.md) | `PqChat` topics: `entryRows(ids, viewer)` returns a feed's rows in one call, without the bodies | current | yes |
| [CTR-CHAT-0031](decisions/CTR-CHAT-0031.md) | `PqChat` topics: the views return each version's nonce | current | yes |
| [CTR-CHAT-0032](decisions/CTR-CHAT-0032.md) | `PqChat` has no `fallback`: the 13 tree views are declared in its ABI; the signed-record step is the linked library `PqChatLib` | current | yes |
| [CTR-PQV-0001](decisions/CTR-PQV-0001.md) | PqVault: PqChat's group rules with at least one member plus a topics-style item model | current | yes |
| [CTR-PQV-0002](decisions/CTR-PQV-0002.md) | `PqVault` is a generic factory class of its own, not class 3; namespace `scaas.pqvault`; an owner UA without power | current | yes |
| [CTR-PQV-0003](decisions/CTR-PQV-0003.md) | `PqVault` records are typed EIP-712 structs in the portable domain `DS_V`, signed under `PURPOSE_PQVAULT`; the passphrase flag in the epoch records | current | yes |
| [CTR-PQV-0004](decisions/CTR-PQV-0004.md) | `PqVault` ids hash the signer and a nonce; nonces are per-scope bitmaps: vault, epoch, item | current | no |
| [CTR-PQV-0005](decisions/CTR-PQV-0005.md) | Every accepted `PqVault` record is kept in full in state in SSTORE2 blobs, group records with their full `UASig`; events only notify | current | no |
| [CTR-PQV-0006](decisions/CTR-PQV-0006.md) | A `PqVault` vault: at least one member; a personal vault is a one-member vault wrapped to its own KEM key; no seed-derived key; PqChat's epoch rules | current | yes |
| [CTR-PQV-0007](decisions/CTR-PQV-0007.md) | Every member of a `PqVault` vault's current epoch writes items | current | yes |
| [CTR-PQV-0008](decisions/CTR-PQV-0008.md) | `PqVault` items keep every version; an edit by any member is `count + 1`; the refusal is the conflict signal | current | yes |
| [CTR-PQV-0009](decisions/CTR-PQV-0009.md) | `PqVault` `createItems`: one signature over a list of items, sized by the client to its chain | current | yes |
| [CTR-PQV-0010](decisions/CTR-PQV-0010.md) | `PqVault` recovery from state alone through paged, bounded views | current | yes |
| [CTR-PQV-0011](decisions/CTR-PQV-0011.md) | Every `PqVault` write is relayable by anyone, with a fee of 0 too | current | yes |
| [CTR-PQV-0012](decisions/CTR-PQV-0012.md) | The group code shared by PqChat and PqVault moves into one base, PqChat proven unchanged, else a copy | current | yes |
| [CTR-PQV-0013](decisions/CTR-PQV-0013.md) | `PqVault` is class 4, kind 0; its write names differ from PqChat's; every rekey is an admin's | current | no |
| [CTR-PQV-0014](decisions/CTR-PQV-0014.md) | `PqVault` item writes: no removed member, ciphertexts of 32 to 16,416 B, items read at home | current | no |
| [CTR-PQV-0015](decisions/CTR-PQV-0015.md) | What proves PqChat's behaviour unchanged by the shared base | current | no |
| [CTR-PQV-0016](decisions/CTR-PQV-0016.md) | PqVault supports both paths: a vault is portable or chain-bound from its creation | current | yes |
| [CTR-PQV-0017](decisions/CTR-PQV-0017.md) | The PqVault mode: a signed field fixed at creation, two domains, one check, a chain-bound vault at home only | current | no |
| [CTR-PQV-0018](decisions/CTR-PQV-0018.md) | PqVaultCreate carries uint8 groupMode, fixed at creation, 0 only, as PqChat's CTR-CHAT-0025 | current | no |
| [CTR-PQZ-0001](decisions/CTR-PQZ-0001.md) | Separate PQZ class gated by the precompile self-test | current | yes |
| [CTR-PQZ-0002](decisions/CTR-PQZ-0002.md) | Additive-only MLWE with BFV-style encoding | current | no |
| [CTR-PQZ-0003](decisions/CTR-PQZ-0003.md) | Lattice parameters at or above Kyber-512 | current | no |
| [CTR-PQZ-0004](decisions/CTR-PQZ-0004.md) | Shared encryption randomness with split fallback | current | no |
| [CTR-PQZ-0005](decisions/CTR-PQZ-0005.md) | Every debit re-encrypts the remaining balance | current | no |
| [CTR-PQZ-0006](decisions/CTR-PQZ-0006.md) | Credit cap and public plainPending amounts | current | no |
| [CTR-PQZ-0007](decisions/CTR-PQZ-0007.md) | Ciphertexts in calldata, hashes in storage | current | no |
| [CTR-PQZ-0008](decisions/CTR-PQZ-0008.md) | Public rollover with race-free debits | current | no |
| [CTR-PQZ-0009](decisions/CTR-PQZ-0009.md) | LNP22 proofs through rewritten LaZer fork | current | no |
| [CTR-PQZ-0010](decisions/CTR-PQZ-0010.md) | Native never-crash precompile on the SCaaS testnet | current | yes |
| [CTR-PQZ-0011](decisions/CTR-PQZ-0011.md) | Deterministic precompile pricing and chain limits | current | no |
| [CTR-PQZ-0012](decisions/CTR-PQZ-0012.md) | Only a PQ signing UA carries a PQZ key, and it authorizes every spend | current | no |
| [CTR-PQZ-0013](decisions/CTR-PQZ-0013.md) | 0x0142 pqz-mlwe is the PQZ key scheme id, not a UA kind | current | no |
| [CTR-PQZ-0014](decisions/CTR-PQZ-0014.md) | Disclosure only by zero-knowledge proof | current | no |
| [CTR-PQZ-0015](decisions/CTR-PQZ-0015.md) | PqzToken is ERC-20 plus IERC20MetaTx | current | yes |
| [CTR-PQZ-0016](decisions/CTR-PQZ-0016.md) | Direct decryption without BSGS | current | no |
| [CTR-PQZ-0017](decisions/CTR-PQZ-0017.md) | PQZ shielded supply and amount limits | current | no |
| [CTR-PQZ-0018](decisions/CTR-PQZ-0018.md) | Native and WASM prover platforms early | current | yes |
| [CTR-PQZ-0019](decisions/CTR-PQZ-0019.md) | Message-bound derived encryption randomness | current | yes |
| [CTR-PQZ-0020](decisions/CTR-PQZ-0020.md) | Classical to PQZ migration by burn then fund | current | no |
| [CTR-PQZ-0021](decisions/CTR-PQZ-0021.md) | PqzToken relays through the generic self-call, as classical Zether | current | yes |
| [CTR-PQZ-0022](decisions/CTR-PQZ-0022.md) | PQZ entry-point names mirror classical Zether; kinds reserved | current | yes |
| [CTR-PQZ-0023](decisions/CTR-PQZ-0023.md) | PQZ storage modes and sender memo as classical | current | yes |
| [CTR-PQZ-0024](decisions/CTR-PQZ-0024.md) | PQZ auditor modes as classical | current | yes |
| [CTR-PQZ-0025](decisions/CTR-PQZ-0025.md) | Two PQZ transfer paths: op 7 multi-recipient and op 1 single, no switch | current | yes |
| [CTR-PQZ-0026](decisions/CTR-PQZ-0026.md) | R_TXM: the multi-recipient relation and its contract rules | current | yes |
| [CTR-PQZ-0027](decisions/CTR-PQZ-0027.md) | PQZ verifier mode: PRECOMPILE or OFFCHAIN, chosen per token at creation, immutable | current | yes |
| [CTR-PQZ-0028](decisions/CTR-PQZ-0028.md) | The verifier UA: kinds, frozen shape, fixed or transferable with notice, immediate revocation | current | yes |
| [CTR-PQZ-0029](decisions/CTR-PQZ-0029.md) | The inline verdict: PqzVerdict last on every proof-carrying entry | current | yes |
| [CTR-PQZ-0030](decisions/CTR-PQZ-0030.md) | OFFCHAIN tokens accept unproven PQZ keys of the set length; the verifier checks them off chain | current | yes |
| [CTR-PQZ-0031](decisions/CTR-PQZ-0031.md) | PQZ state per (ua, version): credits to current, a stale version only migrates | current | yes |
| [CTR-PQZ-0032](decisions/CTR-PQZ-0032.md) | No version word in a PQZ statement or transcript | current | yes |
| [CTR-PQZ-0033](decisions/CTR-PQZ-0033.md) | Debit record: every pending slot kept, one record per debit | current | yes |
| [CTR-PQZ-0034](decisions/CTR-PQZ-0034.md) | ownTag and the key-version tail on every own debit, bound by memoHash | current | yes |
| [CTR-PQZ-0035](decisions/CTR-PQZ-0035.md) | proofStore: NONE or LOG | current | yes |
| [CTR-PQZ-0036](decisions/CTR-PQZ-0036.md) | The verifier fee: an OFFCHAIN token pays its verifier UA from the fee word, capped, raised only with notice | current | yes |
| [CTR-PQZ-0037](decisions/CTR-PQZ-0037.md) | Three PQZ key classes (registry, offchain-shared, offchain-token), fixed at creation; the opening machinery keyed on pqzOpening | current | yes |
| [CTR-PQZ-0038](decisions/CTR-PQZ-0038.md) | Split randomness and PQZL_SPLIT_ID on opening tokens; PQZL_ID and PQZH_ID move in the same build, by chain reset only | current | yes |
| [CTR-PQZ-0039](decisions/CTR-PQZ-0039.md) | Op 7 is unsupported on an opening token at first | current | yes |
| [CTR-PQZ-0040](decisions/CTR-PQZ-0040.md) | The sealed opening: the leg seed sealed to each reader's opening KEM key, deterministic from seed_leg, bound by memoHash | current | yes |
| [CTR-PQZ-0041](decisions/CTR-PQZ-0041.md) | On an opening token only the holder rolls over, by a signed rollover that binds contents and marks bad credits | current | yes |
| [CTR-PQZ-0042](decisions/CTR-PQZ-0042.md) | The PQZ set identity is SET_DIGEST, the keccak256 of the generated constant block of PqzSet.sol | current | yes |
| [CTR-PQZ-0043](decisions/CTR-PQZ-0043.md) | A holder of bit 32 replaces the auditor UA with the new auditor's signed consent, after the delay; every audited entry keeps the auditor of its epoch | current | yes |
| [CTR-PQZ-0044](decisions/CTR-PQZ-0044.md) | PQZH (Ligero): the proven soundness regime, what its 128 bits count, and zero knowledge | current | yes |
| [CTR-PQZ-0080](decisions/CTR-PQZ-0080.md) | PqzMetaTx: own mixin with op arguments sliced from calldata | superseded | yes |
| [CTR-PQZ-0081](decisions/CTR-PQZ-0081.md) | The PQZ verifier runs as a service with two transports: direct, and an external store as a mailbox | current | yes |
| [CTR-PQZ-0045](decisions/CTR-PQZ-0045.md) | `fndsa512-multi`: the statement of the aggregate proof | current | no |
| [CTR-PQZ-0046](decisions/CTR-PQZ-0046.md) | `fndsa512-multi`: the round-3 adaptation of Aerie and the security statement | current | no |
| [CTR-PQZ-0047](decisions/CTR-PQZ-0047.md) | `fndsa512-multi`: the proof format and its size bound | current | no |
| [CTR-PQZ-0048](decisions/CTR-PQZ-0048.md) | `fndsa512-multi`: the parameters are Aerie's, and what the source says is missing | current | no |
| [CTR-PQZ-0049](decisions/CTR-PQZ-0049.md) | `fndsa512-multi`: Aerie and Akita are vendored at a pin, changed only by patch files, and their lock is held | current | no |
| [CTR-PQZ-0050](decisions/CTR-PQZ-0050.md) | `fndsa512-multi`: one crate, `verify` always and `prove` behind a feature, native and wasm32 | current | no |
| [CTR-PQZ-0051](decisions/CTR-PQZ-0051.md) | `fndsa512-multi`: the `pqz-ffi` export is deterministic, bounded and set-independent | current | no |
| [CTR-PQZ-0052](decisions/CTR-PQZ-0052.md) | The precompile `FNDSA_MULTI` at `0x…5caa0f02`: input layout, the one failed call, `OP_SELFTEST`, and it stays once active | current | no |
| [CTR-PQZ-0053](decisions/CTR-PQZ-0053.md) | `FNDSA_MULTI` gas: a row per padded size plus a charge per input word, from `op`, `count` and the length only; keep and no rise | current | no |
| [CTR-PQZ-0054](decisions/CTR-PQZ-0054.md) | `fndsa512-multi`: one vector file from one generator; negatives name their refusal; the calibration corpus is generated and valid only | current | no |
| [CTR-PQZ-0055](decisions/CTR-PQZ-0055.md) | `fndsa512-multi`: the gate step, the sets, fuzzing and the review | current | no |
| [CTR-PQZ-0056](decisions/CTR-PQZ-0056.md) | The taxed confidential payment: one shared rule block, and `R_TX_TAX` from the confidential balance | current | yes |
| [CTR-PQZ-0057](decisions/CTR-PQZ-0057.md) | The taxed confidential payment from the PQZ pool: `R_NOTE_OUT_TAX`, the taxed step B, under its own pool id | current | yes |
| [CTR-PQZ-0082](decisions/CTR-PQZ-0082.md) | pqzProofCarry: an OFFCHAIN token's transactions always carry the proof, or always name its hash and carry the proof by choice | current | yes |
| [CTR-PQZ-0083](decisions/CTR-PQZ-0083.md) | Every proof landing writes the proof's hash to state, on every PQZ token | current | yes |

## 26. Networks — common model

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-ALL-0001](decisions/NET-ALL-0001.md) | Pruning families keep executed lanes for H | current | no |
| [NET-ALL-0002](decisions/NET-ALL-0002.md) | Contract-level meta-tx default on every network | current | yes |
| [NET-ALL-0003](decisions/NET-ALL-0003.md) | Head-of-line table and anti-lock test | current | no |
| [NET-ALL-0004](decisions/NET-ALL-0004.md) | One WebAuthn grammar for every family | current | no |
| [NET-ALL-0005](decisions/NET-ALL-0005.md) | Key lifecycle stated per family | current | no |
| [NET-ALL-0006](decisions/NET-ALL-0006.md) | Indexer filters registered contracts; empty stalls | current | no |
| [NET-ALL-0007](decisions/NET-ALL-0007.md) | e2e fakes return real token ids | current | no |
| [NET-ALL-0008](decisions/NET-ALL-0008.md) | Payer signs every amount deciding delivery | current | no |
| [NET-ALL-0009](decisions/NET-ALL-0009.md) | Permanent submit refusals free the lane | current | no |
| [NET-ALL-0010](decisions/NET-ALL-0010.md) | Crash-safe lanes never equivocate | current | no |
| [NET-ALL-0011](decisions/NET-ALL-0011.md) | Multi-key accounts survive origin change | current | no |
| [NET-ALL-0012](decisions/NET-ALL-0012.md) | Coins sent to accounts stay spendable | current | no |
| [NET-ALL-0013](decisions/NET-ALL-0013.md) | No shared object serialises all markets | current | no |
| [NET-ALL-0014](decisions/NET-ALL-0014.md) | ERP verifies only keys it can prove | current | no |
| [NET-ALL-0015](decisions/NET-ALL-0015.md) | Lane state prunable, storage refunded | current | no |
| [NET-ALL-0016](decisions/NET-ALL-0016.md) | Never case-fold base58 addresses or ids | current | no |
| [NET-ALL-0017](decisions/NET-ALL-0017.md) | Asset suite on EVM and Hedera | current | no |
| [NET-ALL-0018](decisions/NET-ALL-0018.md) | Tender on EVM and Hedera first | current | yes |
| [NET-ALL-0019](decisions/NET-ALL-0019.md) | Wrappers v2 on EVM and Hedera only | current | no |
| [NET-ALL-0020](decisions/NET-ALL-0020.md) | Per-family UA registries share kind table | current | yes |
| [NET-ALL-0021](decisions/NET-ALL-0021.md) | Non-EVM passkey owners = UA id, URN only | current | yes |
| [NET-ALL-0022](decisions/NET-ALL-0022.md) | Chain identified by its chain_uid; chain_uid salts every SCaaS domain | current | no |
| [NET-ALL-0023](decisions/NET-ALL-0023.md) | Sui/Solana wallet signatures readable, passkey-first | current | no |
| [NET-ALL-0024](decisions/NET-ALL-0024.md) | Chain profile carries chain_uid and the DEX list | current | yes |
| [NET-ALL-0025](decisions/NET-ALL-0025.md) | A chain we run that forks becomes a new chain; no two chain profiles share a `chain_uid` | current | yes |
| [NET-ALL-0026](decisions/NET-ALL-0026.md) | Two signed kinds off EVM: MetaCall and MetaTransfer | current | yes |
| [NET-ALL-0027](decisions/NET-ALL-0027.md) | Verify generically, dispatch statically | current | yes |
| [NET-ALL-0028](decisions/NET-ALL-0028.md) | mtx names in every family, typed path at parity with EVM | current | yes |
| [NET-ALL-0029](decisions/NET-ALL-0029.md) | Key management and mandate operations are MetaCall entries | current | yes |
| [NET-ALL-0080](decisions/NET-ALL-0080.md) | R36-R49 reserved for the third design batch, never used | unused | no |
| [NET-ALL-0081](decisions/NET-ALL-0081.md) | MetaOp v1: one payload with an op byte for every non-EVM family | superseded | yes |
| [NET-ALL-0082](decisions/NET-ALL-0082.md) | Key management and mandates on structs of their own | superseded | yes |
| [NET-ALL-0083](decisions/NET-ALL-0083.md) | Non-EVM analogues of EIP-7702: recorded, not refused | current | yes |
| [NET-ALL-0084](decisions/NET-ALL-0084.md) | One UA checklist for every family's spec | current | yes |
| [NET-ALL-0085](decisions/NET-ALL-0085.md) | A service pull on every family: one rule, each family's native form | current | yes |

## 27. Networks — EVM

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-EVM-0001](decisions/NET-EVM-0001.md) | Celo fee currency (CIP-64) | open | yes |
| [NET-EVM-0002](decisions/NET-EVM-0002.md) | Private reference chain id is 7622 | current | yes |
| [NET-EVM-0003](decisions/NET-EVM-0003.md) | First target chain is the private PoA chain | current | yes |
| [NET-EVM-0004](decisions/NET-EVM-0004.md) | Single-signer PoA must be named honestly | current | yes |
| [NET-EVM-0005](decisions/NET-EVM-0005.md) | CREATE2 deployer with fixed salts; chain_uid from the RPC; deploy gate checks chainUid() | current | yes |
| [NET-EVM-0006](decisions/NET-EVM-0006.md) | Every profile compiles for Amsterdam (Glamsterdam required on every chain) | current | yes |
| [NET-EVM-0007](decisions/NET-EVM-0007.md) | EIP-7702 is off on the SCaaS testnet and mainnet | current | yes |
| [NET-EVM-0008](decisions/NET-EVM-0008.md) | The SCaaS testnet's node never signs for an RPC caller | current | yes |
| [NET-EVM-0009](decisions/NET-EVM-0009.md) | Blockscout on the SCaaS testnet, lean and capped | current | yes |
| [NET-EVM-0010](decisions/NET-EVM-0010.md) | The SCaaS testnet runs a sealer node and a public rpc node | current | yes |
| [NET-EVM-0011](decisions/NET-EVM-0011.md) | Every deploy transaction carries an explicit gas limit within the block | current | yes |
| [NET-EVM-0012](decisions/NET-EVM-0012.md) | Every contract a remote deploy leaves on a chain is source-verified on its explorer | current | yes |
| [NET-EVM-0013](decisions/NET-EVM-0013.md) | An EVM chain is named `<chain>-mainnet` / `<chain>-testnet`, and its deployment book by that name | current | yes |
| [NET-EVM-0014](decisions/NET-EVM-0014.md) | Only test networks get the RescueVault genesis alloc; no mainnet ever does | current | yes |
| [NET-EVM-0015](decisions/NET-EVM-0015.md) | The SCaaS chains keep their PQ precompiles in the `0x…5caa` range; a Draft EIP's address is never taken | current | yes |
| [NET-EVM-0016](decisions/NET-EVM-0016.md) | Avalanche C-Chain and Fuji: draft chain profiles; lanes and readers follow the chain after Helicon | current | no |
| [NET-EVM-0017](decisions/NET-EVM-0017.md) | Polkadot Hub first, Moonbeam second: draft chain profiles, probes and measurement before `enabled` | current | no |
| [NET-EVM-0018](decisions/NET-EVM-0018.md) | A contract deploys before a chain's Amsterdam fork only when its `amsterdam` build fits that chain | current | no |
| [NET-EVM-0019](decisions/NET-EVM-0019.md) | Every EVM chain profile passes one probe set before `enabled` | current | no |
| [NET-EVM-0020](decisions/NET-EVM-0020.md) | Three EVM tiers: Glamsterdam today, code size only, not yet eligible | current | yes |
| [NET-EVM-0080](decisions/NET-EVM-0080.md) | First chain Gnosis, then Celo | superseded | yes |
| [NET-EVM-0081](decisions/NET-EVM-0081.md) | Raise the private chain block gas limit | superseded | yes |
| [NET-EVM-0082](decisions/NET-EVM-0082.md) | Chain 9000 genesis keys silently ignored | superseded | yes |
| [NET-EVM-0021](decisions/NET-EVM-0021.md) | SCaaS chain ids: the testnet 22779, the mainnet 22777 | current | yes |
| [NET-EVM-0022](decisions/NET-EVM-0022.md) | Two long-lived local chains: `scaas-testnet-pre` (22780), `scaas-testnet-noprecompile` (22781) | current | yes |

## 28. Networks — Hedera

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-HED-0001](decisions/NET-HED-0001.md) | Hedera HCS anchoring | open | yes |
| [NET-HED-0002](decisions/NET-HED-0002.md) | Hedera Schedule Service | open | yes |
| [NET-HED-0003](decisions/NET-HED-0003.md) | ED25519 owners pay via mtxExecuteAsOwnerRaw | current | no |
| [NET-HED-0004](decisions/NET-HED-0004.md) | Hedera = Solidity on HSCS + HIP-632 | current | no |
| [NET-HED-0005](decisions/NET-HED-0005.md) | Hedera status code to outcome class table | current | no |
| [NET-HED-0006](decisions/NET-HED-0006.md) | v1 HTS wrapper fee check in initialize | current | no |
| [NET-HED-0007](decisions/NET-HED-0007.md) | Wallets warn on HTS issuer keys | current | no |
| [NET-HED-0008](decisions/NET-HED-0008.md) | Hedera runs lane_runner, one tx per lane | current | no |
| [NET-HED-0009](decisions/NET-HED-0009.md) | HederaMetaToken HIP-632 for 64-byte signatures | current | no |
| [NET-HED-0010](decisions/NET-HED-0010.md) | HashPack signMessage and KeyList are seams | current | no |
| [NET-HED-0011](decisions/NET-HED-0011.md) | Call HIP-632 system contract with CALL | current | no |
| [NET-HED-0012](decisions/NET-HED-0012.md) | HederaAdapter reports tx_fee and lane_balance | current | no |
| [NET-HED-0013](decisions/NET-HED-0013.md) | Mesh sig_kind hedera_ed25519 verified locally | current | no |
| [NET-HED-0014](decisions/NET-HED-0014.md) | Hedera v2 wrappers: fail-closed HTS checks | current | no |
| [NET-HED-0015](decisions/NET-HED-0015.md) | Hedera ED25519 needs a raw signer | current | no |
| [NET-HED-0080](decisions/NET-HED-0080.md) | Permissionless associateUnderlying | superseded | no |

## 29. Networks — Cosmos

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-COS-0001](decisions/NET-COS-0001.md) | IBC ICS-20/27 transfers | open | yes |
| [NET-COS-0002](decisions/NET-COS-0002.md) | Cosmos CW20 + ADR-036, no authz | current | no |
| [NET-COS-0003](decisions/NET-COS-0003.md) | Cosmos passkey bound to rpIdHash, origin and UV | current | yes |
| [NET-COS-0004](decisions/NET-COS-0004.md) | Cosmos DEX has no Sweep | current | no |
| [NET-COS-0005](decisions/NET-COS-0005.md) | Cosmos DEX fill-or-kill, batch all-or-nothing | current | no |
| [NET-COS-0006](decisions/NET-COS-0006.md) | Post-simulation grief metered; DEX rereads nonces | current | no |
| [NET-COS-0007](decisions/NET-COS-0007.md) | instantiate2 genesis salt; duplicate chain-id refused | current | no |
| [NET-COS-0008](decisions/NET-COS-0008.md) | contract and valid_until from signed payload | current | no |
| [NET-COS-0009](decisions/NET-COS-0009.md) | Cosmos passkey checks stored rpIdHash and origins | current | no |
| [NET-COS-0010](decisions/NET-COS-0010.md) | Resubmit tx dropped from mempool | current | no |
| [NET-COS-0011](decisions/NET-COS-0011.md) | extra must be empty outside trade | current | no |
| [NET-COS-0012](decisions/NET-COS-0012.md) | Cosmos target: MetaCall/MetaTransfer JSON, Mtx messages | current | yes |
| [NET-COS-0080](decisions/NET-COS-0080.md) | Cosmos passkey v1 derived address | superseded | no |
| [NET-COS-0081](decisions/NET-COS-0081.md) | Cosmos passkey v2 20-byte derived address | superseded | yes |

## 30. Networks — Soroban

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-SOR-0001](decisions/NET-SOR-0001.md) | Soroban native auth as meta-tx; fee-bump | current | no |
| [NET-SOR-0002](decisions/NET-SOR-0002.md) | Ledger expiry computed without RPC | current | no |
| [NET-SOR-0003](decisions/NET-SOR-0003.md) | Soroban guardian recovery is a seam | current | no |
| [NET-SOR-0004](decisions/NET-SOR-0004.md) | __check_auth checks auth contexts per key | current | yes |
| [NET-SOR-0005](decisions/NET-SOR-0005.md) | One signature settles once | current | no |
| [NET-SOR-0006](decisions/NET-SOR-0006.md) | No multi-pair batch per Soroban tx | current | no |
| [NET-SOR-0007](decisions/NET-SOR-0007.md) | DEX jobs carry two auth entries | current | no |
| [NET-SOR-0008](decisions/NET-SOR-0008.md) | Token address is a per-family string | current | no |
| [NET-SOR-0009](decisions/NET-SOR-0009.md) | pay_ref one-shot per (from, pay_ref) | current | no |
| [NET-SOR-0010](decisions/NET-SOR-0010.md) | Soroban orders bind relayer, no open form | current | no |
| [NET-SOR-0011](decisions/NET-SOR-0011.md) | TTL extension and RestoreFootprint retry | current | no |
| [NET-SOR-0012](decisions/NET-SOR-0012.md) | op_consumed reads host nonce key | current | no |
| [NET-SOR-0013](decisions/NET-SOR-0013.md) | Reject crossOrigin true and topOrigin | current | no |
| [NET-SOR-0014](decisions/NET-SOR-0014.md) | Soroban adapter reports tx_fee and lane_balance | current | no |
| [NET-SOR-0015](decisions/NET-SOR-0015.md) | Signed fields read from invocation | current | no |
| [NET-SOR-0016](decisions/NET-SOR-0016.md) | Soroban target: host authorizations of mtx_ functions | current | yes |
| [NET-SOR-0017](decisions/NET-SOR-0017.md) | Soroban UA registry: a stand-alone contract, portable register, immutable | current | yes |
| [NET-SOR-0018](decisions/NET-SOR-0018.md) | Soroban kinds and msig members: seven kinds, host-checked Soroban natives, canonical WebAuthn | current | yes |
| [NET-SOR-0019](decisions/NET-SOR-0019.md) | Soroban receivability: only a UA that can spend here | current | no |
| [NET-SOR-0020](decisions/NET-SOR-0020.md) | Soroban UA ledger in the token: ua_* entries, persistent lanes, the token as pool | current | yes |
| [NET-SOR-0021](decisions/NET-SOR-0021.md) | Soroban mandate, DEX and relay-fee router for UA holders; executor; mandate epoch | current | yes |
| [NET-SOR-0022](decisions/NET-SOR-0022.md) | Soroban storage, TTL, who pays, warm at deploy | current | no |
| [NET-SOR-0023](decisions/NET-SOR-0023.md) | Soroban node: ua_metatx jobs, lane authority never lent, executor refusal | current | yes |
| [NET-SOR-0024](decisions/NET-SOR-0024.md) | Soroban UA round: pins, test order, task order, measured limits | current | yes |
| [NET-SOR-0025](decisions/NET-SOR-0025.md) | Classical Zether on Soroban: its own track in this round | current | yes |
| [NET-SOR-0026](decisions/NET-SOR-0026.md) | No post-quantum Zether (PQZ) on Soroban | current | yes |
| [NET-SOR-0027](decisions/NET-SOR-0027.md) | Soroban UA-8 records: attributes, KEM and PQZ records in state, `checked`, the relayer-checked mode, byte limits | current | yes |
| [NET-SOR-0028](decisions/NET-SOR-0028.md) | Soroban `msig` member acceptance, the twin of EVM's | current | yes |
| [NET-SOR-0029](decisions/NET-SOR-0029.md) | A job free to the client: a per-job resource-fee cap and an allow-list of the mandate Wasm | current | yes |
| [NET-SOR-0080](decisions/NET-SOR-0080.md) | Non-positive pay refused with ZeroAmount | superseded | yes |

## 31. Networks — Sui

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-SUI-0001](decisions/NET-SUI-0001.md) | Sui shared Account<T> + personal message | current | no |
| [NET-SUI-0002](decisions/NET-SUI-0002.md) | Sui keys per subject in Keys object | current | no |
| [NET-SUI-0003](decisions/NET-SUI-0003.md) | Account and Registry are derived objects | current | no |
| [NET-SUI-0004](decisions/NET-SUI-0004.md) | open_passkey requires an assertion | current | no |
| [NET-SUI-0005](decisions/NET-SUI-0005.md) | Many keys, origins, guardian per account | current | no |
| [NET-SUI-0006](decisions/NET-SUI-0006.md) | Sui DEX atomic PTB batch, no relayer fee | current | no |
| [NET-SUI-0007](decisions/NET-SUI-0007.md) | Relayer builds PTB BCS locally | current | no |
| [NET-SUI-0008](decisions/NET-SUI-0008.md) | Indexer filters registered tokens | current | no |
| [NET-SUI-0009](decisions/NET-SUI-0009.md) | One shared Market per pair | current | no |
| [NET-SUI-0010](decisions/NET-SUI-0010.md) | No second tx on one gas coin version | current | no |
| [NET-SUI-0011](decisions/NET-SUI-0011.md) | forward never returns to removed key | current | no |
| [NET-SUI-0012](decisions/NET-SUI-0012.md) | Lane prune with on-chain horizon | current | no |
| [NET-SUI-0013](decisions/NET-SUI-0013.md) | Grief after dry-run via node rules | current | no |
| [NET-SUI-0014](decisions/NET-SUI-0014.md) | Mesh checks sui_op signature first | current | no |
| [NET-SUI-0015](decisions/NET-SUI-0015.md) | Sui package immutable at deploy | current | yes |
| [NET-SUI-0016](decisions/NET-SUI-0016.md) | Signed Sui payloads encoded byte-identical in every client language | current | no |
| [NET-SUI-0017](decisions/NET-SUI-0017.md) | One generator run feeds every vector | current | no |
| [NET-SUI-0018](decisions/NET-SUI-0018.md) | Sui target: MetaCall/MetaTransfer in BCS, mtx_ entries | current | yes |

## 32. Networks — Aptos

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-APT-0001](decisions/NET-APT-0001.md) | Object code deployment, one address | current | no |
| [NET-APT-0002](decisions/NET-APT-0002.md) | Aptos Rejected table; scaas abort Reverted | current | no |
| [NET-APT-0003](decisions/NET-APT-0003.md) | Account keys, origins, three admin paths | current | no |
| [NET-APT-0004](decisions/NET-APT-0004.md) | aptos:signMessage envelope parsed strictly | current | no |
| [NET-APT-0005](decisions/NET-APT-0005.md) | One derived Account per subject | current | no |
| [NET-APT-0006](decisions/NET-APT-0006.md) | Lane table prunable after delay | current | no |
| [NET-APT-0007](decisions/NET-APT-0007.md) | Domain = chain_id, Account, asset | current | no |
| [NET-APT-0008](decisions/NET-APT-0008.md) | Relayer lane ed25519 sequence account | current | no |
| [NET-APT-0009](decisions/NET-APT-0009.md) | Hand-written BCS, TS SDK vectors | current | no |
| [NET-APT-0010](decisions/NET-APT-0010.md) | Finality commit; REST scan by package | current | no |
| [NET-APT-0011](decisions/NET-APT-0011.md) | Aptos DEX Market per pair | current | no |
| [NET-APT-0012](decisions/NET-APT-0012.md) | Mandate opened by Account key | current | no |
| [NET-APT-0013](decisions/NET-APT-0013.md) | No disk tx journal on Aptos | current | no |
| [NET-APT-0014](decisions/NET-APT-0014.md) | Pure-Move P-256 passkey verifier | current | yes |
| [NET-APT-0015](decisions/NET-APT-0015.md) | Indexer API as hint, reread fullnode | current | yes |
| [NET-APT-0016](decisions/NET-APT-0016.md) | pay_check view for unopened Account | current | no |
| [NET-APT-0017](decisions/NET-APT-0017.md) | Passkey precomputed P-256 table | current | no |
| [NET-APT-0018](decisions/NET-APT-0018.md) | Mandate open, revoke, refund rules | current | no |
| [NET-APT-0019](decisions/NET-APT-0019.md) | Strict BCS orders; unordered pair market | current | no |
| [NET-APT-0020](decisions/NET-APT-0020.md) | Aptos package immutable at deploy | current | yes |
| [NET-APT-0021](decisions/NET-APT-0021.md) | OOG rebuilt once at gas cap | current | no |
| [NET-APT-0022](decisions/NET-APT-0022.md) | Lazy open requires application line | current | no |
| [NET-APT-0023](decisions/NET-APT-0023.md) | Dispatchable assets refused on unopened path | current | no |
| [NET-APT-0024](decisions/NET-APT-0024.md) | Every signing client honours lane horizon | current | no |
| [NET-APT-0025](decisions/NET-APT-0025.md) | chainId line stays optional | current | no |
| [NET-APT-0026](decisions/NET-APT-0026.md) | Mesh verifies Aptos signatures locally | current | no |
| [NET-APT-0027](decisions/NET-APT-0027.md) | Aptos target: MetaCall/MetaTransfer in BCS, mtx_ entries | current | yes |
| [NET-APT-0080](decisions/NET-APT-0080.md) | Upgrade policy compatible | superseded | no |
| [NET-APT-0081](decisions/NET-APT-0081.md) | Committed OOG requeued without limit | superseded | no |

## 33. Networks — Solana

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-SOL-0001](decisions/NET-SOL-0001.md) | Solana network = build-time genesis hash | current | no |
| [NET-SOL-0002](decisions/NET-SOL-0002.md) | Solana Rejected table; scaas errors Reverted | current | no |
| [NET-SOL-0003](decisions/NET-SOL-0003.md) | Program-level meta-tx; native fee payer lane-only | current | yes |
| [NET-SOL-0004](decisions/NET-SOL-0004.md) | Write-lock is the real lock | current | yes |
| [NET-SOL-0005](decisions/NET-SOL-0005.md) | One SmartKeyAccount PDA per subject | current | no |
| [NET-SOL-0006](decisions/NET-SOL-0006.md) | Keys, origins, guardian; open needs assertion | current | yes |
| [NET-SOL-0007](decisions/NET-SOL-0007.md) | BACKUP_REQUIRED policy bit, default off | current | yes |
| [NET-SOL-0008](decisions/NET-SOL-0008.md) | Lane PDA prunable, rent to rent_payer | current | no |
| [NET-SOL-0009](decisions/NET-SOL-0009.md) | Token-2022 extension policy | current | yes |
| [NET-SOL-0010](decisions/NET-SOL-0010.md) | Domain = genesis hash, node cross-check | current | no |
| [NET-SOL-0011](decisions/NET-SOL-0011.md) | Raw and OCMS v1; passkey b64url digest | current | no |
| [NET-SOL-0012](decisions/NET-SOL-0012.md) | Precompile introspection rules | current | yes |
| [NET-SOL-0013](decisions/NET-SOL-0013.md) | Mandate opened by Account key; mref PDA | current | no |
| [NET-SOL-0014](decisions/NET-SOL-0014.md) | DEX settle checks both signatures | current | no |
| [NET-SOL-0015](decisions/NET-SOL-0015.md) | Anchor 1.x with LiteSVM | current | no |
| [NET-SOL-0016](decisions/NET-SOL-0016.md) | Lane ed25519 with durable nonce | current | yes |
| [NET-SOL-0017](decisions/NET-SOL-0017.md) | Hand-written tx v1, kit vectors | current | no |
| [NET-SOL-0018](decisions/NET-SOL-0018.md) | No disk journal; durable nonce suffices | current | no |
| [NET-SOL-0019](decisions/NET-SOL-0019.md) | Finalized; standard JSON-RPC indexer | current | yes |
| [NET-SOL-0020](decisions/NET-SOL-0020.md) | Solana program immutable after initialize | current | yes |
| [NET-SOL-0021](decisions/NET-SOL-0021.md) | Destination ATA must exist | current | no |
| [NET-SOL-0022](decisions/NET-SOL-0022.md) | On-chain MAX_TTL_S for expiries | current | no |
| [NET-SOL-0023](decisions/NET-SOL-0023.md) | Out of CU rebuilt once at max_cu | current | no |
| [NET-SOL-0024](decisions/NET-SOL-0024.md) | Reject crossOrigin true and topOrigin | current | no |
| [NET-SOL-0025](decisions/NET-SOL-0025.md) | Every signing client honours lane horizon | current | no |
| [NET-SOL-0026](decisions/NET-SOL-0026.md) | Mesh verifies Solana signatures locally | current | no |
| [NET-SOL-0027](decisions/NET-SOL-0027.md) | open requires the wallet own signature | current | no |
| [NET-SOL-0028](decisions/NET-SOL-0028.md) | Mandate delegate ed25519; revoke and close | current | no |
| [NET-SOL-0029](decisions/NET-SOL-0029.md) | One pair per instruction; sweep rules | current | no |
| [NET-SOL-0030](decisions/NET-SOL-0030.md) | Passkey blob length little-endian | current | no |
| [NET-SOL-0031](decisions/NET-SOL-0031.md) | Restart advances nonce; error classes | current | no |
| [NET-SOL-0032](decisions/NET-SOL-0032.md) | block_hash from last produced block | current | no |
| [NET-SOL-0033](decisions/NET-SOL-0033.md) | Solana target: MetaCall/MetaTransfer layouts, mtx_ instructions | current | yes |
| [NET-SOL-0034](decisions/NET-SOL-0034.md) | Universal Accounts on Solana: rent-exempt PDAs, nothing expires | current | no |
| [NET-SOL-0080](decisions/NET-SOL-0080.md) | Out of CU requeued without limit | superseded | no |
| [NET-SOL-0081](decisions/NET-SOL-0081.md) | Signed text is domain plus hex digest | superseded | no |

## 34. Networks — GRAM

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-TON-0001](decisions/NET-TON-0001.md) | GRAM Tact jetton wallet; escrow DEX | current | no |
| [NET-TON-0002](decisions/NET-TON-0002.md) | GRAM per-wallet domain set on chain | current | yes |
| [NET-TON-0003](decisions/NET-TON-0003.md) | GRAM bounced payouts claimable by owner | current | yes |
| [NET-TON-0004](decisions/NET-TON-0004.md) | Compact Tact Jetton with meta-tx wallet | current | no |
| [NET-TON-0005](decisions/NET-TON-0005.md) | TON Connect signData cell envelope | current | no |
| [NET-TON-0006](decisions/NET-TON-0006.md) | Network domain = config 19 global id | current | no |
| [NET-TON-0007](decisions/NET-TON-0007.md) | Lazy key bind via SignedOp stateInit | current | no |
| [NET-TON-0008](decisions/NET-TON-0008.md) | One GRAM passkey set by set_key | current | no |
| [NET-TON-0009](decisions/NET-TON-0009.md) | GRAM DEX is fill-or-kill escrow | current | no |
| [NET-TON-0010](decisions/NET-TON-0010.md) | Relayer lane = W5R1 wallet, one message | current | no |
| [NET-TON-0011](decisions/NET-TON-0011.md) | Node uses TON Center API v3 | current | no |
| [NET-TON-0012](decisions/NET-TON-0012.md) | Events authenticated by derived wallet address | current | no |
| [NET-TON-0013](decisions/NET-TON-0013.md) | No relayer fee; forward GRAM capped | current | no |
| [NET-TON-0014](decisions/NET-TON-0014.md) | Forward GRAM capped on every path | current | no |
| [NET-TON-0015](decisions/NET-TON-0015.md) | tx_id is TEP-467 normalized hash | current | no |
| [NET-TON-0016](decisions/NET-TON-0016.md) | Node checks GRAM domain at every door | current | no |
| [NET-TON-0017](decisions/NET-TON-0017.md) | Simulation reads balance, checks passkey locally | current | no |
| [NET-TON-0018](decisions/NET-TON-0018.md) | Revoke runs exactly once | current | no |
| [NET-TON-0019](decisions/NET-TON-0019.md) | DEX keeps nothing not its own | current | no |
| [NET-TON-0020](decisions/NET-TON-0020.md) | GRAM target: MetaCall/MetaTransfer cells, Mtx messages | current | yes |
| [NET-TON-0080](decisions/NET-TON-0080.md) | GRAM BindKey message | superseded | no |
| [NET-TON-0081](decisions/NET-TON-0081.md) | Domain checked only in the ERP | superseded | no |
| [NET-TON-0082](decisions/NET-TON-0082.md) | domainHash pinned in wallet init | superseded | no |
| [NET-TON-0083](decisions/NET-TON-0083.md) | Bounced payouts via admin RefundBounced | superseded | no |

## 35. Networks — NEAR

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-NEAR-0001](decisions/NET-NEAR-0001.md) | NEAR token: UA balances pooled in the token's own NEP-141 account | current | no |
| [NET-NEAR-0002](decisions/NET-NEAR-0002.md) | NEAR token: a new record's storage from the attached deposit in transfer_to_ua and mint | current | no |
| [NET-NEAR-0003](decisions/NET-NEAR-0003.md) | NEAR subject accounts: SCaaS key records per holder in the token, key ops by key nonce | current | no |
| [NET-NEAR-0004](decisions/NET-NEAR-0004.md) | NEAR msig: at most 12 members; a near-account member counts only as the predecessor | current | no |
| [NET-NEAR-0005](decisions/NET-NEAR-0005.md) | NEAR POLICY_PASSKEY_FOR_VALUE set by a set_policy key-op action | current | no |
| [NET-NEAR-0006](decisions/NET-NEAR-0006.md) | NEAR key records: lengths checked, no on-curve or small-order check (accepted) | current | no |
| [NET-NEAR-0007](decisions/NET-NEAR-0007.md) | NEAR value entries: lanes per payer, mtx_pay on any lane, storage charged once, no meta cap | current | no |
| [NET-NEAR-0008](decisions/NET-NEAR-0008.md) | NEAR: the full SCaaS feature set from the start; scope | current | yes |
| [NET-NEAR-0009](decisions/NET-NEAR-0009.md) | NEAR: the relayer pays every storage stake; users hold no NEAR | current | yes |
| [NET-NEAR-0010](decisions/NET-NEAR-0010.md) | NEAR: full NEP-141 / NEP-145 / NEP-148 interface with stated deviations | current | no |
| [NET-NEAR-0011](decisions/NET-NEAR-0011.md) | NEAR: balances and records permanent, lanes non-pruning, only escrow entries pruned | current | no |
| [NET-NEAR-0012](decisions/NET-NEAR-0012.md) | NEAR: Rust on near-sdk, contracts built with opt-level 3 | current | no |
| [NET-NEAR-0013](decisions/NET-NEAR-0013.md) | NEAR: ed25519 via NEP-413, secp256k1 via ecrecover, P-256 in wasm behind a spike gate | current | no |
| [NET-NEAR-0014](decisions/NET-NEAR-0014.md) | NEAR: static relay_fee_<entry> wrappers for the token's fee-less entries | current | no |
| [NET-NEAR-0015](decisions/NET-NEAR-0015.md) | NEAR: escrow relay-fee router with an executor and a callback; refund wins | current | no |
| [NET-NEAR-0016](decisions/NET-NEAR-0016.md) | NEAR: escrow DEX, relayer-bound, fill-or-kill; a failed counter-leg closes the order | current | no |
| [NET-NEAR-0017](decisions/NET-NEAR-0017.md) | NEAR: mandate in the token, one-shot, delegate Holder | current | no |
| [NET-NEAR-0018](decisions/NET-NEAR-0018.md) | NEAR: native UA kind 0x0017 near-account | current | no |
| [NET-NEAR-0019](decisions/NET-NEAR-0019.md) | NEAR: every SCaaS account keyless, no upgrade path | current | no |
| [NET-NEAR-0020](decisions/NET-NEAR-0020.md) | NEAR: resumable keyless deploy, foreign accounts not adopted | current | no |
| [NET-NEAR-0021](decisions/NET-NEAR-0021.md) | NEAR: every transfer to an uncontrolled account budgeted as an implicit-account transfer | current | no |
| [NET-NEAR-0022](decisions/NET-NEAR-0022.md) | NEAR: action fees read from the chain's protocol config | current | no |
| [NET-NEAR-0023](decisions/NET-NEAR-0023.md) | NEAR: the quote is prepaid gas plus deposits | current | no |
| [NET-NEAR-0024](decisions/NET-NEAR-0024.md) | NEAR: implicit ed25519 lanes at m/44'/397'/0'/0'/i', submit until INCLUDED | current | no |
| [NET-NEAR-0025](decisions/NET-NEAR-0025.md) | NEAR adapter: job fields, ids, statuses | current | no |
| [NET-NEAR-0026](decisions/NET-NEAR-0026.md) | NEAR adapter: relay-fee pre-checks close the known relayer-loss paths | current | no |
| [NET-NEAR-0027](decisions/NET-NEAR-0027.md) | NEAR adapter: gas pinned per job from the contracts' figures | current | no |
| [NET-NEAR-0028](decisions/NET-NEAR-0028.md) | NEAR: encodings fixed by the vector generator | current | no |
| [NET-NEAR-0029](decisions/NET-NEAR-0029.md) | NEAR clients: per-token key-op fan-out, nonce 0, strict passkey assertion | current | no |
| [NET-NEAR-0030](decisions/NET-NEAR-0030.md) | NEAR DEX: a router-paid settle never releases the fee for a no-op | current | no |
| [NET-NEAR-0031](decisions/NET-NEAR-0031.md) | NEAR DEX: relayer binding (CTR-DEX-0009) on the router path via the transaction signer | current | no |
| [NET-NEAR-0032](decisions/NET-NEAR-0032.md) | NEAR node: never pay a keyless SCaaS account, on every payee a job carries | current | no |
| [NET-NEAR-0080](decisions/NET-NEAR-0080.md) | NEAR quote counted implicit-lane receipts | superseded | no |
| [NET-NEAR-0081](decisions/NET-NEAR-0081.md) | NEAR quote counted only receipts the lane pays | superseded | no |
| [NET-NEAR-0082](decisions/NET-NEAR-0082.md) | NEAR node pinned the nearcore default action fees | superseded | no |
| [NET-NEAR-0083](decisions/NET-NEAR-0083.md) | NEAR node gas base 10 Tgas | superseded | no |

## 36. Networks — Algorand

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-ALG-0001](decisions/NET-ALG-0001.md) | Algorand: the full SCaaS feature set from the start; scope | current | yes |
| [NET-ALG-0002](decisions/NET-ALG-0002.md) | Algorand: the relayer pays every MBR, exactly; users hold no ALGO | current | yes |
| [NET-ALG-0003](decisions/NET-ALG-0003.md) | Algorand token: an app-held ARC-200 ledger in boxes, not an ASA | current | no |
| [NET-ALG-0004](decisions/NET-ALG-0004.md) | Algorand: balances and records permanent, no local state | current | no |
| [NET-ALG-0005](decisions/NET-ALG-0005.md) | Algorand: Puya apps pinned by artifacts.json; localnet on future consensus | current | no |
| [NET-ALG-0006](decisions/NET-ALG-0006.md) | Algorand signatures: "MX" sign-bytes for natives, tagged auth for records | current | no |
| [NET-ALG-0007](decisions/NET-ALG-0007.md) | Algorand: one account app per deployment; recovery adds a key | current | no |
| [NET-ALG-0008](decisions/NET-ALG-0008.md) | Algorand: apps raise their own opcode budget with relayer-paid inner calls | current | no |
| [NET-ALG-0009](decisions/NET-ALG-0009.md) | Algorand: msig at most 3 members, bound by the argument limit | current | no |
| [NET-ALG-0010](decisions/NET-ALG-0010.md) | Algorand mandate: own app, the owner's funding pay is the open | current | no |
| [NET-ALG-0011](decisions/NET-ALG-0011.md) | Algorand DEX: stateless and atomic, carried auths | current | no |
| [NET-ALG-0012](decisions/NET-ALG-0012.md) | Algorand router: one atomic group, target sent by a keyless executor LogicSig | current | no |
| [NET-ALG-0013](decisions/NET-ALG-0013.md) | Algorand router: creation-time salt keeps the executor off-curve | current | no |
| [NET-ALG-0014](decisions/NET-ALG-0014.md) | Algorand: approval programs reject update and delete | current | no |
| [NET-ALG-0015](decisions/NET-ALG-0015.md) | Algorand: resumable gated deploy, pending creates checked, orphan routers recorded | current | no |
| [NET-ALG-0016](decisions/NET-ALG-0016.md) | Algorand adapter: job fields, ids, quote | current | no |
| [NET-ALG-0017](decisions/NET-ALG-0017.md) | Algorand adapter: discovery simulate with extra budget, budget calls as simulate reports | current | no |
| [NET-ALG-0018](decisions/NET-ALG-0018.md) | Algorand adapter: static checks before simulate | current | no |
| [NET-ALG-0019](decisions/NET-ALG-0019.md) | Algorand: ed25519 lanes at m/44'/283'/0'/0'/i', no head-of-line | current | no |
| [NET-ALG-0020](decisions/NET-ALG-0020.md) | Algorand: native UA kind 0x0018 algorand-address | current | no |
| [NET-ALG-0021](decisions/NET-ALG-0021.md) | Algorand: encodings fixed by the vector generator | current | no |
| [NET-ALG-0022](decisions/NET-ALG-0022.md) | Algorand: time checks against Global.latest_timestamp | current | no |
| [NET-ALG-0023](decisions/NET-ALG-0023.md) | Algorand clients: relay_ref target is the app address | current | no |

## 36a. Networks — ICP

| Id | Title | Status | Owner |
|---|---|---|---|
| [NET-ICP-0001](decisions/NET-ICP-0001.md) | ICP joins as a family; its first round is the UA base and the token | current | no |
| [NET-ICP-0002](decisions/NET-ICP-0002.md) | ICP canisters have no controller, and their history shows one install of a release module and nothing else | current | no |
| [NET-ICP-0003](decisions/NET-ICP-0003.md) | ICP: a release is a module hash, the catalogue a list of hashes; no factory in this round | current | no |
| [NET-ICP-0004](decisions/NET-ICP-0004.md) | ICP network identity: the root public key; the canister derives `chain_uid` and binds it in every payload | current | no |
| [NET-ICP-0005](decisions/NET-ICP-0005.md) | ICP holders: a native ICRC-1 account or a UA id held as a subaccount of the token's own principal | current | no |
| [NET-ICP-0006](decisions/NET-ICP-0006.md) | ICP verifies every kind in wasm from the `scaas-ua` implementation; every kind is enabled | current | no |
| [NET-ICP-0007](decisions/NET-ICP-0007.md) | ICP signs `MetaTransfer` in a fixed byte layout under SHA-256; no Candid byte is signed; the reference separates the entries | current | no |
| [NET-ICP-0008](decisions/NET-ICP-0008.md) | ICP replay protection: lanes never pruned, a payment on any lane of its payer, expiry against canister time, the caller as bound relayer | current | no |
| [NET-ICP-0009](decisions/NET-ICP-0009.md) | ICP signed entries make one inter-canister call, `authorize`, paid by the cycles attached to it, before any state change but the charge | current | no |
| [NET-ICP-0010](decisions/NET-ICP-0010.md) | ICP: the caller pays, from attached cycles or prepaid cycles credit in each canister | current | yes |
| [NET-ICP-0011](decisions/NET-ICP-0011.md) | ICP durability: prepaid state, a two-year reserve, public top-up, public funding state, a node watch; a frozen canister is unreadable until topped up | current | yes |
| [NET-ICP-0012](decisions/NET-ICP-0012.md) | ICP: each canister keeps a certified hash-chained log in the ICRC-3 form; it is the event feed and the proof of an outcome | current | no |
| [NET-ICP-0013](decisions/NET-ICP-0013.md) | ICP token and registry entries: ICRC-1 and ICRC-3, a direct and a signed entry per operation, no allowance, simulation in two queries | current | no |
| [NET-ICP-0014](decisions/NET-ICP-0014.md) | ICP adapter: jobs by named fields, lanes that pay only their credit, outcomes from the certificate that carries the evidence, never `dead` while a call may land | current | no |
| [NET-ICP-0015](decisions/NET-ICP-0015.md) | ICP endpoints are a list under ARCH-POS-0015 with its ICP row; a certificate proves content, not freshness | current | no |
| [NET-ICP-0016](decisions/NET-ICP-0016.md) | ICP finality is certification; the adapter's height is certified time in seconds | current | no |
| [NET-ICP-0017](decisions/NET-ICP-0017.md) | ICP clients sign the fixed layout with shared vectors; `ua-rs` takes no ICP library | current | no |
| [NET-ICP-0018](decisions/NET-ICP-0018.md) | ICP pins and test order: Rust canisters on `ic-cdk`, PocketIC locally, the public run last and on the owner's word | current | no |
| [NET-ICP-0019](decisions/NET-ICP-0019.md) | ICP: what `ua-icp` leaves to later rounds, with the measured fit of PQZ | current | no |
| [NET-ICP-0020](decisions/NET-ICP-0020.md) | ICP: the owner's rulings of 2026-12-03 on the `ua-icp` design | current | yes |

## 37. Clients — signers and clientkeys

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-SGN-0001](decisions/CLI-SGN-0001.md) | Ephemeral agent session keys (1-8 h) | open | yes |
| [CLI-SGN-0002](decisions/CLI-SGN-0002.md) | Seed vault DEK with passphrase and PRF envelopes | current | no |
| [CLI-SGN-0003](decisions/CLI-SGN-0003.md) | Zether keys derived in clientkeys JS | current | no |
| [CLI-SGN-0004](decisions/CLI-SGN-0004.md) | Random WebAuthn user handle per passkey | current | no |
| [CLI-SGN-0005](decisions/CLI-SGN-0005.md) | Client rebuilds operation before signing | current | no |
| [CLI-SGN-0006](decisions/CLI-SGN-0006.md) | WalletConnect is a seam behind a flag | current | no |
| [CLI-SGN-0007](decisions/CLI-SGN-0007.md) | Subject-account seed keys use role path | current | no |
| [CLI-SGN-0008](decisions/CLI-SGN-0008.md) | checkPayment pins expected token client-side | current | no |
| [CLI-SGN-0009](decisions/CLI-SGN-0009.md) | Portal and mobile subjects sign with passkeys | current | yes |
| [CLI-SGN-0010](decisions/CLI-SGN-0010.md) | Zether keys from seed, own paths | current | yes |
| [CLI-SGN-0011](decisions/CLI-SGN-0011.md) | Client-side seed vault, multi-key accounts | current | yes |
| [CLI-SGN-0012](decisions/CLI-SGN-0012.md) | Backup key required is one switch | current | yes |
| [CLI-SGN-0013](decisions/CLI-SGN-0013.md) | Backup predicate: distinct keys or guardian | current | no |
| [CLI-SGN-0014](decisions/CLI-SGN-0014.md) | Backup enforced by clients and issuers | current | no |
| [CLI-SGN-0015](decisions/CLI-SGN-0015.md) | Exits are never blocked | current | no |
| [CLI-SGN-0016](decisions/CLI-SGN-0016.md) | Non-blocking BE/BS warnings | current | no |
| [CLI-SGN-0017](decisions/CLI-SGN-0017.md) | Vault v3 under non-extractable device key | current | no |
| [CLI-SGN-0018](decisions/CLI-SGN-0018.md) | Device binding relaxes nothing | current | no |
| [CLI-SGN-0019](decisions/CLI-SGN-0019.md) | Vault storage, precedence and migration | current | no |
| [CLI-SGN-0020](decisions/CLI-SGN-0020.md) | Device-loss recovery via phrase only | current | no |
| [CLI-SGN-0021](decisions/CLI-SGN-0021.md) | scrypt N=2^17 for new envelopes | current | no |
| [CLI-SGN-0022](decisions/CLI-SGN-0022.md) | Seed signers sign family envelopes | current | no |
| [CLI-SGN-0023](decisions/CLI-SGN-0023.md) | One WebAuthn ceremony, per-family encoders | current | no |
| [CLI-SGN-0024](decisions/CLI-SGN-0024.md) | Passkey challenge = b64url op digest | current | no |
| [CLI-SGN-0025](decisions/CLI-SGN-0025.md) | Added seed keys are role keys | current | no |
| [CLI-SGN-0026](decisions/CLI-SGN-0026.md) | One connector implementation in clientkeys | current | yes |
| [CLI-SGN-0027](decisions/CLI-SGN-0027.md) | Check, then sign what was checked | current | no |
| [CLI-SGN-0028](decisions/CLI-SGN-0028.md) | Signers spec adds no ids or kinds | current | no |
| [CLI-SGN-0029](decisions/CLI-SGN-0029.md) | One key one purpose: wallet layer | current | yes |
| [CLI-SGN-0030](decisions/CLI-SGN-0030.md) | EOA path EOA-only; role tree m/7622 | current | yes |
| [CLI-SGN-0031](decisions/CLI-SGN-0031.md) | Key oracle keeps no persistent state | current | yes |
| [CLI-SGN-0032](decisions/CLI-SGN-0032.md) | Oracle lane only when an organization holds Zether | current | yes |
| [CLI-SGN-0033](decisions/CLI-SGN-0033.md) | Every SCaaS domain built with salt = chain_uid from the pinned chain profile; other salts refused | current | no |
| [CLI-SGN-0034](decisions/CLI-SGN-0034.md) | Meta-tx `data` decoded and shown before signing; unknown selectors refused | current | no |
| [CLI-SGN-0035](decisions/CLI-SGN-0035.md) | A trade order names a listed DEX, or the client refuses to build and sign it | current | yes |
| [CLI-SGN-0036](decisions/CLI-SGN-0036.md) | No EOA approve of a SCaaS token; a SCaaS underlying is wrapped by signature | current | yes |
| [CLI-SGN-0037](decisions/CLI-SGN-0037.md) | Exchange-path orders: listed-pools toggle, cycle label, approve the puller, surplus check | current | no |
| [CLI-SGN-0038](decisions/CLI-SGN-0038.md) | Pay-meta: sign only when entryRef = metaPayId of the metadata held; show the decoded metadata | current | no |
| [CLI-SGN-0039](decisions/CLI-SGN-0039.md) | Relay-fee payments: one call, one prompt, the executor as the inner relayer, never pay the executor or marker | current | no |
| [CLI-SGN-0040](decisions/CLI-SGN-0040.md) | Never sign an EIP-7702 authorization; clientkeys refuses a raw digest without the opt-in | current | yes |
| [CLI-SGN-0049](decisions/CLI-SGN-0049.md) | A PQZ key has versions: the seed of version v ≥ 1 appends be64(v), an msig draws each version fresh, vault keys name (ua, version, pqzKeyHash), the builders refuse a broken sequence | current | yes |
| [CLI-SGN-0050](decisions/CLI-SGN-0050.md) | One PQZ seed per key class, version and token, and an opening KEM key per scoped record, all from the wallet seed and domain-separated | current | yes |
| [CLI-SGN-0051](decisions/CLI-SGN-0051.md) | On an opening token the wallet checks a credit by re-encryption from its sealed opening and never applies its PQZ secret to it; one outcome, skip | current | yes |
| [CLI-SGN-0080](decisions/CLI-SGN-0080.md) | Vault PIN scrypt N=2^15 | superseded | no |
| [CLI-SGN-0081](decisions/CLI-SGN-0081.md) | Zether PoP bound to subject account | superseded | no |
| [CLI-SGN-0082](decisions/CLI-SGN-0082.md) | Per-subject localStorage vault | superseded | no |
| [CLI-SGN-0083](decisions/CLI-SGN-0083.md) | Zether on chain stays deferred | superseded | yes |
| [CLI-SGN-0084](decisions/CLI-SGN-0084.md) | Zether PoP bound to caller account | superseded | yes |
| [CLI-SGN-0085](decisions/CLI-SGN-0085.md) | Account seed keys on EOA path | superseded | yes |
| [CLI-SGN-0086](decisions/CLI-SGN-0086.md) | Seed vault scrypt N=2^15 with PIN | superseded | yes |
| [CLI-SGN-0087](decisions/CLI-SGN-0087.md) | Custody tier A/B, HSM or MPC | superseded | yes |
| [CLI-SGN-0041](decisions/CLI-SGN-0041.md) | A portable UA record is signed as typed data; a registry call is built from named fields | current | yes |
| [CLI-SGN-0042](decisions/CLI-SGN-0042.md) | Every named EVM operation is built from one table of typed structs | current | yes |
| [CLI-SGN-0043](decisions/CLI-SGN-0043.md) | The UA KEM key is derived per UA and version; only `ss` reaches a caller | current | yes |
| [CLI-SGN-0044](decisions/CLI-SGN-0044.md) | Seal is single-use HPKE-like; a container carries the sender's `UASig` under an off-chain purpose | current | yes |
| [CLI-SGN-0045](decisions/CLI-SGN-0045.md) | An `msig` UA has no KEM key, client side now; the registry and the record builders move in plan task T66b | current | yes |
| [CLI-SGN-0046](decisions/CLI-SGN-0046.md) | The scaas Schnorr production nonce is hedged over the 512-bit map | current | yes |
| [CLI-SGN-0047](decisions/CLI-SGN-0047.md) | An `msig` PQZ holder's operator key: k-of-n `seed32` backup, a warning when absent, the rebuilt key persisted, direct members only | current | yes |
| [CLI-SGN-0048](decisions/CLI-SGN-0048.md) | A service pull signs one `UAMetaTransfer` bound to the service; `entryRef` is the operation's digest, rebuilt and shown | current | yes |
| [CLI-SGN-0052](decisions/CLI-SGN-0052.md) | Four native networks for an app's native backend: `bitcoin_p2wpkh`, `bitcoin_p2tr`, `near`, `polkadot` | current | yes |
| [CLI-SGN-0053](decisions/CLI-SGN-0053.md) | A Polkadot account is the bare mnemonic under `substrate-bip39`, as polkadot.js; junctions optional per account | current | yes |
| [CLI-SGN-0054](decisions/CLI-SGN-0054.md) | The caller's half of the guard on raw native signing | current | yes |
| [CLI-SGN-0055](decisions/CLI-SGN-0055.md) | The registry-class PQZ leaf is sealed alone (`sealPqKey`, key worker) and opened alone (`openPqKey`); one refusal class | current | yes |
| [CLI-SGN-0088](decisions/CLI-SGN-0088.md) | `ua-rs` has two member routes: a checked member call beside the opaque one; the SDK and our apps use the checked call | current | yes |
| [CLI-SGN-0089](decisions/CLI-SGN-0089.md) | What a group's cosigner is shown of a hidden PQZ amount: checked from the sender's seed when it holds the group's PQZ key, else the building member's word, flagged | current | no |

## 38. Clients — SCaaS app

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-APP-0001](decisions/CLI-APP-0001.md) | One SPA, two halves, one build | current | no |
| [CLI-APP-0002](decisions/CLI-APP-0002.md) | React, TanStack Query, hash routes | current | no |
| [CLI-APP-0003](decisions/CLI-APP-0003.md) | App has no server and no secrets | current | no |
| [CLI-APP-0004](decisions/CLI-APP-0004.md) | One adapter interface per family | withdrawn | yes |
| [CLI-APP-0005](decisions/CLI-APP-0005.md) | App builds and decodes every signed byte | superseded | no |
| [CLI-APP-0006](decisions/CLI-APP-0006.md) | App signer set and key paths | open | no |
| [CLI-APP-0007](decisions/CLI-APP-0007.md) | Relayed submission for Hedera and non-EVM | superseded | yes |
| [CLI-APP-0008](decisions/CLI-APP-0008.md) | Intent status is chain truth | superseded | no |
| [CLI-APP-0009](decisions/CLI-APP-0009.md) | Signing review from decoded bytes | superseded | no |
| [CLI-APP-0010](decisions/CLI-APP-0010.md) | Static mode config.json and CSP | current | no |
| [CLI-APP-0011](decisions/CLI-APP-0011.md) | Admin tokens in memory only | current | no |
| [CLI-APP-0012](decisions/CLI-APP-0012.md) | OIDC public client with PKCE | current | no |
| [CLI-APP-0013](decisions/CLI-APP-0013.md) | Zether runs in a session worker | withdrawn | no |
| [CLI-APP-0014](decisions/CLI-APP-0014.md) | Passkeys origin-bound; backup de-duplication | current | no |
| [CLI-APP-0015](decisions/CLI-APP-0015.md) | Pinned supply chain, one dev flag | current | no |
| [CLI-APP-0016](decisions/CLI-APP-0016.md) | Risk disclosures English beside translation | current | yes |
| [CLI-APP-0017](decisions/CLI-APP-0017.md) | Role gating is UI only | current | no |
| [CLI-APP-0018](decisions/CLI-APP-0018.md) | Contract-held roles receive calldata | open | no |
| [CLI-APP-0019](decisions/CLI-APP-0019.md) | App dials only allowlisted origins | current | no |
| [CLI-APP-0020](decisions/CLI-APP-0020.md) | Metrics are a dashboard link | current | no |
| [CLI-APP-0021](decisions/CLI-APP-0021.md) | Non-EVM DEX books after EVM | current | yes |
| [CLI-APP-0022](decisions/CLI-APP-0022.md) | Chain identity and metadata verified | superseded | no |
| [CLI-APP-0023](decisions/CLI-APP-0023.md) | approve only on outside tokens, spender allowlist | withdrawn | no |
| [CLI-APP-0024](decisions/CLI-APP-0024.md) | Keys run in a dedicated worker | current | no |
| [CLI-APP-0025](decisions/CLI-APP-0025.md) | Account model follows UA spec | withdrawn | no |
| [CLI-APP-0026](decisions/CLI-APP-0026.md) | Token kinds decoded from versionOf | withdrawn | no |
| [CLI-APP-0027](decisions/CLI-APP-0027.md) | Untrusted text sanitised | current | no |
| [CLI-APP-0028](decisions/CLI-APP-0028.md) | The app is a layer that reads the chain for a confidential balance | superseded | yes |

## 39. Clients — UA libraries

Rules of the `ua-rs` wallet surface and its facades, then the records of the decisions behind them (CLI-UAL-0050 to CLI-UAL-0061). Everything here is UNAUDITED.

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-UAL-0001](decisions/CLI-UAL-0001.md) | `ua-rs` is the only signer; a secret leaves it only through a named export | current | yes |
| [CLI-UAL-0002](decisions/CLI-UAL-0002.md) | No release signature takes randomness | current | yes |
| [CLI-UAL-0003](decisions/CLI-UAL-0003.md) | Every outside input is bounded by length and depth | current | yes |
| [CLI-UAL-0004](decisions/CLI-UAL-0004.md) | Errors carry no input; no panic crosses the ABI | current | yes |
| [CLI-UAL-0005](decisions/CLI-UAL-0005.md) | Header rules of ABI 6: handles, and whose memory holds a secret | current | yes |
| [CLI-UAL-0006](decisions/CLI-UAL-0006.md) | A facade adds key custody and the ABI, and no request field can carry a key | current | yes |
| [CLI-UAL-0007](decisions/CLI-UAL-0007.md) | The external-key interface is fixed and tested; device implementations are phase 2 | current | yes |
| [CLI-UAL-0008](decisions/CLI-UAL-0008.md) | Every multiplication by a secret on an arkworks curve goes through `scaas_ct::secret_mul` | current | yes |
| [CLI-UAL-0009](decisions/CLI-UAL-0009.md) | One secret store per wallet; `lock()` revokes every handle for good | current | yes |
| [CLI-UAL-0010](decisions/CLI-UAL-0010.md) | Memory protection covers the arena, not the object graph | current | yes |
| [CLI-UAL-0011](decisions/CLI-UAL-0011.md) | A container's sender is expected, never self-declared | current | yes |
| [CLI-UAL-0012](decisions/CLI-UAL-0012.md) | `open` gives no replay protection; link and restore carry their own | current | yes |
| [CLI-UAL-0013](decisions/CLI-UAL-0013.md) | The EIP-712 hasher is faithful; the canonical step belongs to checked SCaaS records | current | yes |
| [CLI-UAL-0014](decisions/CLI-UAL-0014.md) | The KEM key comes through the UA key's own store | current | yes |
| [CLI-UAL-0015](decisions/CLI-UAL-0015.md) | EIP-2333 UA kinds have index 0 only | current | yes |
| [CLI-UAL-0016](decisions/CLI-UAL-0016.md) | A WebAuthn assertion is built against the requested challenge and verified before return | current | yes |
| [CLI-UAL-0017](decisions/CLI-UAL-0017.md) | The signature role is set inside `ua-rs` | current | yes |
| [CLI-UAL-0018](decisions/CLI-UAL-0018.md) | A `seed` vault holds the BIP-39 entropy at its own length | current | yes |
| [CLI-UAL-0019](decisions/CLI-UAL-0019.md) | `rewrap_pin` is not a DEK rotation | current | yes |
| [CLI-UAL-0020](decisions/CLI-UAL-0020.md) | No bare ciphertext in a production artifact (library duty 1) | current | yes |
| [CLI-UAL-0021](decisions/CLI-UAL-0021.md) | A decrypting command takes a location and raw words; the facade parses and rebuilds (library duty 2) | current | yes |
| [CLI-UAL-0022](decisions/CLI-UAL-0022.md) | Leg and role are bound to the handle before the key is used (library duty 3) | current | yes |
| [CLI-UAL-0023](decisions/CLI-UAL-0023.md) | One refusal before the key; the list after it (library duty 4) | current | yes |
| [CLI-UAL-0024](decisions/CLI-UAL-0024.md) | A Zether balance hint is the holder's sealed box (library duty 5) | current | no |
| [CLI-UAL-0025](decisions/CLI-UAL-0025.md) | No test feature in a production artifact (library duty 6): feature bit, binding load refusal, `check_test_features.py` | current | no |
| [CLI-UAL-0026](decisions/CLI-UAL-0026.md) | Tests that can fail (library duty 7) | current | no |
| [CLI-UAL-0027](decisions/CLI-UAL-0027.md) | `ua-rs` contains no light client and no chain-state verifier | current | yes |
| [CLI-UAL-0030](decisions/CLI-UAL-0030.md) | The layer that reads the chain owns the words' authenticity | current | yes |
| [CLI-UAL-0031](decisions/CLI-UAL-0031.md) | Requirement 1: one trusted source per request | current | yes |
| [CLI-UAL-0032](decisions/CLI-UAL-0032.md) | Requirement 2: known chain | current | yes |
| [CLI-UAL-0033](decisions/CLI-UAL-0033.md) | Requirement 3: one final block | current | yes |
| [CLI-UAL-0034](decisions/CLI-UAL-0034.md) | Requirement 4: real storage, not views | current | yes |
| [CLI-UAL-0035](decisions/CLI-UAL-0035.md) | Requirement 5: catalogued token | current | yes |
| [CLI-UAL-0036](decisions/CLI-UAL-0036.md) | Requirement 6: the selected leg belongs to the handle | current | yes |
| [CLI-UAL-0037](decisions/CLI-UAL-0037.md) | Requirement 7: nothing back | current | yes |
| [CLI-UAL-0038](decisions/CLI-UAL-0038.md) | The source's residual is the holder's chosen trust | current | yes |
| [CLI-UAL-0039](decisions/CLI-UAL-0039.md) | Another family needs a trusted node and a layout parser | current | yes |
| [CLI-UAL-0040](decisions/CLI-UAL-0040.md) | Reference reading layers: `zether-read-balance --rpc` and `pqz-read` | current | yes |
| [CLI-UAL-0041](decisions/CLI-UAL-0041.md) | Decoys: `pickDecoys`, uniform by default, an optional activity filter, shuffled `legs` | current | yes |
| [CLI-UAL-0042](decisions/CLI-UAL-0042.md) | pqz-core `hazmat`, defence in depth, with a full-gate waiver | current | yes |
| [CLI-UAL-0043](decisions/CLI-UAL-0043.md) | A size ratchet per target and feature cell; timing only on an idle machine or on real devices | current | yes |
| [CLI-UAL-0044](decisions/CLI-UAL-0044.md) | Raw native signing: the marker, native keys only, the scheme's form, a bound | current | no |
| [CLI-UAL-0045](decisions/CLI-UAL-0045.md) | Bitcoin: `ua-rs` signs the sighash it is given and computes none | current | no |
| [CLI-UAL-0046](decisions/CLI-UAL-0046.md) | The sr25519 signer: schnorrkel, context `substrate`, a one-shot RNG over `os_aux()`, self-verify, the mini-secret at open | current | yes |
| [CLI-UAL-0047](decisions/CLI-UAL-0047.md) | Native vectors: `native.json` first by clientkeys, both ways, fixed randomness test-only | current | no |
| [CLI-UAL-0050](decisions/CLI-UAL-0050.md) | Owner rulings of the signer work, 2026-11-05 | current | yes |
| [CLI-UAL-0051](decisions/CLI-UAL-0051.md) | Owner answers on the signer spec and at T0, 2026-11-05 | current | yes |
| [CLI-UAL-0052](decisions/CLI-UAL-0052.md) | The signer spec's questions Q1 to Q10, answered 2026-11-05 | current | yes |
| [CLI-UAL-0053](decisions/CLI-UAL-0053.md) | Plan decisions MD-1 to MD-14 of the signer work | current | yes |
| [CLI-UAL-0054](decisions/CLI-UAL-0054.md) | Later owner decisions on the wallet and the facades, 2026-11-06 | current | yes |
| [CLI-UAL-0055](decisions/CLI-UAL-0055.md) | Controller decisions of the no-oracle rework | current | no |
| [CLI-UAL-0056](decisions/CLI-UAL-0056.md) | Controller decisions of the first sync with `ua-mtx-merge` (T20b, 2026-11-08) | current | no |
| [CLI-UAL-0057](decisions/CLI-UAL-0057.md) | Controller decisions of the second sync with `ua-mtx-merge` (T20b, 2026-11-08) | current | no |
| [CLI-UAL-0058](decisions/CLI-UAL-0058.md) | The reference readers check `--registry` against the token's `ChainEnv` (owner 2026-11-08) | current | yes |
| [CLI-UAL-0059](decisions/CLI-UAL-0059.md) | Controller decisions of the third sync with `ua-mtx-merge` (T20b, 2026-11-08) | current | no |
| [CLI-UAL-0060](decisions/CLI-UAL-0060.md) | The PQZ proof path (B) on the client, release 3h (owner 2026-11-09) | current | yes |
| [CLI-UAL-0061](decisions/CLI-UAL-0061.md) | Decisions of the fifth sync with `ua-mtx-merge` (T20b milestone 5, T20e, 2026-11-10) | current | no |
| [CLI-PQV-0001](decisions/CLI-PQV-0001.md) | `pqvault-core` signs and encrypts only through `ua-rs`; the SDK module is `pqvault`; the `scaas` build only | current | yes |
| [CLI-PQV-0002](decisions/CLI-PQV-0002.md) | A personal PqVault uses the same random-`K_e` wrap as a shared one; no seed-derived vault key | current | yes |
| [CLI-PQV-0003](decisions/CLI-PQV-0003.md) | PqVault metadata reduction; personal vaults under per-vault UAs | current | yes |
| [CLI-PQV-0004](decisions/CLI-PQV-0004.md) | PqVault client hardening: screen, clipboard, autofill on the exact host, auto-lock, no secret in logs | current | no |
| [CLI-PQV-0005](decisions/CLI-PQV-0005.md) | PqVault clients: no decryption oracle, RPC lists and rollback, honest limits told, files off chain | current | yes |
| [CLI-PQV-0006](decisions/CLI-PQV-0006.md) | Only a PQ-rooted 24-word seed owns a PqVault; classical-rooted seed sets are refused by name | current | yes |
| [CLI-PQV-0007](decisions/CLI-PQV-0007.md) | The PqVault passphrase: optional, on by default, combined with the KEM-unwrapped key; never stored | current | yes |
| [CLI-PQV-0008](decisions/CLI-PQV-0008.md) | PqVault migration to a new seed, and the UNAUDITED label until the audit | current | no |
| [CLI-PQV-0009](decisions/CLI-PQV-0009.md) | The PqVault key schedule's bytes, the per-vault UA's derivation and the index vault | current | no |
| [CLI-PQV-0010](decisions/CLI-PQV-0010.md) | The PqVault passphrase's mechanics: admin rekeys, the weakest-epoch rule, the parameters, a length minimum | current | no |
| [CLI-PQV-0011](decisions/CLI-PQV-0011.md) | PqVault clients trust what is verified and accepted: pending vaults, the signature chain, members' kinds, spread reads | current | no |
| [CLI-PQV-0012](decisions/CLI-PQV-0012.md) | `pqvault-core` holds key handles only and signs only under PqVault's app purpose; else its code stays inside the SDK | current | no |
| [CLI-PQV-0013](decisions/CLI-PQV-0013.md) | Owner ruling 2026-11-22: PqVault records are signed by a dedicated path in `ua-rs`; the generic app signing refuses them | current | yes |
| [CLI-PQV-0014](decisions/CLI-PQV-0014.md) | Controller calls of `pqvault-core` (plan V10, V10e), 2026-11-22 | current | no |
| [CLI-PQV-0015](decisions/CLI-PQV-0015.md) | Owner rulings 2026-11-22 on `pqvault-core`'s open points: KEM rotation, `msig` signing, the generated passphrase, biometrics, read spreading | current | yes |
| [CLI-PQV-0016](decisions/CLI-PQV-0016.md) | Owner rulings 2026-11-27 on the PqVault UI: the redacting item layer in `pqvault-core`, the secret table, TOTP, breach checks, autofill, offline reads | current | yes |
| [CLI-PQV-0017](decisions/CLI-PQV-0017.md) | Controller calls of the review of CLI-PQV-0016 H1–H3 and CLI-SDK-0036 in `pqvault-core`, 2026-11-27 | current | no |
| [CLI-PQV-0018](decisions/CLI-PQV-0018.md) | After the confirm, the call is sent on that confirm only within the reviewed quote; else a second confirm | current | yes |
| [CLI-PQV-0019](decisions/CLI-PQV-0019.md) | PqVault `file` items on Arweave before the pre-freeze tag; the item signed only after one gateway read passed | current | yes |
| [CLI-PQV-0020](decisions/CLI-PQV-0020.md) | Controller calls of PqVault `file` items on Arweave, 2026-11-28 | current | no |
| [CLI-UAL-0062](decisions/CLI-UAL-0062.md) | Owner rulings of the native round, 2026-11-17 | current | yes |
| [CLI-UAL-0063](decisions/CLI-UAL-0063.md) | Controller calls of the native round, 2026-11-17 | current | no |
| [CLI-UAL-0064](decisions/CLI-UAL-0064.md) | ANS-104 data items as `arbundles` builds them, and a per-file upload key, in `ua-rs` | current | no |
| [CLI-UAL-0065](decisions/CLI-UAL-0065.md) | The file object on Arweave: `ar://<id>`, power-of-two buckets, the read check | current | no |
| [CLI-UAL-0066](decisions/CLI-UAL-0066.md) | Falcon on wasm32 through falcon-rs's round-3 module, after every FN-DSA vector row passes | current | yes |
| [CLI-UAL-0067](decisions/CLI-UAL-0067.md) | Every exact `serde_json` pin is `=1.0.154` | current | no |

## 40. Clients — network crate (`scaas-rpc`)

The rules are in [clients/scaas-rpc.md](clients/scaas-rpc.md); the design is the [scaas-rpc spec](superpowers/specs/2026-11-17-scaas-rpc.md), reviewed by Fable on 2026-11-17 (findings F1–F28, I1–I3, all applied before any code).

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-RPC-0001](decisions/CLI-RPC-0001.md) | One network crate; no keys, no signing, no lane sends | current | yes |
| [CLI-RPC-0002](decisions/CLI-RPC-0002.md) | An endpoint is `{url, class, label, auth}`; the list keeps its order | current | no |
| [CLI-RPC-0003](decisions/CLI-RPC-0003.md) | An endpoint answers only for the configured chain | current | no |
| [CLI-RPC-0004](decisions/CLI-RPC-0004.md) | Failover: one endpoint answers a whole read; status reads stay on the first endpoint | current | yes |
| [CLI-RPC-0005](decisions/CLI-RPC-0005.md) | Strict majority: the same complete answer at the same block from ⌊n/2⌋ + 1 of the list | current | no |
| [CLI-RPC-0006](decisions/CLI-RPC-0006.md) | A read that feeds a decryption never rests on a discovered endpoint alone | current | yes |
| [CLI-RPC-0007](decisions/CLI-RPC-0007.md) | Every answer is bounded by length and depth before it is decoded | current | no |
| [CLI-RPC-0008](decisions/CLI-RPC-0008.md) | The same signed bytes to one or more endpoints; outcomes merged, never final | current | yes |
| [CLI-RPC-0009](decisions/CLI-RPC-0009.md) | A transaction ends only on facts from a decisive read at a final block | current | no |
| [CLI-RPC-0010](decisions/CLI-RPC-0010.md) | The scaas-node client sends named fields and reads the node's error contract by code | current | no |
| [CLI-RPC-0011](decisions/CLI-RPC-0011.md) | No URL, credential or request body in a log line or an error | current | no |
| [CLI-RPC-0012](decisions/CLI-RPC-0012.md) | `scaas-pqz-verifier` reads through the crate and gains the agreement option | current | yes |
| [CLI-RPC-0013](decisions/CLI-RPC-0013.md) | Arweave reads: a gateway list, the caller's check, every attachment read feeds a decryption | current | no |
| [CLI-RPC-0014](decisions/CLI-RPC-0014.md) | Arweave uploads: the same signed item to a bundler list, no keys, never final | current | no |
| [CLI-RPC-0050](decisions/CLI-RPC-0050.md) | Owner rulings on the `scaas-rpc` questions, 2026-11-17 | current | yes |

## 41. Clients — application SDK (`scaas-sdk`)

The rules are in [clients/scaas-sdk.md](clients/scaas-sdk.md); the design is the [scaas-sdk spec](superpowers/specs/2026-11-17-scaas-sdk.md) (Fable's review of 2026-11-17 applied, its §26).

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-SDK-0001](decisions/CLI-SDK-0001.md) | One crate is the only API apps call; it signs through `ua-rs`, talks through `scaas-rpc`, and holds no cryptography of its own | current | yes |
| [CLI-SDK-0002](decisions/CLI-SDK-0002.md) | Secrets never leave the SDK; apps hold references | current | yes |
| [CLI-SDK-0003](decisions/CLI-SDK-0003.md) | The keystore holds several seeds, each as vault v2 objects byte for byte, in one authenticated `scaas.keystore` container | current | yes |
| [CLI-SDK-0004](decisions/CLI-SDK-0004.md) | Seeds are made with 24 words; shorter imports carry a warning; passphrases are the user's | current | yes |
| [CLI-SDK-0005](decisions/CLI-SDK-0005.md) | A seed set derived from a classical key is marked classical-rooted and may carry every kind | current | yes |
| [CLI-SDK-0006](decisions/CLI-SDK-0006.md) | Seeds unlock and lock one by one; changes are re-sealed under the same data key; biometrics only gate | current | no |
| [CLI-SDK-0007](decisions/CLI-SDK-0007.md) | Every account names its seed; keys are derived as clientkeys derives them; passkeys sit beside seeds | current | yes |
| [CLI-SDK-0008](decisions/CLI-SDK-0008.md) | One entry point per signed struct and domain; the user reviews every field before it is signed; calls are decoded | current | yes |
| [CLI-SDK-0009](decisions/CLI-SDK-0009.md) | An operation is quoted and confirmed, written ahead, then sent to a gateway that takes it or relayed by the holder | current | no |
| [CLI-SDK-0010](decisions/CLI-SDK-0010.md) | The SDK is a reading layer under the seven requirements; a decryption failure never reaches a source; a verdict comes before a send | current | yes |
| [CLI-SDK-0011](decisions/CLI-SDK-0011.md) | The SDK is async on tokio and reports by subscription | current | no |
| [CLI-SDK-0012](decisions/CLI-SDK-0012.md) | Bindings are generated from the SDK's one API; an app links one Rust library | current | yes |
| [CLI-SDK-0013](decisions/CLI-SDK-0013.md) | Errors are named, stable codes; the layers below keep their names | current | no |
| [CLI-SDK-0014](decisions/CLI-SDK-0014.md) | The SDK has no `chat` module: `pqchat-core` is an app core above the SDK and takes the app's live Matrix client itself | current | yes |
| [CLI-SDK-0015](decisions/CLI-SDK-0015.md) | Chain profiles are the app's pinned data; the chain is asked, never assumed | current | no |
| [CLI-SDK-0016](decisions/CLI-SDK-0016.md) | EVM keys sign only built transactions; other native chains sign through one guarded entry | current | yes |
| [CLI-SDK-0017](decisions/CLI-SDK-0017.md) | The CLI `scaas` is a thin client of the SDK | current | no |
| [CLI-CMD-0001](decisions/CLI-CMD-0001.md) | A refusal of the CLI is a named code on stderr and a fixed exit code | current | no |
| [CLI-CMD-0002](decisions/CLI-CMD-0002.md) | The CLI's `--json` is the SDK's API, versioned by `Sdk::api_version()`'s minor | current | yes |
| [CLI-SDK-0018](decisions/CLI-SDK-0018.md) | An operation ends only on a chain fact | current | no |
| [CLI-SDK-0019](decisions/CLI-SDK-0019.md) | App cores sit above the SDK: they depend on it, it names none of them, one Rust library per app | current | yes |
| [CLI-SDK-0020](decisions/CLI-SDK-0020.md) | The `app_core` surface: key handles only, app record signing with named refusals; else the app core stays inside the SDK | current | no |
| [CLI-SDK-0021](decisions/CLI-SDK-0021.md) | `upload_file` / `fetch_file`: the free tier for the smallest bucket, the operator payer for the rest | current | no |
| [CLI-SDK-0030](decisions/CLI-SDK-0030.md) | Owner rulings of the SDK spec, 2026-11-11 to 2026-11-17 | current | yes |
| [CLI-SDK-0031](decisions/CLI-SDK-0031.md) | Controller calls of the SDK spec, 2026-11-17 | current | no |
| [CLI-SDK-0032](decisions/CLI-SDK-0032.md) | `sdk-complete` is done only when every listed chain has node, signing, `scaas-rpc` and SDK support | current | yes |
| [CLI-SDK-0033](decisions/CLI-SDK-0033.md) | Controller calls of the done rule, 2026-11-21 | current | no |
| [CLI-UPR-0001](decisions/CLI-UPR-0001.md) | "Profile" on screen and `UserProfile` in code; a chain's pinned data is a "chain profile" | current | yes |
| [CLI-UPR-0002](decisions/CLI-UPR-0002.md) | User profiles live in the SDK layer and every client uses them | current | yes |
| [CLI-UPR-0003](decisions/CLI-UPR-0003.md) | A machine holds many profiles, each its own data directory | current | yes |
| [CLI-UPR-0004](decisions/CLI-UPR-0004.md) | Each profile is protected separately; opening one unlocks nothing of another | current | yes |
| [CLI-UPR-0005](decisions/CLI-UPR-0005.md) | A first run with no profile creates "default"; its passphrase is asked at its first secret | current | yes |
| [CLI-UPR-0006](decisions/CLI-UPR-0006.md) | A profile is open in at most one instance; instances of different profiles meet only over the network | current | yes |
| [CLI-UPR-0007](decisions/CLI-UPR-0007.md) | Switching locks the current profile as a seed lock does, then opens the other | current | yes |
| [CLI-UPR-0008](decisions/CLI-UPR-0008.md) | The profile list shows names only; a hidden profile opens only by typing its name | current | yes |
| [CLI-UPR-0009](decisions/CLI-UPR-0009.md) | A profile's id is a UUIDv7 | current | yes |
| [CLI-UPR-0010](decisions/CLI-UPR-0010.md) | The profile id is stable, names the directory and never leaves the device | current | no |
| [CLI-UPR-0011](decisions/CLI-UPR-0011.md) | One profile root; an index of ids and names only; a one-time move into "default" | current | no |
| [CLI-UPR-0012](decisions/CLI-UPR-0012.md) | A profile's items are sealed under its own data key, wrapped by Argon2id of its passphrase | current | no |
| [CLI-UPR-0013](decisions/CLI-UPR-0013.md) | A hidden profile is found by trying every unlisted directory, padded, with one error; it is not deniable on disk | current | no |
| [CLI-UPR-0014](decisions/CLI-UPR-0014.md) | The instance lock is an OS advisory lock held for the open profile's life | current | no |
| [CLI-UPR-0015](decisions/CLI-UPR-0015.md) | Profile lifecycle: journaled create, typed-name delete by tombstone with a backup reminder, delete of a locked profile | current | no |
| [CLI-UPR-0016](decisions/CLI-UPR-0016.md) | Clients open a profile by name, a hidden one only through a prompt | current | no |
| [CLI-UPR-0017](decisions/CLI-UPR-0017.md) | A whole profile exports and imports as one sealed file | current | yes |
| [CLI-UPR-0018](decisions/CLI-UPR-0018.md) | The export file holds no id, so an import is always a new profile; sealed in pinned chunks; nothing is written before it validates | current | no |
| [CLI-UPR-0019](decisions/CLI-UPR-0019.md) | The sealed store: AES-256-GCM-SIV with a random nonce per seal, framed associated data, HMAC file names and an anchored manifest | current | no |
| [CLI-UPR-0020](decisions/CLI-UPR-0020.md) | No crash loses a profile: re-seal by generation and journal, root work under the root lock, delete by tombstone | current | no |
| [CLI-UPR-0021](decisions/CLI-UPR-0021.md) | KDF bounds per field and per device; `p` is fixed; a cost the device cannot pay is named | current | no |
| [CLI-UPR-0022](decisions/CLI-UPR-0022.md) | The profile layer fits the SDK: its own config, its own `Sdk`, named store errors, a sealed size bound, stores for app cores | current | no |
| [CLI-UPR-0023](decisions/CLI-UPR-0023.md) | Platform unlock on a shared OS account is an accepted risk; each seed and each imported secret key may carry its own passphrase, never opened by platform unlock | current | yes |
| [CLI-UPR-0024](decisions/CLI-UPR-0024.md) | The key lock: an imported key under its own passphrase, opened only by typing it; what a platform unlock leaves readable is stated | current | no |
| [CLI-UPR-0025](decisions/CLI-UPR-0025.md) | A re-seal holds the profile's exclusive store write lock for its whole run; no write is lost | current | no |
| [CLI-UPR-0026](decisions/CLI-UPR-0026.md) | A settings change that could weaken the profile needs the profile passphrase typed | current | no |
| [CLI-UPR-0027](decisions/CLI-UPR-0027.md) | An import is two calls: a preview of everything in the file, then the import of the user's choices | current | no |
| [CLI-UPR-0028](decisions/CLI-UPR-0028.md) | The anchor is compared as the keystore's: ahead is a crash and the anchor follows; below, or another hash at the same revision, is a rollback | current | no |
| [CLI-UPR-0029](decisions/CLI-UPR-0029.md) | The Matrix store key is a sealed item of the user profile, not an OS secret-storage item | current | yes |
| [CLI-UPR-0030](decisions/CLI-UPR-0030.md) | On mobile the profile root is excluded from cloud backup and device transfer; the export is the only move | current | yes |
| [CLI-SDK-0035](decisions/CLI-SDK-0035.md) | One `SignReview` model in the SDK, from descriptors compiled into it; third-party descriptors pinned by hash; simulation as supporting evidence only | current | yes |
| [CLI-SDK-0036](decisions/CLI-SDK-0036.md) | An app core signs a record only after the user's confirm | current | yes |
| [CLI-SDK-0037](decisions/CLI-SDK-0037.md) | scaas-app in the browser: one signer, typed EOA messages only, the top frame, bridge mode first, the passkey residual accepted | current | yes |
| [CLI-UPR-0031](decisions/CLI-UPR-0031.md) | Each profile has its own Matrix: its logins, session, store, crypto keys and device id; nothing Matrix-side is shared between profiles | superseded | yes |
| [CLI-UPR-0032](decisions/CLI-UPR-0032.md) | scaas-app's default build links `ua-rs` only with the profile-crypto features; no signing code is compiled into it | current | yes |
| [CLI-QR-0001](decisions/CLI-QR-0001.md) | One QR format in the crate `scaas-qr`: a format core with no image library and no SDK, and an image layer for symbols and image files | current | yes |
| [CLI-QR-0002](decisions/CLI-QR-0002.md) | Four payload kinds in one typed, versioned, chain-bound format: canonical bytes `SQ ‖ 0x01 ‖` a deterministic CBOR map, and the `scaas:` URI of the same bytes | current | no |
| [CLI-QR-0003](decisions/CLI-QR-0003.md) | Every QR decode is bounded by length and depth before it allocates, and refuses by name | current | no |
| [CLI-QR-0004](decisions/CLI-QR-0004.md) | A payload too large for one QR is split by meaning: a complete info QR first, signature QRs bound to it, the digest rebuilt and the signature verified before any submit | current | yes |
| [CLI-QR-0005](decisions/CLI-QR-0005.md) | Proofs and ciphertexts travel as bulk pinned by `keccak256` in the info part: animated with a fountain code up to 72 fragments, by another channel above | current | no |
| [CLI-QR-0006](decisions/CLI-QR-0006.md) | Export as PNG or SVG for one QR, as a numbered PNG set or an animated APNG for several, as a text file; import from text, image files and the camera | current | yes |
| [CLI-QR-0007](decisions/CLI-QR-0007.md) | A scanned QR is untrusted: never signed on scan, reviewed and quoted in full, chain mismatch refused, expiry shown and capped, replay as the contracts rule, nothing decrypted, no secret in any payload, `link` only in its own flow | current | no |
| [CLI-QR-0008](decisions/CLI-QR-0008.md) | QR vectors in `smartcontracts/vectors/qr/`, generated by clientkeys and read by `scaas-qr` and the SDK | current | yes |
| [CLI-SDK-0038](decisions/CLI-SDK-0038.md) | Proposal, not ruled: before the holder confirms a confidential operation, no request in any layer depends on the preview | open | no |
| [CLI-SDK-0039](decisions/CLI-SDK-0039.md) | The Zether pool's calls: one entry point per operation, a scan that says nothing of the wallet, a prepare that binds what was confirmed | current | no |
| [CLI-SDK-0040](decisions/CLI-SDK-0040.md) | A preview of a decrypting operation shows in no request and leaves nothing behind | current | no |
| [CLI-SDK-0041](decisions/CLI-SDK-0041.md) | An `msig` signs a DEX order in the forms a token's registry verifies today: a `UATradeOrder` and a `LiquidityOrder` of SCaaS inputs | current | no |
| [CLI-SDK-0042](decisions/CLI-SDK-0042.md) | A `prepare` that proves refuses an operation above a gas cap before the decryption and the proof, from the gas row of its shape | current | no |
| [CLI-SDK-0043](decisions/CLI-SDK-0043.md) | One reader for both carriers of an invoice: bounded, asking nothing, never answering a signature as valid | current | no |
| [CLI-SDK-0044](decisions/CLI-SDK-0044.md) | Text in an invoice is data: bounded bytes, not interpreted, not followed | current | no |
| [CLI-SDK-0045](decisions/CLI-SDK-0045.md) | The builder of an invoice's carrier writes only what was issued | current | no |
| [CLI-SDK-0046](decisions/CLI-SDK-0046.md) | An invoice is checked without a read first; the token's read is made only when the user goes on to pay, and tells a watching payee that the invoice was opened | current | no |
| [CLI-SDK-0047](decisions/CLI-SDK-0047.md) | Making a seller's invoice tells a node nothing of the sale | current | no |

## 42. Clients — terminal UI (`scaas-tui`)

The rules are in [clients/scaas-tui.md](clients/scaas-tui.md); the design is the [scaas-tui spec](superpowers/specs/2026-11-17-scaas-tui.md), a frame whose parts that wait on unsettled SDK sections are marked (its §15), with open points in its §16 (Q-T2, Q-T5, Q-T6 and Q-T7 answered on 2026-11-24) and Fable's review of 2026-11-17 applied (its §18). Owner entries carry the owner's words only; the controller's means and proposals have entries of their own (Fable U14).

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-SDK-0034](decisions/CLI-SDK-0034.md) | Before signing, the SDK checks that the target's registry generation knows every derived UA named | current | yes |
| [CLI-TUI-0001](decisions/CLI-TUI-0001.md) | The TUI is a thin front-end over `scaas-sdk`, for SCaaS only | current | yes |
| [CLI-TUI-0002](decisions/CLI-TUI-0002.md) | The signing screen shows every named field before anything is signed | current | yes |
| [CLI-TUI-0003](decisions/CLI-TUI-0003.md) | Every write starts from a user action; operation states and their ends are the SDK's | current | no |
| [CLI-TUI-0004](decisions/CLI-TUI-0004.md) | No secret on screen, in scrollback, on the clipboard or in a log | current | yes |
| [CLI-TUI-0005](decisions/CLI-TUI-0005.md) | Text the TUI did not write is drawn through an allow-list, typed so no screen can skip it | current | no |
| [CLI-TUI-0006](decisions/CLI-TUI-0006.md) | The user may add named endpoints; the TUI discovers none and shows no full URL | current | no |
| [CLI-TUI-0007](decisions/CLI-TUI-0007.md) | Every screen works by keyboard alone, without colour and on a plain terminal | current | no |
| [CLI-TUI-0008](decisions/CLI-TUI-0008.md) | Confirm is a deliberate key at a settled prompt, after every line of this review and this quote was drawn | current | no |
| [CLI-TUI-0009](decisions/CLI-TUI-0009.md) | After confirm a payment has two outcomes only, nothing signed or an activity row; a UA registration has further ones; a second operation on a busy lane or `payNo` is blocked | current | no |
| [CLI-TUI-0010](decisions/CLI-TUI-0010.md) | A panic, or `Internal` from the SDK, ends the process after the terminal is restored | current | no |
| [CLI-TUI-0011](decisions/CLI-TUI-0011.md) | Release profiles are integrity-pinned; a profile file from the command line exists only in a development build, under a banner | current | no |
| [CLI-TUI-0012](decisions/CLI-TUI-0012.md) | Fee and gas caps come from the build, may be lowered and never raised, and are shown on the quote | current | no |
| [CLI-TUI-0013](decisions/CLI-TUI-0013.md) | The one native key is an EVM payer key, through the SDK | current | yes |
| [CLI-TUI-0014](decisions/CLI-TUI-0014.md) | The clipboard holds public values only, and only when the user turns it on | current | yes |
| [CLI-TUI-0015](decisions/CLI-TUI-0015.md) | A seed's words are revealed only after the user types `reveal`, with a warning where the screen may be recorded | current | yes |
| [CLI-TUI-0016](decisions/CLI-TUI-0016.md) | The means that keep secrets off the terminal | current | no |
| [CLI-TUI-0017](decisions/CLI-TUI-0017.md) | The build and the process hold the TUI to the SDK's surface | current | no |
| [CLI-TUI-0018](decisions/CLI-TUI-0018.md) | Two key maps, `basic` by default and `vim` as an option; no prefix keys | current | yes |
| [CLI-TUI-0019](decisions/CLI-TUI-0019.md) | The view-model link: the TUI pins a scaas-app commit and replays its fixtures; Qt keeps the C ABI and JSON | current | yes |
| [CLI-TUI-0030](decisions/CLI-TUI-0030.md) | Owner rulings of the TUI spec, 2026-11-09 to 2026-11-17 | current | yes |
| [CLI-TUI-0031](decisions/CLI-TUI-0031.md) | Owner rulings of 2026-11-26: public topics in the TUI, read and write; TreeKEM mode 1 sessions now | current | yes |
| [CLI-TUI-0032](decisions/CLI-TUI-0032.md) | Owner rulings of 2026-11-28: the B3 PTY and end-to-end acceptance | current | yes |
| [CLI-TUI-0033](decisions/CLI-TUI-0033.md) | Gas-fee accounts: native accounts the user names to pay the gas of the user's transactions; optional, several a chain, one list for a chain family | current | yes |
| [CLI-TUI-0034](decisions/CLI-TUI-0034.md) | The means of gas-fee accounts: two lists of key references in the client's own configuration, the payer field's order, one payer an operation | current | no |
| [CLI-TUI-0035](decisions/CLI-TUI-0035.md) | The anonymity pools in the end-user clients: five screens, one figure of spendable notes, scans on the user's request, no notification | current | yes |
| [CLI-TUI-0036](decisions/CLI-TUI-0036.md) | The taxed confidential payment in the end-user clients: four routes on their own screens, no choice made for the user, lists read on request, no act after a match | current | no |
| [CLI-TUI-0037](decisions/CLI-TUI-0037.md) | A request that follows a read opens on the client's clock, never at the read's return | current | no |

## 43. Clients — chat app core (`pqchat-core`)

The rules are in [clients/pqchat-core.md](clients/pqchat-core.md); the design is the [pqchat-core spec](superpowers/specs/2026-11-17-pqchat-core.md) (Fable's review of 2026-11-17 applied, its §14), the plan its [build plan](superpowers/plans/2026-11-17-pqchat-core.md). The protocol stays normative in [contracts/pqchat.md](contracts/pqchat.md) and the UA-7 spec.

| Id | Title | Status | Owner |
|---|---|---|---|
| [CLI-PQC-0001](decisions/CLI-PQC-0001.md) | `pqchat-core` is an app core above `scaas-sdk`: it depends on the SDK and on the app's Matrix client, and the SDK names no chat | current | yes |
| [CLI-PQC-0002](decisions/CLI-PQC-0002.md) | This round's scope: 1:1 first, groups correct; Matrix and chain stores; public topics; no calls, attachments, HCS, Waku or libp2p | current | no |
| [CLI-PQC-0003](decisions/CLI-PQC-0003.md) | Secrets stay below the SDK: key handles only, only decrypted plaintext leaves | current | no |
| [CLI-PQC-0004](decisions/CLI-PQC-0004.md) | No blind signing: PqChat records only through the SDK's named, typed PqChat entries, never a digest, never the generic app signing call | current | no |
| [CLI-PQC-0005](decisions/CLI-PQC-0005.md) | The Matrix store is the app's live Matrix client; a PqChat session is never a Matrix room to the user | current | yes |
| [CLI-PQC-0006](decisions/CLI-PQC-0006.md) | Every message to every listed message store; a session with a store the crate does not implement cannot send | current | no |
| [CLI-PQC-0007](decisions/CLI-PQC-0007.md) | Every record read is checked; a failure is dropped silently; nothing sent depends on whether anything opened | current | yes |
| [CLI-PQC-0008](decisions/CLI-PQC-0008.md) | A session is pending until its user accepts it; before that, no network call and no write derived from its wraps or `sealedInfo` | current | no |
| [CLI-PQC-0009](decisions/CLI-PQC-0009.md) | Recovery from contract state alone; the local store is a cache with no secret and no source of truth | current | yes |
| [CLI-PQC-0010](decisions/CLI-PQC-0010.md) | An envelope that arrives while the seed is locked is kept and processed at unlock: never dropped, never answered | current | no |
| [CLI-PQC-0011](decisions/CLI-PQC-0011.md) | The crate reproduces clientkeys' PqChat rows: the bytes that cross the SDK boundary in its tests, the secrets between in `ua-rs`'s | current | no |
| [CLI-PQC-0012](decisions/CLI-PQC-0012.md) | A real-crypto end-to-end run is a gate of the crate | current | yes |
| [CLI-PQC-0013](decisions/CLI-PQC-0013.md) | Every read that chooses an encryption key, a recipient or an epoch, or feeds a decryption, is a trusted read | current | no |
| [CLI-PQC-0014](decisions/CLI-PQC-0014.md) | No skipped message key is kept; a verified message is read at any counter up to 2^20 steps past the nearest held chain position | current | no |
| [CTR-CHAT-0025](decisions/CTR-CHAT-0025.md) | PqChatSession carries uint8 groupMode, fixed at creation; this release accepts 0 only | current | yes |
| [CTR-CHAT-0024](decisions/CTR-CHAT-0024.md) | A member may hold several KEM keys in an epoch: members sorted by `(ua, keyId)`, at most 8 per UA | current | yes |
| [CLI-PQC-0015](decisions/CLI-PQC-0015.md) | On an `sstore2` home every control-plane record the crate uses counts only with its author's kept signature | current | yes |
| [CLI-PQC-0016](decisions/CLI-PQC-0016.md) | Strict majority for the control-plane reads is an explicit option, never forced | current | yes |
| [CLI-PQC-0017](decisions/CLI-PQC-0017.md) | A tree session's epoch keys come from replay; tree secrets stay in `ua-rs`; committer secrets derive from the KEM seed | current | yes |
| [CLI-PQC-0018](decisions/CLI-PQC-0018.md) | Public topics on the client: relayed writes by default, local drafts, window sorts and the fold; time and batch views for the next `PqChat` release | current | yes |
| [CLI-PQC-0021](decisions/CLI-PQC-0021.md) | `pqchat-core`'s sign after confirm, relayed topic writes, window sorts and the pinned `contentHash`: the client's calls | current | no |
| [NODE-GW-0009](decisions/NODE-GW-0009.md) | Door A takes the six signed `PqChat` topic records | current | no |
| [CLI-PQC-0019](decisions/CLI-PQC-0019.md) | Chat in the front-ends: Matrix rooms and PqChat sessions as two row kinds, private Matrix defaults, PqChat pushes on opt-in, chat in the web build later | current | yes |
| [CLI-PQC-0020](decisions/CLI-PQC-0020.md) | `scaas-matrix`: one Matrix client crate in this repository, one client per open user profile | current | yes |
| [CLI-MTX-0001](decisions/CLI-MTX-0001.md) | `scaas-matrix` depends on matrix-sdk and the trait-only crate `pqchat-transport`, never on the SDK or `pqchat-core` | current | no |
| [CLI-MTX-0002](decisions/CLI-MTX-0002.md) | One `scaas-matrix` client per profile directory, under an OS file lock | current | no |
| [CLI-MTX-0003](decisions/CLI-MTX-0003.md) | The Matrix store key comes from the caller and stays in memory | current | no |
| [CLI-MTX-0004](decisions/CLI-MTX-0004.md) | The Matrix session is kept in the encrypted store; the homeserver URL is `https` | current | no |
| [CLI-MTX-0005](decisions/CLI-MTX-0005.md) | `scaas-matrix` defaults: private receipts, no typing, no presence; nothing ephemeral in a PqChat room | current | no |
| [CLI-MTX-0006](decisions/CLI-MTX-0006.md) | Matrix rooms and PqChat rooms apart in `scaas-matrix` | current | no |
| [CLI-MTX-0007](decisions/CLI-MTX-0007.md) | `scaas-matrix` encryption: encrypted direct rooms, SAS, cross-signing, backup off | current | no |
| [CLI-MTX-0008](decisions/CLI-MTX-0008.md) | `scaas-matrix` push: no pusher by default, `event_id_only`, none for a hidden profile | current | no |
| [CLI-MTX-0009](decisions/CLI-MTX-0009.md) | `scaas-matrix` bounds its own decodes and queues | current | no |
| [CLI-MTX-0010](decisions/CLI-MTX-0010.md) | `scaas-matrix`'s `MatrixTransport` rides the profile's one client | current | no |
| [CLI-MTX-0011](decisions/CLI-MTX-0011.md) | `scaas-matrix` is native first; the web build later on IndexedDB | current | no |
| [CLI-MTX-0012](decisions/CLI-MTX-0012.md) | `scaas-matrix`'s errors are named and carry nothing secret | current | no |
| [CLI-PQC-0030](decisions/CLI-PQC-0030.md) | Owner rulings for `pqchat-core`, 2026-11-17 | current | yes |
| [CLI-PQC-0031](decisions/CLI-PQC-0031.md) | Coordinator and controller calls of the `pqchat-core` spec, 2026-11-17 | current | no |
| [CLI-PQC-0032](decisions/CLI-PQC-0032.md) | A flat session on a chain with a per-transaction gas cap holds at most 64 member keys | current | yes |
| [CLI-PQC-0033](decisions/CLI-PQC-0033.md) | The user chooses the chain of a PqChat session and the chain of its messages; the same chain by default; a test chain as any other; on EVM a message is in contract state or SSTORE2 | current | yes |
| [CLI-PQC-0034](decisions/CLI-PQC-0034.md) | The means of the chat's chain choice: two chain fields, the two store entries, no warning and no question, the payer by the write's chain | current | no |

## 44. Integration — ERP

| Id | Title | Status | Owner |
|---|---|---|---|
| [INT-ERP-0001](decisions/INT-ERP-0001.md) | 0024 h cooling-off for new receiving wallets | current | no |
| [INT-ERP-0002](decisions/INT-ERP-0002.md) | Custodial partner payer wallet needs license_ref | current | no |
| [INT-ERP-0003](decisions/INT-ERP-0003.md) | Contract wallets: ERP defers to node simulation | current | no |
| [INT-ERP-0004](decisions/INT-ERP-0004.md) | MandateWallet deployed outside the ERP | current | no |
| [INT-ERP-0005](decisions/INT-ERP-0005.md) | Outbox call jobs immutable, operator read-only | current | no |
| [INT-ERP-0006](decisions/INT-ERP-0006.md) | Portal terms fee NONE, relayer restricted | current | no |
| [INT-ERP-0007](decisions/INT-ERP-0007.md) | No FX: token currency equals order currency | current | no |
| [INT-ERP-0008](decisions/INT-ERP-0008.md) | ERP-held env: custody dev-only, OpenSSL | current | no |
| [INT-ERP-0009](decisions/INT-ERP-0009.md) | Journal per (company, token); drift A and C | current | no |
| [INT-ERP-0010](decisions/INT-ERP-0010.md) | ERP family-aware addresses and signed ops | current | no |
| [INT-ERP-0011](decisions/INT-ERP-0011.md) | ERP confidential requests, disclosure reconciliation, audit keys | current | yes |
| [INT-ERP-0012](decisions/INT-ERP-0012.md) | ERP mirrors markets and books DEX fees | current | yes |
| [INT-ERP-0013](decisions/INT-ERP-0013.md) | ERP verifies ED25519 for long-zero payers | current | no |
| [INT-ERP-0014](decisions/INT-ERP-0014.md) | ERP verifies G… ed25519 via OpenSSL | current | no |
| [INT-ERP-0015](decisions/INT-ERP-0015.md) | Bus scope is a per-tenant client setting | current | yes |
| [INT-ERP-0016](decisions/INT-ERP-0016.md) | One node per company and chain | current | no |
| [INT-ERP-0017](decisions/INT-ERP-0017.md) | Client kills locally only if never pushed | current | no |
| [INT-ERP-0018](decisions/INT-ERP-0018.md) | Client push and sync cadence | current | no |
| [INT-ERP-0019](decisions/INT-ERP-0019.md) | Client halts sync on store change | current | no |
| [INT-ERP-0020](decisions/INT-ERP-0020.md) | Client status latency bounds | open | no |
| [INT-ERP-0021](decisions/INT-ERP-0021.md) | ERP Sui verify follows lesson L9 | current | no |
| [INT-ERP-0022](decisions/INT-ERP-0022.md) | Client holds salts; chain only commitments | current | yes |
| [INT-ERP-0023](decisions/INT-ERP-0023.md) | Commitment and Merkle formats | current | no |
| [INT-ERP-0024](decisions/INT-ERP-0024.md) | Per-subject DEK; erasure destroys it | current | no |
| [INT-ERP-0025](decisions/INT-ERP-0025.md) | References carry no personal data | current | no |
| [INT-ERP-0026](decisions/INT-ERP-0026.md) | Disclosure is opening a commitment | current | no |
| [INT-ERP-0027](decisions/INT-ERP-0027.md) | Payment mode is configuration, not hard-coded | current | yes |

<!-- example:odoo -->

## 45. Integration — example connector

| Id | Title | Status | Owner |
|---|---|---|---|
| [INT-ODOO-0001](decisions/INT-ODOO-0001.md) | Deploy job precedes pay via prerequisite | current | no |
| [INT-ODOO-0002](decisions/INT-ODOO-0002.md) | Owner-call nonce from mined jobs | current | no |
| [INT-ODOO-0003](decisions/INT-ODOO-0003.md) | First key registered with HMAC challenge | current | no |
| [INT-ODOO-0004](decisions/INT-ODOO-0004.md) | Deploy job only for payer own account | current | no |
| [INT-ODOO-0005](decisions/INT-ODOO-0005.md) | Payment addon depends on account_payment | current | no |
| [INT-ODOO-0006](decisions/INT-ODOO-0006.md) | No idempotency addon; natural UNIQUE keys | current | no |
| [INT-ODOO-0007](decisions/INT-ODOO-0007.md) | Odoo addon split, no account addon | current | yes |
| [INT-ODOO-0008](decisions/INT-ODOO-0008.md) | Odoo verifies ECDSA signatures itself | current | no |
| [INT-ODOO-0009](decisions/INT-ODOO-0009.md) | Portal pay button calls model facade | current | no |
| [INT-ODOO-0010](decisions/INT-ODOO-0010.md) | Portal pays confirmed orders only | current | no |
| [INT-ODOO-0011](decisions/INT-ODOO-0011.md) | One receiving-company seam; platform company | current | no |
| [INT-ODOO-0012](decisions/INT-ODOO-0012.md) | Late Matched after restore debits Odoo book | current | no |
| [INT-ODOO-0013](decisions/INT-ODOO-0013.md) | Odoo stores UAs as addresses | current | no |
| [INT-ODOO-0014](decisions/INT-ODOO-0014.md) | Key registration is not the addon's job | current | yes |
| [INT-ODOO-0080](decisions/INT-ODOO-0080.md) | Host company configuration parameter | superseded | no |

<!-- /example -->

## <a id="alias-index"></a>46. Alias index

<!-- BEGIN alias-index (generated by scripts/docs_check.py --write) -->
| Old id | New id(s) | Status |
|---|---|---|
| APP:Q1 | [CLI-APP-0007](decisions/CLI-APP-0007.md) | superseded |
| APP:Q2 | [CLI-APP-0021](decisions/CLI-APP-0021.md) | current |
| APP:Q3 | [CLI-APP-0016](decisions/CLI-APP-0016.md) | current |
| CR-ADW-1 | [CTR-ACC-0007](decisions/CTR-ACC-0007.md) | current |
| CR-ADW-2 | [NET-HED-0003](decisions/NET-HED-0003.md) | current |
| CR-ADW-3 | [CLI-SGN-0007](decisions/CLI-SGN-0007.md) | current |
| CR-ADW-4 | [CLI-SGN-0008](decisions/CLI-SGN-0008.md) | current |
| CR-PD-1 | [INT-ERP-0005](decisions/INT-ERP-0005.md)(a/b), [NODE-JOB-0001](decisions/NODE-JOB-0001.md)(c) | current (split) |
| CR-PD-2 | [NODE-IDX-0001](decisions/NODE-IDX-0001.md) | current |
| CR-PD-3 | [NODE-GW-0001](decisions/NODE-GW-0001.md) | current |
| CR-PD-4 | [CTR-MTX-0004](decisions/CTR-MTX-0004.md)(issuer), [NET-ALL-0001](decisions/NET-ALL-0001.md)(pruning), [NODE-STO-0001](decisions/NODE-STO-0001.md)(node) | current (split) |
| CR-PD-5 | [NODE-LANE-0002](decisions/NODE-LANE-0002.md) | current |
| CR-PD-6 | [NET-EVM-0002](decisions/NET-EVM-0002.md) | current |
| CR-R3-1 | [NET-ALL-0004](decisions/NET-ALL-0004.md)(grammar), [NET-COS-0003](decisions/NET-COS-0003.md)(cosmos-binding), [NET-COS-0081](decisions/NET-COS-0081.md)(cosmos-address) | current/superseded (split) |
| CR-R3-2 | [NODE-IDX-0001](decisions/NODE-IDX-0001.md) | current |
| CR-R3-3 | [NET-SOR-0009](decisions/NET-SOR-0009.md)(rule), [NET-SOR-0080](decisions/NET-SOR-0080.md)(error-name) | current/superseded (split) |
| CR-R3-4 | [NET-SOL-0001](decisions/NET-SOL-0001.md) | current |
| CR-R3-5 | [NET-SUI-0002](decisions/NET-SUI-0002.md) | current |
| CR-R3-6 | [NET-ALL-0005](decisions/NET-ALL-0005.md) | current |
| CR-R3-7 | [NET-TON-0002](decisions/NET-TON-0002.md) | current |
| CR-R3-8 | [NET-ALL-0001](decisions/NET-ALL-0001.md)(pruning), [NODE-STO-0001](decisions/NODE-STO-0001.md)(node) | current (split) |
| CR-R3-9 | [NET-TON-0003](decisions/NET-TON-0003.md) | current |
| CR-R3-10 | [NET-COS-0004](decisions/NET-COS-0004.md) | current |
| CR-R3-11 | [CTR-GEN-0002](decisions/CTR-GEN-0002.md) | current |
| CR-WSF-1 | [NET-ALL-0023](decisions/NET-ALL-0023.md) | current |
| CR-WSF-2 | [NET-HED-0015](decisions/NET-HED-0015.md) | current |
| MESH:I1 | [NODE-MESH-0004](decisions/NODE-MESH-0004.md) | current |
| MESH:I2 | [NODE-MESH-0004](decisions/NODE-MESH-0004.md) | current |
| MESH:I3 | [NODE-MESH-0004](decisions/NODE-MESH-0004.md) | current |
| MESH:I4 | [NODE-MESH-0014](decisions/NODE-MESH-0014.md) | current |
| NI:I1 | [NODE-JOB-0015](decisions/NODE-JOB-0015.md) | open |
| NI:I2 | [NODE-STO-0008](decisions/NODE-STO-0008.md) | open |
| NI:I3 | [NODE-JOB-0016](decisions/NODE-JOB-0016.md) | open |
| NI:I4 | [INT-ERP-0020](decisions/INT-ERP-0020.md) | open |
| NI:I5 | [NODE-JOB-0017](decisions/NODE-JOB-0017.md) | open |
| NI:I6 | [NODE-IDX-0006](decisions/NODE-IDX-0006.md) | current |
| NI:I7 | [NODE-STO-0009](decisions/NODE-STO-0009.md) | open |
| NI:I8 | [NODE-ADM-0009](decisions/NODE-ADM-0009.md)(last-admin), [NODE-JOB-0018](decisions/NODE-JOB-0018.md)(tombstones), [NODE-LANE-0021](decisions/NODE-LANE-0021.md)(outer-tx) | open (split) |
| R1 | [ARCH-POS-0080](decisions/ARCH-POS-0080.md) | superseded |
| R2 | [CTR-MTX-0001](decisions/CTR-MTX-0001.md)(op), [CTR-MTX-0080](decisions/CTR-MTX-0080.md)(cost) | current/superseded (split) |
| R3 | [CTR-DEX-0080](decisions/CTR-DEX-0080.md) | superseded |
| R4 | [CTR-TOK-0080](decisions/CTR-TOK-0080.md) | superseded |
| R5 | [CTR-MTX-0002](decisions/CTR-MTX-0002.md) | current |
| R6 | [NODE-JOB-0080](decisions/NODE-JOB-0080.md) | superseded |
| R6-1 | [NET-HED-0008](decisions/NET-HED-0008.md) | current |
| R6-2 | [NET-HED-0009](decisions/NET-HED-0009.md) | current |
| R6-3 | [INT-ERP-0013](decisions/INT-ERP-0013.md) | current |
| R6-4 | [NET-HED-0010](decisions/NET-HED-0010.md) | current |
| R6-5 | [NET-HED-0080](decisions/NET-HED-0080.md) | superseded |
| R6-6 | [NET-HED-0011](decisions/NET-HED-0011.md) | current |
| R6-7 | [NET-HED-0005](decisions/NET-HED-0005.md) | current |
| R6-8 | [NET-HED-0006](decisions/NET-HED-0006.md) | current |
| R6-9 | [NET-HED-0007](decisions/NET-HED-0007.md) | current |
| R6-10 | [NET-HED-0012](decisions/NET-HED-0012.md) | current |
| R6-11 | [NET-HED-0013](decisions/NET-HED-0013.md) | current |
| R7 | [INT-ODOO-0006](decisions/INT-ODOO-0006.md) | current |
| R8 | [INT-ODOO-0007](decisions/INT-ODOO-0007.md) | current |
| R8-1 | [NET-SOR-0002](decisions/NET-SOR-0002.md) | current |
| R8-2 | [NET-SOR-0003](decisions/NET-SOR-0003.md) | current |
| R8-3 | [NET-SOR-0005](decisions/NET-SOR-0005.md) | current |
| R8-4 | [NET-SOR-0006](decisions/NET-SOR-0006.md) | current |
| R8-5 | [NET-SOR-0007](decisions/NET-SOR-0007.md) | current |
| R8-6 | [INT-ERP-0014](decisions/INT-ERP-0014.md) | current |
| R8-7 | [NET-SOR-0008](decisions/NET-SOR-0008.md) | current |
| R8-8 | [NET-SOR-0004](decisions/NET-SOR-0004.md) | current |
| R8-9 | [NET-SOR-0009](decisions/NET-SOR-0009.md) | current |
| R8-10 | [NET-SOR-0010](decisions/NET-SOR-0010.md) | current |
| R8-11 | [NET-SOR-0011](decisions/NET-SOR-0011.md) | current |
| R8-12 | [NET-SOR-0012](decisions/NET-SOR-0012.md) | current |
| R8-13 | [NET-SOR-0013](decisions/NET-SOR-0013.md) | current |
| R8-14 | [NET-SOR-0014](decisions/NET-SOR-0014.md) | current |
| R8-15 | [NET-SOR-0015](decisions/NET-SOR-0015.md) | current |
| R9 | [CTR-MTX-0003](decisions/CTR-MTX-0003.md)(lane), [CTR-MTX-0081](decisions/CTR-MTX-0081.md)(pay-once) | current/superseded (split) |
| R9-1 | [NET-COS-0080](decisions/NET-COS-0080.md) | superseded |
| R9-2 | [NET-COS-0005](decisions/NET-COS-0005.md) | current |
| R9-3 | [NET-COS-0006](decisions/NET-COS-0006.md) | current |
| R9-4 | [NET-COS-0007](decisions/NET-COS-0007.md) | current |
| R9-5 | [NET-COS-0008](decisions/NET-COS-0008.md) | current |
| R9-6 | [NET-COS-0009](decisions/NET-COS-0009.md) | current |
| R9-7 | [NET-COS-0010](decisions/NET-COS-0010.md) | current |
| R9-8 | [NET-COS-0011](decisions/NET-COS-0011.md) | current |
| R10 | [INT-ERP-0006](decisions/INT-ERP-0006.md) | current |
| R10-1 | [NET-TON-0004](decisions/NET-TON-0004.md) | current |
| R10-2 | [NET-TON-0005](decisions/NET-TON-0005.md) | current |
| R10-3 | [NET-TON-0081](decisions/NET-TON-0081.md) | superseded |
| R10-4 | [NET-TON-0006](decisions/NET-TON-0006.md) | current |
| R10-5 | [NET-TON-0007](decisions/NET-TON-0007.md) | current |
| R10-6 | [NET-TON-0008](decisions/NET-TON-0008.md) | current |
| R10-7 | [NET-TON-0009](decisions/NET-TON-0009.md) | current |
| R10-8 | [NET-TON-0010](decisions/NET-TON-0010.md) | current |
| R10-9 | [NET-TON-0011](decisions/NET-TON-0011.md) | current |
| R10-10 | [NET-TON-0012](decisions/NET-TON-0012.md) | current |
| R10-11 | [NET-TON-0013](decisions/NET-TON-0013.md) | current |
| R10-12 | [NET-TON-0014](decisions/NET-TON-0014.md) | current |
| R10-13 | [NET-TON-0015](decisions/NET-TON-0015.md) | current |
| R10-14 | [NET-TON-0016](decisions/NET-TON-0016.md)(node), [NET-TON-0082](decisions/NET-TON-0082.md)(contract) | current/superseded (split) |
| R10-15 | [NET-TON-0017](decisions/NET-TON-0017.md) | current |
| R10-16 | [NET-TON-0018](decisions/NET-TON-0018.md) | current |
| R10-17 | [NET-TON-0019](decisions/NET-TON-0019.md)(cancel/fees), [NET-TON-0083](decisions/NET-TON-0083.md)(bounced) | current/superseded (split) |
| R11 | [NODE-IDX-0002](decisions/NODE-IDX-0002.md)(gate), [NODE-IDX-0080](decisions/NODE-IDX-0080.md)(quorum) | current/superseded (split) |
| R12 | [NODE-IDX-0003](decisions/NODE-IDX-0003.md) | current |
| R13 | [INT-ODOO-0008](decisions/INT-ODOO-0008.md) | current |
| R14 | [INT-ODOO-0009](decisions/INT-ODOO-0009.md) | current |
| R15 | [NODE-LANE-0003](decisions/NODE-LANE-0003.md) | current |
| R16 | [NODE-STO-0080](decisions/NODE-STO-0080.md) | superseded |
| R17 | [INT-ERP-0007](decisions/INT-ERP-0007.md) | current |
| R18 | [NODE-LANE-0004](decisions/NODE-LANE-0004.md) | current |
| R19 | [INT-ODOO-0010](decisions/INT-ODOO-0010.md) | current |
| R20 | [NODE-STO-0003](decisions/NODE-STO-0003.md) | current |
| R21 | [CLI-SGN-0006](decisions/CLI-SGN-0006.md) | current |
| R22 | [INT-ERP-0001](decisions/INT-ERP-0001.md) | current |
| R23 | [INT-ODOO-0080](decisions/INT-ODOO-0080.md) | superseded |
| R24 | [INT-ERP-0002](decisions/INT-ERP-0002.md) | current |
| R25 | [CTR-ACC-0006](decisions/CTR-ACC-0006.md) | current |
| R26 | [CTR-TOK-0001](decisions/CTR-TOK-0001.md) | current |
| R27 | [INT-ERP-0003](decisions/INT-ERP-0003.md) | current |
| R28 | [INT-ODOO-0005](decisions/INT-ODOO-0005.md) | current |
| R29 | [INT-ERP-0004](decisions/INT-ERP-0004.md) | current |
| R30 | [NET-ALL-0002](decisions/NET-ALL-0002.md) | current |
| R31 | [CLI-SGN-0009](decisions/CLI-SGN-0009.md)(client), [CTR-ACC-0008](decisions/CTR-ACC-0008.md)(account) | current (split) |
| R32 | [CLI-SGN-0011](decisions/CLI-SGN-0011.md)(vault), [CLI-SGN-0085](decisions/CLI-SGN-0085.md)(path), [CLI-SGN-0086](decisions/CLI-SGN-0086.md)(scrypt) | current/superseded (split) |
| R33 | [CLI-SGN-0010](decisions/CLI-SGN-0010.md)(keys), [CLI-SGN-0083](decisions/CLI-SGN-0083.md)(deferred), [CLI-SGN-0084](decisions/CLI-SGN-0084.md)(pop) | current/superseded (split) |
| R34 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md)(scope), [CTR-ZTH-0080](decisions/CTR-ZTH-0080.md)(params), [CTR-ZTH-0081](decisions/CTR-ZTH-0081.md)(registry), [INT-ERP-0011](decisions/INT-ERP-0011.md)(erp) | current/superseded (split) |
| R35 | [CTR-DEX-0001](decisions/CTR-DEX-0001.md)(contract), [INT-ERP-0012](decisions/INT-ERP-0012.md)(erp), [NODE-DEX-0001](decisions/NODE-DEX-0001.md)(book) | current (split) |
| R36 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R37 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R38 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R39 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R40 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R41 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R42 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R43 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R44 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R45 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R46 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R47 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R48 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R49 | [NET-ALL-0080](decisions/NET-ALL-0080.md) | unused |
| R50 | [INT-ERP-0008](decisions/INT-ERP-0008.md) | current |
| R51 | [NODE-OPS-0001](decisions/NODE-OPS-0001.md) | current |
| R52 | [CTR-GEN-0001](decisions/CTR-GEN-0001.md) | current |
| R53 | [NODE-STO-0002](decisions/NODE-STO-0002.md) | current |
| R54 | [NODE-GW-0002](decisions/NODE-GW-0002.md) | current |
| R55 | [NODE-LANE-0005](decisions/NODE-LANE-0005.md) | current |
| R56 | [INT-ERP-0009](decisions/INT-ERP-0009.md) | current |
| R57 | [INT-ODOO-0011](decisions/INT-ODOO-0011.md) | current |
| R58 | [NODE-LANE-0006](decisions/NODE-LANE-0006.md)(adapter), [NODE-LANE-0080](decisions/NODE-LANE-0080.md)(family-enum) | current/superseded (split) |
| R59 | [NODE-LANE-0007](decisions/NODE-LANE-0007.md) | current |
| R60 | [NODE-LANE-0008](decisions/NODE-LANE-0008.md) | current |
| R61 | [INT-ERP-0010](decisions/INT-ERP-0010.md) | current |
| R62 | [NET-ALL-0003](decisions/NET-ALL-0003.md) | current |
| R63 | [NET-HED-0004](decisions/NET-HED-0004.md) | current |
| R64 | [NET-SUI-0001](decisions/NET-SUI-0001.md) | current |
| R65 | [NET-SOR-0001](decisions/NET-SOR-0001.md) | current |
| R66 | [NET-COS-0002](decisions/NET-COS-0002.md) | current |
| R67 | [NET-TON-0001](decisions/NET-TON-0001.md)(core), [NET-TON-0080](decisions/NET-TON-0080.md)(bindkey) | current/superseded (split) |
| R68 | [NODE-MESH-0080](decisions/NODE-MESH-0080.md) | unused |
| R69 | [NODE-MESH-0080](decisions/NODE-MESH-0080.md) | unused |
| R70 | [NODE-MESH-0001](decisions/NODE-MESH-0001.md) | current |
| R71 | [NODE-MESH-0002](decisions/NODE-MESH-0002.md)(seq), [NODE-MESH-0081](decisions/NODE-MESH-0081.md)(store) | current/superseded (split) |
| R72 | [NODE-MESH-0003](decisions/NODE-MESH-0003.md) | current |
| R73 | [INT-ERP-0015](decisions/INT-ERP-0015.md) | current |
| R74 | [NODE-MESH-0004](decisions/NODE-MESH-0004.md) | current |
| R75 | [NODE-MESH-0005](decisions/NODE-MESH-0005.md) | current |
| R76 | [NODE-MESH-0006](decisions/NODE-MESH-0006.md) | current |
| R77 | [NODE-MESH-0007](decisions/NODE-MESH-0007.md) | current |
| R78 | [NODE-MESH-0008](decisions/NODE-MESH-0008.md) | current |
| R79 | [NODE-MESH-0082](decisions/NODE-MESH-0082.md) | superseded |
| R80 | [NODE-LANE-0009](decisions/NODE-LANE-0009.md) | current |
| R81 | [NODE-MESH-0009](decisions/NODE-MESH-0009.md) | current |
| R82 | [NODE-MESH-0010](decisions/NODE-MESH-0010.md) | current |
| R83 | [NODE-MESH-0011](decisions/NODE-MESH-0011.md) | current |
| R84 | [NODE-LANE-0010](decisions/NODE-LANE-0010.md) | current |
| R85 | [NODE-MESH-0012](decisions/NODE-MESH-0012.md) | current |
| R86 | [NODE-MESH-0013](decisions/NODE-MESH-0013.md) | current |
| R87 | [ARCH-POS-0005](decisions/ARCH-POS-0005.md) | current |
| R88 | [NODE-STO-0004](decisions/NODE-STO-0004.md) | current |
| R89 | [NODE-JOB-0002](decisions/NODE-JOB-0002.md) | current |
| R90 | [NODE-JOB-0003](decisions/NODE-JOB-0003.md) | current |
| R91 | [NODE-JOB-0004](decisions/NODE-JOB-0004.md) | current |
| R92 | [NODE-JOB-0005](decisions/NODE-JOB-0005.md) | current |
| R93 | [NODE-IDX-0004](decisions/NODE-IDX-0004.md) | current |
| R94 | [NODE-IDX-0005](decisions/NODE-IDX-0005.md) | current |
| R95 | [NODE-STO-0003](decisions/NODE-STO-0003.md) | current |
| R96 | [NODE-STO-0005](decisions/NODE-STO-0005.md) | current |
| R97 | [INT-ERP-0016](decisions/INT-ERP-0016.md)(routing), [NODE-JOB-0006](decisions/NODE-JOB-0006.md)(claim) | current (split) |
| R98 | [INT-ERP-0017](decisions/INT-ERP-0017.md)(client), [NODE-JOB-0007](decisions/NODE-JOB-0007.md)(node) | current (split) |
| R99 | [NODE-MESH-0015](decisions/NODE-MESH-0015.md) | current |
| R100 | [NODE-LANE-0010](decisions/NODE-LANE-0010.md) | current |
| R101 | [INT-ERP-0018](decisions/INT-ERP-0018.md) | current |
| R102 | [NODE-JOB-0008](decisions/NODE-JOB-0008.md) | current |
| R103 | [NODE-JOB-0009](decisions/NODE-JOB-0009.md) | current |
| R104 | [NODE-JOB-0010](decisions/NODE-JOB-0010.md) | current |
| R105 | [NODE-DEX-0014](decisions/NODE-DEX-0014.md) | current |
| R106 | [NODE-ADM-0002](decisions/NODE-ADM-0002.md) | current |
| R106a | [NODE-ADM-0003](decisions/NODE-ADM-0003.md)(oidc), [NODE-ADM-0080](decisions/NODE-ADM-0080.md)(ring) | current/superseded (split) |
| R107 | [NODE-ADM-0004](decisions/NODE-ADM-0004.md) | current |
| R108 | [NODE-ADM-0005](decisions/NODE-ADM-0005.md) | current |
| R109 | [NODE-ADM-0006](decisions/NODE-ADM-0006.md) | current |
| R110 | [INT-ERP-0019](decisions/INT-ERP-0019.md)(store-loss), [NODE-ADM-0007](decisions/NODE-ADM-0007.md)(audit) | current (split) |
| R111 | [NODE-STO-0006](decisions/NODE-STO-0006.md) | current |
| R112 | [NODE-GSP-0001](decisions/NODE-GSP-0001.md) | current |
| R113 | [NODE-GSP-0002](decisions/NODE-GSP-0002.md) | current |
| R114 | [NODE-GSP-0003](decisions/NODE-GSP-0003.md) | current |
| R115 | [NODE-GSP-0004](decisions/NODE-GSP-0004.md) | current |
| R116 | [NODE-GSP-0005](decisions/NODE-GSP-0005.md) | current |
| R117 | [NODE-GSP-0006](decisions/NODE-GSP-0006.md) | current |
| R118 | [NODE-GSP-0007](decisions/NODE-GSP-0007.md) | current |
| R119 | [NODE-GSP-0008](decisions/NODE-GSP-0008.md) | current |
| R120 | [NODE-GSP-0009](decisions/NODE-GSP-0009.md) | current |
| R121 | [NODE-GSP-0010](decisions/NODE-GSP-0010.md) | current |
| R122 | [NODE-GSP-0011](decisions/NODE-GSP-0011.md) | current |
| R123 | [NODE-GSP-0012](decisions/NODE-GSP-0012.md) | current |
| R124 | [NODE-DEX-0012](decisions/NODE-DEX-0012.md) | current |
| R125 | [NODE-GSP-0013](decisions/NODE-GSP-0013.md) | current |
| R126 | [NODE-GSP-0014](decisions/NODE-GSP-0014.md) | current |
| R127 | [NODE-ADM-0001](decisions/NODE-ADM-0001.md)(admin), [NODE-OPS-0002](decisions/NODE-OPS-0002.md)(metrics) | current (split) |
| R128 | [NODE-DEX-0013](decisions/NODE-DEX-0013.md) | current |
| R129 | [CTR-TOK-0002](decisions/CTR-TOK-0002.md) | superseded |
| R130 | [CTR-TOK-0003](decisions/CTR-TOK-0003.md) | current |
| R131 | [CTR-MTX-0007](decisions/CTR-MTX-0007.md) | current |
| R132 | [CTR-MTX-0008](decisions/CTR-MTX-0008.md) | current |
| R133 | [CTR-TOK-0004](decisions/CTR-TOK-0004.md) | current |
| R134 | [CTR-TOK-0005](decisions/CTR-TOK-0005.md) | current |
| R135 | [CTR-TOK-0006](decisions/CTR-TOK-0006.md) | current |
| R136 | [CTR-TOK-0007](decisions/CTR-TOK-0007.md) | current |
| R137 | [CTR-TOK-0008](decisions/CTR-TOK-0008.md) | current |
| R138 | [CTR-MTX-0009](decisions/CTR-MTX-0009.md) | current |
| R139 | [CTR-MTX-0010](decisions/CTR-MTX-0010.md) | current |
| R140 | [CTR-MTX-0011](decisions/CTR-MTX-0011.md) | current |
| R141 | [CTR-TOK-0009](decisions/CTR-TOK-0009.md) | current |
| R142 | [CTR-TOK-0010](decisions/CTR-TOK-0010.md) | current |
| R143 | [CTR-TOK-0011](decisions/CTR-TOK-0011.md) | current |
| R144 | [NET-HED-0014](decisions/NET-HED-0014.md) | current |
| R145 | [NET-ALL-0019](decisions/NET-ALL-0019.md) | current |
| R146 | [CTR-TOK-0012](decisions/CTR-TOK-0012.md) | superseded |
| R147 | [CTR-TOK-0013](decisions/CTR-TOK-0013.md) | current |
| R148 | [CTR-MTX-0012](decisions/CTR-MTX-0012.md)(contract), [NODE-LANE-0022](decisions/NODE-LANE-0022.md)(node) | current (split) |
| R149 | [CTR-TOK-0014](decisions/CTR-TOK-0014.md) | superseded |
| R150 | [CLI-APP-0001](decisions/CLI-APP-0001.md) | current |
| R151 | [CLI-APP-0002](decisions/CLI-APP-0002.md) | current |
| R152 | [CLI-APP-0003](decisions/CLI-APP-0003.md) | current |
| R153 | [CLI-APP-0004](decisions/CLI-APP-0004.md) | withdrawn |
| R154 | [CLI-APP-0005](decisions/CLI-APP-0005.md) | superseded |
| R155 | [CLI-APP-0006](decisions/CLI-APP-0006.md) | open |
| R156 | [CLI-APP-0007](decisions/CLI-APP-0007.md) | superseded |
| R157 | [CLI-APP-0008](decisions/CLI-APP-0008.md) | superseded |
| R158 | [CLI-APP-0009](decisions/CLI-APP-0009.md) | superseded |
| R159 | [NODE-ADM-0010](decisions/NODE-ADM-0010.md)(serving), [NODE-GW-0005](decisions/NODE-GW-0005.md)(gateway) | current (split) |
| R160 | [NODE-ADM-0011](decisions/NODE-ADM-0011.md) | current |
| R161 | [CLI-APP-0010](decisions/CLI-APP-0010.md) | current |
| R162 | [CLI-APP-0011](decisions/CLI-APP-0011.md) | current |
| R163 | [CLI-APP-0012](decisions/CLI-APP-0012.md) | current |
| R164 | [CLI-APP-0013](decisions/CLI-APP-0013.md) | withdrawn |
| R165 | [CLI-APP-0014](decisions/CLI-APP-0014.md) | current |
| R166 | [CLI-APP-0015](decisions/CLI-APP-0015.md) | current |
| R167 | [CLI-APP-0016](decisions/CLI-APP-0016.md) | current |
| R168 | [CLI-APP-0017](decisions/CLI-APP-0017.md) | current |
| R169 | [CLI-APP-0018](decisions/CLI-APP-0018.md) | open |
| R170 | [CLI-APP-0019](decisions/CLI-APP-0019.md) | current |
| R171 | [CLI-APP-0020](decisions/CLI-APP-0020.md) | current |
| R172 | [CLI-APP-0021](decisions/CLI-APP-0021.md) | current |
| R173 | [CLI-APP-0022](decisions/CLI-APP-0022.md) | superseded |
| R173a | [CLI-APP-0022](decisions/CLI-APP-0022.md) | superseded |
| R173b | [CLI-APP-0022](decisions/CLI-APP-0022.md) | superseded |
| R173c | [CLI-APP-0022](decisions/CLI-APP-0022.md) | superseded |
| R174 | [CLI-APP-0023](decisions/CLI-APP-0023.md) | withdrawn |
| R175 | [CLI-APP-0024](decisions/CLI-APP-0024.md) | current |
| R176 | [CLI-APP-0025](decisions/CLI-APP-0025.md) | withdrawn |
| R177 | [CLI-APP-0026](decisions/CLI-APP-0026.md) | withdrawn |
| R178 | [NODE-GW-0006](decisions/NODE-GW-0006.md) | current |
| R179 | [CLI-APP-0027](decisions/CLI-APP-0027.md) | current |
| R180 | [CTR-TND-0001](decisions/CTR-TND-0001.md) | current |
| R181 | [CTR-TND-0002](decisions/CTR-TND-0002.md) | current |
| R182 | [CTR-TND-0003](decisions/CTR-TND-0003.md) | current |
| R183 | [CTR-TND-0004](decisions/CTR-TND-0004.md) | current |
| R184 | [CTR-TND-0005](decisions/CTR-TND-0005.md) | current |
| R185 | [CTR-TND-0006](decisions/CTR-TND-0006.md) | current |
| R186 | [CTR-TND-0007](decisions/CTR-TND-0007.md) | current |
| R187 | [CTR-TND-0008](decisions/CTR-TND-0008.md) | current |
| R188 | [NET-ALL-0018](decisions/NET-ALL-0018.md) | current |
| R189 | [NODE-SPN-0001](decisions/NODE-SPN-0001.md) | current |
| R190 | [NODE-SPN-0002](decisions/NODE-SPN-0002.md) | current |
| R191 | [NODE-SPN-0003](decisions/NODE-SPN-0003.md) | current |
| R192 | [CTR-MTX-0005](decisions/CTR-MTX-0005.md) | current |
| R193 | [CTR-MTX-0006](decisions/CTR-MTX-0006.md)(shape), [NODE-MESH-0017](decisions/NODE-MESH-0017.md)(node) | current (split) |
| R194 | [NODE-SPN-0004](decisions/NODE-SPN-0004.md) | current |
| R195 | [INT-ERP-0022](decisions/INT-ERP-0022.md) | current |
| R196 | [INT-ERP-0023](decisions/INT-ERP-0023.md) | current |
| R197 | [INT-ERP-0024](decisions/INT-ERP-0024.md) | current |
| R198 | [INT-ERP-0025](decisions/INT-ERP-0025.md) | current |
| R199 | [INT-ERP-0026](decisions/INT-ERP-0026.md) | current |
| R200 | [CTR-AS-0001](decisions/CTR-AS-0001.md) | superseded |
| R201 | [CTR-AS-0002](decisions/CTR-AS-0002.md) | current |
| R202 | [CTR-AS-0003](decisions/CTR-AS-0003.md) | current |
| R203 | [CTR-AS-0004](decisions/CTR-AS-0004.md) | current |
| R204 | [CTR-AS-0005](decisions/CTR-AS-0005.md) | current |
| R205 | [CTR-AS-0006](decisions/CTR-AS-0006.md) | current |
| R206 | [CTR-AS-0007](decisions/CTR-AS-0007.md) | current |
| R207 | [CTR-AS-0008](decisions/CTR-AS-0008.md) | current |
| R208 | [CTR-AS-0009](decisions/CTR-AS-0009.md) | current |
| R209 | [CTR-AS-0010](decisions/CTR-AS-0010.md) | current |
| R210 | [CTR-AS-0011](decisions/CTR-AS-0011.md) | current |
| R211 | [CTR-AS-0012](decisions/CTR-AS-0012.md) | current |
| R212 | [CTR-AS-0013](decisions/CTR-AS-0013.md) | current |
| R213 | [CTR-AS-0014](decisions/CTR-AS-0014.md) | current |
| R214 | [CTR-DEX-0012](decisions/CTR-DEX-0012.md)(contract), [NODE-DEX-0011](decisions/NODE-DEX-0011.md)(node) | current (split) |
| R215 | [NET-ALL-0017](decisions/NET-ALL-0017.md) | current |
| R216 | [CTR-AS-0015](decisions/CTR-AS-0015.md) | current |
| R217 | [CTR-AS-0016](decisions/CTR-AS-0016.md) | current |
| R230 | [NODE-OPS-0003](decisions/NODE-OPS-0003.md) | current |
| R231 | [NODE-OPS-0004](decisions/NODE-OPS-0004.md) | current |
| R232 | [NODE-OPS-0005](decisions/NODE-OPS-0005.md) | current |
| R233 | [NODE-OPS-0006](decisions/NODE-OPS-0006.md) | current |
| R234 | [NODE-OPS-0007](decisions/NODE-OPS-0007.md) | current |
| R235 | [NODE-OPS-0008](decisions/NODE-OPS-0008.md) | current |
| R236 | [NODE-OPS-0009](decisions/NODE-OPS-0009.md) | current |
| R237 | [NODE-OPS-0010](decisions/NODE-OPS-0010.md) | current |
| R238 | [NODE-OPS-0011](decisions/NODE-OPS-0011.md) | current |
| R239 | [NODE-RUN-0001](decisions/NODE-RUN-0001.md) | current |
| R240 | [NODE-RUN-0002](decisions/NODE-RUN-0002.md) | current |
| R241 | [NODE-RUN-0003](decisions/NODE-RUN-0003.md) | current |
| R242 | [NODE-OPS-0012](decisions/NODE-OPS-0012.md) | current |
| R243 | [NODE-RUN-0004](decisions/NODE-RUN-0004.md) | current |
| R244 | [NODE-OPS-0013](decisions/NODE-OPS-0013.md) | current |
| R245 | [NODE-RUN-0005](decisions/NODE-RUN-0005.md) | current |
| R246 | [NODE-OPS-0014](decisions/NODE-OPS-0014.md) | current |
| R247 | [NODE-OPS-0015](decisions/NODE-OPS-0015.md) | current |
| R250 | [CLI-SGN-0012](decisions/CLI-SGN-0012.md) | current |
| R251 | [CLI-SGN-0013](decisions/CLI-SGN-0013.md) | current |
| R252 | [CLI-SGN-0014](decisions/CLI-SGN-0014.md) | current |
| R253 | [CLI-SGN-0015](decisions/CLI-SGN-0015.md) | current |
| R254 | [CLI-SGN-0016](decisions/CLI-SGN-0016.md) | current |
| R255 | [CLI-SGN-0017](decisions/CLI-SGN-0017.md) | current |
| R256 | [CLI-SGN-0018](decisions/CLI-SGN-0018.md) | current |
| R257 | [CLI-SGN-0019](decisions/CLI-SGN-0019.md) | current |
| R258 | [CLI-SGN-0020](decisions/CLI-SGN-0020.md) | current |
| R259 | [CLI-SGN-0021](decisions/CLI-SGN-0021.md) | current |
| R260 | [INT-ERP-0021](decisions/INT-ERP-0021.md) | current |
| R261 | [NET-SUI-0016](decisions/NET-SUI-0016.md) | current |
| R262 | [NET-SUI-0017](decisions/NET-SUI-0017.md) | current |
| R263 | [CLI-SGN-0022](decisions/CLI-SGN-0022.md) | current |
| R264 | [CLI-SGN-0023](decisions/CLI-SGN-0023.md) | current |
| R265 | [CLI-SGN-0024](decisions/CLI-SGN-0024.md) | current |
| R266 | [CLI-SGN-0026](decisions/CLI-SGN-0026.md) | current |
| R267 | [CLI-SGN-0027](decisions/CLI-SGN-0027.md) | current |
| R268 | [CLI-SGN-0028](decisions/CLI-SGN-0028.md) | current |
| R269 | [CLI-SGN-0025](decisions/CLI-SGN-0025.md) | current |
| R270 | [CTR-PQZ-0001](decisions/CTR-PQZ-0001.md) | current |
| R271 | [CTR-PQZ-0002](decisions/CTR-PQZ-0002.md) | current |
| R272 | [CTR-PQZ-0003](decisions/CTR-PQZ-0003.md) | current |
| R273 | [CTR-PQZ-0004](decisions/CTR-PQZ-0004.md) | current |
| R274 | [CTR-PQZ-0005](decisions/CTR-PQZ-0005.md) | current |
| R275 | [CTR-PQZ-0006](decisions/CTR-PQZ-0006.md) | current |
| R276 | [CTR-PQZ-0007](decisions/CTR-PQZ-0007.md) | current |
| R277 | [CTR-PQZ-0008](decisions/CTR-PQZ-0008.md) | current |
| R278 | [CTR-PQZ-0009](decisions/CTR-PQZ-0009.md) | current |
| R279 | [CTR-PQZ-0010](decisions/CTR-PQZ-0010.md) | current |
| R280 | [CTR-PQZ-0011](decisions/CTR-PQZ-0011.md) | current |
| R281 | [CTR-PQZ-0012](decisions/CTR-PQZ-0012.md) | current |
| R282 | [CTR-PQZ-0013](decisions/CTR-PQZ-0013.md) | current |
| R283 | [CTR-PQZ-0014](decisions/CTR-PQZ-0014.md) | current |
| R284 | [CTR-PQZ-0015](decisions/CTR-PQZ-0015.md) | current |
| R285 | [CTR-PQZ-0016](decisions/CTR-PQZ-0016.md) | current |
| R286 | [CTR-PQZ-0017](decisions/CTR-PQZ-0017.md) | current |
| R287 | [CTR-PQZ-0018](decisions/CTR-PQZ-0018.md) | current |
| R288 | [CTR-PQZ-0019](decisions/CTR-PQZ-0019.md) | current |
| R289 | [CTR-PQZ-0020](decisions/CTR-PQZ-0020.md) | current |
| R290 | [CTR-UA-0002](decisions/CTR-UA-0002.md) | current |
| R291 | [CTR-UA-0003](decisions/CTR-UA-0003.md) | current |
| R292 | [CTR-UA-0004](decisions/CTR-UA-0004.md) | current |
| R293 | [CTR-UA-0005](decisions/CTR-UA-0005.md) | current |
| R294 | [CTR-UA-0006](decisions/CTR-UA-0006.md) | current |
| R295 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| R296 | [CTR-UA-0008](decisions/CTR-UA-0008.md) | current |
| R297 | [CTR-UA-0009](decisions/CTR-UA-0009.md) | current |
| R298 | [CLI-SGN-0029](decisions/CLI-SGN-0029.md)(1), [CTR-UA-0010](decisions/CTR-UA-0010.md)(2-3-4) | current (split) |
| R299 | [CTR-UA-0011](decisions/CTR-UA-0011.md) | current |
| R300 | [CLI-SGN-0030](decisions/CLI-SGN-0030.md) | current |
| R301 | [CTR-UA-0012](decisions/CTR-UA-0012.md) | current |
| R302 | [CTR-UA-0013](decisions/CTR-UA-0013.md) | current |
| R303 | [CTR-UA-0014](decisions/CTR-UA-0014.md) | current |
| R304 | [CTR-UA-0015](decisions/CTR-UA-0015.md) | current |
| R305 | [CTR-UA-0016](decisions/CTR-UA-0016.md) | current |
| R306 | [CTR-UA-0017](decisions/CTR-UA-0017.md) | current |
| R307 | [CTR-ACC-0009](decisions/CTR-ACC-0009.md) | current |
| R308 | [CTR-UA-0018](decisions/CTR-UA-0018.md) | current |
| R309 | [CTR-UA-0019](decisions/CTR-UA-0019.md) | current |
| R310 | [CTR-UA-0020](decisions/CTR-UA-0020.md) | current |
| R311 | [CTR-UA-0021](decisions/CTR-UA-0021.md) | current |
| R312 | [CTR-UA-0022](decisions/CTR-UA-0022.md) | current |
| R313 | [CTR-UA-0023](decisions/CTR-UA-0023.md) | current |
| R314 | [NET-ALL-0020](decisions/NET-ALL-0020.md) | current |
| R315 | [NET-ALL-0021](decisions/NET-ALL-0021.md) | current |
| R316 | [NODE-MESH-0018](decisions/NODE-MESH-0018.md) | current |
| R317 | [NODE-GSP-0015](decisions/NODE-GSP-0015.md) | current |
| R318 | [INT-ODOO-0013](decisions/INT-ODOO-0013.md) | current |
| R320 | [NODE-GW-0003](decisions/NODE-GW-0003.md) | current |
| R321 | [NODE-LANE-0011](decisions/NODE-LANE-0011.md) | current |
| R322 | [NODE-ADM-0008](decisions/NODE-ADM-0008.md) | current |
| R323 | [NODE-JOB-0011](decisions/NODE-JOB-0011.md) | current |
| R324 | [NODE-JOB-0012](decisions/NODE-JOB-0012.md) | current |
| R325 | [NODE-JOB-0013](decisions/NODE-JOB-0013.md) | current |
| R326 | [NODE-LANE-0012](decisions/NODE-LANE-0012.md) | current |
| R327 | [NODE-JOB-0014](decisions/NODE-JOB-0014.md) | current |
| R328 | [NODE-GW-0004](decisions/NODE-GW-0004.md) | current |
| R330 | [NET-ALL-0022](decisions/NET-ALL-0022.md) | current |
| R331 | [CTR-UA-0024](decisions/CTR-UA-0024.md) | current |
| R340 | [NODE-LANE-0013](decisions/NODE-LANE-0013.md) | current |
| R341 | [NODE-LANE-0014](decisions/NODE-LANE-0014.md) | current |
| R342 | [NODE-LANE-0015](decisions/NODE-LANE-0015.md) | current |
| R343 | [NODE-MESH-0016](decisions/NODE-MESH-0016.md) | current |
| R344 | [NODE-LANE-0016](decisions/NODE-LANE-0016.md) | current |
| R345 | [NODE-LANE-0017](decisions/NODE-LANE-0017.md) | current |
| R346 | [NODE-LANE-0018](decisions/NODE-LANE-0018.md) | current |
| R347 | [NODE-LANE-0019](decisions/NODE-LANE-0019.md) | current |
| R348 | [NODE-STO-0007](decisions/NODE-STO-0007.md) | current |
| R349 | [NODE-LANE-0020](decisions/NODE-LANE-0020.md) | current |
| RS2-1 | [CTR-ZTH-0002](decisions/CTR-ZTH-0002.md) | superseded |
| RS2-2 | [CTR-ZTH-0003](decisions/CTR-ZTH-0003.md) | current |
| RS2-3 | [CTR-ZTH-0004](decisions/CTR-ZTH-0004.md) | current |
| RS2-4 | [CTR-ZTH-0005](decisions/CTR-ZTH-0005.md) | current |
| RS2-5 | [CTR-ZTH-0006](decisions/CTR-ZTH-0006.md) | current |
| RS2-6 | [CTR-ZTH-0007](decisions/CTR-ZTH-0007.md) | current |
| RS2-7 | [CTR-ZTH-0008](decisions/CTR-ZTH-0008.md) | current |
| RS2-8 | [CTR-ZTH-0009](decisions/CTR-ZTH-0009.md) | current |
| RS2-9 | [CTR-UA-0013](decisions/CTR-UA-0013.md) | current |
| RS2-10 | [CTR-ZTH-0082](decisions/CTR-ZTH-0082.md) | superseded |
| RS2-11 | [CTR-ZTH-0010](decisions/CTR-ZTH-0010.md) | superseded |
| RS2-12 | [CTR-ZTH-0011](decisions/CTR-ZTH-0011.md) | superseded |
| RS2-13 | [CTR-ZTH-0012](decisions/CTR-ZTH-0012.md) | current |
| RS2-14 | [CTR-ZTH-0013](decisions/CTR-ZTH-0013.md) | current |
| RS2-15 | [CTR-ZTH-0014](decisions/CTR-ZTH-0014.md) | current |
| RS2-16 | [CTR-ZTH-0015](decisions/CTR-ZTH-0015.md) | current |
| RS2-17 | [CTR-ZTH-0016](decisions/CTR-ZTH-0016.md) | current |
| RS2-18 | [CTR-UA-0001](decisions/CTR-UA-0001.md) | current |
| RS2-19 | [CTR-ZTH-0017](decisions/CTR-ZTH-0017.md) | current |
| RS2-20 | [CTR-ZTH-0020](decisions/CTR-ZTH-0020.md) | current |
| RS2-21 | [CTR-ZTH-0021](decisions/CTR-ZTH-0021.md) | current |
| RS2-22 | [CTR-ZTH-0083](decisions/CTR-ZTH-0083.md) | superseded |
| RS2-23 | [CTR-ZTH-0022](decisions/CTR-ZTH-0022.md) | current |
| RS2-24 | [CTR-ZTH-0023](decisions/CTR-ZTH-0023.md) | current |
| RS2-25 | [CTR-ZTH-0024](decisions/CTR-ZTH-0024.md) | current |
| RS2-26 | [CTR-ZTH-0025](decisions/CTR-ZTH-0025.md) | current |
| RS4-1 | [CTR-ACC-0001](decisions/CTR-ACC-0001.md) | current |
| RS4-2 | [NET-ALL-0004](decisions/NET-ALL-0004.md) | current |
| RS4-3 | [CTR-ACC-0002](decisions/CTR-ACC-0002.md) | current |
| RS4-4 | [CTR-ACC-0003](decisions/CTR-ACC-0003.md) | current |
| RS4-5 | [CTR-ACC-0004](decisions/CTR-ACC-0004.md) | current |
| RS4-6 | [INT-ODOO-0001](decisions/INT-ODOO-0001.md) | current |
| RS4-7 | [INT-ODOO-0002](decisions/INT-ODOO-0002.md) | current |
| RS4-8 | [CLI-SGN-0002](decisions/CLI-SGN-0002.md)(vault), [CLI-SGN-0080](decisions/CLI-SGN-0080.md)(scrypt) | current/superseded (split) |
| RS4-9 | [CLI-SGN-0003](decisions/CLI-SGN-0003.md)(keys), [CLI-SGN-0081](decisions/CLI-SGN-0081.md)(pop) | current/superseded (split) |
| RS4-10 | [CTR-ACC-0005](decisions/CTR-ACC-0005.md) | current |
| RS4-11 | [CLI-SGN-0004](decisions/CLI-SGN-0004.md) | current |
| RS4-12 | [INT-ODOO-0003](decisions/INT-ODOO-0003.md) | current |
| RS4-13 | [CLI-SGN-0005](decisions/CLI-SGN-0005.md) | current |
| RS4-14 | [CLI-SGN-0021](decisions/CLI-SGN-0021.md) | current |
| RS4-15 | [CLI-SGN-0082](decisions/CLI-SGN-0082.md) | superseded |
| RS4-16 | [INT-ODOO-0004](decisions/INT-ODOO-0004.md) | current |
| RS5-1 | [CTR-DEX-0003](decisions/CTR-DEX-0003.md) | current |
| RS5-2 | [NODE-DEX-0080](decisions/NODE-DEX-0080.md) | superseded |
| RS5-3 | [CTR-DEX-0004](decisions/CTR-DEX-0004.md) | current |
| RS5-4 | [CTR-DEX-0005](decisions/CTR-DEX-0005.md) | current |
| RS5-5 | [NODE-DEX-0003](decisions/NODE-DEX-0003.md) | current |
| RS5-6 | [CTR-DEX-0006](decisions/CTR-DEX-0006.md)(relayer-fee), [CTR-DEX-0081](decisions/CTR-DEX-0081.md)(dex-fee) | superseded (split) |
| RS5-7 | [CTR-DEX-0007](decisions/CTR-DEX-0007.md) | superseded |
| RS5-8 | [NODE-DEX-0004](decisions/NODE-DEX-0004.md) | current |
| RS5-9 | [NODE-DEX-0081](decisions/NODE-DEX-0081.md) | superseded |
| RS5-10 | [CTR-DEX-0002](decisions/CTR-DEX-0002.md) | current |
| RS5-11 | [NODE-DEX-0082](decisions/NODE-DEX-0082.md) | superseded |
| RS5-12 | [NODE-DEX-0005](decisions/NODE-DEX-0005.md) | current |
| RS5-13 | [NODE-DEX-0002](decisions/NODE-DEX-0002.md) | current |
| RS5-14 | [CTR-DEX-0008](decisions/CTR-DEX-0008.md)(contract), [NODE-DEX-0006](decisions/NODE-DEX-0006.md)(node) | current (split) |
| RS5-15 | [CTR-DEX-0009](decisions/CTR-DEX-0009.md)(non-evm), [NET-SOR-0010](decisions/NET-SOR-0010.md)(soroban) | current (split) |
| RS5-16 | [NODE-DEX-0007](decisions/NODE-DEX-0007.md) | current |
| RS5-17 | [NODE-DEX-0008](decisions/NODE-DEX-0008.md) | current |
| RS5-18 | [NODE-DEX-0009](decisions/NODE-DEX-0009.md) | current |
| RS5-19 | [CTR-DEX-0010](decisions/CTR-DEX-0010.md) | current |
| RS5-20 | [INT-ODOO-0012](decisions/INT-ODOO-0012.md)(odoo-book), [NODE-DEX-0010](decisions/NODE-DEX-0010.md)(r105) | current (split) |
| RS5-21 | [CTR-DEX-0011](decisions/CTR-DEX-0011.md) | current |
| RS7-1 | [NET-SUI-0003](decisions/NET-SUI-0003.md) | current |
| RS7-2 | [NET-SUI-0004](decisions/NET-SUI-0004.md) | current |
| RS7-3 | [NET-SUI-0005](decisions/NET-SUI-0005.md) | current |
| RS7-4 | [NET-SUI-0006](decisions/NET-SUI-0006.md) | current |
| RS7-5 | [NET-SUI-0007](decisions/NET-SUI-0007.md) | current |
| RS7-6 | [NET-SUI-0008](decisions/NET-SUI-0008.md) | current |
| RS7-7 | [NET-SUI-0010](decisions/NET-SUI-0010.md) | current |
| RS7-8 | [NET-SUI-0009](decisions/NET-SUI-0009.md) | current |
| RS7-9 | [NET-SUI-0010](decisions/NET-SUI-0010.md) | current |
| RS7-10 | [NET-SUI-0011](decisions/NET-SUI-0011.md) | current |
| RS7-11 | [NET-SUI-0012](decisions/NET-SUI-0012.md) | current |
| RS7-12 | [NET-SUI-0013](decisions/NET-SUI-0013.md) | current |
| RS7-13 | [NET-SUI-0014](decisions/NET-SUI-0014.md) | current |
| RS7-14 | [NET-SUI-0015](decisions/NET-SUI-0015.md) | current |
| RS11-1 | [NET-APT-0004](decisions/NET-APT-0004.md) | current |
| RS11-2 | [NET-APT-0005](decisions/NET-APT-0005.md) | current |
| RS11-3 | [NET-APT-0003](decisions/NET-APT-0003.md) | current |
| RS11-4 | [NET-APT-0006](decisions/NET-APT-0006.md) | current |
| RS11-5 | [NET-APT-0007](decisions/NET-APT-0007.md) | current |
| RS11-6 | [NET-APT-0008](decisions/NET-APT-0008.md) | current |
| RS11-7 | [NET-APT-0009](decisions/NET-APT-0009.md) | current |
| RS11-8 | [NET-APT-0002](decisions/NET-APT-0002.md)(table), [NET-APT-0081](decisions/NET-APT-0081.md)(oog) | current/superseded (split) |
| RS11-9 | [NET-APT-0010](decisions/NET-APT-0010.md) | current |
| RS11-10 | [NET-APT-0011](decisions/NET-APT-0011.md) | current |
| RS11-11 | [NET-APT-0012](decisions/NET-APT-0012.md) | current |
| RS11-12 | [NET-APT-0013](decisions/NET-APT-0013.md) | current |
| RS11-13 | [NET-APT-0001](decisions/NET-APT-0001.md)(deploy), [NET-APT-0080](decisions/NET-APT-0080.md)(upgrade) | current/superseded (split) |
| RS11-14 | [NET-APT-0014](decisions/NET-APT-0014.md) | current |
| RS11-15 | [NET-APT-0015](decisions/NET-APT-0015.md) | current |
| RS11-16 | [NET-APT-0016](decisions/NET-APT-0016.md) | current |
| RS11-17 | [NET-APT-0017](decisions/NET-APT-0017.md) | current |
| RS11-18 | [NET-APT-0018](decisions/NET-APT-0018.md) | current |
| RS11-19 | [NET-APT-0019](decisions/NET-APT-0019.md) | current |
| RS11-20 | [NET-APT-0020](decisions/NET-APT-0020.md) | current |
| RS11-21 | [NET-APT-0021](decisions/NET-APT-0021.md) | current |
| RS11-22 | [NET-APT-0022](decisions/NET-APT-0022.md) | current |
| RS11-23 | [NET-APT-0023](decisions/NET-APT-0023.md) | current |
| RS11-24 | [NET-APT-0024](decisions/NET-APT-0024.md) | current |
| RS11-25 | [NET-APT-0025](decisions/NET-APT-0025.md) | current |
| RS11-26 | [NET-APT-0026](decisions/NET-APT-0026.md) | current |
| RS12-1 | [NET-SOL-0003](decisions/NET-SOL-0003.md) | current |
| RS12-2 | [NET-SOL-0004](decisions/NET-SOL-0004.md) | current |
| RS12-3 | [NET-SOL-0005](decisions/NET-SOL-0005.md) | current |
| RS12-4 | [NET-SOL-0006](decisions/NET-SOL-0006.md) | current |
| RS12-4a | [NET-SOL-0027](decisions/NET-SOL-0027.md) | current |
| RS12-5 | [NET-SOL-0007](decisions/NET-SOL-0007.md) | current |
| RS12-6 | [NET-SOL-0008](decisions/NET-SOL-0008.md) | current |
| RS12-7 | [NET-SOL-0009](decisions/NET-SOL-0009.md) | current |
| RS12-8 | [NET-SOL-0010](decisions/NET-SOL-0010.md) | current |
| RS12-9 | [NET-SOL-0011](decisions/NET-SOL-0011.md)(formats), [NET-SOL-0081](decisions/NET-SOL-0081.md)(text) | current/superseded (split) |
| RS12-9a | [NET-SOL-0030](decisions/NET-SOL-0030.md) | current |
| RS12-10 | [NET-SOL-0012](decisions/NET-SOL-0012.md) | current |
| RS12-11 | [NET-SOL-0013](decisions/NET-SOL-0013.md) | current |
| RS12-11a | [NET-SOL-0028](decisions/NET-SOL-0028.md) | current |
| RS12-12 | [NET-SOL-0014](decisions/NET-SOL-0014.md) | current |
| RS12-12a | [NET-SOL-0029](decisions/NET-SOL-0029.md) | current |
| RS12-13 | [NET-SOL-0015](decisions/NET-SOL-0015.md) | current |
| RS12-14 | [NET-SOL-0016](decisions/NET-SOL-0016.md) | current |
| RS12-15 | [NET-SOL-0017](decisions/NET-SOL-0017.md) | current |
| RS12-16 | [NET-SOL-0002](decisions/NET-SOL-0002.md)(table), [NET-SOL-0080](decisions/NET-SOL-0080.md)(cu) | current/superseded (split) |
| RS12-16a | [NET-SOL-0031](decisions/NET-SOL-0031.md) | current |
| RS12-17 | [NET-SOL-0018](decisions/NET-SOL-0018.md) | current |
| RS12-18 | [NET-SOL-0019](decisions/NET-SOL-0019.md) | current |
| RS12-18a | [NET-SOL-0032](decisions/NET-SOL-0032.md) | current |
| RS12-19 | [NET-SOL-0020](decisions/NET-SOL-0020.md) | current |
| RS12-20 | [NET-SOL-0021](decisions/NET-SOL-0021.md) | current |
| RS12-21 | [NET-SOL-0022](decisions/NET-SOL-0022.md) | current |
| RS12-22 | [NET-SOL-0023](decisions/NET-SOL-0023.md) | current |
| RS12-23 | [NET-SOL-0024](decisions/NET-SOL-0024.md) | current |
| RS12-24 | [NET-SOL-0025](decisions/NET-SOL-0025.md) | current |
| RS12-25 | [NET-SOL-0026](decisions/NET-SOL-0026.md) | current |
| RS-NV64-1 | [CTR-ZTH-0018](decisions/CTR-ZTH-0018.md) | current |
| RS-NV64-2 | [CTR-ZTH-0019](decisions/CTR-ZTH-0019.md) | current |
| S4F:Q1 | [CLI-SGN-0030](decisions/CLI-SGN-0030.md) | current |
| SCaaS:N1 | [NODE-GEN-0001](decisions/NODE-GEN-0001.md) | current |
| SCaaS:N2 | [NODE-GEN-0002](decisions/NODE-GEN-0002.md) | current |
| SCaaS:N3 | [NODE-GEN-0003](decisions/NODE-GEN-0003.md) | current |
| SCaaS:N4 | [NODE-GEN-0004](decisions/NODE-GEN-0004.md) | current |
| SCaaS:N5 | [NODE-GEN-0005](decisions/NODE-GEN-0005.md) | current |
| SCaaS:N6 | [NODE-GEN-0006](decisions/NODE-GEN-0006.md) | current |
| SCaaS:N7 | [NODE-GEN-0007](decisions/NODE-GEN-0007.md) | current |
| SCaaS:N8 | [NODE-GEN-0008](decisions/NODE-GEN-0008.md) | current |
| SCaaS:N9 | [NODE-GEN-0009](decisions/NODE-GEN-0009.md) | current |
| SCaaS:N10 | [NODE-GEN-0010](decisions/NODE-GEN-0010.md) | current |
| SCaaS:N11 | [NODE-GEN-0011](decisions/NODE-GEN-0011.md) | current |
| SCaaS:N12 | [NODE-GEN-0012](decisions/NODE-GEN-0012.md) | current |
| SCaaS:N13 | [NODE-GEN-0013](decisions/NODE-GEN-0013.md) | current |
| SCaaS:N14 | [NODE-GEN-0014](decisions/NODE-GEN-0014.md) | current |
| SCaaS:N15 | [NODE-GEN-0015](decisions/NODE-GEN-0015.md) | current |
| SCaaS:N16 | [NODE-GEN-0016](decisions/NODE-GEN-0016.md) | current |
| UA:Q1 | [CTR-UA-0013](decisions/CTR-UA-0013.md) | current |
| UA:Q2 | [CTR-UA-0016](decisions/CTR-UA-0016.md) | current |
| UA:Q3 | [CTR-UA-0008](decisions/CTR-UA-0008.md) | current |
| UA:Q4 | [CTR-UA-0014](decisions/CTR-UA-0014.md) | current |
| UA:Q5 | [CTR-UA-0014](decisions/CTR-UA-0014.md) | current |
| UA:Q6 | [CLI-SGN-0030](decisions/CLI-SGN-0030.md) | current |
| UA:Q7 | [CTR-UA-0014](decisions/CTR-UA-0014.md) | current |
| UA:Q8 | [CTR-UA-0025](decisions/CTR-UA-0025.md) | current |
| UA:Q9 | [CTR-UA-0023](decisions/CTR-UA-0023.md) | current |
| UA:Q10 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| UA:Q11 | [CTR-UA-0019](decisions/CTR-UA-0019.md) | current |
| UA:Q12 | [NET-ALL-0020](decisions/NET-ALL-0020.md) | current |
| UA:Q13 | [NET-ALL-0021](decisions/NET-ALL-0021.md) | current |
| UA:Q14 | [CTR-UA-0021](decisions/CTR-UA-0021.md) | current |
| UD:§1:custody | [NODE-LANE-0003](decisions/NODE-LANE-0003.md) | current |
| UD:§1:eip1776 | [NET-ALL-0002](decisions/NET-ALL-0002.md) | current |
| UD:§1:first-chain | [NET-EVM-0080](decisions/NET-EVM-0080.md) | superseded |
| UD:§1:independent-addon | [INT-ODOO-0007](decisions/INT-ODOO-0007.md) | current |
| UD:§1:legal | [ARCH-POS-0081](decisions/ARCH-POS-0081.md) | superseded |
| UD:§1:payment-mode | [INT-ERP-0027](decisions/INT-ERP-0027.md) | current |
| UD:§1:private-chain | [CTR-ZTH-0027](decisions/CTR-ZTH-0027.md) | open |
| UD:§1:smartcontracts-tree | [CTR-GEN-0003](decisions/CTR-GEN-0003.md) | current |
| UD:§1:use-cases | [ARCH-POS-0006](decisions/ARCH-POS-0006.md) | current |
| UD:§2 | [CTR-ZTH-0004](decisions/CTR-ZTH-0004.md) | current |
| UD:§3 | [CTR-ZTH-0007](decisions/CTR-ZTH-0007.md) | current |
| UD:§3.1 | [CTR-MTX-0013](decisions/CTR-MTX-0013.md) | current |
| UD:§3.2 | [CTR-ZTH-0007](decisions/CTR-ZTH-0007.md) | current |
| UD:§3.3 | [CTR-ZTH-0028](decisions/CTR-ZTH-0028.md) | open |
| UD:§3.4 | [CTR-ZTH-0007](decisions/CTR-ZTH-0007.md) | current |
| UD:§3.4b | [NODE-MESH-0019](decisions/NODE-MESH-0019.md) | current |
| UD:§3.5 | [CTR-MTX-0082](decisions/CTR-MTX-0082.md) | superseded |
| UD:§4 | [CTR-MTX-0014](decisions/CTR-MTX-0014.md) | current |
| UD:§5 | [CTR-MTX-0083](decisions/CTR-MTX-0083.md) | superseded |
| UD:§6 | [NODE-GSP-0001](decisions/NODE-GSP-0001.md) | current |
| UD:§10 | [CTR-ZTH-0008](decisions/CTR-ZTH-0008.md) | current |
| UD:§10:fee-layers | [CTR-ZTH-0005](decisions/CTR-ZTH-0005.md) | current |
| UD:§11:fee-denominator | [CTR-MTX-0013](decisions/CTR-MTX-0013.md) | current |
| UD:§11:struct-variants | [CTR-MTX-0084](decisions/CTR-MTX-0084.md) | superseded |
| UD:§12 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§12.2 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§12.3 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§12.4 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§12.7.3 | [CTR-ZTH-0084](decisions/CTR-ZTH-0084.md) | superseded |
| UD:§12.7.4 | [CTR-ZTH-0085](decisions/CTR-ZTH-0085.md) | superseded |
| UD:§12.7.5 | [CTR-ZTH-0029](decisions/CTR-ZTH-0029.md) | current |
| UD:§12.7.6 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§13.1 | [NODE-OPS-0015](decisions/NODE-OPS-0015.md) | current |
| UD:§13.2 | [CTR-ZTH-0030](decisions/CTR-ZTH-0030.md) | current |
| UD:§13.3 | [CTR-ZTH-0086](decisions/CTR-ZTH-0086.md) | superseded |
| UD:§14 | [CTR-ZTH-0087](decisions/CTR-ZTH-0087.md) | superseded |
| UD:§14:consequences | [CTR-ZTH-0088](decisions/CTR-ZTH-0088.md) | superseded |
| UD:§15:D1 | [CTR-ZTH-0089](decisions/CTR-ZTH-0089.md) | superseded |
| UD:§15:D2 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§15:D7 | [CLI-SGN-0087](decisions/CLI-SGN-0087.md) | superseded |
| UD:§15:D12 | [ARCH-POS-0006](decisions/ARCH-POS-0006.md) | current |
| UD:§15:D14 | [INT-ODOO-0014](decisions/INT-ODOO-0014.md) | current |
| UD:§15:D17 | [CTR-ZTH-0090](decisions/CTR-ZTH-0090.md) | superseded |
| UD:§16 | [NET-EVM-0003](decisions/NET-EVM-0003.md) | current |
| UD:§16:gas-limit | [NET-EVM-0081](decisions/NET-EVM-0081.md) | superseded |
| UD:§16:roadmap | [NET-EVM-0003](decisions/NET-EVM-0003.md) | current |
| UD:§16:single-signer | [NET-EVM-0004](decisions/NET-EVM-0004.md) | current |
| UD:§18 | [NET-EVM-0082](decisions/NET-EVM-0082.md) | superseded |
| UD:§19 | [CTR-ZTH-0091](decisions/CTR-ZTH-0091.md) | superseded |
| UD:§19:curve-param | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§19:reopen-conditions | [CTR-ZTH-0093](decisions/CTR-ZTH-0093.md) | superseded |
| UD:§19:unlocked | [CTR-ZTH-0092](decisions/CTR-ZTH-0092.md) | superseded |
| UD:§20 | [CTR-TOK-0015](decisions/CTR-TOK-0015.md) | current |
| UD:§20.1 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§20.2 | [CTR-GEN-0002](decisions/CTR-GEN-0002.md) | current |
| UD:§20.3 | [CTR-TOK-0016](decisions/CTR-TOK-0016.md) | current |
| UD:§20.4 | [CTR-TOK-0017](decisions/CTR-TOK-0017.md) | current |
| UD:§20.5 | [CTR-GEN-0004](decisions/CTR-GEN-0004.md) | current |
| UD:§20.6 | [CTR-TOK-0018](decisions/CTR-TOK-0018.md) | current |
| UD:§21 | [NODE-MESH-0083](decisions/NODE-MESH-0083.md) | superseded |
| UD:§21.1 | [NODE-MESH-0084](decisions/NODE-MESH-0084.md) | superseded |
| UD:§21.2 | [NODE-GEN-0080](decisions/NODE-GEN-0080.md) | superseded |
| UD:§21.3 | [NODE-MESH-0011](decisions/NODE-MESH-0011.md) | current |
| UD:§21.4 | [NODE-MESH-0020](decisions/NODE-MESH-0020.md) | current |
| UD:§21.5 | [NET-ALL-0002](decisions/NET-ALL-0002.md) | current |
| UD:§22 | [NODE-MESH-0085](decisions/NODE-MESH-0085.md) | superseded |
| UD:§22.1 | [NODE-LANE-0009](decisions/NODE-LANE-0009.md) | current |
| UD:§22.2 | [NODE-GW-0080](decisions/NODE-GW-0080.md) | superseded |
| UD:§22.3 | [NODE-GSP-0007](decisions/NODE-GSP-0007.md) | current |
| UD:§22.4 | [NODE-MESH-0021](decisions/NODE-MESH-0021.md) | current |
| UD:§22.5 | [NODE-MESH-0004](decisions/NODE-MESH-0004.md) | current |
| UD:§22.6 | [NODE-MESH-0013](decisions/NODE-MESH-0013.md) | current |
| UD:§22.7 | [NODE-MESH-0086](decisions/NODE-MESH-0086.md) | superseded |
| UD:§22.8 | [NODE-LANE-0009](decisions/NODE-LANE-0009.md) | current |
| UD:§22.9 | [NODE-JOB-0081](decisions/NODE-JOB-0081.md) | superseded |
| UD:§22.10 | [NODE-MESH-0022](decisions/NODE-MESH-0022.md) | open |
| UD:§22.10.1 | [NODE-MESH-0023](decisions/NODE-MESH-0023.md) | open |
| UD:§22.10.2 | [NODE-MESH-0087](decisions/NODE-MESH-0087.md) | superseded |
| UD:§22.10.3 | [NODE-GSP-0016](decisions/NODE-GSP-0016.md) | open |
| UD:§22.10.4 | [NODE-MESH-0088](decisions/NODE-MESH-0088.md) | superseded |
| UD:§23 | [NODE-GEN-0017](decisions/NODE-GEN-0017.md) | current |
| UD:§23.1 | [NODE-STO-0004](decisions/NODE-STO-0004.md) | current |
| UD:§23.2 | [NODE-GEN-0001](decisions/NODE-GEN-0001.md) | current |
| UD:§23.3 | [NODE-GEN-0017](decisions/NODE-GEN-0017.md) | current |
| UD:§23.4 | [NODE-SEC-0080](decisions/NODE-SEC-0080.md) | superseded |
| UD:§23.5 | [NODE-LANE-0003](decisions/NODE-LANE-0003.md) | current |
| UD:§23.6 | [NODE-GEN-0081](decisions/NODE-GEN-0081.md) | superseded |
| UD:§23.7 | [NODE-STO-0004](decisions/NODE-STO-0004.md) | current |
| UD:§23.8 | [NODE-GEN-0082](decisions/NODE-GEN-0082.md) | superseded |
| UD:§23.10 | [CLI-SGN-0031](decisions/CLI-SGN-0031.md) | current |
| UD:§23.11 | [CLI-SGN-0032](decisions/CLI-SGN-0032.md) | current |
| UD:§24 | [CTR-MTX-0015](decisions/CTR-MTX-0015.md) | current |
| UD:§24.1 | [CTR-MTX-0015](decisions/CTR-MTX-0015.md) | current |
| UD:§24.2 | [CTR-MTX-0016](decisions/CTR-MTX-0016.md) | current |
| UD:§24.3 | [CTR-MTX-0016](decisions/CTR-MTX-0016.md) | current |
| UD:§25 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§25:fallback | [CTR-ZTH-0031](decisions/CTR-ZTH-0031.md) | open |
| UD:§25:flipped | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| UD:§25:ruling | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| ZL:D1 | [CTR-ZTH-0018](decisions/CTR-ZTH-0018.md) | current |
| ZL:D2 | [CTR-ZTH-0018](decisions/CTR-ZTH-0018.md) | current |
| ZL:D3 | [CTR-ZTH-0026](decisions/CTR-ZTH-0026.md) | current |
| ZL:D4 | [CTR-ZTH-0019](decisions/CTR-ZTH-0019.md) | current |
| ZL:D5 | [CTR-ZTH-0019](decisions/CTR-ZTH-0019.md) | current |
| ZL:D6 | [CTR-ZTH-0014](decisions/CTR-ZTH-0014.md) | current |
| canon:D1 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| canon:D2 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| canon:D7 | [CLI-SGN-0032](decisions/CLI-SGN-0032.md) | current |
| canon:D12 | [ARCH-POS-0006](decisions/ARCH-POS-0006.md) | current |
| canon:D14 | [INT-ODOO-0014](decisions/INT-ODOO-0014.md) | current |
| canon:D17 | [CTR-ZTH-0001](decisions/CTR-ZTH-0001.md) | current |
| governance:D1 | [CTR-GOV-0001](decisions/CTR-GOV-0001.md) | current |
| governance:D2 | [CTR-GOV-0002](decisions/CTR-GOV-0002.md) | current |
| governance:D3 | [CTR-GOV-0003](decisions/CTR-GOV-0003.md) | current |
| governance:D4 | [CTR-GOV-0004](decisions/CTR-GOV-0004.md) | current |
| governance:D5 | [CTR-GOV-0005](decisions/CTR-GOV-0005.md) | current |
| governance:D6 | [CTR-GOV-0006](decisions/CTR-GOV-0006.md) | current |
| governance:D7 | [CTR-GOV-0007](decisions/CTR-GOV-0007.md) | current |
| governance:D8 | [CTR-GOV-0008](decisions/CTR-GOV-0008.md) | current |
| governance:D9 | [CTR-GOV-0009](decisions/CTR-GOV-0009.md) | current |
| governance:bands | [CTR-GOV-0010](decisions/CTR-GOV-0010.md) | current |
| governance:bits-13-14 | [CTR-GOV-0014](decisions/CTR-GOV-0014.md) | current |
| governance:denied-flags | [CTR-GOV-0018](decisions/CTR-GOV-0018.md) | current |
| governance:enum-ids | [CTR-GOV-0016](decisions/CTR-GOV-0016.md) | current |
| governance:hybrid | [CTR-GOV-0012](decisions/CTR-GOV-0012.md) | current |
| governance:moderate-public | [CTR-GOV-0013](decisions/CTR-GOV-0013.md) | current |
| governance:operator-delay | [CTR-GOV-0015](decisions/CTR-GOV-0015.md) | current |
| governance:plus0 | [CTR-GOV-0011](decisions/CTR-GOV-0011.md) | current |
| governance:pqz-size | [CTR-GOV-0019](decisions/CTR-GOV-0019.md) | current |
| governance:regulated-confidential | [CTR-GOV-0017](decisions/CTR-GOV-0017.md) | current |
| msig-nested:N0 | [CTR-UA-0038](decisions/CTR-UA-0038.md) | current |
| msig-nested:N2 | [CTR-UA-0038](decisions/CTR-UA-0038.md) | current |
| msig-nested:N5 | [CTR-UA-0038](decisions/CTR-UA-0038.md) | current |
| msig-nested:N14 | [CTR-UA-0038](decisions/CTR-UA-0038.md) | current |
| msig-nested:N15 | [CTR-UA-0038](decisions/CTR-UA-0038.md) | current |
| net-aptos:L1 | [NET-ALL-0006](decisions/NET-ALL-0006.md) | current |
| net-aptos:L2 | [NET-ALL-0007](decisions/NET-ALL-0007.md) | current |
| net-aptos:L3 | [NET-ALL-0008](decisions/NET-ALL-0008.md) | current |
| net-aptos:L4 | [NET-ALL-0009](decisions/NET-ALL-0009.md) | current |
| net-aptos:L5 | [NET-ALL-0010](decisions/NET-ALL-0010.md) | current |
| net-aptos:L6 | [NET-ALL-0011](decisions/NET-ALL-0011.md) | current |
| net-aptos:L7 | [NET-ALL-0012](decisions/NET-ALL-0012.md) | current |
| net-aptos:L8 | [NET-ALL-0013](decisions/NET-ALL-0013.md) | current |
| net-aptos:L9 | [NET-ALL-0014](decisions/NET-ALL-0014.md) | current |
| net-aptos:L10 | [NET-ALL-0015](decisions/NET-ALL-0015.md) | current |
| net-solana:L1 | [NET-ALL-0006](decisions/NET-ALL-0006.md) | current |
| net-solana:L2 | [NET-ALL-0007](decisions/NET-ALL-0007.md) | current |
| net-solana:L3 | [NET-ALL-0008](decisions/NET-ALL-0008.md) | current |
| net-solana:L4 | [NET-ALL-0009](decisions/NET-ALL-0009.md) | current |
| net-solana:L5 | [NET-ALL-0010](decisions/NET-ALL-0010.md) | current |
| net-solana:L6 | [NET-ALL-0011](decisions/NET-ALL-0011.md) | current |
| net-solana:L7 | [NET-ALL-0012](decisions/NET-ALL-0012.md) | current |
| net-solana:L8 | [NET-ALL-0013](decisions/NET-ALL-0013.md) | current |
| net-solana:L9 | [NET-ALL-0014](decisions/NET-ALL-0014.md) | current |
| net-solana:L10 | [NET-ALL-0015](decisions/NET-ALL-0015.md) | current |
| net-solana:L11 | [NET-ALL-0016](decisions/NET-ALL-0016.md) | current |
| net-solana:L12 | [NET-SOL-0004](decisions/NET-SOL-0004.md) | current |
| owner:2026-10-06:families | [ARCH-POS-0002](decisions/ARCH-POS-0002.md) | current |
| owner:2026-10-06:market-neutral | [ARCH-POS-0004](decisions/ARCH-POS-0004.md) | current |
| owner:2026-10-06:naming | [ARCH-POS-0003](decisions/ARCH-POS-0003.md) | current |
| owner:2026-10-06:node-independent | [ARCH-POS-0005](decisions/ARCH-POS-0005.md) | current |
| owner:2026-10-06:precedence | [ARCH-POS-0001](decisions/ARCH-POS-0001.md) | current |
| owner:2026-10-07:chain-7622 | [NET-EVM-0002](decisions/NET-EVM-0002.md) | current |
| owner:2026-10-07:immutable | [CTR-GEN-0002](decisions/CTR-GEN-0002.md) | current |
| owner:2026-10-07:pqz-metatx | [CTR-PQZ-0015](decisions/CTR-PQZ-0015.md) | current |
| reorg:Q1 | [NODE-JOB-0019](decisions/NODE-JOB-0019.md) | current |
| reorg:Q2 | [ARCH-POS-0007](decisions/ARCH-POS-0007.md) | current |
| reorg:Q3 | [NET-TON-0002](decisions/NET-TON-0002.md) | current |
| reorg:Q4 | [NET-TON-0003](decisions/NET-TON-0003.md) | current |
| reorg:Q5 | [CTR-ZTH-0032](decisions/CTR-ZTH-0032.md)(curve), [CTR-ZTH-0033](decisions/CTR-ZTH-0033.md)(dev-chain) | open/superseded (split) |
| reorg:Q6 | [NODE-MESH-0024](decisions/NODE-MESH-0024.md) | open |
| reorg:Q7 | [NODE-IDX-0007](decisions/NODE-IDX-0007.md) | open |
| reorg:Q8 | [NODE-OPS-0016](decisions/NODE-OPS-0016.md) | current |
| reorg:Q9 | [ARCH-POS-0008](decisions/ARCH-POS-0008.md) | current |
| reorg:Q10 | [ARCH-POS-0007](decisions/ARCH-POS-0007.md) | current |
| reorg:Q11 | [ARCH-POS-0009](decisions/ARCH-POS-0009.md) | current |
| reorg:Q12 | [NODE-GEN-0018](decisions/NODE-GEN-0018.md) | current |
| reorg:Q13 | [ARCH-POS-0007](decisions/ARCH-POS-0007.md) | current |
| reorg:Q14 | [ARCH-POS-0007](decisions/ARCH-POS-0007.md) | current |
| req:blockchain.md:celo-fee-currency | [NET-EVM-0001](decisions/NET-EVM-0001.md) | open |
| req:blockchain.md:hcs-anchoring | [NET-HED-0001](decisions/NET-HED-0001.md) | open |
| req:blockchain.md:hedera-schedule | [NET-HED-0002](decisions/NET-HED-0002.md) | open |
| req:blockchain.md:ibc | [NET-COS-0001](decisions/NET-COS-0001.md) | open |
| req:blockchain.md:session-keys | [CLI-SGN-0001](decisions/CLI-SGN-0001.md) | open |
| req:blockchain.md:usd-velocity | [NODE-LANE-0001](decisions/NODE-LANE-0001.md) | open |
| typed-signing:TS-D1 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| typed-signing:TS-D2 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| typed-signing:TS-D3 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| typed-signing:TS-D4 | [CTR-UA-0033](decisions/CTR-UA-0033.md) | current |
| typed-signing:TS-D5 | [CTR-UA-0035](decisions/CTR-UA-0035.md) | current |
| typed-signing:TS-D6 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| typed-signing:TS-D7 | [CTR-UA-0007](decisions/CTR-UA-0007.md) | current |
| typed-signing:TS-D8 | [NET-SOR-0017](decisions/NET-SOR-0017.md) | current |
| typed-signing:TS-D9 | [NET-SOR-0017](decisions/NET-SOR-0017.md) | current |
| typed-signing:TS-D10 | [CTR-UA-0036](decisions/CTR-UA-0036.md) | current |
| typed-signing:TS-D11 | [CTR-UA-0036](decisions/CTR-UA-0036.md) | current |
| typed-signing:TS-D12 | [CTR-UA-0036](decisions/CTR-UA-0036.md) | current |
| typed-signing:TS-D13 | [CTR-UA-0036](decisions/CTR-UA-0036.md) | current |
| typed-signing:TS-D14 | [CTR-MTX-0017](decisions/CTR-MTX-0017.md) | current |
| typed-signing:TS-D15 | [CTR-MTX-0011](decisions/CTR-MTX-0011.md) | current |
| typed-signing:TS-D16 | [CTR-MTX-0009](decisions/CTR-MTX-0009.md) | current |
| typed-signing:TS-D17 | [CTR-ZTH-0037](decisions/CTR-ZTH-0037.md) | current |
| typed-signing:TS-D18 | [CTR-MTX-0007](decisions/CTR-MTX-0007.md) | current |
| typed-signing:TS-D19 | [CTR-MTX-0027](decisions/CTR-MTX-0027.md) | current |
| typed-signing:TS-D20 | [CTR-PQZ-0021](decisions/CTR-PQZ-0021.md) | current |
| typed-signing:TS-D21 | [NODE-JOB-0020](decisions/NODE-JOB-0020.md) | current |
<!-- END alias-index -->
