> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# Off-chain mode on Cloudflare or on Supabase: two independent deployment options

Research of 2026-11-25 for the owner. **Nothing here is decided, specified, scheduled or built.** No build of an off-chain
mode is decided (owner 2026-11-25: "Tôi chưa hề đề cập build ledger service", recorded in
[2026-11-25-treekem-beyond-256.md](2026-11-25-treekem-beyond-256.md)); every design below is a proposal. Any SCaaS
cryptographic code it names is **UNAUDITED** ([ARCH-POS-0014](../decisions/ARCH-POS-0014.md)).

The two targets, **Cloudflare** (§3) and **Supabase cloud** (§4), are **separate, unrelated options**. Each section is a
complete deployment on its own; neither depends on the other and no part of one is used in the other. §2 lists what either
option must do (taken from the rulings, not a shared design); §5 compares them side by side.

Tags: **[F]** a fact read on 2026-11-25 in a primary source (vendor docs, pricing pages, changelogs; the page's own
modification date where it showed one) or, for SCaaS, a repository path or rule id; **[V]** a vendor's or library author's
claim about its own product, not checked by us; **[S]** a secondary source; **[B]** background from a published standard or
from memory, not re-read; **[U]** could not be confirmed; **[I]** our inference; **[E]** an estimate, paper arithmetic, no run.
Several Supabase documentation pages carried text addressed to AI agents (asking for a feedback report); it was ignored as data.

**Contents**

0. [Summary](#0-summary)
1. [Scope and the rulings taken as given](#1-scope-and-the-rulings-taken-as-given)
2. [What either option must do](#2-what-either-option-must-do)
3. [Option C: Cloudflare](#3-option-c-cloudflare)
4. [Option S: Supabase cloud](#4-option-s-supabase-cloud)
5. [Comparison (two independent options)](#5-comparison-two-independent-options)
6. [What each is best for (proposals)](#6-what-each-is-best-for-proposals)
7. [Risks](#7-risks)
8. [Open questions for the owner](#8-open-questions-for-the-owner)
9. [Sources, and what could not be confirmed](#9-sources-and-what-could-not-be-confirmed)

## 0. Summary

- **Both targets can host the off-chain mode for PqChat and PqVault** as the owner shaped it: one API service that checks
  every record's UA signature and nonce with the contracts' rules, open reads, UAs registered as on chain, accepted records
  never deleted [I].
- **The default code is `clients/clientkeys`, in JS/TS, on both targets** (owner 2026-11-25). It uses only `@noble/*` and
  `@scure/*` plus Web Crypto (`crypto.getRandomValues`, `crypto.subtle`), no Node-only module [F, `package.json`, `src/`], so it
  fits Workers and Deno. ua-rs compiled to WASM is a fallback only, for speed or for kinds JS lacks.
- **Gaps to close before any such service (ARCH-POS-0018: no kind disabled):** clientkeys has no verifier for the group kinds
  `0x0110`-`0x0113` (MuSig2, FROST; `UANotVerifiable`), and its `msig` check lives on the test side only; ua-rs on
  `wasm32-unknown-unknown` has no FN-DSA (`KindUnavailable`, PQClean's C needs a libc) [F, `clients/ua-rs/build.rs`]. The two
  cover each other's gap.
- **PQ verify fits both runtimes in pure JS [E]:** noble ML-DSA-65 verify 1.6 ms on an Apple M4 [V], ML-DSA-87 about 2.7 ms [E],
  so about 2.5-7 ms on a server core [E]. Workers **Paid** (30 s CPU default, 5 min max) and Supabase (2 s CPU per worker) hold
  it; Workers **Free** (10 ms) does not hold the BLS kinds (about 10 ms each in noble) nor multi-signature records, so it is out
  for production under ARCH-POS-0018.
- **Cloudflare shape:** a Worker (JS/TS) verifies; **one Durable Object per session and per vault** (single-threaded, strongly
  consistent SQLite, 10 GB) orders and enforces the slot "one child per parent" with no race [F]; D1 holds the UA registry; R2
  (with bucket locks) archives sealed segments.
- **Supabase shape:** an Edge Function (TypeScript on Deno 2.1, the only languages Supabase lists, plus WASM) verifies and calls
  one SQL function; Postgres keeps every record append-only (grants revoked, refusing triggers), the slot is a **primary key**,
  nonces are unique indexes; reads are PostgREST with the publishable key as the `anon` role, `SELECT` only, no JWT [F].
- **Payloads fit both:** a TreeKEM commit (about 30 KB at depth 9, about 55-58 KB at depth 18 [E]), a 1,688-B wrap, a 4,627-B
  ML-DSA-87 signature and a 16,416-B vault item are far under every limit (DO row 8 MB, D1 row 2 MB, Postgres field 1 GB) [F];
  only a cold commit at depth 18 (up to about 420 MB of ciphertext [E]) needs the chunked upload the contracts already use.
- **Neither is tamper-evident by itself.** Both need a hash chain per session, vault and token, signed heads, and optionally the
  anchoring level 1 of the TreeKEM note (a periodic Merkle root on chain). D1 Time Travel and Supabase PITR restore **in place**,
  deleting newer accepted records: an operator rule must forbid that use.
- **Costs [E]** for 1,000 sessions x 1,000 messages a day (about 30 M records a month, about 180 GB a month kept for ever): about
  USD 95 a month on Cloudflare in month 1 and about USD 130 in month 12 with R2 archiving; about USD 350 and USD 700 or more on
  Supabase. Storage of PQ signatures that are never deleted and (Supabase) egress dominate.
- **Tokens off chain (owner 2026-11-25) is possible only as a single-operator ledger of value** [I]. The way that keeps "one rule
  everywhere" is to run **the same deployed bytecode** in an embedded EVM over state in the store; revm compiled to WASM is fast
  enough, EthereumJS probably is not for software ML-DSA (about 1,700x slower than revm on evm-bench [S]); a Durable Object's
  synchronous SQLite suits revm, Postgres's async access does not. Re-implementing token logic in TS is the divergence risk the
  repository already paid for.
- **The trust model stays plain:** the API service is the only executor and orderer; it can refuse, delay or (with tokens) freeze
  value, never forge a UA-signed record; double spends are prevented only by its single order; readers verify by replaying the
  log or against signed, anchored checkpoints. Value off chain raises custody and regulatory questions for the owner (§8).

## 1. Scope and the rulings taken as given

**The owner's rulings for an off-chain mode** (2026-11-24 and 2026-11-25; recorded in
[2026-11-25-treekem-beyond-256.md](2026-11-25-treekem-beyond-256.md) "Owner answers", the reserved values in
[CTR-CHAT-0025](../contracts/pqchat.md#CTR-CHAT-0025) and its decisions entry), taken as given:

1. One **API service** reads and writes the store; no committee, no node set, no consensus.
2. It authenticates **each record by its UA signature** (and nonce) with the contracts' own rules, **instead of JWT**.
3. **Reads are open to anyone**, as on chain; the data are ciphertexts.
4. **UAs register as on chain** ("UA cũng đăng ký như onchain"): the same registration records, rules and key formats as the EVM
   `UARegistry` ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007), [CTR-UA-0015](../contracts/accounts.md#CTR-UA-0015),
   [CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)): PQ signing kinds ML-DSA-44/65/87, FN-DSA-512/1024, SLH-DSA-128s, `msig`,
   the passkey kind `webauthn-p256`, the classical and group kinds, KEM keys and their versions, kept in the store.
5. PqChat **`groupMode = 2`** (the whole group off chain, TreeKEM depth up to 18) and **`groupMode = 3`** (membership on chain, KEM
   bytes off chain) are reserved values; nothing about them is specified.
6. The repository's absolute rules apply where they can: **never lose ciphertext** (accepted records are never deleted; out of
   quota means refusing new writes), **no decryption oracle** ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)), **explicit typed
   records**, **state-only recovery** (a client recovers from what the service serves, verifying every signature itself), **one
   rule everywhere**.

**The owner's messages of 2026-11-25 on this note** (relayed by the controller), verbatim with an English rendering:

- "Vì sao phải dùng wasm, mà không dùng js/ts, mình đã có client js/ts rồi mà nhỉ? Supabase chọn ngôn ngữ phù hợp." (Why WASM
  rather than JS/TS, when we already have a JS/TS client? For Supabase, choose the language that fits.) Hence §2.3: clientkeys is
  the default code on both targets; WASM from ua-rs is a fallback.
- "Phần offchain không chỉ PqChat, mà cả PqVault." (The off-chain part is not only PqChat but PqVault too.) Hence parallel
  PqChat and PqVault parts in §3 and §4.
- "Bản Offchain có thể làm luôn cả contract Token, số dư .v.v." (The off-chain version could do the token contracts too,
  balances and so on.) Hence §2.5 and a token part in §3 and §4, research only.

Context read: [2026-11-24-offchain-ledger-backends.md](2026-11-24-offchain-ledger-backends.md) ("ledger note"; its §2 says what a
database gives up against a chain, §5 maps PqChat and PqVault function by function, §6.4 sketches an anchor contract),
[2026-11-25-treekem-beyond-256.md](2026-11-25-treekem-beyond-256.md) ("TreeKEM note"; the three anchoring levels and the owner's
off-chain shape), [2026-11-25-farcaster-comparison.md](2026-11-25-farcaster-comparison.md) ("Farcaster note"; registry reads
pinned and named in each record, forward-only revocation, no pruning).

## 2. What either option must do

This section lists requirements drawn from the rulings and the contracts. It is not a design shared by the two options; §3 and
§4 each meet it on their own.

### 2.1 Records and the checks the service runs, per app

| App | Records (typed EIP-712, client-signed) | Checks the service must run, as the contract does | Ordering it must enforce |
|---|---|---|---|
| **UA registry** | `register` with its `pop`, `registerMsig` / `updateMsig`, derived UAs, `setKemKey` versions, PQZ key records ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007), [CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032), [CTR-UA-0042](../contracts/accounts.md#CTR-UA-0042)) | key data per kind, the id as the hash of key data ([CTR-UA-0002](../contracts/accounts.md#CTR-UA-0002)), the PoP, the registration digest, `msig` structure | write-once records and KEM versions (monotonic); `updateMsig` in nonce order per UA |
| **PqChat** | `PqChatSession`, `PqChatEpoch` (rekey), wraps in chunks, leave, remove, `PqChatMessage`, topics; tree commits for mode 1 and later 2 | signature in `DS_C` ([CTR-CHAT-0003](../contracts/pqchat.md#CTR-CHAT-0003)); nonce scopes ([CTR-CHAT-0004](../contracts/pqchat.md#CTR-CHAT-0004)); members' KEM keys; wraps against signed hashes ([CTR-CHAT-0007](../contracts/pqchat.md#CTR-CHAT-0007)); rights against the parent; exits at the head ([CTR-CHAT-0010](../contracts/pqchat.md#CTR-CHAT-0010), [CTR-CHAT-0020](../contracts/pqchat.md#CTR-CHAT-0020)); messages under a complete epoch with a fresh counter ([CTR-CHAT-0011](../contracts/pqchat.md#CTR-CHAT-0011)); the tree checks ([CTR-CHAT-0027](../contracts/pqchat.md#CTR-CHAT-0027)) | **the slot**: at home the first complete child of a parent takes it, no other child lands or completes there ([CTR-CHAT-0008](../contracts/pqchat.md#CTR-CHAT-0008)) |
| **PqVault** | `PqVaultCreate`, `PqVaultEpoch`, `addVaultWraps`, `PqVaultLeave`, `PqVaultRemove`, `PqVaultItem`, `PqVaultEdit`, `PqVaultBatch` ([CTR-PQV-0003](../contracts/pqvault.md#CTR-PQV-0003), [CTR-PQV-0006](../contracts/pqvault.md#CTR-PQV-0006)) | signature in `DS_V` through the portable app path ([CTR-PQV-0017](../contracts/pqvault.md#CTR-PQV-0017)); nonce scopes ([CTR-PQV-0004](../contracts/pqvault.md#CTR-PQV-0004)); only admins rekey ([CTR-PQV-0013](../contracts/pqvault.md#CTR-PQV-0013)); exits at the head within `EXIT_LAG_MAX` = 16 ([CTR-PQV-0006](../contracts/pqvault.md#CTR-PQV-0006)); item writes under a complete head epoch by a member ([CTR-PQV-0007](../contracts/pqvault.md#CTR-PQV-0007)); removed or departed members write nothing; ciphertext 32 to 16,416 B, `sealedInfo` 28 to 16,412 B ([CTR-PQV-0014](../contracts/pqvault.md#CTR-PQV-0014)); batches of one vault, epoch and author ([CTR-PQV-0009](../contracts/pqvault.md#CTR-PQV-0009)); `groupMode` 0 only ([CTR-PQV-0018](../contracts/pqvault.md#CTR-PQV-0018)) | **the same slot** for vault epochs; **item versions**: an edit is version `count + 1` only, the refusal is the conflict signal ([CTR-PQV-0008](../contracts/pqvault.md#CTR-PQV-0008)) |
| **Tokens** (owner 2026-11-25, research) | UA-signed `mtx*` operations: mint, transfer, pay, burn, roles, fees, relayable with a fee of 0 | everything a token contract checks: signature, lane nonces, expiry, roles, limits, balances, fee rules, the confidential kinds' proofs | **one total order per contract** (or for all contracts a call touches): the only guard against a double spend off chain |

Only the portable PqVault mode 0 maps off chain; mode 1 is chain-bound by definition (`DS_B` names a chain id and the
instance), as the ledger note §5.2 found [F, CTR-PQV-0017]. The home of an off-chain session or vault can be named by the
convention of the ledger note §5.4 (a non-zero `homeChain` that is no chain's id) with no contract change [I].

**What the service stores.** On chain a message keeps its signature's hash in state and its bytes in the event
([CTR-CHAT-0011](../contracts/pqchat.md#CTR-CHAT-0011)), an item its `sigHash` ([CTR-PQV-0005](../contracts/pqvault.md#CTR-PQV-0005)). Off
chain there is no event log, so the service keeps **every record with its full `UASig`** [I]: a client then verifies every
signature it reads (the stronger setting `require_signed_records` of [CLI-PQC-0015](../clients/pqchat-core.md#CLI-PQC-0015) by
construction).

**Registry reads inside a check.** KEM versions and registrations are write-once, so "key version v of UA u exists" once true
stays true and needs no lock across stores [I]. An `msig` structure changes with `updateMsig`: the record should name the
registry position it was checked against (the Farcaster note's lesson "registry reads pinned and named in each record") [I].

### 2.2 Sizes

| Item | Size | Source |
|---|---|---|
| ML-DSA-44 / -65 / -87 signature, key | 2,420 / 3,309 / 4,627 B; 1,312 / 1,952 / 2,592 B | [F, FIPS 204; `clients/ua-rs/src/lib.rs` kind table] |
| FN-DSA-512 / -1024 signature (padded), key | 666 / 1,280 B; 897 / 1,793 B | [F, `clients/ua-rs/src/falcon.rs`] |
| SLH-DSA-SHA2-128s signature, key | 7,856 B; 32 B | [F, accounts.md kind table] |
| A KEM wrap (ML-KEM-1024 hybrid) | 1,688 B | [F, TreeKEM note] |
| TreeKEM commit, warm path | about 30 KB at depth 9; about 55-58 KB at depth 17-18 | [E, TreeKEM note] |
| TreeKEM cold or fragmented commit | up to N − 1 ciphertexts: about 420 MB at depth 18 | [E, 262,143 x about 1.6 KB] |
| PqVault item ciphertext; `sealedInfo` | 32 to 16,416 B; 28 to 16,412 B | [F, CTR-PQV-0014] |
| A chat message record kept off chain | about 1 KB ciphertext + about 0.2 KB fields + 3.3-4.6 KB signature: about 5 KB, about 6 KB with indexes | [E] |
| PQZ ciphertext; public key; PQZL transfer proof; PQZH proof | 16,512 B (n2048-kmax1024; up to 22,528 B at the other sets); 16,384 B; 42,762 B; about 231 KB | [F, [pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md)] |

### 2.3 The verification code: clientkeys by default, ua-rs WASM as a fallback

**clientkeys is the default** (owner 2026-11-25). Facts [F, `clients/clientkeys/package.json`, `src/`, read 2026-11-25]:

- Dependencies: `@noble/post-quantum` 0.7.1 (ML-DSA, SLH-DSA, Falcon padded), `@noble/curves` 2.4.0, `@noble/hashes`,
  `@noble/ciphers`, `@scure/base`, `@scure/bip32`, `@scure/bip39`, `@scure/sr25519`. ES modules (`"type": "module"`), bundled
  with esbuild today.
- Platform APIs used in `src/`: `crypto.getRandomValues` and `crypto.subtle` (AES-GCM) only; no `node:` import, no `require`, no
  `Buffer`, no `process`. `webauthn.js` touches `navigator.credentials`, but only on the signing side; the verifiers do not.
  Both Workers and Deno provide Web Crypto [B]. So the verify modules should load unchanged in a Worker and in an Edge Function
  [I]; nothing was run.
- Verifiers present: `src/ua-verify.js` (every derived kind it supports, `verifyRegistration`, `verifyKemRecord`,
  `verifyPqzKeyRecord`, the rules of ua-rs `ua_portable::check_*`, the same rows and errors), `src/pq.js`, `src/pqchat.js`,
  `src/pqchat-tree.js` and `src/treekem.js` (the tree math and replay, `TREE_LEAVES_MAX` 512, `TREE_CHANGES_MAX` 20),
  `src/pqvault.js`, `src/bls-multi.js`; cross-checked with ua-rs and the contracts through `smartcontracts/vectors/`.
- **Gaps** [F]: the group kinds `0x0110`-`0x0113` "have no verifier here: `UANotVerifiable`, never an acceptance"
  (`src/ua-verify.js` header); `msigOk` is in `test/ua-verify.js`, not in `src/`. ua-rs has both (`groups::verify`, its `msig`
  path). A JS service would need the MuSig2 and FROST verifiers (BIP-327 KeyAgg plus BIP-340; RFC 9591) and the `msig` check
  moved to `src/`, each read against the same vector rows; dropping the kinds is not an option (ARCH-POS-0018).
- **What is not in clientkeys either**: the contracts' full acceptance (nonce bitmaps, the slot, rights, exit lag, shapes, named
  errors) exists only in Solidity; clients replay and verify, they do not accept. The service's acceptance is new code in either
  language, to be pinned by new vector rows (accept and refuse, with the contract's error names) read by the contracts' tests
  too [I].

**ua-rs WASM is the fallback** [F, `clients/ua-rs/Cargo.toml`, `build.rs`, CI job `ua-rs-targets`]: `--no-default-features
--features pq` is the verify-only identity layer, compiled for `wasm32-unknown-unknown` in CI (compile only, not run). On wasm32
the Falcon kinds are `KindUnavailable`: "PQClean's C needs a libc (`stdlib.h`, `malloc` in fips202.c) that
wasm32-unknown-unknown lacks" (`build.rs`). So a WASM fallback keeps Falcon on the JS side (noble `falcon512padded`,
`falcon1024padded`), or needs a pure-Rust Falcon or a libc shim [I].

**Verify cost per signature** (JS figures from the noble READMEs on an Apple M4 [V]; the rest [E]):

| Kind | noble on M4 | JS on a server core [E, x1.5-2.5] | ua-rs in WASM [E] |
|---|---|---|---|
| ML-DSA-44 | about 1.0 ms [E, x0.63 of -65, from the reference cycle ratio] | 1.5-2.5 ms | 0.2-0.4 ms |
| ML-DSA-65 | 1.64 ms (610 ops/s) [V] | 2.5-4 ms | 0.3-0.5 ms |
| ML-DSA-87 | about 2.7 ms [E, x1.67, ratio of the reference cycles 871,609 / 522,267 [F, pq-crystals]] | 4-7 ms | 0.5-0.9 ms |
| FN-DSA-512 / -1024 | 0.46 ms (2,160 ops/s) [V] / about 0.9 ms [E] | 0.7-2.3 ms | not available on wasm32 |
| SLH-DSA-SHA2-128s | 1.1 ms [V] | 1.7-2.8 ms | [U] |
| `webauthn-p256` (P-256) | 1.09 ms [V] | 1.6-2.7 ms | [U] |
| secp256k1 ECDSA / ed25519 | 0.74 / 0.67 ms [V] | 1.1-1.9 ms | [U] |
| BLS12-381 (short signature) | 9.98 ms [V] | 15-25 ms | [U] |
| `bls12381-multi`, n members | about (n + 1) pairings: up to about 65 x 5 ms [E] | 0.5-0.8 s at n = 64 | [U] |

The WASM column takes the reference C figures (Dilithium3 verify 522,267 cycles, Dilithium5 871,609, Skylake [F, pq-crystals])
at about 2.5 GHz and a WASM factor of 1.5-2.5 [E]; it was not measured. The first call in a fresh isolate is slower (JIT warm-up)
[B]. A record costs one verify per signature: an `msig` of k PQ members is k verifies, plus the registration digest.

### 2.4 Tamper evidence and anchoring

Neither target proves anything to an outsider [I]; the ledger note §2 and §3 explain why a database is not a log. The minimum
both options can add, with no chain:

- **A hash chain per session, per vault, per token contract:** `head_n = H(head_{n-1} ‖ seq ‖ recordHash)`, kept beside each
  record; the service signs each head with its own key (a key of the service, not of a subject).
- **Signed answers:** every read answer carries the head it was served at, so two readers who compare heads see a fork [I].
- **Anchoring level 1** of the TreeKEM note: one Merkle root of every head per period, posted on one or more chains, gives tamper
  evidence, a timestamp and evidence of equivocation; it needs an anchor contract (the ledger note's `LogAnchor`, a new catalogue
  class, after the freeze) [I]. Levels 2 (session anchor) and 3 (membership on chain, `groupMode = 3`) are the TreeKEM note's.

### 2.5 Tokens off chain: three ways to keep the rules equal

The owner asked whether the off-chain mode could also carry the token contracts and balances. Research only; value off chain is
the case the ledger note §4 marked "never" before the owner's direction of 2026-11-24, so this section states what it would take,
not a recommendation.

**(1) Re-implement the token logic in the service (TS, on clientkeys' typed encoders).** Small runtime, fast. But it is a second
implementation of `ERC20MetaTx`, the UA path, fees, roles, governance bits, the regulated kinds, PQZ and Zether: every rule
written twice. The repository's own record is that three P0s sat behind green tests (AGENTS.md); vectors cover only the rows they
hold. A divergence here is not a display bug: it creates or destroys value. Mitigation would be differential runs against the EVM
on every operation, which is option (2) with extra steps [I].

**(2) Run the same compiled bytecode in an embedded EVM inside the service**, over contract state kept in the store. "One rule
everywhere" then holds by construction: the off-chain mode executes exactly the deployed code [I]. Facts and estimates:

- **EthereumJS** (`@ethereumjs/evm` v10): every hardfork Frontier to Osaka, Amsterdam experimental (EIP-8037 state gas listed),
  EIP-2537 on `@noble/curves`, EIP-7951 P-256, a `customPrecompiles` option, pure JS, no Node-only primitives, about 422 KB
  (110 KB gzipped) [V, repository README]. Speed: on the evm-bench suite EthereumJS was about 2,217x slower than evmone and about
  1,725x slower than revm [S, evm-bench README, undated, versions not stated; EthereumJS has changed since].
- **revm** (Rust): `no_std` "intended for use as a wasm library"; some precompile backends are C (secp256k1, BLS through blst,
  KZG) and do not build for wasm without pure-Rust alternatives; Amsterdam work (EIP-8037, devnet updates) in the `revm-handler`
  changelog of May 2026 [S, docs.rs and lib.rs pages; not confirmed in revm's own docs]. On evm-bench revm was 1.29x evmone [S].
- **The contracts need Amsterdam rules** [F, `smartcontracts/evm/foundry.toml` `evm_version = "amsterdam"`], code up to 131,072 B
  (CTR-GOV-0019; `WrappedPqzToken` is above 64 KiB, `size-baseline.json`) and EIP-8037 accounting. Both EVMs allow a larger code
  size by option [B]; whether either matches the reference chain's Amsterdam semantics byte for byte is [U] and would need the
  repository's forge suites run against it.
- **Precompiles are absent** in an embedded EVM unless the service supplies them, so the contracts' software paths apply
  (ARCH-POS-0018). ML-DSA in Solidity on the cached expanded key costs about 5.95 M gas (ML-DSA-65) and 8.86 M (ML-DSA-87); FN-DSA-512
  about 2.3 M; SLH-DSA about 0.79 M [F, [accounts.md](../contracts/accounts.md) gas rows]. Alternatively the service registers
  native precompiles (EIP-8355 ML-DSA from ua-rs or noble; the PQZ precompile from `pqz-core`, whose gate already has a wasm32
  replay step [F, CI header]) at the addresses a SCaaS chain uses: that is the "precompile may ship to customer chains" case, and
  the contracts probe for it as they do on any chain [I].
- **CPU per operation [E]**: a UA transfer with an ML-DSA-65 signature is about 6.3 M gas on the software path (5.95 M verify plus
  about 0.31 M of transfer logic, the measured `UA_CONSUMER_RESERVE_GAS` row [F, accounts.md]). In revm-in-WASM that is about
  10-30 ms; in EthereumJS, scaled by the evm-bench ratio, several seconds (about 5-10 s), and about 0.3-0.5 s even with a native
  ML-DSA precompile [E, from an undated benchmark]. So **revm-in-WASM is the only embedded EVM that fits** a per-request budget and
  a single writer's throughput; EthereumJS fits low rates with native precompiles only [E].
- **PQZ and Zether**: a PQZ token verifies a PQZL proof either through the `PQZ` precompile (`PRECOMPILE` tokens) or by an
  off-chain verifier's signed verdict (`OFFCHAIN` tokens) [F, pq-zero-knowledge.md, CTR-PQZ-0027]; p99 verify under about 11 ms
  natively [F]; in WASM about 15-35 ms [E]. Classical Zether verifies Σ-protocols and Bulletproofs on the EIP-2537 precompiles,
  about 3.3 M gas on chain [F, pq-zero-knowledge.md] [E: tens to hundreds of ms in an embedded EVM on noble or arkworks BLS, U].
  Ciphertexts stay in the contracts' state, so in the store: "never lose ciphertext" holds as long as the store never deletes.
  The service decrypts nothing; it checks proofs only (no oracle, ARCH-POS-0013) [I].
- **State mapping**: an EVM state is accounts, code and storage slots. A store row per `(address, slot) → value` plus account and
  code rows, and a log of every accepted operation with its result. Readers recompute state by replaying the log with the same
  bytecode in any EVM (anvil, revm) and compare a **state root** per checkpoint [I].
- **Ordering**: one writer per contract while an operation touches one contract's storage (a token transfer reads the registry,
  which is monotonic for keys); one writer for every contract an operation touches otherwise (DEX settlement, wraps, the factory).
  At about 30 ms per operation a single writer does about 30 operations a second [E].

**(3) Anything better.** The simplest way to execute exactly the deployed code with one orderer is **a chain with one block
producer**: a single Nethermind or reth node with one sealer (the SCaaS testnet already has a Clique block signer [F,
[pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md), "what stays classical"]). The node, indexer, adapters and every consumer then work unchanged, with
the same trust model as the embedded EVM (one operator orders) but no new executor to write. Neither target hosts a chain node
natively: Cloudflare Containers might (Workers Paid; instance sizes, disk persistence and pricing [U]); Supabase cannot [I]. A
middle path is an embedded EVM plus anchored state roots plus an on-chain exit contract that verifies a state proof, which is a
validium with one sequencer [B] and inherits its data-availability problem (an operator who withholds state freezes exits).

**The trust model, plainly** (for every token variant) [I]: the API service is the **only executor**. It orders operations and so
prevents double spends **only by its single order**; it can refuse, delay or reorder pending operations, and it can freeze value
by withholding state; it cannot forge a UA-signed operation. Readers verify by re-executing the public log with the same bytecode,
or trust signed and anchored checkpoints. Balances held only in the operator's store are a liability of whoever runs it, not
assets on a chain; the node rule "never holds subject funds or keys" has an off-chain analogue that this design does **not**
satisfy for value (§8 Q9).

## 3. Option C: Cloudflare

### 3.1 Platform facts

| Item | Free | Paid | Source |
|---|---|---|---|
| Languages | JavaScript, TypeScript, Python Workers, Rust; WebAssembly (C, C++, Kotlin, Go) | same | [F, Workers "Languages", 2026-07-03]; Python's and Rust's stage not stated [U] |
| CPU per HTTP request | 10 ms | 30 s default, up to 5 min (`limits.cpu_ms`) | [F, Workers limits, 2026-11-19] |
| Memory per isolate | 128 MB | 128 MB | [F] |
| Request body | 100 MB (Free, Pro), 200 MB Business, up to 5 GB Enterprise | | [F] |
| Response size | no Workers limit (cache 512 MB) | | [F] |
| Worker size | 64 MiB uncompressed | 64 MiB | [F] |
| Subrequests | 50 | 10,000 default | [F] |
| Workers price | 100,000 requests a day | USD 5 a month; 10 M requests and 30 M CPU-ms included; USD 0.30 per M requests, USD 0.02 per M CPU-ms | [F, Workers pricing] |
| **Durable Objects (SQLite)** | 5 GB total; 1 GB per object (FAQ) | 10 GB per object; unlimited per account; row or value up to 8 MB; SQL statement 100 KB; 30 s CPU (up to 5 min); 1,000 requests a second per object (soft) | [F, DO limits, 2026-11-13] |
| DO behaviour | "single-threaded and cooperatively multi-tasked"; "durable, transactional, and strongly consistent storage"; `transactionSync`; outgoing messages pause until writes are confirmed on disk (output gate); PITR to any point in the last 30 days, restoring the whole object | | [F, DO pages, 2026-11-18 / 11-21; SQLite API 2026-09-21] |
| DO price | 100,000 requests, 13,000 GB-s a day | 1 M requests, 400,000 GB-s included; USD 0.15 per M requests; USD 12.50 per M GB-s (128 MB per object, billed while active or idle without hibernation); rows read USD 0.001 per M after 25 G; rows written USD 1.00 per M after 50 M; storage USD 0.20 per GB-month after 5 GB | [F, DO pricing, 2026-11-13] |
| **D1** | 500 MB per database, 10 databases | 10 GB per database; 1 TB per account (raisable); row, string or BLOB 2 MB; SQL statement 100 KB; 100 bound parameters; 1,000 queries per invocation; single-threaded, one query at a time | [F, D1 limits, 2026-11-20] |
| D1 consistency | writes go to one primary; read replicas asynchronous; the Sessions API (bookmarks) gives monotonic reads and read-your-writes | | [F, read replication, 2026-08-10] |
| D1 Time Travel | 7 days | 30 days, any minute; **a restore is destructive and replaces the data in place** | [F, Time Travel, 2026-11-20] |
| D1 price | 5 GB | rows as DO; storage USD 0.75 per GB-month after 5 GB | [F] |
| **R2** | 10 GB-month, 1 M Class A, 10 M Class B | USD 0.015 per GB-month; Class A USD 4.50, Class B USD 0.36 per M; **no egress fee**; objects up to about 5 TiB; one write a second per key | [F, R2 pricing and limits, 2026-10-30] |
| R2 bucket locks | block deletion and overwrite for a period, until a date, or indefinitely; a rule can be removed from the dashboard, Wrangler or API by a token allowed to edit bucket configuration; no compliance mode named | | [F, bucket locks, 2026-10-28] |
| Queues | messages up to 128 KB; 5,000 a second per queue; retention up to 14 days (24 h on Free) | | [F, Queues limits, 2026-10-30] |
| Local development | `wrangler dev`, Miniflare running a local `workerd`; KV, R2, D1 and Durable Objects simulated; PITR not in local development | | [F, Miniflare page 2026-10-18; DO SQLite API] |

### 3.2 Architecture

```mermaid
flowchart LR
  C["client (SDK / clientkeys)<br/>signs typed records"] -->|"POST named fields"| W["API Worker (JS/TS)<br/>clientkeys verifiers"]
  W -->|"key lookup"| R[("D1: UA registry<br/>registrations, KEM versions, msig")]
  W -->|"verified record"| S["Durable Object per session<br/>SQLite: records, slots, nonces, head"]
  W -->|"verified record"| V["Durable Object per vault<br/>SQLite: epochs, items, versions, head"]
  W -->|"token op (research)"| T["Durable Object per contract<br/>embedded EVM, state rows, op log"]
  S --> A[("R2 + bucket lock<br/>sealed segments")]
  V --> A
  T --> A
  K["Cron Worker<br/>Merkle root of all heads"] --> S
  K --> V
  K --> T
  K -->|"optional anchor"| X[("anchor contract on a chain")]
  Q["anyone: open GET"] --> W
```

- **Where the API runs.** One Worker, JS/TS with clientkeys bundled (Workers **Paid**: the 10 ms Free budget does not hold a BLS
  verify or a multi-signature record, so Free would disable kinds, ARCH-POS-0018). It parses named JSON fields, rebuilds the typed
  digest itself and refuses hex bundles (the node's `HEX_ARGS_REFUSED` rule, [NODE-JOB-0002](../node/job-api.md#NODE-JOB-0002)),
  resolves keys, verifies every signature, then forwards the verified record to the one object that orders it. Verification runs
  in the stateless Worker, so it scales out; ordering runs in the object, so it is serial per session, vault or contract [I].
- **The UA registry.** D1 tables with primary keys: `registrations(ua)`, `kem_keys(ua, version)`, `msig_updates(ua, nonce)`, each
  row the full signed record. Write-once rows and primary keys give the registry's write-once rules; registration volume is low,
  so one single-threaded primary is enough. A KEM read that feeds a wrap uses the Sessions API from the primary or with a bookmark,
  never a stale replica [I]. 10 GB per database at about 10 KB per registration [E] is about one million UAs; beyond that, shard
  by UA prefix over several databases or move the registry to one Durable Object per UA [I].
- **Where records and ciphertexts live.** In the SQLite of the owning Durable Object, every record with its full `UASig`, never
  deleted; when an object's data passes a size bound, its oldest records are sealed into a segment object in R2 under a bucket
  lock (indefinite retention) and the object keeps their hashes and index [I]. R2 holds the bytes, so the ciphertext is still in
  the store.
- **How reads are served.** Open `GET` routes on the same Worker: the object answers recent records (strongly consistent); sealed
  segments come from R2 (no egress fee) and may be cached. Every answer carries the head and the service's signature over it.
- **How a client recovers.** It reads its own registration and KEM versions, then the per-UA index (`sessionsOf`, `vaultsOf`: a
  D1 table written by the objects), then every record of each session or vault, verifying every signature, nonce, the slot rule and
  the hash chain itself ([CLI-PQC-0009](../clients/pqchat-core.md#CLI-PQC-0009), [CLI-PQC-0017](../clients/pqchat-core.md#CLI-PQC-0017),
  [CTR-PQV-0010](../contracts/pqvault.md#CTR-PQV-0010)). Completeness of the index is not provable (ledger note §5.2); the client's own
  list backed up with its seed covers it [I].

### 3.3 PqChat on Cloudflare

- **Session object.** `idFromName(sessionId)` gives one globally addressed object per session [F, DO pages: "globally-unique
  name"]. Tables: `records(seq, typehash, fields, sig, record_hash, head)`, `epochs(epoch_id, parent, complete)`,
  `slots(parent_epoch_id PRIMARY KEY, child_epoch_id)`, `nonces(scope, counter, PRIMARY KEY (scope, counter))`, `wraps`.
- **The slot fits a Durable Object directly.** The object is single-threaded and its storage transactional: inside one
  `transactionSync`, the record that completes a child checks `slots` for its parent and inserts it, or refuses
  (`PqChatEpochTaken`); no two children can race [F for the guarantees, I for the use]. Wraps arrive in chunks, each against its
  signed hash, and the slot is taken by the chunk that completes the child, as at a home instance.
- **Messages.** A message is checked against the stored epoch (complete, at the head or not yet followed) and its nonce scope
  `(epochId, sender, device)` over `counter`, then appended. CPU is the Worker's verify (about 2.5-7 ms [E]); the object's part is
  a few row writes [E]. A session at 1,000 messages a day grows about 6 MB a day, about 2.2 GB a year [E]: a single object holds
  about four years before sealing to R2 matters.
- **Tree sessions.** Mode 1 today; `groupMode = 2` is reserved for depth up to 18. The object would keep node hashes and keys of
  the tree (at depth 18 about 262,143 leaves: about 17 MB of hashes and up to about 420 MB of node keys [E]) and check a commit
  along the paths it touches, as the TreeKEM note's incremental check describes; well within 10 GB [E]. A cold commit at depth 18
  is too large for one request body under the 128 MB isolate memory, so it lands in chunks as wraps do [I].
- **Doorbells.** WebSocket Hibernation on the session object notifies members with no duration charge while idle [F, DO pricing].

### 3.4 PqVault on Cloudflare

- **Vault object.** `idFromName(vaultId)`; tables `epochs`, `slots(parent_epoch_id PRIMARY KEY, …)`, `nonces` per scope
  (`(creator)`, `(vaultId, author)` epoch, `(vaultId, author)` item), `exits` (leave and remove flags at the head),
  `items(item_id PRIMARY KEY)`, `versions(item_id, version, PRIMARY KEY (item_id, version))`, `batches`.
- **Epoch slot and admin rule.** As PqChat's, plus: a rekey's author must be an admin of the parent not removed from it
  (`PqVaultNotAdmin`); an exit names the head or an ancestor within 16 epochs and is applied at the head (`PqVaultExitLag`).
- **Item versions fit the object too.** `editItem` inserts `(item_id, count + 1)` in a transaction that reads `count`; any other
  version is `PqVaultVersion(expected, got)`, the conflict signal pqvault-core already merges on [F, CTR-PQV-0008; I for the use].
- **Sizes.** An item is up to 16,416 B of ciphertext plus its signature: under 25 KB, far below the 8 MB row bound [F, E]. A batch
  is one signed request whose size the client chooses; the service states its own bound (a request bound, not gas).
- **Reads and recovery.** `vaultsOf(ua)` from the D1 index, then `epochsOf`, `wrapAt`, `itemsOf`, `versionAt`, `latestRange` from
  the object, the same views as [CTR-PQV-0010](../contracts/pqvault.md#CTR-PQV-0010). `pqvault-core` reads through the SDK's
  `read_app` as a read that feeds a decryption and verifies every signature in `scaas-ua` [F, `clients/pqvault-core/src/lib.rs`];
  an off-chain source would be a new reader beside the chain one, under ARCH-POS-0015's rules for such reads [I].
- **A personal vault** has only the user's own devices as writers, so equivocation hurts nobody else; availability is the risk
  (ledger note §5.5) [I].

### 3.5 Tokens on Cloudflare (research)

- **Executor.** One Durable Object per token contract (or per group of contracts that call each other) runs revm compiled to
  WASM, or EthereumJS for low rates, over SQLite rows `(address, slot) → value`, `code(address)`, `ops(seq, op, result, head)`.
- **A real fit:** a Durable Object's SQLite is **synchronous** (`sql.exec` reads and writes without `await` [F]), which is what an
  EVM's storage callback needs: revm's database interface is synchronous [B], so a slot read during execution can be a direct
  row read [I].
- **Throughput [E]:** at about 30 ms per ML-DSA-65 transfer in revm-WASM, about 30 operations a second per object; 1 M operations
  a day (about 12 a second) fit one object; 10 M a day need one object per token or more [E].
- **Budgets:** 30 s of CPU per request by default; a bundle of revm-WASM plus clientkeys is a few MB [E] against 64 MiB [F].
- **State roots.** The object computes a state commitment per batch; the Cron Worker gathers them into the period's Merkle root;
  an optional anchor carries it on chain (§2.4).

### 3.6 PQ verification fit

In JS, ML-DSA-65 at about 2.5-4 ms and ML-DSA-87 at about 4-7 ms per signature [E] fit the Paid budget (30 s) many thousand
times over; the 10 ms Free budget holds one or two PQ signatures and no BLS kind, so Free is for development only. The 128 MB
isolate holds noble's working memory easily [I]. WASM (about 5x faster [E]) is not needed for PqChat or PqVault; it matters for
the token executor.

### 3.7 Payloads against limits

| Payload | Size | Limit it meets | Fits |
|---|---|---|---|
| A wrap; an ML-DSA-87 signature | 1,688 B; 4,627 B | DO row 8 MB; D1 row 2 MB | yes [F] |
| A TreeKEM commit at depth 9 / 18 | about 30 / 55-58 KB [E] | request 100 MB; DO row 8 MB; Queues message 128 KB | yes |
| A cold commit at depth 18 | up to about 420 MB [E] | request 100 MB; isolate 128 MB | **no in one request**: chunks |
| A PqVault item | up to 16,416 B + signature | DO row 8 MB | yes |
| A PQZH proof, a PQZ ciphertext | about 231 KB; up to 22,528 B | request 100 MB; DO row 8 MB | yes |
| One SQL statement | | 100 KB for D1 and DO [F] | blobs go as bound parameters [B]; whether bound bytes count toward the 100 KB is [U] |

### 3.8 Tamper evidence

Cloudflare offers none of its own [I]: an account administrator can delete an object's data (`deleteAll()` exists [F]), drop a D1
database, or remove a bucket-lock rule [F]. Point-in-time recovery (DO, D1) restores **in place**, so a restore deletes every
record accepted after its bookmark; a "never delete" operator rule must forbid restores except into a new object or database
whose records are then merged back [I]. What the design adds is §2.4: a hash chain per object, signed heads in every answer, and
an optional anchor of the period's root.

### 3.9 Costs [E]

Assumptions [E]: about 6 KB kept per message or item write (record, signature, indexes); each message read by 5 devices in pages
of 50 (0.1 read request per message); 5.1 ms of CPU per message; 3 rows written per message; about 10 ms active per object
request. No free tier counted beyond what Paid includes. USD a month.

| Size | Records a month | Month 1 | Month 12, all in DO storage | Month 12, sealed segments in R2 |
|---|---|---|---|---|
| S: 100 sessions x 100 messages a day | 0.3 M | about 5 | about 8 | about 5 |
| M: 1,000 x 1,000 | 30 M | about 95 (rows written 40, storage 35, requests 12, CPU 2.5, base 5) | about 490 (DO storage 431) | about 130 (R2 32) |
| L: 10,000 x 1,000 | 300 M | about 1,400 (rows written 850, storage 359, requests 145) | about 5,400 | about 1,750 |

PqVault scales the same way per write: 100,000 vaults at 10 item writes a day is the M row [E]. Tokens at 1 M operations a day
in revm-WASM add about 30 ms of CPU each: about 900 M CPU-ms a month, about USD 17 [E]. Egress is free. Lever at L: one row per
message (nonce and index columns in the record row) brings rows written from 850 to about 250 [E].

### 3.10 Operational risks

- **Vendor control:** an account suspension or a mistaken administrator action removes the service and, without a copy, the data;
  bucket locks are removable by an editor [F]. A second, independent copy (another operator's mirror on the same option) is the
  availability answer [I].
- **Restores delete:** PITR and Time Travel overwrite in place [F]; one wrong restore breaks "never lose ciphertext".
- **Free plan semantics:** 10 ms CPU disables kinds; Free is development only.
- **Object hot spots:** 1,000 requests a second per object (soft) [F]; a public topic or a busy token could reach it; shard by
  topic or contract [I].
- **Python and Rust stages** on Workers were not confirmed [U]; the JS path does not depend on them.
- **Local development** covers D1, DO and R2 through Miniflare; PITR and production durability are not simulated [F]; local is not
  a security boundary [F].

### 3.11 Code reuse and lock-in

- **Reuse:** clientkeys as is for every verifier it has; MuSig2/FROST and `msig` verifiers added (§2.3); the acceptance logic new,
  pinned by new vector rows; the node's field rebuilding and allow-list rows (`scaas-node/src/typed.rs`, `guard.rs`) as the model
  for refusing unknown kinds and hex forms, ported, not linked (Rust). For tokens: the compiled contract bytecode itself.
- **Lock-in: high for ordering.** The Durable Object API is Cloudflare's; `workerd` is open source [B], but its local storage is not
  a replicated production store [U]. D1 is SQLite and exports; R2 speaks the S3 API. Moving off means rewriting the object layer
  around a single-writer queue elsewhere [I].

## 4. Option S: Supabase cloud

### 4.1 Platform facts

| Item | Value | Source |
|---|---|---|
| Edge Functions runtime | "Supabase Edge Runtime (Deno compatible runtime with TypeScript first)"; all regions on a Deno 2.1-compatible release since 2025-08-15 (Deno 1.45 by request header) | [F, functions guide; changelog 2025-08-15] |
| **Languages** | **TypeScript and JavaScript** ("Languages: TypeScript, JavaScript"); **WebAssembly** modules (for example Rust via `wasm-pack --target deno`, shipped as `static_files`); Node APIs and npm modules through `npm:` specifiers. No Python or other language is listed | [F, edge-functions product page; functions guide; WASM guide] |
| Edge Function limits | memory 256 MB; wall clock 150 s Free, 400 s paid (per worker, which can serve several requests); **CPU 2 s per worker**; request idle timeout 150 s; bundle 20 MB (CLI) or 5 MB (server-side); request body limit not documented | [F, limits page; U for body size and whether the 2 s is per request] |
| Cold starts | "cold starts are possible" | [F] |
| Postgres | field up to 1 GB, large values TOASTed out of line (18-B pointer in the row); `bytea`; relation up to 32 TB | [F, PostgreSQL 19 limits] |
| Disk | Free: 500 MB database quota, 2 GB disk, read-only at 95 %; Pro and Team: 8 GB included, USD 0.125 per GB (gp3), autoscaling by 50 % at 90 %, up to 60-64 TB; a full disk shuts Postgres down | [F, database size, compute and disk, pricing] |
| Compute | Micro about USD 10 (1 GB), Small 15, Medium 60, Large 110 (2 dedicated vCPU), XL 210 (4 vCPU; up to about 500 GB recommended); larger sizes not read | [F; U above XL] |
| API keys and roles | the publishable key (`sb_publishable_…`, replaces `anon`) is "safe to expose online"; without a signed-in user a request runs as the `anon` role; RLS policies apply to `anon`; secret keys run as `service_role` with `BYPASSRLS`; legacy `anon` / `service_role` keys deprecated in early 2027 | [F, API keys page] |
| Realtime | Pro: 500 connections (10,000 without spend cap), 500 messages a second, broadcast payload 3,000 KB (256 KB Free), Postgres-changes payload 1,024 KB, broadcast replay 72 h | [F, Realtime limits] |
| Storage | files up to 50 MB Free, 500 GB Pro and Team; USD 0.0213 per GB; no object lock found | [F, file limits, pricing; U for any lock] |
| Backups | Pro 7 days, Team 14 days of daily backups; PITR add-on USD 100 a month per 7 days, worst-case RPO 2 min; **"Restoring to an earlier point in time replaces the current database state"** | [F, backups page] |
| Pricing | Free USD 0 (paused after a week idle, 2 projects); Pro from USD 25 (USD 10 compute credit, 250 GB egress, 2 M function invocations, 5 M Realtime messages); egress USD 0.09 per GB; invocations USD 2 per M; Realtime USD 2.50 per M messages | [F, pricing page] |
| Self-hosting | Docker Compose (Postgres, PostgREST, Auth, Realtime, Storage, Edge Runtime, gateway); no managed backups or PITR when self-hosted | [S, search results summarising the self-hosting docs; U for each component's licence] |

### 4.2 Architecture

```mermaid
flowchart LR
  C["client (SDK / clientkeys)<br/>signs typed records"] -->|"POST named fields"| F["Edge Function (TypeScript, Deno)<br/>clientkeys verifiers"]
  F -->|"one call: accept_record(...)"| P[("Postgres<br/>append-only tables,<br/>slot = primary key,<br/>nonces = unique index,<br/>hash chain per session / vault")]
  P --> RG[("registry tables<br/>registrations, kem_keys, msig")]
  F -->|"key lookup"| RG
  Q["anyone: PostgREST GET<br/>publishable key, role anon,<br/>SELECT only"] --> P
  P -->|"doorbell (optional)"| RT["Realtime broadcast<br/>ids only"]
  CR["pg_cron + Edge Function<br/>sign heads, Merkle root"] --> P
  CR -->|"optional anchor"| X[("anchor contract on a chain")]
```

- **Where the API runs.** Edge Functions in TypeScript on Deno 2.1, the language Supabase supports first; clientkeys imported as
  ES modules or bundled [I]. The function rebuilds the typed digest from named fields, refuses hex bundles, resolves keys, verifies
  every signature, then calls **one SQL function** `accept_record(...)` (a `SECURITY DEFINER` function owned by a writer role that
  holds `INSERT` only) that runs every stateful check and insert in one transaction [I]. Edge Functions scale out, so many
  verifications run in parallel; Postgres serialises the stateful part through constraints [I].
- **Append-only.** `REVOKE UPDATE, DELETE, TRUNCATE` on every record table from `anon`, `authenticated`, `service_role` and the
  writer; `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers that raise; `INSERT` only through `accept_record`. The table
  owner and the platform's superuser can still drop a trigger or a table [I]: append-only is a rule against mistakes and
  ordinary roles, not against the operator (ledger note §3.1).
- **The UA registry.** Tables `registrations(ua PRIMARY KEY)`, `kem_keys(ua, version, PRIMARY KEY (ua, version))`,
  `msig_updates(ua, nonce, PRIMARY KEY …)`, each row the full signed record. Reads are strongly consistent (one primary) [B].
- **How reads are served.** PostgREST, the publishable key, the `anon` role with `GRANT SELECT` on record tables and an RLS
  policy `FOR SELECT TO anon USING (true)`; no JWT, no account [F for the roles; I for the use]. The publishable key is an API key,
  public by design; it identifies the project, not a user [F]. `bytea` comes back hex-encoded in JSON (about twice the size) [B].
- **How a client recovers.** As on Cloudflare: its registration, the `sessions_of` / `vaults_of` index rows, then every record,
  verifying every signature, nonce, slot and the hash chain itself.

### 4.3 PqChat on Supabase

- **Tables.** `pqchat_records(session_id, seq, typehash, fields jsonb, sig bytea, record_hash, head, PRIMARY KEY (session_id,
  seq))`, `pqchat_epochs(epoch_id PRIMARY KEY, session_id, parent, complete)`, `pqchat_slots(session_id, parent_epoch_id, child,
  PRIMARY KEY (session_id, parent_epoch_id))`, `pqchat_nonces(scope, counter, PRIMARY KEY (scope, counter))`, `pqchat_wraps`.
- **The slot is a primary key.** The transaction that adds the completing wrap inserts the slot row; a second child completing the
  same parent fails on the key and its transaction rolls back (`PqChatEpochTaken`), whatever the number of function instances
  [B for unique-index semantics, I for the use]. `seq` per session comes from a per-session counter row locked in the same
  transaction (`SELECT … FOR UPDATE`), which also orders the hash chain [I].
- **Messages.** One insert of about 6 KB per message [E]; ciphertext and signature as `bytea`, TOASTed. 1 M messages a day is
  about 12 inserts a second on average [E], within a mid-size instance [U, not measured].
- **Tree sessions (`groupMode = 2`, reserved).** Node hashes and keys as rows; the incremental check runs in the function (CPU 2 s
  per worker is ample for hashing along 18 levels [E]); a cold commit at depth 18 lands in chunks, as on chain.
- **Doorbells.** Realtime broadcast of ids only (a broadcast message is metered per message [F]; whether per recipient is [U]), or
  clients poll PostgREST.

### 4.4 PqVault on Supabase

- **Tables.** `pqvault_records`, `pqvault_epochs`, `pqvault_slots(vault_id, parent_epoch_id PRIMARY KEY …)`, `pqvault_nonces`
  per scope, `pqvault_exits`, `pqvault_items(item_id PRIMARY KEY)`, `pqvault_versions(item_id, version, PRIMARY KEY (item_id,
  version))`, `pqvault_batches`.
- **Item versions.** `accept_record` reads the item's count `FOR UPDATE` and inserts `count + 1`; any other version raises
  `PqVaultVersion(expected, got)`; the primary key backs it. Admin-only rekeys, exits at the head within 16, member-only writes as
  in §3.4.
- **Sizes.** Items up to 16,416 B and `sealedInfo` up to 16,412 B as `bytea`; far under 1 GB [F].
- **Reads and recovery.** The [CTR-PQV-0010](../contracts/pqvault.md#CTR-PQV-0010) views become SQL views exposed by PostgREST
  (`vaults_of`, `epochs_of`, `items_of`, `latest_range`, clamped pages as on chain); pqvault-core would read through a new reader
  in the SDK and verify every signature in `scaas-ua` (§3.4) [I].

### 4.5 Tokens on Supabase (research)

- **Executor.** An Edge Function runs the embedded EVM (EthereumJS in TS, or revm as WASM through `static_files` [F]). State rows
  `(address, slot) → value` in Postgres.
- **A real misfit:** Postgres is reached **asynchronously** from Deno; revm's storage interface is synchronous [B], and WASM in
  Deno cannot block on a query [B]. So revm needs the state it will touch loaded before execution (an access list, or execute,
  catch the missing slot, fetch, re-execute) [I]. EthereumJS's state manager is async and fits Postgres directly, but is the slow
  engine (§2.5) [I].
- **Ordering.** One writer per contract through a transaction-level advisory lock (`pg_advisory_xact_lock(contract)`) held while
  the function executes and writes the diff, or optimistic concurrency (record the versions read, commit only if unchanged) [I].
  The lock is held across the function's CPU time: at about 30 ms per operation, about 30 operations a second per contract [E].
- **CPU.** 2 s per worker [F]: enough for revm-WASM operations (tens of ms) and for EthereumJS with native precompiles at a few
  hundred ms [E]; not for EthereumJS on the software ML-DSA path (seconds) [E].
- **No native extension.** A custom Postgres extension running an EVM inside the database is not offered on the managed platform
  [U]; self-hosting could [I].

### 4.6 PQ verification fit

TypeScript with clientkeys: ML-DSA-87 at about 4-7 ms [E] is a small share of the 2 s per worker; a `bls12381-multi` record of 64
members at about 0.5-0.8 s [E] fits but is heavy, and is the one case where the ua-rs WASM fallback (whose BLS speed is [U]) may
be worth measuring. Memory 256 MB holds every verifier [I]. Whether the 2 s is per request or cumulative per worker is [U]; if
cumulative, a worker is recycled after enough requests, which costs a cold start, not a failed write [I, to be confirmed].

### 4.7 Payloads against limits

| Payload | Size | Limit it meets | Fits |
|---|---|---|---|
| A wrap; an ML-DSA-87 signature | 1,688 B; 4,627 B | field 1 GB | yes [F] |
| A TreeKEM commit at depth 9 / 18 | about 30 / 55-58 KB [E] | function memory 256 MB; request body [U] | yes [E] |
| A cold commit at depth 18 | up to about 420 MB [E] | memory 256 MB | **no in one request**: chunks |
| A PqVault item | up to 16,416 B + signature | field 1 GB | yes |
| A PQZH proof | about 231 KB | memory 256 MB; Realtime payload not involved | yes [E] |
| A Realtime doorbell | ids only, under 1 KB | 256 KB Free / 3,000 KB Pro | yes |

### 4.8 Tamper evidence

None of its own [I]: the database owner or the platform can alter rows by dropping a trigger; PITR replaces the database state
[F]. The same additions as §2.4: a hash chain column computed in `accept_record` (SHA-256 by `pgcrypto`, available on Supabase
[B]; the records' own ids stay keccak, computed by the function), the head signed by an Edge Function with a key from the
project's secrets, and an optional anchor posted from a scheduled job (`pg_cron`, available as an extension on Supabase [B]).

### 4.9 Costs [E]

Same assumptions as §3.9; reads through PostgREST (not metered per request [I, from the pricing page]) cost egress: 5 readers x
5 KB per message; PITR (7 days) included; no Realtime. USD a month.

| Size | Records a month | Month 1 | Month 12 |
|---|---|---|---|
| S: 100 x 100 | 0.3 M | about 25 (about 125 with PITR) | about 27 (127) |
| M: 1,000 x 1,000 | 30 M | about 350 (compute Large 100 after credit, PITR 100, invocations 56, egress 45, disk 22, base 25) | about 700 or more (disk 269, compute XL 200 or larger [U]) |
| L: 10,000 x 1,000 | 300 M | about 1,800 or more (egress 653, invocations 596, disk 224, compute [U]) | about 4,300 or more (disk 2,699) |

Realtime doorbells at 5 recipients per message would add about USD 360 (M) and USD 3,700 (L) a month if metered per recipient
[E, U]; polling avoids them. PqVault at 100,000 vaults x 10 writes a day is the M row [E]. Tokens at 1 M operations a day add
about USD 56 of invocations [E]; compute for the lock-held executor is [U].

### 4.10 Operational risks

- **Restores replace:** PITR "replaces the current database state" [F]; restore into a new project and merge newer records back,
  never in place [I].
- **Disk:** a full disk shuts Postgres down; autoscaling is limited to four changes a day [F]; never-deleted PQ records grow
  steadily (180 GB a month at M [E]), so disk monitoring is part of "out of quota = refuse new writes" [I].
- **Free plan:** paused after a week idle, 500 MB; development only [F].
- **Key change:** legacy `anon` / `service_role` keys are deprecated in early 2027 [F]; the design uses the new publishable and
  secret keys from the start.
- **Undocumented limits:** Edge Function request body and the 2 s CPU semantics [U].
- **Egress:** the largest line at L (USD 0.09 per GB) [F]; a CDN in front of PostgREST reads is not part of the platform [U].

### 4.11 Code reuse and lock-in

- **Reuse:** clientkeys in TypeScript on Deno for verification (the owner's default); MuSig2/FROST and `msig` verifiers added; the
  acceptance in one SQL function plus TypeScript, pinned by new vector rows; ua-rs WASM through `wasm-pack --target deno` only as a
  fallback [F for the mechanism]. For tokens: the compiled contract bytecode in an embedded EVM.
- **Lock-in: low.** Plain Postgres, PostgREST and a Deno-compatible runtime; the same schema runs self-hosted (Docker Compose) or on
  any Postgres, and the functions run on Deno or Node with small changes [I]. The managed parts lost by self-hosting are backups
  and PITR [S].

## 5. Comparison (two independent options)

| | Option C: Cloudflare | Option S: Supabase cloud |
|---|---|---|
| API language | JS/TS Worker with clientkeys (Python, Rust, WASM also offered) | TypeScript (or JS) on Deno 2.1 with clientkeys; WASM as fallback; no other language listed |
| CPU per request | Free 10 ms (too small: BLS, multi-signature); Paid 30 s to 5 min | 2 s per worker [U per request] |
| Memory | 128 MB per isolate | 256 MB |
| Ordering (the slot, versions, nonces) | single-threaded Durable Object per session, vault or contract; no races by construction | primary keys and unique indexes in one SQL transaction; row locks for counters |
| Records and ciphertext | DO SQLite (10 GB per object, 8 MB a row), R2 segments under bucket locks | Postgres `bytea` (1 GB a field), disk to 60-64 TB |
| UA registry | D1 (10 GB per database, one primary) | Postgres tables |
| Open reads | Worker `GET` routes (own code) | PostgREST as `anon`, `SELECT` only, publishable key, no JWT |
| Realtime | WebSocket Hibernation on the object | Realtime broadcast (metered) |
| Point-in-time restore | DO 30 days, D1 30 days; in place | PITR add-on USD 100 per 7 days; replaces state |
| Write-once storage | R2 bucket locks (removable by an editor) | none found [U] |
| Tamper evidence | none native; add hash chains, signed heads, anchor | the same |
| Token executor fit | revm-WASM with synchronous SQLite: good | async Postgres: EthereumJS fits, revm needs prefetch |
| Cost at M, month 1 / 12 [E] | about USD 95 / 130 (R2 archive) | about USD 350 / 700 or more |
| Egress | free | USD 0.09 per GB after 250 GB |
| Local development | `wrangler dev`, Miniflare (D1, DO, R2) | Supabase CLI, local Docker stack [B] |
| Self-host | no equivalent of Durable Objects [U] | Docker Compose, plain Postgres |
| Lock-in | high (Durable Objects) | low |

## 6. What each is best for (proposals)

- **Option C (Cloudflare)** is the better fit [I] when **ordering per object** dominates: many small sessions and vaults, each its
  own single writer; read-heavy traffic with free egress; growth into tree sessions of `groupMode = 2`; and a token executor, where
  a Durable Object's synchronous SQLite matches revm. Its cost is lock-in on the object layer.
- **Option S (Supabase)** is the better fit [I] when **portability and plain SQL** dominate: one Postgres any operator can run or
  move, open reads with no code of ours (PostgREST), the same schema self-hosted, and moderate volumes where egress and disk stay
  small. Its cost is egress and disk at scale, and a weaker fit for an embedded EVM.
- **For tokens**, both are research only; if ever wanted, the one-sealer chain of §2.5 (3) executes the same code with the
  existing node and indexer, and neither target is needed for it [I].

## 7. Risks

**Both options** [I]:

- **One operator.** Refusal, delay, reordering of racing writes, a withheld removal (a removed member keeps reading until it
  lands), split views between readers; detected by comparing signed heads and by anchors, never prevented (ledger note §2, §5.3).
- **Never lose ciphertext depends on operations, not on the platform:** an in-place restore, a dropped object or table, a removed
  lock or a closed account loses records. Copies by an independent operator are the only answer to availability.
- **A verifier bug forges acceptance.** clientkeys and noble post-quantum are unaudited (noble self-audited at 0.6.1 [V]); the
  acceptance code is new. New vector rows read by the contracts' tests, mutants, and a review round before any use.
- **Metadata is public** under open reads: who writes to which session or vault, when, and how much (ledger note §11.6).
- **Registry substitution.** A KEM key served by one operator can be swapped for one it holds; ARCH-POS-0015 lets a read that feeds
  a decryption use a discovered endpoint only under a strict majority of at least three, which a single-operator registry cannot
  give (§8 Q4).
- **Value off chain** (tokens): custody, a single orderer for double spends, no exit without an on-chain contract, regulatory
  status of an operator keeping balances (§8 Q9-Q11).

**Option C only:** object-layer lock-in; the 10 ms Free budget; per-object hot spots; Python and Rust stages unconfirmed.
**Option S only:** egress and disk growth; undocumented body limit and CPU semantics; async storage for an embedded EVM.

## 8. Open questions for the owner

All proposals; nothing is ruled.

1. **Which target, or neither**, if an off-chain mode is ever built: Cloudflare (ordering per object, cheaper reads, lock-in) or
   Supabase (portable Postgres, simpler reads, egress)?
2. **Verifier code:** clientkeys (JS) as the service's verifier, with MuSig2/FROST and `msig` verifiers added to `src/`; or ua-rs
   WASM for some kinds (and then Falcon stays in JS, or a pure-Rust Falcon is added)? Dual verification (both) for PQ kinds?
3. **Acceptance vectors:** should the contracts' accept and refuse rows (with error names) become vector rows read by both the
   contracts' tests and the service, so the off-chain acceptance is pinned to the contracts'?
4. **KEM key reads that feed a wrap** from a single-operator registry: accepted as is, or required from a registry anchored on
   chain (level 1) or mirrored by an independent operator?
5. **PqVault's mode value:** PqVault has `groupMode` 0 only ([CTR-PQV-0018](../contracts/pqvault.md#CTR-PQV-0018)), and its ids are
   CTR-CHAT-0025's. Does an off-chain vault need a reserved value of its own (as PqChat's 2 and 3), or is it a mode-0 vault whose
   off-chain home is named by the `homeChain` convention (ledger note §5.4), with flat wraps as today?
6. **Storing full signatures:** off chain the service keeps every record's full `UASig` (on chain only a hash for messages and
   items). Accepted? It is most of the storage cost.
7. **Anchoring:** level 1 (a periodic Merkle root on chain) for both apps, and on which chains? It needs an anchor contract class
   after the freeze.
8. **Quotas:** "out of quota = refuse new writes" per UA, per session or per vault; who pays (fee 0, sponsor, per byte)?
9. **Value off chain at all:** balances in an operator's store are its liability; the node rule "never holds subject funds or
   keys" would not hold for value in spirit. Allowed, and for which kinds (none, public tokens only, confidential kinds too)?
10. **Executor for tokens, if allowed:** re-implementation (rejected in this note for divergence), the same bytecode in an
    embedded EVM (revm-WASM), or a one-sealer chain run by the operator?
11. **Regulatory status** of an off-chain operator that keeps balances, per jurisdiction: a question for counsel, not research.
12. **Gas bounds off chain:** an embedded EVM should still apply the reference chain's per-transaction cap (EIP-7825) and block
    rules so that an operation that fails on chain fails off chain; which reference chain's numbers?

## 9. Sources, and what could not be confirmed

Read 2026-11-25 (page modification dates as the pages stated them):

- Cloudflare Workers limits (2026-11-19) <https://developers.cloudflare.com/workers/platform/limits/>; pricing (Workers, Durable
  Objects, D1) <https://developers.cloudflare.com/workers/platform/pricing/>; languages (2026-07-03)
  <https://developers.cloudflare.com/workers/languages/>; Python <https://developers.cloudflare.com/workers/languages/python/>;
  Rust <https://developers.cloudflare.com/workers/languages/rust/>.
- Durable Objects limits (2026-11-13) <https://developers.cloudflare.com/durable-objects/platform/limits/>; pricing (2026-11-13)
  <https://developers.cloudflare.com/durable-objects/platform/pricing/>; concepts (2026-11-21)
  <https://developers.cloudflare.com/durable-objects/concepts/what-are-durable-objects/>; storage access (2026-11-18)
  <https://developers.cloudflare.com/durable-objects/best-practices/access-durable-objects-storage/>; SQLite storage API
  (2026-09-21) <https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/>.
- D1 limits (2026-11-20) <https://developers.cloudflare.com/d1/platform/limits/>; read replication (2026-08-10)
  <https://developers.cloudflare.com/d1/best-practices/read-replication/>; Time Travel (2026-11-20)
  <https://developers.cloudflare.com/d1/reference/time-travel/>.
- R2 limits (2026-10-30) <https://developers.cloudflare.com/r2/platform/limits/>; pricing <https://developers.cloudflare.com/r2/pricing/>;
  bucket locks (2026-10-28) <https://developers.cloudflare.com/r2/buckets/bucket-locks/>; Queues limits (2026-10-30)
  <https://developers.cloudflare.com/queues/platform/limits/>; Miniflare (2026-10-18)
  <https://developers.cloudflare.com/workers/testing/miniflare/>; Containers (2026-11-19) <https://developers.cloudflare.com/containers/>.
- Supabase pricing <https://supabase.com/pricing>; Edge Functions <https://supabase.com/docs/guides/functions>, limits
  <https://supabase.com/docs/guides/functions/limits>, WASM <https://supabase.com/docs/guides/functions/wasm>, product page
  <https://supabase.com/edge-functions.md>, Deno 2.1 in all regions (2025-08-15)
  <https://supabase.com/changelog/37941-all-regions-now-run-deno-2-1-compatible-release>; API keys
  <https://supabase.com/docs/guides/api/api-keys>; Realtime limits <https://supabase.com/docs/guides/realtime/limits>; Storage file
  limits <https://supabase.com/docs/guides/storage/uploads/file-limits>; database size
  <https://supabase.com/docs/guides/platform/database-size>; compute and disk
  <https://supabase.com/docs/guides/platform/compute-and-disk>; backups <https://supabase.com/docs/guides/platform/backups>;
  self-hosting <https://supabase.com/docs/guides/self-hosting/docker> (through search results only).
- PostgreSQL limits (PostgreSQL 19) <https://www.postgresql.org/docs/current/limits.html>.
- noble-post-quantum <https://github.com/paulmillr/noble-post-quantum> and noble-curves <https://github.com/paulmillr/noble-curves>
  (speed sections, Apple M4); CRYSTALS-Dilithium performance <https://pq-crystals.org/dilithium/> (Skylake cycles).
- EthereumJS EVM <https://github.com/ethereumjs/ethereumjs-monorepo/tree/master/packages/evm>; revm <https://github.com/bluealloy/revm>
  and its crates on docs.rs and lib.rs (through search results); evm-bench <https://github.com/ziyadedher/evm-bench>.
- Repository: `clients/clientkeys/package.json`, `src/ua-verify.js`, `src/pq.js`, `src/pqchat-tree.js`, `test/ua-verify.js`;
  `clients/ua-rs/Cargo.toml`, `build.rs`, `src/pq.rs`, `src/falcon.rs`, `src/lib.rs`; `clients/pqvault-core/src/lib.rs`;
  `smartcontracts/evm/foundry.toml`, `src/pqchat/IPqChat.sol`, `src/ua/IUARegistry.sol`; `.github/workflows/ci.yml` header; the
  contracts docs and research notes linked above.

**Not confirmed [U]:** the stage (beta or GA) of Python and Rust Workers; whether D1 and DO count bound parameters toward the
100 KB statement limit; whether `workerd` can host Durable Objects durably outside Cloudflare; Cloudflare Containers' sizes, disk
persistence and prices; Supabase's Edge Function request body limit and whether its 2 s CPU is per request; Supabase compute sizes
above XL and their prices; whether Realtime meters a broadcast per recipient; any object lock in Supabase Storage; the licences of
each self-hosted Supabase component; revm's wasm32 build with pure-Rust precompiles and its Amsterdam completeness; EthereumJS's
current speed (evm-bench is undated); every verify time in WASM; every cost figure (all [E]); and how many sealers the SCaaS testnet runs today.

## Owner, 2026-11-25: an off-chain target is a special kind of chain

"Offchain trên supabase, cloudflare được xem là 1 loại chain đặc biệt: nhanh, 1 node .v.v." Supabase and Cloudflare are
each to be seen as **a special kind of chain**: fast, a single node. The controller's reading [I]: each fits the existing
frame as a new family / chain profile (chain keys `<chain>-mainnet` / `<chain>-testnet`, a scaas-node adapter, an SDK chain
profile, an ARCH-POS-0015 node list of one), with the same typed records and the same checks as every other chain. One point
to settle with the owner: "one rule on every chain" forbids bounds split by chain kind, so a deeper tree there (the reserved
`groupMode = 2`, depth up to 18) must stay a mode of its own whose bounds hold wherever the mode is supported (the EVM
contracts refuse it), or bounds must be read as a chain's capacity (like its block limit) with the rules shared. Not ruled.
