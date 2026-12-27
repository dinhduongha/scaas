# Submit lanes

A **lane** is a relayer account of the node on one chain: it pays the outer transaction fee and is the
`msg.sender` (or family equivalent) of every transaction the node sends. Lanes hold gas only, never subject funds
([NODE-GEN-0001](README.md#NODE-GEN-0001)). This file covers how a job becomes an outer transaction: adapters, signer,
lane keys, journal and nonce plan, simulation, breakers and cost metering, consumption checks, batching. Status: EVM
runner, generic lane runner, simulation, breakers (in memory), consumption checks **BUILT**; store-backed journal,
`outer_tx`, metering of failures, grief score, batching **SPECIFIED**.

**Contents**

1. [Adapters](#1-adapters)
2. [Signer](#2-signer)
3. [Lane keys](#lane-keys)
4. [Journal](#journal)
5. [Nonce plan](#nonce-plan)
   - 5.1 [EVM runner](#evm-runner)
6. [Simulation](#simulation)
7. [Breakers](#7-breakers)
8. [Cost metering](#8-cost-metering)
9. [Consumption check](#consumption-check)
   - 9.1 [Shared submit path](#91-shared-submit-path)
10. [Normalization](#10-normalization)
11. [Batching](#batching)
12. [Unwrap jobs](#unwrap-jobs)

## 1. Adapters

<a id="adapters"></a><a id="NODE-LANE-0006"></a>**NODE-LANE-0006** — Every family implements one `ChainAdapter` trait and
is driven by a per-lane runner. EVM keeps its own pipelined runner ([EVM runner](#evm-runner)); every other family
(Hedera included) uses the generic `lane_runner`: one job in flight per lane (claim → build/simulate → sign → journal
`signed` → submit → follow to `mined`/`reverted`/expiry), no pipelining inside a lane, parallel across lanes. An
expired signed payload whose tx did not land ⇒ `dead` (the chain refuses an expired payload; no retry). The built
trait in `scaas-node/src/adapter.rs` is the reference:

```rust
#[async_trait]
pub trait ChainAdapter: Send + Sync {
    fn family(&self) -> Family;                        // the eight families of the family taxonomy
    fn chain_key(&self) -> &str;                       // "evm:22779", "sui:localnet", "cosmos:wasmd-1"…
    // chain_key alone does not identify a chain (a chain id is not assumed unique): chain_uid does (NET-ALL-0022),
    // derived from the RPC's genesis hash and chain id (BUILT 2026-12-02); the adapter compares it at start.
    fn lanes(&self) -> &[Lane];                        // relayer address per lane
    async fn build(&self, job: &Job, lane: usize) -> Result<Built, SimError>;   // build + simulate
    async fn sign(&self, built: Built, lane: usize, seq: u64) -> Result<Signed>; // through the Signer
    async fn submit(&self, signed: &Signed) -> Result<()>;
    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus>;   // Pending | Mined{height} | Reverted{why} | Rejected{billed} | Unknown
    async fn sequence(&self, lane: usize) -> Result<u64>;         // nonce / sequence / seqno (Sui: 0, unused)
    async fn final_head(&self) -> Result<Option<Head>>;           // final height + hash (quorum)
    async fn block_hash(&self, height: u64) -> Result<String>;
    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>>; // normalized events
    async fn lane_balance(&self, lane: usize) -> Result<U256>;
    async fn tx_cost(&self, tx_id: &str) -> Result<Option<TxCost>>; // fee + value_out + deposits (NODE-LANE-0013)
    async fn resend_journaled(&self, lane: usize) -> Result<()>;
    async fn op_consumed(&self, job: &Job) -> Result<Option<bool>>; // NODE-LANE-0009
}
```

In prose: `events(from, to, contracts)` returns normalized events, `final_head -> Option<Head>` the quorum head; the
earlier `tx_fee` became `tx_cost`. The legacy indexer handed each range to the client's `chain_event_ingest`.

The EVM runner implements the trait over `chain.rs`; its nonce pipelining, replacement and gap-fill behaviour is
unchanged and covered by its tests. The EVM indexer runs through `final_head`/`events`. `final_head` and `events` must
agree across ≥ `quorum` endpoints on every family ([NODE-IDX-0001](indexer-feeds.md#NODE-IDX-0001)). Normalized event
object (every family): `{event, contract, block_number, block_hash, tx_hash, log_index, from, to, amount, fee,
fee_recipient, entry_ref | digest}` (`digest`: the family's canonical operation digest the executed event
carries, which a client reproduces to tell its own executed payment apart: on the EVM the signed digest of a
`MetaTransactionExecuted` or `UAMetaTransactionExecuted`, BUILT (`indexer.rs`; tests `executed_carries_the_digest` for `MetaTransactionExecuted` and
`ua_payments_are_payment_rows_and_join_their_meta_and_relay_fee` for `UAMetaTransactionExecuted`; re-review 12, RR12-1); on
native Soroban the emitted op digest, not the host authorization hash ([NET-SOR-0016](../networks/soroban.md#NET-SOR-0016));
its use for a client's payment verdict SPECIFIED; re-review 9, RR9-1; re-review 10, RR10-4, F10-3)
with addresses in the **family's canonical form**
([indexer-feeds.md#event-normalization](indexer-feeds.md#event-normalization)). Head-of-line rules per family (which
account sends, why one stuck tx locks nothing else) are in [NET-ALL-0003](../networks/README.md#NET-ALL-0003); every
family has an anti-lock test (a subject signs X on contract 1 and Y on contract 2; X held back; Y succeeds; then X
succeeds).

Code changes when lanes run from the store (current behaviour after the job seam,
[README.md#module-map](README.md#module-map)):

| Built | Target |
|---|---|
| The legacy client handle passed to the submitter, `lane_runner`, `index_runner`, indexer, drift, admin refresh and DEX venue | `Store` handle + `ConfigSnapshot` receiver; the pull client kept only as the legacy path until removal |
| `poll_outbox`: legacy poll → skip in-flight digest → legacy claim | `poll_store`: queued rows of the chain with `hold = 0` and `lane_hint IS NULL OR = lane`, oldest first, ≤ 10 → skip in-flight digest → CAS `queued→leased` |
| `report(…) -> bool` to the client | `store.transition(uid, from, to, fields) -> Ok \| Moved{state, tx_hash} \| Unknown(err)` |
| Journal `signed` over HTTP before `send_raw`; `false` ⇒ `retry` queue | see [journal](#journal) |
| Start / `recover_lane` from the client's in-flight list + `journal_max_nonce` | `store.inflight(chain, lane)` = `leased` job rows plus `signed/broadcast` **`outer_tx` rows** ([NODE-LANE-0012](#NODE-LANE-0012)); `plan()` tracks/replaces per outer tx, `Inflight.job_id` becomes the outer tx key, a `Work` carries its items; state mapped `leased → "nonce_leased"` at this boundary (`nonce.rs` matches the literal); `journal_max = lane.journal_max`. Transitional: union with the legacy in-flight list; **start refuses** when the legacy journal is unreachable and the chain has ever been `pull` |
| Gateway: the target, by the lanes' poll instead of a `Notify` ([NODE-GW-0011](gateway.md#NODE-GW-0011)) | the gateway INSERTs a job in `~gateway` (origin key = `intent_id`, node-computed digest) and fires the chain's `Notify` ([gateway.md](gateway.md)). **Safety gain**: door A becomes journaled and G2-guarded |

## 2. Signer

<a id="signer"></a><a id="NODE-LANE-0003"></a>**NODE-LANE-0003** — **Outer-transaction keys sit behind the `Signer`
trait; custody is pluggable and chosen at deployment.** The built `LocalSigner` reads env/file/keystore keys; a custody
broker or KMS is a separate process behind the same trait. Two process boundaries are kept: custody (signing keys) and
a key oracle (a narrow interface that never returns a decryption key; a decrypt request needs a chain witness). Until a
broker is used, the hot key sits in a process that parses untrusted bytes: lanes therefore hold only the minimum gas.

<a id="NODE-LANE-0007"></a>**NODE-LANE-0007** — Local `Signer` for secp256k1 and ed25519; the KMS/remote signer is a seam
(no KMS adapter in the binary yet; production gate in [runbooks.md#production-gates](runbooks.md#production-gates)).

```rust
pub enum Curve { Secp256k1, Ed25519 }
pub trait Signer: Send + Sync {
    fn curve(&self) -> Curve;
    fn public_key(&self) -> Vec<u8>;               // compressed 33 B / 32 B
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>>; // secp: prehash 32 B → 65 B r‖s‖v (low-s); ed25519: 64 B
}
```

`LocalSigner`: secp256k1 via alloy's k256 (deterministic RFC 6979 nonces, constant-time), ed25519 via
`ed25519-dalek`. The trait in short: `curve()`, `public_key()`, `sign(msg)`.

## <a id="lane-keys"></a>3. Lane keys

<a id="lane-keys"></a><a id="NODE-LANE-0008"></a>**NODE-LANE-0008** — **Lane keys are a raw key or a 24-word mnemonic.**

```toml
[keys]
mnemonic = { env = "SCAAS_MNEMONIC" }          # or { file = "/run/secrets/mnemonic" } (0600)
                                                # or { keystore = "/etc/scaas/m.json", passphrase_env = "…" }
bip39_passphrase_env = "SCAAS_BIP39_PASSPHRASE" # optional
[[chains]]
family = "sui"; network = "localnet"
lanes = [0, 1, 2, 3]                            # lanes = [account indexes] per BIP-44/SLIP-44
# or: private_key = { env = "…" } | { file = "…" } | { keystore = "…", passphrase_env = "…" }  (one lane)
```

- BIP-39: **24 words** (256 bit), checksum verified, English wordlist; seed = PBKDF2-HMAC-SHA512(2048).
- Derivation paths by SLIP-44 coin type — `i` = the lane's account index:

| Family | Coin | Curve | Path | Note |
|---|---|---|---|---|
| EVM | 60 | secp256k1 BIP-32 | `m/44'/60'/0'/0/i` | as common browser wallets |
| Hedera | 3030 | secp256k1 BIP-32 | `m/44'/3030'/0'/0/i` | the JSON-RPC relay needs an ECDSA account (EVM alias) |
| Sui | 784 | ed25519 SLIP-10 | `m/44'/784'/i'/0'/0'` | Sui standard (all levels hardened) |
| Stellar | 148 | ed25519 SLIP-10 | `m/44'/148'/i'` | SEP-0005 |
| Cosmos | 118 | secp256k1 BIP-32 | `m/44'/118'/0'/0/i` | |
| GRAM | 607 | ed25519 SLIP-10 | `m/44'/607'/i'` | **not** the native GRAM mnemonic (PBKDF2 salt "TON default seed", a protocol constant kept by GRAM); a GRAM wallet imports it through its "BIP-39 /Ledger path" option |
| NEAR | 397 | ed25519 SLIP-10 | `m/44'/397'/0'/0'/i'` | every level hardened; the lane is the implicit account (64-hex public key), registered on every token at deploy ([NET-NEAR-0024](../networks/near.md#NET-NEAR-0024)) |
| Algorand | 283 | ed25519 SLIP-10 | `m/44'/283'/0'/0'/i'` | every level hardened; funded to at least algod's `min-balance` ([NET-ALG-0019](../networks/algorand.md#NET-ALG-0019)) |

Aptos and Solana lane paths are in [networks/aptos.md](../networks/aptos.md) and
[networks/solana.md](../networks/solana.md).

- Sources (`SecretSource`): `{env}`, `{file}` (refused unless mode 0600/0400), `{keystore, passphrase_env}` (encrypted
  keystore). Keystore:
  **Web3 Secret Storage v3** (scrypt + AES-128-CTR, MAC keccak) for **both** curves — a 32-byte secret (secp256k1 key
  or ed25519 seed) or a mnemonic (UTF-8); extra field `"scaas": {"kind": "secp256k1"|"ed25519"|"mnemonic"}`. CLI:
  `scaas-node keystore new --kind … --out …` (`--kind mnemonic|secp256k1|ed25519 --out DIR --name FILE`) (secret from stdin, passphrase
  from env).
- Secrets are never logged or written to config files; at start the node prints **only the derived address** of each
  lane. `scaas-node addresses --config node.toml` prints the addresses and exits (`--chain <key> --labels` prints lane
  labels).
- The relayer key (`authKey`, secp256k1 or ed25519, pays gas) lives in the node's env/file/keystore behind `Signer`;
  its loss costs the lane's gas balance; recovery = rotate the key and update the relayer address clients know.
- Lanes hold gas only; funding from treasury and balance monitoring (`scaas_relayer_balance{chain,lane}`) are
  operator tasks ([runbooks.md#production-gates](runbooks.md#production-gates)). The node identity key (Ed25519,
  `[identity] key`) is separate from lane keys (secp256k1 is not a TLS signature scheme,
  [gossip.md#identity](gossip.md#identity)).
- Test vectors: BIP-39 (Trezor, passphrase "TREZOR"), SLIP-10 ed25519 (test vector 1), SEP-0005, BIP-32/BIP-44
  secp256k1 (mnemonic "abandon…art" ⇒ the published browser-wallet address).
- Custody of a client's own wallets (custodial or delegated wallets of an ERP) is the client's business: an env-held
  key is **development only** there, and production needs a KMS/HSM adapter ([INT-ERP-0008](../integration.md#INT-ERP-0008)).
  The same rule holds for lane keys on public chains: a KMS/HSM signer before production funds.

<a id="custody-keys"></a><a id="NODE-LANE-0020"></a>**NODE-LANE-0020** — **One custody key per family for raw-digest
signers.** A key the node holds (lane key, mandate delegate, custody adapter key) signs in exactly one family;
`Config::validate` refuses the same public key in two families, and imported keys carry their family tag. Family
connector sections state the same rule for client connectors. (Hedera ED25519 accounts, Stellar and the GRAM mandate
delegate all sign raw 32-byte digests with ed25519: one key across two families turns a compromised signer into a
cross-chain oracle.)

**Same lane keys in two stores** is forbidden and detected ([store.md#durability](store.md#durability)): on sequence
families `nonce_at(latest) > journal_max + 1 + tracked`, or a journaled pool nonce won by a hash the store does not
keep ([NODE-JOB-0030](job-api.md#pool-settlement)), ⇒ the lane refuses to lease, `/readyz` reason, metric
`scaas_lane_foreign_nonce_total`.

## <a id="journal"></a>4. Journal

<a id="journal"></a>The journal is the job row plus its `outer_tx` row. `leased → signed` is the journal write and
happens **before** the transaction is sent (NODE-GEN-0002): CAS `WHERE uid=? AND (state='leased' OR (state='signed' AND
tx_hash=?))` + `lane.journal_max` + fencing check. Outcomes: `Ok` ⇒ send. `Moved{signed, our hash}` ⇒ send
(idempotent retry). `Moved{other}` (cancelled, consumed…) ⇒ drop the work, release the G2 guard, **do not** consume
the nonce (`self.next` unchanged). `Unknown` ⇒ reconnect, re-read the row, decide as above; unreadable ⇒ keep in
`retry` (no send). The non-EVM `step_once` uses the same tri-state, so a cancel costs no 60 s backoff. SQLite commits
with `synchronous = FULL`; PG/MySQL with a durable commit; a stale owner cannot journal (fencing) and therefore
cannot broadcast.

<a id="outer-tx"></a><a id="NODE-LANE-0012"></a>**NODE-LANE-0012** — **The outer transaction is a store row.**
`outer_tx` (key `(chain_key, lane_label, outer_nonce)`, [store.md#schema](store.md#schema)) holds `tx_hash`, state and
raw cost fields; it is written in the `leased → signed` transaction of **every** signed tx (one item, or a
[batch](#batching)). `plan()` in-flight, tracking, fee replacement, receipts and cost are per outer tx; item rows
transition in the same transaction as their parent (each with its `job_event`), their final state from the parent plus
the item's decoded result; after `signed` no item is requeued, replaced or cancelled on its own. (Per-job nonce
tracking would invite independent requeue or replacement of 50 rows sharing a nonce after a restart.)

<a id="NODE-LANE-0021"></a>**NODE-LANE-0021** (open; default applied) — An `outer_tx` row is written for every signed
transaction, not only for batches.

<a id="adapter-journals"></a><a id="NODE-LANE-0019"></a>**NODE-LANE-0019** — **Adapter-local journals live in the
store.** Per-lane state an adapter needs across restarts to avoid equivocation or a double send (Sui gas-coin
`Pending`, built today as `params.lane_journal`; Solana durable-nonce value; GRAM seqno generation) is part of the
`outer_tx` row: signed bytes, consumed object refs and versions, resolved flag; written in the `leased → signed`
transaction, kept until the outer tx is terminal, one row per unresolved tx (never "last one only"). No
local-directory journal: failover is "restore the store on another host", and a local journal does not move with the
owner lock ([NET-SUI-0010](../networks/sui.md#NET-SUI-0010)).

A relayed tree commit's parts (the record alone, the list, the node keys, the ciphertext and wrap runs; [the whole-set
guard](job-api.md#tree-set-guard)) are the lane's own sends like the cache parts but outside the `call` share: they are bounded
by the pieces the job's signed record names and by its `validUntil`, whatever `relay_unsigned_pqchat` says (A-9 of the TreeKEM
T4-T9 review; the controller call of plan T4).

Transitional (BUILT): the journal is the client's job row, written by a `signed` report over the pull protocol before
`send_raw`; a failed report puts the work in the `retry` queue without sending. The lane's own jobs, which have no client row
(the [NODE-JOB-0029](job-api.md#NODE-JOB-0029) cache parts), are journaled in the store already (T21, owner 2026-11-16, O8; BUILT on
the EVM lane): a job row in namespace `~node`, `queued → leased → signed` with its nonce and hash before `send_raw` (no row, no
send), then `broadcast` (a replacement's hash), `mined` / `reverted` at the receipt of any of its hashes, `dead` at the gap-fill's receipt (T21 L80: never before: the original
may still land). At start the lane plans with `max(legacy journal, lane.journal_max)` and reads the lane's `signed` / `broadcast`
rows: one below `pending` is tracked as a job is; one at or above it is gap-filled and tracked beside the gap-fill, its hash kept,
so whichever lands settles it (a failed gap-fill send is bumped like any stuck nonce). A part whose `register` expired while it is stuck
is gap-filled the same way, its row live. A nonce the chain used for a transaction whose hash the lane does not hold closes it
`consumed`.

<a id="legacy-pull"></a><a id="NODE-LANE-0002"></a>**NODE-LANE-0002** — **Legacy pull: the `signed` report is idempotent
and the nonce is held.** A `signed` report repeated with the same `(tx_hash, outer_nonce, signer_address)` (per signer: `(tx_hash,
outer_nonce)`) succeeds unchanged
on the client; other values are an error. When the report fails (for example a timeout after the client committed),
the work keeps its signed `(raw, hash, n)`; the retry re-reports those values before anything else; success ⇒
consume `n`, broadcast; `n` is given to no other job while the retry is pending. Transitional (BUILT) pull path only;
removed with the pull adapter ([NODE-JOB-0010](job-api.md#NODE-JOB-0010)).

## <a id="nonce-plan"></a>5. Nonce plan

<a id="nonce-plan"></a><a id="NODE-LANE-0004"></a>**NODE-LANE-0004** — **An outer nonce is never abandoned.** Fees rise to
the cap; a job that must be dropped (its meta-tx expired) is replaced by a 0-value self-send at that nonce
(gap-filler, 21 000 gas); cold start uses `max(pending, journal + 1)` plus gap filling. One abandoned nonce blocks every
later transaction of the lane, and a journal without gap filling leaves a permanent hole; the cost is a few minimal
0-value transactions.

- **Cold start** (`nonce.rs::plan`, BUILT): `next = max(getTransactionCount(pending), journal_max + 1)` (RPC
  `eth_getTransactionCount` at block tag `pending`). Every
  journaled nonce in `[pending, journal_max]` = `[getTransactionCount(pending), journal_max]` whose tx is no longer in the mempool (`eth_getTransactionByHash` of the
  job that journaled it returns null) is gap-filled and its job stays `signed` / `broadcast` beside the gap-filler, never
  signed again, its deadline passed or not (test `a_journaled_job_the_chain_does_not_show_waits_for_its_nonce`; a pool job
  asks for the receipt of every hash it journaled, [NODE-JOB-0030](job-api.md#pool-settlement)): another peer may still land
  its transaction. Its own receipt settles it; only the gap-filler's puts it back in the queue; a job whose payload the
  node cannot read ends `consumed` with kind `unknown` there. A nonce taken by a
  transaction the lane does not hold is settled by the subject's nonce: used ⇒ `consumed`, else `queued`; before that
  every hash the lane holds at the nonce is asked for its receipt once more, and a job with no consumption read is
  `consumed` with kind `unknown` and the hashes sent in its report, since nothing tells whether one of them landed. No such
  job is dropped unreported (controller call 2026-12-26, BUILT on branch `node-pool-round`, UNAUDITED; test
  `an_expired_stuck_job_waits_for_its_nonce`; a tree commit's read is its set's state in its next pass, so it goes back to
  `queued`). A tracked job the
  guard refuses at start is only gap-filled, and its nonce is read too before it is `reverted` or `dead` (test
  `a_refused_tracked_job_is_judged_by_its_nonce`; a payload that cannot be read has no such read: its own successful
  receipt makes the job `mined`, its revert or the gap-filler's receipt ends it `consumed` with kind `unknown`, and it
  is never `dead` and never sent again; a claimed job of that kind is `dead` only when no transaction of it was
  recorded. That is
  [the rule of a job in flight that cannot be read](job-api.md#unreadable-in-flight). Its gap-filler keeps its timing,
  `stuck_after_secs`: an EVM transaction has no validity limit to wait for;
  a priced job its fee no longer covers goes back too when the gap-filler takes the nonce, since a price alone ends no
  job). Jobs `nonce_leased` without a tx hash ⇒ `queued`; jobs `signed`/`broadcast` with a hash ⇒ ask receipt /
  mempool and keep tracking — **never re-signed** (no double submission of one meta-tx, no wasted gas).
- **Inputs** (SPECIFIED): from the store; `journal_max` = monotonic `lane.journal_max`, bumped in the same transaction
  as `leased → signed` (and on every legacy `signed` report in the transitional binary); never an aggregate over
  purgeable rows. Nonces are `BIGINT` (i64); adapters refuse values above `i64::MAX`. Non-terminal mesh rows follow
  the rules of job rows; terminal ones only raise `journal_max`; the in-flight digest set is rebuilt from tracked
  entries; non-EVM `recover_lane` walks its lane's rows the same way. (Mesh rows entered `plan()` as `Inflight` entries
  keyed by `Origin::Mesh`; a row with `outer_nonce < pending` is settled from its receipt. Store rows replace that
  special case now.)
- **Replacement:** stuck after `stuck_after_secs` (default 60) ⇒ same nonce, `maxFee`/`priority` × 1.25 (≥ +1 wei),
  repeated up to `max_fee_cap_gwei` (default 500); at the cap, wait (a same-fee replacement is rejected as
  underpriced); the operator may raise the cap (hot) ([runbooks.md#emergency](runbooks.md#emergency)).
- **Generic lanes** (non-EVM): one transaction in flight per lane, status poll 500 ms, backoff 1 s → 60 s, expiry
  grace 30 s; Sui re-sends its journaled signed bytes on start so a gas coin is never equivocated; Solana lanes use a
  per-lane durable nonce account ([NODE-LANE-0019](#NODE-LANE-0019)). At a cold start a sent job whose payload
  cannot be read ends `consumed` with kind `unknown` when its slot is used, or when its transaction was unseen for
  the longest validity the family signs, by the chain's own time or height, counted from the first unseen round
  after the restart; a family that signs none takes ten minutes. The lane does not wait for it, except on Hedera,
  whose lane fills the slot. On Algorand a later round is no used slot
  ([the families' table](#unreadable-family-limits); BUILT on branch `node-sui-epoch`, UNAUDITED).
- After a restore the chain may be ahead of the journal; `lane accept-nonce` adopts those nonces
  ([NODE-RUN-0003](runbooks.md#NODE-RUN-0003)).

### <a id="evm-runner"></a>5.1 EVM runner

<a id="evm-runner"></a>One task per chain **owns** the outer nonce of each lane (one process ⇒ the next nonce is an
in-memory value). Loop every `poll_ms`:

```text
loop every poll_ms:
  jobs = lease(chain, limit=10)                     # CAS queued→leased (store); legacy: relay_poll + relay_claim(node_id)
  for job:
     sim = eth_estimateGas(token.executeMetaTransaction(m, sig), from=lane, block=pending)
     revert → consumption check; consumed ⇒ 'consumed'; else 'dead' with the decoded error (MetaTxBadNonce, Expired…)
     calldata floor (15,000 + 64·bytes) > 2^24, or the simulation out of gas → 'dead'   # regular gas, Amsterdam
     gas > max_gas_per_tx or > the chain's block gas limit → 'dead'        # gas = regular + state (EIP-8037)
     ok → sign EIP-1559 (nonce = next++) → tx_hash known BEFORE sending
          → journal 'signed' (tx_hash, nonce)       # journal first
          → eth_sendRawTransaction → 'broadcast'        # legacy: relay_report(chain_state = signed|broadcast|…)
  track in-flight: receipt present → status 0: consumption check, then 'reverted' or 'consumed'; status 1: 'mined'
                   (a pool job: only once that receipt is final, NODE-JOB-0030 settlement; until then no bump)
                   older than stuck_after_secs → consumption re-check (eth_call metaNonce), then replace at the same nonce, maxFee ×1.25,
                   repeated up to max_fee_cap; NEVER abandon a nonce: a job that must be dropped (meta-tx
                   expired) is replaced by a 0-value self-send to the lane at that nonce (gap-filler)
```

One job through the runner, in order:

```mermaid
flowchart TD
    Q["queued"] -->|"lease (CAS)"| L["leased"]
    L --> SIM{"simulate on the<br/>node's own RPC"}
    SIM -->|"transport error, timeout"| Q
    SIM -->|"gas > max_gas_per_tx"| DEAD["dead"]
    SIM -->|"revert, nonce consumed"| CON["consumed"]
    SIM -->|"revert, not consumed"| DEAD
    SIM -->|ok| SIGN["sign (nonce = next++),<br/>tx_hash known"]
    SIGN --> J["journal: signed"]
    J --> SEND["eth_sendRawTransaction:<br/>broadcast"]
    SEND --> R{"receipt?"}
    R -->|"status 1"| MINED["mined"]
    R -->|"status 0"| CC["consumption check:<br/>reverted or consumed"]
    R -->|"stuck_after_secs"| REP["replace at the same nonce,<br/>maxFee x1.25 up to cap"]
    REP --> SEND
```

The gateway's and the mesh scheduler's work go through the same runner, the same nonce counter and the same simulation
gate. `final` of a job never comes from the runner: it comes from the event feed
([job-api.md#states](job-api.md#states)), so a job is final also when someone else executed it.
<a id="NODE-LANE-0024"></a>**NODE-LANE-0024** — **Per-lane in-flight depth is a tunable default:** `max_inflight` on the
chain entry (`[[chains]] max_inflight` in node.toml, column `chain.max_inflight`, [store.md](store.md#NODE-STO-0003)), **default 16** (owner 2026-10-07). An execution client keeps at most
`txpool.accountslots` (16 by default) pending transactions per sender, so the default follows that network ceiling; it
is not a design constant — an operator raises it where the chain's nodes accept deeper per-sender pools and lowers it
where they accept fewer. BUILT for EVM lanes (chains-arweave T3): `[[chains]]
max_inflight` (default 16, at least 1) caps the runner; at the cap a lane claims no job and takes no gateway work until a
receipt frees a slot (`submit::tests::a_lane_keeps_at_most_max_inflight_in_flight`). Generic lanes keep one in flight. The
store column `chain.max_inflight` stays PLANNED.

## <a id="simulation"></a>6. Simulation

<a id="simulation"></a><a id="NODE-LANE-0023"></a>**NODE-LANE-0023** — **Simulation before signing is mandatory**, on the
node's own RPC endpoints (no third-party simulation service). EVM: `eth_estimateGas` from the lane address at
`pending` (gas limit = estimate + 20 %; a contract signer's meta-tx at least 21 000 + 400 k·64/63 + 5 000 for its
ERC-1271 check; `mtxSettle` raised ×1.5 until an `eth_call` at that gas settles every settlement, never past 2^24 + its state-gas allowance, [NODE-DEX-0083](dex-venue.md#NODE-DEX-0083)); non-EVM: `ChainAdapter::build` = build + family simulation (Soroban
`simulateTransaction`, Sui dry-run/dev-inspect (`sui_dryRun`), Cosmos `tx/simulate`, Aptos simulate, GRAM emulation, Solana
`simulateTransaction`, NEAR the entry's `*_check` view (no write simulation; gas pinned per job), Algorand algod `simulate`
(a discovery run, then the exact group); per-family details in [networks/](../networks/README.md)). Simulation narrows but cannot rule out
a revert: state can change between simulation and inclusion (a race, an allowance spent, a pause switched on, a
confidential `zetherNonce` used first, or the subject moving its own funds), so the node
measures post-simulation reverts ([NODE-OPS-0006](ops.md#NODE-OPS-0006)) and handles lost races as consumption
([NODE-LANE-0009](#NODE-LANE-0009)) instead of promising a zero revert rate. Failures and their decoded reasons are logged
with the job and counted (`scaas_simulation_total`).

| Simulation result | Job outcome |
|---|---|
| ok | journal + send |
| revert with data, subject nonce consumed | `consumed` ([NODE-LANE-0009](#NODE-LANE-0009)) |
| revert with data, not consumed | `dead` with decoded error (`MetaTxBadNonce`, `MetaTxExpired`, …), except the next row |
| <a id="payment-write-refusals"></a>any contract revert of a job whose own call is the registry's `setPaymentKemKey` or `setPaymentRequest` (by the job's selector; a router job that relays one of their errors is the row above) | `queued` under the decoded error, zero sends, simulated again each round; `dead` `SEND_WINDOW_CLOSED` ([NODE-LANE-0009](#expiry-deadline)) once the job's `validUntil` ([NODE-JOB-0020](job-api.md#NODE-JOB-0020)) has passed. The registry's refusal is never the node's verdict on these two writes: its cause can change (a KEM version, an earlier request, a `register` or an `acceptMembership` still to land; a competing request that does not land), and the node reads no count, version or accepted slot to classify it. Before the deadline such a job is `dead` only by what the node decides without the registry's answer: its intake refusals (`BAD_PAYLOAD`, a malformed or out-of-bound field, `HEX_ARGS_REFUSED`) and the bounds that end any job (the gas rows below, the [state table](job-api.md#states)). Note for operators: a payment write that can never land stays `queued` to its deadline (BUILT, branch `pool-shared`, UNAUDITED; [decisions](../decisions/NODE-LANE-0023.md)) |
| transport error, timeout, unreadable nonce | `queued` (retry), never `dead` |
| gas > `max_gas_per_tx` | `dead` |
| gas > the chain's current block gas limit (read from `latest`, never assumed) | `dead` |
| calldata floor over 2^24, or the simulation runs out of gas (over 2^24 regular gas) | `dead` |

<a id="amsterdam-gas"></a>**Gas under Amsterdam** (SCaaS contracts go on a public chain after its Glamsterdam fork, owner
2026-10-21; BUILT 2026-10-22, `guard::gas`). The node reads the fork **per chain** from its `latest` header: the header
carries EIP-7928's `blockAccessListHash` ⇒ Amsterdam. Under Amsterdam EIP-7825's 2^24 caps a transaction's **regular**
gas (intrinsic, the EIP-7976 calldata floor of 15,000 + 64 per byte, execution); EIP-8037 state gas (a new slot
97,920, code 1,530 per byte) comes on top, so a gas limit above 2^24 is normal (a PQZ op 1 ≈ 42–43 M, a
multi-recipient Zether edge transfer 21–31 M) and may reach 2^32 − 1. There the node: refuses a calldata floor over
2^24 before simulating (at most 261,909 calldata bytes); takes the gas limit from `eth_estimateGas` (regular + state)
+ 20 %, bounded by `max_gas_per_tx`, the chain's current block gas limit (EIP-8037 never includes a larger `tx.gas`)
and 2^32 − 1. Before Amsterdam (Osaka chains, L2s, the e2e anvil: no `blockAccessListHash`) the whole gas limit stays
≤ 2^24 as before and there is no 64 gas/byte floor check. On every chain: an "out of gas" / "gas required exceeds
allowance" answer of the simulation (no gas field, so the RPC's gas cap — Nethermind 100,000,000; a call with total >
2^24 and regular < 2^24 simulates fine that way, measured on the SCaaS testnet,
`pqz-core/nethermind/runs/2026-10-22-testnet-gasless-call.txt`) is the job's answer (`dead`), any other simulation or
block-read error is transient (`queued`). A padded limit that reaches the block gas limit is accepted with a warning
log (the transaction then takes a whole block's gas reservation; controller ruling 2026-10-22, owner may override). A
job rebuilt after a restart keeps its sent transaction's gas limit (`eth_getTransactionByHash`) for replacements (a
pool job's replacement takes its own simulation's, run at the block whose lane count its round read,
[NODE-JOB-0030](job-api.md#pool-settlement)); only
when the RPC does not know it, the cap above. The fee is the chain's `eth_feeHistory` estimate (`maxFeePerGas` ≥ 1
wei), never a zero gas price.

<a id="public-wraps-limit"></a>**The direct public-wraps row, the third exception to this form** (public wraps spec
[PWR-0013](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0013), [PWR-0014](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0014)
step 2, beside `mtxSettle` and the [NODE-JOB-0029](job-api.md#NODE-JOB-0029) cache parts; BUILT, branch `public-wraps-build`,
`submit::Submitter::public_wraps`, UNAUDITED). A direct `createPublicWraps` job ([public wraps](job-api.md#public-wraps-calls)) is
not simulated by `eth_estimateGas` (which ends at the lowest limit that does not revert: one creation): it gets one `eth_call`
from the lane at an explicit limit, its three-word return decoded, and is sent at exactly that limit, with no step-down and no
fallback limit. The limit is the lowest of 2^24, the chain's `tx_gas_cap` (the newest registry generation's `txGasCap()`, read
at start), the lane's `max_gas_per_tx` and the chain's current block gas limit; the regime is the
node's per-chain reading above, and no gas figure of the row is in node code. A simulated `PublicWrapsComplete` is no refusal: the
job is complete, and its result is a second `publicWraps` read on the simulation's endpoint at the simulation's block hash (one
logical read, EIP-1898). Any other simulated revert, `PublicWrapGasLow` (a cap under one reserve) included, is the job's refusal. The
pair is always this pinned form: the node builds every pool with pinned reads and has no setting for a chain whose pinned
reads are not trusted, so the spec's sticky form of step 2 is not built (no such chain has an `OpenFactory` today; review B-5).

Unwrap jobs ([unwrap jobs](#unwrap-jobs)) simulate the full outer transaction and re-simulate immediately before
signing. A subject that crossed the grief threshold gets a re-simulation right before signing too
([NODE-LANE-0015](#NODE-LANE-0015)).

**PQZ verdicts** (group 3f, BUILT, T47; [NODE-JOB-0022](job-api.md#NODE-JOB-0022)): the verdict fill runs after the guard and before the
digest and any simulation on every path (the lane, the gateway's `POST /v1/op`, the generic lane runner); a verdict the gateway
fetched is reused by the lane. A tracked PQZ debit after a restart gets its verdict again before any replacement; without one its
nonce is gap-filled only. **The fee pre-check** (group 3t, BUILT; [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036)) runs first in the same
fill, before the verdict fetch, on every path and again before every send, a stuck debit's replacement included (refused: the
nonce is gap-filled and the job stays `broadcast` until a receipt at that nonce): `args.pqz_fee` against word 256 of the token's own statement view; `PQZ_FEE_MISMATCH` keeps the job queued (a 422 at the gateway). Liftable, back in the queue: `PQZ_FEE_MISMATCH`
(also a simulation's `AuthRejected` / `PqzVerdictMismatch(3)` after an indexed `VerifierFeeSet` of the token), and the setter's
`VerifierFeeNotReady`, `VerifierFeePending`; final: `VerifierFeeAboveMax`, `VerifierFeeSame`.

<a id="rpc-failover"></a>**Chain reads fail over** ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md), failover; BUILT, `chain::tests::chain_reads_fail_over_on_transport_errors_never_on_a_revert`;
Fable review of ua-mtx-merge E N-11; recheck 2 P3-4). These reads go through one read helper (`Chain::read`): the simulation,
`chainUid()`, `pqzVerifyConfig` and the statement views, the service and registry reads, `eip712Domain()`, the subject nonce, code
reads, the latest block's gas limit, the `VerifierFeeSet`, `UAPqzKeyCurrent` and executed-event logs, the DEX venue's checks (its
views, a failed settlement's evidence, ERC-1271) and the drift reader's balances. Not through it: the lane's own sends, nonces, fees
and receipts, and the indexers' log scans (their quorum). One endpoint answers the whole read (a log window's head and logs alike),
`rpc_urls` in the order given; a transport error (the endpoint down, an error answer that is no revert) moves the read to the next
endpoint. A revert is the contract's answer and is final only from the first endpoint; a failover endpoint's revert is a transport
error (recheck 3 R3-1), and so is a refusal read from its *value* (recheck 4 R4-1, 5 R5-1..4; it may lag a block): `Chain` counts
failover answers, and a refusal while the count moved is `FAILOVER_ANSWER: …`, back in the queue, on the pipelined lane and the
generic lane runner (Hedera); at a restart such a tracked job (or an unread tracked transaction) fails the start: the node exits, its
supervisor restarts it (all chains and the gateway down meanwhile). The venue's evidence, maker health and list reads are no verdict
(the order stays; 503, `LIST_UNREAD`); the gateway, order intake and both cancels answer 503, not 400 (recheck 6). No job goes `dead`
on an unread chain or on a failover endpoint's answer; an expiry (`expired before submit`, `expired before inclusion`) is
`dead` only after the first endpoint said, at a block past the deadline, that the op did not land (recheck 7,
[the expiry read](#expiry-read)); a first endpoint's revert
stays `dead` by design. `scaas_rpc_failover_answers_total` counts the failover answers (R5-5). A failover endpoint answers at all only
when its `eth_blockNumber` is at or above the highest block seen from the first endpoint (its receipts, the heads the indexer, the
venue and the health probe poll), one value per `[[chains]]` table (recheck 2 P2-1, 3 R3-1); its own head never raises it (R3-2),
nothing lowers it, a restart clears it. It is used only once its `eth_chainId` and block 0 hash are the chain's (the pinned
`chain_uid`, else the first endpoint's block 0; BUILT 2026-12-02: block 0 derived with the configured chain id into `chain_uid`
before the comparison, [NET-ALL-0022](../networks/README.md#NET-ALL-0022)), read at first use and kept; another network (another id, or a reset or forked one
with the same id) is dropped with a log line, an unreadable id or block 0 is logged as such and asked again (recheck 2 P3-5, 3 R3-3).
The lane's own sends, nonces, fees and receipts stay on the first endpoint; the indexers keep their quorum. The rule itself is
[CLI-RPC-0004](../clients/scaas-rpc.md#CLI-RPC-0004), BUILT in `scaas-rpc` (plan T3, T5): `Chain` holds the crate's `EvmPool`, the
lane's nonce, fee and receipt reads are its first-endpoint reads; this paragraph keeps the node's consequences. The other
families take it in their adapters (plan T14–T22, BUILT for Hedera, Soroban, Solana, NEAR, Algorand, Aptos, Sui, Cosmos and
TON): `build`'s reads fail over, a refusal read while the count moved is `FAILOVER_ANSWER` (requeued), and the status,
`op_consumed`, sequence and fee reads stay on the first endpoint; each network doc's endpoints paragraph names its reads. The
strict-majority option is the crate's ([CLI-RPC-0005](../clients/scaas-rpc.md#CLI-RPC-0005), EVM; the node keeps `failover`). Each request gets `rpc_timeout_ms` (30 s: a read's, each
span of a log window, the lane's nonce, fee, send and receipt requests), each request of a simulation `rpc_simulate_timeout_ms` (120
s: `eth_estimateGas` runs a PQZ or Zether proof check several times; unmeasured, generous), per `[[chains]]` table, 0 refused at
start; an endpoint that accepts and never answers fails the read over (Fable recheck 3 R3-4, recheck 4 R4-3; tests
`a_hung_endpoint_and_the_block_gas_read_fail_over`, `each_log_span_has_its_own_timeout`). An error answer is a revert when it carries
revert data or names a revert, else when it names an execution error, except a node's own limit by its exact phrase (geth's `execution
aborted (timeout = …)`; Nethermind 2.2.0's names neither; Erigon's, Reth's unverified, a known limit, recheck 4 R4-5): transport
(recheck 2 P3-8, recheck 3 R3-6; `an_aborted_execution_is_transport`). The venue's ERC-1271 call uses the same classifier.

**Log windows** (Fable recheck R-6; BUILT, `chain::tests::a_log_window_is_chunked_for_an_rpc_that_caps_the_range`). The
`VerifierFeeSet` and `UAPqzKeyCurrent` reads behind `PQZ_FEE_LOG_UNREAD` / `PQZ_KEY_ROTATED read` and the executed-event lookup
span a fixed window (`ROTATION_LOOKBACK`, 10,000 blocks). An endpoint that refuses a span with an error answer (an RPC that caps
the `eth_getLogs` range) is asked again in tenths of it, contiguous up to the head, down to a floor of 10 blocks or a twentieth of
the window, whichever is larger; after an answer the span doubles again, below half of a span refused. One that refuses the floor
fails the read over to the next endpoint, so a window costs at most about 25 requests; a transport error fails over at once and
never shrinks the span (Fable recheck 2 P3-3). *Operator note:* an RPC that caps `eth_getLogs` below a twentieth of the window
(500 blocks) is given up for these reads: the PQZ jobs that need them stay in the queue (`PQZ_FEE_LOG_UNREAD`,
`PQZ_KEY_ROTATED read`) and the log says the span was refused; list a second endpoint with a cap of at least 500 blocks
(Fable recheck 3 R3-8). *Known limit* (PLANNED, open): the window is not bounded by the job's intake block (the pull path
carries none; `ponytail:` on `ROTATION_LOOKBACK`).

**A silent verifier endpoint rests** (Fable review of ua-mtx-merge E N-7; BUILT,
`pqz::tests::a_silent_verifier_endpoint_rests_for_the_backoff_window`). The verifier fetch and the shield probe run inside the
lane's single loop (at intake, and again in `track` when a stuck debit's replacement re-runs the fill), `timeout_ms` (5 s) per
endpoint. An endpoint that did not answer (a timeout, a refused connection, a 5xx) is not asked again for
`max(10 s, 4 × timeout_ms)`, by the fetch or the probe: inside that window it counts as not answering (`PQZ_VERDICT_MISSING`,
`PQZ_VERIFIER_PROBE_UNREAD`, back in the queue) and the next endpoint is asked. So each silent endpoint costs the loop at most
one `timeout_ms` per window, a quarter of the loop's time per endpoint (two silent ones: half), not one per job. An answer rests
nothing, however slow (Fable recheck 3 R3-5, superseding recheck 2 P3-6's rest of slow answers, which served a heavy set's
normal verdict one job per window). A refusal (a 4xx, a malformed answer) is an answer: that endpoint is asked again at once.
*Known limit* (documented, not built): an endpoint whose normal answer takes most of `timeout_ms` costs that much per job in the
lane's loop; a fetch budget per poll round is not built. Operators set `timeout_ms` above the verifier's normal verdict time
with a margin ([ops.md](ops.md)).

<a id="NODE-JOB-0024"></a>**NODE-JOB-0024** — **A PQZ debit above the lane's cap on a LOG token is held, never `dead`** (group 3h, Fable
P2; **BUILT**, T63 `39fa296c`, `a6040f9a`, node mutants N1–N3 killed). A PQZ debit whose simulation is over the lane's cap (`gas …
above max_gas_per_tx …`, `… above the chain's block gas limit …`, `… above the 2^24 gas limit of a transaction`) on a token whose
`proofStore()` answers LOG ([CTR-PQZ-0035](../contracts/pq-zero-knowledge.md#CTR-PQZ-0035)) is requeued with
`PROOF_STORE_OVER_LANE_CAP: <reason>` and reported `dead` only at its `validUntil`; under NONE, or on a release without
`proofStore()` (before 3h), it is the plain refusal as before; a transport error on the probe requeues.

## 7. Breakers

<a id="breaker"></a><a id="NODE-LANE-0005"></a>**NODE-LANE-0005** — **Circuit breakers never block indexing.** Per lane
and chain, in memory (latched ones in `breaker_latch`), sampled every 15 s; an open breaker stops **new** work only —
never indexing, tracking or replacing signed transactions, rescues or gap-fillers (NODE-GEN-0009).

| Breaker | Rule | Defaults |
|---|---|---|
| `base_fee_spike` (EVM) | current `baseFeePerGas` > `spike_ratio` × 1 h trailing mean, with ≥ 4 samples and fee > `spike_min_base_fee_gwei`; reopens when back below | ratio 3.0 (0 disables), min 1 gwei |
| `gas_budget` | gas spent in the fixed hour window ≥ `gas_budget_per_hour` (smallest gas-coin unit, per lane × chain); metered per [NODE-LANE-0013](#NODE-LANE-0013) | warn (log + metric) at 90 %; stop new work until the window ends at 100 %; Soroban `call` jobs and a plain `signed_op` that is no token payment stop at `call_budget_pct`, default 50 %, everything else runs on ([NET-SOR-0014](../networks/soroban.md#NET-SOR-0014)) |
| `balance_floor` | balance of the account that pays the lane's fee < `min_relayer_balance` ⇒ that lane takes no new job | warn below 120 % of the floor |
| in-flight cost alert (EVM) | balance < Σ of the lane's in-flight gas limit × max fee per gas + value (lane transactions carry none): an EVM pool accepts a transaction only while the balance covers that ([NET-EVM-0016](../networks/evm.md#NET-EVM-0016)) | warn only, at each sample; BUILT (chains-arweave T3) |
| structural | simulated gas (regular + state) > `max_gas_per_tx` or > the block gas limit ⇒ job `dead` ([Amsterdam gas](#amsterdam-gas)) | 3 000 000 (classical Zether chains ≥ 4 500 000, multi-recipient Zether ≥ 40 000 000; SCaaS testnet 64 000 000; [NODE-STO-0010](store.md#NODE-STO-0010)) |
| `revert_streak` (chain) | ≥ 3 post-simulation reverts of class `other` in 15 min | [NODE-OPS-0006](ops.md#NODE-OPS-0006), latched |

A stopped kind never hides another: the node's own queue claims by kind, with a per-namespace `call` quota
([NODE-JOB-0021](job-api.md#NODE-JOB-0021), SPECIFIED); on the built legacy pull path a backlog over 50 `call` jobs can hide a
payment across windows, a limit of that path ([NODE-JOB-0010](job-api.md#NODE-JOB-0010)).

Non-EVM families use budget + balance floor (no EIP-1559 base fee). A job a lane puts back to the queue, for any reason, backs
the lane off (1 s doubling to 60 s): the queue is oldest first, so without it the lane would loop on that job at RPC speed. A
refusal for good is not put back (Soroban `txSOROBAN_INVALID`, `dead` on one claim): the queue is per chain, so that job would
hold every lane and every job behind it. The SCaaS testnet (chain id 22779) is a
Clique chain with EIP-1559 from genesis (`eip1559Transition` 0, genesis `baseFeePerGas` 0; the base fee stays at 0 or
a few wei while blocks stay under their target, and Nethermind's minimum gas price is 1 wei), so `base_fee_spike`
applies but rarely trips; the node never assumes a zero gas price there (fees from `eth_feeHistory`, ≥ 1 wei). Metric `scaas_breaker_open{chain,lane,breaker}`;
manual reset `POST /v1/admin/chains/{key}/breaker/reset` (operator, [admin-auth.md#routes](admin-auth.md#routes)).

<a id="selector-breaker"></a><a id="NODE-LANE-0025"></a>**NODE-LANE-0025** — **A breaker per `(from, selector)` for
self-calls.** Status: **SPECIFIED**. A meta-transaction self-call ([NODE-JOB-0020](job-api.md#NODE-JOB-0020)) that passed
simulation and reverted on chain (a revert reported `consumed` because the subject nonce moved does not
count, [NODE-LANE-0015](#NODE-LANE-0015)) counts against the pair `(from, selector)`; ≥ 2 such reverts in 24 h ⇒ intake refuses
that pair (`429 SUBJECT_THROTTLED {retry_after}`) until 24 h after the last one, on every door, in addition to the
subject's grief score ([NODE-LANE-0015](#NODE-LANE-0015)). The usual causes are outside the relayer's control and specific
to one function: a rate change paused wraps, a reserve fell short, or a confidential send counter moved. Why: a self-call can fail after simulation in ways a plain transfer cannot, and a per-subject
counter alone would also stop that subject's unrelated payments. Cost: a store row per pair with a recent revert.

<a id="NODE-LANE-0001"></a>**NODE-LANE-0001** (open; PLANNED where a seam exists) — Gas velocity limits denominated in a
reporting currency (per agent and per enterprise, per hour) are an owner requirement that is not yet ruled: node
budgets are in the family's smallest native unit ([NODE-SPN-0002](sponsorship.md#NODE-SPN-0002)) and the node holds no
prices. The seam is the `gas_budget` breaker plus the FinOps price file ([ops.md#finops](ops.md#finops)).

## 8. Cost metering

<a id="cost-metering"></a><a id="NODE-LANE-0013"></a>**NODE-LANE-0013** — **The gas breaker meters what the lane pays, not
what succeeds.** Every included outer tx of ours (mined, reverted, or failed and billed) feeds `Breaker::spend` with
`fee + value_out + deposits`: `fee` = the fee the chain charged, failures included; `value_out` = native value the tx
moved out of the lane beyond fees, net of excess observed coming back (GRAM forward and attached GRAM, EVM `value`);
`deposits` = rent or storage the lane funded (Solana account rent, Sui storage net of rebate, Aptos storage fee,
Soroban rent, NEAR storage stake attached as deposit, Algorand MBR payments). So `Breaker::spend(fee + value_out + deposits)`; adapter method `tx_cost(tx_id) → TxCost`
(`tx_cost(tx_id) -> Option<TxCost { fee, value_out, deposits }>`) for every landed
terminal status; the three are `outer_tx` cost fields. Status: the EVM path meters every receipt (**BUILT**). The generic
runner's `fee` is **BUILT** (ua-portable-soroban B9a): `follow` feeds `Breaker::spend` with `tx_fee` once per landed transaction, for
`Mined` and for `Reverted`, on every family that reports one (Solana, Aptos, NEAR and Soroban charge a failure and answer
what they charged; Algorand answers `None` at a pool error because that group paid nothing; Hedera, Sui, Cosmos and TON
report no fee yet), so a lane burned by failing jobs stops. A failure a family answers as `Rejected` although it landed and
paid (Solana `classify_landed`, Aptos out of gas) goes back to the queue unmetered. A fee that cannot be read is a `warn!` and the counter
`scaas_fee_unread_total{chain,lane}`, not a guess. `value_out` and `deposits` through the generic runner are still
**SPECIFIED**. A restart resets the window, and `recover_lane` follows a recovered transaction without the breaker, so a fee
landed across a restart is not metered. Under attack the hourly budget trips earlier, as intended.

<a id="retries"></a><a id="NODE-LANE-0014"></a>**NODE-LANE-0014** — **A billed failure is retried at most once; every job
has an attempt cap.** Adapters classify each outcome as **not included** (precheck, CheckTx or mempool reject,
`BUSY`, dropped: nothing billed) ⇒ `queued`; included failures such as `OUT_OF_GAS` are billed; or **included and billed** ⇒ at most **one** requeue per job, and only
when the family doc names the parameter the retry changes (gas or CU limit raised to the configured cap), or
under [the gate's limit](#billed-revert-retry), where an earlier transaction of the job was not seen; otherwise,
and on the second time, `reverted` with the decoded reason (consumption still checked first). `Rejected` carries
`billed: bool`. Independently, `chain.max_attempts` (hot, default 5) caps `job.attempt_count`: over it ⇒ `dead`, `ATTEMPTS_EXHAUSTED`. **An attempt is
a lease that journaled a transaction** (`leased → signed`; Change 2026-12-26, a controller call, was "incremented at `leased`"; the cap
is SPECIFIED, not built). A lease put back with zero sends is no attempt: a refusal the lane names as one that may lift
([NODE-LANE-0009](#NODE-LANE-0009)'s `queued` classes, `AUDITOR_REFUSED` and a waiting `AUDITOR_KEY_MOVED` among them), a
transport or read failure, a digest in flight elsewhere. Such a job waits until its `validUntil` or a spent nonce and is
never ended by the cap: a payment refused for its auditor may still land with the same bytes (ABS-0012). A job whose own
row never reaches `signed` (a direct public-wraps job: its sends are rows of their own) counts none. (The count is BUILT with
the durable door, branch `node-evm-door`, UNAUDITED: `attempt_is_counted_at_signed_only`.) Each family doc keeps its own code → class table (Hedera, Aptos,
Solana, Cosmos, Soroban, Sui, GRAM). A genuinely transient billed failure costs the payer a re-sign after two tries.

<a id="grief"></a><a id="NODE-LANE-0015"></a>**NODE-LANE-0015** — **Per-subject grief score, node-wide, every family.**
Store table `subject_grief (chain_key, subject, day, billed_failures, cost)` = `subject_grief(chain_key, subject, day,
billed_failures, cost)` (the `origin_grief_score` that earlier
designs assumed), `subject` = the payload's
family-normalised `from` (the UA id once UA tokens are used), written in the transaction that records the outcome. It counts every billed failure of an included tx of ours ([NODE-LANE-0014](#NODE-LANE-0014)) whose subject nonce did
not move, minus the exemptions of unwrap jobs ([unwrap jobs](#unwrap-jobs)) and of regulated-token compliance
refusals ([contracts/asset-suite.md](../contracts/asset-suite.md)). **An outcome in which the subject nonce moved
past the intent's nonce counts nothing** (owner 2026-12-03; moved, by [NODE-LANE-0009](#NODE-LANE-0009)'s consumption
read of the family, which reports it `consumed`), whether we sent no transaction or our included transaction failed
and was billed: a sender may give one signed operation, with its verdict, to several nodes; nodes compete, the first
to land wins and earns the fee, a late node loses its gas; speed and reliability are each operator's business. This
rule adds no coordination between nodes; the mesh's `exclusive` assignment is an opt-in coordination among the nodes
that choose it ([mesh.md](mesh.md)). The node cannot tell a lost race from a subject that spends its own nonce with
another operation, and bears both. Its loss has no default bound: it is bounded only by the operator's own settings
and nothing else: `[chains.breaker] gas_budget_per_hour` ([NODE-LANE-0013](#NODE-LANE-0013)) and `min_relayer_balance`
([NODE-LANE-0005](#NODE-LANE-0005)), which no
family is made to set by this rule; unset means no bound, and that is the operator's choice. A race does not open
`revert_streak`. ≥ 3 in 24 h ⇒ the subject gets one live job per chain and
a re-simulation right before signing; ≥ 10 in 24 h, or `cost ≥ chain.grief_cost_cap` ⇒ intake refuses `429
SUBJECT_THROTTLED` until 24 h after the last count.

A namespace aggregate feeds a `scaas_grief_*` metric and alert; the
chain-level breaker stays `revert_streak`. Fresh lanes per request (Cosmos, Sui, Solana, Aptos) make per-lane counting
useless, and a new signature costs the subject nothing: only a counter keyed by subject bounds post-simulation flips
(balance moved, key changed; a burnt nonce is not counted on the subject, above). Fresh subjects are cheap on some families; the namespace aggregate and
[NODE-LANE-0013](#NODE-LANE-0013) cover that residual.

<a id="payload-fields"></a><a id="NODE-LANE-0016"></a>**NODE-LANE-0016** — **Fields the signed payload carries are read
from the payload.** `contract`, `valid_until`, `from`, `lane`, `nonce`, the relayer binding and any value or forward
floor come from the decoded signed payload ([NODE-JOB-0002](job-api.md#NODE-JOB-0002)), never from job JSON; a JSON copy
that differs ⇒ `422 BAD_PAYLOAD`. Unsigned job fields may only narrow (shorter tx bounds), never widen. (An unsigned
field could hold a lane past the payload's death, query the wrong contract — a false `consumed` — or widen value out.)
The mesh decoders already read the signed body.

<a id="value-out"></a><a id="NODE-LANE-0017"></a>**NODE-LANE-0017** — **Value out per job is capped.** A job makes our lane
send native value beyond fees only up to `chain.max_value_out` (hot; GRAM default 0.05 GRAM above the fixed attach, i.e.
50000000 nanoton; every other family 0). A signed floor or job field above the cap ⇒ `422 VALUE_OUT_TOO_HIGH` at intake
and again at lease (config is hot). (One signed GRAM `pay` with a large forward floor would otherwise send the lane's
balance to an address the signer chooses, [NET-TON-0014](../networks/ton.md#NET-TON-0014).) A flow that needs more forward
value needs config.

<a id="deposits"></a><a id="NODE-LANE-0018"></a>**NODE-LANE-0018** — **Lane-funded deposits come back to the lane, or are
bounded.** A job may make the lane fund rent or storage only if (a) the contract refunds it to the lane (`rent_payer` +
`prune`, [NET-SOL-0008](../networks/solana.md#NET-SOL-0008); Aptos `prune`), (b) it is for an account only a configured
receiving wallet controls, or (c) it is ≤ `chain.max_deposit_per_job` and metered by [NODE-LANE-0013](#NODE-LANE-0013) and
[NODE-LANE-0015](#NODE-LANE-0015). A deposit a third party can reclaim (a Solana ATA closed by its owner) is refused unless
(b): `422 DEPOSIT_NOT_ALLOWED` at intake, re-checked before signing ([NET-SOL-0021](../networks/solana.md#NET-SOL-0021)).
Each family doc lists its deposits and their class. First payments to a new, unconfigured recipient on Solana need an
existing ATA.

## <a id="consumption-check"></a>9. Consumption check

<a id="consumption-check"></a><a id="NODE-LANE-0009"></a>**NODE-LANE-0009** — **Consumption is checked before every bump
and every resend, and after every reverted receipt/status.** If the subject nonce moved past the intent's nonce, never
bump or resend the meta-tx; report `consumed` instead of `reverted`/`dead`; on EVM free the outer nonce with a
gap-filler ([NODE-LANE-0004](#NODE-LANE-0004)). A pool job's read is its wire row's, chosen by that row before any bump
decision whatever `meta` holds, and the job changes state only at its nonce's settlement
([NODE-JOB-0030](job-api.md#pool-settlement)). A failed consumption read **fails closed**: no bump this round, retry next
round.

<a id="mark-at-latest"></a>**A mark is read at the latest block, never in the pending state** (2026-12-27, after a
defect that CI's anvil run found; **BUILT** on branch `node-sui-epoch`, UNAUDITED: `Chain::mark_used`,
`Chain::mark_pending`, `guard::waits`). A client library that names no block asks the pending state, which holds what
waits in the pool, the lane's own transactions among it. A lane's stuck transaction then made its own job's mark read
"used": the job ended `consumed` with `unknown:`, its bytes were dropped and its nonce was gap-filled over a
transaction that could still land. So on the EVM lane every consumption read, and every view of a contract that a job
names, names its block: `latest`; the expiry read keeps its latest block named by hash. **A mark used only in the
pending state is not a use:** it makes no job `consumed` and stops no bump.

**The simulation stays at `pending`,** since it must run behind what waits in the pool. A transaction there that uses
the same mark, another sender's or an earlier one of this node, can therefore refuse a job whose mark is unused at
`latest`. Such a job is never `dead`: that transaction may land or be dropped. When a refusal, the simulation's or the
node's own, finds the job's marks unused at `latest`, the lane asks the pending state once for each mark. Used there,
or the pending state not read: the job is held `queued` under `SEND_PENDING`, looked at again after 10 s, no attempt
counted. Unused in both: `dead`, as before. A job past its deadline ends by [the expiry read](#expiry-read) as before,
with no pending read. The hold ends when the transaction lands (the mark reads used at `latest`: `consumed`), when it
leaves the pool (`dead`), or at the job's deadline. A job with no deadline whose pending state stays unread is held as
any job whose mark cannot be read: with the pause, taking none of the lane's places, logged, until a read answers;
nothing counts the holds. **What this does not give:** the pending state is one node's own pool, so a node that does
not hold the transaction answers "unused" and the job ends `dead` on that answer; whoever holds the same signed
operation can keep a transaction in the pool that never lands, and delay the job to its deadline, never past it; a
bump that loses to another sender's transaction fails on chain at the lane's cost and is read as any failed receipt.
*As built:* the Hedera lane shares these reads; a node's own refusal past the deadline asks the pending state once
more before the expiry read; the one job with no deadline is a refused transfer whose `validUntil` does not parse.
Tests `chain::tests::a_mark_and_a_view_are_read_at_the_latest_block`,
`submit::tests::{a_stuck_transaction_is_not_taken_for_a_landing,
a_refused_job_whose_mark_is_used_in_the_pool_is_held}`; mutants `runs/2026-12-27-node-pool-state-mutants.py`.

<a id="expiry-read"></a>**The read that ends a job by time** (controller calls 2026-12-26; **BUILT**, UNAUDITED, on
the EVM and Hedera lanes: `Chain::spent_past`, one read on one endpoint, its latest block named by hash, that block's own
timestamp and number and the nonce in its state; **SPECIFIED** for door rows, with [NODE-GW-0011](gateway.md#door-lease), and for the
other families ([their read](#expiry-family-read); as built their lanes compare the deadline with the node's own clock and read at the latest state): a job is called
expired only when the block read is past the deadline its bytes sign (the block's own timestamp, or its number for a signed block number; [one rule](#expiry-deadline)), and where a record can be removed, inside its retention ([below](#expiry-retention)). The contract refuses the bytes
in every later block, so a nonce unspent at that block cannot be spent by them: "expired" is then true, and a nonce spent
is `consumed` at any block. While the chain has no such block the job is not called expired, whatever the node's clock says: it ends `SEND_WINDOW_CLOSED`, the deadline named. A stuck job stays `broadcast` under gap-fillers until its lane nonce is settled ([NODE-LANE-0004](#NODE-LANE-0004)),
and the gap-filler's receipt puts it back in `queued`, where this read ends it; a Hedera transaction not seen gives its slot
to [one gap-fill](../networks/hedera.md#NET-HED-0008); a `call` job has no nonce, so the block alone says how it ends, and a direct public-wraps job's read is its own
simulation. Tests `chain::tests::an_expiry_read_is_one_block_of_one_endpoint`,
`submit::tests::{an_expired_job_ends_on_a_block_past_its_deadline, an_expired_stuck_job_waits_for_its_nonce,
an_expired_public_wraps_job_ends_send_window_closed}`, `hedera::tests::a_hedera_job_expires_on_a_block_past_its_deadline`. A
reorganisation past that block is the chain's finality rule, not this one.

<a id="expiry-deadline"></a>**One rule for every job's end by time** (controller calls 2026-12-26, after the recheck of
`f8d4e7a52`; it replaces the three classes and the wait for a signed deadline written the same day. **BUILT** on branch
`node-pool-round` for the EVM and Hedera lanes, UNAUDITED: `guard::revert_verdict`, `Chain::spent_past`; SPECIFIED: a pool
job's own final block and record, the door rows and the family rows). A job has two deadlines
that may differ: its own `validUntil` (the field of [job-api.md](job-api.md)), and the one **the chain enforces on the
job's bytes as the node rebuilt them**, read from their named fields: a signed time, a signed block number
(`validUntilBlock`), both, or none.

1. **At the job's own `validUntil` the sends stop**, by the node's clock. Past it the node signs nothing new for the job
   (no first send, no bump of the operation; a nonce already journaled gets gap-fillers only,
   [NODE-LANE-0004](#NODE-LANE-0004)). A transaction already sent is followed to its end as ever: while one of the
   node's own transactions for the job is unsettled the job stays `broadcast`, never `dead`.
2. **Then the job ends**, once every transaction of the node's own for the job is settled (its outer nonce spent by a
   receipt, or never journaled; a family without a gap-filler: [point 4](#expiry-family-read)). The job's consumption is read at the latest block, one read on one endpoint, the block
   named by its hash ([the expiry read](#expiry-read)). Spent: `consumed`. Not spent, or an entry that has nothing to
   read because a second one changes nothing: `dead`, with one of two reasons, judged on that same block. An operation
   whose use nothing read tells (an operator's job of many orders, an entry or a kind this build does not know, on the
   families every kind without a consumption read): `consumed`, its error `unknown: <the same reason>; no record of this
   kind tells whether another sender landed it; not sent by this node`. The chain's time proves that nobody can land it
   any more, not that nobody did (controller call 2026-12-26; owner: no, the owner may override; BUILT on branch
   `node-sui-epoch`, UNAUDITED; `adapter::tests::a_deadline_ends_dead_only_where_the_nonce_was_read`,
   `submit::tests::an_operation_without_a_nonce_is_never_dead`). The two reasons:
   - **"expired before submit"** when the block is past the deadline the bytes sign: its timestamp past a signed time,
     its number past a signed block number, either of the two for bytes that sign both. The contract refuses the
     bytes in every later block, so they cannot land.
   - **`SEND_WINDOW_CLOSED`** in every other case. The reason names the signed deadline (the time, the block number,
     or both), or says that the bytes sign none. It says what an expiry does not: this node sends the job no more, and
     the signed bytes stay valid until that deadline, or with none until their nonce or record is spent.
3. **No job waits for a deadline**, the signed one or a block past it. How far ahead a signed deadline lies is the
   signer's choice, so it decides no time a job stays `queued`. The node does not wait for the block that would make
   the bytes expired either, also when its own clock is past the signed deadline: where the job's `validUntil` and the
   signed deadline are one instant, the usual case, the latest block is seldom past it yet, so `SEND_WINDOW_CLOSED`
   with that deadline named is the common end, and "expired before submit" the end of a job looked at later. Only a
   read the node has is a condition of the end: where an entry has none, the settled outer nonce alone decides, and
   bytes that sign no deadline then need no read at all.

A contract's own refusal of the bytes as expired at simulation (`MetaTxExpired`) takes the same read. Past the deadline it
names, the job is `dead` under that error; when the block read is not past it yet (the simulation ran on a later one) and the
job's own `validUntil` has not passed, the job goes back to `queued` and is looked at again, by point 2 at the latest once
that has passed. "Never `dead` while a transaction may still land" is the rule for the node's own transactions and stays as
it is (point 1). After `SEND_WINDOW_CLOSED` the bytes may still land by another sender: that shows in a read of the
job's consumption and in the event feed, and the node's end claimed nothing else.

The signed deadline per kind, and what is read:

| Bytes | Signed deadline | The deadline, and what is read |
|---|---|---|
| A struct job (`MetaTx`, a `ua_metatx`) | a time | its `validUntil`, the job names no other; `mtxNonce` |
| An entry with an envelope, or a plain entry that names its own `validUntil` (`mtxExecuteAsOwner`) | a time | the soonest time its call checks: the entry's `validUntil`, a nested `payment.validUntil`, a liquidity plan's `p.order.validUntil`; `mtxNonce` of its lane, or with no lane the block alone |
| A Zether debit | a time and a block number | its envelope's time, as the row above, and its statement's `validUntilBlock`, whichever the chain reaches first (BUILT) |
| A PQZ debit | a time and a block number | its envelope's time and its statement's `validUntilBlock`, whichever the chain reaches first (BUILT); a verdict's `validUntil` is no deadline of the bytes (`PQZ_VERDICT_EXPIRED` requeues, BUILT) |
| A pool entry | a block number | its `validUntilBlock` (BUILT, at the latest block), with the pool job's own rule: a final block, and its own record (a nullifier, a deposit record) as the consumption ([NODE-JOB-0030](job-api.md#NODE-JOB-0030), [NODE-JOB-0031](job-api.md#NODE-JOB-0031)) |
| `updateMsig`, `setPqzScopedKey` | a block number | the registry's `validUntilBlock` (`UAMsigExpired`, `UAPqzRecordExpired`); no record is read: the block alone. Any other bytes that sign a `validUntilBlock` (a PQZ or Zether statement, an owner rollover) are judged the same way, beside their envelope's time where they have one. A block whose header carries `l1BlockNumber` (Arbitrum, where the contracts' `block.number` is the parent chain's) is judged on that number alone, the one the contracts see (BUILT; from Arbitrum's public documentation, not read from a live chain) |
| `mtxHybrid`, `mtxHybridVia` | a time | the earliest `validUntil` of the plan's legs (the taker's and every maker's order): one atomic call, and every pull of a leg refuses an order past it (`OrderExpired`: the token's `mtxTrade`, `TradeLib.precheck` for an outside token). No reading: `consumed`, `unknown:` with the reason by the block |
| `mtxSettle` | a time | a settlement is atomic, so its deadline is the earliest of its legs'; the call is refused only when no settlement lands (`NothingSettled`), so a job of several settlements ends at the latest of those. No reading: `consumed`, `unknown:` with the reason by the block |
| `mtxExchange`, `mtxExchangeVia`, `mtxExchangeBatch` | a time | a plan is atomic and every order in it is pulled under the same check, so its deadline is the earliest of its legs' orders; a batch is refused only when no plan settles (`NothingSettled`), so it ends at the latest of its plans' (BUILT). No reading: `consumed`, `unknown:` with the reason by the block |
| The order cancels: `mtxCancelOrder`, `mtxCancelOrders` | none | the chain enforces no deadline on a cancel; no read (the cancel has no lane of its own): the settled outer nonce alone |
| The registry's writes: `register`, `registerMsig`, `registerWebAuthn`, `registerMuSig2`, `registerFrost`, `registerBlsMulti`, `setKemKey`, `setPqzKey`, `storePqzPop`, `storePqzScopedPop`, `acceptMembership`, `cacheExpandedKey` | none | no read (the node reads no record, version or slot of the registry): the settled outer nonce alone |
| The payment writes `setPaymentKemKey`, `setPaymentRequest` | none | as the registry's; their refusals keep waiting until the job's `validUntil` ([NODE-LANE-0023](#NODE-LANE-0023)), which then ends the job `SEND_WINDOW_CLOSED` |
| PqChat and PqVault writes | none | read by the write's own scope nonce (`mark.rs`: the scope of its session, epoch, message, vault or item): used, `consumed`, also where the simulation refuses the write by name (`PqChatNonceUsed`); unused, `dead` `SEND_WINDOW_CLOSED`. A write that anyone may send unsigned (`storeMessage`, `addWraps`, `addVaultWraps`, the paths) has nothing to read: the settled outer nonce alone (BUILT) |
| `deploy`, a direct `createPublicWraps`: no subject signature | none | `createPublicWraps`: its own simulation (what is left to create), then `dead` `SEND_WINDOW_CLOSED` as every job whose bytes sign none, the sends it made named beside the reason (BUILT); `deploy`: no read |
| A family operation | a time; Soroban: and a ledger number | the signed op's `valid_until`, the field the contract compares with its clock; Soroban: a `ua_metatx`'s `valid_until` argument, a `signed_op`'s root argument (seconds) and its auth entry's `signatureExpirationLedger`, a ledger number judged as a block number, whichever the chain reaches first. Never the time bound of the node's own transaction; a family job names no second deadline |

An entry with no subject signature at all (a registration, a proof-only entry) signs no deadline like the others: anyone
may send the same bytes. The signed deadline is a property of the bytes, so an entry the table does not name has the
deadline its call checks.

**For operators and clients.** `dead` with `SEND_WINDOW_CLOSED` is not "these bytes can no longer land": whoever holds them
may still send them while the chain is not past the deadline the reason names, or with none until their nonce is spent.
A client that still wants the operation queues the **same** signed bytes again with a later `validUntil`, or signs again
on the **same** nonce; one that does not cancels the nonce. It never signs on a new nonce while the old bytes are valid,
or both may land.

<a id="expiry-family-read"></a>**The families' read** (controller calls 2026-12-26, with those on the rows LT-1 to LT-16
of its review; owner: no, the owner may override; **BUILT** on branch `node-generic-lane` for NEAR, Cosmos, Aptos, Solana,
Algorand, Soroban and Sui, UNAUDITED, on mocks: the localnet runs named below are to be made; GRAM's read, point 3, is
**PLANNED** and until it is built a GRAM job past its deadline is held under `EXPIRY_UNREAD`, never `dead`). The rule above is one rule on every
family, and its aim is one: a job is never `dead` as expired while its operation may land or has landed;
`SEND_WINDOW_CLOSED` says the opposite and names the deadline. What differs by family is how a read names its block,
and what the chain does with a transaction that is still out. Every read is of the finalised chain, where time does not
go back: Solana `finalized`, NEAR `final`; never `processed` or `optimistic`. The other
families have no other head. A job sent before whose payload the build cannot read has no read at all and ends by
[the rule of a job in flight that cannot be read](job-api.md#unreadable-in-flight), on every family.

1. **A block the request names** (NEAR, Cosmos, GRAM). The read is [the EVM's](#expiry-read): one endpoint, that
   block, its time and the record in its state. **The answer must name the block asked** (NEAR `block_hash`, a
   CometBFT `height`, GRAM's `block_id`); an answer that names another block or none is unread: an endpoint that
   drops the argument reads its newest state and says nothing of it. Cosmos reads the head and the record by CometBFT
   (`scaas-rpc`'s `rpc_at`: `status`, then `abci_query` with `height`, whose answer names the height), never by the
   REST smart query, whose body names none.
2. **No read by block** (Solana, Soroban, Aptos, Algorand). The record's answer must name its own height, and the time
   is that height's own. Soroban: `latestLedger` and that ledger's close time (`scaas-rpc`'s `entries_at`,
   `close_time_at`). Solana: `context.slot`, of an absent account too, with the lane account and the `Clock` sysvar in
   one `getMultipleAccounts` answer, the clock the program itself compares. Aptos: no version is asked; the answer's
   `X-Aptos-Ledger-Version` and `X-Aptos-Ledger-TimestampUsec` are its height and that height's time (with no
   version the node takes the state and both headers from one ledger info; with a version asked the headers stay the
   newest ledger info's and name no version asked; aptos-core `8fa32c99`, `api/src/view_function.rs`); the account
   read and the view are two such answers, each past the deadline. Algorand: a simulation of the token's `lane_nonce`
   (the adapter's `query`), on every algod; its `last-round` is the height, a present and an absent box alike, and
   the time is that round's block's. No head is read first. An answer that names no height is unread. **Two reads
   that agree do not stand in for a named height:** an address may balance over nodes, and one of them far behind
   answers both. From the APIs' public descriptions and sources, not from a live network. Algorand's
   contracts compare with the previous block's timestamp ([NET-ALG-0022](../networks/algorand.md#NET-ALG-0022)): a
   state after a block whose own timestamp is past the deadline is past it.

   **Sui's object reads name no checkpoint and its nodes are not told apart, so a lane read never ends a Sui job
   `dead` by time.** Past its deadline (the node's latest checkpoint's `timestampMs`, for the reason alone) the job is
   `consumed` with kind `unknown`, unless its own transaction's status decides; a spent lane is `consumed` at any
   read. One inspected transaction is not a state (its `Clock` may be ahead of its `Account`) and proves nothing.
   **PLANNED**, to build once a local network (`e2e` `sui_graphql_query_is_one_checkpoint`) has shown that one
   GraphQL query is answered from one checkpoint: the checkpoint, the `Clock` `0x6` and the lane's entry in one
   `SuiGraphql::query`; unspent with that `Clock` past the deadline is `dead`, since the `Clock` only grows.
3. **GRAM reads one masterchain seqno, and the time is the account's own shard block's.** A shard block can be older
   than the masterchain block that names it, and the wallet's transactions run under their shard block's time, so the
   masterchain block's time proves nothing. The account answer and the get-method are `scaas-rpc`'s `Ton::account_at`
   and `Ton::run_get_at` ([NET-TON-0011](../networks/ton.md#NET-TON-0011)), `AccountAt` extended by `sync_utime` and the
   data cell (PLANNED, no local network that serves TON Center v2 was found to confirm it on); both must name that seqno and carry one `last_transaction_id`, else unread. `sync_utime` is that shard
   block's time, which is `t`, and the get-method runs under the same time; later shard blocks are not earlier.
   Source: tonlib at `ton-blockchain/ton` `0488cdb7` (`TonlibClient.cpp`: `sync_utime` and a get-method's `now` are the
   shard block header's `gen_utime`, `check-proof.cpp`; `validate-query.cpp`: a block's time is not earlier than its
   predecessor's), confirmed on a local network before the node relies on it. v3's forms name no block and are not
   used for this read. No margin is taken.
4. **A family without a gap-filler** (every family but the EVM and Hedera) **ends a job that has a consumption read at
   that read, also while a transaction of its own for the job is unseen** (Sui: point 2). Unspent at a block past the
   deadline, the contract refuses that transaction in every later block: it can only fail, so the job is `dead`
   "expired before submit"; spent, `consumed`. While the read is not past the deadline such a job stays `broadcast`
   (point 1 of the rule above): its transaction may still land. **"Unspent" needs a read that can say so.** A job
   whose kind has none
   (GRAM's relay-fee payment, revoke and Mandate ops, NEAR's fee-router job, every job whose `op_consumed` answers
   none) and whose transaction is unseen is ended by that transaction. The lane key's own sequence, read at the same
   height, decides first: still at the job's slot, the transaction was in no block up to one past the deadline and can
   only fail later: `dead`. Past the slot, or on a family with no sequence, the status of the node's own transaction
   decides. GRAM: the lane wallet's account answer at the seqno gives its sequence and its own `sync_utime`, which
   is the time judged here: the lane wallet refuses its message by its own shard block's time, and that shard is
   not the payer's. Anything not decided so is
   `consumed` with kind `unknown` and the hash sent, as the EVM's used nonce with no receipt; never `dead`.
   A job whose payload cannot be read is not judged by this point: no deadline of it can be read, and "still at the
   job's slot: `dead`" is the end its rule forbids. It ends by [the table below](#unreadable-family-limits).
   **The slot stays with the ended job's transaction until that is decided, as far as the family's sequence needs
   it.** Sui has no sequence, its slot is the gas coin's version: the transaction stays in the lane journal, the same
   bytes are sent again, and the next transaction takes another coin or waits
   ([NET-SUI-0006](../networks/sui.md#NET-SUI-0006), [NET-SUI-0010](../networks/sui.md#NET-SUI-0010)). Where the lane
   key has a sequence (NEAR, Cosmos, Aptos, GRAM, Soroban, Solana's nonce account) a second transaction at one slot is
   no fault: the chain takes one and refuses the other, with no lock. The lane signs its next transaction at the
   sequence the chain shows, and a later job whose slot the old transaction took is not seen at a used slot and goes
   back to `queued` (as built, `lost`), never `dead` or `consumed` on that ground. Algorand has no sequence: a
   transaction is valid to its own last round and bars no other.
5. **A contract's own refusal of the bytes as expired takes this read, by the EVM's mechanism, on every family.** At
   a simulation: spent, `consumed`; unspent at a block past the deadline, `dead` under the contract's error; not past
   the deadline yet (the refusal came from a later state), back to `queued`, held under `EXPIRY_NOT_PAST` with its
   own next try (below), and point 2 of the rule ends the job once its own `validUntil` passed. Never `dead` from
   the refusal alone. In a failed transaction of the node's own: `reverted` with the
   contract's error ([NODE-LANE-0014](#NODE-LANE-0014)), after the same read. This is the refusal of the deadline the
   node judges, the op's `valid_until` (Soroban: also the auth entry's ledger). A refusal for another time (an order's
   expiry, a mandate's) is a named refusal, `dead` by name as before. Where the contract gives both one code (Solana
   `Expired`: the op's, an order's, a mandate's) the job's own fields tell them apart where they are there: a deadline
   the job names beside the op's that the block read is past is the one refused.

   **With no such field, one rule on every family: a refusal as expired belongs to the payment only if the chain's
   clock at the state that refused is past the payment's own deadline.** The node's own clock never stands in for it.
   *The refusing answer carries that clock* (Solana: the simulation runs at `confirmed` and names its slot; the lane
   and the `Clock` are read in one `getMultipleAccounts` at that commitment, its `context.slot` at or past the
   simulation's, by `minContextSlot`, from the API's description; an answer below it is unread and asked again; a
   later slot's `Clock` is not earlier). Past the op's `valid_until`: the refusal may be the op's own; back to
   `queued`, and the finalised read ends the job within the finality lag. Not past it: another deadline was refused,
   a named refusal. **Before `dead`, the simulation and that read are repeated at `finalized`**, since a confirmed
   slot can still be rolled back and the other deadline not have passed on the fork that stays: the same refusal
   there, with the finalised `Clock` not past the op's `valid_until`, is `dead` by that name after the consumption
   read, which is the lane of that finalised answer. Until the finalised state shows the same refusal the job waits,
   uncounted. *The answer carries none* (Cosmos: a simulation's answer names no height, and a wrapped call can refuse
   with the same text; Aptos: the simulation answer's `X-Aptos-Ledger-TimestampUsec` is of a ledger info read before
   the state the simulation then runs on, so it is a lower bound of that state's time and proves no "not past";
   aptos-core `8fa32c99`, `api/src/transactions.rs`, `api/src/context.rs`; and every answer not shown to carry it):
   the refusal ends nothing. The job goes back to `queued` under a reason that names the refusal, until its own
   deadline ends it by the finalised read. NEAR and Algorand come to neither: their adapters refuse a wrapped call's
   deadline by name before the simulation.

   **This point is for a job sent before** ([the runner's rule](#sent-before-refused-build) says which; controller
   call 2026-12-26; owner: no, the owner may override; BUILT on branch `node-sui-epoch`, UNAUDITED). A job known never sent takes no put-back: its nonce is read first; spent, `consumed`; unspent,
   `dead` with `expired before submit`, at once, since no transaction of it exists. A row of a source that does
   not declare `relay_poll_sent`, which this process did not send, ends `consumed` with `unknown:`, at once. A
   wrapped call's own expiry ends the same three ways. On GRAM only a sent job is held. An answer that holds no
   number is an answer, on the two families where it was taken for an endpoint's failure (BUILT, the same branch). GRAM: a contract without the getter, or a stack that holds no number, refuses the job, which ends
   at its first claim by what was sent, where it was put back as `rpc:` without end; an indexer that does not
   answer still puts it back. Sui: a lane's field whose value is no number, or an account answered without its
   lanes table, reads no nonce and holds nothing; an answer without the object's content stays unread. Tests:
   `ton::tests::a_contract_without_a_lane_nonce_ends_the_job`,
   `sui::tests::a_lane_value_that_is_no_number_is_no_reading`, each with the control of an endpoint that does
   not answer.

   **Every such put-back is uncounted** ([NODE-LANE-0014](#NODE-LANE-0014)), on every family. **Its wait is the
   job's own next try**, the time left to its deadline, at least 10 s and at most 60 s: the lane itself does not wait and
   goes on with other jobs, and a put-back job takes no place in the poll before its next try.

   **As built.** *Bytes that sign no deadline* (Soroban's registry writes `call` and `accept_membership`) end
   `SEND_WINDOW_CLOSED` only while they were never handed to an endpoint; once they were, the rule of a kind without a
   read decides (point 4). *Sui's dry run* names no clock and its text is not parsed yet: no refusal of it is told apart
   from a used lane nonce or a passed deadline of an operation that landed, by this node or by another relayer, so the job
   ends `consumed` with kind `unknown` after the consumption read, never `dead`; a refusal the node makes itself is `dead`
   by name. The parser, by module and code, waits for the text a local network shows. *Algorand's simulation* names a
   round and no time: a failed assert is judged by the time of the round that same answer names.

<a id="unreadable-family-limits"></a>**A job in flight whose payload cannot be read, on a lane without a
gap-filler** (review rows NL-2, NL-2a; controller calls 2026-12-26; owner: no, the owner may override; **BUILT**
on branch `node-sui-epoch`, UNAUDITED. Before it a deadline that cannot be read was 0 and the job had no consumption
read, so it ended `dead` "expired before inclusion" at the first round in which its transaction was unseen, on Sui too). [The rule](job-api.md#unreadable-in-flight) holds on every family; its end and
its slot are two questions.

*The end.* The job's own transaction, seen, decides as on every lane. Unseen for the family's limit, the job ends
`consumed` with `unknown:` and the hash sent. The limit is the longest validity this node signs into a transaction
of that family: a constant of the lane, never a value of the lost payload. A family whose transactions carry no
limit takes ten minutes, since `consumed` with `unknown` says nothing false of a transaction that lands later. The
limit is counted by the chain's own time, rounds or blocks at finalised reads, never by the node's clock, from the
first round after the restart in which the transaction was unseen, anew at each restart and anew when the
transaction is seen pending. The job is followed beside the lane, which does not wait for it (Hedera's lane does, for
its fill).

*The slot.* The lane signs its next transaction at the sequence the chain shows. Where the chain takes exactly
one of two transactions at one slot, the old and the new exclude each other, and a new job that lost the slot to
the old transaction goes back to `queued` (point 4). Where two on one slot do harm, no second one is signed on it:
on Sui two transactions on one version of an owned object can lock it until the epoch ends, so the lane goes on
with another gas coin and the job's coin stays reserved, after the job's end and over restarts, until its version
moved or it is deleted, or the first endpoint alone answers that its transaction has ended (the table;
[NET-SUI-0010](../networks/sui.md#NET-SUI-0010)): the end of a job frees no coin. The
lane's health names a coin so reserved (`scaas_lane_reserved_coin`), and the journal's bound stands: at 16
unresolved transactions the lane takes no job (`LANE_JOURNAL_FULL`).

| Family | Limit: unseen for | What frees the slot |
|---|---|---|
| Hedera | 600 s (the relay's own transaction is valid at most 180 s) | the gap-filler, at the standing account nonce ([hedera.md](../networks/hedera.md#hedera-unreadable-in-flight)) |
| NEAR | the chain's `transaction_validity_period`, in blocks, read from the chain; unread, the job stays open | the access key's nonce: one of two; or the block hash the transaction names too old |
| Cosmos | 600 s: none signed (no `timeout_height`) | the account sequence: one of two |
| Aptos | `params.tx_ttl_s` (600 s by default) | the sequence number: one of two; or the expiration passed |
| Solana | 600 s: none signed (a durable nonce) | the lane advances its nonce at every start: a transaction signed before can land no more |
| Algorand | 1,000 rounds | no slot: a later round is no used slot, and two groups do not exclude each other |
| Soroban | 3,600 s | the account sequence: one of two; or `max_time` passed |
| GRAM | the longest `valid_until` the lane signs: `LANE_TTL`, 30 days, for every kind, a Mandate's revoke too | the wallet's `seqno`: one of two; or `valid_until` passed |
| Sui | the end of the next epoch, counted in checkpoint epochs | no time and no job's end: another gas coin, the job's coin reserved until its version moved or it is deleted, or until the first endpoint alone answers that the transaction has ended: a checkpoint of a later epoch than the one it names, the transaction not found, its gas coin at the version it was signed on ([NET-SUI-0010](../networks/sui.md#NET-SUI-0010)) |

Tests: `adapter::tests::{an_unreadable_sent_job_ends_by_its_familys_clock, an_unreadable_sent_job_does_not_hold_its_lane}`,
`near::tests::the_unread_clock_takes_the_chains_validity_period`, `algorand::tests::the_unread_clock_counts_rounds`,
`sui::tests::an_ended_unreadable_jobs_coin_stays_reserved`. Mutants `unread-family-job-never-ends`,
`unread-family-job-back-in-the-queue`, `unread-count-kept-over-pending`, `unread-family-job-holds-its-lane`,
`unread-limit-the-end-of-this-epoch`.

<a id="sent-before-refused-build"></a>**A job sent before whose build is refused** (the families' runner; controller
calls 2026-12-26 after the review of branch `node-generic-lane`; owner: no, the owner may
override; **BUILT** on branch `node-sui-epoch`, UNAUDITED). A job sent before, or perhaps sent, never ends `dead` before the chain's
state is past its deadline with its nonce unused. A refused build of it takes [the families' read](#expiry-family-read):
spent, `consumed`; unspent at a state past the deadline, `dead`; unspent and not past, back to `queued`, held and
uncounted, until the chain is past the deadline. Where no read is possible (a kind without a consumption read)
the job ends `consumed` with `unknown:` and the hash sent, where the node holds it; a read that fails holds it
under `EXPIRY_UNREAD` ([the hold](#expiry-hold)). Sent before means `sent: true` on the row, or sent and put back
by this process, a hold included. Perhaps sent means a row of a pull source that does not declare
`relay_poll_sent`. For such a source one case is ruled apart: a refused simulation of a job this process did not
send ends `consumed` with `unknown: not known whether a transaction was sent` and the reason, at once, neither
`dead` nor held: held to its deadline, fifty such jobs, free to make, would hide the pull path. A job known
never sent, of a source that declares the field or of the node's own queue, is `dead` at once as before, but
where the contract gives no reading of its nonce: then it ends `consumed` with `unknown:` and "not sent by this
node", before its deadline too ([the holds](#expiry-hold), second case), since `dead` would say that its nonce
is unused, which nobody read (`adapter::tests::an_answer_that_reads_no_nonce_holds_nothing`). This
takes the place of a first form of the rule, which believed the same refusal a minute later: one URL may hide a
node that has not seen the job's transaction yet, and a minute is shorter than the margins by which NEAR's and
Algorand's adapters refuse a build before the deadline. The EVM lane ends such a job the same way
([its rule](#own-refusal)). Tests: `adapter::tests::{a_sent_job_without_a_read_never_ends_dead_on_its_next_claim,
a_sent_job_is_not_dead_before_the_chain_is_past_its_deadline, a_content_refusal_ends_by_what_was_sent}`,
`{algorand,near}::tests::a_sent_job_inside_the_margin_is_not_dead`, each with the control of a job never sent.

<a id="own-refusal"></a>**A job that the node's own policy refuses ends only after its one-shot mark was read**
(controller calls 2026-12-26; owner: no, the owner may override; **BUILT** on branch
`node-sui-epoch`, UNAUDITED, with the tests below: (1) at `7f8a09561`; the views' gas limit and the `superseded`
wording at `adbe12418`; the EVM lane's undeclared source at `36cfe7c4c`; the content refusals of (2) and the EVM
lane's sent row at `15d068692`; the one default of (3) at `d0d7a1a41`; the payload that this build does not decode, the
bound of an answer and the last read in the commit after `638924192`).

(1) **The mark is read first.** On every lane a refusal of a job by the node's own policy (the guard, an allow-list,
the configuration, a fee rule), before the job's simulation or after it, reads the job's mark before it ends the job,
and where the mark can be read it is read before the policy check. **The mark** is the one-shot record of what the
subject signed or proved: a nonce, an order's record, a nullifier or a link record. The signed operation says which
mark that is, never the job's unsigned `op_kind` (review rows ALL-13 to ALL-18). Every entry names its mark, or stands
on a list with the reason why it has none. A relay fee has two, read in this order: the fee's nonce at the fee token,
then the inner call's own mark. A wrap order's mark is its order record on the underlying (`pulled`: any value but 0
is used); an owner call's is the account's nonce on lane 0. A call that anyone
may repeat has no mark. An operator's job of many orders has one per order, which nobody reads: no reading.

**Used:** `consumed`, because the refusal says nothing of an operation that has executed. The job's digest is computed
before the report, also where the guard refused first, so the report says `landed_elsewhere` where the chain shows it.
`superseded` is said only of a digest whose kind, chain and domain the node checked: a digest filled from the job's
own `contract`, before the guard accepted it, is not that. Else the report is `unknown: <view> says that it is used`,
`<view>` the name of the view that was read (`mtxNonce`, `the relay fee's mtxNonce`, an order's or a nullifier's view
by its own name). Of a relay fee's two either one ends the job, and the error says which: `unknown: the relay fee's
mtxNonce says that it is used: this relay cannot land`, or `unknown: the inner call is used (<view>), the relay fee's
nonce is not: the call may have landed without this fee, and this relay cannot land`. **Read and unused:** `dead`, the
refusal its error, for a job known never sent. **No mark by design** (the list: a registry write, a cancel, an
unsigned call, of which a second one changes nothing): `dead` by the refusal, as before; there is nothing to read.

**No reading** (controller calls 2026-12-26; review rows ALL-13 to ALL-18): `consumed` with `unknown: <refusal>; <view>:
<what came back>; not sent by this node`, the one answer for every job without a reading ([the holds](#expiry-hold),
second case), never a hold and never `dead`. It covers every job that carries an operation and whose mark this node
cannot read: the payload does not decode in this build (a label version, a holder tag, a field or trailing bytes of
another release, which a newer node may land; review row ALL-19) or stands in a form it does not read (an object,
base64, hex that is no JSON on Cosmos, a Soroban `op` with neither a payload nor a function; review row ALL-26);
Soroban's `from` is neither an account nor a contract, which alone have a nonce entry (ALL-29); the contract answers
none or refuses the view; the read halts within its gas limit, or its answer is over the bound below; the kind is one
this build does not know; the contract is one this node does not serve, or one the family cannot read without its
configuration; the entry is archived or expired; the payload is of another network; the signed operation is another than
the job says; the job is an operator's fill of many orders, behind a relay fee too, and after a restart once its slot
was gap-filled (ALL-27); and a job that reads well and gives no nonce (NEAR's fee router, GRAM's `relay_fee`). **`dead`
with nothing read is the end only of a job that carries no operation at all** (its `op` absent, null or with nothing in
it: no field, or only fields that are null or empty; on the EVM lane and Hedera a job with neither an `op` nor a struct;
[job-api.md](job-api.md#unreadable-in-flight)) and of a job with no mark by design; the adapter says either in so many
words (`NoOperation`), and an adapter that says nothing gives no reading. This holds on every lane, Soroban included, as
one default. On the EVM lane and Hedera a job whose table row is found keeps its operation through every later refusal
(an unknown field, `HEX_ARGS_REFUSED`, `MANDATE_LANE`), so its mark is read as that of any refused job; where its row or
its nonce cannot be told, `ENTRY_AMBIGUOUS` between two marks among them, that is no reading. **The last read is the
end:** a job refused by its simulation is read once more, and that answer decides, whatever an earlier one said. **A
read at a contract that the job names has a gas limit:** 1,000,000 for a mark, 10,000,000 for any other view. Out of gas
within it, or any other halt, is the contract's answer, so such a contract keeps no other job waiting. **On the families
such an answer has a size:** the sender names the contract and may have deployed it, so an answer over the bound is the
contract's own and no reading, never a failed endpoint (ALL-20): 64 KiB on NEAR, Cosmos and GRAM, the reader's own limit
on Sui, and its 64 levels of nesting on all four; on Cosmos also a query over 1,024 bytes, which no gateway need take.
The status is looked at before the size (ALL-28): an error page is a failed read however long it is, and on Cosmos the
state at the head is asked instead. On GRAM 429, 502, 503 and 504 are the endpoint's own (ALL-30). Any other error
status of GRAM's is not known to be the contract's answer or the endpoint's, so it stays a failed read, but a job never
sent waits for it only until its own deadline by this node's clock, not at all with a deadline past `LANE_TTL`, and then
ends as no reading. **A read that got no answer** (a failed request): the job goes back `queued`, its error `<view>:
<error>; <refusal>`, and is looked at again 60 s later, with no attempt counted and no end by time; a pull source must
not count that put-back as an attempt, or it ends a job whose mark nobody read. That put-back has no hold's name, and
`EXPIRY_UNREAD` is not a second name for it: the deadline is looked at first, so a job past its deadline whose read
fails is under `EXPIRY_UNREAD` alone ([the holds](#expiry-hold)), and one before its deadline is the put-back alone.

**A job sent before, or perhaps sent, is never `dead` by a refusal before its deadline,** on every lane, the EVM lane
too. It keeps the rules [above](#sent-before-refused-build) and [the gate](#settle-sent). With its mark read unused, a
row with `sent: true` ends `consumed` with `unknown: <refusal>; sent before`, and a row of a pull source that does not
declare `relay_poll_sent` ends `consumed` with `unknown: not known whether a transaction was sent; <refusal>`
([job-api.md](job-api.md#unreadable-in-flight)). `dead` stays in three cases, each only with the mark read unused or
for a job with no mark by design: past the deadline as the chain's clock reads it; `SEND_WINDOW_CLOSED` (ruled
2026-12-26: the error names how long the bytes stay valid, and the payer signs again on the same nonce, so at most
one lands); and `UA_KEY_NOT_CACHEABLE`, given after the nonce's read, a used one being `consumed`: the registry can
never hold that key's cache, so the transaction cannot run. **Past its deadline with no reading** a job that this
node never sent ends `consumed` with `unknown:` and the same reason, never `dead`
([the one rule for every job's end by time](#expiry-deadline); controller call 2026-12-26): the chain's time proves
that nobody can land it later, not that nobody did.

(2) **A refusal by content.** A payload that decodes and that this node refuses by its content (a payee-fee or
receiver-fee field, a hex `salt` or `meta`, an entry of the other job kind (`OP_KIND_MISMATCH`), an `op.kind` of
another release, a service or a token this node does not list, a fee bound to a payee that is no lane of it, a GRAM
deadline past `LANE_TTL`) is such a refusal on every lane, with its own name, and not `bad payload`, the
name for bytes that this build does not decode: those end as no reading (`unknown: bad payload: …`), or by
their mark where this node can still tell it, and `dead` with nothing read only where the job carries no operation at
all. The refused payload's nonce is read from the signed operation alone, before this node's
rules, in one bounded query. Used: `consumed`. Unused and known never sent: `dead`. Unused and sent, or perhaps sent:
`consumed` with `unknown:` as above. No reading: `consumed` with `unknown: <refusal>; <what came back>`. A failed
read: back in the queue, held 60 s, not counted. (3) **The one default** is the "no reading" paragraph above: no
family and no kind keeps an arm of its own that ends a job which carries an operation `dead` with nothing read.

The door's own rows read the same way ([gateway.md](gateway.md#NODE-GW-0011)): a failed read at the lease puts the row
back as before, without the 60 s, and past the row's deadline `EXPIRY_UNREAD` holds it; a refusal by the guard after
the lease reads the mark a second time, since the operation may have landed in between, and a failure of that read
holds the row 60 s. **For a client:** `consumed` says that the mark is used, not by whom. Before it signs the same
intent again, a client looks for the job's digest on the chain. `dead` by a refusal says that this node did not send
the job and will not, and that the mark was unused when it was read: it does not void what the subject signed, which
whoever else holds it can still land until its own deadline. A client that signs anew before then signs on the same
mark, so that at most one of the two lands.

**Tests.** At `7f8a09561`: `mark::tests::every_row_has_a_mark_or_a_reason`;
`submit::tests::{a_refused_job_ends_by_the_record_it_signs, a_refused_relay_fee_says_which_nonce_is_used,
a_relay_fee_in_flight_ends_by_its_inner_calls_mark, an_expired_relay_fee_whose_inner_call_landed_is_consumed,
a_refusal_past_the_guard_reads_the_marks, a_stuck_piece_of_a_tree_set_is_not_ended_by_the_records_mark}`;
`guard::tests::a_liquidity_order_is_recorded_under_its_dex_digest`;
`adapters::hedera::tests::a_hedera_job_answers_by_its_own_mark`. At `adbe12418`:
`chain::tests::a_view_that_halts_is_the_contracts_answer`;
`submit::tests::{a_contract_that_does_not_answer_keeps_no_other_job_waiting,
an_unanswered_guard_read_holds_a_job_up_to_its_deadline, a_refused_job_whose_nonce_is_used_says_by_what}`. At
`36cfe7c4c`: `submit::tests::a_refused_job_of_a_source_that_does_not_say_is_never_dead`. At `15d068692`:
`a_refused_<family>_job_ends_by_its_nonce` for `near`, `algorand`, `sui`, `aptos`, `solana`, `cosmos`, `gram`, `hedera`
and `evm`; `a_content_refusal_ends_by_what_was_sent`; `a_refused_job_that_may_have_been_sent_is_never_dead`. At
`d0d7a1a41`: `adapter::tests::{every_family_ends_a_refused_job_by_what_was_read,
a_deadline_ends_dead_only_where_the_nonce_was_read}`, the first over every family of the enum with a refused job, one
that carries no operation (the control, `dead`), one of another network and one of a later release;
`submit::tests::{an_operation_without_a_nonce_is_never_dead, an_uncacheable_key_ends_by_the_nonce}`;
`soroban::tests::{a_refused_soroban_job_ends_by_its_nonce, a_refused_signed_op_ends_by_the_hosts_nonce,
a_refused_registry_write_is_dead_at_once}`; `hedera::tests::a_hedera_entry_of_another_release_is_no_reading`;
`sui::tests::a_missing_account_is_no_reading`; `ton::tests::a_status_of_the_endpoint_is_a_failed_read`. After
`638924192`: `adapter::tests::the_last_read_of_a_refused_job_is_its_end`;
`submit::tests::{an_expired_row_of_many_orders_is_unknown, fifty_held_rows_do_not_stop_the_next}`;
`cosmos::tests::a_cosmos_contract_holds_no_job_by_its_answer`; `sui::tests::a_sui_object_holds_no_job_by_its_nesting`;
`ton::tests::{a_gram_job_waits_for_a_status_to_its_deadline, a_nested_stack_is_no_reading}`;
`soroban::tests::a_soroban_nonce_is_read_by_the_ops_shape`; and further rows of
`an_operation_without_a_nonce_is_never_dead` and of NEAR's and Hedera's tests above. After `e5ea994fa`:
`adapter::tests::an_op_in_another_form_is_no_reading`; `cosmos::tests::{a_cosmos_payload_in_another_form_is_no_reading,
a_cosmos_error_page_is_not_the_contracts_answer}`; `near::tests::a_near_error_page_is_not_the_contracts_answer`; and
further rows of `submit::tests::a_refused_tracked_job_without_a_reading_is_consumed`, of GRAM's test of the status and
of Soroban's of the op's shape. **Mutants the rule asks for,** each killed by one of the tests: the refusal ending the
job before the read; a used mark ending `dead`; an entry with neither a mark nor a reason; the fee's nonce read and the
inner call's mark not; no reading held instead of `consumed`; a failed read counted as an attempt; the door's second
read dropped; `superseded` said of an unchecked domain; a view read with no gas limit; `undeclared-refusal-dead`;
`undeclared-job-past-its-deadline-unknown`; a sent row `dead` before its deadline; a decoded job without a reading ended
`dead`; a payload of a later release ended `dead`; an answer over its bound taken for a failed endpoint; the last read
ignored; the unsigned `op_kind` taken for the signed operation; the policy check made before the mark's read. Those of
`adbe12418` and later are loaded and not run.

<a id="settle-sent"></a>**Before a claimed job is built, its earlier transactions are asked for** (the gate
`settle_sent`, before `build`; controller calls 2026-12-26 after the second review of branch `node-generic-lane`;
owner: no, the owner may override; **BUILT** on branch `node-sui-epoch`, UNAUDITED). A refused build is
too late a place to ask: an order's fill signs no nonce (Soroban's `settle` of two UA makers, Hedera's
`mtxSettle`, `mtxExchange*` and `mtxHybrid*`), so its build passes while the orders have a remainder, and a
second transaction of one fill would run beside the first. So the status of every hash of the job that this
process knows is asked first:

- *One landed:* the job is reported `signed` again with that hash, and then `mined` or `reverted` as that
  transaction ended. One that ran decides; one that failed, only when no other ran or still waits.
- *One waits in the network:* nothing is built; the job is held `queued` under `SEND_PENDING`, looked at again
  after 10 s, no attempt counted.
- *A status that is not read:* held under `EXPIRY_UNREAD` ([the holds](#expiry-hold)).
- *None seen:* the job is built again only if its nonce reads unused. Spent, `consumed`. With no record to read
  (a fill, a plain call) it ends `consumed` with `unknown: no record tells how it ended; sent <hashes>`, or
  `; sent before` where only the row says so, and is never built again: for a fill that is safe, the orders
  stay open and are matched again. The one exception is a job whose last transaction failed with its slot unused:
  it is built again at that slot alone, while the slot stands and no kept hash of the job was signed at another
  ([NODE-LANE-0026](#final-failure), point 3). A contract that answers no reading ends it the same way, with the
  answer; a read that fails holds it under `EXPIRY_UNREAD`.

A hash leaves the job's list only on proof that it did not run and never will: a first send the network
rejected, a landed transaction the network did not run (Hedera's receipt), and, for a kind with no record, a
transaction whose slot is free in a state whose own time is past the time bound its bytes sign. Only Soroban's
transaction signs one, so only Soroban gives that time, the close time of the ledger the answer names; Cosmos,
NEAR and Hedera sign none, and their hash is kept until the job's signed deadline is past in the state read.
The node's clock proves nothing, and a rejected resend is no proof (tests
`adapter::tests::a_transaction_is_never_run_only_by_a_state_past_its_bound`,
`soroban::tests::an_expiry_read_takes_the_signed_deadline_not_the_transaction_bound`,
`cosmos::tests::the_expiry_read_names_its_block_in_both_reads`). The list
holds 16 hashes a job; past that the oldest counts as sent before. `follow` ends a job by how its own
transaction failed only when no other hash of the job is known; with one, the job ends as a claimed job, by
this gate and [the rule above](#sent-before-refused-build). A row of a source that does not declare
`relay_poll_sent` cannot be told from a new job after a restart, and is built: **a source that hands out fills
MUST declare `relay_poll_sent`**, which the operators' note says
([ops.md](ops.md#relay-poll-sent)). The EVM lane has the rule in
its own runner. Tests: `adapter::tests::{a_claim_asks_for_what_was_sent_before_it_builds,
a_refused_resend_after_an_accepted_send_builds_no_second_fill}`, `hedera::tests::a_hedera_fill_is_sent_once`,
`soroban::tests::a_soroban_fill_is_sent_once`, `submit::tests::an_evm_fill_is_sent_once`.

<a id="billed-revert-retry"></a>**The gate's rebuild is bounded by a billed revert: one retry** (a row of the
second review, from [NODE-LANE-0014](#NODE-LANE-0014) and [NODE-GEN-0011](README.md#NODE-GEN-0011); controller
call 2026-12-26; owner: no, the owner may override; BUILT on branch `node-sui-epoch`, UNAUDITED). A
transaction of ours ran, reverted and was billed, and the op's nonce reads unused. Where it is the only one of
its job that may have run, the job ends `reverted` at once, as before. Where an earlier transaction of the job
is not seen, the job is built again once, after the hold of the claim's end (up to 60 s), and the second
billed revert ends it `reverted` with the contract's reason. Not while an earlier one waits in the network or
its status is not read: then the job goes back to `queued` under the usual hold, and the next claim settles it
by all its hashes. The earlier one landed: its own end. Not seen either: `reverted` by the second revert, with
no third transaction. Each billed revert counts as an attempt, for each was journaled. The count of billed
reverts is in memory, so after a restart one more retry is possible, until the store's `billed_retry`
([store.md](store.md), SPECIFIED) is built. A job with no nonce to read is never built twice and is not under
this. Test: `adapter::tests::a_second_billed_revert_ends_the_job` (the control: the only transaction's revert
ends it at once). Mutants `billed-reverts-retried-for-ever`, `billed-revert-never-retried`,
`reverted-while-an-earlier-one-waits`.

<a id="resend-unseen"></a>**A transaction accepted and then unseen is sent again** (a row of the same
review; **BUILT** on branch `node-sui-epoch`, UNAUDITED; before it `follow` sent again only when the send failed, so a
transaction an endpoint took and then dropped held its lane until the payer's deadline). After a minute unseen its slot is
looked at. Seen used, the job is one that lost its slot (point 4). Not seen used, the send counts as
failed: the consumption read comes first (spent: `consumed`, nothing sent), then the same bytes go out again,
never new bytes and never a new sequence. While the resend fails it is repeated for a minute, the pause between
two sends doubling, seven sends; then the slot is looked at again, so a failing resend does not hide a slot
that another transaction used, and with the slot unused the next minute starts. A resend the network rejects
puts the job back in the queue, where [the gate](#settle-sent) asks before anything is built. Bytes that died
(Aptos's expiration, Algorand's `LastValid`) are refused, and rebuilt after
[the gate](#settle-sent) asked for them. Without the bytes,
after a restart, the wait stays ([NET-APT-0013](../networks/aptos.md#NET-APT-0013)). This is
[NET-COS-0010](../networks/cosmos.md#NET-COS-0010) as the rule of every family, with one figure, a minute, on
Cosmos too. Tests: `adapter::tests::an_accepted_transaction_that_vanishes_is_sent_again` (the same bytes, one
nonce, `mined`), `adapter::tests::a_failing_resend_does_not_hide_a_used_slot` (every resend fails and the
sequence moves: the lane is free after a minute; the control: the sequence stands and the same bytes go out
again).

<a id="send-not-taken"></a>**A send the network did not take for a cause that may pass goes out again** (rows of
the second review; BUILT on branch `node-sui-epoch`, UNAUDITED). NEAR answers
`INVALID_TRANSACTION` without telling whether the bytes are in its pool. The transaction is refused for good,
the job `queued` again and a new one built, only for a cause that stays true of those bytes: `InvalidNonce`,
`Expired`, `InvalidSignature`, `InvalidSignerId`, `InvalidReceiverId`, `InvalidTransactionVersion`,
`InvalidNonceIndex`, `ActionsValidation`, `TransactionSizeExceeded`, `CostOverflow`, read at
`data.TxExecutionError.InvalidTxError`. Any other cause, an unknown one and none named (`NotEnoughBalance`,
`LackBalanceForState`, `ShardCongested`, `ShardStuck`, `StorageError`, `InvalidChain`) leaves the outcome open:
the same bytes go out again until the deadline, and the job is `broadcast` with the error
`SEND_NOT_TAKEN: <cause>`, said once. So a lane short of balance keeps its job, and itself, until the deadline
or until it is funded. On Hedera the relay's `-32003` in place of a receipt is no receipt yet, not a failed
read: the job goes on by its slot, its deadline and the gap-filler, and any other error is asked again. A
Cosmos transaction whose blocks the endpoint has pruned reads as not seen, not as a failed read, so no status
holds its job. Tests: `near::tests::submit_errors_are_classified`,
`adapter::tests::a_send_not_taken_names_its_cause_and_goes_out_again`,
`hedera::tests::{an_unseen_hedera_transaction_gives_its_slot_to_a_filler,
a_refused_resend_keeps_the_hedera_filler_sent_before}`, `scaas-rpc`'s `a_rejected_record_is_no_receipt_yet`,
`cosmos::tests::a_cosmos_status_whose_blocks_are_pruned_is_not_seen`.

Tests, each with its control: `adapter::tests::{a_family_job_ends_only_on_a_state_past_its_deadline,
an_unseen_transaction_does_not_keep_an_expired_job, a_job_without_a_read_is_never_dead_with_its_transaction_unseen,
a_job_whose_bytes_sign_no_deadline_ends_by_what_was_sent, a_transaction_whose_own_bound_passed_first_is_built_again,
an_expiry_refusal_takes_the_read_and_is_never_held}` (the last also: an order expired, the op's deadline ahead: `dead`
by name, no hold); a later job whose slot the ended job's transaction took goes back to `queued`:
`adapter::tests::restart_settles_the_lanes_inflight_jobs`. An answer without a height, or of another block, is unread, per adapter: `{near,cosmos}::tests::the_expiry_read_names_its_block_in_both_reads`;
`aptos::tests::{the_expiry_read_takes_its_time_from_the_answer, both_answers_are_past_the_deadline}`;
`solana::tests::a_foreign_expiry_is_dead_by_name_only_at_finalized` (the confirmed `Clock` before the op's deadline
and the finalised simulation passing or not yet refusing: waits, uncounted; the same refusal at `finalized`: `dead` by
name; the confirmed `Clock` past it: `queued`, uncounted);
`solana::tests::an_answer_below_the_simulations_slot_is_unread`;
`adapter::tests::a_put_back_job_does_not_stall_its_lane`;
`{cosmos,aptos,soroban}::tests::an_expiry_refusal_without_a_clock_ends_nothing` (put back uncounted under the refusal's name,
ended by its own deadline's read);
`solana::tests::the_clock_and_the_lane_come_from_one_answer` (a `Clock` of a second call: unread);
`sui::tests::{a_lane_read_never_ends_a_job_dead, an_ended_jobs_coin_is_not_signed_again,
an_abort_that_is_not_recognised_is_never_dead}`;
`algorand::tests::{the_lane_is_read_by_simulation_with_its_round,
a_failed_assert_is_the_deadlines_by_the_time_of_the_simulated_round}`. To write with GRAM's read:
`ton::tests::{the_expiry_time_is_the_shard_block_time, answers_of_two_blocks_are_unread}`. A mock proves the field chosen, not what the endpoint
serves: one opt-in localnet test per family names the run (written for Soroban, Algorand, Aptos and Sui, not yet run) (`e2e` `gram_expiry_read_is_the_shard_block_time`: a
get-method at a seqno returns `now()` equal to `sync_utime`; `soroban_nonce_entry_is_kept_to_its_expiration_ledger`;
`algorand_simulation_names_its_round`). Mutants `family-expired-by-the-node-clock`, `foreign-expiry-requeued`,
`foreign-expiry-dead-at-confirmed`, `clock-below-the-simulations-slot-counted`, `put-back-waits-the-lane`,
`expiry-refusal-judged-by-the-node-clock`, `expiry-refusal-put-back-counted`,
`answer-without-a-height-counted`, `record-read-at-the-latest-state` (per adapter), `clock-from-a-second-call`,
`gram-answers-of-two-blocks-counted`, `gram-time-from-the-masterchain-block`, `expiry-read-at-an-unfinalised-head`,
`no-read-job-dead-with-a-transaction-unseen`, `expiry-refusal-ends-dead`, `expiry-refusal-held`,
`send-window-closed-after-a-send`, `sui-unrecognised-abort-dead`; the two of GRAM with its read, the others in
`runs/2026-12-26-node-generic-lane-mutants.py`.

<a id="expiry-hold"></a>**The holds: `EXPIRY_UNREAD`, on the families `EXPIRY_NOT_PAST`, and on the families and the EVM lane
`SEND_PENDING`**
(`EXPIRY_UNREAD` is **BUILT** on branch `node-pool-round` for the EVM and Hedera lanes, UNAUDITED; the other two on
branch `node-sui-epoch`, UNAUDITED: `EXPIRY_NOT_PAST`, below, a job sent, or perhaps sent, whose read answered unspent at a state not past
its deadline; `SEND_PENDING`, [the gate](#settle-sent), a job one of whose transactions waits in the network, and on the
EVM lane a refused job whose mark a transaction in the pool uses ([its read](#mark-at-latest))).
A job past its own `validUntil` whose read could not be made (the
endpoint refuses a state read by block hash, or the read fails) stays `queued` under `EXPIRY_UNREAD` **with the time of
its next check**, a fixed 60 s ahead, and the lane's poll skips it until then. That is the chain not read, never the
signer's choice. A held job takes none of the poll's places (the EVM lane's poll takes 10 a round, oldest first): the
round that first looks at a job holds it, and the next rounds read past it. At the check the job is read as any job
(spent: `consumed`). No attempt cap counts a hold ([NODE-LANE-0014](#NODE-LANE-0014)). On the families (BUILT on branch
`node-generic-lane`, [their read](#expiry-family-read)) a read is unread, and the job held the same way, when its answer names another block
than the one asked or no height, or the time of that height cannot be read. An endpoint without the read (a TON Center
without `/api/v2/`) holds every sent job of its chain that passes its deadline: the operator's
to fix ([ops.md](ops.md#expiry-family-endpoints)).

**On the families a job is held for an endpoint that does not answer, for a deadline the chain is not past, or
for a transaction of its own that still waits, never for its own content or its contract's answer** (controller calls
2026-12-26 after the review of branch `node-generic-lane`; owner: no, the owner may override; **BUILT** on branch
`node-sui-epoch`, UNAUDITED). Past a job's deadline a spent nonce comes first: `consumed`. Then two cases, which hold
for a refused build before the deadline too:

- *The endpoint does not answer* (transport, a timeout, a server error, a pruned height): the job is held under
  `EXPIRY_UNREAD`, sent or not.
- *The endpoint answers, and the answer is no reading of this job's nonce* (the contract refuses the query, the
  address is no token, the family's read is PLANNED, or it cannot be made for this content): no timer ends such
  a job, since a timer would end good jobs in an outage, and its end does not wait. A job known never sent ends
  at once, at its first claim, `consumed` with `unknown:` and "not sent by this node". An adapter that says nothing of a
  job gives this answer: `dead` with nothing read needs the adapter's own word that the job is no operation that has a
  nonce (`NoOperation`: it carries no operation, or its entry changes nothing a second time). One in flight stays
  `broadcast` while its transaction is followed ([point 4](#expiry-family-read)) and then ends `consumed`
  with `unknown:` and the hash: a followed job whose contract gives no reading of its nonce counts as one with
  no record of how it ended. A claimed one, sent or perhaps sent, ends at once `consumed` with `unknown:`:
  a job perhaps sent has no hash to follow, and held it would bring back the free jobs that hide the pull
  path. GRAM is the exception: a sent job, and no other, stays held until GRAM's read is built.

**A contract that answers no reading of the nonce holds nothing and ends its job one way on every lane, the
EVM's and Hedera's too** (one guard for both, `guard::revert_verdict`; controller call 2026-12-26 after the
second review; owner: no, the owner may override; BUILT on branch `node-sui-epoch`, UNAUDITED).
A contract that refuses `mtxNonce`, an answer that does not decode, an address without code: before the
deadline and past it, the job ends `consumed`, never `dead`, also when this node never sent it, for `dead`
says that the nonce is unused. Its error is `unknown: <refusal>; mtxNonce: <what came back>; not sent by this
node` on the EVM lane and `unknown: simulation: <refusal>; mtxNonce: <what came back>; not sent by this node`
on Hedera and the families; a job sent, or one of a source that does not declare, ends by
[its names](#family-end-names). It is neither held nor put back, where such a row was put back until its
deadline and held without end after it. No refusal read after the nonce was asked is an exception
(`PQZ_KEY_STALE`, `PQZ_KEY_REUSED`, `AUDITOR_KEY_MOVED`, `ROLLOVER_SIGNED_ONLY` and the like): it shows that
the bytes cannot land any more, not that nobody landed them before. `UA_KEY_NOT_CACHEABLE` is such a refusal too: it is
given after the nonce was read. One `dead` stays with nothing read: a job never sent that changes nothing a second time
(a registry write, a cancel, an unsigned call). An operator's job of many orders is not one: it ends as unknown. Only
the first endpoint's answer counts: on the EVM lane such an end is put back under
`FAILOVER_ANSWER` when a failover endpoint answered one of its reads. Tests:
`submit::tests::{a_contract_without_a_nonce_holds_no_job, a_refusal_on_a_failover_answer_is_requeued}`,
`hedera::tests::a_hedera_token_without_code_holds_no_lane`, each with the control of an RPC that does not
answer.

`dead` `SEND_WINDOW_CLOSED` is answered where the read answered "unspent, not past", and for bytes that sign no
deadline whose nonce read unused or that have nothing to read ([the deadline rule](#expiry-deadline)), nowhere else; for
a job with no reading the same words stand behind `unknown:`, `consumed`. A
missing contract is an
answer and is read as one: on Cosmos from the store at the named height (`/store/wasm/key`, the key `0x02` and
the address: code 0 and an empty value), never from an error's text, and a pruned height stays the first case.
It is an unused lane: unspent past the deadline, `dead`. On Sui a missing or deleted account is no
reading: the adapter does not know the network that the bytes sign, so the account may be another network's. The job
ends `consumed` with `unknown:`, as every Sui job past its deadline whose nonce is not seen spent (point 2). Hedera's expiry read is the
EVM's pinned one. On the pull path the source hands out its 50 oldest rows, which the node cannot change: so
only a job that was, or may have been, sent is ever held there for a reason of its own (its deadline not past;
a transaction of it pending; GRAM's missing read), with one exception, bounded by the job's own deadline: GRAM's read
that the endpoint answers with an error
status other than 429, 502, 503 and 504 ([no reading](#own-refusal)). An endpoint that does not answer holds any
job, and that is no job's making. A held job is off the lane: later jobs of the lane and of the own queue go on.
Tests: `soroban::tests::an_expired_job_that_does_not_parse_is_not_held`,
`cosmos::tests::a_missing_contract_is_an_unused_lane` (control: a pruned height is unread),
`sui::tests::a_missing_account_is_an_unused_lane`, `adapter::tests::a_held_job_lets_the_jobs_behind_it_go_on`.

<a id="family-end-names"></a>**The names of these ends, on the families** (the same calls; BUILT on branch `node-sui-epoch`, UNAUDITED). Holds:
`EXPIRY_UNREAD` (the read was not made), `EXPIRY_NOT_PAST` (a sent job, unspent, at a state not past its
deadline) and `SEND_PENDING` (a transaction of the job sent before waits in the network; the EVM lane has the name too,
for a refused job whose mark is used only in the pending state, [its read](#mark-at-latest)).
`dead`: `expired before submit`, `SEND_WINDOW_CLOSED`, the contract's own expiry error (a sent job
whose refusal the read confirmed past its deadline, point 5), `simulation: <reason>`, `bad payload: <reason>`,
the node's own refusal by its name ([its read](#own-refusal)).
`consumed`: `unknown: <what>; not sent by this node` (known never sent);
`unknown: not known whether a transaction was sent; <what>` (a source that does not declare);
`unknown: <what>; sent <hashes>`, or `; sent before` where a restart lost the hashes (sent). `<what>` is the
question asked and its answer, or `no record tells how it ended`: the gate's end of a job with no record is
`unknown: no record tells how it ended; sent <hashes>`. A job in flight says `SEND_NOT_TAKEN: <cause>` once,
as `broadcast` ([above](#send-not-taken)). On Cosmos a job in flight whose transaction a block lists while that block's
results are not answered says `RESULTS_UNREAD: block <h>` once, as `broadcast`, and ends a minute later by its nonce
([NET-COS-0013](../networks/cosmos.md#NET-COS-0013)).

<a id="final-failure"></a><a id="NODE-LANE-0026"></a>**NODE-LANE-0026** — **A failed transaction ends its job only
once the chain shows that it can never land again** (controller call 2026-12-26; owner: no, the owner may override;
the runner's part **BUILT**, each family's own part **SPECIFIED**; [as built](#final-failure-built)). One rule on every family
and on ICP; [NET-COS-0014](../networks/cosmos.md#NET-COS-0014) is its Cosmos case, written first. The harm it closes:
a job reported `reverted` whose bytes land later is paid twice, once its payer signed again on another lane or under a
new salt. The rule speaks of this node's bytes; another holder of the signed operation is the client's sentence,
[below](#final-failure-client). Three words. The **slot** is what the chain lets one transaction of a sender use once:
an account's sequence or nonce, an access key's nonce, a durable nonce, a wallet's seqno, an object's version. The
**expiry of the bytes** is the chain fact after which the signed transaction is refused for ever: a last valid round,
a block hash too old, an ingress expiry, a time bound. The **failure's height** is the block, round, ledger,
checkpoint or certified time that shows the failure.

1. **Final only on two reads.** A failure (a failed execution, a refusal a block records, an error of a node's pool)
   ends its job `reverted` only once (a) a read at or above the failure's height shows the transaction's slot used by
   this transaction or, on a family with no slot, its bytes expired, and (b) the subject's mark (the one-shot record
   of what the subject signed, read on the families by `op_consumed`) was read at or above that height too. Spent:
   `consumed`, since the failure says nothing of an operation another sender landed. Unspent: `reverted`. A kind that
   declares no mark ends `reverted` on (a) alone, where its own final outcome is a failure and the slot was used by
   it: the outcome is read, not guessed. `consumed` with `unknown` is the end only where the outcome itself is not
   read. A read that answers for a lower height, or names none, is unread, and an unread read ends nothing: the job is
   asked again, with no timer and no attempt counted.
2. **A transaction that did not use its slot is never `reverted`: its job is built again.** There are two ways to it.
   *It lost the slot:* another transaction of the lane used it. *Its failure is of a kind that never uses the slot and
   that no field of the job can cause* (the family's row names the kinds, per code: Cosmos's failure in the ante
   handler or before it, the fee's balance apart; NEAR's `ShardCongested` and `ShardStuck`; Hedera's `WRONG_NONCE`,
   `CONSENSUS_GAS_EXHAUSTED` and `INVALID_ACCOUNT_ID`, each while the lane's nonce reads not past the
   transaction's): the cause is the lane's or the chain's,
   never the subject's, so once the slot has passed with no later inclusion of the same hash up to the read's height,
   or the bytes expired, the transaction never ran and never will (review rows ALL-9, ALL-11). Either way its bytes
   can never land. Its job is not `reverted`, not billed and counted against nobody: the mark is read as in 1, spent
   is `consumed`, unspent goes back to `queued` with no attempt counted and is built again. Where a failure may or may
   not have used the slot, the slot having passed does not say which transaction used it, since a lane's next
   transaction signs the standing slot too: the family's row says how that is read, and where the reads do not tell
   which of two of the lane's transactions used it, neither is `reverted` and the fee is the lane's cost, booked to no
   subject ([NODE-LANE-0015](#NODE-LANE-0015); a controller call of the same day). **A kind that a job's own fields
   may cause is not of that kind** (controller call 2026-12-26; review row ALL-11). Every other failure that leaves
   the slot unused counts as the job's, until the family's local-network run shows, per code, that no field of a job
   can force it past the simulation. **A balance failure is decided, not guessed** (controller calls 2026-12-26;
   review row ALL-14): where the failure says that the payer's balance did not cover the transaction (NEAR's
   `NotEnoughBalance` and `LackBalanceForState`, and the same kind on any other family), the node decides by the
   balance and the cost that the failure itself carries, where it carries them (NEAR's `NotEnoughBalance` does; from
   knowledge, read at the pinned release), and else by its own lane's balance read at the failure's height against the
   cost of that transaction, never by a later balance: a top-up between the failure and the read would show enough for
   a failure that was the lane's. Too low: the cause is the lane's, and it holds that job alone. No attempt is
   counted, the job holds none of the lane's places, it is built again only once the lane's balance covers it, and
   past its deadline it ends by its mark's read, as any job never sent. The lane goes on with every job its balance
   covers: a job's fields move its cost up to the operator's caps, so a lane that stopped for one job too dear would
   be stopped by one free job. Only the configured floor stops the lane itself (`min_relayer_balance`, the
   `balance_floor` breaker, [NODE-LANE-0005](#NODE-LANE-0005)). Enough: the failure counts as the job's. A read not
   made decides nothing. **A job may force this kind and harms only itself** (controller call 2026-12-27): where the
   balance is named by a text that a contract the job calls can write (Solana's log line `insufficient lamports`),
   such a job waits alone until its deadline, stops no other job and costs no fee, so the kind may be taken from
   that text. Where the failure carries no figures and the adapter reads no lane balance (at `dev`: Hedera,
   where [NET-HED-0012](../networks/hedera.md#NET-HED-0012) is SPECIFIED, Sui and GRAM), the decision is open
   and comes with that read; on Cosmos the code decides, `sdk` 5 with the sequence unused being the fee, and the
   job waits for the lane's balance, which is read (BUILT). A job whose failure counts as the job's never ran, so it is not
   `reverted` either, but it
   is built again once only: after another transaction of the lane used the slot, or by the pause of point 3. **A job
   that fails the same unused-slot way again is refused by the node itself:** where another transaction of the lane
   has used a slot since, because the lane and the chain worked meanwhile; and at its second such failure in any case
   where the kind counts as the job's. **Two kinds are never refused so** (review row ALL-13): the slot's own (a wrong
   nonce or sequence, the slot lost to another transaction of the lane), since a stale read of the slot is likeliest
   just after another landing and says nothing of the job, and a balance failure decided as the lane's. Their jobs are
   counted against nobody: the slot's own stay rebuilt one a pause until the deadline's read, and the balance kind
   waits for the lane's balance, as said above. Its mark is read first and it ends as the node's own refusals do:
   used, `consumed`; unused and none of its bytes can land any more, `dead`, the failure its error; else `consumed`
   with `unknown:`. So one free job costs a lane at most two fees, never one a pause.
3. **Until then the job is `broadcast`,** neither `reverted` nor `dead`, and the look for the same hash goes on: a
   later inclusion that succeeds is `mined`, and a mark's read ends a job only after that look has reached the read's
   height. **The lane does not wait, and no lane stops for a deadline that a payer chose** (controller calls
   2026-12-26; review row ALL-8). On a family with a slot the lane's next job is built at the standing slot, and
   whichever of the two takes it, the other can never land; a family without one has nothing to wait for, and there a
   lane holds at most as many unsettled jobs as its `max_inflight` ([NODE-LANE-0024](#NODE-LANE-0024)), with no figure
   of its own (a controller call of the same day); a place is held there for no longer than the group's own window,
   `FirstValid` to `LastValid`, which the node chooses: up to 1,000 rounds and never past the job's deadline. On a
   family with a slot a lane holds at most two unsettled jobs: a second failure that leaves the slot unused has the
   lane's cause (its balance, its key, its configuration) or the chain's (a congested or stuck shard), and no job's,
   so the lane claims no third job. After a pause it builds the older unsettled job again at the standing slot, in
   place of a third job, and again a pause later while the slot stands; a lane whose one unsettled job has no next job
   behind it does the same with that job. A job whose kind counts as the job's (point 2) is built again by the pause
   once, and its second failure ends it, so no two jobs of a payer's making hold a lane's two places for longer than
   two pauses. **A job of a kind with no mark whose slot has passed holds neither place** (controller call
   2026-12-27): its bytes can land no more, and a second landing would have no mark to refuse it, so it is built no
   more at that slot and waits only for the reading of its own hashes, which the lane's next jobs do not wait for.
   The lane could do nothing with its place, and two such jobs would stop it. It still ends by its record: a hash
   that is included ends it by that outcome (`mined`, or a failure under point 1); it never ran, and is built again,
   once the bytes of every hash expired with none included or, where bytes do not expire, once every block since its
   send was looked at and none lists a hash of it as run (Cosmos); where one of its hashes is kept no more, so that no
   read tells whether that one ran, `consumed` with `unknown:`. Its last end is its signed deadline: where no read can
   tell before it (bytes that do not expire and a status that shows nothing, as on Solana; a block that was not
   looked at, after a restart or on an endpoint that keeps it no more), the job ends there, `consumed` with
   `unknown:`. A rebuild at the standing slot signs the same slot and the same mark, so at most one transaction of
   the job lands. Where the family's
   bytes are deterministic the rebuild is the same bytes, and that is allowed here: what the rule refuses is a resend
   with no pause. Where a node keeps refused bytes in a cache and so refuses equal bytes again (CometBFT's cache
   where `keep-invalid-txs-in-cache` is set; read at v0.38.21: a transaction that a block lists as failed leaves the
   cache unless it is), the rebuild changes a field that the contract does not read. The job keeps every hash it was
   sent under, and the look goes on for each. A rebuild counts
   no attempt of the job; what it costs is the lane's, metered by the breaker ([NODE-LANE-0013](#NODE-LANE-0013)) and
   booked to no subject. The pause is a setting of the lane with a default of 60 s ([its name](#final-failure-built));
   that figure and the rebuild of a lane's one unsettled job are controller calls of the same day. **The bound of the
   rebuilds:** one a pause, and none after the job is settled or past [the read at its deadline](#expiry-family-read),
   whichever is first.
4. **A refusal at the send keeps the hash.** Where a node refuses the bytes at the send and another node may still
   hold them, the refusal is no outcome: the hash stays with the job until the slot is used or the bytes expired. That
   is so on Hedera (the Ethereum bytes, until the nonce is used), on Solana (the durable nonce), on Algorand (the
   group, until `LastValid`: a 4xx at `submit` from one node says nothing of another's pool), on Aptos (until the
   expiration time), and on Cosmos where the bytes went to more than one endpoint and one refused them at `CheckTx`;
   on any other family the same condition decides (review row ALL-10). An expiry that the node holds no more (one
   kept in memory, after a restart) is not taken as passed: the job's own deadline stands in for it, later and never
   sooner (controller call 2026-12-27). The job may be built again meanwhile, since
   both sign the same mark and at most one lands for the subject, but it is a job
   [sent before](#sent-before-refused-build): no later refusal ends it `dead` while a kept hash is unsettled
   ([the gate](#settle-sent)). As built a refusal forgets the hash on every family
   but Algorand, Solana and Aptos.
5. **Billing follows the slot.** A failure that used its slot is billed as today ([NODE-LANE-0014](#NODE-LANE-0014)).
   One that left it unused is billed only what the chain is shown to have charged: nothing where the family's row says
   so, and that is shown on the family's local network before the code relies on it. Billed nothing, it is no billed
   failure and scores nothing against its subject ([NODE-LANE-0015](#NODE-LANE-0015)).

<a id="final-failure-built"></a>**As built** (branch `node-final-failure`; UNAUDITED). The families' runner
(`scaas-node/src/adapter.rs`) keeps the unsettled jobs of a lane, the digest and the subject of each held, and looks at
them before each claim. Built so far: NEAR ([NET-NEAR-0025](../networks/near.md#NET-NEAR-0025)), Algorand
([NET-ALG-0016](../networks/algorand.md#NET-ALG-0016)), Cosmos ([NET-COS-0014](../networks/cosmos.md#NET-COS-0014)), Sui ([its relayer](../networks/sui.md#relayer)),
Solana ([NET-SOL-0002](../networks/solana.md#NET-SOL-0002)) and Aptos ([NET-APT-0002](../networks/aptos.md#NET-APT-0002)); on Soroban and
GRAM the mark is read from the failure's ledger or masterchain block on. Until a family's own
part is built its failures end as before: by its arm of `tx_status`, the mark read at the latest state of the first
endpoint with no height asked. Point 4 is built where a family says so: a refused send that keeps its hash is
an unsettled job as in point 3. The pause is `[[chains]] rebuild_pause_secs`, default 60,
at least 1. While it waits a job says `SLOT_UNUSED: <the failure>` and stays `broadcast`. What the points leave open:

- Of two unsettled jobs the one built longest ago is built next.
- The count of a job's failures is in memory: a restart allows one more rebuild, and the mark and the slot keep that from
  paying twice.
- An unsettled job is found again at a start by the hash its row holds, and the start does not wait for it. So is a job
  whose transaction the endpoint does not know while its slot stands (a refused send, of which only the ended process
  knew): it is built again after the pause, and its last end is its deadline. On NEAR the life of its bytes counts from
  the final block of that start. On Soroban, GRAM and Hedera the start waits for such a job as before.
- The node keeps 16 hashes of a job. A kind with no mark, one of whose hashes is no longer kept, ends `consumed` with
  `unknown:`; one with a mark goes on, for the mark refuses a second landing.
- A kind with no mark whose slot has passed waits on NEAR for the expiry of its bytes, about a day; on Cosmos until the
  look has reached the block that its sequence was read at, with none missed. Its last end is its deadline, which every
  such job has: only Soroban's registry writes sign none, and no failure there leaves the sequence unused.
- How many jobs wait so, or for the lane's own balance, has no bound in the lane. A pull hands out at most 50 rows
  ([NODE-JOB-0010](job-api.md#NODE-JOB-0010)), but a job that waits has left the queue, so the next pull hands out others:
  the source bounds their number, and the node's own queue has to bound it itself. What a round costs is bounded: one read
  of the lane's balance for all, and a look at eight of them in turn, each at most once in 10 seconds.
- A rebuild adds one to the store's `attempt_count`, which counts signatures
  ([job-api.md](job-api.md#unreadable-in-flight)'s table), and is not counted against an attempt cap: a store that comes to enforce
  `max_attempts` has to tell the two apart.
- A kind with no mark is built again only while every kept hash was signed at the standing slot, so never on Algorand, and
  it is signed at that slot alone: where the slot is used while the job is built, or before it is claimed again, it is an
  unsettled job as before. Its contract's answer of no reading counts as no mark (NEAR's router).
- A hash is kept with the lane that signed it and judged by that lane's slot, whichever lane has the job now. A job with no
  mark that another lane signed last is left to that lane.
- After a start, a row that does not say whether an earlier transaction of its job went out (`sent` absent) counts, for a
  kind with no mark, as one with a hash that is no longer kept: it is not built again, and ends after the pause.

<a id="final-failure-client"></a>**For a client** (review row ALL-7). `reverted` says that this node's transaction
failed and can never land, and that the mark was unused when it was read at or above the failure's height. It voids
nothing the subject signed: the signed operation stays good until its own deadline for whoever else holds it, another
node of the client's list or, on ICP with an empty `relayer`, any caller. A client that pays again signs anew on the
same mark, so that at most one of the two lands, or signs after the signed deadline.

| Family | Slot | Expiry of the bytes | A failure that leaves the slot unused | What changes, and its status |
|---|---|---|---|---|
| EVM | the lane's nonce | none | none: a receipt exists only for a transaction that used its nonce. Beside the rule, and not changed by it: the receipt is taken at the head, so a reorganisation can bring the same bytes back; only pool jobs wait for finality. A mark read at one node may be answered by one that is behind the receipt's block | [the list is asked](#final-failure-evm) before a job ends `reverted` or `dead`, and after a gap-filler a job of many orders waits for the filler's final receipt. BUILT (`scaas-node/src/submit.rs`; UNAUDITED). The draft profiles (Avalanche, Polkadot Hub) are not examined: UNSURE |
| Hedera | the lane's Ethereum nonce | none for the Ethereum bytes: whoever holds them can have them wrapped again until the nonce is used | a failure at consensus with the nonce unused, which is one that fails before the one place where the nonce is raised (after the checks of the accounts, the callee and the nonce, and after the gas is charged): `WRONG_NONCE`, the lane's (the nonce is the node's field), `INVALID_ACCOUNT_ID` (an account of the lane or of the relay is missing), `CONSENSUS_GAS_EXHAUSTED` (the chain's throttle); `INSUFFICIENT_TX_FEE` and `INSUFFICIENT_PAYER_BALANCE` are given there and by the execution itself, so either. For a code read as either, or not established, the code does not decide: the lane's nonce does, read at a block at or above the failure's. Not past the transaction's: unused. Past it: not told apart from another of the lane's transactions at that nonce, so never `reverted`. Which unused codes a job's fields can force past the simulation is UNSURE: until the `solo` run shows it, such a code counts as the job's (point 2); a code that names the payer's balance is decided by the lane's balance at the failure's height against the transaction's cost, and one decided as the lane's holds that job alone | [NET-HED-0005](../networks/hedera.md#NET-HED-0005), whose table says of each code what it does to the nonce (read at v0.79.4, not run; the `solo` run is the open check): a code read as using the nonce ends under point 1. `WRONG_NONCE`, and each code read as leaving the nonce unused, never ends a job `reverted` (point 2): the mark decides, unspent is built again; for `WRONG_NONCE`, `CONSENSUS_GAS_EXHAUSTED` and `INVALID_ACCOUNT_ID`, and each code shown to be beyond a job's fields, one build a pause and none past the deadline's read, and no second failure of these three ends a job while the nonce reads not past the transaction's; for a code that counts as the job's, and for any failure not `Reverted` whose nonce reads past (a callee's revert bytes can spell a code's name, with the nonce used and the gas paid), one rebuild, then the node's own refusal, the count by job in memory. Any other code ends by the nonce's read and the mark, never `Reverted` on the code alone (controller calls 2026-12-26 and 2026-12-27). A relay's refusal of the send keeps the hash (point 4). SPECIFIED, before that table is built, and not implemented: taken up only if Hedera becomes eligible ([NET-EVM-0020](../networks/evm.md#NET-EVM-0020); owner 2026-12-27). As built only a code the list does not know, or a reason not decoded, ends `reverted` |
| NEAR | the lane's access key nonce | the signing block hash too old | an outcome `Failure` that is an `InvalidTxError` in a chunk (not enough balance, no balance for state, a congested or stuck shard): the key's nonce is not written, and the same bytes can pass later. A failed deposit does write it. `ShardCongested` and `ShardStuck` are the chain's by what they say; `NotEnoughBalance` and `LackBalanceForState` are decided by the balance and the cost the failure carries, and one decided as the lane's holds that job alone (point 2); every other kind counts as the job's until the sandbox run shows, per kind, that no field of a job forces it past the simulation (point 2) | [NET-NEAR-0025](../networks/near.md#NET-NEAR-0025): an `InvalidTxError` never used the nonce and never ends a job `reverted` (point 2). Once the key's nonce, read at or above that block, is at or past the transaction's and the status asked again at or above that height shows no other outcome of the hash (the second read is a controller call 2026-12-26; the status call names no height, so it is asked of the same node after the nonce's read and never of another, ARCH-POS-0015; a kind with no mark is not built again on these two reads, only once the hash expired), or the signing block hash expired (the latest final block more than the chain's transaction validity period above the signing block: that read is from knowledge, UNSURE), the mark decides: spent `consumed`, unspent built again; the escrow path's failed transaction the same. A `Failure` of any other kind has written the nonce and ends under point 1. BUILT (`scaas-node/src/adapters/near.rs`; UNAUDITED); the sandbox runs have not run |
| Cosmos | the lane account's sequence | none: no timeout height is signed | a transaction listed as failed whose sequence was not raised: it failed in the ante handler, or before it (no block gas left). All the handler's writes are dropped as one, the fee and the sequence with them, and the same bytes can be listed again. Codespace and code do not tell it from a failure of the messages, which has raised the sequence (`sdk` 11 and `sdk` 5 come from both sides): the sequence at the two heights does. Whose it is: `sdk` 32 the slot's own; `sdk` 5 the fee's balance, the lane's, which holds that job alone (point 2); any other the chain's or the lane's, since a block holds a transaction only after a node's `CheckTx` ran the same handler on the same bytes. Read at the pinned release, not run | [NET-COS-0014](../networks/cosmos.md#NET-COS-0014), which says how "used by this transaction" is read: the sequence at the heights below and at the listing's block. BUILT (`scaas-node/src/adapters/cosmos.rs`; UNAUDITED); the localnet runs have not run |
| Algorand | none: no sequence and no lease | the group's `LastValid`, up to 1,000 rounds | a pool error: this node's pool dropped the group, which is no ledger outcome; the group stays valid and may sit in another node's pool | [NET-ALG-0016](../networks/algorand.md#NET-ALG-0016): a pool error is not an outcome. The job stays `broadcast` until a round past `LastValid` is read; the lane box read at that round then decides. A confirmed group is the outcome as before. A 4xx at `submit` keeps the hash until `LastValid` (point 4). A lane holds at most `max_inflight` unsettled jobs (point 3). BUILT (`scaas-node/src/adapters/algorand.rs`; UNAUDITED); the localnet runs have not run |
| Aptos | the lane's sequence number | the transaction's expiration time | none known: a committed failure has used the sequence and a discarded transaction never enters the ledger. UNSURE, from knowledge alone | nothing until the localnet test `a_committed_aptos_failure_uses_its_sequence` (one lane transaction aborted, one out of gas; the sequence read before and after each) says otherwise. The hash of a refused send is kept until the expiration time (point 4), and the sequence and the mark are read at the failure's ledger version or later: BUILT (`scaas-node/src/adapters/aptos.rs`; UNAUDITED) |
| Sui | the gas coin's version | the epoch the transaction is signed for | none in one epoch: a failed execution moves the gas coin's version and is charged. A `failure` whose effects are in no checkpoint is pending, as [sui.md](../networks/sui.md#relayer) says. Open and UNSURE: effects in no checkpoint at the epoch's end may be undone and the bytes run again | the pending arm BUILT (`scaas-node/src/adapters/sui.rs`; UNAUDITED); the open point by the localnet test `a_sui_failure_before_a_checkpoint_survives_the_epoch`, not run yet. `sui start` cannot stop its checkpoints alone, so the test sends one failing lane transaction after another through three short epochs, notes which were read before a checkpoint held them, and compares each one's effects, and the coin's version, after the last epoch |
| Solana | the lane's durable nonce | none | none: the nonce advances when execution fails; a rebuild after a transaction-level error signs the same durable nonce, so at most one lands | the hash of a refused send is kept (point 4), and the nonce and the mark are read at the failure's slot or later. BUILT (`scaas-node/src/adapters/solana.rs`; UNAUDITED) |
| Soroban | the lane's sequence | the time bound | only bytes that can never land again: the sequence is skipped for `txBAD_SEQ` and `txNO_ACCOUNT` alone | nothing but the height the mark is read at. The localnet check `a_failed_soroban_call_uses_its_sequence` shows the rest at Protocol 30; it has not run |
| GRAM | the lane wallet's seqno | the external message's `valid_until` | none: the wallet stores `seqno + 1` and commits before its actions. Left over and UNSURE: gas running out between accept and commit on a lane with almost no balance | nothing but the height the mark is read at; the sandbox check `a_gram_lane_transaction_uses_its_seqno_near_zero_balance` reads `seqno` on such a lane; it has not run |
| ICP | none for a lane; a call is its request id | the envelope's `ingress_expiry`; the subject's signed operation stays good until its `valid_until`, in a new envelope by any caller | `rejected`, or `replied` with an `Err`: the lane nonce is unspent | [NET-ICP-0014](../networks/icp.md#NET-ICP-0014), [NET-ICP-0015](../networks/icp.md#NET-ICP-0015). SPECIFIED, text only |

<a id="final-failure-evm"></a>**EVM: before a job ends on a mark read unused, every node of the list is asked** (owner
2026-12-27; owner: yes; the readings marked so are controller calls of that day, owner: no, the owner may override;
BUILT, UNAUDITED). Several nodes answer for one chain, and one that is behind says "unused" of an operation that
another sender has landed: a payer told `reverted` or `dead` signs again and pays twice. The node has the chain's list
of nodes ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)) and uses it.

1. **Reorganisations are not handled here,** but for point 4: no wait for the lane's final block, and no tracking of a
   receipt that goes away. A failed receipt ends its job at once, as today, but for point 2.
2. **The list is asked.** Before a job ends `reverted` or `dead` on a mark read unused, the mark is asked of every
   other node in the chain's list, each by itself. One that says "used" makes the job `consumed`. A node that does not
   answer, or that answers no reading (controller call), decides nothing and holds nothing. Where no other node
   answers, a list of one node among them, a job with a failed receipt waits one pause, the mark is asked once more,
   and the job then ends as read; a refused simulation has waited its pause already (point 3). **A refusal the node
   makes itself has no pause at all,** one node or many: after the question it ends as today (controller call). So
   does a job past its signed deadline whose mark reads unused in a block past it (controller call). The hold for a
   transaction that may still land is another ground, and it does apply to the node's own refusal: a refused job whose
   mark is unused at the latest block and used, or not read, in the pending state is held under `SEND_PENDING` and is
   not `dead` ([NODE-LANE-0009](#NODE-LANE-0009); controller call). **A failed receipt is held the same way**
   (controller call): its job ends `reverted` only when the mark is unused at the latest block and in the pending
   state. Used in the pending state by another sender's transaction, or the pending state not read, the job is held
   under `SEND_PENDING` as a refused one is ([a mark is read at the latest block](#mark-at-latest)): `consumed` when
   that transaction lands, `reverted` when it leaves the pool or at the job's deadline. A signer that takes `reverted`
   as free to sign again on a new nonce could pay twice. The held job stays `broadcast` (it is not queued: a queued
   job would be sent again), is asked every 10 s, and takes no place of `max_inflight`, because each such job cost a
   mined transaction (controller call).
3. **A simulation the network refuses waits.** The job goes back in the queue and is looked at again after one pause,
   with point 2's question; that pause is the only one it waits. There is no rule on heights and none on one read at
   one block. A gas limit this node sets (`max_gas_per_tx`, the block's or the 2^24 limit, a registration that must be
   split) is a refusal the node makes itself, even though the estimate came from the simulation call: no pause, it
   ends as today (controller call). The pause is the chain's `rebuild_pause_secs`, 60 s by default (controller call).
4. **After a gap-filler,** a job with no mark of its own (an order of many: `mtxSettle`, `mtxExchange*`, `mtxHybrid*`)
   goes back in the queue only when the filler's receipt is final by the chain's `finality.mode`: until then the
   original can still take the nonce, and no mark would refuse the second. Every other job goes on at the filler's
   receipt, as today.

**Cost:** one read a node for a job about to end, and a job refused in simulation ends `dead` one pause later than
today. **Tests,** on a mock chain with a list of nodes: a failed receipt whose mark the first node reads unused and
the second reads used ends `consumed`; with a second node that does not answer, and with one node only, the job waits
one pause and then ends `reverted`; a simulation refused twice ends `dead` after one pause, and one refused once and
then accepted is sent; a refusal the node makes itself, and an estimate above `max_gas_per_tx`, each end at once on a
list of one node, as today; after a gap-filler a job of many orders is back in the queue only at the filler's final
receipt, and a job with a mark at the receipt itself. Mutants: the other nodes not asked; the pause skipped with one
node; the node's own refusal made to wait; a job of many orders put back at the filler's first receipt.

**As built** (`Chain::mark_used_elsewhere`, `guard::consumed_elsewhere`, `Submitter::refused`, `dead`, `settle` and
`end_expired`; UNAUDITED). The other nodes are asked one after the other, each within the time limit of an RPC
request. A reverted job that waits its pause keeps its lane nonce tracked and its place of `max_inflight`; a refused
simulation goes back in the queue, held for the pause. The hold of a failed receipt for a transaction in the pool is
`Submitter::hold_receipt`: reported once, with the receipt's hash; a job tracked after a restart whose nonce was
gap-filled is held so too before it ends `dead`. When a job was first looked at is kept in memory: a restart starts
the pause again. A tree commit is not asked for elsewhere: its mark does not say that its set is complete. The Hedera
lane is not changed. Tests: `a_mark_used_on_another_endpoint_ends_a_job_consumed`,
`a_job_is_looked_at_again_after_a_pause_before_it_ends`, `a_reverted_job_whose_mark_is_used_in_the_pool_is_held`,
`a_job_of_many_orders_goes_back_once_the_gap_filler_is_final`; mutants: the `evm-*` rows of
`runs/2026-12-27-node-final-failure-mutants.py`.

<a id="final-failure-refusal"></a>**The families: the same** (owner 2026-12-27; owner: yes; SPECIFIED, no code for the
families now). A refused job never sent waits one pause and is looked at again, and before it ends `dead` on a mark
read unused the mark is asked of every other node of the family's list; one that says "used" makes it `consumed`.

**Where the facts were read.** NEAR's from `near-primitives` 0.38.1. Cosmos's handler, its codes and what a failed
result carries from Cosmos SDK v0.53.6 and CometBFT v0.38.21, the releases of the devnet's `wasmd` v0.61.15. Hedera's
codes from the consensus node's source at v0.79.4 and its `NonceSuite`, its nonce's read from the relay at
v0.83.2 and the mirror at v0.169.1, none run. Cosmos's listing and Solana's nonce from this repository's own pages.
Algorand's pool error, Soroban's
sequence, GRAM's wallet and ICP's
statuses from each upstream's default branch on 2026-12-26, not from the release this node pins: each is read again at
that release before code relies on it. Rows marked UNSURE rest on knowledge alone until their test runs. **Tests,** on
the families' runner with a mock chain, and each family's own on its local network: a failure whose slot reads unused
stays `broadcast` and the lane's next job is built; the same job ends `reverted` once the slot reads used by its
transaction and the mark unspent at or above the failure's height; a mark read below that height ends nothing; a
transaction that lost its slot is back in the queue, unbilled, and lands; a failed transaction that is included later
is `mined`; a send refused by one node and landed by another is `mined`, and a refusal of the job meanwhile does not
end it `dead`; an Algorand pool error followed by the group's confirmation is `mined`, and one followed by a round
past `LastValid` ends by the lane box; a NEAR `InvalidTxError` with the lane drained between acceptance and inclusion
is not `reverted` while the key's nonce stands, and once it has passed the job is back in the queue with its mark
unspent, never `reverted`; with two unsettled jobs no third is claimed, and after the pause the older one is built
again at the standing slot and lands once the cause is gone; a lone unsettled job is built again after the pause and
not before it; a Hedera `WRONG_NONCE`, twice, ends no job; a job whose unused-slot failure counts as the job's is
built again once, and its second such failure ends it after its mark's read, `dead` only where none of its bytes can
land, with two fees paid and no third; a job that fails again, after another transaction of the lane used a slot, with
a kind that is not the slot's own (a Cosmos ante failure for the fee) is refused, while a Hedera `WRONG_NONCE` twice
around another landing of the lane ends no job and is built again a pause later; two such jobs free the lane's places
within two pauses; a NEAR `NotEnoughBalance` whose own figures show the balance below the cost counts no attempt and
holds none of the lane's places: a lane above its floor with one job too dear sends the cheaper job after it, and the
dear job is built again once the balance covers it and lands, or past its deadline ends by its mark's read; with the
figures showing enough the job is built again once and then refused; a balance read after a top-up is not taken for
the failure's; each code of Hedera's table forced on `solo`, the lane's nonce read after it, the open check of that
table; a Hedera failure with a code read as either whose nonce reads past the transaction's is not `reverted`, and
one whose nonce is read below the failure's block ends nothing; an Algorand lane with `max_inflight` unsettled jobs
claims no further one; an Algorand group refused
with a 4xx at `submit` by one node and confirmed from another's pool is `mined`, and a refusal of the job before that
does not end it `dead`; on ICP a `rejected` followed by a log block for the digest is `mined` or `consumed`, never
`reverted`, and an envelope past its expiry with the job's `validUntil` ahead gives one new envelope a pause.
**Mutants:** a failure final at once (as built); the mark read with no height; the slot having passed read as used by
this transaction; the lane waiting; a rebuild with no pause; a lane with two unsettled jobs stopped until a deadline;
an unused-slot failure ended `reverted` once its slot passed; a second `WRONG_NONCE` final; a kind the job's fields
can cause rebuilt every pause; a balance failure counted as the job's while the lane's balance is below the cost; the
lane stopped by one job too dear; a later balance taken for the failure's; a job refused for a wrong nonce read twice
around another landing; the second failure ended `reverted`, or with no read of the mark; a slotless lane's unsettled
jobs uncapped; a refused send's hash forgotten; a pool error taken as an outcome; a third job claimed.

Limits, as built. The holds are in memory: after a restart each held job is looked at once more. On the legacy pull
path a poll asks for as many rows more as it holds, up to that path's limit of 50: a round of the EVM lane (10 rows) may
get fewer fresh rows once more than 40 jobs are held there, and none behind 50 held ones; the node's own queue has no
such limit (`submit::tests::fifty_held_rows_do_not_stop_the_next`). On the families the put-backs of a refusal as
expired ([their read](#expiry-family-read), point 5) count in that 50 as holds do, and whoever queues such jobs
chooses for how long: no `valid_until` is capped there (BUILT with them; `AUDITOR_REFUSED` waits the same way). An
endpoint that never serves the read by block hash leaves every job of its chain that passes its `validUntil` unsent
held, so there expired jobs alone reach the 50: the endpoint is the operator's to fix
([NET-HED-0008](../networks/hedera.md#NET-HED-0008) for a Hedera relay).

Tests: `submit::tests::a_job_past_its_own_deadline_ends_and_names_the_signed_one` (the job's `validUntil` passed, the newest
block not past the signed time: zero sends, no hold, `dead` `SEND_WINDOW_CLOSED` naming the signed time; past it "expired before
submit"; spent in either: `consumed`), `a_job_without_a_signed_deadline_ends_send_window_closed` (an order cancel: the reason
says there is none, never the expiry's), `a_block_number_deadline_is_judged_on_the_block_number`,
`a_plan_ends_on_the_earliest_deadline_of_its_legs`, `an_expired_public_wraps_job_ends_send_window_closed`,
`an_expired_stuck_job_waits_for_its_nonce` (a transaction of its own unsettled: `broadcast` until its nonce is settled; the used
nonce with no receipt at the second ask, with a read and without; a receipt found at the second ask),
`a_refused_tracked_job_is_judged_by_its_nonce` (the same for a job the guard refuses after a restart),
`held_jobs_beyond_the_poll_do_not_keep_a_fresh_job_waiting` (twelve jobs whose read cannot be made, more
than the poll's ten, and one fresh job behind them: the first round holds ten, the second holds the other two and
leases the fresh job; each held job is looked at once, and again at its time, not before),
`typed::tests::a_signed_block_number_is_a_deadline_in_blocks` (the entries that sign one, and the first of a time and a
block number), `typed::tests::a_dex_call_ends_with_the_orders_it_carries` (the shapes, several settlements and exchange plans),
`typed::tests::a_job_deadline_never_outlives_the_signed_one` (the send window),
`chain::tests::an_expiry_read_is_one_block_of_one_endpoint` (with `l1BlockNumber` below and above `number`),
`hedera::tests::an_expired_hedera_job_waits_on_a_relay_without_pinned_reads`. With the families:
`soroban::tests::an_expiry_read_takes_the_signed_deadline_not_the_transaction_bound`.

Mutants: `send-past-the-job-deadline`, `no-deadline-job-dead-as-expired`,
`no-deadline-job-ended-with-a-transaction-unsettled`, `block-number-deadline-judged-on-time`, `held-job-in-the-poll`,
`expired-by-the-node-clock` (a job called expired with the newest block not past the signed deadline),
`job-held-for-a-deadline`, `send-window-reason-without-the-deadline`, `block-number-from-the-smaller-header-word`,
`used-nonce-job-dropped-unreported`, `used-nonce-without-the-second-ask`.

<a id="expiry-retention"></a>**A removed record is not "not spent"** (controller call 2026-12-26; **BUILT** with
[the families' read](#expiry-family-read) on branch `node-generic-lane`, UNAUDITED; GRAM's window PLANNED with its read).
Where a contract or a host may remove a spent record, a "not spent" answer counts only when read at a block **inside the
time the chain keeps the record these bytes would have written**; a "spent" answer counts at any block. Outside that
time, or when the record cannot be read (an archived entry that needs a restore), the lane is **out of reach** and the
job is never `dead` on it: a transaction of the node's own for the job that the chain still shows settles it as ever;
otherwise the job ends `consumed` with kind `unknown`. The bytes cannot land any more, the block read being past their
deadline; whether they landed is in the event feed, which the client reads at finality (the classification table
below). An adapter therefore tells apart, at expiry: spent; not spent inside the window; out of reach; and no
consumption read for this kind (the block's time alone, above; with a transaction of the node's own unseen,
[point 4](#expiry-family-read)). Per family, from the contract sources at `e7923badb`
(`smartcontracts/<family>`); `D` is the signed deadline, `t` the time of the block the answer is read at. Which API field
gives `t` is each adapter's to settle with the expiry read and was not verified here:

| Family | Spent record | What removes it | "Not spent" counts when |
|---|---|---|---|
| EVM, Hedera | `mtxNonce` | nothing | `t > D` |
| Algorand, Cosmos, NEAR | the lane nonce (Algorand: a box of the token) | no entry of the contract deletes one | at the expiry read's block |
| Aptos (`move/aptos/sources/meta.move`) | `Account.lanes[lane] = {next, valid_until}`, `valid_until` the latest deadline of the ops that ran on the lane; an `Account` is never removed | `prune`, anyone, once `valid_until + PRUNE_DELAY_S < now` (2,592,000 s) | `D < t ≤ D + PRUNE_DELAY_S`: had the op run, the lane's `valid_until` would be `D` or later |
| Solana (`solana/programs/scaas/src/account.rs`) | the lane PDA `{next, valid_until, rent_payer}`, the same `valid_until` | `prune` closes it once `now > valid_until + PRUNE_DELAY_S` (2,592,000 s) | `D < t ≤ D + PRUNE_DELAY_S` |
| Sui (`move/sui/sources/meta.move`) | `Account.lanes[lane]`, the next nonce | nothing as built; with [NET-SUI-0012](../networks/sui.md#NET-SUI-0012) (SPECIFIED) `prune` once `now > valid_until + LANE_HORIZON_S` | as built `t > D`; with NET-SUI-0012 `D < t ≤ D + LANE_HORIZON_S` |
| GRAM (`ton/contracts/jetton-wallet.tolk`) | the wallet's two lane generations, read by `get_lane_nonce` as a rotation at the read's time would leave them. The wallet refuses `validUntil ≤ now` and `validUntil > now + LANE_TTL` | the rotation, every `LANE_TTL` (2,592,000 s): an entry written at `x` is kept to `x + LANE_TTL`, no longer promised. The Mandate's lanes never rotate | `D ≤ t` and, with `R` the wallet's `rotatedAt` in the same account answer and `T` = `LANE_TTL`: (a) `R ≤ D` and `t < R + T`; or (b) `R + T ≤ D` and `t < R + 2T`; or (c) `R + 2T ≤ D`, where the op never ran. Otherwise out of reach ([proof](#expiry-gram-window)). `t` is the account's own shard block time ([the families' read](#expiry-family-read), 3) |
| Soroban `signed_op` | the host's nonce entry of the signer, temporary, kept to the auth entry's `signatureExpirationLedger` (the host's rule, not this repository's: confirmed on a local network before the node relies on it); for a payment root also `ref_used` on the token, persistent | the ledger after `signatureExpirationLedger` | an absent nonce entry counts only in an answer whose `latestLedger` is no later than that ledger and at which the bytes are already refused (its close time past the root's `valid_until`) or after which they are (that ledger itself). Later only a ref read answers (one that needs a restore: out of reach); a root with none is out of reach. A root that signs no `valid_until` and carries no ref (`transfer`, `approve`, a DEX `cancel`, any other root of a listed contract) has the ledger as its only deadline, the earliest of its entries'; an absent nonce entry counts in an answer past that ledger and no later than the read entry's own; first read after the read entry's ledger: `consumed` with `unknown`, never `dead`: another relayer may have sent it (controller call 2026-12-26) |
| Soroban `ua_metatx` | persistent entries of the contract (`ua_ref_used`, `paid`, `ua_nonce`, `member_accepted`) | archival, not deletion: the view then needs a restore | a view that needs a restore is out of reach |

<a id="expiry-gram-window"></a>**GRAM's window, from the contract** (`jetton-wallet.tolk` `signedOp`, `rotateLanes`, `laneNext`;
controller call 2026-12-26; it replaces the time `c` of an earlier read, for which the pull path has no field).
The wallet runs an op at a time `x` only with `D − T ≤ x < D` (`validUntil > now`, `validUntil ≤ now + T`), and it
rotates before it writes, so right after the op `x − T < rotatedAt ≤ x`; `rotatedAt` only grows. Let `R` be its value
at the read. (c) `R ≤ D − 2T` contradicts `R > x − T ≥ D − 2T`: the op never ran, whatever the lane shows; a new
wallet's `R` is 0. (b) `R + T ≤ D` gives `x ≥ R`: the entry is in the current generation, which the getter answers
while `t < R + 2T`. (a) `R ≤ D`: an entry written at `x ≥ R` is in the current generation; one written at `x < R`
has `x ≥ D − T ≥ R − T`, so no rotation lies between it and `R` (one at `r` would put `R ≥ r + T > x + T`), the
rotation at `R` moved it to the old generation (`R ≤ x + T` is less than two windows after the rotation before it),
and the getter answers that while `t < R + T`. A later write of the lane only raises it. The bounds are strict where
the contract's are: it refuses at `now = D`, takes `D = x + T`, drops the old generation at `t = R + T` and both at
`t = R + 2T`. `R > D` is out of reach: two rotations may lie between the op and the read (`x = D − 1`, rotations at
`D` and `D + T`), and then nothing of the op is left. `R` and the lane are of one account state: the account answer
and the get-method at one masterchain seqno, each naming it and both carrying one `last_transaction_id`
([the families' read](#expiry-family-read), 3); an account that is not `active` there is out of reach. The Mandate's
lanes never rotate: `D ≤ t` alone. Test (to write) `ton::tests::a_zero_lane_counts_by_the_wallets_rotation` (each of
(a), (b), (c) at its two bounds and one second past, `R > D`, an account not active); it replaces
`a_zero_lane_counts_only_inside_the_window_of_the_first_read`. The window is proved from the contract, so the
contract's own suite pins it too: a sandbox test in `smartcontracts/ton/tests` at the bounds of (a), (b), (c) and
`R > D`, and the node's test reads the same vector (an edit of `laneNext` must move a test). Mutants
`gram-window-not-strict`, `gram-rotated-after-the-deadline-counted`.

A record with the same retention that no consumption read uses today (a mandate payment's ref on Aptos and Solana)
takes the same window when one does; Solana's `Fill` is prunable from its own `valid_until` with no delay, so a read of
it never counts "not spent" past the deadline. The node's copy of a contract constant (`PRUNE_DELAY_S`,
`LANE_HORIZON_S`, `LANE_TTL`) is pinned to the contract's by a test. Tests:
`adapter::tests::an_expired_job_with_its_lane_out_of_reach_is_consumed_unknown_never_dead`,
`aptos::tests::the_expiry_read_takes_its_time_from_the_answer`, `solana::tests::the_clock_and_the_lane_come_from_one_answer`,
`soroban::tests::{an_absent_host_nonce_past_its_expiration_ledger_is_out_of_reach, a_view_that_needs_a_restore_is_out_of_reach_at_expiry}`,
each with its control (the same read inside the window: `dead`). Mutants `absent-lane-unspent-past-the-window`,
`out-of-reach-ended-dead`.

The job state `consumed` (legacy client: `chain_state = 'consumed'`) is non-terminal for the client's business: a job is never `dead`/`failed` because
someone else landed it; the client marks it final from the event feed (landed elsewhere), or the expiry rule makes it
`dead` when superseded. One per-chain in-flight digest set prevents our node from holding two live outer txs for one
intent. Cost: one `eth_call` per stuck tx per `stuck_after_secs` (60 s) and per reverted receipt. An unsigned pool job has no
subject nonce: its consumption read is its own record, also while it waits ([NODE-JOB-0031](job-api.md#NODE-JOB-0031); SPECIFIED). After the consumption
check, a simulation revert that a later block may lift on a regulated token (`Frozen`, `TokenPaused`, `NotEligible`,
`FeeRecipientFrozen`, `RegistryUnavailable`, `RegistryGasStarved`; group 3s: `NotAllowed`, `Denied` of a party not the job's subject) is a named refusal: `queued` with `REGULATED_REFUSED:
<error>`, never `dead` while the payload may still land; expiry ends it, never the attempt cap ([NODE-LANE-0014](#NODE-LANE-0014))
(BUILT, ua-mtx-merge T35; regulated-kinds spec §7). A wrapped hybrid's wrap-limit refusal (`WrapLimitExceeded`,
`WrapCapExceeded`, `UnwrapAboveNetWrapped`, `WrapperNotListed`, `UnwrapperNotListed`: a window ends, a member is added, a
redeemer is granted, a later wrap raises the entitlement) is the same class: `queued` with `WRAP_LIMIT_REFUSED: <error>`,
never `dead` (BUILT, branch `ua-mtx-wraplimit`, group 3l; wrap limits spec 2026-11-10 §9; [CTR-TOK-0031](../contracts/token-wrappers.md#CTR-TOK-0031));
`WrapControlNeedsHybrid`, a creation refusal, is not in it. <a id="supply-cap-verdicts"></a>Build 3zb + 3zc (BUILT, branch
`burner-wrap-caps`; the node code `guard::revert_verdict`, test
`submit::tests::supply_cap_and_grant_window_verdicts`; spec 2026-11-13-burner-wrap-caps.md §4;
[CTR-GOV-0029](../decisions/CTR-GOV-0029.md), [CTR-GOV-0030](../decisions/CTR-GOV-0030.md)) adds two classes, each named:

| Revert | On | Verdict |
|---|---|---|
| `MaxWrapSupplyExceeded`, `MaxSupplyExceeded` | any wrap job; `MaxSupplyExceeded` also the minter's `mtxMint` / `mtxMintToUA` | `queued`, `SUPPLY_CAP_REFUSED: <error>`: an unwrap or a cap change lets it land; a wrap larger than a cap that cannot move waits until its deadline |
| `GrantNotReady(31, …)` | `mtxSetMaxSupply`, `mtxSetMaxWrapSupply` (a pending cap change before its `eta`) | `queued`, `SUPPLY_CAP_REFUSED`: the clock lifts it |
| `MaxSupplyBelowSupply`, `MaxSupplyBelowWrapCap`, `MaxWrapSupplyBelowWrapped`, `MaxWrapSupplyAboveMaxSupply` | the two setter ops (the floors at the apply) | `queued`, `SUPPLY_CAP_REFUSED`: supply or the other setter lifts it |
| `FeatureNotSet(31)`, `MaxSupplyInvalid`, `MaxWrapSupplyInvalid` | the setters, a creation | `dead`, by name |
| `MissingRole(30, from)`, `FeatureNotSet(2)` / `(30)`, `GrantExpired`, `GrantExhausted` fields 0, 1, 2, 5, 7 | `mtxBurn` | `dead`, by name (the job's own subject lacks the power) |
| `GrantExhausted(3)` (the grant's window spent) | a token's `mtxBurn`; the router's `mtxMint`, `mtxMintToUA` | `queued`, `GRANT_WINDOW_REFUSED: <error>`: the next window lifts it |
| `AuditorNotReady(eta)` | the router's `mtxSetAuditorKey`, `mtxSetAuditorUA` only (a bit-32 confirm before its proposal's `eta`; set-auditor spec §8, [CTR-GOV-0031](../decisions/CTR-GOV-0031.md); BUILT); on any other op `dead` by name | `queued`, `AUDITOR_NOT_READY: <error>`: the clock lifts it. Such a held confirm is sent again only while `auditorState()` reads status 2 with the job's own `pending` and `proposer`; status 1 with them stays `queued`; anything else (none, expired, void, another proposal) is `dead` `AUDITOR_PROPOSAL_GONE` with zero sends (sent, it would propose afresh, spec §5.1), `consumed` if its nonce is spent. The hold is the node's own: a row of `auditor_hold` in the node store ([store.md §4](store.md#schema)), keyed by chain and job id with the proposal it waits for (token, `pending`, `proposer`), written before the requeue (unwritten, or a lane without a store: `dead` `AUDITOR_HOLD_UNSTORED`, never queued), read before every resend, kept by the startup requeue and every later requeue, dropped only at the job's final verdict; a restarted node gives the same verdict, whatever the client's job row carries (closing review C2, C2b; BUILT, test `submit::tests::a_held_confirm_is_sent_only_while_confirmable`) |
| `AuditorPending`, `AuditorSame`, `AuditorEpochMismatch`, `AuditorKeyInvalid`, `AuditorConsentInvalid`, `NotProposer(32, …)`, the registry's consent refusals | the same two ops | `dead`, by name |
| `AuditorNotListed(auditorUA)`, `AuditorNotAssigned(auditorUA, resolved)` | a payment that names its auditor: the PQZ and Zether transfers and taxed payments, the rows with `auditorCheck` (ABS-0007, ABS-0012; BUILT, `submit::tests::auditor_payment_verdicts_pqz`, `auditor_payment_verdicts_zether`; UNAUDITED) | `queued`, `AUDITOR_REFUSED: <error>`: the list or an assignment may flip back and the same signed bytes land; until the job's `validUntil` (`dead` by [NODE-LANE-0009](#expiry-deadline)) or a spent nonce (`consumed`, read first) |
| `AuditorKeyMoved(auditorUA, signedVersion, currentVersion)` | the same payments (PQZ) | `AUDITOR_KEY_MOVED: <error>`: `dead` when `signedVersion < currentVersion` (a key version only grows, the signed one never comes back); `queued` when it is above (the auditor's rotation may still land) |
| `AuditorNotListed`, `AuditorAlreadyListed`, `AuditorConsentRequired`, `AuditorGroupZero` and the other refusals of the list | a setter of the list or of an assignment (the router's seven ops of ABS-0003 to ABS-0006) | `dead`, by name: the setter's own terms |
| `ConfTaxClassUnknown`, `ConfTaxClassRetired`, `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch` and the other errors of a taxed payment's terms (PTX-0009, PTX-0035) | `mtxConfidentialPayWithTax` and the router's setters of the confidential tax configuration (BUILT, `submit::tests::tax_terms_mismatch_terminal`, `ztax_terms_mismatch_terminal`; UNAUDITED) | `dead`, by name: the job's own signed terms no longer match the token's, zero sends; a spent nonce is `consumed` first, an unreadable one waits `queued` |
| `RoleHolderLevelInvalid(level)`; `RoleNotContract(bit, account)` | the router's `mtxSetRoleHolderLevel`; a grant of a role to a holder the token's level excludes (`mtxGrantRole`, and the other entries that write a grant) (CTR-GOV-0038; BUILT, `submit::tests::role_holder_level_verdicts`) | `dead`, by name; a spent nonce is `consumed` first, an unreadable one waits `queued` |

Two rows are a **rule change**: before 3zb + 3zc no supply-cap and no grant refusal had a class here, so a wrap or a mint
above `maxSupply` (`MaxSupplyExceeded`) and a mint whose window was spent went `dead`; now they wait in the queue (expiry ends them, not the
attempt cap). `GrantExhausted(3)`
on any other op, and `GrantNotReady` of another bit, keep their `dead` verdict. A wrong chain word (`ChainUidMismatch`) on any op
stays `dead` by name. Such a refusal is no billed failure, so it never counts in the grief
score ([NODE-LANE-0015](#NODE-LANE-0015), not built). One classifier holds every class of this section and the PQZ ones
(`guard::revert_verdict`: `consumed`, back in the queue by name, or `dead`), used by the EVM `Submitter` and by the generic lane
runner for every EVM-contract family (Hedera), so one rule on every chain (BUILT, Fable review of ua-mtx-merge E N-1; test
`lane_runner_requeues_a_liftable_refusal_on_hedera`). Other families keep the adapter's own replay check (`op_consumed`).

**Classification after consumption:**

| Family | How | Result |
|---|---|---|
| EVM/Hedera | `eth_getLogs` on `token`, topic0 `MetaTransactionExecuted`, topic1 `from`, topic3 `batch`, from the row's `from_block` (mesh) or the block at job claim (kept with the `Sent`) to `latest`; pick the log with `nonce == m.nonce` | `digest == intent_id` and `relayer` ∈ our lanes ⇒ `landed` (an earlier hash of ours); `digest == intent_id` otherwise ⇒ `landed_elsewhere`; different digest ⇒ `superseded`; no log yet (lagging RPC) ⇒ `unknown` |
| others | `unknown` in v1 (the adapter `events()` scan is per block range and belongs to the indexer) | resolved at finality from the event feed |

After its deadline a lane's record may be removed (Aptos and Solana `prune`, GRAM's rotation, Sui with NET-SUI-0012; a Soroban entry
expires or is archived) and then reads as 0 or absent: [a removed record is not "not spent"](#expiry-retention). The reads are not
limited to a clock skew after the deadline: the expiry read is made past it, inside the record's retention.

EVM view names (BUILT, P5): `mtxNonce(from, batch)` (a `GovernanceRouter` op of a derived subject: `mtxNonceFor(target, from, batch)`, the map of the registry the router checks it on, [CTR-GOV-0033](../contracts/token-wrappers.md#CTR-GOV-0033); BUILT on branch `router-g1`; the keyed cancel `UACancelNonceFor`, a row with `target` like every router row, reads it too, branch `router-cancel`), `mtxDigest(m)` / `mtxTransferDigest(t)`; the views stay on the contracts, but since typed-signing N1 the node reads no digest view: it relays the named entries of its own table ([NODE-JOB-0020](job-api.md#NODE-JOB-0020)) and computes the typed digest locally (`mtxExecuteTransfer` for a `MetaTransfer`; `executeMetaTransaction` and the generic entries stay on the contracts, [contracts/metatx.md](../contracts/metatx.md)).

### 9.1 Shared submit path

<a id="shared-submit"></a>Every origin (job API, gateway, mesh, DEX) uses one submit path:

```rust
pub enum Origin { Job(u64), Mesh([u8; 32]), Gateway([u8; 32]) }   // legacy pull adds Legacy(i64) until removal
pub struct MetaRef { pub token: Address, pub from: Address, pub batch: U256, pub nonce: U256, pub digest: B256 }
pub struct Work { pub origin: Origin, pub to: Address, pub data: Bytes, pub valid_until: u64,
                  pub meta: Option<MetaRef> }                      // None for `call` jobs
struct Sent { work: Option<Work>, hashes: Vec<B256>, gas: u64, fees: (u128, u128), at: Instant }
pub type Inflight = Arc<Mutex<HashSet<B256>>>;                     // one per chain, all lanes + mesh scheduler
```

`job_id: Option<i64>` became `origin`; `work_from_job` fills `meta` for `kind = metatx`. The outcome sink is the store `transition` for every origin, and a
landed or consumed job CASes its mesh `intent` row (if any) to the same outcome, so we stop serving an intent we landed.
Transient errors, gas over `max_gas_per_tx`, expiry in the channel and the `retry` queue all produce an outcome for
every origin (the first cut's `requeue()`/`fail()` did nothing without a job id, `submit.rs` l.247–259; legacy store
rows were matched by digest with `source = outbox`).

**In-flight digest set (G2).** Members: every EVM lane, the gateway, the mesh scheduler **and every non-EVM
`lane_runner`/`step_once`** of the chain. Lifecycle is an RAII guard, so no exit can leak a digest:

```rust
impl Inflight { pub fn try_acquire(&self, d: B256) -> Option<InflightGuard> }   // None = already in flight
impl Drop for InflightGuard { fn drop(&mut self) { /* remove d */ } }
```

- The guard travels inside `Work` / the lane's job and is moved into `Sent` when a tx is broadcast; it is dropped when
  `Sent` is removed (terminal receipt, consumption, gap-fill settled).
- Every exit that leaves no `Sent` behind drops it: transient simulate/fee error (`requeue`), simulate revert (`dead`
  or `consumed`), journal-write retry (the `retry` queue keeps the guard; a dropped retry drops it), breaker open,
  expiry, channel send failure.
- The lease skips a job whose digest is in flight **before** claiming it — no claim, no `queued` report, no
  `attempt_count` growth; only if the digest enters the set between read and claim does the path report `queued` once
  ("in flight on another path").
- Restart rebuilds the set from tracked entries.

`submit(w)`, in order:

1. `valid_until ≤ now` ⇒ `expired` (not a pool link whose dependency row marks its parent journaled,
   [NODE-JOB-0032](job-api.md#NODE-JOB-0032)).
2. Mesh origin, first attempt: `eth_call token.metaTxDigest(m)` must equal `intent_id` ⇒ else `failed`
   (`DIGEST_MISMATCH`: the envelope's `domain` lied).
3. Simulate. On `SimError::Revert`: if `meta` is set, read `metaNonce(from, batch)`; `> nonce` ⇒ **consumed**
   (classification above), else `failed`/`dead`. A failed `metaNonce` read ⇒ transient (requeue).
4. Journal before send ([journal](#journal); the first mesh draft used `UPDATE intent SET lane_label, outer_nonce,
   tx_hash`). Journal write fails ⇒ do not send, do not consume the nonce.
5. Send; `broadcast`.

Receipt handling — **reverted receipt** with `meta` set: read `metaNonce`; consumed ⇒ classify and report `consumed`
(never `reverted`, which a client would book as a failed business payment and use to fail dependent jobs; code:
`track()`, `submit.rs` l.280–292; client dependents l.459); read
failed ⇒ keep the entry and retry next round.

`track()` for stuck txs (`chain.nonce_at(lane, latest)` = `get_transaction_count(addr).latest()`; the first cut had only
`pending_nonce()`). For each in-flight
outer nonce `n` whose newest hash has no receipt:

```
if any receipt among s.hashes:                       # an EARLIER hash of ours mined
    settle from that receipt (reverted ⇒ consumption check above); remove; continue
    # a pool job: only once that receipt is final; settled by NODE-JOB-0030's winner; a reorg resumes tracking
if not stuck (elapsed < stuck_after_secs): continue
count = chain.nonce_at(lane, latest)        ; on RPC error: no bump this round, continue   (fail closed)
if count > n:                                         # outer nonce used, no receipt of a hash we hold
    ask every hash of s for its receipt once more; one found: settle from it; continue      # BUILT
    remove; if meta: subject nonce spent ⇒ consumed, unspent ⇒ queued     # unreadable: no verdict, next round
    else: report consumed, kind unknown, with the hashes sent                # BUILT; never dropped unreported
    continue
    # a pool job: tracked until the block that used n is final, then settled by NODE-JOB-0030's winner
    # (its kept hashes, else the lane's address and nonce), read under the finality quorum; a winner whose hash
    # is not kept settles nothing and the lane does not lease until lane accept-nonce adopts it (RB-04)
if s.work is a pool job:                             # by its NODE-JOB-0030 wire row, whatever meta holds
    B = the block count was read at (n unused there)
    serve = its consumption read at B, bounds, verdict, n's rows of the store's restore_epoch
                                                    ; on RPC error: nothing this round (no gap-filler bump), continue
    if serve and n has no gap-filler row (pool_nonce_tx):   # the decision survives restart, reorg and the fee cap
        if count < n: continue                       # earlier nonces of the lane pending: replacement deferred
        NODE-JOB-0034's fit before a verdict request (a renewal's: zero requests when over); reserve the
        replacement's work units (short: deferred, keep tracking); if its verdict needs renewal where its class
        renews: request it (200 or 202), keep it; continue      # the next round reads afresh with it
        simulate it at B, its gas limit from this simulation; check that transaction's gas fit
                                                    ; on RPC error: nothing this round, continue
        if all pass: bump the operation with that gas limit, its hash stored first; continue
    # cannot serve (a refused simulation or gas fit included), or decided before: only gap-fillers from here
    store the gap-filler's hash (pool_nonce_tx) first, also when the fee cap keeps it unsent; replace at n with it
    once the cap allows; no report; keep tracking every hash of n; continue          # settlement classifies
if s.work.meta is Some(m):
    v = metaNonce(m.from, m.batch)          ; on RPC error: no bump this round, continue   (fail closed)
    if v > m.nonce:                                   # consumed — before EVERY bump
        classify; report consumed
        replace at n with the gap-filler (self-send, 21 000 gas) at bumped fees   # never the meta-tx again
        keep tracking n until the gap-filler mines; continue
existing logic: live ⇒ bump the meta-tx; expired ⇒ gap-fillers only, no report: the receipt at n decides (#expiry-read)
```

At the fee cap the wait branch also applies to the gap-filler: a same-fee replacement is rejected as underpriced, so
the consumed meta-tx is simply left to mine and revert (cost ≈ 24–30 k gas).

Generic lane runner (non-EVM, and Hedera):

- `ChainAdapter::op_consumed(&self, job: &Job) -> Result<Option<bool>>` (default `Ok(None)`), taking the `Job` so
  Hedera (`metatx` jobs) is served too. `Some(true)` iff the lane nonce has moved past the op's nonce; `Ok(None)`
  (unknown ⇒ never stop on it) for every op kind whose replay guard is not the lane nonce: v1 answers only for `pay`
  (Cosmos `QueryMsg::Nonce`, Sui `lane_nonce`, Aptos view `lane_nonce`, GRAM `get_lane_nonce`, Solana `LanePda.next`,
  absent ⇒ 0) and Hedera `metaNonce`. GRAM revoke would be `next > nonce + 1`; not needed in v1.
- `step_once`: on `SimError::Revert`, call `op_consumed`; `Some(true)` ⇒ report `consumed`, not `dead`.
- `follow()`: on `TxStatus::Reverted`, call `op_consumed`; `Some(true)` ⇒ `consumed`, not `reverted`. Before every
  resend (`sent.is_err()` branch) call `op_consumed`; `Some(true)` ⇒ report `consumed`, stop resending, keep following the tx until its status is
  terminal or `valid_until + EXPIRY_GRACE`. RPC error ⇒ no resend this round.
- `Built`/`Signed` carry `origin: Origin` instead of `job_id: i64`; reports go to the outcome sink.

## 10. Normalization

<a id="normalization"></a><a id="NODE-LANE-0010"></a>**NODE-LANE-0010** — **The submitter normalizes the fields the
canonical digest zeroes, for every origin.** Before building any meta-tx — `feeRecipient := chains.fee_recipient or 0` when `mode & MODE_RESTRICT_FEE_RECIPIENT == 0`,
`relayer := 0` when `mode & MODE_RESTRICT_RELAYER == 0` — i.e. `MODE_RESTRICT_FEE_RECIPIENT` off ⇒
`feeRecipient := chains.fee_recipient` (our cold wallet) or `0` (the contract pays `msg.sender`);
`MODE_RESTRICT_RELAYER` off ⇒ `relayer := 0`. Wire values of unbound fields are never submitted (NODE-GEN-0007);
`intent_id` is unchanged. The token pays `m.feeRecipient` whenever it is non-zero (`ERC20MetaTx.sol` l.87), but the digest zeroes it when
unbound (`MetaTxLib.canon`, the fields `canon()` zeroes), so without this a client or forwarder would take the fee while we pay gas. `metatx.rs`
has `Mtx::normalize(&mut self, fee_recipient: Option<Address>)`, called **once, where the `Work` is built from a
request, a job or an envelope**: BUILT in gateway `post_metatx` (`work_of`) and in `submit::work_from_job` (the outbox submitter and
the EVM/Hedera adapters' `build`, with `[[chains]] fee_recipient`); the mesh work builder is SPECIFIED. The outbox's
in-flight key is the typed digest the node computes locally from the op (typed-signing N1), never the job's `digest` field; for a derived-UA or contract signer, whose claim of `contract` the calldata cannot check, it is that digest together with `keccak(to ‖ data)`, both free or neither ([job-api.md](job-api.md#named-entries)). A job-API job built by an ERP with fee 0 and
recipient 0 is unchanged in effect. A job carrying `payee_fee` is refused (`dead`, `PAYEE_FEE_REFUSED`; the old name `receiver_fee`: `RECEIVER_FEE_REFUSED`) on every family (the other adapters refuse it before any build), never relayed without it. BUILT: the guard
([NODE-JOB-0020](job-api.md#NODE-JOB-0020)) runs in `Submitter::submit` before the local digest, simulation or signing; a `MetaTransfer` and the
order and wrap entries need a registered token (an entry also a listed DEX), else `TOKEN_NOT_SERVED`; the token lists refresh every
15 s with the breaker sample. Jobs rebuilt from the tracked journal after a restart pass the guard too and keep their sent transaction's gas limit (`max_gas_per_tx` capped by the block gas limit, and by 2^24 before Amsterdam, when the RPC no longer knows it; [Amsterdam gas](#amsterdam-gas)); a refused
one is only logged and its nonce gap-filled (the ERP gets no report). Hedera runs the same lane checks at start ([NET-HED-0008](../networks/hedera.md#NET-HED-0008)).

## <a id="batching"></a>11. Batching

<a id="batching"></a><a id="batches"></a><a id="NODE-LANE-0011"></a>**NODE-LANE-0011** (PLANNED) — **A batch is several
jobs journaled together.** `mtxBatchTransfer` groups `metatx` jobs with `struct = transfer`, and `mtxBatch` jobs with
`struct = call`, of one `(chain_key, token)` whose relayer is bound to the submitting lane — never the two structs in
one batch ([CTR-MTX-0011](../contracts/metatx.md#CTR-MTX-0011), [CTR-MTX-0024](../contracts/metatx.md#CTR-MTX-0024)), so no other relayer can consume an item between
simulation and inclusion; a subject's `cancelNonce` remains the only race. One `leased → signed` transaction writes
the batch's `outer_tx` row, journals every item with the same `lane_label`, `outer_nonce`, `tx_hash` and bumps
`lane.journal_max` once; each item keeps its own digest (G2), state and `job_event`.

A failing batch is re-simulated
and resubmitted without the failing item (`dead` with its decoded reason, or `consumed` when its subject nonce moved;
a `dead` item counts toward [NODE-LANE-0015](#NODE-LANE-0015), a `consumed` one counts nothing). Measured cost is split evenly over the items (remainder to the lowest `uid`), so
`usage_day` sums to the fee paid. **Never batched**: unwrap ops, `payee_fee` jobs, `call` jobs, sponsored jobs
(their cap is per tx, [NODE-SPN-0002](sponsorship.md#NODE-SPN-0002)), PQZ envelopes. Flush: 50 items or 3 s. One journal
transaction per outer tx keeps journal-before-broadcast and `plan()` unchanged; batched jobs wait ≤ 3 s.

## <a id="unwrap-jobs"></a>12. Unwrap jobs

<a id="unwrap-jobs"></a><a id="NODE-LANE-0022"></a>**NODE-LANE-0022** — **The node simulates unwrap jobs in full and never
batches them.** For gasless unwrap ops ([CTR-MTX-0012](../contracts/metatx.md#CTR-MTX-0012)):

- Shape (contract side): a self-call through `mtxExecute` whose `data` is the token's own allowlisted `unwrap`
  calldata — single-underlying `unwrap(uint256 amount, address recipient, uint256 minOut)`, multi-underlying
  `unwrap(address underlying, uint256 amount, address recipient, uint256 minOut)`, confidential-token public
  `unwrap(uint256, address)` — with `m.to = m.value = 0` ([NODE-JOB-0020](job-api.md#NODE-JOB-0020)); the contract checks
  `recipient ∉ {0, address(this)}`, `0 < out ≤ reserve`, `out ≥ minOut`, burns `⌈out·q⌉`; built (P1d, P5: the
  node relays it as any self-call).
- The simulation gate runs the full outer transaction (`eth_call`/`eth_estimateGas` at `pending`), so it executes the
  underlying's transfer, `balanceOf` reads and the exact-amount check; it re-simulates immediately before signing the
  outer transaction, as for every job.
- A revert after simulation is a **terminal** job error reported with the decoded reason, not a retry.
- The signer chooses the recipient and can change its state between simulation and inclusion (Hedera dissociation or
  KYC removal, a recipient hook that reverts on block context, a blacklist the signer controls). So a revert is exempt
  from the subject's grief score ([NODE-LANE-0015](#NODE-LANE-0015)) **only** when it does not depend on the recipient:
  `InsufficientReserve`, `ReserveShortfall`, `UnwrapBelowMin` after a rate change, or an underlying revert that the
  node reproduces with the recipient replaced by its own lane address (paused underlying, wrapper blacklisted). Every
  other post-simulation revert counts as it does for transfers ([NODE-LANE-0015](#NODE-LANE-0015)). For underlyings known to call recipient hooks (ERC-777,
  ERC-1363) the node may refuse gasless unwraps to recipients that have code.
- Unwrap items are **never batched** (`mtxBatch`): their failure modes are outside the signer's and the relayer's
  control. The outer gas limit comes from the simulation plus the usual margin; `max_gas_per_tx` applies unchanged.

<a id="relay-fee-lane"></a>**Relay-fee and pay-meta on the lane (CTR-MTX-0026 / -0027; BUILT, metatx-split T17).** A `RelayFeeRouter.relay`
job is simulated whole (the call and the payment) and sent only when the payment reaches this lane (open mode, or bound to it).
There is no token price feed and no gas price or limit is assumed: the fee-covers-gas rule is the operator's own rate per token, in
the fee file ([NODE-JOB-0037](job-api.md#NODE-JOB-0037)), applied only where the token's rule sets `convert = true` (TON: the rate
prices the TON the escrow ties up; Solana: it covers a first-use lane PDA's rent); the per-token floors are PLANNED. The router, the registered token, the shape of the payment (`entryRef == relayRef(...)`,
the payer's own lane `(from, batch)` at its signed nonce since pay-meta-tax O4 (EVM; each non-EVM family keeps its
own once-per-`ref` rule until its round), relayer = router, fee mode NONE) and the inner target's chain are checked
before the simulation; a refusal is terminal. The gas floor
of a contract signer's job is per job: `guard::erc1271_floor(len)` = 21,000 + 64 per calldata byte + 446,912 (forge's least relayer
CALL gas of a `SmartKeyAccount`-signed `mtxExecute`, two frames below the token after the split) + 10 %, 512,603 at zero calldata (446,904 / 512,594 before the ERC-7739 signature, B P3-2);
an anvil run sends exactly that gas and it settles. EVM payers are ids since the `ua*` / `mtx*` merge (node-ua-jobs 2026-10-30; one `relay` on ids): it takes the same
checks, and after the simulation, on a token whose rule converts, the fee × its `rate` must reach the quote (the gas limit
× the job's fee ceiling, 2 × its first max fee per gas, + 2 × the OP-stack L1 data fee; below it the job is requeued; a derived
payer is refused unless its token has a `rate` and `convert = true`, NODE-JOB-0037 (8)). A priced job's
replacements never sign above its ceiling (fix 1, review I1), a restart re-checks it at its tracked max fee, and while a
relay-fee job of a payer is in flight no other job of that payer on that token is signed, nor the reverse (`SUBJECT_HELD`,
review I2); `ua_metatx` jobs run as `metatx` jobs on the UA ledger (`mtxNonce(bytes32 from, batch)`, the UA digests). A TON relay-fee job tracks the escrow (pending, funded, released or refunded)
by the router's own events naming the lane, never by absence, and sends `RelayRefund` after the deadline.

NEAR (near-algorand T16–T19): a wrapper job runs the token's `relay_fee_<entry>` (one receipt); a router job is tracked
through the router's `pending(ref)` while in flight, and the lane sends `relay_timeout` past the deadline. `submit` and
`relay_timeout` wait for `wait_until = INCLUDED`: a `NONE` send of a stale-nonce transaction is answered as success and
dropped, so `Rejected` would never come. Fees come from the chain's protocol config at start, never from pins
([NET-NEAR-0022](../networks/near.md#NET-NEAR-0022)). Algorand (T17–T20): one atomic group with the exact MBR payments; a lane
"balance B below min M" is retried (the lane cannot pay), naming an app it is a refusal; a pool error is `reverted`,
never requeued ([NET-ALG-0017](../networks/algorand.md#NET-ALG-0017)).
