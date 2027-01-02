# Job API

The job API is how server-side clients (an ERP backend, a payment service, any other system that keeps a
transactional outbox) hand signed work to the node and learn what happened to it. It is served on `[api] bind`
(default `127.0.0.1:8548`). Status: **SPECIFIED**; the built path is the legacy pull adapter
([legacy pull](#legacy-pull)). The client side of every route is in [integration.md](../integration.md).

All bodies JSON, body cap 1 MiB (a job submission's the gateway's [NODE-GW-0008](gateway.md#NODE-GW-0008) cap, 1.25 MiB: a PQZ debit; one dependent pool group 3,932,160 B, [NODE-JOB-0032](#NODE-JOB-0032)), no cookies, no redirects, no CORS (a browser cannot call it cross-origin even with a
leaked key). Authentication [NODE-JOB-0005](#NODE-JOB-0005) on every route. Errors:
`{"error": "<CODE>", "detail": "<text ≤ 300 chars>", …}`, i.e. `{"error": "<CODE>", "detail": "<text ≤ 300 chars>"}`
plus code-specific fields (the gateway's contract is
`{error, code, detail, revert_data?}`, [NODE-GW-0006](gateway.md#NODE-GW-0006)).

**Contents**

1. [Namespaces](#namespaces)
2. [Authentication](#2-authentication)
3. [Journal and digests](#3-journal-and-digests)
4. [Idempotency](#4-idempotency)
5. [Routes](#5-routes)
   - 5.1 [`POST /v1/jobs`](#post-v1jobs)
   - 5.2 [Meta-transaction data](#52-meta-transaction-data)
   - 5.3 [Named entries](#named-entries)
   - 5.4 [Pool jobs](#pool-jobs)
6. [Intake](#intake)
7. [Lease](#7-lease)
8. [Lane pinning](#8-lane-pinning)
9. [Token subsets](#9-token-subsets)
10. [Call jobs](#10-call-jobs)
11. [Call table](#call-table)
12. [Job states](#12-job-states)
13. [Cancel](#cancel)
14. [Errors and limits](#14-errors-and-limits)
15. [Client conformance](#15-client-conformance)
16. [Legacy pull](#legacy-pull)

## <a id="namespaces"></a>1. Namespaces

<a id="namespaces"></a><a id="NODE-JOB-0003"></a>**NODE-JOB-0003** — **Namespaces are the node's tenant unit**
(`[a-z0-9-]{3,40}`; names starting `~` are reserved: `~gateway`, `~mesh`, `~dex`, `~node` — the lane's own jobs, the
[NODE-JOB-0029](#NODE-JOB-0029) cache parts —, and `~lane` — a booking label only, for gap-fillers of adopted nonces, never a job namespace). A namespace has granted chains and a token subset pushed by
the client ([NODE-JOB-0012](#NODE-JOB-0012)). The node has no notion of company or legal entity (owner: the node doesn't know companies): a client maps its own
tenants to a node endpoint + namespace credential. A namespace shared by several of a client's entities sees their
combined feed; the client routes by `origin`.

<a id="NODE-JOB-0016"></a>**NODE-JOB-0016** (open; default applied) — Several entities of one client may share one
namespace by using distinct `origin.scope` values; the default is one namespace per client database.

## 2. Authentication

<a id="auth"></a><a id="NODE-JOB-0005"></a>**NODE-JOB-0005** — **Machine credentials are namespaced HMAC keys.** The
signing scheme is the gateway's `hmac` mode ([NODE-GW-0002](gateway.md#NODE-GW-0002)) plus header `X-Scaas-Key:
<key_id>`. Each key belongs to one namespace, scopes `submit` and/or `read`. Secret =
`HMAC-SHA256(master_key, "scaas-api-key/1" ‖ 0x00 ‖ key_id ‖ 0x00 ‖ u32be(generation))`; the store keeps **no
secret**. `master_key` is a `SecretSource` in toml (≥ 32 bytes). The scheme is fuzzed and binds method, path and body
and blocks replay; stealing the store yields no credential. Rotating `master_key` revokes every machine key at once; a
restore can resurrect a revoked key ([threat-model.md#node](threat-model.md#node) T19).

```
X-Scaas-Key: k_3f9a0c1d2e4b5a6c
X-Scaas-Timestamp: 1790000000                # unix seconds; ±300 s accepted
X-Scaas-Nonce: 9b2c…                         (1–64 [A-Za-z0-9_-], remembered until ts + 300 s)
X-Scaas-Signature: hex(HMAC-SHA256(secret, ts "." nonce "." METHOD " " path_with_query "\n" body))
```

Verification (`Auth::HmacKeys { keys, seen }`): look up `key_id` in the hot key snapshot (active, not expired,
namespace active), derive the secret, verify as the gateway check does, put `Caller { namespace, key_id, scopes }` in
the request extensions. Nonce cache keyed by `(key_id, nonce)`. Unknown key and bad signature both answer
`401 UNAUTHORIZED`. `MAX_INFLIGHT` (64) still bounds unauthenticated work. A shared KAT
(`scaas-node/tests/api/hmac_kat.json`) pins the byte layout; clients must test against it.

API keys are for **external server-side clients only** ([NODE-ADM-0006](admin-auth.md#NODE-ADM-0006)): never on admin
routes, never in a browser, mobile or desktop app or extension. Keys are created, rotated (`generation + 1`) and
revoked (hot, ≤ 2 s) by a `key_custodian` (`POST /v1/admin/keys`, `POST /v1/admin/keys/{id}/rotate`, CLI,
[admin-auth.md#cli](admin-auth.md#cli)); the secret (64 hex) is shown once.

## 3. Journal and digests

<a id="journal"></a><a id="NODE-JOB-0002"></a>**NODE-JOB-0002** — **One journal, node-computed digests.** Every local
submission — job API, gateway door A, mesh scheduler, DEX `mtxSettle` — is a `job` row; mesh `intent` rows reference
`job_uid` instead of carrying their own lane, outer nonce and tx hash. `job.digest` is **derived by the node** from
the decoded payload with the mesh digest library ([mesh.md#intent-id](mesh.md#intent-id) per family; Soroban: SHA-256
of the `HashIdPreimage` the payload's named fields rebuild); a client `digest` that differs ⇒ `400 BAD_PAYLOAD`. A unique
live-digest index (`(chain_key, digest)` over live states; emulated on MySQL) makes G2
([README.md#invariants](README.md#invariants)) durable across namespaces and restarts. Two journals would mean two
`plan()` inputs and two outcome sinks; a client-supplied digest would let one tenant squat another's intent or bypass
G2. For a job of a signed proof-carrying PQZ entry the live-digest index covers `leased`, `signed` and `broadcast` only,
and one keyed namespace holds one live copy ([NODE-JOB-0022](#NODE-JOB-0022)): G2 is unchanged, a queued job has no
outer transaction.

## 4. Idempotency

<a id="idempotency"></a><a id="NODE-JOB-0004"></a>**NODE-JOB-0004** — **Idempotency key** = `(namespace, origin.scope,
origin.producer, origin.key, origin.generation)`, plus `payload_hash` = SHA-256 of **RFC 8785 (JCS)** of the parsed
`payload`, **computed by the node** (shared KAT `jcs_kat.json`). Same key + same hash ⇒ `200` with the job's current
snapshot; different hash ⇒ `409 IDEMPOTENCY_MISMATCH` carrying the existing `uid`; lower generation live ⇒
`409 PREVIOUS_GENERATION_LIVE` with its `uid`. `generation` increments on operator requeue, or on a door-A post that
[NODE-JOB-0022](#NODE-JOB-0022) makes a first post (the one rule of that moment). A cancel by origin may
create a **tombstone** under the key ([NODE-JOB-0007](#NODE-JOB-0007), bounded by [NODE-JOB-0011](#NODE-JOB-0011)). A client
sends a stable `scope` (e.g. `"<database uuid>:<legal entity id>"`) matching its own unique outbox key. A mismatch
means "the node holds a job under this key", never "dead".

## 5. Routes

<a id="routes"></a>

| Route | Scope | Purpose |
|---|---|---|
| `GET /v1/info` | read | api version, `store_id`, `incarnation`, `restore_epoch`, both `head_seq`s, granted chains with lanes, tokens, fee_recipient, profile, state, lane `journal_max` |
| `POST /v1/jobs` | submit | accept ≤ 50 jobs, per-item results |
| `GET /v1/jobs/{uid}` | read | one job snapshot (own namespace only, else 404) |
| `POST /v1/jobs/{uid}/request-auth` | submit | attach a depositor's request authorization to a waiting pool step 2 (own namespace only, else 404; [NODE-JOB-0035](#NODE-JOB-0035)); SPECIFIED |
| `GET /v1/pool/{chain_key}/{token}/{view}?from=&count=&block_hash=&read_id=` | read | one page of a pool view from state at one block, later pages by `read_id` ([indexer-feeds.md](indexer-feeds.md#pqz-pool-rows)); SPECIFIED |
| `POST /v1/jobs/{uid}/cancel`, `POST /v1/jobs/cancel` (`{"origin": {…}, "chain_key", "valid_until"}`) | submit | [cancel](#cancel) |
| `GET /v1/jobs?cursor=&limit=&wait=` (`limit` ≤ 500) | read | jobs change feed ([indexer-feeds.md#feeds](indexer-feeds.md#feeds)) |
| `GET /v1/events?cursor=&limit=&wait=` | read | events feed ([indexer-feeds.md#event-items](indexer-feeds.md#event-items)) |
| `GET/PUT /v1/watch/{chain_key}` | read / submit | namespace's receiving wallets (full replace) |
| `GET/PUT /v1/tokens/{chain_key}` | read / submit | namespace's token subset (full replace; ∩ node registry incl. `chain_contract` rows; unknown ones listed in the response as `missing`) |
| planned: `POST /v1/snapshots {chain, token, block, policy}` → `{id}`; `GET /v1/snapshots/{id}` → `{state, root, total, leaf_count, policy_hash}`; `GET …/{id}/leaves`; `GET …/{id}/proof?account=` | submit / read | deterministic Merkle snapshot of a token at a final block ([indexer-feeds.md#snapshots](indexer-feeds.md#snapshots)), namespace-scoped |

### <a id="post-v1jobs"></a>5.1 `POST /v1/jobs`

```json
{"jobs": [{
  "origin": {"scope": "6f1c…:1", "producer": "payment.request", "key": "0x8d…", "generation": 0},
  "client_ref": "erp:1234", "chain_key": "evm:22779", "kind": "metatx",
  "payload": {"op": {"entry": "mtxUnwrap", "contract": "token", "token": "0x…",
                     "envelope": {"from": "0x…", "batch": "7", "nonce": "0", "validUntil": "1790000300", "mode": 1,
                                  "relayer": "0x…", "fee": "0", "feeRecipient": "0x0000000000000000000000000000000000000000"},
                     "args": {"wrapped": "100", "recipient": "0x…", "minOut": "99"}, "signature": "0x…"}},
  "bus": {"scope": "restricted", "private_window_secs": 120}}]}
```

| Field | Rule |
|---|---|
| `origin.scope` | Client-chosen, stable: e.g. `"<database uuid>:<legal entity id>"` |
| `origin.producer` | Business object type that produced the job (e.g. `payment.request`, `purchase.tender`) |
| `origin.key` | Natural key of the business event (e.g. the payment `entryRef`, `invoice:42:attempt:1`) |
| `origin.generation` | `0` initially; `+1` on an operator requeue of a dead job, or on a door-A post that [NODE-JOB-0022](#NODE-JOB-0022) makes a first post |
| `client_ref` | Echoed in feeds; for the client's own lookup |
| `kind` | below |
| `payload.digest` / `op.digest` | Optional; if present must equal the node's digest, never the key. `POST /v1/ops` takes only the families whose node computes the digest (Soroban today; the others `FAMILY_NOT_SUPPORTED`, [gateway.md](gateway.md#routes)) |
| `bus.scope` | `restricted` (own lanes only; default), `open` (admitted peers after the window), `public` (also the open mesh) ([NODE-MESH-0015](mesh.md#NODE-MESH-0015)) |

Payload by kind:

| Kind | Payload |
|---|---|
| `metatx` | One named entry of an address struct: `{op: {entry, contract, token, envelope, args, signature}}` ([named entries](#named-entries)): since the `ua*` / `mtx*` merge only the entries the call table lists for `metatx` ([CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030)): the wraps (`mtxWrap`, `mtxWrapLeg`, `mtxAddReserve`, `mtxWrapToUA`, `mtxWrapShield`), `SmartKeyAccount`'s own entries, the DEX's outside-leg `mtxCancelOrders` / `mtxInvalidateNonces`, the two Zether owner statements; the node builds the calldata and the typed digest from the one parse. A token transfer or payment is a `ua_metatx` job: a `metatx` job with a `MetaTransfer` struct is refused `OP_KIND_MISMATCH` by name (no token has that entry). `uint256` as decimal strings; addresses lowercase. Idempotency and the mesh `intent_id` are the typed digest; one `(from, batch, nonce)` lane space spans every entry and the struct. Hex is refused on every kind (`HEX_DATA_REFUSED`, [NODE-JOB-0020](#NODE-JOB-0020)). `payee_fee` on a job is `dead` (`PAYEE_FEE_REFUSED`, on every family: the other families have no payee-fee entry), never relayed without it: the payee fee is the entry `mtxPayWithPayeeFee` ([sponsorship.md#payee-fee](sponsorship.md#payee-fee)); its name before the payee-fee rename (owner 2026-11-12, [CTR-MTX-0086](../contracts/metatx.md#CTR-MTX-0086)), `receiver_fee`, is refused by name (`RECEIVER_FEE_REFUSED`, naming `payee_fee`) |
| `signed_op` | `{op: {op_kind: "call"\|"transfer", function?, payload: "0x<exact signed bytes>", signature, public_key, auth_kind: "wallet"\|"passkey", extra: {…native params}}}`; `from`, lane, nonce, `valid_until`, relayer are decoded from `payload` (non-EVM `MetaCall`/`MetaTransfer`, [NET-ALL-0026](../networks/README.md#NET-ALL-0026)); as built `op_kind: "pay"` over `MetaOp` v1. Soroban names its `payload` and never takes these bytes: [Soroban `signed_op`](#soroban-signed-op) |
| `call` | A plain entry, no typed struct of its own: `{op: {entry, token, args, validUntil}}` (`token` = the target; `SmartKeyAccountFactory.deploy`, the registry's writes, the DEX's settlement entries, `mtxExecuteAsOwner`), every argument named JSON; the signature, if any, is one of the `args`; entry and target must match the [call table](#call-table); no native value |
| `ua_metatx` (EVM outbox path **BUILT**, node-ua-jobs 2026-10-30, the merged entries ua-mtx-merge T14; Soroban **BUILT**, [its own form](#soroban-ua-metatx-jobs); the rest SPECIFIED; `kind = ua_metatx`) | A merged named entry (a `UA*` struct, every token, mandate-wallet and router entry but the address ones above): `{op: {entry, contract, token, envelope, args, auth}}` with `auth` the `UASig` object `{keyData, signature, members: [{index, members, sig}]}` ([named entries](#named-entries)); a native id (an address zero-padded) signs with its own key, `auth.signature` alone. Or a transfer on ids: `{token, contract?, struct: "transfer", m: WireUAMetaTransfer, auth}` (the 11 fields, `from` / `to` as bytes32; `metatx`, `signature`, `salt` / `meta` refused), relayed as `mtxExecuteTransfer` (any `entryRef`, no `PayMeta`: a pay with its metadata is the entry `mtxPay`). Same lifecycle as `metatx`; idempotency on `(chain, token, from, batch, nonce)`; digest = the typed digest the node computes. Built: relayed on a registered token; an all-native job runs at `registry() == 0`, a derived `from` or `to` needs the token's UA ledger (`registry() ≠ 0`, else `FEATURE_UNSUPPORTED`; step 7a); the kind and registration are the exact call's simulation; a refused simulation is `consumed` when `mtxNonce(from, batch)` has passed the nonce. Not built: the record cache ([gateway.md](gateway.md#ua-cache)); mesh `evm.ua_meta_tx` is built for a native `from` ([NODE-MESH-0018](mesh.md#NODE-MESH-0018)). **Soroban (BUILT, UA-Soroban T9; [NET-SOR-0023](../networks/soroban.md#NET-SOR-0023)):** `{op: {contract, function, args, auth?, valid_until?}}` by named fields ([Soroban `ua_metatx` jobs](#soroban-ua-metatx-jobs)), no `op.kind`; `op.valid_until` is optional and never read (the signed argument decides, [NET-SOR-0015](../networks/soroban.md#NET-SOR-0015)); `function` is allow-listed per contract class (token `ua_transfer`, `ua_pay`, `ua_pay_meta`, `ua_burn`, `ua_cancel_nonce`; router `ua_relay`; DEX `settle`, `ua_cancel`; mandate `mtx_set_mandate`, `mtx_set_payee`, `mtx_revoke`, `mtx_withdraw`, `mtx_mandate_pay`) with the exact arity; a lane-bound `relayer` gets one `SourceAccount` entry rooted at the call and any other recorded `SourceAccount` entry fails the job; a payee, destination or mandate delegate that is the router or the executor is refused; a delegate job refused `StaleEpoch` returns the signed and the current epoch, the client re-signs; the digest is recomputed and is the job id; archived entries are restored within `params.max_deposit_per_job` (stroops; absent = none) |
| `pqz_call` (SPECIFIED; private chain only) | **Direct open calls only**: `{chain, contract, selector ∈ {mtxConfidentialTransfer, mtxUnshield, mtxRollOver}, calldata}` to a configured PQZ token (direct `mtxShield` moves the caller's public units into the pool and `mtxWrapShield` pulls the caller's underlying: neither is a node job; `mtxRollOver` and `mtxPrepareAcc` are allowlisted self-calls too, so a keeper may call them directly or relay them as ordinary `metatx` jobs, owner 2026-10-20); stored like `call`: `digest` NULL, `call_hash` set |
| PQZ and Zether ops | **No new kind** ([CTR-PQZ-0015](../contracts/pq-zero-knowledge.md#CTR-PQZ-0015)): every envelope op is a named entry, `metatx` or `ua_metatx`, `contract` = `pqz` or `zether`, the explicit struct as JSON in `args` ([named entries](#named-entries)); `pqzAuth`, `ownerSig` are `UASig` objects in `args`, unsigned by the envelope; outer fee `NONE`/`FIXED` only; never batched, never on the mesh; the job submission's body cap ([NODE-GW-0008](gateway.md#NODE-GW-0008)), one dependent pool group's [NODE-JOB-0032](#NODE-JOB-0032)'s |

<a id="paymeta-relayfee-jobs"></a>**Pay-meta and relay-fee jobs ([CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026), [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027); BUILT, metatx-split T17).** No new job kind.
- *EVM* (pay-meta-tax spec §7.1; BUILT, ua-mtx-merge T42, `payNo` / `save` T83): a pay is a named entry on a `ua_metatx`
  job, `{op: {entry: "mtxPay" | "mtxPayWithPayeeFee" | "mtxPayWithTax", contract, token, envelope?, args: {…, meta}, auth}}`
  ([named entries](#named-entries)), `meta` = `{salt, payNo, save, schema, body}`: `payNo` a `bytes32` (absent 0), `save` a
  bool (absent false), `body` named per schema (0 absent, 1 `{note}`, 2 `{creditorRef, dueDate}`, 3 `{chainId, target,
  callHash}`, 4 `{ciphertext}` hex); the node builds the bytes, a hex `body` or the old `salt` + hex `meta` job is
  `HEX_ARGS_REFUSED`, `mtxPayMeta` by name `ENTRY_RETIRED`. Before any read or simulation: `PAY_META_SHAPE` (a zero salt,
  `schema == 0` and a non-empty body disagree, `save` without a `payNo`), `PAY_META_MISMATCH` (`entryRef ≠ metaPayId(meta)`,
  the tag `scaas.pay.meta.v3`) and `PAY_META_TOO_LONG` (the body above `max_pay_meta_bytes`, chain `params`, default 2,048).
  The lane is the signer's own `(from, batch)`, any nonce (O3): no `payLane` check. A relay-fee job is the named entry
  `mtxRelayFee` with `call`: `{entry: "mtxRelayFee", contract, token: <fee token>, args: {from, payee, value, batch, nonce,
  validUntil, relayer: <router>}, call: {entry, contract, token, envelope, args, auth | signature}, auth}`, `from` and `payee`
  as ids, on the payer's own lane (O4); `target` and `callDataHash` come from `call` (in `args` they are refused). The node
  builds the inner calldata from `call` and sends the router's `relay(target, callData, token, from, payee, value, batch,
  nonce, validUntil, auth)` to `args.relayer`, which must be `params.relay_fee.router`; a hex call is refused; a `call` naming
  `mtxRelayFee` is refused `BAD_PAYLOAD` by its `entry`, before its body is parsed (no nesting); the payee is
  never `pad(executor)`, open mode `payee = pad(router)`. A PQZ debit (a row taking the verdict last) as `call` is refused
  `BAD_PAYLOAD: a PQZ debit (<entry>) is no relay fee's call` at parse, zero sends: the node rebuilds its verdict after the payer
  hashed the call (`callDataHash`), so the combination is not supported; the debit is its own job (Fable review of ua-mtx-merge
  E N-4; BUILT, `typed::tests::relay_fee_call_object`).
- *EVM, the fee covers the quote.* After the simulation, a relay fee that reaches this lane (open mode or bound to it), on a
  token whose fee rule sets `convert = true` ([NODE-JOB-0037](#NODE-JOB-0037)), must be worth, at its `rate`, at least the quote: the gas limit × the job's **fee ceiling**
  (`FEE_HEADROOM` = 2 × the max fee per gas of its first send) + 2 × the L1 data fee on an OP-stack chain
  (`params.l1_fee = "op-stack"`: `GasPriceOracle.getL1Fee` of the signed transaction at `0x420…0F`; an oracle that does not
  answer refuses the job). Below the quote ⇒ `RELAY_FEE_REFUSED`, nothing sent, the job `queued` (the quote follows the fees
  of the moment: a retry, never a kill). The price is judged last: a debit's verdict is asked for before it, since the quote
  is taken from the simulation's gas, and the simulation needs the verdict; an underpaid job costs the verifier one proof
  check. Every replacement of a stuck send stays at or under the ceiling; at it the lane
  waits, and an expired job's nonce is gap-filled at the operator's cap (the gap-fill runs no job). After a restart a tracked
  priced job is re-checked at its tracked transaction's max fee (now its ceiling) before it is ever re-signed; uncovered,
  unknown, or on an OP-stack chain ⇒ gap-fill only. No conversion (no table, `default` without it, or `convert = false`)
  ⇒ no check for a native payer. A derived payer (a UA, PQ kinds included) is accepted only when its token resolves (token
  table, else `default`) to a `rate` and `convert = true`; otherwise (no fee file, no `rate`, or `convert = false`) it is
  refused `RELAY_FEE_REFUSED`, terminal, the message naming which is missing: its verify gas depends on its kind (owner
  2026-12-04, EVM and Hedera, kept until per-job fee enforcement is built). A sponsored fee (bound elsewhere)
  is not priced. The generic lane runner
  (Hedera) refuses a priced job on an OP-stack chain (it signs once and does not price the L1 fee).
- *EVM, the payer is held* (review I2). While a relay-fee job of payer S (its id) is in
  flight on a token, no lane signs another job of S on that token (`ua_metatx`, `metatx`, another relay-fee job of S), and
  a relay-fee job of S waits while any job of S is in flight: `queued` with `SUBJECT_HELD`, retried later. Other ways to
  lower S's balance (a DEX leg, `mtxWrap`, a plain ERC-20 transfer, another relayer's send) are the recorded residual.
- *Other families.* The same `signed_op` job; `op.kind` is absent (a plain pay), `"pay_meta"` (`op.salt`, `op.meta` hex) or
  `"relay_fee"` (per-family fields, `op.extra`). Any other `op.kind`, including a non-string, is refused; a plain pay that carries
  `salt` / `meta` is refused; a plain pay or pay-meta whose recipient is the router, marker or executor is refused.
- *Config* (`[chains.params]` in `node.toml`): `relay_fee = { router, relay_bound_payee (default false) }` (NEAR adds
  `executor` and `targets`, Algorand `targets`; EVM `l1_fee = "op-stack"`, any other value a startup error),
  `max_pay_meta_bytes`. The fee settings of each token live in the fee file ([NODE-JOB-0037](#NODE-JOB-0037)), never in
  `node.toml`. An unparsable `router` or key is a startup error. A bound-payee fee (not the node's lane) is refused unless
  `relay_bound_payee = true`, then relayed as a sponsored job. A fee bound to another lane of this node, claimed
  by this one, is that lane's to send and goes back to `queued` for it, on every family. The lane that claimed
  it passes over it in its own polls for 60 s, then looks again, and goes on at once with the job behind it;
  the other lane's polls still hand the job out. That hold is by lane and in memory. One bound to no lane of
  the node stays under the sentence before (BUILT on branch `node-sui-epoch`, UNAUDITED; tests `adapter::tests::{a_fee_bound_to_another_lane_goes_back_for_it,
  a_job_of_another_lane_does_not_stall_this_one}`).
- *NEAR* ([near.md](../networks/near.md#relayer)). `network` = the genesis hash in base58; `payload` = hex of label ‖ Borsh
  `MetaOp`, `signature` = hex Borsh(`Auth`); a relay fee adds `op.extra.call`, `op.extra.route` (`wrapper` | `router`); the
  node sets `target_gas` / `target_deposit` from the target's view. Keys `relay_fee.targets = { "<account>" = ["method", …] }`
  (strict, per method) and `params.dex`; a fee file `rate` is yoctoNEAR per base unit. Every
  payment, wrapped op, target op, DEX order and leg and mandate expiry must be valid ≥ 120 s ([NET-NEAR-0026](../networks/near.md#NET-NEAR-0026)).
  A router job is followed while in flight: past the entry's deadline the relaying lane sends `relay_timeout` (`wait_until
  = INCLUDED`, retried every 120 s) and the job is reported `reverted` ("refunded", the payer not charged) 3,600 s past the
  deadline even while anyone's later `relay_timeout` can still refund the entry. The node reads the action fees from
  `EXPERIMENTAL_protocol_config` at start and refuses to start without them, refuses a chain whose implicit-account
  transfer costs more than the contracts' `IMPLICIT_TRANSFER_GAS` (11 Tgas, read back from the router's and the DEX's
  `implicit_transfer_gas()`), and needs an RPC with `max_gas_burnt_view` ≥ 300 Tgas ([NET-NEAR-0021](../networks/near.md#NET-NEAR-0021),
  [NET-NEAR-0022](../networks/near.md#NET-NEAR-0022)). Quote = prepaid gas × the node's gas price + deposits (+ one
  `relay_timeout` for a router job, [NET-NEAR-0023](../networks/near.md#NET-NEAR-0023)). The adapter logs a subject's key set
  per token for key-op jobs. Events: one non-final transaction to a watched token, router or DEX stops the chain's
  NEAR event feed until it is final (a NEP-519 yield holds it ≈ 200 blocks, re-yieldable): an accepted risk until the
  indexer fix ([near.md limitations](../networks/near.md#limitations)).
- *Algorand* ([algorand.md](../networks/algorand.md#relayer)). `network` = the genesis hash in base64; `payload` = hex of
  label ‖ ARC-4 `MetaOp`, `signature` = hex of the entry's `auth`; a relay fee adds `op.extra.call` and the target's
  `accounts`, `apps`, `boxes`, `carries` (other keys refused). Keys `params.account_app` (required), `mandate_app`,
  `dex_app`, `relayfee_app` (`relay_fee.router` is refused with a pointer to it), `algod_token_env` and
  `relay_fee.targets = { "<app id>" = ["method(args)ret", …] }` (ARC-4 selectors); a fee file `rate` is µALGO per base unit. The check is algod `simulate`: a discovery run with the extra opcode budget the group can still
  gain, then the exact group on its own budget, one bare budget call appended per "dynamic cost budget exceeded" up to 16
  transactions ([NET-ALG-0017](../networks/algorand.md#NET-ALG-0017)). Quote = the group's fee + its exact MBR payments, no
  resend term; a refused group costs nothing. There is no refund, so `op_consumed` answers for every job kind.
- *Job errors:* `CALL_TARGET_REFUSED` (not the configured router), `TOKEN_NOT_SERVED`, `RELAY_FEE_SHAPE` (the payee is the executor;
  the `RelayFee` struct signs everything else), `RELAY_FEE_REFUSED` (bound elsewhere; EVM: below the quote at the token's
  `rate` (retried), a derived payer on a token without a `rate` and `convert = true`, or an OP-stack chain whose oracle does
  not answer),
  `SUBJECT_HELD` (EVM: retried), `PAYEE_REFUSED` (EVM: a `UAMetaTransfer` to the
  relay-fee router or its executor), `PAY_META_SHAPE`, `PAY_META_MISMATCH`, `PAY_META_TOO_LONG` (EVM, above),
  `FEATURE_UNSUPPORTED` (EVM: a derived side while the token's UA ledger is off), `BAD_PAYLOAD`; TON also
  `RELAY_CALL_REFUSED` (the relayed call would fail on its target by the getters: envelope, owner, deadline, relayer,
  executor, target code, lane nonce, signature, set_key record, a passkey signature (not relayed until the node checks
  P-256); or it is a no-op: a revoke of an already revoked Mandate, refused so the payer does not pay for nothing, owner
  rulings list item 6; reported as `simulation: RELAY_CALL_REFUSED: …`, [ton.md](../networks/ton.md#paymeta-relayfee)).
- *Indexer:* `PaymentMeta` and `RelayFeePaid` are never rows of their own; they enrich the `PaymentSettled` of the expected token
  in the same transaction with the same `(from, entry_ref)` (TON: `from` via the message's `MetaTransactionExecuted`) and
  `amount`; without a settlement they prove nothing. A `PaymentMeta` with more than one ref is rejected. EVM: the UA ledger's
  `UAPaymentSettled` / `UAMetaTransactionExecuted` are `PaymentSettled` / `MetaTransactionExecuted` rows: a native id is its
  address; a derived UA is `UA_POOL` (the ERC-20 holder of every UA balance, as the chain's own `Transfer`s show it) with the
  bytes32 id in `from_ua` / `to_ua` (`relay_payee_ua` for a derived payee), because the client's ingest takes 20-byte
  addresses only on EVM (fix 1, review C1). Joins compare the ids (`*_ua` when present), never `UA_POOL`.

`payload` is exactly what every adapter `build` consumes. A W3C `traceparent` header applies to every item of the batch ([NODE-OPS-0009](ops.md#NODE-OPS-0009)).

<a id="NODE-JOB-0037"></a>**NODE-JOB-0037** — **Relay-fee settings per token, in a fee file: an operator rate, never a market price**
(owner rulings 2026-12-04). Status: the file, its shape and every refusal at load **BUILT**; the conversion check **BUILT**
on the families that compute a quote; the enforcement of `enabled`, `charge`, `min_amount`, `amount` and of the
per-function entries **PLANNED**, except for the pool entries, where it is **SPECIFIED** with the pool round
([NODE-JOB-0030](#pool-fee-rule), owner 2026-12-25). **UNAUDITED.**

- *Where.* `node.toml` names the file once, `fee_file = "node.fee.toml"` (a relative path resolves from `node.toml`'s
  directory; example [`node.fee.example.toml`](../../scaas-node/node.fee.example.toml)). The file holds, per chain key
  (`chain_key`: `evm:22779`, `near:<genesis hash>`, …), `relay_fee` tables only: `["<chain key>".relay_fee."<token>"]`,
  `["<chain key>".relay_fee.default]` and their `functions."<function>"` tables. Everything else stays in `node.toml`:
  `relay_fee.router`, `relay_bound_payee`, NEAR `executor`, `targets`, the Algorand app ids, `l1_fee`. No fee file:
  every token has the built-in rule. A token table names a token the chain serves (its `tokens`) on every family with
  that static list; EVM and Hedera have none (the registered list is the client's, refreshed at run time), so there a
  table for an unregistered token loads and matches no job.
- *Shape, one on every family.* A token's table is keyed by the token's id on its family (an EVM address, a NEAR account,
  an Algorand app id, a Soroban contract, a TON master, a Solana mint, a Move or Cosmos address); `default` is the table of
  every token without its own. Each table, and each `functions."<function>"` entry under it, takes:
  `enabled` (default true; false = the token, or the function with it, is no fee token: for a pool entry, taken at fee 0
  and refused with a fee above 0, [NODE-JOB-0030](#pool-fee-rule)), `charge` (default false: no fee
  is required, any fee is accepted, 0 too), `convert` (default false), `rate` (native base units per token base unit:
  an integer, a decimal string, or `"<units>/<10^k>"` per 10^k base units; the conversion holds when
  `floor(fee × units / 10^k) >= quote`, so round a rate down), `min_amount` (the smallest fee, in base units),
  `amount` (the fixed fee of a call, a minimum like `min_amount`) and, on EVM and Hedera only, `hidden_fee_ua` (the
  operator's UA a taxed confidential payment's hidden fee is paid to: `0x` and 64 hex digits, not zero; unset by default;
  in a token's table, in `default` or in a function's entry, which inherits it like every field; BUILT,
  `config::tests::tax_hidden_fee_ua_config`; [its use](#taxed-payment-price)). A UA is a hash of its key together with its
  family's tag, so one UA never serves both families: a PQZ UA in `default` refuses every Zether fee leg on each token
  without its own table (`RELAY_FEE_REFUSED`, `dead`), and a Zether UA every PQZ one. Set it in the token's table, or per
  family in the function's entry of `mtxConfidentialPayWithTax` (the two signatures differ). An entry is in one of three states: no fee
  (`charge = false`), a fixed minimum (`charge = true`, `convert = false`, `min_amount` / `amount`), or converted
  (`charge = true`, `convert = true`, `rate`). A rate is the operator's own, never read from a market. The defaults above
  are a token's or `default`'s; an unset field of a `functions` entry takes its token's (or `default`'s) value, so under a
  converting token a free function writes `charge = false, convert = false` (`charge = false` alone keeps the inherited
  `convert = true` and is `RELAY_FEE_CONFIG`).
- *Function key.* EVM: the canonical ABI signature (`name(type,…)`, tuples expanded) of a function of the node's ABI (the
  call table); checked at load. Algorand: the ARC-4 signature `name(args)ret`. The other families: the method name of the
  family's interface (Move `module::function` too), whose existence is not checked at load. A job is priced by its inner
  call's function, the function the relay-fee job pays for (PLANNED).
- *Resolution.* The function's entry under the token, then the token's table, then the function's entry under `default`,
  then `default`, then the built-in rule (`charge = false`, `convert = false`): a token with a table never falls back to
  `default`. A `rate` in `default` applies to every undeclared token's base unit, whatever its decimals: leave
  `convert = false` in `default` unless every such token has the same unit. Reserved keys: `default`, `router`,
  `relay_bound_payee`, `executor`, `targets` and the six old key names (`min_amount`, `min_wei_value`, `min_ton_value`,
  `min_lamports_value`, `min_yocto_value`, `min_microalgo_value`). On NEAR an account literally named one of them (a
  top-level account a localnet may create) cannot have a table of its own; no other family's id grammar admits them.
- *Enforced today.* Only the conversion: after the family's quote, a relay fee that reaches this lane on a token whose rule
  (token table, else `default`) sets `convert = true` must cover the quote at its `rate` (EVM, Hedera, NEAR, TON, Solana
  first-use rent, Algorand); no conversion ⇒ no check, except on EVM and Hedera: a derived payer is refused
  `RELAY_FEE_REFUSED` unless its token has a `rate` and `convert = true` (owner 2026-12-04, until per-job fee enforcement
  is built). A function entry's `convert` is PLANNED
  like the rest of the function rules, except for the taxed payment below.
- <a id="taxed-payment-price"></a>*A taxed confidential payment's price* (BUILT on EVM, `guard.rs` `tax_priced`; UNAUDITED; for PQZ
  [PTX-0040](../superpowers/specs/2026-12-22-pqz-taxed-payment.md#PTX-0040), for Zether
  [ZTX-0031](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0031)). A
  `mtxConfidentialPayWithTax` job of `pqz` or of `zether` is priced from its public words alone; no ciphertext and no opening is read
  ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)), and the verifier's fee of PQZ is never counted. Its rule is the one its
  function's entry resolves to (the function's entry, the token's table, `default`; the two families' functions are two
  entries). The **fee payee** is `args.feePayee` of a PQZ job; a Zether job names no such field: it is the UA of the fee leg's
  key `args.relayFee.yTo`, and a leg whose key is all zero is no fee leg.

  | The job | The rule | What the node does |
  |---|---|---|
  | no fee leg (the fee payee is 0; Zether: the key is all zero) | any | no price is asked: it is relayed, under a converting rule too |
  | a fee leg whose fee payee is not the rule's `hidden_fee_ua` | `hidden_fee_ua` set, converting or not | `RELAY_FEE_REFUSED`, `dead`, zero sends: the fee goes to another UA than this node's |
  | a fee leg | does not convert (`convert = false`, or no `rate`) | no price is asked |
  | a fee leg | converts | what it pays this node, in token base units, is one sum: the envelope's fixed fee when the fee mode is `FIXED` and `feeRecipient` is 0, the lane or the chain's `fee_recipient`; and, when `hidden_fee_ua` is set, `shieldScale()` × (the hidden fee's public floor `args.feeFloor + args.feeRateLo × args.minAmt / 1,000,000`, plus the token's `confidentialFee()` when `args.beneficiaryUA` is that same UA). That sum at the rule's `rate` must reach the quote above; below it `RELAY_FEE_REFUSED`, nothing sent, the job `queued` (the quote follows the fees) |

  Without `hidden_fee_ua` only the envelope's fee counts. `shieldScale()` and `confidentialFee()` are read from the token at
  each pricing, after the token's `kind()` has answered; one that fails, reverts or answers nothing leaves the job `queued`,
  never `dead`: the token has both views, so the answer is the endpoint's (`submit::tests::tax_price_view_unanswered_is_queued`).
  The quote on the generic lane holds no L1 data fee of an OP-stack chain, as a relay fee's there. The taxed payment from
  a pool (`mtxPoolPayWithTax`) is not priced and its two fee fields are not announced (PLANNED, with the node's pool intake:
  the Zether plan's Task P16). Tests: `submit::tests::tax_fee_floor_below_quote_refused`, `tax_fee_floor_scale`,
  `tax_fee_pub_reaches_operator`, `tax_fee_floor_reads_current_min_amt`, `tax_fee_payee_not_operator_refused`,
  `tax_no_fee_leg_relayed_under_converting_rule`, each with its Zether twin `ztax_…`; `tax_relay_ignores_opening`,
  `ztax_relay_ignores_fee_leg`; `tax_fee_floor_rule_rows` (the floors of `vectors/tax/rule.json`, both families); on anvil
  with a real proof, `zether_taxed_payment_on_anvil`.
- *Refusals at load, by name.* `RELAY_FEE_OLD_KEY` (`relay_fee.min_amount`, `min_wei_value`, `min_ton_value`,
  `min_lamports_value`, `min_yocto_value`, `min_microalgo_value`: the shape before this rule), `FEE_KEY_IN_NODE_TOML` (a
  token or `default` table in `node.toml`), `FEE_FILE_MISSING` (the named file cannot be read), `FEE_FILE_UNKNOWN_CHAIN` (a
  chain key `node.toml` does not define), `FEE_FILE_CONFIG` (anything but token, `default` and function tables in the file:
  a key that is no token id of the family, a `node.toml` key such as `targets`, a token the chain does not serve where
  the family has a static list, a file that is no TOML, reported by path and error kind only),
  `RELAY_FEE_NO_RATE` (`convert = true` without a `rate`), `RELAY_FEE_CONFIG` (an unknown field, a malformed value,
  a `hidden_fee_ua` that is not `0x` and 64 hex digits, is 32 zero bytes, or stands on another family than EVM and Hedera,
  `convert = true` with `charge = false`, one token under two spellings, tables without `router` on EVM),
  `RELAY_FEE_CONVERT_UNSUPPORTED` (`convert = true` on a family that computes no quote: Soroban, Cosmos, Sui, Aptos). An
  error inside a merged table names the fee file's path,
  `FEE_FUNCTION_NOT_SIGNATURE` (a bare name or a malformed signature) and `FEE_FUNCTION_UNKNOWN` (an EVM signature no
  function of the node's ABI has, its selector named). Tests: `config::tests::relay_fee_*`, `fee_file_load_and_refusals`,
  `fee_file_keys_are_served_tokens_or_default`,
  `submit::tests::ua_relay_fee_converts_through_the_fee_table`, `rate_is_parsed_from_the_fee_table_or_refused`.

### 5.2 Meta-transaction data

<a id="selector-table"></a><a id="NODE-JOB-0020"></a>**NODE-JOB-0020** — **The node never reads client hex: it builds the call.**
Status: **BUILT** (typed-signing N1, owner Option B, 2026-10-31: explicit named JSON fields per operation instead of opaque
hex blobs; the node builds the XDR / calldata). On EVM and Hedera a job names an entry of the node's table and its fields
([named entries](#named-entries)); the guard allows a selector per contract kind, and nothing else
([call table](#call-table)). `data` / `calldata` as a field of a job, an op, a `metatx` or `m` body, a `call: {calldata}` object, a hex string as `op` or `op.call`, or
`struct = call` is refused by name on every job kind and at the gateway: `HEX_DATA_REFUSED`. A `bytes` field an entry declares
(`Execute.data`, `proof`, `ciphertext`) is a named parameter and passes. The contracts keep the generic `mtxExecute` / `mtxBatch` (on ids
since the merge) and their `mtxSelectors()` for other callers (owner 2026-10-31); the node relays no hex through them.

Non-EVM families: the node keeps per registered contract the `mtx_` entries it relays (`function`,
[NET-ALL-0027](../networks/README.md#NET-ALL-0027)); a `signed_op` naming another function ⇒ `422 SELECTOR_NOT_ALLOWED`, and
the breaker counts per `(from, function)`.

No role function (mint, rate administration, guardian) is an entry, so a role holder never calls one through a token: it
acts through its own contract ([NODE-JOB-0019](#NODE-JOB-0019)), or as a UA through the chain's `GovernanceRouter`, whose typed
`mtx<Op>` entries (one per operation since the merge) are rows of contract kind `gov_router` ([NODE-JOB-0019](#NODE-JOB-0019)); `GrantTerms` is a nested
named struct (`NESTED`, one level), and `terms` sent as a blob is `422 BAD_PAYLOAD`. No governance operation of a governed contract
is a row of any kind: its allow-list (`mtxSelectors()`, `_uaAllowed`) holds none ([CTR-GOV-0015](../decisions/CTR-GOV-0015.md)). Why: a fixed table is a node release per operation, and hex a
client built is what the lane would sign; the owner chose the release. Not built: pricing by the decoded call, the breaker per
`(from, selector)`.

### <a id="named-entries"></a><a id="metatx-entries"></a>5.3 Named entries

Status: **BUILT** (typed-signing N1, `scaas-node/src/typed.rs`). One table: every row is an entry, its struct and its arguments in
order. `typed_ops_kat_every_entry` pins the rows against [`smartcontracts/vectors/typed/typed_ops.json`](../../smartcontracts/vectors/typed/typed_ops.json):
encodeType, struct hash, digest, selector, calldata. Whoever reads this API next (an ERP backend, a payment service) builds this
JSON; the struct names are the vector file's keys.

```json
{"entry": "mtxUnwrap", "contract": "token", "token": "0x…",
 "envelope": {"from": "0x…", "batch": "7", "nonce": "0", "validUntil": "1790000300", "mode": 1, "relayer": "0x…", "fee": "0",
              "feeRecipient": "0x…"},
 "args": {"wrapped": "100", "recipient": "0x…", "minOut": "99"},
 "signature": "0x…"}
```

| Key | Rule |
|---|---|
| `entry` | The contract function: `mtxUnwrap`, `mtxUnshield`, … |
| `contract` | The target's kind: `token`, `zether`, `pqz`, `wallet`, `account`, `dex`, `registry`, `factory`, `gov_router`, `pqchat`. Names the rule and the EIP-712 domain (`SCaaS MetaToken`, `SCaaS ZetherToken`, `SCaaS PqzToken`, `SCaaS MandateWallet`, `SCaaS SmartKeyAccount`, `SCaaS Dex`). May be left out when the entry exists on one kind. On a `token` / `zether` / `pqz` row the name must be the token's own kind: the guard reads the token's `eip712Domain().name` once (an immutable of its kind, kept) and refuses another `CONTRACT_KIND_MISMATCH` (`dead`, zero sends; unreadable: back in the queue), so the node's digest domain is always the token's (Fable review of ua-mtx-merge E N-6; BUILT, `guard::tests::the_op_contract_is_the_token_domain_kind`). The same holds for a transfer struct job's `contract` (absent = `token`) and for a relay fee, whose payer signs in the fee token's domain (Fable recheck 2 P3-1; `submit::tests::a_transfer_and_a_relay_fee_name_the_token_kind`). **Operator note:** a job with a wrong `contract` on a token, accepted before, is now `CONTRACT_KIND_MISMATCH` (`dead`, or `consumed` if its nonce was spent) |
| `struct` | Only when an entry has two rows on a kind (`ENTRY_AMBIGUOUS`): `CancelUAOrder` / `CancelUAWrapOrder`, `UARollOverSigned` / `ZetherRollOver`, `UASetRollOverMode` / `ZetherSetRollOverMode`, `CancelDexOrder` / `mtxCancelOrders` |
| `token` | The call's target; a `UARelayFee`'s fee token; a wrap order's wrapper |
| `envelope` | `from` + `batch`, `nonce`, `validUntil`, `mode`, `relayer`, `fee`, `feeRecipient`, on every entry whose struct ends with them (`UAEnvelope`, `from` an id; `Envelope`, `from` an address, on the address entries); exactly these keys |
| `args` | The struct's other fields under their struct names, plus what the entry takes unsigned; exactly these keys, nested structs as objects, arrays as arrays. An entry with no envelope has its whole struct here |
| `signature` | Hex, an address entry that takes `bytes` (the wraps, `SmartKeyAccount`'s `mtxCancelNonce`, the DEX's outside-leg cancel and invalidation) |
| `auth` | The object: `UASig` `{keyData, signature, members: [{index, members: [{index, sig}], sig}]}` on a merged entry and the Zether owner statements ([below](#member-sig-shape)), `AccountSig` `{keyIndex, proof, signature}` on the account's own entries; a `bls12381-multi` group's `UASig` `{signature, signers}` ([below](#bls-multi-sig-shape)) |
| `validUntil` | Job deadline, decimal string: required when nothing else gives one (an owner rollover, `mtxCancelOrders`, a plain entry without its own). It narrows a deadline the chain enforces, never extends it: the node sends the job until the minimum. Past it the job is sent no more and ends ([NODE-LANE-0009](submit-lanes.md#expiry-deadline)): as expired when the latest block is past the deadline its bytes sign, else `dead` `SEND_WINDOW_CLOSED`, that deadline named, the signed bytes still valid (BUILT for the EVM and Hedera lanes). A cancel has none, so there it stands alone (else the order's) |

<a id="member-sig-shape"></a>**A slot of `MemberSig` (operators: the job shape changed, EVM, branch `msig-nested`, [CTR-UA-0038](../contracts/accounts.md#CTR-UA-0038)).** An `msig` slot in EVM job JSON, `pop`, `sig`, `auth`, `pqzAuth`, `ownerSig`, `memberSig`, is
`{index, members, sig}`, no longer `{index, keyData, sig}`: a signing member `{"index": 1, "members": [], "sig": "0x…"}`, an `msig` member `{"index": 0, "members": [{"index": 0, "sig": "0x…"}], "sig": "0x"}`.
A job in the old shape is refused `BAD_PAYLOAD: …keyData: unknown field`. Every selector holding `MemberSig` moved with it, so a client on the old ABI must update with the node. The decode is bounded by the type: two levels, no field `members` on an inner slot; and by
16 slots at each level, `BAD_PAYLOAD: …: more than 16 slots`, checked before an element is read. The node builds the calldata from these fields, so overlapping offsets, which make the registry copy far more than the calldata holds before its first index check, cannot leave
it from a named job. Soroban jobs keep `{index, key_data, sig}` until that family's round.

<a id="msig-version-tag"></a>**An `msig`'s version tag (operators and integrators: the job shape is unchanged, its content is not; EVM BUILT,
UNAUDITED; [CTR-UA-0074](../contracts/accounts.md#CTR-UA-0074), Change 2026-11-26, A-4 of the Fable fix check).** Wherever a job carries an
`msig`'s `UASig` (`auth`, `sig`, `payerSig`, …), its `signature` is that `msig`'s structure version tag: `"0x"` at version 0, and from
its first `updateMsig` on the version as exactly 8 bytes big-endian (`"0x0000000000000001"` at version 1); an `msig` member slot's
`sig` carries that member's own tag the same way. The signer reads `msigStateOf(ua).version` at signing time (each `msig` member's
too); a `ua-rs` `UaSigRequest` names it in every `current` row, `{ua, keyData, enabled, version}`, and a row without `version` no longer
parses. The registry accepts the current version's tag only, so a consumer that keeps sending `signature: "0x"` for an `msig` works
until its first `updateMsig` and is `UAUnauthorized` at simulation from then on (refused, nothing sent), and a job signed before an
update is refused after it: re-sign it with the new tag. The node passes the bytes on and does not read the version; a replica copy of
a PqChat or PqVault record carries the replica registry's tag ([A replica's copy](../contracts/accounts.md#msig-replica-copy)).

<a id="bls-multi-sig-shape"></a>**A `bls12381-multi` (`0x0121`) `UASig` (operators: a new job shape, BUILT `d02f07d32`;
[CTR-UA-0050](../contracts/accounts.md#CTR-UA-0050)).** Wherever a job carries a `UASig` (`auth`, `sig`, `payerSig`, …), a group's is
`{"signature": "0x" + σ (128 bytes, G1, EIP-2537), "signers": [i, …]}`, nothing else: the node checks `signers` first (1 to 64 JSON
integers, strictly increasing, each `< 64`; `< n` is the chain's check), then `signature`, and builds `UASig{keyData: "", signature:
σ ‖ uint256(bitmap), members: []}` itself. The packed 160 bytes beside `signers` are `HEX_ARGS_REFUSED`; another length, a missing
or unknown field, an unsorted, duplicate, empty or too long list, or an index ≥ 64 is `BAD_PAYLOAD` naming the path; each before
any send. A `UASig` without `signers` is every other kind's, unchanged (the node cannot tell a group's id without a chain
read; a packed 160-byte object there reaches the chain, which verifies it). A group as an `msig` member names its slot the
same way: `MemberSig` `{index, members, sig: σ, signers}`, `InnerSig` `{index, sig: σ, signers}`, the node packing `sig`
(Fable build review B2). The registry row `registerBlsMulti` takes the group by name:
`key: {aggKey, threshold, members: [{key, weight}]}` (at most 64 members), `attrs`, `pop`, `pqzPop`. Soroban refuses `0x0121` until
the `ua-soroban` round (`UAKindUnknown`, nothing sent).

Values: `uint` as canonical decimal strings (`uint8`, `uint16`, `uint32` may be JSON numbers), addresses `0x` + 20 bytes, `bytes32` /
`bytes16` `0x` + exact length, `bytes` `0x`-hex, `bool` as JSON, `int8` (a `PqChat` vote) a JSON number. Anything else is `BAD_PAYLOAD` naming the path. An unbound `relayer` /
`feeRecipient` is normalized ([NODE-LANE-0010](submit-lanes.md#NODE-LANE-0010)) and hashed as 0, as `MetaTxLib.canon`.

| Kind | Entries |
|---|---|
| Base, every token | `mtxCancelNonce` (`UACancelNonce`, also `wallet`, `gov_router`; `args.lane`), `mtxBurn` |
| Wrapped | `mtxWrap`, `mtxWrapLeg`, `mtxAddReserve`, `mtxWrapToUA` (an `Envelope`, `signature`); `mtxUnwrap`, `mtxUnwrapLeg`, `mtxUnwrapToUA` (a `UAEnvelope`, `auth`) |
| Orders | `mtxWrapOrder` (`token` = wrapper; `args` = the whole `UAWrapOrder` + `underlying`; the digest is in the **underlying's** domain), `mtxCancelOrder` (`args.order`; `CancelUAOrder` / `CancelUAWrapOrder`), `mtxInvalidateNonces` (`token`: `UAInvalidateNonces`, `from` an id; `dex`: `InvalidateNonces`, `from` an address; `args`: `from`, `batch`, `minNonce`), `mtxCancelOrders` on `dex` |
| Pays ([above](#paymeta-relayfee-jobs)) | `mtxPay` (the envelope; `args`: `to`, `value`, `entryRef`, `meta`), `mtxPayWithPayeeFee` (`args`: `payment` (the `UAMetaTransfer`), `payerSig` (`UASig`), `fee`, `feeRecipient`, `validUntil`, `meta`; `auth` is the payee's), `mtxPayWithTax` (kinds 8–13; `args`: `payment`, `taxMode`, `tax`, `meta`; `auth` is the payer's) |
| Zether (`zether`) | `mtxShield`, `mtxWrapShield` (an `Envelope`, `signature`), `mtxRollOver`, `mtxConfidentialTransferSingle`, `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact`, `mtxUnshield`, `mtxUnshieldUnwrap`, `mtxRollOverSigned` / `mtxSetRollOverMode` (`UARollOverSigned` / `UASetRollOverMode` with an envelope and `args.ownerSig`, or the owner statements `ZetherRollOver` / `ZetherSetRollOverMode`, no envelope, a `metatx` job), `mtxRollOverBatch`; the taxed payment `mtxConfidentialPayWithTax` (row `UAZetherPayWithTax`, on kinds 10 and 11 alone; BUILT, UNAUDITED: `args.args` names every field of the contract's `ZetherTaxPay` in Solidity's spelling, the legs `net`, `tax` and `relayFee` each `{yTo, cOut, cAud, dAud}`, a point `{x0, x1, y0, y1}`; a field the row does not name is `BAD_PAYLOAD`; [its price](#taxed-payment-price); test `submit::tests::ztax_job_reproduces_calldata`). The three transfers and the taxed payment also take `args.auditorUA` and `args.auditorCheck`, both 0 without the auditor copy ([CTR-GOV-0037](../decisions/CTR-GOV-0037.md), ABS-0001); the payments with a second auditor ([below](#second-auditor-jobs)) |
| PQZ (`pqz`) | `mtxShield`, `mtxWrapShield` (an `Envelope`, `signature`), `mtxRollOver`, `mtxPrepareAcc`, `mtxConfidentialTransferSingle`, `…SingleCompact`, `mtxConfidentialTransfer`, `…Compact`, `mtxUnshield`, `mtxUnshieldUnwrap` (+ `args.pqzAuth`, a `UASig`); the taxed payment `mtxConfidentialPayWithTax` (row `UAPqzPayWithTax`; BUILT, UNAUDITED: `args.args` names every field of the contract's `PqzPayWithTaxArgs` in Solidity's spelling, `payee`, `taxAccount`, `feePayee`, `taxClass`, `taxRateLo`, `taxFloor`, `taxRateHi`, `taxCap`, `minAmt`, `feeRateLo`, `feeFloor`, `payId`, the envelopes, the ciphertexts and the five `PqzOpening` objects among them; a field the row does not name is `BAD_PAYLOAD`; its verdict is built under `proofSystemIdTax()`; [its price](#taxed-payment-price); tests `submit::tests::tax_job_fields`, `tax_verdict_tax_id`, `tax_relay`). The four transfers and the taxed payment also take `args.auditorUA`, `args.auditorKeyVersion` and `args.auditorCheck` (0, 1 or 2; above 2 `BAD_PAYLOAD`), all 0 without the auditor copy ([CTR-GOV-0037](../decisions/CTR-GOV-0037.md), ABS-0001); every proof-carrying entry takes `args.pqz_verdict` ([NODE-JOB-0022](#NODE-JOB-0022)); every debit, rollover and prepare names `keyVersion` ([NODE-JOB-0023](#NODE-JOB-0023)); every debit names `ownTag` ([below](#pqz-owntag)); the payments with a second auditor ([below](#second-auditor-jobs)) |
| PQZ pool (`pqz`) | the pool entries, one wire row each in [NODE-JOB-0030](#NODE-JOB-0030) (SPECIFIED); the payouts with a second auditor ([below](#second-auditor-jobs)) |
| Zether pool (`zether`) | the pool entries, one wire row each in [NODE-JOB-0030](#NODE-JOB-0030)'s Zether rows (SPECIFIED); the payouts with a second auditor ([below](#second-auditor-jobs)) |
| `MandateWallet` (`wallet`) | `mtxSetMandate`, `mtxSetPayee`, `mtxRevokeMandate`, `mtxPayUnderMandate` (+ `args.meta`, last and unsigned, bound by the signed `entryRef`), `mtxDelegateRevoke`, `mtxExecute` (`args.data` is `bytes`), `mtxCancelNonce`; owner and delegate are ids. The flat builders and `mtxExecuteAsOwner(Raw)` are in legacy (MD-11 (a), `legacy/ua-mtx-merge/typed.rs`) |
| `SmartKeyAccount` (`account`) | the address entries `mtxAddKey`, `mtxRemoveKey`, `mtxRotateKey`, `mtxSetGuardian`, `mtxCancelRecovery`, `mtxExecute` (`auth` an `AccountSig`), `mtxCancelNonce` (`signature`); plain `mtxExecuteAsOwner` |
| Relay fee | `mtxRelayFee` with `call` ([above](#paymeta-relayfee-jobs)). The node parses `call` without its `fee_recipient`: the payer hashed those bytes, so an unbound inner `relayer` / `feeRecipient` is 0 in what it signs |
| `dex`, plain | `mtxSettle`, `mtxExchange`, `mtxExchangeVia`, `mtxExchangeBatch`, `mtxHybrid`, `mtxHybridVia`, `mtxCancelOrders`: legs as `{sellToken, shape, order, uaOrder, sig, auth, fill}`; `mtxLiquidity` ([CTR-DEX-0030](../contracts/dex.md#CTR-DEX-0030)): `{p: {ref, order: LiquidityOrder (17 named fields), auth, pull, positionId, extraTokens}, interactions}`, at most eight inputs, outputs and extra tokens, one `pull` per input, ticks as `int24` numbers (BUILT: the row, the bounded decode, the digest, the pre-checks before simulation `DEX_NOT_LIQUIDITY` (the liquidity mark: a module of group 11 among the DEX's `modules()`), `LIQUIDITY_WRONG_RELAYER` (`relayer` neither 0 nor this lane), `LIQUIDITY_DIGEST_MISMATCH` (the node's `h` is not the DEX's `liquidityOrderDigest`), `BAD_SIGNATURE` (a native signer without code that does not sign `h`), `LIQUIDITY_ORDER_CLOSED` (`pulled(h) ≠ 0`: reported `consumed`, never `dead`), `LIQUIDITY_TOKEN_UNSUPPORTED`, `LIQUIDITY_TOO_LARGE` (the signer's cap × SCaaS inputs + 1 M within min(`max_gas_per_tx`, the block gas limit)), the job's deadline narrowed to the signed `validUntil`, and a starved `NotLiquidityDex` requeued; completion by `LiquiditySettled` and the indexer rows SPECIFIED, spec 2026-11-10-dex-liquidity.md §11); `mtxLiquidityPull` is never a job (a token's DEX-only pull) |
| `registry`, plain | `register`, `registerMsig`, `registerWebAuthn`, `registerMuSig2`, `registerFrost`, `registerBlsMulti` (their `attrs` carry `paymentKems`, a list of `{family, version, kem {scheme, mlkemEk, x25519}, sig}`, `[]` for none; the field is required, a job without it is `BAD_PAYLOAD: args.attrs.paymentKems: missing`; `version` is a decimal string; more than 256 entries are `BAD_PAYLOAD` before any entry is read (256 is the `uint8` family space, not the release's limit), and each entry is decoded with `setPaymentKemKey`'s bounds. The registry checks the rest (a listed family, one entry per family, the key, the form of `sig` and the signature), and its refusal reaches the job as the simulation's revert: the node makes no pre-check of them, except before an ML-DSA registration's cache parts ([NODE-JOB-0029](#NODE-JOB-0029)). The six selectors are ZAP-0054's; owner 2026-12-02, BUILT, plan 2026-12-05-pqz-anonymity-l2 Task 25c, [NODE-GW-0003](gateway.md#NODE-GW-0003), operator note in [ops.md](ops.md#payment-kems-job-shape)), `setKemKey`, `setPaymentKemKey` (`args`: `ua`, `family`, `version`, `kem` `{scheme, mlkemEk, x25519}`, `sig`; the payment KEM record of the anonymity designs, BUILT, plan 2026-12-05-pqz-anonymity-l2 Task 25a, [NODE-GW-0003](gateway.md#NODE-GW-0003); the registry checks the family, the version, the key and the signature), `setPaymentRequest` (`args`: `ua`, `family`, `chainUid`, `token`, `seq` (`uint32`), `kemVersion` (`uint64`), `kemPkHash` (`bytes32`), `k` (`uint32`), `aK`, `sig`; `kemPkHash` is always named, the zero word written out when the request names no key, and a job without it is `BAD_PAYLOAD: args.kemPkHash: missing` (zero sends); a non-zero word other than the hash stored for `(ua, family, kemVersion)` is the registry's `UAPaymentRequestKey`, a simulation revert, not a pre-check of the node's (ZAP-0054, owner 2026-12-13, BUILT, plan 2026-12-05-pqz-anonymity-l2 Task 25d, operator note in [ops.md](ops.md#payment-request-job-shape)); `aK` is 32 B for `family` 1 and 64 B for `family` 2: the registry's check (`UAPaymentRequestLength`, `PaymentKemFamily`), which reaches the job as the simulation's revert, not a pre-check of the node's; a refusal of this write or of `setPaymentKemKey` waits to the job's deadline, [NODE-LANE-0023](submit-lanes.md#payment-write-refusals); the published payment request of the anonymity designs' ZAP-0054, BUILT, plan 2026-12-05-pqz-anonymity-l2 Task 25b, owner 2026-12-02), `storePqzPop`, `setPqzKey`, `setPqzScopedKey` (`args`: `ua`, `scope`, `version`, `pqzKey`, `pqzPopHash`, `openKem` `{scheme, mlkemEk, x25519}`, `validUntilBlock`, `sig`) and `storePqzScopedPop` (`args`: `ua`, `scope`, `version`, `pqzPop`) (the scoped-key rule: [NODE-JOB-0028](#NODE-JOB-0028); BUILT rows of the parser; fix re-read 3 of 2026-12-14, Z-R19), `acceptMembership` (`args`: `ua`, `memberSig` one `MemberSig` slot `{index, members, sig}` ([above](#member-sig-shape); the old `{index, keyData, sig}` is refused `BAD_PAYLOAD: …keyData: unknown field`, test `member_sig_json_is_two_levels`), [CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037): the member signs, the relayer submits, so a member needs no gas), `updateMsig` (`args`: `ua`, `version`, `structure` `{threshold, members: [{kind, id, weight}]}` at most 256 members, `enabled` a decimal string, `validUntilBlock`, `sigs` at most 16 slots, `chainUid`; [CTR-UA-0044](../contracts/accounts.md#CTR-UA-0044); operator note: a fee-0 `call` whose cost grows with the slot count, about 16 M gas at 256 slots with EIP-8037 state gas, so a relayer sets its own gas ceiling for this row) |
| `factory`, plain | `deploy` |
| `pqchat`, plain | the nineteen `PqChat` writes ([call table](#pqchat-calls), [tree writes](#pqchat-tree-calls)) |

**Mandate lanes.** The named `mtxPayUnderMandate` runs with `batch = mandatePayLane(entryRef)`, `mtxDelegateRevoke` with
`batch = mandateRevokeLane(token, epoch)`, both at nonce 0 (a revoke is the kill switch, it must not queue behind a pending nonce on
a shared lane); anything else is `MANDATE_LANE`, nothing sent.

**The digest is the key.** The node computes the typed digest from the op, in the domain `(name of contract, "1", chainId, target,
chain_uid)`: no chain view. It is the job's in-flight key and what `MetaTransactionExecuted.digest` is compared to. The bytes sent are a
second key, held with it on every lane: `contract` is not in the calldata, so one call never flies twice under another claim. A
payee fee's key is its outer digest; the chain reports the payment's `UAMetaTransfer` digest, which is what its job is compared to.

**The signature pre-check** (every path, before the simulation). For a native signer (`from`, `ua`, `order.from`, a payee fee's
payee) with a 65-byte signature the node recovers over its digest. Recovered to the signer: good. To anyone else: an account without code
is `BAD_SIGNATURE`, nothing simulated or sent; one with code is an ERC-1271 signer, its simulation answers. Any other length (a 64-byte
Hedera account signature, [CTR-MTX-0025](../contracts/metatx.md#CTR-MTX-0025)), a derived UA, a member set or an account key is the simulation's.

Gateway: `POST /v1/op {chain, op}` takes the same object, for a token's entry on a registered token only, the merged ones with
`auth` included ([gateway.md](gateway.md#routes)); every other row is a job of a namespace with the grant.

| Refusal | When |
|---|---|
| `HEX_DATA_REFUSED` | `data` / `calldata` where no entry declares one, at the top of a job too, `call: {calldata}`, a hex string as `op` or `op.call`, `struct = call` |
| `UNKNOWN_ENTRY` | no such entry on that kind (a `transfer`, `mtxTrade`) |
| `ENTRY_RETIRED` | `mtxPayMeta`: a pay is `mtxPay` with its `meta` |
| `ENTRY_AMBIGUOUS` | `contract` or `struct` needed; also for the seven entries both confidential families name: the six pool entries and the taxed payment `mtxConfidentialPayWithTax` ([operator note](ops.md#shared-pool-entries)); also for the four both name with a second auditor ([below](#second-auditor-jobs)) |
| `OP_KIND_MISMATCH` | an entry that the per-kind call table ([NODE-JOB-0020](#NODE-JOB-0020)) does not list for the job's kind: a merged entry (a `UA*` struct) on a job that is not `ua_metatx`, an address entry on a `ua_metatx` job, or a `metatx` job's address `MetaTransfer` (no token has that entry) |
| `BAD_PAYLOAD` | a field missing, unknown, or not its type (the path is named) |
| `MANDATE_LANE` | above |
| `BAD_SIGNATURE` | above |
| `CONTRACT_KIND_MISMATCH` | `contract` names a token kind (`token`, `zether`, `pqz`) whose domain is not the token's `eip712Domain().name`; or a taxed entry (`mtxConfidentialPayWithTax`, `mtxPoolPayWithTax`) on a token whose `kind()` is not one of its family's regulated kinds, 10 and 11 for `zether`, 12 and 13 for `pqz` (BUILT, `submit::tests::ztax_kind2_token_refused`; a `kind()` that does not answer leaves the job `queued`; not asked of a relay fee's inner call, which the simulation refuses) |
| `CALL_TARGET_REFUSED` / `TOKEN_NOT_SERVED` | the target does not meet the kind's rule ([call table](#call-table)); `TOKEN_NOT_SERVED` also a Soroban mandate job's `token` ([NET-SOR-0029](../networks/soroban.md#NET-SOR-0029)) |
| `UNSIGNED_WRITE_NOT_PAID` | an unsigned `PqChat` write, neither a relay fee's call nor under `relay_unsigned_pqchat` ([call table](#pqchat-calls)); a `PqChatStore` write not under `relay_unsigned_pqchat`; `PqVault`'s `addVaultWraps` under `relay_unsigned_pqvault` ([PqVault calls](#pqvault-calls)); `OpenFactory`'s `createPublicWraps` not under `relay_unsigned_public_wraps` ([public wraps](#public-wraps-calls)) |
| `PUBLIC_WRAP_ADDRESS_MISMATCH` | lane, not an intake code: a direct `createPublicWraps` job whose `publicWraps` answer holds a non-zero place that is not PWR-0004's address (or is not six address words); nothing simulated or sent, the job stays `queued` ([public wraps](#public-wraps-calls)) |
| `CHATSTORE_CODE_HASH` | a `pqchatstore` job whose target's runtime code hash at the final block is not `PqChatStore`'s release ([call table](#pqchatstore-calls)) |
| `CHATSTORE_ADDRESS` | a `pqchatstore` job (or a relay fee's `storeMessage`) whose target is not `PqChatStore`'s release address |
| `CHATSTORE_NOT_FINAL` | transport class, retried: no code at the store's address at the lane's final block yet |
| `HEX_ARGS_REFUSED` | a struct sent as hex where the entry names its fields: a `PqChat` or `PqVault` job's `args`, record, list or `sig` ([call table](#pqchat-calls), [PqVault calls](#pqvault-calls)), a pay's `meta.body`, a PQZ verdict, a PQZ debit's `args`, `pqzAuth` or `auth`, the `args` or `auth` of a taxed entry of `zether` or `pqz` (`mtxConfidentialPayWithTax`, `mtxPoolPayWithTax`), or a record or a list at any level of one of them (the verdict's `auth` and its `members` too), given as one hex string (BUILT, `submit::tests::tax_hex_args_refused`, `ztax_hex_args_refused`) |
| `SecondAuditorPayeesOverCap` | lane, `dead`: a PQZ transfer with both auditors to more payees than its token's `secondAuditorBothMaxPayees()` ([second auditor](#second-auditor-jobs)) |
| `SECOND_AUDITOR_KEY_MOVED`, `SECOND_AUDITOR_REFUSED` | lane: a payment's second auditor has another key version, no key, or a key another party has too ([second auditor](#second-auditor-jobs)) |
| `PROOF_HASH_MISMATCH` / `PROOF_FIELD_MISMATCH` | `args.proof_hash` is not the hash of the `proof` beside it, or not the verdict's / `proof_hash` is missing on a `HASH` token or named on another one ([`HASH` tokens](#pqz-proof-carry)) |

<a id="NODE-JOB-0022"></a><a id="pqz-verdict"></a>**NODE-JOB-0022** — **A PQZ debit's verdict is a named sub-object; the node rebuilds
the `PqzVerdict` and never signs one** (group 3f, spec `2026-11-06-attested-verify.md` §11.1, owner-approved 2026-11-06 with its
controller calls C7, C8). Status: **BUILT** (T47 `75ddccc4`, `fd2dfb2f`, `e50251b4`, `b3b31560`, `062133b6`), except the token view
(SPECIFIED, [indexer-feeds.md](indexer-feeds.md#pqz-verifier-rows)). The verifier mode is the token's
([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)); the node is open and keyless for it, and the guarantees below are the
node's, for every consumer. **UNAUDITED.**

```json
"args": { "args": {…}, "proof": "0x…", "pqzAuth": {…}, "accHint": "0x…", "ownTag": "0x…",
          "pqz_verdict": { "pqzVerifierEpoch": 2, "validUntil": "1800000000",
                           "auth": { "keyData": "0x", "signature": "0x…", "members": [] } } }
```

- **Shape.** The twelve proof-carrying PQZ entries (the six signed `UAEnvelope` forms the node relays and their six direct inner
  calls: `mtxConfidentialTransferSingle`, `…SingleCompact`, `mtxConfidentialTransfer`, `…Compact`, `mtxUnshield`,
  `mtxUnshieldUnwrap`) take `args.pqz_verdict: {pqzVerifierEpoch, validUntil, auth}`, exactly these three fields:
  `pqzVerifierEpoch` a `uint32` (number), `validUntil` a `uint64` decimal string (unix seconds), `auth` the verifier UA's `UASig`
  object, decoded by the bounded `UASig` decoder ([member slots](#member-sig-shape)). The node builds `PqzVerdict{token, chainId,
  proofSystemId, statementHash, proofHash, pqzVerifierEpoch, validUntil}` itself from the target token, the chain id,
  `proofSystemId()` (for `mtxConfidentialPayWithTax` the token's tax id, `proofSystemIdTax()`; for both debits with a second auditor,
  the taxed one too, `secondAuditorPsid()`), the keccak of the statement the
  token's own view builds for the job's named arguments and its envelope's
  binding, and the keccak of the job's proof, and appends `PqzSignedVerdict{pqzVerdict, sig: auth}` last. A hex or packed verdict
  is `HEX_ARGS_REFUSED`; the struct itself (`pqzVerdict`, or its fields inside `pqz_verdict`) is `BAD_PAYLOAD`. The verdict is
  never in the typed digest: like `relayer` / `feeRecipient` it is unbound, and a relayer may swap it for another valid one over
  the same hashes, harmlessly.
- **Pool entries** take the same sub-object; the hidden deposit's step 1 (`UAPqzPoolDepositHidden`, a debit) is rebuilt as the
  twelve are, its statement the token's `poolDepositHiddenStatement` (BUILT, `every_debit_row_is_filled_on_an_offchain_token`),
  but from the job's own verdict only: `POST /v1/pqz-verdict` serves no pool entry ([NODE-JOB-0034](#NODE-JOB-0034)), so
  without a usable one the job is `PQZ_VERDICT_MISSING` back in the queue, nothing asked, no renewal, zero sends, as
  NODE-JOB-0022's job without a source (BUILT, `pool_entry_verdict_is_the_jobs_own`), at door A a 400 as that job's
  (BUILT, `pqz_fee_mismatch_is_422`);
  a debit row without a statement view on this node is refused `PQZ_VIEW_UNKNOWN` (`dead`, zero sends). The pool entries' `proofSystemId`, request classes, renewal and waits are
  [NODE-JOB-0034](#NODE-JOB-0034)'s.
- **`PRECOMPILE` token** (or one without `pqzVerifyConfig()`): the node sends the empty verdict; a job carrying `pqz_verdict` is
  `PQZ_VERDICT_NOT_EXPECTED` (`dead`).
- **`OFFCHAIN` token without `pqz_verdict`:** the node asks the operator's `[pqz_verifier] endpoints` in order
  ([ops.md](ops.md#pqz-verifier)); none configured, or configured but none answers, or the answer
  is still at another epoch after one re-fetch ⇒ `PQZ_VERDICT_MISSING`, back in the queue (a `~gateway` job: the bullet "No
  verdict yet" below); zero sends either way. The node holds
  no verifier key and signs nothing.
- **`pqz_fee`** (group 3t, [CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); BUILT, UNAUDITED): the twelve entries take
  `args.pqz_fee`, the fee word the proof was built over, a `uint64` decimal string (hex `HEX_ARGS_REFUSED`, `≥ 2^64`
  `BAD_PAYLOAD`); required on an `OFFCHAIN` token (`BAD_PAYLOAD: no pqz_fee`, `dead`) and optional on a `PRECOMPILE` one. It is
  never sent: the node compares it, before the verdict fetch, at intake and again before every send, with **one source**, word
  256 of the statement the token's own view builds for the job (on a `PRECOMPILE` token one view call, made only when the job
  names it). A difference is `PQZ_FEE_MISMATCH: proved {p}, the token's fee word is {e} (txFee {a}, verifierFee {b}, M·d {c})`,
  zero sends: a 422 at the gateway, back in the queue on the lane until the deadline (a decrease may restore the word), never
  `dead` while the op may land. A simulation that reverts `AuthRejected()` or `PqzVerdictMismatch(3)` after an indexed
  `VerifierFeeSet` of the job's token since intake (the `PQZ_KEY_ROTATED` window) that moved the fee (`previous != next`; a cancel
  `(cur, cur)` is no move) is `PQZ_FEE_MISMATCH: <error> after VerifierFeeSet`, back in the queue; without that event
  `AuthRejected` stays `dead`; an unreadable log is `PQZ_FEE_LOG_UNREAD: <rpc error>; <error>`, back in the queue, never counted as
  a move. A stuck debit runs the same check before each replacement: refused, its nonce is gap-filled and the job waits for the
  receipt at it, as under "Deadline" below (test `a_stuck_pqz_debit_runs_the_fee_check_before_its_replacement`). **Operator note:** a job shape change for
  `OFFCHAIN` tokens: a consumer on the old shape gets `BAD_PAYLOAD: no pqz_fee`.
- **Deadline.** A PQZ debit keeps two deadlines: its envelope's, and the one it is sent under, the sooner of the envelope's and
  its verdict's `validUntil`. A renewed verdict (a stuck replacement re-runs the fill) moves the second up to the envelope's, so
  the tracked work always ends with the transaction it sent. While a transaction of the job may still land, the job is never
  `dead` for its verdict: a stuck transaction past its verdict is re-filled with a fresh verdict and re-sent, or (the re-fill
  refused by any rule, or renewing nothing) its nonce takes gap-fillers alone and the job stays `broadcast`, past its envelope's
  deadline too, until a receipt at that nonce: one of the job's own transactions settles it (`mined`, `reverted`, `consumed`), the
  gap-filler's puts it back in the queue under the refusal's name (review M-11); a job waiting to be sent is
  requeued `PQZ_VERDICT_EXPIRED`. At intake a fill refusal is reported only after the subject nonce is read: a debit that
  landed (its first transaction won over the gap-filler, another relayer) is `consumed`. With nothing in flight, on a node without endpoints
  a job whose own verdict ran out is requeued `PQZ_VERDICT_EXPIRED` and waits; a `~gateway` job: unchanged, `dead`. Past the envelope's deadline the job is `dead` "expired before submit" before the fill (`consumed` if it landed)
  (Fable review of ua-mtx-merge E N-3, rechecks R-1, R-2, S-1..S-3; tests
  `a_stuck_pqz_debit_with_an_expired_verdict_is_renewed_never_dead`, `a_refused_re_fill_requeues_never_dead`,
  `a_retry_past_its_verdict_only_requeues`, `a_job_past_its_envelope_is_dead_before_the_fill`,
  `a_re_fill_that_renews_nothing_gap_fills`). Every deadline is inclusive, as the contracts' (`block.timestamp > validUntil`
  refuses): a job is live at `T`, `dead` from `T + 1` (core-l0 audit cx B-2, test `the_envelope_deadline_is_inclusive`). A
  debit tracked after a restart without a verdict to re-sign with is only gap-filled; when the gap-fill wins its lane nonce
  the subject's nonce is unused, so the job is back in the queue under its verdict's reason, never `dead` (cx B-1, test
  `a_tracked_pqz_job_without_a_verdict_is_requeued_at_the_gap_fill`). The generic lane runner (Hedera) reads the subject
  nonce on a `PQZ_VERDICT_MISSING` / `PQZ_VERDICT_EXPIRED` wait before it reports: spent ⇒ `consumed`, unused ⇒ `queued`
  under the verdict's name, never `rpc:` (cx B-3, test `hedera_checks_the_nonce_on_a_verdict_wait`).
- **Pre-checks**, before any simulation: `pqzVerifyConfig()` (mode, verifier, epoch; verifier 0 = revoked), the epoch equal, the
  `validUntil` at least `valid_margin_secs` ahead; then the simulation of the whole entry (signature, shape, hashes). A verdict
  at another epoch, or expiring, is re-fetched once.
- **Errors**, decoded by name: the liftable ones (`PqzVerdictMismatch(field)`, `PqzVerdictRejected`, `PqzVerifierRevoked`,
  `PqzVerifierChanged`, `PqzVerifierNotReady(eta)`, `PqzVerifierPending(next)`, `PqzVerifierUnregistered(ua)`, and a revoked
  verifier at the pre-check) are `PQZ_VERDICT_REFUSED: <error>`, back in the queue, never `dead` while the op may land with another
  verdict; the final ones (`PqzVerifierFixed`, `PqzVerifierSame`, `PqzVerifierKind(kind)`, `PqzVerifierGas` (Task 24c), `PqzVerdictRequired`,
  `PqzVerifyModeInvalid(mode)`, `PqzVerifyConfigInvalid`; of [CTR-PQZ-0082](../decisions/CTR-PQZ-0082.md) `PqzProofMissing`,
  `PqzProofCarryInvalid(carry)`, `ProofStoreNeedsProof`, `ProofStoreInvalid(mode)`) are `dead` under their own name; group 3t: the fee setter's
`VerifierFeeNotReady(eta)` and `VerifierFeePending(pending)` liftable, `VerifierFeeAboveMax(fee, max)` and `VerifierFeeSame` final. A `PqzVerdictMismatch` after an indexed
  `UAPqzKeyCurrent` of a party is `PQZ_KEY_ROTATED` ([NODE-JOB-0023](#NODE-JOB-0023)).
- **Shield refusal** (opt-in, `[pqz_verifier] refuse_shield_when_unserved = true`, default `false`): shield and wrap-shield jobs
  into an `OFFCHAIN` token whose verifier is revoked or which none of the endpoints serves (their probe answers, none 2xx, or no
  endpoint is configured) are refused `PQZ_VERIFIER_UNREACHABLE` (`dead`), the same rule for every consumer, so no relayer of the
  node adds value to a pool nobody serves. A probe that does not get through (a timeout, a refused connection) or answers 5xx
  (a restart behind a proxy) while no endpoint serves is no answer: `PQZ_VERIFIER_PROBE_UNREAD`, back in the queue (Fable review
  of ua-mtx-merge E N-2, recheck R-5). `PRECOMPILE` tokens are never affected.
- **Rows:** `typed.rs` / `guard.rs` carry the entries with the verdict and the router's `mtxPqzSetVerifier`,
  `mtxPqzCancelVerifier`, `mtxPqzRevokeVerifier` and (group 3t) `mtxSetVerifierFee` over `UASetVerifierFee` (selector
  `0x280839e6`; each of the four takes the token's `chainUid` last since [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)) ([call table](#call-table)), equal both directions with the contract's
  `mtxSelectors()` and `selector_audit/`. The token's owner stubs `pqzSetVerifier`, `pqzCancelVerifier`, `pqzRevokeVerifier`
  and `setVerifierFee` are
  no rows (the owner's own call, relayed through the router only), nor is the seven-argument `verifyTransferAmount` (a view). No new
  job kind ([CTR-PQZ-0015](../contracts/pq-zero-knowledge.md#CTR-PQZ-0015)); never on the mesh. A `PRECOMPILE`-only probe of the chain
  never refuses an `OFFCHAIN` job ([ops.md](ops.md#pqz-verifier)).
- Tests: `pqz_verdict_subobject_builds_struct`, `pqz_verdict_hex_refused`, `offchain_job_without_pqz_verdict_fetches_or_waits`,
  `a_waiting_offchain_job_is_dead_only_past_its_deadline`,
  `precompile_job_with_pqz_verdict_refused`, `pqz_verdict_epoch_mismatch_refetch_once`, `pqz_verdict_mismatch_not_dead`,
  `shield_refused_when_unserved_and_enabled`, `shield_sent_when_disabled`, `router_pqz_verifier_rows`,
  `offchain_job_not_refused_without_precompile`, `pqz_verdict_refusals_are_named`, `pqz_verifier_section_reaches_every_chain`; e2e
  on local anvil `pqz_offchain_transfer_on_anvil`, `pqz_revoked_verifier_on_anvil`.
- **Verdict before any send; verdict sources** (owner 2026-12-03 for "no send without a verdict" and for stores as
  sources; the order and how a store is read are controller calls, the owner may override; SPECIFIED: `endpoints`
  BUILT, `stores` not built: a node refuses a `[pqz_verifier] stores` key at start until it is, BUILT). An `OFFCHAIN` debit is never sent without a verdict that passed the pre-checks and the
  simulation below: a send without it only burns gas. A verdict comes with the job (`pqz_verdict`, from whoever
  submitted it) or from the node's own sources. **Sources**, in this order (the built `endpoints` list keeps its
  shape, and a direct endpoint answers at once where a store answers only after a verifier read it):
  `[pqz_verifier] endpoints` in order, then `[pqz_verifier] stores` in order, each store `{ adapter, url }` and, where
  the adapter has credentials, the name (never the value) of their variable. From a store the node reads only **the
  result of a request it put itself**: it builds the request from the job, authenticated by the job's own `pqzAuth`,
  puts its row without `signedForm`, and fixes that request's `expiresAt` and `verdictValidUntil`, so it knows its
  id. The two times are kept with the job, durably, and reused at every retry until `expiresAt` passes; only then
  does the node put one new request with new times (the column is named with the stores' build). It reads the result
  under the token's current verifier. A result of a request another party put reaches the node only as a job's
  `pqz_verdict`; the node reads no request row. **A store reply is untrusted input**: one row read in chunks within
  `max_response_bytes`, JSON depth at most 6 checked on the raw bytes before materialising, a reply of several rows
  read one element at a time, at most 16 elements, each within `max_response_bytes`, the `UASig` by the bounded
  decoder; anything else is no answer. A verdict from a store is checked exactly as an endpoint's. An `msig`
  verifier's rows are parts per member: a part is no answer for a debit (assembling parts from a store: PLANNED; the
  pool entries' assembly is [NODE-JOB-0034](#NODE-JOB-0034)'s). A store is never a job intake: the node takes jobs only
  through this API.
- **No verdict yet: the job of a keyed namespace waits** (owner 2026-12-03 for the wait and for the `~gateway`
  exception; the reading of the deadline, the attempt rule and the own queue's cadence are controller calls, the
  owner may override; SPECIFIED; the wait BUILT by core-l0 T3b on the legacy pull path, UNAUDITED). A job of an `OFFCHAIN`
  token for which no usable verdict exists (none came with it and no source gives one: none configured, none
  answering, another epoch after the one re-fetch) is `queued` `PQZ_VERDICT_MISSING` with zero sends until **the
  operation's own deadline**; past it the job is `dead` "expired before submit" (`consumed` if it landed through
  another relayer). No job of a keyed namespace is `dead` for a missing verdict before that. **The deadline**
  (controller call): the owner's answer says "the operation's `validUntilBlock`"; it is read as the operation's own
  deadline as the node already computes it for every entry, the envelope's `validUntil`, narrowed by `op.validUntil`
  where the job names one (the first deadline of the Deadline bullet), and no second deadline is added. The
  arguments' `validUntilBlock` is the token's check; the node reads it into no deadline. A job whose
  `validUntilBlock` passes first is refused by its next simulation and ends by that revert's class; one that waits
  and never reaches a simulation ends at its deadline, with zero sends either way. **Attempts** (controller call): a
  put-back under `PQZ_VERDICT_MISSING` or `PQZ_VERDICT_EXPIRED` counts no attempt: `attempt_count` grows at
  `leased → signed` only, so the attempt cap
  ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014)) never ends such a job before its deadline. It cannot loop for
  ever: every such round ends before the simulation and the send, and the deadline is finite.
  This replaces, in the bullet "`OFFCHAIN` token without `pqz_verdict`", the words "none configured ⇒
  `PQZ_VERDICT_MISSING` (`dead`)", and in the Deadline bullet the sentence "With nothing in flight, the next intake
  may end the job by name: on a node without endpoints a job whose own verdict ran out is `PQZ_VERDICT_MISSING`
  (`dead`)" (such a job is requeued `PQZ_VERDICT_EXPIRED` and waits; a `~gateway` job: unchanged, `dead`). The test
  `offchain_job_without_pqz_verdict_fetches_or_refuses` becomes `offchain_job_without_pqz_verdict_fetches_or_waits`
  (its last assertion `queued`, not `dead`), with `a_waiting_offchain_job_is_dead_only_past_its_deadline` (a signed
  form; there is no other).
  **Only a job of a keyed namespace waits** (owner 2026-12-03). The gateway's door A accepts nothing its own fill
  refuses, inserts no job for it and holds nothing, with today's statuses: for an operation without a verdict, 400
  `PQZ_VERDICT_MISSING` when no source is configured (the fill's rule class), and 503 when a configured source gives
  none (none answering, another epoch after the re-fetch: the fill's transport class). Neither changes: the 400 does
  not become a 503, nor the 503 a 400. As built, the EVM door makes no job at all and holds nothing; its durable
  form is SPECIFIED ([gateway.md](gateway.md)), and this is its rule. A job of the shared namespace `~gateway` does
  not wait either: when the fill at its lease is refused for its verdict (missing, expired) and the node's sources
  give none, it ends `dead` under that code (`consumed` if it landed; the subject nonce is read first), as before
  this Change for a node with no source (before it, a configured source that did not answer put the job back in
  the queue). Door A's origin key is the operation's digest, which the verdict is not in, and a `dead` row keeps its
  origin key. So a post of a proof-carrying PQZ entry whose highest-generation `~gateway` row is `dead` is a first
  post, whatever its bytes: the door's own fill and simulation run; passed, it is inserted under the next origin
  generation ([NODE-JOB-0004](#NODE-JOB-0004), unchanged: the lower generation is terminal); refused, the door answers
  that refusal and inserts nothing; a post while the highest generation's row is live answers `200` with its state,
  the same bytes or not (another verdict, another signature: the stored payload is neither compared nor replaced,
  [NODE-GW-0011](gateway.md#NODE-GW-0011) "Deduplication"), and inserts nothing. The door chooses the generation
  (the highest row `dead`: its generation + 1; otherwise that row's) inside the insert's transaction, so two posts
  at once make one row and the second answers as a post onto a live row. **The same holds for
  every door-A pool entry of both designs, signed or not** (Change 2026-12-25; the pool node specs' PQP-0129, PQP-0169,
  ZAP-0090; SPECIFIED): a pool row `dead` is followed by a first post at the next origin generation, under the id of
  [gateway.md](gateway.md#pool-door-id). Other kinds keep generation 0. This is new
  door behaviour, built with the durable door; `GET /v1/intents/{intent_id}` answers the highest generation's row.
  A re-post costs a door post (one fill, one simulation, the door's rate limits) and at most one row; one of an
  operation that landed fails the simulation. Pins: a `~gateway` copy whose verdict ran out before its lease on a
  node without sources is `dead`; the same operation posted again through door A with a good verdict is inserted at
  generation + 1 and sent; the same bytes on a node whose sources now answer: inserted at generation + 1 and sent;
  the same bytes on a node with no source configured: 400, nothing inserted; with a source that gives none: 503,
  nothing inserted; while the highest row is live: `200` with its state, nothing inserted; two re-posts at once:
  one row.
  **Cadence and bounds.** With a source configured the job is tried again as any job back in the queue (a silent
  endpoint rests, [submit-lanes.md](submit-lanes.md)). With no source configured the node has nothing to ask. On the
  legacy pull path the row is the producer's: it is handed again at every poll and read anew, so a verdict the
  producer added to its row is used at the next poll; each poll costs the reads a fill makes before the verdict step,
  no simulation and no send; the lane asks for 10 rows a round as built (the producer's clamp is 50), oldest first,
  so ten waiting rows hide every other job of that chain until their deadlines ([NODE-JOB-0010](#NODE-JOB-0010)'s limit,
  unchanged). On the node's own queue (SPECIFIED; controller call) a job that waits with no source configured is
  leased once after each start of the node, and otherwise not: it takes no slot of a scheduler round and hides no
  other job (as a stopped kind's rows, [NODE-JOB-0021](#NODE-JOB-0021)), costs no chain read while it waits, and counts
  against its namespace's `max_live_jobs`; its deadline is applied without a lease, after the subject nonce is read.
- **A queued PQZ debit holds no live digest across namespaces; the digest is taken at the lease** (controller call
  under the owner's ruling to wait, the owner may override; SPECIFIED, built with the node's own queue: that queue is
  not built without it). G2 is "at most one live outer transaction per intent" (NODE-GEN-0004); a queued job has no
  transaction. A job may now wait to its deadline, and a signed operation may be public
  ([CTR-PQZ-0081](../decisions/CTR-PQZ-0081.md)): if a queued copy held the digest, any `submit` key could keep an
  operation off this node with a copy that can never be sent (no verdict, a junk verdict, a junk `auth` or
  `pqzAuth`). **Rule**, for a job of the six signed proof-carrying PQZ entries, known at intake from `op.contract` =
  `pqz` and `op.entry` with no chain read (the Zether rows bear the same entry names and are unchanged):
  1. **Insert.** `job_live_digest` does not cover the job while it is `queued`, so copies of one operation from
     different keyed namespaces all insert, and no insert of such a job is refused for another namespace's copy. One
     keyed namespace holds at most one live copy: a second is `409 DUPLICATE_DIGEST {uid}`, the `uid` of that
     namespace's own job, to follow or cancel (index `job_live_pqz_digest`, per namespace, as `job_live_call` is).
     Intake makes no chain request and no simulation for it, as for every job. Each copy is an ordinary job with its
     own idempotency key and its own `payload` and `payload_hash`: [NODE-JOB-0004](#NODE-JOB-0004) is unchanged and
     nothing is ever written into another job. In `~gateway` the one copy per operation is not this index but the
     origin key, which is the digest (second bullet).
  2. **Lease.** A copy takes `job_live_digest` when it is leased and holds it while `leased`, `signed` or
     `broadcast`. The scheduler leases a queued copy only while no job holds its `(chain_key, digest)` (it already
     skips digests in flight); a race is decided by the index, and the loser stays `queued`, its row not written, no
     attempt counted. Among the queued copies of one digest it takes the one with the oldest `updated_at`, then the
     lowest `uid`: a copy a refused fill just returned goes behind every other copy, because the return to `queued`
     is a state write.
  3. **Fill.** Unchanged: the pre-checks, the verdict step, the simulation. A refused fill puts the copy back to
     `queued` (the digest is free again) or ends it `dead`, by its error's own class, as today.
  4. **End.** A copy that became ready to send while another is in flight is not dropped and not `dead`: it stays
     `queued` under its last code. Once a copy's transaction landed, every other copy ends `consumed` (the subject
     nonce is read first, the existing rule), at its next lease or at its deadline; if the copy in flight ends without
     landing, the next copy is leased.
  5. **The grief score; nodes compete** (owner 2026-12-03; SPECIFIED, with NODE-LANE-0015). Sending one signed
     operation, with its verdict, to several nodes is normal use, for every operation and not only a PQZ debit. Nodes
     compete: the first to land wins and earns the operation's fee, a node that lands late loses its gas; speed and
     reliability are each operator's business. This rule adds no coordination between nodes: the mesh's `exclusive`
     assignment is an opt-in coordination among the nodes that choose it ([mesh.md](mesh.md), unchanged), and
     nothing else coordinates them. So an outcome in which the subject nonce moved past the operation's nonce
     (moved, by [NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009)'s consumption read of the family, which reports it
     `consumed`) counts nothing in the subject's grief score ([NODE-LANE-0015](submit-lanes.md#NODE-LANE-0015)), whether
     this node sent no transaction or its own included transaction failed and was billed: the node bears that cost
     itself. **What the node cannot tell:** a spent nonce does not say by which operation or by whom, so a subject
     that signs two operations on one nonce and lands the other itself looks the same as a lost race, and is not
     counted either; the remaining count therefore stops no subject that chooses this path. Of the two, a burnt
     nonce is the subject's cause and a race is the choice of the operators that sent; the node bears both.
     **The node's loss has no default bound** (owner 2026-12-03): it is bounded only by the operator's own
     settings and nothing else: `[chains.breaker] gas_budget_per_hour`
     ([NODE-LANE-0013](submit-lanes.md#NODE-LANE-0013)) and `min_relayer_balance`
     ([NODE-LANE-0005](submit-lanes.md#NODE-LANE-0005)). No family is
     made to set them by this rule. Unset means no bound short of the lane's balance, and that is the operator's
     choice. Where the budget is set, a spent budget stops new work for every subject of that lane and chain. A
     reverted receipt whose nonce moved is class `race` and does not open `revert_streak`
     ([ops.md](ops.md)); on a family whose runner reports no fee of a failed transaction yet, such a transaction
     does not feed the budget (NODE-LANE-0013's own status). **Re-simulation** (controller reading, the owner may
     override): the owner's answer names re-simulating right before signing as the node's protection; no
     re-simulation is added by this text. The simulation at the lease precedes signing for every job, and the
     re-simulation right before signing stays where it is today (unwrap jobs, a subject over the threshold); it
     shortens the window and bounds nothing against a public mempool. **Still counted on the subject:** a billed
     failure of an included transaction of ours whose subject nonce did not move (the operation did not land: a
     balance moved, a key changed, a counter moved). **Existing limits, unchanged** (no rule moves here; listed for
     the owner): a third party can cause some of these to an honest subject between this node's simulation and its
     inclusion: a Zether rollover of the holder's account in rollover mode `PUBLIC` (the holder's debit then
     reverts on its stale account sequence), a PQZ rollover past the pending window after enough small shields into
     the holder, a shared limit (a supply cap, a wrap window, a reserve) spent first by someone else. They count as
     before.

  **Why it converges.** A copy that cannot be sent holds the digest only during one fill of its own and then goes
  last, so a copy that can be sent is leased after at most one fill of each other namespace that holds a copy, and a
  copy that waits without a source is not leased at all. A copy that can be sent sends the operation, whoever posted
  it: it is a carrier, not an obstacle. No verdict or signature is moved between jobs, so there is nothing to check
  at intake. **Cost.** None at intake; every simulation is a leased job's, at the scheduler's pace, counted in its
  namespace's `max_live_jobs` (one row per namespace and operation) and under the ordinary rate limits. **Paths.**
  The legacy pull path has one producer and no index of the node's; its in-flight set is unchanged. Door A inserts a
  job only after its own fill passed, so a `~gateway` copy is one that could be sent when it was inserted, and it
  does not wait (second bullet). **Not added:** no verdict handed to another job, no intake-time simulation, no
  route that attaches a verdict by `uid`, no exception to NODE-JOB-0004 (a retry under the same idempotency key with
  another payload stays `409 IDEMPOTENCY_MISMATCH` with its `uid`). A submitter that later holds a verdict for its
  own waiting job cancels it ([NODE-JOB-0007](#NODE-JOB-0007); a PQZ job is never published, so the cancel succeeds from
  `queued`) and submits the operation with the verdict under another origin key. **Pins:** namespace A queues a copy
  with no verdict (no source), namespace B then posts the operation with a valid verdict: B's job is created and
  sent once, A's ends `consumed`; the same with A's copy carrying a junk `auth`, a junk `pqzAuth`, a junk verdict:
  B's job is sent; A's junk-verdict copy older than B's: B is leased after one fill of A's; two valid copies: one
  transaction, the other `queued` then `consumed`; the first copy's transaction dropped: the second is leased; a
  second copy in one namespace: `409 DUPLICATE_DIGEST` with the first's `uid`; two lanes leasing the two copies at
  once: one lease; K copies of one operation of a subject, one lands: the subject's grief count is 0; a copy whose
  own transaction was included and reverted after another landing ends `consumed`, counts 0 on the subject and its
  cost feeds the gas budget where one is set; a billed revert whose subject nonce did not move counts 1; a plain
  `mtx*` transfer whose included transaction reverted with the nonce moved counts 0; a self-call revert reported
  `consumed` does not count on `(from, selector)` and a second one does not close the pair
  ([NODE-LANE-0025](submit-lanes.md#NODE-LANE-0025)); with no `gas_budget_per_hour` set, ten such reverts stop nothing;
  a job with a
  silent source put back six times before its deadline is `queued`, not `ATTEMPTS_EXHAUSTED`.
  **Operator note:** a job shape is unchanged, its states are not. In a keyed namespace a job that was `dead`
  `PQZ_VERDICT_MISSING` at once on a node without endpoints now stays `queued` `PQZ_VERDICT_MISSING` to its
  deadline: a consumer that read `dead` as "resubmit elsewhere" reads `queued` instead, may submit the same
  operation to another node at any time (the nonce lands once; the job that loses ends `consumed` and counts against
  nobody, and a node whose transaction lands late bears its gas itself), and counts the waiting job in its
  namespace's `max_live_jobs`. `409 DUPLICATE_DIGEST` for a PQZ
  debit now means "this namespace already holds a live job of this operation" and names it. On the legacy pull path
  waiting rows are handed again at every poll, 10 a round: ten of them hide the chain's other jobs until they
  expire, so an operator that relays an `OFFCHAIN` token names a verdict source. A node's loss to lost races and
  burnt nonces is bounded only by the operator's `gas_budget_per_hour` and
  `min_relayer_balance` on that chain: unset, there is no bound, and that is the operator's choice. An operator
  that names a public store accepts that every request the node put there shows its subject, token and time.

<a id="pqz-proof-carry"></a>**A `HASH` token's job names the proof by its hash** ([CTR-PQZ-0082](../contracts/pq-zero-knowledge.md#CTR-PQZ-0082),
owner 2026-12-30). Status: **BUILT** in the node, except the index's read of the hash word, which is SPECIFIED; UNAUDITED. The node reads the target token's `pqzProofCarry()` with
the verifier mode. On a `PROOF` token (and every `PRECOMPILE` token) a job is as above. On a `HASH` token the job's `args`
carry the named field `proof_hash` (32 bytes, `0x` hex), required, and `proof`, optional: with it the node builds the call
with those bytes, without it with an empty `proof`; the `PqzVerdict` takes that `proofHash` either way. Refused by name,
with zero sends and before any send: a carried `proof` whose `keccak256` is not `proof_hash`, `PROOF_HASH_MISMATCH`; no
`proof_hash` on a `HASH` token, or `proof_hash` on a `PROOF` token, `PROOF_FIELD_MISMATCH`. The two fields have one meaning
each and neither stands for the other. No allow-list row is added: the entries and their selectors are the same
(`typed.rs`, `guard.rs`, `mtxSelectors`). Where the job carries no proof the node cannot check the hash; the
token's own checks decide, as for every verdict. **A `HASH` job without a proof carries its own verdict:** the node has no proof to
build a verifier's request from, so it asks no endpoint and no store and renews nothing; without a usable `pqz_verdict`
(none, expired, another epoch) the job is `PQZ_VERDICT_MISSING` back in the queue, nothing asked, zero sends, as the
pool entries have it ([NODE-JOB-0022](#NODE-JOB-0022)). A job on an old shape for such a token goes `dead` with the name above:
operators are told with the release that carries it ([note](ops.md#second-auditor-job-shape)). A pool entry has its verdict in its own arguments: `proof_hash` is then the
verdict's `proofHash` too, else `PROOF_HASH_MISMATCH`, and the same two field rules hold. Tests (`submit::tests::a_hash_token_takes_the_proofs_hash`,
`a_proof_field_of_the_other_carry_is_refused`, `a_hash_job_without_its_proof_carries_its_own_verdict`, `a_pool_entrys_proof_field_is_its_tokens`, `typed::tests::a_proof_may_be_named_by_its_hash`): a `HASH` job lands with `proof_hash` alone and with `proof` beside it;
a carried proof of another hash and the two field mismatches refused with their names and nothing sent, beside the control; a `HASH` job with an expired verdict is `PQZ_VERDICT_MISSING` with no request to any verifier
(control: the same job on a `PROOF` token is renewed); a `PROOF` token's job unchanged byte for byte. The node's index may read the hash word of a landing on every token
([CTR-PQZ-0083](../contracts/pq-zero-knowledge.md#CTR-PQZ-0083)); it indexes no proof. The creation job of
a PQZ token moves with the config's new field ([CTR-PQZ-0082](../contracts/pq-zero-knowledge.md#CTR-PQZ-0082) point 6).

<a id="second-auditor-jobs"></a>**Payments with a second auditor** ([SAU-0072](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0072),
entries [SAU-0030](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0030)). Status: **BUILT** in the node, UNAUDITED. A PQZ debit on an
`OFFCHAIN` token needs its own `pqz_verdict` until the verifier service serves these entries (SAU-0073, SPECIFIED): without one it waits
`queued` as `PQZ_VERDICT_MISSING`, zero sends, until its envelope's deadline ([NODE-JOB-0022](#NODE-JOB-0022)). That verdict is signed
under the token's `secondAuditorPsid()`, for the taxed payment too, never under `proofSystemId()` or `proofSystemIdTax()`.

| Kind | Entry | Job kind | Row |
|---|---|---|---|
| `zether`, `pqz` | `mtxConfidentialTransferSecondAuditor` | `ua_metatx` | `UAZetherTransferSecondAuditor`, `UAPqzTransferSecondAuditor` |
| `zether`, `pqz` | `mtxConfidentialPayWithTaxSecondAuditor` | `ua_metatx` | `UAZetherPayWithTaxSecondAuditor`, `UAPqzPayWithTaxSecondAuditor` |
| `zether`, `pqz` | `mtxPoolWithdrawHiddenSecondAuditor`, `mtxPoolPayWithTaxSecondAuditor` | `call` | the pool's |
| `pqz` | `mtxPoolWithdrawStepASecondAuditor`, `mtxPoolWithdrawStepBSecondAuditor` | `call` | the pool's |

- **Named fields.** Every field of the contract's entry under Solidity's name; what the twin without a second auditor has keeps its
  name and place. On the Zether token the fields are beside `args.args`: `cAud2`, `auditorUA`, `auditorCheck`, `secondAuditorUA` and, on the
  transfer, `payId` and `recordMode`. On the PQZ token they are in the object `args.second`, the token's auditor's three
  (`auditorUA`, `auditorKeyVersion`, `auditorCheck`) too: `secondAuditorUA`, `secondAuditorKeyVersion`, the copies and openings and, on the
  transfer, `payId` and `recordMode`. A pool payout has them in the structs of its entry. A field the row does not name is
  `BAD_PAYLOAD` with its path (`recordMode` or `payId` of a taxed payment beside `args.args.payId` among them), a struct given as hex
  `HEX_ARGS_REFUSED`. `contract` is always named where both kinds have the entry. The rows are checked against the contracts'
  structs and `smartcontracts/vectors/` (`typed::tests::a_job_with_a_second_auditor_names_its_fields`).
- **The node never chooses C.** It fills no second auditor in, changes none and decrypts nothing ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).
- **What ends a job** ([SAU-0004](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0004); `submit::tests::second_auditor_verdicts`).
  `dead` by the contract's error name: what the same signed bytes never pass, a signed key version below C's current
  one (`SECOND_AUDITOR_KEY_MOVED`) among them. The node does not look for a shared key itself: the contract's refusal is the answer, by
  name. Back in the queue while the payment is valid: C without a key or C's own key when a party
  has the same one (`SECOND_AUDITOR_REFUSED`), and a signed version above the current one (`SECOND_AUDITOR_KEY_MOVED`). `KeyReused` is that
  refusal only when it names C's UA: the one the job names or, for a pool's second step, the one its step A recorded
  (`poolStepASecondAuditor`; unread, the job is back in the queue). Of any other party it is `PQZ_KEY_REUSED`, as on a payment without C.
- **The cap with both auditors** ([SAU-0022](../superpowers/specs/2026-12-27-second-auditor.md#SAU-0022-cap)). A PQZ transfer with the copies of
  both auditors and more payees than its token's `secondAuditorBothMaxPayees()` is `dead`, `SecondAuditorPayeesOverCap`, before any
  simulation, naming the token's figure: the cap is fixed in the deployed release, so the same signed bytes can never land. The node has
  no setting for it. C alone has no such cap.
- **The chain's own limit** (SAU-0061). A payment that the connected chain's block or transaction limit cannot include is `dead`,
  `TX_EXCEEDS_CHAIN_LIMIT`, with the figure and the limit ([NODE-JOB-0028](#NODE-JOB-0028)). The same job may fit another chain.
- **Price and pool entries.** A taxed payment is priced as its twin ([its price](#taxed-payment-price)); a pool payout is its twin's in
  every rule. Not built, for it and its twin alike: the admission of a pool fee and the `POOL_*` waits ([NODE-JOB-0030](#NODE-JOB-0030), SPECIFIED).
- <a id="second-auditor-e2e"></a>**What the e2e shows, and what it does not** (`zether_transfer_with_a_second_auditor_on_anvil`,
  `pqz_transfer_with_a_second_auditor_on_anvil`). On a chain only the transfer with C is run, one payee, without the token's auditor's
  copy. The PQZ run uses 96 dummy bytes as its proof and ciphertexts of ones: it shows the call's shape, `pqzAuth`, the verdict under
  `secondAuditorPsid()`, the proof's hash in state and the index row, not that a real proof fits the statement, that C can read its copy,
  or a token's cap. No taxed payment and no pool payout with C is sent to a contract: for those the evidence is that fields, selectors and
  typehashes equal the contracts'. Both are an open item of the plan (2026-12-27-second-auditor, N1).

<a id="NODE-JOB-0023"></a>**NODE-JOB-0023** — **A PQZ job names the key version it debits; the node refuses a stale, reused or
pending version by name** (group 3g, spec `2026-11-06-pqz-key-versions.md` §7; key records
[CTR-UA-0042](../contracts/accounts.md#CTR-UA-0042), state [CTR-PQZ-0031](../contracts/pq-zero-knowledge.md#CTR-PQZ-0031)). Status:
**BUILT** (T55); the keeper per `(ua, version)` SPECIFIED (the node has no keeper yet). **UNAUDITED.**

- **Fields.** `keyVersion` is a named field of every PQZ debit, rollover and prepare (a `uint64`: a decimal string). The registry
  rows take the version: `setPqzKey(ua, version, …)`, `storePqzPop(ua, version, pqzPop)`. The rollover is one row per kind
  (`UARollOver` on Zether, `UAPqzRollOver` on PQZ).
- **Refusals.** `PQZ_KEY_STALE` (`StaleKeyVersion`: a stale version only migrates or refreshes), `PQZ_KEY_REUSED` (`KeyReused`,
  `dead`), `PQZ_KEY_VERSION_UNKNOWN` (`KeyVersionUnknown`, above current: back in the queue), `PQZ_KEY_ROTATION_PENDING` at intake
  (a version stored without its proof, `dead`, nothing simulated), `PQZ_KEY_ROTATED` (back in the queue, never `dead`) only after a
  `UAPqzKeyCurrent` of a party in the last 10,000 blocks, with the simulation error. The parties of a debit with auditor
  copies include **the auditor the payment names** (`args.auditorUA`), never the token's shared `auditorUA()` in its place;
  a pool job names none and its party is the token's `auditorUA()` (ABS-0009, ABS-0012; BUILT).
- **Indexer rows** ([indexer-feeds.md](indexer-feeds.md#pqz-key-version-rows)): `UAPqzKeyAdded` (feed `pqz_pending`),
  `UAPqzPopStored`, `UAPqzKeyCurrent` (feed `pqz_current`), and `Credited` / `Debited` / `PqzRolledOver` with `key_version`.

<a id="NODE-JOB-0028"></a>**NODE-JOB-0028** — **PQZ jobs on an opening token: named opening fields, the holder-signed rollover,
and refusals by name** (owner 2026-11-13; spec `2026-11-13-pqz-three-keys.md` §13, §14 item 22; key classes
[CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)). Status: **SPECIFIED**. **UNAUDITED.**

- **Key class** is read from the token's `pqzVerifyConfig()` (`pqzOwnKey`, `pqzOpening`); key reads follow the token's scope
  ([CTR-UA-0043](../contracts/accounts.md#CTR-UA-0043)).
- **Fields** (field names as the contract's structs, like every PQZ field: `ownTag`, `vAuditor`). An op 1 on an opening token
  carries `uFrom` (hex of `PqzCt.PK` bytes) and `openingTo` / `openingAuditor`, each `PqzOpening` `{mlkemCt, x25519Eph,
  sealedSeed}` (named, never a hex bundle; `openingAuditor` empty when `auditorOn = 0`); on a token without the opening these
  fields are empty, else the token refuses (`BadPayload`). The signed rollover `mtxRollOverSigned` (row `PqzRollOver`) is a row on
  both relay paths with `ua`, `keyVersion`, `n`, `skip: [u64]` (strictly ascending, length ≤ `ROLL_MAX`, bounded decode by
  length and depth), `validUntilBlock` and the holder's `@ua` signature; the token reads `rollSeq`, `rolled`, `entriesHash` and
  `chainUid` itself; the registry rows `setPqzScopedKey` (with the named `openKem`) and
  `storePqzScopedPop`. `guard.rs`, `CALL_TABLE` and `typed.rs` stay equal to the contract's `mtxSelectors` / `_uaAllowed` in both
  directions. Old hex forms: `HEX_ARGS_REFUSED`.
- **Refusals.** `ROLLOVER_SIGNED_ONLY`: a public rollover job for an opening token, zero sends; no keeper rollover there.
  `AUDITOR_KEY_MISSING`: an `offchain-token` transfer with the auditor on while `pqzScopedKeyOf(auditorUA, token)` has no record,
  refused before any proving; `auditorUA` there is the auditor the payment names (`args.auditorUA`), for a pool job the
  token's `auditorUA()` (ABS-0012; BUILT, `submit::tests::auditor_checks_ask_for_the_named_auditor`). The job waits
  `queued`, and for a named auditor the message says both ways out: the auditor registers a key, or, when the token does not
  list it (`AuditorNotListed`, which only a simulation past this check answers), the sender signs a payment naming a listed one. `TX_EXCEEDS_CHAIN_LIMIT`: an op whose regular + state gas the connected chain cannot include
  (EIP-8037), refused instead of sent. A token whose `pqzVerifyConfig()` reverts is a release
  without the view, class `registry` with the opening off, as every group-3f check reads it (Fable P3-4 proposed a refusal
  by name; not taken: it would refuse every job on such a release, and the simulation already refuses a public rollover on an
  opening token, `RollOverSignedOnly` → `ROLLOVER_SIGNED_ONLY`, zero sends; a node that lies about the view is
  [ARCH-POS-0015](../decisions/ARCH-POS-0015.md)'s).
- **Operators**: the job shape of op 1 and of the rollover changes on opening tokens; a consumer on the old shape gets
  `BAD_PAYLOAD` or `ROLLOVER_SIGNED_ONLY`, never a silent `dead`.

<a id="pqz-owntag"></a>**`ownTag` on every PQZ debit** (group 3h, spec `2026-11-06-pqz-proof-path.md`,
[CTR-PQZ-0034](../contracts/pq-zero-knowledge.md#CTR-PQZ-0034); **BUILT**, T59 `90d857af`, T63 `39fa296c`). The three PQZ debit
argument structs carry `ownTag` (`bytes32` hex), a named field of `args`; a job without it (the shape before 3h) is refused at
intake `BAD_PAYLOAD: args.args.ownTag: missing`. A debit over the lane's cap on a token whose `proofStore()` answers LOG is held
under `PROOF_STORE_OVER_LANE_CAP` ([NODE-JOB-0024](submit-lanes.md#NODE-JOB-0024)).

### <a id="pool-jobs"></a>5.4 Pool jobs

<a id="pool-jobs"></a>The PQZ anonymity design's entries on a pool token ([anonymity spec](../superpowers/specs/2026-11-30-pqz-anonymity.md),
its [PQP-0094](../superpowers/specs/2026-11-30-pqz-anonymity.md#PQP-0094) and [PQP-0095](../superpowers/specs/2026-11-30-pqz-anonymity.md#PQP-0095)
node rows) and, since the anonymity SDK round (controller call 65), the Zether anonymity design's
([its ZAP-0057 and ZAP-0084](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0084)): what the node
guarantees for them is stated here, for every consumer. Status: **SPECIFIED** (the node's pool
round); nothing below is built. The pool spec's "`waiting`" is the node state `queued` under a `POOL_*` reason
([NODE-JOB-0031](#NODE-JOB-0031)). Each entry's wire row is [NODE-JOB-0030](#NODE-JOB-0030)'s.

<a id="NODE-JOB-0030"></a>**NODE-JOB-0030** — **Pool jobs: rows, named fields, bounds, payment, admission, work budget,
simulation.** Status: **SPECIFIED**.

- **Rows.** `typed.rs` rows and `guard.rs` per-kind rules for every pool entry, equal to the pool spec's relay table (PQP-0124;
  on a Zether pool token the Zether design's ZAP-0084) and `selector_audit/` in both directions; no `mtxPoolDeliver` row (PQP-0039). No new job kind
  ([CTR-PQZ-0015](../contracts/pq-zero-knowledge.md#CTR-PQZ-0015)); never on the mesh. One wire row per entry:

  | Entry | Job kind, target | Authorization | Proof, verdict | Block bound | Consumption read ([NODE-JOB-0031](#NODE-JOB-0031)) |
  |---|---|---|---|---|---|
  | step 1 `mtxPoolDepositHidden` (PQP-0020) | its `UAEnvelope` twin only, a `ua_metatx` job on the pool token, as the PQZ debits ([NODE-JOB-0022](#NODE-JOB-0022): the direct overload is the envelope's inner call and no row of any kind; a depositor sends it itself) | the envelope's `auth` (the depositor; `digest` the envelope's typed digest, struct `UAPqzPoolDepositHidden`, PQP-0109) and `args.pqzAuth` | `proof`, `pqz_verdict`, `pqz_fee` | its `PqzTransferArgs`' (a `uint256`) | the envelope's UA nonce `(from, batch, nonce)` |
  | step 2 `mtxPoolDepositComplete` (PQP-0021) | `call`, the pool token, direct | none | `proof`, `pqz_verdict` | `n.validUntilBlock` | `poolDeposit(depositNo)`, matched to the job's step 1 |
  | `mtxPoolWithdraw` (PQP-0026), `mtxPoolWithdrawHidden` (PQP-0027), step A (PQP-0028) | `call`, direct, from the lane its `relayer` names ([NODE-JOB-0008](#NODE-JOB-0008)) | none | `proof`, `pqz_verdict` | the struct's | `poolNullifier(nf)` |
  | step B (PQP-0028) | as above | none | as above | the struct's | `poolStepA(nf).consumed` |
  | the link `mtxPoolLink` (PQP-0029) | as above | none | as above | the struct's | `poolLink(nf).linked` |
  | `mtxPoolRagequit` (PQP-0030) | `call`, direct | `poolAuth` in `args` (no nonce in its struct) | `proof`, `pqz_verdict` | `r.validUntilBlock` | `poolNullifier(nf)` |
  | `mtxPoolDepositPublic` (PQP-0024) | `call`, the pool token, direct (no envelope; PQP-0124) | `poolAuth` of `depositor` | none | `d.validUntilBlock` | the UA nonce `(depositor, batch, nonce)` |
  | `mtxPoolPostAspRoot` (PQP-0038) | `call`, the pool token, direct (no envelope; PQP-0124) | `auth` of `aspUA` | none | `a.validUntilBlock` | the UA nonce `(aspUA, batch, nonce)` |
  | `mtxPqzPoolExclude` ([CTR-GOV-0034](../decisions/CTR-GOV-0034.md)), forwarding to the token's direct entry `poolExclude` (PQP-0037) | `ua_metatx` on the chain's `GovernanceRouter` ([NODE-JOB-0019](#NODE-JOB-0019)); never a token row, the lane holds no role | the `FREEZE` holder's router op | none | none (`valid_until_block` NULL: the entry carries no block bound; the router op's signed `validUntil` is its time bound) | the router op's nonce |

  The `call` rows need the namespace's `allow_call` ([NODE-JOB-0009](#NODE-JOB-0009)), except the unsigned ones and the Zether signed
  ones, which the gateway's door also takes into `~gateway` ([NODE-GW-0003](gateway.md#NODE-GW-0003), controller calls 65, 69); the pool
  token keeps its own replay protection by these records.

  **Zether pool rows** (the Zether anonymity design's ZAP-0084 and ZAP-0057; controller call 65; SPECIFIED, nothing built).
  Every entry is a direct `call` on the pool token, none on `mtxSelectors()` or `_uaAllowed`, none batchable; every
  proof is verified on chain, so no row carries a verdict, and there is no step 2, step B, link or dependent job:

  | Entry | Job kind, target | Authorization | Proof | Block bound | Consumption read ([NODE-JOB-0031](#NODE-JOB-0031)) |
  |---|---|---|---|---|---|
  | `mtxPoolDepositHidden` (ZAP-0015) | `call`, the pool token, direct (no envelope) | `auth`, the depositor's signature over the entry | `transferProof`, `depositProof` | the entry's `validUntilBlock` and `t.validUntilBlock`, the earlier | the depositor's `sendCounter` past `t.sendCounter` |
  | `mtxPoolDepositPublic` (ZAP-0017) | `call`, direct | `auth` of `depositor` | none | `validUntilBlock` | `poolNonce(depositor)` past `nonce` |
  | `mtxPoolWithdraw` (ZAP-0020), `mtxPoolWithdrawHidden` (ZAP-0062) | `call`, direct, from any lane (`relayer` is the fee's payee only and binds no sender) | none | `proof` | `w.validUntilBlock` | `poolNullifier(nf)` |
  | `mtxPoolRagequit` (ZAP-0022) | `call`, direct | `auth` of the label's depositor | `proof` | `validUntilBlock` | `poolNullifier(nf)` |
  | `mtxPoolSetAspRoot` (ZAP-0026) | `call`, direct | `auth` of `aspUA` | none | `validUntilBlock` | the pool's `aspSeq` at or past `seq` |
  | `mtxZetherPoolExclude` ([CTR-GOV-0034](../decisions/CTR-GOV-0034.md)), forwarding to the token's `poolExclude` (ZAP-0025) | `ua_metatx` on the chain's `GovernanceRouter` ([NODE-JOB-0019](#NODE-JOB-0019)); never a token row | the `FREEZE` holder's router op | none | none (the router op's signed `validUntil` is its time bound) | the router op's nonce |

  What this rule states below applies to these rows as to the PQZ ones where it names no PQZ-only part: bytes, the
  two bounds, admission (a `first_spend` claim by the nullifier for a withdraw and a ragequit), the work budget, the
  simulation and settlement; of [NODE-JOB-0031](#NODE-JOB-0031)'s reasons only `POOL_ROOT_STALE` and `POOL_WORK_BUDGET`
  arise. Pins (build tests): one wire row per entry built from named fields and simulated; a withdraw sent from a lane
  whose address is not `relayer` landing (no lane binding); the hidden deposit's `auth` refused by simulation when
  signed by another UA. Pin: step 1 on an `OFFCHAIN` pool token as `{kind: "ua_metatx", payload: {op: {entry:
  "mtxPoolDepositHidden", contract: "pqz", token, envelope, args: {args, commitment, delivery, proof, pqzAuth, accHint,
  pqz_verdict, pqz_fee}, auth}}}`, `pqz_fee` the proof's fee word ([NODE-JOB-0022](#NODE-JOB-0022)), accepted, its `digest` the envelope's typed digest, consumed by the envelope's UA nonce; the same entry as a `call`
  refused `403 CALL_TARGET_REFUSED`.
- **Bytes.** The node builds every pool call from named fields (the entry's struct, `proof`, `pqz_verdict`, the signed
  entries' `UASig`); a hex or packed form is `HEX_ARGS_REFUSED`; every decode is bounded by length and depth before any
  allocation.
- **Two bounds, each in its own unit.** A pool job keeps its row's block bound as `valid_until_block` (compared with
  block numbers: the head at intake, a final block for `dead`, [NODE-JOB-0031](#NODE-JOB-0031); stored losslessly, a
  `uint64` or step 1's `uint256`, [NODE-STO-0011](store.md#NODE-STO-0011); NULL for the exclusion, whose row has none, so
  only its time bound applies) and `valid_until` in Unix
  seconds as every job (intake step 5, retention, tombstones, purge, [§12](#12-job-states)): the signed time bound where the
  entry carries one ([NODE-GEN-0012](README.md#NODE-GEN-0012): a debit's envelope, a router op's), else the job's own, at most
  `chain.pool_max_valid_for_secs` ahead (default 2,592,000, 30 days, in place of `max_valid_for_secs`: a step 2 may wait
  days for its depositor). Neither is converted into the other; the first to pass ends the job (both passed when the
  node reads them: the time bound first when `valid_until` is below the timestamp of block `valid_until_block + 1`):
  the time bound as any job's expiry (`dead` "expired before submit"; not a link whose dependency row marks its parent
  journaled, [NODE-JOB-0032](#NODE-JOB-0032)), the block bound as `POOL_REPROVE`; a journaled job's only at its settlement
  ([below](#pool-settlement)), read there on final blocks only, never the clock: the block bound passed when the newest
  final block's number is above `valid_until_block`, the time bound when its timestamp is above `valid_until`; while
  the clock is past `valid_until` and the newest final block passes neither, a settlement whose outcome that order
  decides waits, nothing settled (not one that the consumption read or other final evidence decides, nor a link whose
  dependency row marks its parent journaled, whose time bound does not apply), so a node settling at once and one
  recovering later give the same answer. Pin:
  a job whose block bound passes
  first and one whose time bound passes first, each ended by its own bound only, also when both have passed when read;
  a journaled job whose first block above its block bound is canonical but not final (timestamp below `valid_until`)
  while the clock passes `valid_until`: the settlement waits, then `dead` with `POOL_REPROVE` once that block is final,
  the same as a node recovering after it; that block reorged out for one stamped after `valid_until`: "expired before
  submit".
- <a id="pool-payment"></a>**Payment of unsigned jobs.** The node sends a withdraw, a step A, a link or a step B only when the job pays this node
  at or above its quote: `relayer` its lane key and `fee` / `feeL` / `feeB` to its fee recipient (else
  `POOL_FEE_BELOW_QUOTE`, zero sends); on a link token a withdraw and a step A pay nothing until the link lands, so they are
  taken only together with their link ([NODE-JOB-0032](#NODE-JOB-0032)). Step 2 pays no fee: it is taken on this job API,
  from a namespace under its rate limits and quotas (a requester the operator serves, or the depositor's own backend),
  or at the gateway's door under [NODE-GW-0001](gateway.md#NODE-GW-0001)'s fee-0 rule ([NODE-GW-0003](gateway.md#NODE-GW-0003),
  controller call 65), never from the mesh. **Zether:** a withdraw only when its `relayer` is this node's fee recipient
  and its `fee` at or above its quote, and a hidden deposit only when `t.beneficiaryUA` is and the transfer's inner fee
  is (the Zether design's ZAP-0057; `POOL_FEE_BELOW_QUOTE` otherwise); its other signed rows pay nothing (fee 0) and are taken
  from a namespace or at the gateway's door under NODE-GW-0001's fee-0 rule (controller call 69). `GET /v1/info` lists per pool token the minimum `fee`,
  `feeB`, `feeL` it takes (one named minimum per priced entry, SPECIFIED: the PQZ node spec's PQP-0128 adds `feeHidden` and `feeA`, the Zether one's ZAP-0089 `withdraw_hidden`; controller call 302) and its `pool_release_margin_blocks` ([NODE-JOB-0032](#NODE-JOB-0032)); lane caps and quotes apply
  [NODE-JOB-0034](#NODE-JOB-0034)'s gas fit.
  <a id="pool-fee-rule"></a>**The entry's fee rule decides** (Change, owner 2026-12-25; SPECIFIED; enforced for the pool
  entries with the pool round, [NODE-JOB-0037](#NODE-JOB-0037)). A priced pool entry (a row with a fee field: the PQZ
  design's `fee`, `feeB`, `feeL`; the Zether design's withdraw `fee` and a hidden deposit's inner fee) resolves through its
  own function entry by NODE-JOB-0037's resolution, read once at the intake and again at each later check this rule names.
  The state of that rule is the whole payment check of the entry's fee:

  | The rule's state | `fee_min` announced | A job at fee 0 | A job at a fee above 0 |
  |---|---|---|---|
  | no fee (`charge = false`) | `"0"` | taken, as a fee-0 entry | taken |
  | a fixed minimum, or converted (`charge = true`); the chain's `fee_recipient` set | the minimum; converted: the least fee that meets the quote | `POOL_FEE_BELOW_QUOTE` | at or above the minimum and paid to this node: taken; below it, or paid to another payee: `POOL_FEE_BELOW_QUOTE` |
  | `charge = true`; the chain's `fee_recipient` unset | none | `POOL_FEE_BELOW_QUOTE` | `POOL_FEE_BELOW_QUOTE` |
  | no fee token (`enabled = false`) | none | taken, as a fee-0 entry | `POOL_FEE_NOT_TAKEN` |

  Two refusals, two cases, never one for the other. `POOL_FEE_BELOW_QUOTE`: the rule charges and the job does not pay this
  node its minimum; a fee of 0 is such a job, and so is every job on a chain with no `fee_recipient`, where nothing can be
  paid to this node. `POOL_FEE_NOT_TAKEN`: the rule is no fee token and the job carries a fee above 0; it is never the answer
  to a fee of 0 and never the answer under a rule that charges. Both are given before admission, the work budget and the
  simulation, with zero sends and nothing queued (`422` here; the gateway's contract at its door). The two rows with no
  announced minimum differ in what they take: under `enabled = false` a fee of 0 is taken, under an unset `fee_recipient`
  nothing is. A fee-0 entry (a row with no fee field, or a priced row at fee 0 in the first or the last state) is taken on
  this job API from a namespace under its rate limits and quotas, and at the gateway's door under
  [NODE-GW-0001](gateway.md#NODE-GW-0001)'s fee-0 rule: a `private` chain takes it, a `public` chain refuses it
  `FEE_ZERO_NOT_SPONSORED` until sponsor policies are built, then unless one matches
  ([NODE-GW-0003](gateway.md#NODE-GW-0003)). The PQZ design's `relayer` check (`RELAYER_NOT_OURS`) and a link token's
  rule above stand beside this table, unchanged. Pins: an entry under `enabled = false` at fee 0 queued on a `private`
  chain and refused `FEE_ZERO_NOT_SPONSORED` on a `public` one; the same entry at fee 1 refused `POOL_FEE_NOT_TAKEN`
  before the simulation, zero sends; the same fee under `charge = true` with `fee_recipient` unset refused
  `POOL_FEE_BELOW_QUOTE`, and at fee 0 refused `POOL_FEE_BELOW_QUOTE` too (the control that keeps the two cases apart).
- **Admission: one claim per operation.** A claim `(chain_key, token, class, key)` in `pool_spend_claim`
  ([NODE-STO-0011](store.md#NODE-STO-0011)) is held by one live job, in any lane or namespace, survives restarts and is
  released in the transaction that makes its job terminal (a continuation's also in the one that returns it to
  `queued`); a journaled job's only at its settlement (below). Class `first_spend`, keyed by the nullifier, for a withdraw,
  a merged hidden withdraw, a step A and a ragequit (one class: only one first spend of a note lands; a `CREATOR`
  withdraw raced by its creator's ragequit is refused), is inserted at intake, store only, no RPC ([§6](#intake)), in
  step 8's transaction after the idempotency lookup (a stored submission with the same key and hash is answered first,
  [NODE-JOB-0004](#NODE-JOB-0004)); a claim another live job holds refuses the new job `422 POOL_NOT_ADMITTED: pending`
  (classified by constraint, as step 8's indexes). Classes `link` and `step_b`, keyed by the nullifier, and `step_2`,
  keyed by `depositNo`, continue a record already in state, which any submitter can name: they claim nothing at intake
  (an unverified job that arrives first never blocks a valid one, and a fresh proof's step 2 may wait beside an older
  one of the same credit, [NODE-JOB-0031](#NODE-JOB-0031)). Their claim is inserted in the job's journal transaction
  (`leased → signed`), after its release ([NODE-JOB-0032](#NODE-JOB-0032)) and its simulation passed, so only a job whose
  prerequisite is canonical and whose proof verified holds it, and is taken again at its next journal. The lease skips
  a job whose claim another live job holds (no attempt counted, as it skips a digest in flight,
  [NODE-JOB-0006](#NODE-JOB-0006)); a claim lost to a concurrent journal returns the job `leased → queued` (in flight on
  another path, [§12](#12-job-states)). Pins: a junk standalone link accepted first and a valid one second: both
  accepted, the junk one refused at its simulation, the valid one sent; two valid links of one nullifier: one sent, the
  other `consumed`; step 2s of deposit number 0 on two pool tokens of one chain in flight together; two step 2s of one
  credit: one in flight at a time, also across a restart.
- <a id="pool-settlement"></a>**Settlement: one rule for a journaled pool job.** From its journal transaction
  (`leased → signed`) a pool job is *journaled* until its outer nonce is *settled*: a receipt at that nonce is final
  under the chain's finality rule (`chain.finality_mode`, `finality_depth`, `finality_quorum`, the indexer's,
  [NODE-GEN-0008](README.md#NODE-GEN-0008)). (1) **Only the settlement changes it.** While journaled the job stays
  `signed` / `broadcast`, keeps its claim and its dependency rows, is never leased, takes no waiting reason, and a
  cancel or an attachment is answered by (4); a receipt at the head, its block reorged out, a bound or a verdict
  passing, a deny-list entry ([NODE-OPS-0014](ops.md#NODE-OPS-0014)) and its parent's or pair's failure change none of
  this: [NODE-JOB-0032](#NODE-JOB-0032)'s `POOL_PARENT_FAILED` reads the child's state under the group's row lock and
  leaves a journaled child, released by its own records, to its settlement, whose outcome it takes (`mined` included),
  never `POOL_PARENT_FAILED`. (2) **Every path goes through one step.** A receipt, a stuck round before a bump or a
  resend, cold start, a bound or a verdict passing and a replacement deferred for work units (below) only decide
  whether the job's operation transaction can still serve it; a cancel changes nothing ((4)). Each stuck round first
  makes the job's consumption read (its wire row's, whatever the lane's `meta` holds: step 2, step B and a link are
  `call` jobs with none, [NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009)) at the block whose lane count the round read,
  where the nonce is unused; a read that fails decides nothing that round (no bump, no resend, no gap-filler, an
  existing gap-filler's bump included). An operation replacement is tried only when that count equals the nonce (every
  earlier nonce of the lane used there); below it the round defers the replacement, every hash still tracked (a
  replacement simulated without the lane's earlier pending transactions could be refused for their absence, e.g. a
  later deposit's subject nonce). A renewal ends the round whichever way it is answered (`200`, or `202` and a later
  fetch): the next round, the verdict kept, makes its reads afresh before any simulation or signing. The operation cannot serve when it is gone from the mempool at cold start
  ([NODE-LANE-0004](submit-lanes.md#NODE-LANE-0004)), when that read finds its record written, when one of its bounds has
  passed, when its nonce's `pool_nonce_tx` rows carry an earlier `restore_epoch` than the store's (journaled before a
  restore, whose backup may predate a decision made here, [RB-08](runbooks.md#rb-08-restore)), when its verdict
  expired or its epoch passed and no renewal replaces it (a step 2's, which only its depositor authorizes,
  [NODE-JOB-0034](#NODE-JOB-0034)), or when its replacement fails, before it is sent, one of these in this order:
  [NODE-JOB-0034](#NODE-JOB-0034)'s fit before a verdict request (a renewal's, by the current verifier's worst shape; no
  request made); then, its work units reserved (below) and its verdict renewed where its class renews, the job's
  simulation (below; `UnknownAspRoot` included) at that same block, which holds no transaction at the nonce and so
  never the one it would replace; the gas fit of the transaction to be signed, whose gas limit is that simulation's
  ([NODE-LANE-0023](submit-lanes.md#NODE-LANE-0023)'s estimate + 20 % within its caps, never one kept from an earlier
  hash). Then nothing but the gap-filler is sent at that nonce, for good: the decision is the gap-filler's row in
  `pool_nonce_tx` ((3)), written when the decision is made, also while the fee cap keeps that gap-filler unsent (it is
  sent once the cap allows), and read before any replacement, after a restart or a reorg too. **The winner** is the
  transaction at the lane's nonce in a final block, with its receipt (hash, status, block hash): found through the
  kept hashes ((3)) or, when none has a receipt while the lane's count at a final block is past the nonce, through the
  lane's address and nonce: the first final block whose count passes it and its transaction from the lane at that
  nonce. That read, and the settlement's consumption and `dead`-evidence reads below, each at a final block, are agreed
  as the indexer agrees events ([NODE-IDX-0001](indexer-feeds.md#NODE-IDX-0001)): at least `finality_quorum` endpoints return the same complete
  answer at the same final block hash ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)'s per-node agreement over the whole
  read), another winning hash or status a disagreement; a disagreement or a failed read settles nothing that round,
  the journal, rows and claim kept. The waiting reason alone is read at the canonical head when the settlement is
  written, as [NODE-JOB-0031](#NODE-JOB-0031) reads it for any queued job; that read failing also settles nothing that
  round. A winner whose hash the store does not keep ((3), or adopted,
  [NODE-RUN-0003](runbooks.md#NODE-RUN-0003)), whatever its shape (a 0-value self-send of the lane included), is
  unexplained use of the lane key: it settles nothing, and the lane does not lease, as at a foreign nonce
  ([store.md](store.md#durability)), until `lane accept-nonce` adopts that reviewed hash (`--confirm-winner`) under
  [RB-04](runbooks.md#rb-04-foreign-nonce): once matched to a send of ours that a restore lost (the nonce's rows of an
  earlier `restore_epoch`), else only after RB-04's step 2. The job changes state in one transaction, the
  settlement's, by the winner. A winner calling the job's entry over its named fields (its verdict may differ: the
  original, a replacement, an adopted hash) is its *operation*; any other (its gap-filler) is not. An operation that
  succeeded: `mined`. Otherwise the settlement reads at the newest final block when it is written (at or past the
  winner's, so final evidence that came later counts) and takes the first that holds: `consumed` when the consumption
  read finds the record; `dead` when a bound has passed (above: the block bound with `POOL_REPROVE`, the time bound by
  the newest final block's timestamp, "expired before submit", both read as above) or other final evidence holds ([NODE-JOB-0031](#NODE-JOB-0031)); a reverted
  operation `reverted`; `queued` under the first of [NODE-JOB-0031](#NODE-JOB-0031)'s reasons that holds at the canonical
  head then (the verifier, clock and work budget then current, not those at the winner's block); `queued` under none,
  leased as any job. A reverted operation's receipt and cost are kept whatever the outcome. A continuation's claim is
  released in that transaction when the job leaves the journal, a first spend's when it is terminal. (3) **Every hash
  is kept.** Each hash that can settle the nonce (the original, each replacement, each
  gap-filler) is stored with its kind before it is sent and kept until the settlement (`pool_nonce_tx`,
  [NODE-STO-0011](store.md#NODE-STO-0011)), so a restart, however late, asks each one for its receipt and finds the winner.
  (4) <a id="pool-answers"></a>**Answers by state.** A cancel and an attachment are answered by the job's state at the
  request, read under the job row's lock (a group's rows' lock for a group, [NODE-JOB-0032](#NODE-JOB-0032)); a pool job is
  never on the mesh, so never published. An attachment is answered in one order in every state: fields equal to one
  this job accepted `200`, the current snapshot, no dispatch; else, while an accepted one is usable
  ([NODE-JOB-0036](#NODE-JOB-0036)), `409 IDEMPOTENCY_MISMATCH`; else the last column:

  | State at the request | Cancel ([NODE-JOB-0007](#NODE-JOB-0007)) | Any other attachment ([NODE-JOB-0035](#NODE-JOB-0035)) |
  |---|---|---|
  | `queued`, `leased` | `cancelled`; until its group's parent is journaled, with every other job of the group, all or none: a member `signed` / `broadcast` makes it `409 TOO_LATE`, nothing changed, and a terminal member is left as it is; a link whose dependency row marks its parent journaled `409 TOO_LATE` | the route's checks: accepted only under `POOL_REQUEST_AUTH`, `422 REQUEST_AUTH_REFUSED` with `QUORUM_UNFIT` under `POOL_QUORUM_UNFIT`, `NOT_WAITING` otherwise |
  | journaled (`signed`, `broadcast`) | `409 TOO_LATE {state}`, nothing changed | `422 REQUEST_AUTH_REFUSED` (`NOT_WAITING`) |
  | terminal | `409 TOO_LATE {state}` | `422 REQUEST_AUTH_REFUSED` (`NOT_WAITING`) |

  Pins: a step 2 gap-filled at cold start, before its gap-filler is final: still `signed`, a cancel `409 TOO_LATE`,
  its `valid_until` passing ends it only at the settlement, a fresh proof's step 2 of the same credit skipped (also
  across a restart); after, the credit pending and the job's bounds live: `queued` with its claim released, a cancel
  cancels it, the fresh one leased and sent; a step 2 whose original lands successfully at the head and whose block is
  then reorged out before it is final: `broadcast` with its claim held and a fresh step 2 of the credit skipped
  throughout, then the original final: `mined`; a broadcast step 2 (a direct `call`, `meta` none) stuck while another
  sender's completion is in state: the consumption read made, no bump, the gap-filler sent, the job `broadcast` with
  its claim held; that read failing: no bump and no gap-filler that round; that completion reorged out and the original
  final: `mined`; the gap-filler final with the completion at that block: `consumed`; a lane waiting at its fee cap
  beyond `feed_retention_secs` and the node down, then a restart: an old operation hash the winner, `mined`; an old
  gap-filler hash the winner, the settlement's reads; a step 2's gap-filler final, the credit pending, with: its block bound below that
  block, `dead` with `POOL_REPROVE`; its time bound passed, `dead` "expired before submit"; a verifier rotation to a
  quorum over the gas fit, `queued` under `POOL_QUORUM_UNFIT` and an attachment `422` (`QUORUM_UNFIT`); a `PRECOMPILE`
  token, `queued` under no reason and leased; an `OFFCHAIN` token whose verdict expired or epoch passed, the proof live,
  the quorum fitting and no usable attachment held, `queued` under `POOL_REQUEST_AUTH` (a `job_event`), an attachment
  accepted and the step 2 completed; that step 2 broadcast with its verdict expired, its nonce unsettled: no renewal,
  the gap-filler sent, a new attachment `422 REQUEST_AUTH_REFUSED` (`NOT_WAITING`), the attachment it accepted before
  its journal, posted again (its response lost), `200` with the current snapshot and no dispatch; the original final
  first, where its verdict held: `mined`, no attachment taken; a queued local step A whose compatible step A landed
  through another sender, its step B released and `broadcast`, then a deny-list entry for the pool's call target: the
  step A `dead`, the step B still `broadcast` with its claim, then its original final: `mined`; a stuck step 2 at the
  fee cap that observes another sender's completion: the gap-filler's row written, nothing sent; then a restart, the
  completion reorged out, the credit pending, the cap raised: the gap-filler sent, zero operation bumps; the final
  block's hash agreed by the quorum while the endpoints differ on the hash at the nonce (the first one the operation's
  success, another the gap-filler): nothing settled, journal and claim kept, settled once they agree; a backup taken
  just after the original's journal at `n` (`journal_max = n`), a replacement at `n` signed after it and winning, the
  backup restored with the pending count `n + 1`: the winner found by the lane's address and nonce, the lane not
  leasing and nothing settled until `lane accept-nonce` adopts its hash, then the job's operation, `mined`, an
  incomplete read keeping the row and claim; that replacement a fee-only one that reverted, with no consumption and no
  final evidence: `reverted`, its receipt and cost kept, never `queued`; a step 2 operation past its `validUntilBlock`, the
  gap-filler sent, the credit pending at the final block: the original winning reverted, `dead` with `POOL_REPROVE`,
  its receipt and cost kept; the gap-filler winning, the same `dead`; a journaled withdraw with a current verdict whose
  association root is evicted: the replacement's simulation refused, zero operation replacements, the gap-filler sent,
  at settlement `queued` under `POOL_ROOT_STALE`; the consumption read failing on the round that would bump an existing
  gap-filler: no send that round; a gap-filler included at `H` while the quorum fits and the verifier changed to an
  unfit quorum before `H` is final: `queued` under `POOL_QUORUM_UNFIT`, no `POOL_REQUEST_AUTH` event, also after a
  restart past both; a step 2 settled `mined` with its accepted request unexpired and its verifier and epoch current:
  that attachment again `200`, a different one `409 IDEMPOTENCY_MISMATCH`, a different one once the accepted one is no
  longer usable `422 REQUEST_AUTH_REFUSED` (`NOT_WAITING`); a backup taken while a step 2's original at `n` is pending,
  then another sender's completion observed and the gap-filler's row written at the fee cap, the backup restored, the
  completion reorged out, the cap raised: the gap-filler sent, zero operation replacements; on an intact store a
  0-value self-send of the lane key, never kept, winning a journaled nonce: nothing settled, the lane not leasing
  ("used outside this store"), then RB-04 step 2 in its order: the reviewed hash adopted, the job settled and its claim
  released, the lane removed after, zero leases on it throughout; a step 2's original pending at `n`, the credit pending at the block the round read:
  the replacement simulated there passes and is bumped (the original's own effect never seen as `PoolCreditConsumed`);
  a journaled step B whose verdict expired after a rotation: to a fitting quorum, one verdict request, renewed and
  bumped; to a quorum over the gas fit, zero verdict requests, the gap-filler, at settlement `POOL_QUORUM_UNFIT`; after
  a restart, a renewed `poolNoteOut` verdict needing more gas than the original's limit and fitting the caps: the
  replacement signed with its simulation's gas limit; a gap-filler won at `H`, the credit pending, the node down until
  a final block past the block bound: `dead` with `POOL_REPROVE`, zero `POOL_REQUEST_AUTH` events; a reverted
  original, no consumption, both bounds passed by its settlement: the time bound first, `dead` "expired before
  submit"; the block bound first, `dead` with `POOL_REPROVE`; its receipt and cost kept in each; two public deposits of
  one depositor at consecutive subject and outer nonces, both pending and stuck: the second's replacement deferred while
  the lane count is below its nonce, never a gap-filler for that reason, then tried once the first is used; a step B
  whose renewal answers `202` and arrives after a final block past its block bound: zero operation bumps, the gap-filler;
  the same renewal arriving with the bounds live: the next round's reads, then one bump; the newest final block with a
  fitting verifier and the head with a rotation to an unfit quorum, a step 2 with no usable attachment: `queued` under
  `POOL_QUORUM_UNFIT`, zero `POOL_REQUEST_AUTH` events; required build tests: one usable verdict
  delivered once by a delayed `200` and once by `202` and a fetch, a final block past the block bound observed before
  either is used: zero operation bumps in both; at one final block lagging the clock past `valid_until`: a protected
  link's gap-filler settled back to `queued`, a job whose proof-bound key is superseded there `dead` with
  `POOL_REPROVE`, an ordinary job whose bounds' order is still open kept journaled.
- **Admission after acceptance.** At lease and at release (reads at the pinned block, never an HTTP answer): a first
  spend needs its nullifier unspent, a link its link record present and not landed, a step B its step-A record
  unconsumed and, with the link, the link landed, a step 2 its credit unconsumed. A record already written is the job's
  consumption read (`consumed`, [NODE-JOB-0031](#NODE-JOB-0031)); a prerequisite not yet present keeps a child under
  `POOL_PARENT_PENDING` ([NODE-JOB-0032](#NODE-JOB-0032)). A retry after each receipt is re-admitted by the same rule.
- **Work budget.** Each namespace has a budget of proof work on its unsigned pool jobs (`pool_work_per_minute`, default
  6; a junk proof costs a full verify): each simulation and each local proof check (a fee-deferred parent's op-14
  check and the registration proofs its check (2) verifies outside the cache, [NODE-JOB-0032](#NODE-JOB-0032); the
  `pqz-offchain` check before a `poolNoteOut` request signature, [NODE-JOB-0034](#NODE-JOB-0034)), retries included, takes
  one unit. Units come from one counter per namespace in the store's owner process
  ([NODE-STO-0004](store.md#NODE-STO-0004)), so no two lanes spend the same unit, and are reserved before the work starts:
  a lease reserves, in its CAS, the most its run can take, counted from the job at lease (its simulation; a
  fee-deferred parent's op-14 check; one per key that check (2) names at each checkpoint the run reaches, the parent's
  projected link or a link's own verdict fetch, [NODE-JOB-0033](#NODE-JOB-0033); a `poolNoteOut` check where no usable
  verdict is held), and returns what it did not use when it ends, to the minute it was reserved in: a unit returned
  after that minute has ended is dropped. Work that starts outside a lease (a verdict renewed for a replacement at a
  journaled nonce, its key checks included) reserves its units the same way first. A job whose namespace has fewer
  units left in the minute than its lease needs is not leased: it waits `queued` under `POOL_WORK_BUDGET`
  ([NODE-JOB-0031](#NODE-JOB-0031)), no attempt counted, and resumes in a minute with enough. A replacement short of its
  units is deferred, not the job: the job stays journaled with its transaction tracked as sent
  ([settlement](#pool-settlement)), and the replacement runs in a minute with enough. Pins: a namespace past its
  budget, and one with one unit left, each with a fee-deferred pair queued: no op-14 check and no simulation until the
  next minute, `attempt_count` unchanged; then the checks and the simulation in one run; an `OFFCHAIN` fee-deferred
  parent needing its own verdict, with two units left: not leased; an `OFFCHAIN` link released after a restart, its
  registration cache cold and no verdict held: with two units left not leased, with three leased and run; a warm
  registration cache: its unused units returned; a run reserving at the end of a minute and returning a unit after
  another lane spent the next minute's six: nothing credited, that lane's next job not leased; a replacement deferred
  for units: the original's receipt arriving meanwhile ends the job by it at the settlement, and with no receipt the
  replacement sent after the refill.
- **Simulation.** Every pool job is simulated before any send and a reverting one refused by name: `UnknownRoot` /
  `UnknownAspRoot` is `POOL_ROOT_STALE`, a proof-bound input ([NODE-JOB-0031](#NODE-JOB-0031)); another pool error under its
  contract name. A queued withdraw of a lane is ordered before that lane's newer inserts.
- **Reads.** The indexer serves the pool's events as feed rows and its ordered pages from state through the pool read
  route ([indexer-feeds.md](indexer-feeds.md#pqz-pool-rows)), never a read that matters from logs alone.
- A submit option that holds a governance exclusion back from gossip until its inclusion is **PLANNED** (PQP-0094); until it
  exists the issuer accepts that a watched holder can withdraw first.

<a id="NODE-JOB-0031"></a>**NODE-JOB-0031** — **A pool job waits under a named reason, ends `dead` with `POOL_REPROVE` only on
final evidence that its proof is unusable, and is `consumed` by its own record.** Status: **SPECIFIED**.

- **Waiting.** A pool job that waits is `queued` with `last_error` its reason and is never leased while the reason holds
  (no simulation, no verdict request, no broadcast); the node rechecks the reason at each new block it reads. The
  reasons: `POOL_PARENT_PENDING` (a dependent job before its prerequisites are canonical, [NODE-JOB-0032](#NODE-JOB-0032);
  a step 2 before its deposit record is final, below, the reason every step 2 is accepted under),
  `POOL_QUORUM_UNFIT` (the current verifier puts the job over the gas fit, [NODE-JOB-0034](#NODE-JOB-0034)),
  `POOL_REQUEST_AUTH` (an `OFFCHAIN` step 2 holding no usable verdict or attachment, waiting for a fresh request
  authorization of its depositor,
  [NODE-JOB-0034](#NODE-JOB-0034), [NODE-JOB-0035](#NODE-JOB-0035), [NODE-JOB-0036](#NODE-JOB-0036)), `POOL_WORK_BUDGET`
  ([NODE-JOB-0030](#NODE-JOB-0030)), `POOL_ROOT_STALE` and `POOL_INPUT_STALE: <input>` (below). A job that meets several reasons
  waits under the first in this order, and nothing a later reason allows (an attachment under `POOL_REQUEST_AUTH`,
  [NODE-JOB-0035](#NODE-JOB-0035)) happens while an earlier one holds. A change of reason, or its
  clearing, is written as a transition is: a `job_event` row and `job.last_seq` in one transaction, so the jobs feed
  ([NODE-IDX-0004](indexer-feeds.md#NODE-IDX-0004)) delivers it, expiry and restart reconciliation included; the same reason
  read again writes nothing. A waiting job keeps its statement and proof across restarts
  ([NODE-STO-0011](store.md#NODE-STO-0011)); waiting never makes it `dead`, only its bounds and `POOL_REPROVE` do.
- **`POOL_REPROVE`**: the job ends `dead` with `error = POOL_REPROVE` only on evidence, read at a **final** block, that its
  bytes can never land: its `valid_until_block` below that block, or an input its proof binds changed in a way no later
  block reverses: a key version the statement reads superseded, the note root out of its window (the note tree only
  grows, so a root never returns), the parent record the proof binds replaced (a step 2's deposit, below). Until such a
  change is final, and for a refusal a later block may lift, the job waits under `POOL_ROOT_STALE` or
  `POOL_INPUT_STALE: <input>` and resumes if the input returns. An association root out of the window is such a
  refusal under both modes: a `NAMED_ASP` root the ASP may post again (PQP-0038), a `CHAIN_DERIVED` root an exclusion can
  restore (an exclusion writes the empty leaf and pushes the recomputed root, PQP-0037, so excluding the leaves added
  since an earlier root returns that root); the eviction alone never ends the job, which ends as any pool job: by
  either bound ([NODE-JOB-0030](#NODE-JOB-0030)), its consumption, or other final evidence above. A journaled job
  (`signed`, `broadcast`) is `dead` only at its nonce's settlement ([NODE-JOB-0030](#pool-settlement); `signed → dead`,
  [§12](#12-job-states)).
  Never for an expired or old-epoch verdict, which is renewed over the same proof ([NODE-JOB-0034](#NODE-JOB-0034)). The
  obligation stays in contract state and a new job with a fresh proof, which the spending wallet makes, completes it
  (owner 2026-11-30: no state-machine change). Pins: a `NAMED_ASP` root evicted and posted again while the struct is live:
  the job waits under `POOL_ROOT_STALE` and lands, never `dead`; a `CHAIN_DERIVED` root evicted by a final exclusion: the
  job waits under `POOL_ROOT_STALE`, `dead` with `POOL_REPROVE` only once its block bound passes at a final block, or
  `dead` "expired before submit" when its time bound `valid_until` passes first, the root still absent; a
  key rotation seen at the head and reorged out before final: the job resumes, never `dead`; the same rotation final:
  `dead` with `POOL_REPROVE`.
- **Consumption.** Each entry's read is its wire row's ([NODE-JOB-0030](#NODE-JOB-0030)) at the read block: the unsigned
  entries and the ragequit their own records, the signed entries with a nonce or counter that one. A step 2 is
  released, and its read made, only at a block where its deposit record is **final** (until then it waits under
  `POOL_PARENT_PENDING`): `poolDeposit(depositNo)` with `source = 1` and the `commitment` the job's statement was built
  over. A final record and its credit (`u`, `v_t`, which the statement reads, PQP-0021) are never replaced, so the credit
  the job is checked against is fixed. Its consumption is then `status = 2` (step 2 sets it as it consumes the credit)
  with the leaf at the record's `leafIndex` equal to `n.leaf`: the job's effect is that leaf at that deposit number,
  and the leaf fixes the note (value, label and commitment opening, PQP-0021), so a completion landing it is the job's
  effect whoever proved it, over whichever credit bytes. A record at that number from a public deposit or another
  commitment, or a completion with another leaf, is no consumption: it is the parent-record change above; so is a
  final credit the job's proof was not built over (the same commitment, on a replacement branch, with other encryption
  randomness or another amount) until a completion lands `n.leaf`; a refusal of the job's proof over the final credit
  is final evidence. A job whose
  record is written is `consumed` ([G6](README.md#NODE-GEN-0006)), read before every send, after every revert and, for a
  waiting job, at each new block (`queued → consumed`, [§12](#12-job-states)); a journaled job only at its nonce's
  settlement ([NODE-JOB-0030](#pool-settlement)).
- **A superseded step 2.** A waiting step-2 job whose credit another completion consumed (a fresh proof's job, here or
  at another relayer) is `consumed` by that read, never `dead` for it; its submitter reconciles the deposit from the
  `PoolDeposited` on `/v1/events` whose `deposit_no` and `leaf` equal the job's (`n.leaf`: the same leaf lands whoever
  completes it, PQP-0021), which the feed delivers only when final ([NODE-GEN-0008](README.md#NODE-GEN-0008)), so a completion
  reorged out books nothing and leaves the credit pending for the wallet's recovery (PQP-0091); `dead` comes only by G6's
  supersession and expiry rule. Pins: a fresh install proving step 2 afresh, its completion first observed and then
  reorged out, then one that becomes final: the old job `consumed`, never `dead`, the deposit reconciled from the final
  `PoolDeposited` only; a hidden step 1 at deposit number `n` orphaned and a public deposit at `n` on the replacement
  branch: the waiting step 2 not `consumed`, `dead` with `POOL_REPROVE` once that branch is final, nothing reconciled from
  the public deposit's event; the same with a hidden step 1 of the job's commitment and another credit at `n`, final and
  completed with another leaf: not `consumed`, `dead` with `POOL_REPROVE`; the same commitment and amount over another
  credit at `n` (other randomness, so other `u`, `v_t` and the same leaf), final: completed by another proof, the job
  `consumed` and the deposit reconciled at `n.leaf`; not completed, the job's proof refused over the final credit,
  `dead` with `POOL_REPROVE`.

<a id="NODE-JOB-0032"></a>**NODE-JOB-0032** — **Dependent pool jobs are accepted with their parent and released once their
prerequisite records are canonical; a fee-deferred parent is sent only after its child is checked.** Status: **SPECIFIED**.

- **Pairs.** One chain `step A → link → step B`: a link depends on its withdraw or step A; a step B on its step A, or on
  a link token on the link. Each child names one parent, by the parent's origin, in its payload's field `after: {scope, producer,
  key, generation}` (same namespace), and arrives in the same `POST /v1/jobs` call; the node inserts the group in one
  transaction or none (each item's result names the refusal). At intake the parent must be in the call
  (`422 POOL_PARENT_MISSING`) and be the child's legal predecessor with the same chain, token and nullifier
  (`422 POOL_NOT_ADMITTED: after`). `after` is part of the child's submission identity: being in the payload, it is in
  [NODE-JOB-0004](#NODE-JOB-0004)'s `payload_hash`, so a retry naming another parent is `409 IDEMPOTENCY_MISMATCH`.
  The pair persists across restarts ([NODE-STO-0011](store.md#NODE-STO-0011)). A call carrying one dependent group (at most
  three jobs) is read up to 3,932,160 B, three times [NODE-GW-0008](gateway.md#NODE-GW-0008)'s job body, each item within that
  figure; any other `POST /v1/jobs` body keeps the job submission's cap, 1,310,720 B ([NODE-GW-0008](gateway.md#NODE-GW-0008),
  [§14](#14-errors-and-limits)). Pins: the largest group at the design set (step A, link and step B, proofs of 186,808,
  202,856 and 202,856 B, 1,185,040 hex characters before ciphertexts and framing) accepted; one byte over 3,932,160 B
  refused `413`; a single submission between 1 MiB and 1,310,720 B accepted.
- **A continuation alone.** A child whose prerequisites already landed (a restored wallet's fresh step B over an
  outstanding step-A record, PQP-0091; a link whose parent landed through another sender) is submitted without `after`
  and released by the check below.
- **Release.** The child's simulation, its `OFFCHAIN` verdict fetch (at a pinned block that contains the parent's
  record) and its broadcast run only once its prerequisites are canonical: its exact prerequisite records read at a
  canonical block, the ones its admission reads ([NODE-JOB-0030](#NODE-JOB-0030)), whatever its parent's job row says
  (mined, `consumed` through another sender, purged with its events, or none for a child alone): for a step B the
  step-A record and, on a link token, the landed link; for a link its pending link record `poolLink(nf)`, present and
  not linked, whose fields its statement reads; with the same chain, token and nullifier. Until then the child waits
  under `POOL_PARENT_PENDING` ([NODE-JOB-0031](#NODE-JOB-0031)). A parent that fails (`reverted`, `dead`) releases nothing: a child not journaled is `dead` with
  `POOL_PARENT_FAILED` and the pair is reported failed (a journaled child, released by its own records, takes its
  settlement's outcome, `mined` included, [NODE-JOB-0030](#pool-settlement)); so is a child whose prerequisite can no longer arrive, read at a
  final block: its nullifier's first spend landed without the record it needs (a ragequit or an unlinked withdraw
  writes no link record, a withdraw no step-A record). If the state at release no longer matches the child's proof (an
  auditor key rotated or replaced, the recipient's key rotated), [NODE-JOB-0031](#NODE-JOB-0031)'s `POOL_REPROVE` rule
  applies (final evidence only).
- **Cancel.** Until the parent's `leased → signed` transition a group is cancelled as one, in one transaction under
  the group's row lock (`FOR UPDATE`); every answer is [NODE-JOB-0030](#pool-answers)'s table (a child released by its
  records and journaled while the local parent waits makes it `409 TOO_LATE`, the group intact; a member already
  terminal is left as it is and blocks nothing); a fee-deferred parent's link
  that expires ends the parent with it (`dead`, `POOL_PAIR_REFUSED: link`); that transition locks the group's rows
  (`FOR UPDATE`) and re-reads the child in the same transaction, so a parent whose child was cancelled or ended is
  never journaled, and marks the link's dependency row `parent_journaled` ([NODE-STO-0011](store.md#NODE-STO-0011)), which
  lives until the link is terminal, whatever becomes of the parent's row (mined, purged). From that transition on (the
  parent can land, a replacement at its nonce included), a fee-deferred parent's link is the only job that pays for the
  parent, and that mark is the evidence every check reads (cancel, lease, the lane's submit, a replacement): a cancel of
  the link is `409 TOO_LATE {state, published: false}`, and its time bound `valid_until` no longer ends it; it ends by its
  block bound, which check (3) puts at least `pool_release_margin_blocks` past the parent's, or by its outcome. A link
  whose parent this node never journaled (landed through another sender, or a link alone) keeps its time bound: the
  node paid nothing for that parent. Any other child stays cancellable alone. Pins: a
  cancel racing a fee-deferred parent's journal: either the group cancelled and zero parent sends, or the parent
  journaled and the link's cancel `TOO_LATE`; a cancel of a queued parent cancels its child; a queued parent step A
  whose compatible step A landed through another sender, its step B released by its records and journaled: a cancel of
  either `409 TOO_LATE`, the group intact, the step B's claim held; that step B then settled `mined`: a cancel of the
  parent `cancelled` (the step B left `mined`, its dependency row gone), a cancel of the step B `409 TOO_LATE {state:
  mined}`, the parent untouched; a pair with an ample block
  margin whose link's time bound passes between the parent's journal and its receipt: the link released and sent; the
  same time bound passing before the journal: zero parent sends; a link waiting under `POOL_QUORUM_UNFIT` past its time
  bound while its mined parent's row and job events are purged, then a node restart and a fitting quorum: the link
  released by its pending `poolLink(nf)` record, matching, and sent; the same with that record absent at the canonical
  block read: the link waits under `POOL_PARENT_PENDING`, zero sends.
- **A fee-deferred parent** (a linked withdraw or linked step A, which pays this node only through its link) is
  broadcast only after these checks of its link, at one pinned block: (1) the link proof verified locally
  (`pqz-offchain`'s op 14) against the statement the parent would create: `π`, the parent's `linkCommit` from its named
  fields, the current key of the auditor of the epoch the parent will record, the link's ciphertext and `ctx`; (2) on
  an `OFFCHAIN` token the key checks the verifier will make (PQP-0062,
  [CTR-PQZ-0030](../contracts/pq-zero-knowledge.md#CTR-PQZ-0030)) on every key the projected link names: the record stores
  proof bytes hashing to its `pqzPopHash`, its `R_REG` proof verifies under `PQZL_ID` over the scoped message (a record
  stored `CHECKED_NONE` is never taken as checked), no other UA or version holds its `pqzKeyHash`, through
  [NODE-JOB-0033](#NODE-JOB-0033)'s ownership index and cache; (3) the link against the parent record the parent would write:
  `nullifier`, `chainUid` and `token` equal the parent's, `linkHash` recomputed as `keccak256(abi.encode(link))` from the
  supplied ciphertext with its lengths checked (`BadPayload()`'s rule), the link's `validUntilBlock` at least the
  parent's plus `pool_release_margin_blocks` (the node's published release margin: the blocks it needs for the child's
  simulation, verdict and inclusion), and the child's encoded transaction, with the verdict shape of the token's current
  verifier priced as the pool spec's §10, within [NODE-JOB-0034](#NODE-JOB-0034)'s gas fit; (4) the link's binding to this
  node: `relayer` its lane key, `feeRecipient` its own, `feeL` and the parent's `fee` at or above its quote, the
  parent's `fee` recipient its own. Check (1) and each registration proof check (2) verifies outside the cache take a
  unit of [NODE-JOB-0030](#NODE-JOB-0030)'s work budget. A failed check
  refuses the pair after acceptance: both jobs `dead` with `POOL_PAIR_REFUSED: <check>`, zero parent sends; a read that
  fails is a transient RPC error (back in the queue, zero parent sends), never a pass and never a refusal.
- Pins: an initially mismatched link, zero parent sends; a live parent with a valid link already expired, and one
  expiring inside the margin, zero parent sends each; on an `OFFCHAIN` token a valid op-14 proof under an auditor
  registration the verifier must refuse (an `offchain-token` record stored `CHECKED_NONE` whose `R_REG` proof fails),
  zero parent sends, with the same pair under a valid registration sent as the positive control; a valid pair followed
  by a final auditor rotation, the child `dead` with `POOL_REPROVE`; a pair surviving a node restart between the parent's
  broadcast and its receipt, the child released once; a restored wallet's step B alone over a landed step-A record,
  released, and the child of a parent `consumed` through another sender, released, never `POOL_PARENT_FAILED`.

<a id="NODE-JOB-0033"></a>**NODE-JOB-0033** — **The node's checks of scoped keys read ownership from state, run at both
checkpoints, and cache by the registration evidence bound to a canonical checkpoint.** Status: **SPECIFIED**.

- **Two checkpoints.** [NODE-JOB-0032](#NODE-JOB-0032)'s check (2) runs at the parent's pre-broadcast pinned block on the keys
  the projected link names, and again at the child's verdict-fetch block (canonical, containing the parent's record,
  [NODE-JOB-0034](#NODE-JOB-0034)) on the keys the actual link names; a failure at the second is the child's
  [NODE-JOB-0031](#NODE-JOB-0031) `POOL_REPROVE` rule. At each the node reads afresh the key's current version at the scope,
  the record's `pqzKeyHash` and `pqzPopHash`, and its ownership.
- **Ownership.** `keyOwner` holds only keys proven on chain, never a record stored `CHECKED_NONE`
  ([CTR-PQZ-0030](../contracts/pq-zero-knowledge.md#CTR-PQZ-0030)), so the node reads ownership from state: the scope's holder
  list (`count` / `at`, read forward across the registry line's generations as the scoped key reads,
  [CTR-UA-0043](../contracts/accounts.md#CTR-UA-0043)) and each holder's versions (`pqzScopedKeyAt`), checked and `CHECKED_NONE`
  alike. Nothing there is deleted, so the walk is complete at the block it is read at. The combined list puts an older
  generation's holders first, so a holder added there appears inside the list, not at its end (`[A, B]` becomes
  `[A, C, B]`): at each check the node reads the whole holder list at the pinned block and indexes every holder not yet
  indexed, wherever it stands, and each indexed holder's versions above the indexed ones. The index maps
  `(chain, registry, scope, pqzKeyHash)` to every `(ua, version)` holding that hash, so no enumeration order decides
  ownership; it carries its canonical checkpoint (block number and hash), is dropped with a discarded checkpoint and
  rebuilt from state after a restart before the first check. A key fails the check when its hash's entry holds any
  `(ua, version)` other than the one checked; a read that fails, or an index not brought to the pinned block, is a
  transient RPC error: zero parent sends, never a pass.
- **Cache.** A cached result of the proof check is keyed `(chain, registry, scope, ua, version, pqzKeyHash, pqzPopHash)`
  and carries the canonical checkpoint it was learned under; an entry whose checkpoint is not an ancestor of the block of
  the check is dropped (a replacement branch can register the same UA, scope, version and key with another registration
  proof, stored `CHECKED_NONE`). The node takes a cached result only when the evidence read afresh equals the entry's key;
  otherwise it checks the stored proof again. The index and the cache live in memory.
- Pins: a warm cache across a branch replacement in which the same auditor UA, scope, version and public key carry
  another registration proof (another `pqzPopHash`, stored `CHECKED_NONE`, failing `R_REG`): zero parent sends, the entry
  learned on the orphaned branch unused; a cross-set auditor key stored `CHECKED_NONE` under a second UA (no `keyOwner`
  claim): zero parent sends, also on the first check after a restart; a registration that changes between the parent's
  block and the child's verdict-fetch block: the second check reads it; a holder `C` added to an older generation after
  the index covered `[A, B]`, holding the auditor key's hash stored `CHECKED_NONE`: zero parent sends.

<a id="NODE-JOB-0034"></a>**NODE-JOB-0034** — **Pool verdicts: requested on the verify route, built with the entry's
proof-system id, renewed by request class, held back while over the gas fit, fitted before every broadcast.** Status:
**SPECIFIED**.

- **Transport.** A pool job's verdict request is the verifier service's `POST /v1/pqz-verify` (VS-0020) with VS-0001's fields:
  the class, the class's request authorization, `verdictValidUntil` and `expiresAt`; its outcomes are `200` with a
  single verifier's verdict or a member's part, `202` pending (fetched by `GET /v1/pqz-verify/{requestId}` or, sealed, by
  `resultId`), or a refusal by name; a request is sent direct or sealed (VS-0020, VS-0030). [NODE-JOB-0022](#NODE-JOB-0022)'s
  `POST /v1/pqz-verdict` ([ops.md](ops.md#pqz-verifier)) serves only its debits, until VS-0071 (a) moves them
  (C6); no pool entry, step 1 included, is fetched there. Every such request, the node's own (a renewal included) as a
  step 2's attachment, has its `pool_request_auth` row and retrieval material written before its first dispatch
  ([NODE-STO-0011](store.md#NODE-STO-0011)), so a `202` survives a restart. The node dials the operator's `[pqz_verifier] endpoints` as
  configured (a toml dial target, [NODE-STO-0003](store.md#NODE-STO-0003); a loopback verifier included); an `msig`
  verifier's members' descriptor URLs, which come from the chain, only through the SSRF guard
  ([admin-auth.md](admin-auth.md#mesh-peer-url)) at every dial, retries and dials after a restart included, no redirects
  followed (VS-0071 (c)). Pin: a loopback `[pqz_verifier]` endpoint dialed; a descriptor URL resolving to loopback
  refused, also after a restart.
- **Construction.** The node rebuilds the `PqzVerdict` as [NODE-JOB-0022](#NODE-JOB-0022) states, with its `proofSystemId` by
  entry: the token's `poolPsid()` for ops 8–12 and 14 (step 2, the withdraws, step A, step B, the ragequit, the link) and the
  token's value `proofSystemId()` for step 1 (op 1) (PQP-0061); `statementHash` over the token's pool statement view for the
  job's named fields (PQP-0061's views), `proofHash` over the job's proof. [NODE-JOB-0022](#NODE-JOB-0022)'s `pqz_fee` applies to
  step 1 only; the requests of ops 8–12 and 14 send `verifierFee = 0`. Request classes (VS-0003, VS-0072): `transfer` step 1,
  `poolNoteIn` step 2, `poolNoteOut` the withdraws, step A, step B and the link, `poolRagequit` the ragequit. Pin: the
  pool spec's §15 swapped-id pair, each built with the right id and each swapped one refused by the token
  (`PqzVerdictMismatch(2)`) in simulation, zero sends.
- **Renewal by class.** A held verdict that expired or whose epoch passed, over a statement and proof that are still
  valid, is renewed from the token's current verifier over the same proof ([NODE-JOB-0022](#NODE-JOB-0022)'s deadline rule),
  never `POOL_REPROVE`; its request authorization is the class's: step 1 and a ragequit with the job's own unexpired
  `pqzAuth` / `poolAuth`, the node choosing the times (VS-0071 (a)); a `poolNoteOut` job with a `PqzVerifyRequest` signed by
  the lane key its context word binds (VS-0071's one request signature), after the node's own `pqz-offchain` check of the
  proof (a unit of [NODE-JOB-0030](#NODE-JOB-0030)'s work budget), with nobody online; a **step 2** never on a node key (the
  node holds no subject key, [NODE-GEN-0001](README.md#NODE-GEN-0001)): it waits under `POOL_REQUEST_AUTH` with its proof
  (a journaled one only from its nonce's settlement, [NODE-JOB-0030](#pool-settlement)), requests no verdict, and resumes when its submitter attaches the depositor's fresh request ([NODE-JOB-0035](#NODE-JOB-0035)).
  A step-2 job on an `OFFCHAIN` token that arrives without a `pqz_verdict` takes the same wait once its deposit record
  is final and its quorum fits (before that `POOL_PARENT_PENDING`, then `POOL_QUORUM_UNFIT`, in
  [NODE-JOB-0031](#NODE-JOB-0031)'s order), so an attachment is taken only over a final credit.
- **Gas fit.** A pool job fits when its encoded transaction is within the chain's transaction gas cap where it has one
  ([NET-EVM-0018](../networks/evm.md#NET-EVM-0018)'s profile `txGasCap`: 2^24 on the SCaaS testnet, none where `null`), the
  lane's `max_gas_per_tx` and the block's limits (regular + state, EIP-8037).
- **Over the gas fit.** While the token's current verifier would put a step 2, a step B or a link over the gas fit (the
  pool spec's §10 worst shape before a verdict is held; the actual encoded bytes once one is), the node neither requests
  a verdict nor broadcasts: the job waits under `POOL_QUORUM_UNFIT`, the verifier configuration is reread at each new
  block, and the job resumes when a fitting quorum is set (a step 2 then to `POOL_REQUEST_AUTH` unless a usable
  authorization is held, [NODE-JOB-0036](#NODE-JOB-0036)).
- **Fit before every broadcast.** The parts are assembled by the client assembly (the pool's PQP-0099; each part a
  result within the verifier service's 64 KiB, VS-0034, which the pool's §10 prices: the per-member committed bound went
  with the service's descriptor, 2026-12-02); then the final encoded transaction, verdict included, against the gas fit; over it the job is not broadcast (another verdict is requested, or the job
  waits).
- Pins: a quorum raised after step A, zero broadcasts and verdict requests while over the gas fit, completion after a
  fitting quorum returns; the same with the verdict expired during the wait and the struct live: a renewed verdict over
  the same proof, no `POOL_REPROVE`; with the struct expired at a final block: `dead` with `POOL_REPROVE`; a `poolNoteOut`
  renewal signed by the node's lane key with nobody online; a step 1 renewed with its unexpired `pqzAuth`, no new request
  signature; on a chain profile without a transaction cap, a step B above 2^24 and within the block, sent.

<a id="NODE-JOB-0035"></a>**NODE-JOB-0035** — **`POST /v1/jobs/{uid}/request-auth` attaches a depositor's request
authorization to a waiting step 2.** Status: **SPECIFIED**. Scope `submit`; the job's own namespace only, else `404
NOT_FOUND` as `GET /v1/jobs/{uid}`. Body, named fields only (an unknown field `BAD_PAYLOAD`, a hex or packed form
`HEX_ARGS_REFUSED`), types as VS-0001:

```json
{ "verifier": "0x…", "pqzVerifierEpoch": 7, "verdictValidUntil": "1800000600", "expiresAt": "1800000120",
  "requestSig": { "keyData": "0x", "signature": "0x…", "members": [] } }
```

- **Caller.** The job's submitter, which is its namespace: any key of that namespace with scope `submit`, as for
  `GET /v1/jobs/{uid}` and [NODE-JOB-0004](#NODE-JOB-0004)'s key (two `submit` keys of one namespace are one submitter; the
  depositor's `requestSig` protects the contents). An API key is a server-side credential and never reaches a wallet
  ([NODE-ADM-0006](admin-auth.md#NODE-ADM-0006)), so no wallet calls this route; the wallet signs and hands the fields to the
  submitter (the pool spec's submitter handoff, PQP-0094). A submitter that lost the `uid` resends its retained original
  submission, which [NODE-JOB-0004](#NODE-JOB-0004) answers with the job's snapshot and `uid`. The submitter learns the
  `POOL_REQUEST_AUTH` wait from its `job_event` or from the job's snapshot (`GET /v1/jobs/{uid}`, also the jobs feed's
  recovery read once the event has passed `feed_retention_secs`, [NODE-IDX-0004](indexer-feeds.md#NODE-IDX-0004)); either
  is enough, the checks below decide.
- **Checks**, in order, at the block the node reads: the job is a step 2 `queued` under `POOL_REQUEST_AUTH`
  (`POOL_QUORUM_UNFIT` or any other state refuses); `verifier` and `pqzVerifierEpoch` equal the token's current ones;
  both times are multiples of 60 and `now < expiresAt ≤ verdictValidUntil`; both are within VS-0004's limits of every
  signer the node will ask, from their descriptors (`expiresAt ≤ now + request_max_secs`, `verdictValidUntil ≤ now +
  valid_max_secs`); the node rebuilds the `PqzVerifyRequest` from the job's **retained** statement, proof and class, the
  deposit record's depositor as `subject` and these fields, and `requestSig` verifies for the depositor under
  `PURPOSE_PQZ_VERIFY_REQUEST` (an `eth_call` of the registry's check). A failure is `422 REQUEST_AUTH_REFUSED` with
  `reason` one of `NOT_WAITING`, `QUORUM_UNFIT`, `VERIFIER_NOT_CURRENT`, `TIME_NOT_MINUTE`, `TIME_ORDER`,
  `TIME_BEYOND_SIGNER_LIMIT`, `SIGNATURE_INVALID`, and leaves the job as it was. The node never signs, edits or relaxes
  the request.
- **Idempotency** on `(uid, payload_hash)`, the hash [NODE-JOB-0004](#NODE-JOB-0004) computes over the parsed body, decided
  under the job row's lock (`FOR UPDATE`), so two concurrent calls are ordered: fields equal to any attachment this job
  accepted (its hash kept for the job's retention, [NODE-STO-0011](store.md#NODE-STO-0011)) return `200` with the current
  snapshot and cause no second dispatch; other fields while the accepted attachment is still usable
  ([NODE-JOB-0036](#NODE-JOB-0036)) are `409 IDEMPOTENCY_MISMATCH` with the `uid`; otherwise the checks run. Acceptance returns
  `200` with the snapshot; the attachment is persisted ([NODE-STO-0011](store.md#NODE-STO-0011)) before the first dispatch to
  the signers ([NODE-JOB-0036](#NODE-JOB-0036)). This order holds in every job state ([NODE-JOB-0030](#pool-answers)'s
  table): an accepted attachment posted again is `200` also while the job is journaled or terminal.
- Pins: a relayed step 2 whose verdict expires with the depositor offline, across a node restart: `POOL_REQUEST_AUTH`,
  the proof kept, no verdict request and no `POOL_REPROVE`; then a separate server-side submitter, itself restarted,
  recovering the `uid` by resending its original submission and posting the depositor's fresh request twice (one
  verdict dispatch, the second call `200` with the same snapshot), and completion; the first attachment posted again
  after its retrieval material was purged, `200`; two `submit` keys of one namespace, either one attaching; `422` for a
  time not a multiple of 60, `expiresAt` after `verdictValidUntil` or not in the future, either beyond a signer's VS-0004
  limit, a request signed by another UA, for another verifier or epoch, or over another statement or proof, the job still
  waiting; the call from another namespace `404`; an `OFFCHAIN` step 2 without a verdict whose deposit record is
  canonical but not final: `POOL_PARENT_PENDING`, an attachment refused `422 REQUEST_AUTH_REFUSED` (`NOT_WAITING`) and nothing dispatched; the
  same once the record is final: `POOL_REQUEST_AUTH` (a `job_event`), the attachment accepted; the submitter offline
  past `feed_retention_secs`, the event purged, the step 2 live: the snapshot read under `POOL_REQUEST_AUTH`, the
  attachment accepted.

<a id="NODE-JOB-0036"></a>**NODE-JOB-0036** — **An attached authorization is usable while its verifier and epoch are current
and it is unexpired or carries a current verdict; when it stops, the job takes a replacement at once.** Status:
**SPECIFIED**.

- **Usable** while its `verifier` and `pqzVerifierEpoch` are the token's current ones (read at each new block, as the
  attach check) and either its `expiresAt` has not passed or a verdict over it is held (a single verifier's complete
  verdict, or parts reaching the threshold, VS-0052) whose `validUntil` and epoch are current. While usable, another
  attachment is `409`.
- **Delivery and holding survive a restart.** The node sends the request to each asked signer until that signer has
  taken it (`200` or `202`, or its store accepted the sealed row) and persists each signer's delivery state; a restarted
  node resumes the undelivered dispatches while the attachment is usable and before `expiresAt` (a repeat is idempotent
  at the verifier, VS-0022). A signer that took the request and later answers its fetch `404 UNKNOWN_REQUEST` (its restart
  lost the pending request, VS-0023) or a kept refusal marked `retryable` (VS-0011) is sent the same request again from the
  retained material, under the same conditions; at `expiresAt` dispatch stops and only result fetches go on. A verdict
  is held only once persisted: a single verifier's complete `UASig` or each verified part, with its kind, digest,
  `validUntil` and epoch ([NODE-STO-0011](store.md#NODE-STO-0011)); after a restart the node evaluates every retained digest
  and uses the first still usable. Pins: a restart after the attachment's commit and before the first signer was
  reached: the request delivered after the restart, one verdict; a signer answering `202`, restarting and then answering
  `404 UNKNOWN_REQUEST` before `expiresAt`: the request sent again, one verdict; a complete single-signer verdict
  received just before `expiresAt`, a restart, the endpoint down: the held verdict used, no return to
  `POOL_REQUEST_AUTH`.
- **At `expiresAt` with no verdict held** the node stops dispatching that request (VS-0004 refuses work on it) and the job
  is back under `POOL_REQUEST_AUTH` with its proof, a replacement accepted at once; it keeps the verified parts and
  still fetches delayed results by id (VS-0021, within VS-0023's retention) for the same verdict digest while that digest's
  `validUntil` and epoch are current, assembling them with any later part over it. The first usable verdict, over the
  old digest or a replacement's, is used (no signature binds when the node received it). The material that retrieves
  and opens those results is kept while that verdict can still be used ([NODE-STO-0011](store.md#NODE-STO-0011)).
- **When a held verdict expires or its epoch passes**, the job is back under `POOL_REQUEST_AUTH`, the proof kept.
- **When the token's verifier or epoch changes**, before the first result or after, the old epoch's results are
  discarded (a result for another verifier or epoch is never an answer to the new request) and the proof kept; the job
  is back under `POOL_REQUEST_AUTH` and takes an attachment for the new verifier and epoch at once, unless the new quorum
  puts it over the gas fit: then `POOL_QUORUM_UNFIT` first ([NODE-JOB-0034](#NODE-JOB-0034)), no request, attachments refused
  (`QUORUM_UNFIT`), until a fitting quorum is set.
- **A journaled step 2** (`signed` / `broadcast`) takes these returns only at its nonce's settlement, and is answered
  meanwhile by [NODE-JOB-0030](#pool-answers)'s table.
- Pins: a request expiring at 12:02 with `verdictValidUntil` 12:10, the verifier unavailable until 12:03: at 12:02 the
  job under `POOL_REQUEST_AUTH` with the proof kept, a replacement attached at 12:03 accepted, delivered twice with one
  verdict dispatch, completed; a verdict obtained at 12:01 used after 12:02, until 12:10, with no return to
  `POOL_REQUEST_AUTH`; a delayed second part: a two-member quorum both signing by 12:01 (`validUntil` 12:10), one part
  received before the request expires at 12:02, the second on the direct result endpoint at 12:03, the depositor
  offline: no dispatch of the expired request after 12:02, the first part kept, the second fetched at 12:03, the verdict
  assembled, the job completed with no new request signature; a rotation before the first result: an attachment for
  verifier A at epoch 7 expiring at 12:10, the token switched to a fitting verifier B at epoch 8 at 12:01: `POOL_REQUEST_AUTH`
  at once, a replacement for B at epoch 8 accepted at 12:02 (no `409`), a late A result discarded, completion; the same
  switch to a B whose quorum puts the step 2 over the gas fit: `POOL_QUORUM_UNFIT`, no request, an attachment refused `422`.

## <a id="intake"></a>6. Intake

<a id="intake"></a>Accept checks, in order (no RPC except a cached UA record read,
[gateway.md#ua-cache](gateway.md#ua-cache); simulation stays at lease time,
[NODE-LANE-0023](submit-lanes.md#NODE-LANE-0023)):

1. scope `submit`; namespace active; `chain_key` granted ⇒ else `403 CHAIN_NOT_GRANTED`.
2. payload decodes (`work_from_job` for EVM, family op parse otherwise); node computes `digest`
   ([NODE-JOB-0002](#NODE-JOB-0002)) and `payload_hash` (JCS, [NODE-JOB-0004](#NODE-JOB-0004)); client digest differs ⇒
   `422 BAD_PAYLOAD`. Every field the signed payload carries is taken from the payload; a job-JSON copy that differs ⇒
   `422 BAD_PAYLOAD`; unsigned fields may only narrow ([NODE-LANE-0016](submit-lanes.md#NODE-LANE-0016)).
3. token registered + active and in the namespace subset (empty = none unless `all_tokens`,
   [NODE-JOB-0012](#NODE-JOB-0012)) ⇒ `422 UNKNOWN_TOKEN` (the registered-token rule of
   [NODE-MESH-0013](mesh.md#NODE-MESH-0013) for every origin).
   - 3a. Hex `data` / `calldata` ⇒ `422 HEX_DATA_REFUSED`; an entry not in the table ⇒ `422 UNKNOWN_ENTRY` ([NODE-JOB-0020](#NODE-JOB-0020)).
4. `kind = call` requires `allow_call` ⇒ `403 CALL_NOT_ALLOWED`, **and** its selector and target must match the
   [call table](#call-table) ⇒ `403 CALL_TARGET_REFUSED` (re-checked at lease).
   - 4a. Native value the job makes the lane send beyond fees ≤ `chain.max_value_out` (GRAM 0.13 GRAM, first set at 0.05, above the fixed
     attach, every other family 0) ⇒ `422 VALUE_OUT_TOO_HIGH` (also at lease, config is hot;
     [NODE-LANE-0017](submit-lanes.md#NODE-LANE-0017)). A lane-funded deposit a third party can reclaim (e.g. a Solana
     ATA of an unconfigured recipient) ⇒ `422 DEPOSIT_NOT_ALLOWED` (re-checked before signing;
     [NODE-LANE-0018](submit-lanes.md#NODE-LANE-0018)).
   - UA-Soroban. The payload's `from` is over the grief threshold (≥ 10 counted failures in 24 h, or cost ≥
     `chain.grief_cost_cap`) ⇒ `429 SUBJECT_THROTTLED {retry_after}`; from 3 in 24 h it gets one live job per chain
     ([NODE-LANE-0015](submit-lanes.md#NODE-LANE-0015)).
5. `now < valid_until ≤ now + chain.max_valid_for_secs` (default: `now < valid_until ≤ now + 3600`) ⇒ `422 EXPIRED` / `VALID_TOO_LONG`
   (a pool job: `chain.pool_max_valid_for_secs`, and its `valid_until_block`, where its row has one, above the head,
   [NODE-JOB-0030](#NODE-JOB-0030); both checked for a new insertion only, in step 8 after the idempotency lookup, so an
   identical retry past a bound is answered with its job and `uid`, [NODE-JOB-0004](#NODE-JOB-0004)).
6. relayer bound ⇒ a lane of this chain ⇒ `lane_hint`, else `422 RELAYER_NOT_OURS` ([NODE-JOB-0008](#NODE-JOB-0008)).
7. normalization (unbound `feeRecipient`/`relayer`) of the stored work ([NODE-LANE-0010](submit-lanes.md#NODE-LANE-0010));
   `payload_hash` is over the client's payload, so a retry hashes identically.
   - 7a. Kind rules: `payee_fee` (today refused on every family, `PAYEE_FEE_REFUSED`, the old name `receiver_fee`
     `RECEIVER_FEE_REFUSED`: see the `metatx` row) needs `token.features ∋ payee_fee` (`422 FEATURE_UNSUPPORTED`), sets
     `valid_until = min(m.validUntil, payee_fee.validUntil)` and `bus.scope = restricted`
     ([NODE-MESH-0017](mesh.md#NODE-MESH-0017)); a derived `from` or `to` (an id outside the native space) needs the token's UA ledger
     (`registry() ≠ 0`, else `422 FEATURE_UNSUPPORTED`; an all-native job runs at `registry() == 0`); the registration is the
     simulation's (the record cache and `422 UA_NOT_REGISTERED` SPECIFIED); `call` and `pqz_call` compute `call_hash`.
   - 7b. Denylist: any listed party (`m.from`, `m.to`, op signer/payee, decoded `call` addresses) ⇒
     `403 SUBJECT_DENIED`, no order detail ([NODE-OPS-0014](ops.md#NODE-OPS-0014)).
   - 7c. Sponsorship match on job data only ([sponsorship.md#evaluation](sponsorship.md#evaluation)); on
     `~gateway`/`~mesh` a matched metatx/op needs a valid local payer signature (`422 BAD_SIGNATURE`; an EIP-7702
     delegated payer signs by its own key only, per [gateway.md#eip-7702](gateway.md#eip-7702)); the policy's time check
     (`min_valid_secs`) is its admission's, in step 8 after the idempotency lookup, so an identical retry is answered
     with its job and `uid` however little time is left.
8. In one transaction: **re-check steps 1, 3, 4 from store rows with locking reads** ([NODE-JOB-0014](#NODE-JOB-0014)),
   then `SELECT … FOR UPDATE` by the idempotency tuple (all generations) — existing same generation: same hash ⇒
   return it (`created: false`); tombstone ⇒ `created:false, state:cancelled`; different hash ⇒
   `409 IDEMPOTENCY_MISMATCH {uid}`; a higher generation present ⇒ `409 SUPERSEDED {uid}` (a stale push, e.g. after
   its own generation was purged); `valid_until` passed ⇒ `422 EXPIRED` again inside the transaction (a pool job: step
   5's bounds, checked here first) (a purged key is
   never re-accepted, [states](#states)); lower generation non-terminal ⇒ `409 PREVIOUS_GENERATION_LIVE {uid}`; then
   `INSERT`. A unique violation is classified **by constraint** (per backend: the constraint or index name, or on
   SQLite the column list, [store.md#backends](store.md#backends)): `job_live_digest` ⇒ `409 DUPLICATE_DIGEST`;
   `job_live_call` ⇒ `409 DUPLICATE_CALL {uid}` (the live job of this namespace, to follow or cancel);
   `job_live_pqz_digest` ⇒ `409 DUPLICATE_DIGEST {uid}` (this namespace's own live job);
   `job_origin` (lost race) ⇒ re-run the SELECT; `pool_spend_claim` ⇒ `422 POOL_NOT_ADMITTED: pending` (a first
   spend's claim, inserted after the idempotency SELECT, [NODE-JOB-0030](#NODE-JOB-0030)).
   Live count ≥ `max_live_jobs` (read under the lock) ⇒ `429 QUOTA`.
   A matched sponsor policy is admitted in this transaction, for a new insertion only
   ([sponsorship.md#evaluation](sponsorship.md#evaluation)'s `admit`: `valid_until ≥ now + p.min_valid_secs`, bucket
   locks, the day reservation **and** the day/hour/payer-hour `tx_count`, `sponsor_day`/`sponsor_hour` on the job);
   `429 SPONSOR_BUDGET | SPONSOR_RATE {policy}` or `429 SPONSOR_TOO_SHORT`, or unsponsored per `on_exhausted` with
   `job.sponsor_fallback = p.name` (client namespace: booked to the namespace,
   [NODE-SPN-0001](sponsorship.md#NODE-SPN-0001)). Pin: a sponsored pool job (`on_exhausted = reject`) retried identically
   inside its policy's `min_valid_secs`, and after its `valid_until` (step 5): its job and `uid` both times.
   Deadlock/serialization failure ⇒ retry the transaction (≤ 3).

The checks as a flow, each refusal with its code:

```mermaid
flowchart TD
    IN["POST /v1/jobs item"] --> S1{"1 scope submit,<br/>namespace active,<br/>chain granted"}
    S1 -->|no| E1["403 CHAIN_NOT_GRANTED"]
    S1 --> S2{"2 payload decodes,<br/>digest matches"}
    S2 -->|no| E2["422 BAD_PAYLOAD"]
    S2 --> S3{"3 token registered, active,<br/>in the namespace subset"}
    S3 -->|no| E3["422 UNKNOWN_TOKEN"]
    S3 --> S4{"4 call: allow_call and<br/>call table row"}
    S4 -->|no| E4["403 CALL_NOT_ALLOWED /<br/>CALL_TARGET_REFUSED"]
    S4 --> S5{"5 now &lt; valid_until<br/>≤ now + max_valid_for_secs"}
    S5 -->|no| E5["422 EXPIRED / VALID_TOO_LONG"]
    S5 --> S6{"6 relayer bound<br/>to a lane of the chain"}
    S6 -->|no| E6["422 RELAYER_NOT_OURS"]
    S6 --> S7["7 normalize, kind rules,<br/>denylist, sponsorship match"]
    S7 --> S8["8 one transaction: re-check authority,<br/>idempotency, INSERT"]
    S8 --> OK["created: true, state queued"]
```

<a id="NODE-JOB-0014"></a>**NODE-JOB-0014** — **Intake authority is re-checked inside the insert transaction.** The
transaction that inserts a job (or a tombstone) re-reads, with locking reads (`FOR SHARE`; SQLite: inside
`BEGIN IMMEDIATE`), the namespace row (`state`, `allow_call`, `all_tokens`, quotas), the `namespace_chain` row, the
token's `namespace_token` row and the caller's `api_key` row, and refuses with the same codes as above. Every
admin/CLI change to a namespace, its grants, subset or keys also updates `namespace.updated_at`, so a concurrent change
commits first and is seen, or fails the accept with a serialization error that is retried. Pre-transaction checks stay
as fast rejects. (On PostgreSQL `REPEATABLE READ` the snapshot predates the wait on the fencing row, so plain reads
would miss a change committed meanwhile.)

Response `200` for a well-formed batch; each accepted item carries its **current snapshot**:

```json
{"results": [{"client_ref": "erp:1234", "uid": 17, "created": false, "state": "signed", "tx_hash": "0x…",
              "outer_nonce": 42, "signer": "0x…", "last_seq": 902},
             {"client_ref": "erp:1235", "error": "UNKNOWN_TOKEN", "detail": "0x… is not registered on evm:22779"}]}
```

A fresh accept answers `{"client_ref": "erp:1234", "uid": 17, "created": true, "state": "queued", "last_seq": 902}`.
Paused chain: accepted, waits `queued` ([NODE-STO-0008](store.md#NODE-STO-0008)). Halted: `409 CHAIN_HALTED`.

## 7. Lease

<a id="lease"></a><a id="NODE-JOB-0006"></a>**NODE-JOB-0006** — **A claim is a CAS inside the one owner process**:
`queued → leased` inside the single owner of the store ([NODE-STO-0004](store.md#NODE-STO-0004)); no `SKIP LOCKED` is
needed ([store.md#durability](store.md#durability)). Each accepted job is owned by exactly one store; reassigning
needs a release protocol nobody needs yet. **Two nodes for one client entity** only on **different chains**: a
client routes each (entity, chain) to one node and takes events of a chain from one node. The same lane keys in two
stores is forbidden and detected heuristically on sequence families ([store.md#durability](store.md#durability)).

The lane scheduler leases queued rows of its chain with `hold = 0` and `lane_hint IS NULL OR = lane`, oldest first,
≤ 10 per round, skipping digests already in flight; after a restart, queued jobs are not leased for
`lease_hold_after_start_secs` (15 s), so queued cancels land first.

<a id="NODE-JOB-0021"></a>**NODE-JOB-0021** — **The node's own queue claims by kind: a stopped kind never hides another**
(owner decision 2026-11-02; SPECIFIED). A kind can be stopped on a lane while others run, today Soroban `call` jobs at
`breaker.call_budget_pct` of the hour's budget, with a plain `signed_op` that is no token payment. The scheduler leases past a stopped kind inside the store, so its queued rows
take no slot of the round and the oldest job of a running kind is always reached, however long the backlog. Each namespace has a
`call` quota (`max_live_call_jobs`, beside `max_live_jobs`; over it `429 QUOTA` at `POST /v1/jobs`), so one namespace's backlog
of free jobs stays bounded. This is the node's guarantee, not a consumer's: the node is open and any consumer can run it. The
built legacy pull path has a limit of its own, [NODE-JOB-0010](#NODE-JOB-0010).

## 8. Lane pinning

<a id="lane-pinning"></a><a id="NODE-JOB-0008"></a>**NODE-JOB-0008** — **Relayer-bound jobs are pinned to their lane**: a
meta-tx with `MODE_RESTRICT_RELAYER` (or a family op that binds the relayer) gets `lane_hint`; only that lane leases
it; a relayer that is none of the chain's lanes ⇒ `422 RELAYER_NOT_OURS`. Otherwise any lane could claim a bound job
and it would revert in simulation; with pinning a DEX chain may run several lanes.

## 9. Token subsets

<a id="token-subsets"></a><a id="NODE-JOB-0012"></a>**NODE-JOB-0012** — **An empty namespace token subset means no
tokens.** `namespace.all_tokens` (default 0; `admin` only, audited) is the one way to serve every registered token of
the granted chains; `store init` creates the reserved `~gateway`, `~mesh`, `~dex` rows with it. A client pushes
`PUT /v1/tokens/{chain}` before its first job push on that chain (its push waits until the route's `tokens_hash`, the
hash of the last pushed subset, is set); until then its jobs get `422 UNKNOWN_TOKEN`.
("Empty ⇒ all" would give a new, copied or misconfigured namespace every token of its chains until the first sync.)

## 10. Call jobs

<a id="call-jobs"></a><a id="NODE-JOB-0009"></a>**NODE-JOB-0009** — **`call` jobs are a namespace capability**
(`allow_call`, default `false`). **Precondition**: a target qualifies only if it enforces its own replay protection
(`MandateWallet` `refUsed[entryRef]`, idempotent account deploy, DEX fills consumed), because a `call` job has no node
digest and no subject nonce; after a restore a re-pushed `call` could otherwise execute twice. `allow_call` is
necessary but not sufficient: every `call` must also match the [call table](#call-table). The `~gateway` `call` jobs
are only the UA registration of [NODE-GW-0003](gateway.md#NODE-GW-0003). A `call` job makes our lane call a contract;
with several tenants this must be granted.

<a id="NODE-JOB-0013"></a>**NODE-JOB-0013** — **Live-call uniqueness is per namespace**: `job_live_call` =
`(namespace, chain_key, call_hash)` over live states (`call_hash = keccak256(target ‖ calldata)`). UA registrations
all live in `~gateway`, so they stay deduplicated node-wide. A duplicate across namespaces is left to the target's own
replay protection, which [NODE-JOB-0009](#NODE-JOB-0009) already requires of every `call` target. `job_live_digest` stays
global (a digest is the intent's identity; a call hash is not). An earlier key `(chain_key, call_hash)` let a tenant
with `allow_call` hold another tenant's retry at `409 DUPLICATE_CALL`. Two tenants may each queue the same call; the target
refuses the second.
A door-A pool job is a `call` job with an id of its own: the node computes its `intent_id` by the design's formula
([gateway.md](gateway.md#pool-door-id); SPECIFIED) and that id is its origin key in `~gateway`; this rule's call index
is unchanged.

<a id="tx-bytes"></a>**Change (controller call 2026-12-31; owner: no, the owner may override; SPECIFIED, nothing built on the EVM
lanes, UNAUDITED): a transaction over the size the chain's nodes take is refused before a lane signs.** The rule
is one for every family ([scaas-sdk.md](../clients/scaas-sdk.md#tx-bytes)); this is the node's side, from its own
configuration and its own reads, whatever a client checked.

- **The limit** is a setting of the chain in the node's configuration, of the same meaning as the chain profile's:
  the largest transaction, in bytes, that the nodes this chain's lanes send to accept. Optional; not given, no job
  is refused for size.
- **The check** is on the finished transaction as the lane would send it, before the lane signs: over the limit the
  job ends `TX_EXCEEDS_CHAIN_LIMIT`, its message naming the kind of limit (`bytes`), the size and the limit, as the
  gas kinds are named; terminal for that chain, nothing signed and nothing sent. The name stays one, since a
  consumer already ends a job on it; the kind tells the three limits apart.
- **A node's refusal for size**, met at the send where no limit was given or the limit was wrong, is a final, named
  refusal of the same kind: the job is not left to its timeout, is never reported `dead` for a timeout, and the
  same bytes are not sent again. The texts by which the node software the lanes meet say "too large" are data of
  the build, each with its test; an answer the lane does not know stays what it is today.
- **Soroban stands under this rule as built**: `tx_max_size_bytes` is the network's own statement of the limit, read
  by the lane, and a finished transaction over it is refused on one claim with nothing signed
  (the Soroban lane's rules at `build`, below; [soroban.md](../networks/soroban.md)). Its name there is the family's; the meaning is this rule's.

*Tests:* the same job bytes on two configurations that differ in the limit: refused `TX_EXCEEDS_CHAIN_LIMIT` with
kind `bytes` and no signing call under the smaller, sent under the larger (the control); no limit configured: sent;
a local node whose pool refuses the size: the job ends by the same name on that answer, one send, never `dead` by
timeout. *Mutants:* the check after the signature; the kind left out of the message; the node's size refusal
requeued.

<a id="NODE-JOB-0029"></a>**NODE-JOB-0029** (BUILT on the lane, branch `ua-rs-sign` `2064e707d`, owner 2026-11-15, TODO 3zh MD-14; the T21 fixes of 2026-11-16
on branch `t21-fix-node`; the gateway
route `POST /v1/ua/register` is itself SPECIFIED, [NODE-GW-0003](gateway.md#NODE-GW-0003), and hands its `register` to the same lane
step; UNAUDITED) — **An ML-DSA registration on a registry without the precompile is preceded by its cache parts**
([CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)'s Change: `register` reverts `UAKeyNotCached` before every part is stored). For a
`register` `call` job of kind 0x0130 / 0x0131 / 0x0134 whose key has the kind's FIPS 204 length (1,312 / 1,952 / 2,592 B) on a
chain whose registry's verifier of that kind has no precompile (`PRECOMPILE()` 0), the lane sends the node's own
`cacheExpandedKey` `call` jobs first, one per part (`PqUA.mldsaParts`: 1 / 2 / 3), each the named op `{entry: cacheExpandedKey,
args: {kind, pk, part}}` (`pk` the registration's key data) built by the plain row's parser, so the node builds the calldata
`cacheExpandedKey(uint16,bytes,uint256)` from the named fields (no hex). The lane learns the registry's path from the
registration's own simulation: the registry reverts `UAKeyNotCached(ua)` only when its verifier of the kind has no precompile, so
on a precompile registry the `register` goes at once and no part is sent. It then reads `uaOf(kind, pk)` and `expandedKeyOf(ua)`,
skips a part already stored and a part in flight (once node-wide, the lanes' in-flight set), sends every other part with an
explicit gas limit ([NET-EVM-0011](../networks/evm.md#NET-EVM-0011): the part's estimate, regular + state, × 1.05, within the block
gas limit, else `TX_EXCEEDS_CHAIN_LIMIT`, and within `max_gas_per_tx`; 40–48 M), and puts the `register` back `queued` under
`UA_KEY_NOT_CACHED` (its status names the parts sent now and the parts in flight, never a part whose send gave up); the `register`
is sent only once its simulation passes, i.e. after every part landed. Before the first part (T21, owner 2026-11-16, O7): the lane pays a part only for a registration that can pass once
the key is cached, so the node makes off chain every check the registry makes after the cache. First the `register`'s
`pop` and attributes (`scaas-ua` `ua_portable::check_registration`). Then each entry of `attrs.paymentKems`, which the
PoP does not cover (ZAP-0054), as the registry's `_entries` checks it: a family the target registry lists
(`paymentKemFamilies()`), one entry per family, the key scheme 1 and 1,601 B, `sig` with `keyData` and `members` empty,
and the signature by the registering key over `uaMessage(kind, PURPOSE_PAYMENT_KEM, digest)` of
`UAPaymentKemRecord{ua, family, version, scheme, kemPkHash}` (`scaas-ua`'s check of the record, on the vector rows
forge reads; BUILT with the pool-shared review's fix). These are extra checks, the contract stays the guard. Refused
by either, the registration is `dead` as `UA_REGISTER_POP_REFUSED: …` and no part is sent; a test changes only an
entry's signature under a valid `pop` and sees zero cache sends. The parts are the `call` share of the EVM spend breaker: past `breaker.call_budget_pct` of
`gas_budget_per_hour` no part is sent and the `register` waits `UA_KEY_NOT_CACHED` (payments run to the whole budget). The share counts
the window's settled spend plus each part still in flight at its gas limit × max fee (the largest any of its versions was signed at; read
back after a restart from its journal row or its tracked job), released at its receipt (T21 L81, 2026-11-16); the lane asks it before
every part's send, a producer's named `cacheExpandedKey` job included (`queued` as `UA_KEY_NOT_CACHED: the call share … is spent …;
not sent`); a part already signed is still tracked and replaced. `dead`
only for what no sender can cure (O8): the part's own contract revert (`UAKeyCache`, `UAKeyData`) and the chain's limit
(`TX_EXCEEDS_CHAIN_LIMIT`: the block gas limit, EIP-7825's 2^24), as `UA_KEY_NOT_CACHED: part <n> refused: …`. A part over this
lane's `max_gas_per_tx` or over its RPC's gas cap may still land from another sender: the `register` goes back `queued` as
`UA_KEY_NOT_CACHED: part <n> over this lane's cap (…)`, as [NODE-JOB-0024](submit-lanes.md#NODE-JOB-0024)'s `PROOF_STORE_OVER_LANE_CAP` does (the RPC's
"gas required exceeds allowance" / "out of gas" cannot be told from 2^24 regular gas, so it is read as the RPC's cap, but only
`PART_CAP_WAITS` = 3 simulations in a row: Nethermind answers EIP-7825's cap with the same words, so the third is the chain's limit and
the registration is `dead` as `UA_KEY_NOT_CACHED: part <n> refused: TX_EXCEEDS_CHAIN_LIMIT: …`; a refusal by `max_gas_per_tx` waits to
the job's deadline). Each part
the lane sends has a journal row of its own in the node store (namespace `~node`, a `call` job, `signed` at its nonce and hash
before the send; no row, no send): after a restart the lane tracks, bumps and settles it like a job, and a part whose nonce the
endpoint no longer holds is gap-filled, its row live beside the gap-fill, since the original may still land (another peer, behind a
gap): the part's receipt settles it `mined` / `reverted`, the gap-fill's `dead` (T21 L80, 2026-11-16); a part stuck past its `register`'s
deadline is gap-filled the same way and its row stays live (the cache entry has no deadline) ([submit-lanes.md#journal](submit-lanes.md#journal)). The row is `PERMISSIONLESS` (anyone may
send a part; it writes only what the registry derives from `pk`): a consumer's own `cacheExpandedKey` `call` job takes the same
row and the same gas, its `kind`, `pk` length and `part` refused by name before any simulation (`BAD_PAYLOAD: args.kind` /
`args.pk` / `args.part`); the allow-lists (`guard.rs`, the [call table](#call-table), `typed.rs`) hold it in both directions against
the contract's entries (`selector_audit/`). `UAKeyNotCached(ua)` on any simulation maps to `UA_KEY_NOT_CACHED` (the job stays
`queued` while a part may still land, never `dead`); so does a reverted receipt of such a registration whose re-simulation reverts
it (a part dropped by a reorg), cannot be read, or passes (it was mined before its last part); only another revert of the
re-simulation leaves it `reverted`. **Over the registry line** ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065); BUILT on
`multi-gen-verify` `d019be659`, UNAUDITED): the parts belong in the generation that holds the record, so through a later
generation `UA_KEY_NOT_CACHED` names `holderOf(ua)` and the job stays `queued`; the lane sends a `register`'s parts to the
generation where the kind registers (`kindHome(kind)`; a `cacheExpandedKey` sent elsewhere is `UA_VERIFY_ONLY`). A part the
holder refuses (`UAKeyCache`: its verifier has a precompile, so no cache can exist) is `dead` `UA_KEY_NOT_CACHEABLE`; the
registry's constructor makes the case unreachable ([CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058)), the node names it anyway.
A registry-checked job is sent with its simulated limit up to the line's `txGasCap()`, never clamped to `verifyBudget` (a
verify-only check's fallback needs more, [CTR-UA-0068](../contracts/accounts.md#CTR-UA-0068)); a `UAVerifyGas` simulation, or a
receipt reverted `UAVerifyGas` at the gas it was sent with, waits `queued` as `UA_VERIFY_GAS`, never `dead`. Tests: `submit.rs` `mldsa_register_sends_its_cache_parts_first`,
`mldsa_register_cache_refusals_by_name`, `mldsa_register_reverted_for_its_cache_waits`, `mldsa_register_with_a_bad_pop_sends_no_part`,
`mldsa_cache_parts_stop_at_the_call_share`, `mldsa_cache_part_over_the_lane_cap_waits`, `mldsa_cache_part_status_names_only_parts_sent`,
`mldsa_cache_parts_are_journaled_across_a_restart`; `store` `lane_journal_lists_the_lanes_rows_in_flight`; `typed.rs` `cache_parts_are_bounded`;
`guard.rs` `the_plain_rows_are_pinned`, `allow_lists_equal_the_selector_audit_both_directions`. Clients build the part transactions
and the cache-then-register order for a subject that sends them itself: `clientkeys` `cacheExpandedKeyCall`, `mldsaCacheCalls`,
`cacheThenRegister` (`src/ua.js`); `ua-rs` `mldsa_cache::{part_call, part_calls, cache_then_register}`; both read
`smartcontracts/vectors/ua/mldsa_cache.json`'s keys (no byte format changed, no new vector).

<a id="NODE-JOB-0015"></a>**NODE-JOB-0015** (open; default applied) — The namespace created for an ERP client that
migrates from the legacy pull path gets `allow_call = true` (mandates and subject accounts need it).

<a id="soroban-call-jobs"></a>**Soroban `call` jobs** (UA-8 Part B, `ua-portable-soroban` B6; BUILT; [NET-SOR-0023](../networks/soroban.md#NET-SOR-0023),
[NET-SOR-0027](../networks/soroban.md#NET-SOR-0027); the owner's explicit-parameter rule of 2026-10-31 replaced the plan's
`op.extra.call` XDR). The Soroban `call` job has no selector table: its target is the chain's UA registry only, and its
function one of the registry's writes. Payload: `{kind: "call", op: {contract, function, args, valid_until}}`, every
field required and any other field refused at every level (no XDR, `auth`, `extra` or `payload` can enter).

- `contract`: a `C…` equal to the chain's `params.ua_registry`; unset means every Soroban `call` job is refused.
- `valid_until`: unix seconds, the transaction's `max_time`; after now and at most 3,600 s later (`MeshParams.max_valid_for_secs`,
  no `node.toml` knob), else refused.
- `args`: the contract's own argument names, bytes as `0x…` hex, a `#[contracttype]` struct as an object of its fields, `relayer`
  null or a `G…`. A number outside what the record's bytes hold is refused at the node (`kind`, `threshold`, `weight`, `index`
  above 65,535, `scheme` above 255). The names are the contract's, not `portable.json`'s camelCase EVM `args`.

| `function` | `args` |
|---|---|
| `register` | `kind, key_data, attrs, pop, pqz_pop, relayer` |
| `register_msig` | `structure {threshold, members [{kind, id, weight}]}, attrs, pop [{index, key_data, sig}], pqz_pop, relayer` |
| `register_webauthn` | `key {x, y, rp_id_hash}, attrs, pop, pqz_pop, relayer` |
| `register_musig2` | `kind, key {agg_key, member_keys}, attrs, pop, pqz_pop, relayer` |
| `register_frost` | `kind, key {group_key, threshold, members [{commitments, r, z}]}, attrs, pop, pqz_pop, relayer` |
| `set_kem_key` | `ua, version, kem, sig, relayer` |
| `set_pqz_key` | `ua, pqz_key, pqz_pop_hash, sig, relayer` |
| `store_pqz_pop` | `ua, pqz_pop` |

`attrs` is `{pqz_key, pqz_pop_hash, kem, kem_pk_hash}`, `kem` is `{scheme, mlkem_ek, x25519}`, `sig` is `{key_data, signature, members}`.

Rules at `build`: `relayer` must be null or this lane, and this lane only when it is in the registry's `relayers()` (read once
and kept: the list is immutable); a part the chain cannot verify needs a `relayer` (refused before simulation otherwise) and is
checked off chain first (`scaas_ua::ua_portable::check_*`, feature `pq`), a part the chain verifies is not; the transaction carries one
`SourceAccount` entry (the relayer's attestation over `attest_digest` of the call's arguments) only when a relayer is named; a
simulation that records any other signer is refused before signing; a finished transaction over `tx_max_size_bytes`, or a largest
entry over the entry limit, is `Revert`: the job is `dead` on one claim and nothing is signed. So is a write the registry refuses in
simulation: a refusal by one of the contract's own errors carries that error's name before the host's text, after the `simulation: ` every
simulated refusal starts with (`simulation: KemCheck: HostError: Error(Contract, #22)…` for a KEM key that fails the public key
check, [CTR-UA-0079](../contracts/accounts.md#CTR-UA-0079)), as an EVM job's with the custom error's; a failure of a host crypto
call (a wrong ed25519, P-256 or ML-DSA signature: `HostError: Error(Crypto, InvalidInput)…`) keeps the host's text, no name. A failed
`relayers()` read holds only the relayer-mode jobs, never payments. The `UA_REGISTER_SPLIT` rule is EVM's; a Soroban job splits a proof off by sending
`store_pqz_pop` itself. `call` jobs are free to the client, so a job's cost to the lane is bounded by
`params.max_resource_fee_per_job` ([NET-SOR-0029](../networks/soroban.md#NET-SOR-0029)) and the spend breaker
([NET-SOR-0014](../networks/soroban.md#NET-SOR-0014)); whether they should stay free is an open owner question. `store_pqz_pop` reads
`pqz_pop_of` first: a proof already stored is `dead`, unsent, since on chain it is a no-op on the lane's fee. A `call` job that carries the call in a field other than `op` is `job without op` and fails closed; consumers
follow this interface.

<a id="soroban-ua-metatx-jobs"></a>**Soroban `ua_metatx` jobs** (`ua-portable-soroban` N2; BUILT; [NET-SOR-0023](../networks/soroban.md#NET-SOR-0023); the
owner's explicit-parameter rule of 2026-10-31 replaced hex XDR `op.args`). Payload: `{kind: "ua_metatx", op: {contract, function,
args, auth?, valid_until?}}`, any other field refused. The node builds the `InvokeContractArgs` from `args`, in the contract's
order, and takes the op digest (the job id), `valid_until` and every check from that one value.

- `args`: every argument by the contract's name, `auth` included, each required, any other refused.
- <a id="soroban-job-values"></a>Values by contract type: `BytesN<32>` and `Bytes` are `0x…` hex; `i128`, `u128`, `u256` and `i256` decimal strings; `u32` and `i32`
  numbers; `u64`, `i64`, `Timepoint` and `Duration` a number or a decimal string (a client that cannot write one past 2^53, such as
  an order `salt`); `bool` a boolean; `Address` a `G…` or `C…`; `Option<Address>` null or an address; `Symbol` and `String` strings;
  `Holder` `{"Addr": "G…"}` or `{"Ua": "0x…"}`; `UaSig` `{key_data, signature, members}`, as a `call` job's `sig`; `MemberSig` `{index,
  key_data, sig}`, flat, `key_data` empty, a filled one refused at build (Soroban has no `msig` member until its round, [CTR-UA-0038](../contracts/accounts.md#msig-staging)); `Order` `{maker, destination, relayer, sell_token, sell_amount, buy_token, buy_amount, max_fee_ppm, expiry, salt}`.
- `ua_relay`'s `args` is the relayed call's arguments, whose types the contract does not declare: a list of `{type, value}`, `type` one of
  the names above, `Vec<Val>` (a list of `{type, value}`), `Map` (a list of `{key, val}`, each a `{type, value}`, in any order; the
  node sorts it) or `Void` (`value` null). `Error` and the host's ledger-key values are no argument a job can name.
- `op.auth`: `[{payload, from, signature}]`, a native leg's authorization, `payload` as [below](#soroban-signed-op). A job never names
  a `SourceAccount` entry; the lane's own entry is the node's. `op.valid_until` is optional and never read: the deadline is the
  built call's, also after a restart, and the transaction's `max_time` is that deadline capped at `now + 3,600 s`
  ([NET-SOR-0015](../networks/soroban.md#NET-SOR-0015)); a deadline already past is `dead`, unsent. `accept_membership` alone names no
  deadline in its arguments, so there it is required and bounded as a `call` job's.
- A job on a mandate runs only on a Wasm of `params.mandate_wasm_hashes`, else `MANDATE_WASM_REFUSED`, `dead`, nothing simulated; unset,
  none runs. Its `token` is a token of the chain's list, else `TOKEN_NOT_SERVED`, `dead`, nothing simulated. Any job's declared resource fee over `params.max_resource_fee_per_job` is `RESOURCE_FEE_OVER_CAP`
  ([NET-SOR-0029](../networks/soroban.md#NET-SOR-0029)). A job with no `op.auth` whose simulation records another signer is refused before signing.

| Contract | `function` | `args` |
|---|---|---|
| token | `ua_transfer` | `from, to, amount, lane, nonce, valid_until, relayer, auth` |
| token | `ua_pay` | `from, to, amount, pay_ref, valid_until, relayer, auth` |
| token | `ua_pay_meta` | `from, to, amount, salt, meta, valid_until, relayer, auth` |
| token | `ua_burn` | `from, amount, lane, nonce, valid_until, relayer, auth` |
| token | `ua_cancel_nonce` | `ua, lane, valid_until, auth` |
| router | `ua_relay` | `payer, target, func, args, salt, token, to, amount, valid_until, relayer, auth` |
| DEX | `settle` | `maker, taker, maker_fill, maker_auth, taker_auth` |
| DEX | `ua_cancel` | `order, auth` |
| mandate | `mtx_set_mandate` | `token, delegate, max_per_payment, max_per_period, period_seconds, expiry, lane, nonce, valid_until, relayer, auth` |
| mandate | `mtx_set_payee` | `token, payee, allowed, lane, nonce, valid_until, relayer, auth` |
| mandate | `mtx_revoke` | `token, by, epoch, lane, nonce, valid_until, relayer, auth` |
| mandate | `mtx_withdraw` | `token, to, amount, lane, nonce, valid_until, relayer, auth` |
| mandate | `mtx_mandate_pay` | `token, payee, amount, pay_ref, epoch, valid_until, relayer, auth` |
| registry | `accept_membership` | `ua, member_sig, relayer` |

<a id="soroban-accept-membership"></a>`accept_membership` ([NET-SOR-0028](../networks/soroban.md#NET-SOR-0028), `ua-portable-soroban` MA-S; BUILT): a member of an `msig` accepts its
slot and holds no XLM: the member signs, the lane submits. `contract` must equal `params.ua_registry` (unset: refused); this function
is a `ua_metatx` so that `op.auth` can carry a `G…` member's entry, which a `call` job cannot, and it is the only `ua_metatx` on the
registry: a `signed_op` still never runs there, and `call` jobs stay the registry's writes. `op.valid_until` is required, after now and at most
3,600 s later. `member_sig` is the slot: `key_data` `0x`, `sig` the member's signature (`clientkeys`: `acceptMembershipOp`).

| Slot's member | `sig` | `relayer` | `op.auth` |
|---|---|---|---|
| `evm-eoa` | ECDSA over the typed digest | null | none |
| a registered `Chain` kind | under `member` over `memberDigest` | null | none |
| `G…` | `0x` | null | the member's entry over `(ua, PURPOSE_MEMBERSHIP, typed)` (`clientkeys`: `membershipInvocation`, `signedAuth`) |
| a relayer-checked kind | as a `Chain` kind | this lane, listed in `relayers()` | none |

Rules at `build`, as a `call` job's: a slot the chain cannot verify needs a `relayer` and passes `scaas_ua::ua_portable::check_membership` before
simulation, a refused one is `dead` and nothing is sent; the lane's one entry is over `attest_digest` of `(ua, member_sig, relayer)`; an
`evm-contract` slot is `NotVerifiable` here, no off-chain check reaches ERC-1271. With no `op.auth`, a simulation that records another
signer is refused before signing. The job has no op digest (the job's own id), is free to the client and counts in the call share
(`call_budget_pct`, [NET-SOR-0014](../networks/soroban.md#NET-SOR-0014)). `build` reads `member_accepted` first: a slot already accepted is `consumed`, nothing simulated or sent, since on chain it is a no-op on the lane's fee. A relayer-checked slot beside a `G…` member is `UAKeyData`, `dead`: see [NET-SOR-0028](../networks/soroban.md#NET-SOR-0028).

<a id="soroban-signed-op"></a>**Soroban `signed_op`** (`ua-portable-soroban` N2 review, owner rulings of 2026-11-02; BUILT). Payload: `{kind: "signed_op", op: {payload,
from, signature, contract, valid_until, kind?, extra?}}`.

- `payload`: `{nonce, expiry, invocation}`, `nonce` the `i64` of the auth entry, `expiry` the `u32` signature expiration ledger, and
  `invocation` `{contract, function, args: [{type, value}], sub_invocations: [invocation]}`, values as [above](#soroban-job-values). The
  node rebuilds the auth entry from these fields on its own network id, and the host checks `signature` over what it rebuilt: the
  account signs `sha256` of that `HashIdPreimage` (`clientkeys`: `authPreimage`, `authDigest`, `signedAuth`). `op.auth[]` and `extra.auth[]` carry
  the same `{payload, from, signature}`.
- `signature` stays `0x…` hex, one crypto object: 64 bytes of a `G…` account, or the `ScVal` XDR a `C…` subject's `__check_auth` reads, at
  most 8,192 B and nested at most 64 XDR levels.
- `valid_until`: unix seconds, nothing the node reads signs it, so it is required, after now and at most 3,600 s later, as a `call` job's; `0`
  would be no `max_time` on chain.
- The call is the invocation the subject signed; no field names it. A `G…` account or a `C…` contract only signs: the lane submits.
- Contracts: it runs only on a token, a mandate (`params.mandates`, `C…`), the DEX or the router of the chain's `params`, and never on
  the registry, even one listed there; anything else is `CALL_TARGET_REFUSED`, `dead` on its one claim, nothing sent. A `G…` `msig`
  member whose signature the registry needs submits that write itself, a `call` job carrying no other signer; its acceptance alone is
  relayed, as [`accept_membership`](#soroban-accept-membership).
- Budget: a plain `signed_op` (no `op.kind`; a job with no kind is one) whose root is a token payment, `invocation.function` `pay`,
  `pay_meta` or `transfer` on a contract of the chain's tokens, runs to all of the hour's budget. The host call is exactly that root,
  so a client cannot mislabel one, and `build` refuses a job read as one that builds any other call (`CALL_TARGET_REFUSED`, nothing
  sent). Every other plain `signed_op`, and one that does not parse, counts in the `call` share and stops at
  `breaker.call_budget_pct`. `ua_metatx` jobs and a `signed_op` with `op.kind` run to all of it.
- Its relay fee (`op.kind = "relay_fee"`) is built from the signed root, the eight `relay` arguments, with `payer` the signer and
  `relayer` this lane, so the job carries `payload`, `from`, `signature`, `contract`, `valid_until` and `ref`, and no call of its own. A
  multi-party DEX `settle` is a `ua_metatx` job, its native legs in `op.auth`.

<a id="soroban-hex-refused"></a>**No blob on any Soroban job.** `op.args` as a string, `op.extra.call` at all, or a string where a job has
named fields (`payload`, an invocation tree, an `auth`, an order, a holder, a relayed list) is `HEX_ARGS_REFUSED`: the job goes `dead`
on its one claim and nothing is sent. Only signature bytes stay hex. A value nested past 64 XDR levels is refused the same way, with
its reason.

## <a id="call-table"></a>11. Call table

<a id="call-table"></a><a id="NODE-JOB-0001"></a>**NODE-JOB-0001** — **`call` jobs are limited to a selector/target
table.** A lane signs a job as `msg.sender`. The node builds a job's call from a row of [its table](#named-entries) and runs it
only if the target meets the rule of the contract kind the op names: a token entry on a registered token, a wallet's or account's
entry **never** on a registered token (any kind) or the token factory, and the rows below; `call` jobs carry no native value. Lane keys never hold
a role on any contract ([NODE-GEN-0001](README.md#NODE-GEN-0001), owner 2026-10-07): a role-restricted call reaches its
target only through the role holders' own contract (the `Safe.execTransaction` and `SmartKeyAccount` rows) or, for a governed
contract's owner and power operations, through the chain's `GovernanceRouter` ([NODE-JOB-0019](#NODE-JOB-0019)), and the
lane only relays what the role holders already signed. The rule of contract kind `gov_router`
(`guard.rs` `Rule::GovRouter`): the target is one of the chain's `governance_routers` and its `chainUid()` equals
`chain.chain_uid`; a router is no target of any other kind's row, and an empty list refuses every router job.

Refusal: `403 CALL_TARGET_REFUSED` at accept (step 4), re-checked at lease; on the legacy
pull path `dead` with `CALL_TARGET_REFUSED` before simulation. A new call shape needs a table row (a node release).

The `registry`, `factory` and `account` rows are walked both directions against `UARegistry`, `SmartKeyAccountFactory` and `SmartKeyAccount` in
`selector_audit/` (Fable review of ua-mtx-merge E N-10; BUILT, `allow_lists_equal_the_selector_audit_both_directions` and
forge `SelectorAudit.t.sol` `test_everySelectorIsClassified`): each row is a `SIGNED` entry, or a `PERMISSIONLESS` one whose
proof or address fixes what it writes (`storePqzPop`, `deploy`; `cacheExpandedKey`, [NODE-JOB-0029](#NODE-JOB-0029): the registry
derives what it writes from `pk`); a new `SIGNED` write without a row fails. On the account (owner 2026-11-12; BUILT) the guardian's `initiateRecovery` is the audit class
`GUARDIAN` (a stranger is refused `NotGuardian()`), no row; its self-only operations (`addKey`, `setGuardian`, `execute`, …) are
reached through its signed `mtx*` rows; its generic `mtxExecute` / `mtxBatch` on an address `MetaTransaction` are no row (a job
names its operation).
`mtxCreateToken`, `mtxCreateDex` and `mtxCreateInstance` are rows ([NODE-JOB-0026](#NODE-JOB-0026), [NODE-JOB-0027](#NODE-JOB-0027));
the four release approvals are covered by the owner's ruling of 2026-11-10.
Selector matching suffices outside the token/role set: a lane's authority is only `msg.sender` of the direct call,
never of calls the target makes. One operator session (or a stolen one) could otherwise turn a lane that holds fee
income into an arbitrary transaction. The client side keeps its outbox rows
immutable after creation ([INT-ERP-0005](../integration.md#INT-ERP-0005)).

<a id="NODE-JOB-0019"></a>**NODE-JOB-0019** — **Rows for permissionless and self-authenticating calls; role holders call
through their own contract or the chain's `GovernanceRouter`.** Besides the account, mandate, DEX and UA rows, the table has rows only for
permissionless or self-authenticating selectors on registered targets: tender `commitBid` (carries the signed deposit
intent), `revealBid`, `withdrawDeposit`, `settleTender` (anyone after the award window); vesting `release` and
distribution `claim`, `claimMany`; `ExchangeOffer.exchange` legs.

Every **role-restricted** call (`createTender`,
`cancelTender`, `disqualifyWinner`, bond release/claim, issuer and compliance interventions, `attest`, factory
`create*`, a token's `mint`, rate administration and guardian calls) goes through the role holder's own contract —
`SmartKeyAccount.mtxExecuteAsOwner`, or `Safe.execTransaction` on a registered role-holder contract — or, for the owner's
and a holder's operations and the powers of a governed token or DEX, through the chain's `GovernanceRouter` (below), so a
lane is never `msg.sender` of a privileged call; no token allowlist carries a role function, so the token gateway is no second path
([NODE-JOB-0020](#NODE-JOB-0020)). The factory stays excluded (a lane would become token creator/admin). A target that
signs with a chain-bound EIP-712 domain (subject account, mandate wallet, DEX) qualifies only while its `chainUid()`
equals `chain.chain_uid` ([NODE-GW-0007](gateway.md#NODE-GW-0007)); a mismatch ⇒ `403 CALL_TARGET_REFUSED`.

**Governance through the router** (BUILT on branch `governance`, plan T15, `efa7f54f`; governance spec §12.7). A
`GovernanceRouter` is the contract kind `gov_router` of the typed table, named by config `governance_routers` (no
`chain_contract` row): its typed `mtx<Op>` entries, one per operation since the merge (35 rows of
`gov_router` and `mtxCancelNonce`; the owner's and a holder's operations, the token, DEX, regulated, tax, PQZ verifier, proof-store
and wrap-limit powers, `target` a named field), are rows of the table, relayed at fee 0, target one
of the chain's routers (config `governance_routers`, a list: a second router is a config row), `chainUid()` equal to
`chain.chain_uid`. The rule runs on the direct path and on the inner target of `RelayFeeRouter.relay`,
both directions: a relayed call on a router is one of its rows, and a router-only entry runs only on a configured router.
Its generic entries (`mtxExecute`, `mtxBatch`, `executeMetaTransaction`) are refused by the contract
and are no rows. `gov_router` joins `UACancelNonce`'s contracts, and has the keyed cancel `UACancelNonceFor` on
`mtxCancelNonceFor` (`args.target`, `args.lane`; the lane cancelled in the map the router checks for an op on `target`,
[CTR-GOV-0033](../contracts/token-wrappers.md#CTR-GOV-0033); BUILT on branch `router-cancel`): its subject's nonce is read as
every router row's, `mtxNonceFor(target, from, batch)` for a derived subject. No factory row exists and a
router job carries no generation: the router is deployed once per chain and UA registry with the release set (`DeployBase`, deploy JSON
`governance_router`). A lane stays no holder: it relays what the subject signed. No existing job's shape changes.
Operators: set `governance_routers` to the deploy JSON's `governance_router`, plus the router of any other release set on the chain
(the PQZ e2e stack's `governance_router` in `deployments/scaas-testnet-pqz.json`); unset, a router job is `CALL_TARGET_REFUSED`.
Every address listed is a router of the current release, with `mtxNonceFor` (CTR-GOV-0033; the router's address moved with it): on an
older router the view reverts, the nonce read fails and a derived subject's job is requeued without end, never `consumed` or `dead`.

<a id="pqchat-calls"></a>**`PqChat` instances** (BUILT on branch `ua-mtx-merge`, plan T93; UA-7 spec
[P17](../superpowers/specs/2026-10-25-ua7-pq-e2e-sessions.md#74-the-node) and
[P32](../superpowers/specs/2026-10-25-ua7-pq-e2e-sessions.md#21-instances-pqchat-is-a-factory-kind-d22), topics spec
[P45](../superpowers/specs/2026-11-07-pqchat-public-topics.md#7-node-and-indexer)). `PqChat` is a factory kind (class 3, kind 0 on
`OpenFactory`'s generic path) and the contract kind `pqchat` of the table: its thirteen writes of the flat mode and the topics are plain rows, `createSession`, `rekey`,
`addWraps`, `leave`, `remove` (UA-7 P48, owner 2026-11-10), `postMessage`, `storeMessage`, `createTopic`, `updateTopic`, `setTopicWriter`, `postEntry`, `editEntry` and
`voteEntry`, and the six tree writes ([below](#pqchat-tree-calls)) make nineteen, equal to `IPqChat`'s both directions (`initialize` is
the factory's alone and no row). The rule of kind `pqchat`
(`guard.rs` `Rule::FactoryClass(3)`, the generic factory-class rule of factory index §8.6): the target is a contract the chain's
`token_factory` lists with `infoOf(target).contractClass == 3` and `version ≠ 0`, read at lease and cached (a record never changes);
otherwise, or with no `token_factory`, `CALL_TARGET_REFUSED`. An instance answers no `chainUid()` (its records are portable), so the
factory's listing is its binding, and no other kind's rule takes it (each needs `chainUid()` or a registered token): both directions,
on the direct path and on the inner target of `RelayFeeRouter.relay`. A `pqchat` job carries no native value and no fee form: a payer
pays the lane through `RelayFeeRouter` (an `mtxRelayFee` job with `call`).

**Unsigned writes** (P17, owner 2026-11-05, [CTR-CHAT-0001](../contracts/pqchat.md#CTR-CHAT-0001)). `storeMessage` and `addWraps` carry no
signature, so anyone could make a lane pay for them (and the tree commit's three pieces, [below](#pqchat-tree-calls)). A lane relays one only as a relay fee's inner call (paid through
`RelayFeeRouter`, under the relay-fee rules) or when the chain's `params.relay_unsigned_pqchat = true` (the operator's lane policy,
default `false`); otherwise the job is refused `UNSIGNED_WRITE_NOT_PAID` (on the legacy pull path `dead`, nothing read or sent). The fourteen
signed writes need neither. An unpaid one may find no relayer; its author can send it from its own account. The six topic
records are also taken at the gateway's door A, fee 0, under the operator's switch and an hourly bucket per signing key
([NODE-GW-0009](gateway.md#NODE-GW-0009)); the other `PqChat` writes are jobs of a namespace only.

<a id="pqchatstore-calls"></a>**`PqChatStore`** (BUILT on branch `chains-arweave`, plan T9;
[CTR-CHAT-0022](../contracts/pqchat.md#CTR-CHAT-0022), [CTR-CHAT-0019](../contracts/pqchat.md#CTR-CHAT-0019)). The standalone store of
24,576-B chains is the contract kind `pqchatstore` of the table, one row, `storeMessage(uint8 v, bytes8 hint, bytes env)` (the
selector of `PqChat`'s). Its rule (`guard.rs` `Rule::ChatStore`): the target is the release data's `address` (else
`CHATSTORE_ADDRESS`), and its runtime code hash (`eth_getCode` at the lane's final block, `finality.mode`, pinned to that block's
hash; keccak-256) equals the release data's `runtimeCodeHash` (`smartcontracts/evm/release-data/PqChatStore.json`, compiled into
the node), else `CHATSTORE_CODE_HASH`, naming the target and both hashes; no code at the final block yet is
`CHATSTORE_NOT_FINAL`, a transport-class retry, never kept. A pass is kept while its final block's hash holds (a reorg reads
again) and for at most 300 s (review P2-3). The store answers no `chainUid()` and no factory makes it, so no other kind's rule
takes it. The write is unsigned: as `PqChat`'s, it runs on the direct path only under `params.relay_unsigned_pqchat = true`
(default `false`: `UNSIGNED_WRITE_NOT_PAID`, nothing read), and always paid, as a relay fee's call: a `RelayFeeRouter` inner call
`storeMessage` to the store's address passes the same rule, and no other `PqChat` entry runs on the store (review P3-5). Job: `{"entry": "storeMessage", "contract": "pqchatstore",
"token": <store>, "validUntil", "args": {"v", "hint", "env"}}`. For operators: `storeMessage` is now on two kinds, so a job that
names no `contract` is `ENTRY_AMBIGUOUS`; PqChat clients name `contract: "pqchat"` as before.

Job: `{kind: "call", op: {entry, contract: "pqchat", token: <instance>, args, validUntil}}`, `args` the entry's arguments by the
contract's names, each record (`s`, `e`, `l`, `m`, `t`, `u`, `w`, `v`) and each `Wrap` an object of its fields, `sig` the `UASig`
object; `validUntil` is required (no record carries a deadline the node reads). `args`, a record, a list or `sig` sent as a hex string
is `422 HEX_ARGS_REFUSED`.

```json
{"entry": "postMessage", "contract": "pqchat", "token": "0x…", "validUntil": "1790000300",
 "args": {"m": {"sessionId": "0x…", "epochId": "0x…", "sender": "0x…", "device": "0x…", "counter": "7", "parents": ["0x…"],
                "ciphertext": "0x…"},
          "sig": {"keyData": "0x…", "signature": "0x…", "members": []}}}
```

<a id="pqchat-tree-calls"></a>**`PqChat` tree writes** (BUILT on branch `pqchat-treekem`, plan 2026-11-23-pqchat-treekem T4, its
allow-list part; [CTR-CHAT-0027](../contracts/pqchat.md#CTR-CHAT-0027); UNAUDITED). Six plain rows of kind `pqchat`, under the rule
and refusal classes above, equal to `IPqChat`'s both directions: the signed `commit(c, ctTargets, ctHashes, nodeKeys, cts, wraps,
sig)`, `treeLeave(l, sig)` and `treeRemove(r, sig)`; the unsigned pieces `addPathList(epochId, page, pageHashes, ctTargets,
ctHashes)` (one page of the list, [ARCH-POS-0033](../decisions/ARCH-POS-0033.md)), `addPathKeys(epochId, nodeKeys)` and
`addPath(epochId, firstCt, cts)`, relayed paid or under `relay_unsigned_pqchat` as `addWraps`.
`c` is a `PqChatCommit`, `l` a `PqChatTreeLeave`, `r` a `PqChatTreeRemove`, each `TreeAdd`, `TreeRemove`, `PathCt` and `Wrap` an
object of its fields. `createSession` (`groupMode = 1`), `addWraps` and `postMessage` serve both modes unchanged; the module's
`treeCreate` and the tree views (`PqChatTreeViews`, read-only) are no row of any kind. Before any calldata is built the node
refuses, `BAD_PAYLOAD` naming the path, what the contract refuses on the record or the piece alone: a list over its cap, read
before its elements (`admins` 32; `removes`, `adds`, `wrapHashes`, `wraps` 20; `nodeKeyHashes`, `nodeKeys` 10; `ctTargets`,
`ctHashes`, `cts` 1,023 (the largest session's, ARCH-POS-0033; `addPathList`'s one page 128); a `treeRemove`'s `members` 52: the 20 leafy UAs a head may owe plus 32 admins); `removes` plus `adds`
above 20 (32 until the owner's change of 2026-11-25); `leaves` above 1,024 (512 until ARCH-POS-0033, 256 until the owner's change of 2026-11-25); `ctCount` not below `leaves`, more `nodeKeyHashes` than `depth(leaves)`, or a path without
ciphertexts or the reverse; not one `wrapHashes` per add; `sealedInfo` outside 1 to 4,124 B; a list neither absent nor `ctCount`
entries with one hash each (`addPathList`: one page, 1 to 128 entries with one hash each, at most 8 `pageHashes`, `page`
one of them, a page before the last of exactly 128); node keys neither absent nor one per hash, or not 1,601 B; path
ciphertexts above `ctCount` (on `addPath`, `firstCt` plus the count above 1,023), without the list, or not 1,568 B and 48 B; more
Welcome wraps than adds; an empty `members`. What needs the chain's state is the contract's. A record or a list as hex is
`HEX_ARGS_REFUSED`; the decode follows the type, so a hostile depth stops at the type's. **For operators:** job shapes were added,
none changed. **For operators (ARCH-POS-0033, the list in pages; BUILT on branch `gas-8037`, UNAUDITED):** the `addPathList`
job shape changed: it carries one page of the list, `{"epochId", "page", "pageHashes", "ctTargets", "ctHashes"}` (`page` a
decimal string, `pageHashes` every page hash of the list, in order), selector `0x0b9b356b` → `0xaf91bfb2`; a job on the old
shape (no `page`, no `pageHashes`, or a whole list over 128 entries) is `BAD_PAYLOAD`. A page is 128 entries (the last
fewer); the signed `ctListHash` is the keccak of the page hashes, so every record's hash changed (`keccak256("")` for no
ciphertext). **For operators (path-less Adds, the [delta spec](../superpowers/specs/2026-11-25-treekem-pathless-add.md) §8; SPECIFIED, nothing built):** `createSession`'s `s` gains the
named fields `pathRefreshBound` and `confirmTag`, `commit`'s `c` gains `pathless` and `confirmTag`; a job on the old shape of
either is refused by name. A path-less commit (`pathless` true) with no Add, a Remove, a node key, `ctCount` above 0 or a
list is `BAD_PAYLOAD`; at creation mode 0 with a bound or a tag that is not 0, and mode 1 with a bound above 510, are too. <a id="tree-set-guard"></a>**The whole-set guard and the order of C37** (BUILT, plan T4 after the merge,
`scaas-node/src/tree_set.rs` with `submit.rs` `tree`; spec §8, §15, fable-r3-6, codex-r3-12; UNAUDITED): a tree commit is relayed as
**one `commit` job holding its whole set**, every piece its record signs (the list, the node keys, every path ciphertext, every
Welcome wrap). Before any send the node checks each piece against its signed hash (`ctListHash`, `nodeKeyHashes`, `ctHashes`,
`wrapHashes`) and every node key against the admission check (C19, C32: `UAKinds.kemAdmissible`'s, [CTR-UA-0079](../contracts/accounts.md#CTR-UA-0079), pinned on `tree.json`'s
`admission` rows); a piece missing or failing is `dead` with `TREE_SET_REFUSED: <the piece>`, zero sends. It then sends the set:
the whole `commit` as the job's own transaction when its estimate fits (the lane's `max_gas_per_tx`, the block, 2^24 regular)
and its list is at most one page (ARCH-POS-0033: `commit` takes its list inline as page 0 only and refuses a longer one,
`PqChatPathList`, so such a set never goes whole); else in C37's order, as the lane's own parts while the job waits `queued`
under `TREE_SET_SENDING`: the record alone, then the list's pages by `addPathList`, page 0 first, each page with every page
hash of the list, then `addPathKeys`, each sent only once the one before is in state at the final block (`finality.mode`), then the
other ciphertexts (`addPath` runs) and the Welcome wraps (`addWraps` runs), a part over the cap split in halves, and last, once
every other piece is final, the held piece alone (the last ciphertext, else the last Welcome wrap) as the job's own transaction,
estimated on the state at send time so it carries the completion's gas (fable-r2-9). A part in flight is never sent twice; a
set another sender completed is `consumed` (`TREE_SET_COMPLETE`) once the final block shows it complete. **The T4-T9 review's
fixes (2026-11-26, UNAUDITED):** a revert that another sender's landing explains (`PqChatNonceUsed` on the whole commit,
`PqChatPathList`, `PqChatPathStored`, `PqChatWrapStored`), by simulation or by a reverted receipt, is no verdict: the job waits
under `TREE_SET_SENDING` and the next pass reads the state (A-1); a tree `commit` job tracked across a restart is followed by
its transaction's hash and never re-signed from its payload (its transaction may be a part), and goes back to the queue when
that settles (A-2); a single piece over the lane's own `max_gas_per_tx` waits, over the RPC's gas cap waits
`PART_CAP_WAITS` passes, as NODE-JOB-0029's parts, and only the chain's limit refuses (A-3); an epoch id that holds another
record (an author's two commits with one nonce) is `dead` `TREE_SET_SUPERSEDED` (A-7); before the record goes alone the record
with its list is simulated, so a list whose targets the contract refuses is refused with zero sends (when the two do not fit
one simulation, or the list is more than one page, which `commit` refuses inline, the contract checks the list when its last page lands), and a Welcome wrap must name its Add's member and `keyId` (D-12). A piece job on its own (`addPathList`, `addPathKeys`,
`addPath`, or `addWraps` on a tree commit's epoch, read by `commitOf`) is relayed only when, with it, nothing the stored record
signs is missing from state, each of its pieces checked the same way (its own hashes before any state read; an
`addPathList` page as the contract checks it: `pageHashes` the record's page count hashing to `ctListHash`, `page` within
them, the page of its position's size and hashing to `pageHashes[page]`, a page already in state refused, a page whose
predecessor is not in state waiting, never sent out of order; an `addPath` ciphertext past `ctCount` refused, before its
page waiting); otherwise it waits
under `TREE_SET_WAITING` (another sender may land the rest; also a ciphertext before its list and a piece before its record,
A-4) or is refused `TREE_SET_REFUSED` (also node keys short of the signed count, A-5). The parts of a relayed set are paid with its signed `commit`
whatever `relay_unsigned_pqchat` says (controller call, plan T4: they are bound to the signed record by its hashes); a piece
job on its own stays under that option. **BUILT (Change 2026-11-24, the code review's D-4 and D-7; `typed.rs` `tree_shape`):**
`createSession` with `groupMode = 1` is bounded by the tree's bounds at creation (`members` 512, `admins` 32,
`sealedInfo` 4,124 B; mode 0 has none of these), and an `addPath` with no ciphertext is refused (`cts: 1 or more`), as the
contract refuses both (C40); an `addWraps` or PqVault's `addVaultWraps` with no wrap the same (`wraps: 1 or more`, both modes;
Change 2026-11-26, A-5 of the Fable fix check). **For operators
(the contract's side BUILT on branch `review-fix-contract`, the spec check's change of 2026-11-24 to C9, CTR-CHAT-0020,
CTR-CHAT-0010, CTR-PQV-0006; the node's reporting rule below BUILT, plan T4, D2-5 of the re-review of 2026-11-25, `guard.rs`
`revert_verdict`; UNAUDITED):** an exit (`treeLeave`,
`treeRemove`, mode 0's `leave` and `remove`, PqVault's `leaveVault` and `removeVaultMembers`) applies at the head when it
lands, up to `EXIT_LAG_MAX` = 16 epochs after the epoch it names, and anyone may land its public calldata after a revert;
so a job of an exit whose simulation is refused by a state a later head clears (`PqChatTreeBacklog`, `PqChatIncomplete`,
`PqVaultIncomplete`) stays `queued` under `EXIT_WAITING` and is retried; it is `dead` on a refusal that cannot clear
(`PqChatExitLag` / `PqVaultExitLag` once the lag has passed, which the contract checks before the leaves owed, a bad
signature, `PqChatNotMember`, `PqChatNonceUsed`) or at the job's own `validUntil` (a named epoch that never completes, a lost
commit, keeps the job queued until then; by [NODE-LANE-0009](submit-lanes.md#expiry-deadline), BUILT, that end is `SEND_WINDOW_CLOSED`, not an expiry: the exit's bytes stay valid).

<a id="pqvault-calls"></a>**PqVault calls** (PqVault plan V8, [CTR-PQV-0011](../contracts/pqvault.md#CTR-PQV-0011),
[CTR-PQV-0013](../contracts/pqvault.md#CTR-PQV-0013); BUILT, branch `pqvault-v`, UNAUDITED). `PqVault` is a factory kind (class 4, kind 0 on
`OpenFactory`'s generic path) and the contract kind `pqvault` of the table: its eight writes are plain rows, `createVault`, `rekeyVault`,
`addVaultWraps`, `leaveVault`, `removeVaultMembers`, `createItem`, `editItem` and `createItems`, equal to `IPqVault`'s both directions
(`initialize` is the factory's alone and no row; no write selector is `PqChat`'s; a view such as `versionAt(bytes32,uint32)` is no row of
any kind). The rule of kind `pqvault` (`guard.rs` `Rule::FactoryClass(4)`): the target is a contract `token_factory` lists with
`infoOf(target).contractClass == 4` and `version ≠ 0`, else `CALL_TARGET_REFUSED`; on the direct path and on the inner target of
`RelayFeeRouter.relay` (the inner selector names the kind: a `pqvault` call relayed to a class-3 instance is refused, and the
reverse). The unsigned `addVaultWraps` runs only as a relay fee's inner call or under `params.relay_unsigned_pqvault = true` (default
`false`; `relay_unsigned_pqchat` does not open it), else `UNSIGNED_WRITE_NOT_PAID`. The seven signed writes carry their record and its
`UASig`. Job: `{kind: "call", op: {entry, contract: "pqvault", token: <instance>, args, validUntil}}`, each record (`v`, `e`, `l`, `r`,
`it`, `d`, `b`) and each `Wrap` an object of its fields, `sig` the `UASig` object; a hex form is `422 HEX_ARGS_REFUSED`. A creation
`mtxCreateInstance` of class 4 has its named config `{owner}`, `PqChat`'s owner rule without its setting ([NODE-JOB-0027](#NODE-JOB-0027)). No vault key or plaintext
ever reaches the node.

| Selector | Target rule | Typical producer |
|---|---|---|
| `SmartKeyAccountFactory.deploy((uint8,bytes32,bytes32,bytes32,bytes32),address)` | the chain's account factory (`chain_contract.kind = account_factory`) | client subject-account onboarding |
| `SmartKeyAccount.mtxExecuteAsOwner(bytes,uint256,uint256,bytes)` (built in P4) | runtime code = EIP-1167 clone of that factory's `IMPLEMENTATION` (checked at lease, cached); the account address is predicted per chain (the factory's constructor takes `chain_uid`, so the same owner has a different account address on each chain) | client subject accounts; role holders that are subject accounts |
| `MandateWallet` named entries (`mtxPayUnderMandate`, `mtxDelegateRevoke`) and flat builders (`mtxPayUnderMandate`, `mtxRevoke`), all epoch-bound: the job re-reads `epoch(token)` and re-signs on `StaleEpoch`, [CTR-ACC-0007](../contracts/mandates.md#CTR-ACC-0007); `mtxExecuteAsOwner`; `HederaMandateWallet.mtxExecuteAsOwnerRaw` | any address that is not a registered token and whose `chainUid()` equals `chain.chain_uid` (self-authenticating: the target checks the delegate/owner signature; a wallet is deployed per user with a deployer-chosen value, so it is read at lease and cached) | client payment requests, auto-pay |
| `SCaaSDex.mtxSettle` / `mtxExchange` / `mtxExchangeVia` / `mtxHybrid` / `mtxHybridVia` / `mtxExchangeBatch` ([CTR-DEX-0020](../contracts/dex.md#CTR-DEX-0020), [-27](../contracts/dex.md#CTR-DEX-0027), [-28](../contracts/dex.md#CTR-DEX-0028), BUILT on the new `SCaaSDex` (P2c); the node side, [NODE-DEX-0017](dex-venue.md#NODE-DEX-0017), SPECIFIED) / `mtxCancelOrders` / `mtxInvalidateNonces` | a DEX on the chain profile's DEX list (`chain_contract.kind = dex`, [NET-ALL-0024](../networks/README.md#NET-ALL-0024)); never any other address | DEX venue (`~dex`) |
| `UARegistry.register`, `registerMsig`, `registerWebAuthn`, `registerMuSig2`, `registerFrost`, `registerBlsMulti`, `setKemKey`, `setPaymentKemKey`, `setPaymentRequest` (BUILT, plan 2026-12-05-pqz-anonymity-l2 Tasks 25a and 25b, [NODE-GW-0003](gateway.md#NODE-GW-0003)), `storePqzPop`, `setPqzKey`, `setPqzScopedKey`, `storePqzScopedPop` ([NODE-JOB-0028](#NODE-JOB-0028)), `acceptMembership`, `updateMsig` (CTR-UA-0044), `cacheExpandedKey` (PERMISSIONLESS, [NODE-JOB-0029](#NODE-JOB-0029)) (the UA registry, deployed on every chain since UA-3; `deployments/<key>.json` `ua_registry`; the writes of [CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036), each relayable by anyone, owner 2026-10-30 ruling R-node, built on `ua8` in `64c233d4`, the typed rows in `typed-signing` Part R; every generation of the chain's registry line, so the writes for the records of every generation are relayable, and a write sent to the wrong generation is refused before sending by name: `UA_VERIFY_ONLY` (a registration or `cacheExpandedKey` off `kindHome(kind)`), `UA_WRONG_GENERATION` (`setKemKey` / `setPaymentKemKey` / `setPaymentRequest` / `acceptMembership` / `updateMsig` off `holderOf(ua)`, a PQZ write off `pqzHomeOf(ua)`), each naming its target, read through the line's newest generation ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065), BUILT on `multi-gen-verify` `d019be659`); a relayed `register` / `registerMsig` with its proof over min(`max_gas_per_tx`, block gas limit) is refused `UA_REGISTER_SPLIT` (BUILT; the refusal reads `pqzPop` only: a registration over the cap for its payment KEM entries alone gets the lane's ordinary gas refusal, and the named refusal that covers the entries is SPECIFIED, owner 2026-12-02, not built)) | `Rule::UaRegistry`: a generation of the chain's `[[chains]] ua_registries` (the line, validated on chain at start, [ops.md](ops.md); unset ⇒ refused; the former `ua_registry` is refused at load), bound to this chain ([NODE-GW-0003](gateway.md#NODE-GW-0003)) | namespaces with `allow_call`, relayers; the node gateway once `POST /v1/ua/register` is built |
| `SealedBidTender.commitBid`, `revealBid`, `withdrawDeposit`, `settleTender` | `chain_contract.kind = tender` | client tender flows ([contracts/tender.md](../contracts/tender.md)) |
| `VestingGrant.release`; `Distribution.claim`, `claimMany` | runtime code = EIP-1167 clone of the registered asset-suite implementation (codehash checked at lease, cached) | client asset-suite flows ([contracts/asset-suite.md](../contracts/asset-suite.md)) |
| `ExchangeOffer.exchange(MetaTransaction,bytes)` | EIP-1167 clone of the registered `ExchangeOffer` implementation (like `SCaaSDex.mtxSettle`: the leg carries the holder's own signature) | client corporate actions |
| `Safe.execTransaction` | a registered role-holder contract (`chain_contract.kind = role_holder`); the owners' signatures are inside the calldata | issuer / compliance / buyer role holders |
| `GovernanceRouter.mtx<Op>` (the `typed.rs` rows of contract kind `gov_router`, 35 at `26586d2e`; group 3f adds `mtxPqzSetVerifier`, `mtxPqzCancelVerifier`, `mtxPqzRevokeVerifier` ([NODE-JOB-0022](#NODE-JOB-0022)), group 3h `mtxSetProofStore`, group 3l `mtxSetWrapLimits`, `mtxSetWrapMember`; set-auditor (CTR-GOV-0031, BUILT) `mtxSetAuditorKey` (`UASetAuditorKey(bytes32 from,address target,bytes newKey,uint32 epoch,bytes32 chainUid,…)`, the new key's `pop` a named unsigned field `pop` beside the struct) and `mtxSetAuditorUA` (`UASetAuditorUA(…,bytes32 newAuditor,uint32 epoch,bytes32 chainUid,…)`, the new auditor's `consent` a named `UASig`), fee mode `NONE`; CTR-GOV-0023 adds the eleven admin ops of `OpenFactory` and a `ComplianceRegistry`, `mtxPublishTokenEnv`, `mtxPublishDexEnv`, `mtxPublishClassEnv`, `mtxDeprecateToken`, `mtxDeprecateDex`, `mtxDeprecateRelease`, `mtxSetTokenKindEnabled`, `mtxSetClassKindEnabled`, `mtxSetKycProvider`, `mtxSetCompliance`, `mtxSetChainEntries`, an `Env` at most 7 deps (the Zether taxed payment, ZTX-0025; was 5), 2 params and 48 libs (was 32) with one code hash each, the compliance arrays of one length at most 256; the four release approvals and the three open deploys are no row: release management is not a node job, owner 2026-11-10; owner 2026-11-12 adds the creations `mtxCreateToken`, `mtxCreateDex`, [NODE-JOB-0026](#NODE-JOB-0026), and `mtxCreateInstance`, [NODE-JOB-0027](#NODE-JOB-0027); the five deprecations and kind switches (fix2, Fable D P3-2) and `mtxRenounceAdmin` ([CTR-GOV-0027](../decisions/CTR-GOV-0027.md)), then `mtxTransferAdmin`, the three `mtxPublish*Env` and `mtxSetChainEntries` (CTR-GOV-0027's Change) take a named field `chainUid`, the target's chain word, signed in the struct; a job without it is refused `BAD_PAYLOAD`; `mtxSetChainEntries` takes `args.entries`, a named `ChainEntries` object of nine fields (a blob is refused `BAD_PAYLOAD`), its EIP-712 struct hash the signed word; [CTR-GOV-0028](../decisions/CTR-GOV-0028.md) gives the twelve admin ops of a token, the DEX and a `ComplianceRegistry` the same named `chainUid`, the last op field: `mtxGrantRole`, `mtxRevokeRole`, `mtxSetGrant`, `mtxCancelGrant`, `mtxDisableFeature`, `mtxEnableFeature`, `mtxPqzSetVerifier`, `mtxPqzCancelVerifier`, `mtxPqzRevokeVerifier`, `mtxSetVerifierFee`, `mtxSetKycProvider`, `mtxSetCompliance`); build 3zb + 3zc adds `mtxSetMaxSupply`, `mtxSetMaxWrapSupply` and gives 25 more ops the named `chainUid` ([below](#holder-chain-word)); CTR-GOV-0033's Change adds the keyed cancel `mtxCancelNonceFor` (`UACancelNonceFor(bytes32 from,address target,uint256 lane,…)`, no chain word); CTR-GOV-0038 adds `mtxSetRoleHolderLevel` (`UASetRoleHolderLevel(bytes32 from,address target,uint8 level,bytes32 chainUid,…)`, fee 0; BUILT, `submit::tests::role_holder_level_verdicts`)) | `Rule::GovRouter`: one of the chain's `governance_routers` (empty ⇒ refused), bound to this chain | admins and role holders as UAs (a PQ key, an `msig`, a native key), at fee 0. The first call of a delayed `mtxSetWrapLimits` lands and changes nothing (`WrapLimitsProposed`, its `eta`): an operator reads `landed` as proposed, not applied; naming it in the job's result is SPECIFIED, not built. The same holds for `mtxSetMaxSupply` / `mtxSetMaxWrapSupply` under a non-zero `grantDelay` (`MaxSupplyProposed` / `MaxWrapSupplyProposed`, then the same op again in the window: `…Set`) |
| `PqChat` writes (19, `typed.rs` contract kind `pqchat`, [above](#pqchat-calls)) | `Rule::FactoryClass(3)`: `token_factory`'s `infoOf` lists it as class 3, `version ≠ 0` (unset ⇒ refused); the unsigned `storeMessage`, `addWraps` and the tree's pieces `addPathList`, `addPathKeys`, `addPath` only paid or under `relay_unsigned_pqchat` | PqChat clients (sessions, messages, public topics), any relayer |
| `PqVault` writes (8, `typed.rs` contract kind `pqvault`, [above](#pqvault-calls)) | `Rule::FactoryClass(4)`: `token_factory`'s `infoOf` lists it as class 4, `version ≠ 0` (unset ⇒ refused); `addVaultWraps` only paid or under `relay_unsigned_pqvault` | PqVault clients (vaults, items), any relayer |
| `PqChatStore.storeMessage` (contract kind `pqchatstore`, [above](#pqchatstore-calls)) | `Rule::ChatStore`: the release address, its runtime code hash at the final block the release data's, else `CHATSTORE_ADDRESS` / `CHATSTORE_CODE_HASH`; direct only under `relay_unsigned_pqchat`, or paid as a relay fee's call | PqChat clients on a `chainstore` entry |
| `OpenFactory.createPublicWraps(address,uint8)` (contract kind `open_factory`, [below](#public-wraps-calls)) | `Rule::OpenFactory`: the chain's configured `token_factory` (unset or another address ⇒ `CALL_TARGET_REFUSED`), on the direct path and as a relay fee's inner target; direct only under `relay_unsigned_public_wraps` | any client of a granted namespace, any relayer |
| A configured service's declared entries `<op>(<Op>, UAMetaTransfer, UASig)` (contract kind `service`, [NODE-JOB-0025](#NODE-JOB-0025)) | `[[chains.services]]` of this chain, equal to its `servicePullEntries()` both directions; one kind per address | payers of a service pull, any relayer |

<a id="public-wraps-calls"></a>**Public wraps calls** (public wraps spec [PWR-0014](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0014); the row and the
guard BUILT, branch `public-wraps-build`, UNAUDITED). `OpenFactory.createPublicWraps(address underlying, uint8 wrapKind)` is a plain
permissionless row of the contract kind `open_factory`, new in the node (the kind `factory` stays the `SmartKeyAccountFactory`): no
subject, no signature, no fee. Job: `{kind: "call", op: {entry: "createPublicWraps", contract: "open_factory", token: <OpenFactory>,
validUntil, args: {underlying, wrapKind}}}`; the target is `op.token` (an `args.target` is `BAD_PAYLOAD`), `validUntil` the job's own
(missing ⇒ `BAD_PAYLOAD`), `wrapKind` the `PublicWrapKind` number, 0 `ZETHER` or 1 `PQZ` (another value ⇒ `BAD_PAYLOAD: args.wrapKind`;
a token kind 3 / 5 is in no job field); `args` as hex is `422 HEX_ARGS_REFUSED`. The rule of kind `open_factory` (`guard.rs`
`Rule::OpenFactory`): the target equals the chain's configured `token_factory`, else `CALL_TARGET_REFUSED`; on the direct path and on the
inner target of `RelayFeeRouter.relay`. Direct, the lane pays, only under `params.relay_unsigned_public_wraps = true` (default `false`:
`UNSIGNED_WRITE_NOT_PAID`, before any read; the PqChat and PqVault flags do not open it); as a relay fee's inner call it needs no flag,
under the generic relay-fee rules. `selector_audit/OpenFactory.json` holds it as `PERMISSIONLESS(unsigned …)`, the allow-list equal both
directions ([NODE-JOB-0019](#NODE-JOB-0019)); `publicWraps` is a view, no row. Tested by `submit::tests` (the public wraps rows) and
`tests/e2e.rs` on anvil (record `smartcontracts/evm/runs/2026-12-21-public-wraps-b7-anvil.txt`). PLANNED: the exact
`gas_limit` rule of a relayed creation (public wraps plan, open point 2), so an underlying whose decimals push the
creation's estimate above 2^24 is refused by the lane's `max_gas_per_tx` today; a node row on the local PQZ copy (the e2e
harness deploys through forge, which cannot run the PQZ precompile; it needs an entry that takes an external chain).

<a id="public-wraps-lane"></a>**The lane's steps for a direct job** (PWR-0014 steps 1–4; BUILT, `submit::Submitter::public_wraps`,
tests `submit::tests::a_public_wraps_job_*`, `one_public_wraps_send_in_flight_per_underlying_and_kind`,
`store::tests::public_wraps_sends_hold_a_cancel_and_put_backs_count_no_attempt`; UNAUDITED). Each pass, after the guard:

1. The job's sends are counted from the node store: each send is the lane's own journaled row (namespace `~node`, NODE-JOB-0029's
   form) tied to the job by its `client_ref`, never a counter in memory. A send still `signed` or `broadcast` leaves the job
   `queued` under `PUBLIC_WRAPS_PENDING`, also past its `validUntil`: never `dead` while a send may land; a guard refusal (the
   flag turned off across a restart) waits the same, and is reported once no send is live (review B-2). Send rows the store
   cannot read leave the job `queued` the same way, uncounted and past `validUntil` too, for as long as the store fails
   (review R1-4).
2. `publicWraps(underlying)` through the node list; every non-zero place must be PWR-0004's address the lane computes itself
   (`ua-rs` `public_wrap_address`, decoded by `decode_public_wraps`), else `PUBLIC_WRAP_ADDRESS_MISMATCH`, the job `queued`, nothing
   sent. This answer is never the job's result.
3. One `eth_call` of the job's calldata from the lane at the direct-send limit ([submit lanes](submit-lanes.md#public-wraps-limit)),
   no `eth_estimateGas`. A revert `PublicWrapsComplete` is no refusal: a second `publicWraps` read on the simulation's endpoint at
   its block hash (one logical read, EIP-1898), address-checked, gives the result: `consumed`, `error` naming the kind's three
   places (a zero where the decimals cannot exist) and the sends' hashes. That text is informative: a consumer reads the places
   by `publicWraps(underlying)` (review B-7). Any other revert (`PublicWrapGasLow`,
   `VersionNotYetUsable`, `PublicWrapUnsupported`, …) ends the job `dead` under its decoded name with the sends' hashes; a
   transport failure leaves it `queued`.
4. Something is left to create (the three-word return, `decode_created_public_wraps`; another return is the endpoint's wrong
   answer, the job `queued`, counted, review B-6): `dead` if one of its sends reverted (a send
   is not repeated; a lost race ends at step 3 as `consumed`; the error names that send's hash, since a receipt has no reason and
   none is replayed, [PWR-0014 step 3](../superpowers/specs/2026-12-04-public-wraps.md#public-wraps-reverted-send)), if three sends were made, or if `validUntil` passed (`SEND_WINDOW_CLOSED`,
   [NODE-LANE-0009](submit-lanes.md#expiry-deadline)); else one send at exactly that limit, one in flight per `(chain, underlying, wrapKind)` (another job of the same pair
   waits `queued` under `PUBLIC_WRAPS_PENDING`, before its own read; a send recovered at a restart holds the pair too, review
   Codex G-3), and the job back under `PUBLIC_WRAPS_PENDING`. A send the lane could not make (no fee, the endpoint refused it)
   puts the job back, not under `PUBLIC_WRAPS_PENDING` (review B-4); only the lane's own wait carries that prefix.

The job's own states are `queued`, `leased`, `consumed`, `dead`: never `signed`, `broadcast`, `mined` or `reverted` (those are its
send rows'). A put-back counts no attempt (`attempt_count` grows at `leased → signed` only) and a cancel while a send row is unsettled answers `409 TOO_LATE` ([NODE-JOB-0007](#NODE-JOB-0007)); both are store rules,
built and tested in the store and the own queue. The legacy pull path, the only path that brings a job to an EVM lane today, keeps
its job's state, attempts and cancel at the remote side: there the send rows are tied by the pull id, journaled without the
`leased` check, and those rules are not claimed ([PWR-0014 step 4](../superpowers/specs/2026-12-04-public-wraps.md#public-wraps-where):
a producer that ends its row while a send is unsettled ends that row only, the send may land).

<a id="holder-chain-word"></a>**Build 3zb + 3zc: the router ops of role holders sign the chain word; two cap setters** (owner
2026-11-13, [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change, [CTR-GOV-0030](../decisions/CTR-GOV-0030.md); SPECIFIED, branch
`burner-wrap-caps`; the node side in `typed.rs` / `guard.rs` with the contracts). These router ops take
the named field `chainUid`, the target's chain word, as the last op field before `batch`, signed in the struct and forwarded
as the entry's trailing argument: the 24 holder ops `mtxMint`, `mtxMintToUA`, `mtxDisableWrap`, `mtxProposeRate`,
`mtxCancelRate`, `mtxExecuteRate`, `mtxSetWrapMember`, `mtxSetAllowed`, `mtxSetDenied`, `mtxFreeze`, `mtxUnfreeze`,
`mtxForceTransfer`, `mtxPause`, `mtxUnpause`, `mtxRecordOrder`, `mtxRevokeOrder`, `mtxOperatorTransfer`, `mtxSetTaxRate`,
`mtxSetTaxRecipient`, `mtxSetProofStore`, `mtxSetMarket`, `mtxSetExchangeTarget`, `mtxSetListedOnly`, `mtxSetFeeSplit`; the
admin's `mtxSetWrapLimits`; and two new admin ops of the wrapped kinds, `mtxSetMaxSupply` (`UASetMaxSupply(bytes32 from,address
target,uint256 maxSupply,bytes32 chainUid,…)`) and `mtxSetMaxWrapSupply` (`UASetMaxWrapSupply`, the same shape), fee mode
`NONE`, relayable at fee 0 ([supply caps](../contracts/token-wrappers.md#supply-caps)). Fifty-one router rows now sign a
`chainUid`. A job naming one of these ops without `args.chainUid` is `BAD_PAYLOAD: args.chainUid: missing`; the old shapes
(their selectors moved) are no row, so a call job carrying old calldata to a router is `CALL_TARGET_REFUSED`. The direct
entries (`mint(address,uint256,bytes32)`, `setMaxSupply(uint256,bytes32)`, …) stay governed and are no row of any kind: a holder
contract sends them itself, or through a `role_holder` `call` job ([integration.md](../integration.md#holder-chain-word)).
`mtxBurn` (the token's own, `UABurn`) is unchanged and carries no word. Verdicts of these ops and of `mtxBurn` in `BURNER`
mode: [submit-lanes.md](submit-lanes.md#supply-cap-verdicts). A token's generic `mtxExecute` (a `UAMetaTransaction` carrying
`burn(amount)` or any other call) is no job: it is in `guard.rs`'s `NOT_ROWS` ("a job names its operation"), so the node never
decodes a generic inner call and a `BURNER` holder's burn is relayed as `mtxBurn` only; its spent-window verdict is that row's.

<a id="NODE-JOB-0025"></a><a id="service-kind"></a>**NODE-JOB-0025** — **The contract kind `service`: a third-party service pull,
its entries from operator config, equal to the contract's** (group 3i, spec `2026-11-09-service-pull.md` §8, owner Q1 B 2026-11-09;
contract rule [CTR-MTX-0032](../contracts/metatx.md#CTR-MTX-0032)). Status: **BUILT** (T79 `711f4f35`: `scaas-node/src/service.rs`, the
guard's service rule, config), EVM only. **UNAUDITED.**

- **Config** `[[chains.services]] address, entries = [{entry, op_type}]`: 1 to 32 entries per service, `op_type` at most 1,024 bytes
  of the form `Name(bytes32 payer,…)`, at most 16 fields of `address`, `bool`, `bytesN`, `uintN`, `bytes`, `string` (no array, no
  nested struct; `intN` refused at startup, as in the `clientkeys` builder); `params.max_service_op_bytes` (default 2,048) caps one
  `bytes` / `string` field. More, or a selector twice, is a startup error.
- **Startup equality.** Each lane reads every configured service's `servicePullEntries()` and `eip712Domain()`: the set of
  `(selector(entry, op_type), op_type)` equals the contract's both directions, `verifyingContract` is the service, `chainId` the
  chain's, no extensions, fields `0x0f` or `0x1f`; otherwise `SERVICE_ENTRIES_MISMATCH` stops the lane. The node has no
  registration path today ([store.md](store.md)'s `chain_contract` is SPECIFIED): the config rows are the services.
- **One kind per address, both ways.** At startup a service is no other configured kind's address (the DEX, a `GovernanceRouter`,
  the UA registry, the account or token factory, `RelayFeeRouter` or its executor); at run time no registered token
  (`CALL_TARGET_REFUSED`); no other kind's row runs on a service address, directly or as a relay fee's inner call.
- **The job** is a `ua_metatx` named entry `{entry, contract: "service", token: <S>, args: {op, pullToken, t, auth}}`, every value a
  named field (`op` by its `op_type`, strictly; `t` a `UAMetaTransfer`; `auth` a `UASig`); hex is refused. The node builds
  `<entry>(<Op>, UAMetaTransfer, UASig)` itself.
- **Before simulation:** checks 1–4 of the spec's §3.3 on the built call (`SERVICE_PULL_SHAPE: <code>`); the pull token read from the
  contract (`tokens[i]`, or `op.token` when that is 0), equal to the job's `pullToken` (`SERVICE_TOKEN_MISMATCH`), registered
  (`TOKEN_NOT_SERVED`), bound to the chain, with its UA ledger for a derived payer; a native payer's 65-byte signature recovered over
  the pull's digest in the pull token's domain, else `BAD_SIGNATURE` for an account without code.
- **Key, completion.** The in-flight key is the pull's digest in the pull token's domain plus the bytes sent; completion is the
  receipt's `UAMetaTransactionExecuted` with that digest and `relayer` = the service; `consumed` once `mtxNonce(from, batch)` on the
  pull token passed the nonce; the payer is held on the pull token.
- **With a fee.** A relay-fee job's `call` may be a service entry: the service rule runs on the inner target and call; with the fee
  in the pulled token on the pull's lane, the fee's nonce must be the pull's + 1 (`SERVICE_PULL_SHAPE: fee nonce`), before any
  simulation. The gateway is unchanged ([NODE-GW-0003](gateway.md#NODE-GW-0003)): a service pull is a namespace job.
- Tests: `service::tests` (the `servicepull.json` KAT), `guard::tests::service_pull_through_the_guard`,
  `service_config_one_kind_per_address`, `submit::tests` (the landed label); 8 mutants
  (`smartcontracts/evm/runs/2026-11-09-ua-mtx-merge-3i/node_mutants.txt`).

**Factory classes** (PLANNED; factory index spec §8.6, [CTR-TOK-0027](../contracts/token-wrappers.md#CTR-TOK-0027)): the guard rule
`factory_class(class)` generalizes `Rule::FactoryClass(3)`: `infoOf(target).contractClass == class` and `version ≠ 0` on the chain's
`token_factory`, cacheable for ever. A token's or a DEX's creation is relayed through the router ([NODE-JOB-0026](#NODE-JOB-0026)), a
class instance's too ([NODE-JOB-0027](#NODE-JOB-0027)).

<a id="NODE-JOB-0026"></a>**NODE-JOB-0026** — **The factory's creations of a token and a DEX are relayable: the config is named, the node
encodes `initArgs` and fills `initHash`** (owner 2026-11-12: every state-changing `mtx*` is relayable, fee 0 too). Status: **BUILT**
(branch `ua-mtx-fix2-node`; tests `typed::tests::creation_rows_encode_the_named_config`, e2e `router_creations_signed_by_an_eoa`;
the named config and its `initArgs` are the known answer `smartcontracts/vectors/factory/create_config.json`, checked against the
Solidity structs field by field by forge `test/factory/CreateConfigKat.t.sol` and read by the node and `clientkeys`, Fable recheck 2
P3-7).
**UNAUDITED.** A `ua_metatx` job on the chain's `GovernanceRouter` (`contract: "gov_router"`), the creator's `UAEnvelope` (its own
lane, `batch` usually the factory's address) and `UASig`:
`{entry: "mtxCreateToken", args: {target: <OpenFactory>, kind, version, salt, config: {TokenConfig}}}` or
`{entry: "mtxCreateDex", args: {target, version, salt, config: {DexConfig}}}`. `config` is `IFactoryToken.TokenConfig`
(`name, symbol, decimals, features, lockedFeatures, admin, roles{minter, rateAdmin, guardian, issuer, compliance, burner}, initialSupply,
initialHolder, legs[{underlying, num, den}] (at most 8), rate{rateDelay, maxRateStepBps}, conf{…18 fields, `pqzProofCarry` ([CTR-PQZ-0082](../contracts/pq-zero-knowledge.md#CTR-PQZ-0082)), `pqzPool` and `zetherPool` last}, grantDelay, rescueTo,
maxSupply, maxWrapSupply, reg{complianceRegistry, requiredFlags, deniedFlags, termsHash, taxRecipient}`; `roles.burner` and
`maxWrapSupply` since build 3zb + 3zc, SPECIFIED, [CTR-GOV-0029](../decisions/CTR-GOV-0029.md) / [CTR-GOV-0030](../decisions/CTR-GOV-0030.md):
no default, a job of the old shape is refused by name, `BAD_PAYLOAD: args.config.roles.burner: missing` or
`…args.config.maxWrapSupply: missing`; 0 is the value for "none") or `ISCaaSDex.DexConfig` (`admin,
relayerSharePpm, treasury, listedOnly, grantDelay, rescueTo, features, lockedFeatures`; the last two since CTR-DEX-0032, bit 29
`CLOSED_MARKETS` set and lockable at creation), every field named, a missing one `BAD_PAYLOAD`, a hex config
`BAD_PAYLOAD: … not an object`. The node sends `abi.encode(config)` as `initArgs` and builds the signed `UACreateToken` /
`UACreateDex` with `initHash = keccak256(initArgs)`; a job's own `initHash` is refused `BAD_PAYLOAD: args.initHash: the node hashes
args.config`. The rule is `Rule::GovRouter`; the factory checks the release and the config itself. The gas is the simulation's,
under the same caps as every job (the estimate, regular + state, within `max_gas_per_tx` and the block gas limit). Clients sign the
same struct (`clientkeys` `UACreateToken` with `extra.initArgs`): what a client signs over its `initArgs` is what the node rebuilds
from the named config when that config encodes to those bytes (`clientkeys` `creationInitArgs`, against the same vector).

<a id="NODE-JOB-0027"></a>**NODE-JOB-0027** — **A generic class's creation is relayable in two forms: its `init_call` bytes, or a known
class's named config the node builds the call from** (owner 2026-11-12: both the generic row and the
per-class ones). Status: **BUILT** (branch `ua-mtx-fix2-node`; tests `typed::tests::instance_rows_take_init_call_or_a_named_config`,
`guard::tests::an_instance_names_a_live_release`, e2e `router_instance_creations_signed_by_an_eoa`; the known answer is the
`instance` row of `smartcontracts/vectors/factory/create_config.json`, checked by forge `CreateConfigKat.t.sol`
`test_instanceInitCallKat` and read by the node and `clientkeys` `instanceInitCall`). **UNAUDITED.** A `ua_metatx` job on the chain's
`GovernanceRouter` (`contract: "gov_router"`), the creator's `UAEnvelope` and `UASig`, the struct `UACreateInstance`'s fields by
their names: `{entry: "mtxCreateInstance", args: {target: <OpenFactory>, contractClass, kind, version, salt, init_call: "0x…"}}`
(the generic row) or `{…, config: {…}}` (a per-class row, same entry). `init_call` is the one named exception to explicit
parameters here: it mirrors the contract's own `bytes initCall` (a class's catalogued initializer with its own typed arguments,
precedent `Interaction.data`), at most 4,096 bytes (`INIT_CALL_TOO_LONG`). Known classes by named config (BUILT): `PqChat`
(class 3, kind 0), `config: {owner, sigStore}`, `owner` 0 or the creator (`envelope.from`; another is refused here, the instance would refuse
it `PqChatOwnerNotCreator`), `sigStore` the instance's signature-storage setting, absent 2 (`sstore2`, the default), else 0
(`none`) or 2 (`BAD_PAYLOAD: args.config.sigStore: 0 (none) or 2`; [CTR-CHAT-0023](../contracts/pqchat.md#CTR-CHAT-0023), Change
2026-11-23); the node sends `initialize(owner, sigStore)`. Refused by name (`dead`, nothing sent): both `config` and
`init_call` (`BAD_PAYLOAD: args.config and args.init_call`), neither (`BAD_PAYLOAD: args.init_call: missing`), a job's own
`initHash` (`BAD_PAYLOAD: args.initHash: the node hashes …`), a named config for a class without one (`INSTANCE_CONFIG_UNKNOWN`),
an unknown config field. The node signs `initHash = keccak256(initCall)` and, before the simulation, reads the release on the
factory (`classReleaseOf`): not published `RELEASE_UNKNOWN`, deprecated `RELEASE_DEPRECATED` (`dead`, after the subject nonce is
read: a creation that landed and is delivered again is `consumed`, Fable recheck 4 R4-2); an unread answer is back in the queue. The factory checks the rest (usable from, the kind enabled, the initializer's selector). Rule `Rule::GovRouter`; the gas
is the simulation's under the same caps as every job. *Known limit* (PLANNED): a class added later gets a named row only with a
node release (`typed.rs` `INSTANCE_CONFIGS`); until then its creation takes `init_call`.

`pqz_call` jobs are not `call` jobs: their own selector list is in the kinds table above.

Built (`guard.rs`, every lane before simulation; refusal `dead` with `CALL_TARGET_REFUSED`): the allow-list is the table of
`typed.rs`, per selector and contract kind. `guard_allows_every_named_entry_only` sends every entry of `typed_ops.json` through the
guard on its rule's target and on one it excludes, and every selector outside the table on every kind. Rows whose contracts are not
built (tender, vesting, distribution, `ExchangeOffer`, `Safe`) are absent, so their selectors are refused.

## 12. Job states

<a id="states"></a>Node job states (store; one transaction = CAS + `job_event` INSERT + `job.last_seq` + fencing
check). The table mirrors the client-side transition table (`TRANSITIONS`) and late-no-op table (`LATE_NOOP`); both
sides read the vector file `scaas/scaas-node/tests/api/transitions.json` (clients keep a byte-identical copy; CI
`cmp`). Status: client-side state machine incl. `consumed` **BUILT**; node store state machine **SPECIFIED**.

```mermaid
stateDiagram-v2
    [*] --> queued: accept
    [*] --> cancelled: cancel by origin, no job
    queued --> leased: lease
    leased --> queued: transient / restart
    leased --> signed: journal (before send)
    signed --> broadcast
    broadcast --> signed: replace
    broadcast --> mined
    mined --> reverted: late receipt
    queued --> cancelled: cancel (never published)
    queued --> queued: published + cancel
    queued --> dead: expiry before submit, bad payload
    signed --> reverted
    signed --> queued: gap-filled
    signed --> dead: refused after a restart, gap-filled
    leased --> consumed
    signed --> consumed
    broadcast --> consumed
    queued --> consumed: pool job waiting, its record written
    note left of cancelled: tombstone
```

- `[*]` is "(none)": no job row yet. A cancel by origin with no job writes a `cancelled` tombstone.
- lease = CAS with `lane_hint`; `signed` is journaled before the send.
- `published + cancel` ⇒ the job stays `queued` with `hold = 1` and the cancel gets `409 TOO_LATE`.
- `broadcast → signed` (replace) re-signs at the same nonce; a job that expires in flight stays there until its nonce is settled, then goes back to `queued`
  and ends by [the expiry read](submit-lanes.md#expiry-read) (EVM and Hedera). On the other families the job ends from the in-flight side by
  [their read](submit-lanes.md#expiry-family-read).
- `consumed` comes from `leased`/`signed`/`broadcast` through the consumption classification, and for a pool job that
  waits under a `POOL_*` reason from `queued`, by its record ([NODE-JOB-0031](#NODE-JOB-0031); SPECIFIED). The vector file does
  not carry this edge yet, and its shape cannot state the precondition: a build dependency of the node's pool round, which
  changes the node's and the clients' copies together (CI `cmp`) with a positive row (a pool job waiting under a `POOL_*`
  reason) and a negative one (an ordinary `queued` job to `consumed`, refused). Until then a client following the vector
  refuses the new snapshot.

<a id="unreadable-in-flight"></a>**A job in flight whose payload cannot be read** (controller call 2026-12-26; owner:
no, the owner may override; every lane: the EVM lane, Hedera and the other families; **BUILT** on branch
`node-sui-epoch`, UNAUDITED, the source's declaration below with it). A job a transaction was sent for,
whose payload this build cannot read (a job
shape of another release, met at a restart or after an upgrade), is never `dead` and is never sent again. The node
cannot build its work, so it has no consumption read, and another relayer may have landed the same signed call. Its
own successful receipt makes it `mined`. Anything else that settles it (its own receipt that failed, its slot taken
by another transaction or by a gap-filler, its claim after it was put back) ends it `consumed` with an error that
starts `unknown:` and the hashes sent: never `reverted`, `queued` or `dead`. On a lane without a gap-filler none of
these has to happen, so there the job also ends, the same way, once its transaction was unseen for the lane's own
limit ([the families' table](submit-lanes.md#unreadable-family-limits); review row NL-2). A job never sent
that carries no operation at all (no `op`, or one with nothing in it) stays `dead` "bad payload"; every other
one ends by [the refusal's rule](submit-lanes.md#own-refusal), which reads its mark or calls it "no reading", a payload
that this build does not decode, or in a form that it does not read, among them: a newer node may have landed it. **An
operation is always carried in `op`, `payload` or the EVM struct; a release that carries it elsewhere gives it a new job
kind,** and an unknown kind reads the mark or ends as unknown (controller call 2026-12-27; review row ALL-26). On the
pull path
the row's `sent: true` tells the two apart: it
says that a transaction of the job was recorded before this claim. **The pull source declares that it sends the
field** (review row NL-1): `relay_poll_sent: true` in its `node_config` answer, absent meaning false, read at the
node's start and at each later answer. From a source that declares it, a row without `sent` had no transaction
recorded, and the job ends as one never sent. From one that does not, a claimed job whose payload cannot be read ends `consumed`
with `unknown: not known whether a transaction was sent`, never `dead`: a sent job that an older build put back may
have landed. For such a source "cannot be read" covers every refusal of the job's content, a named one too
(`HEX_ARGS_REFUSED`, an entry not on the allow-list): the job may have been sent under an earlier build, so it ends
`consumed` (controller call 2026-12-26). From a source that declares the field, and in the node's own queue, a payload
that decodes and that this node's configuration refuses is not one that cannot be read: it is the node's own
refusal, ended after its mark's read ([submit-lanes.md](submit-lanes.md#own-refusal); BUILT there). The job shape
changes, so operators need a note: the declaration, the
field, and that a source without them gets `consumed` for every such job. It is the row
`relay-poll-sent` of `ops.md`'s upgrade notes. When its slot is
filled is the lane's own rule: the EVM lane's [cold start](submit-lanes.md#NODE-LANE-0004)
keeps its timing, [Hedera](../networks/hedera.md#hedera-unreadable-in-flight) waits ten minutes of the chain's time,
the other families follow their table.

Tests: `submit::tests::an_unreadable_job_sent_before_is_never_dead`,
`hedera::tests::an_unreadable_hedera_job_sent_before_is_never_dead`, `adapter::tests::a_content_refusal_ends_by_what_was_sent`
(each: a row with `sent: true`; one without it from a source that declares the field; one without it from a source that does
not); the other family tests are named beside their rules. Mutants `evm-unread-claimed-job-dead-after-a-send`,
`unread-claimed-job-dead-after-a-send`, `unread-claimed-job-never-dead`.

| From | To | Who |
|---|---|---|
| — | `queued` | job API accept / gateway / mesh scheduler / DEX venue |
| — | `cancelled` (kind `tombstone`) | cancel by origin with no job ([NODE-JOB-0007](#NODE-JOB-0007); granted chain, capped TTL, quota, [NODE-JOB-0011](#NODE-JOB-0011)) |
| `queued` (`hold = 0`, past `lease_hold_after_start_secs` = 15 s) | `leased` (`lane_label`, `claim_block`) | lane scheduler (replaces the legacy `relay_claim`) |
| `queued`, `leased` (never published) | `cancelled` | cancel |
| `queued` (published) | `queued` + `hold = 1` | cancel ⇒ `409 TOO_LATE, published: true` |
| `queued`, `leased` | `dead` | expiry before submit, or `SEND_WINDOW_CLOSED` while the chain is not past a deadline the bytes sign ([NODE-LANE-0009](submit-lanes.md#expiry-deadline); a direct public-wraps job only with no send of it unsettled, [PWR-0014](#public-wraps-lane)); `bad payload` (a job never sent that carries no operation; every other one ends by its mark's read or `consumed`, [unreadable in flight](#unreadable-in-flight)); `attempt_count > chain.max_attempts` (default 5) ⇒ `ATTEMPTS_EXHAUSTED` ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014)); at lease `SUBJECT_DENIED`, `SPONSOR_TX_CAP` (`SPONSOR_RATE` is an accept-time `429`, never a lease-time death) |
| `queued`, `leased` | `dead` (never published) or `hold = 1` (published) | deny entry added ([NODE-OPS-0014](ops.md#NODE-OPS-0014)) |
| `leased` | `queued` | transient simulate/fee/RPC error; restart before signing; in flight on another path; outcome **not included** (precheck/CheckTx/mempool reject, `BUSY`, dropped: nothing billed); a regulated token's refusal at simulation (`Frozen`, `TokenPaused`, `NotEligible`, `FeeRecipientFrozen`, `RegistryUnavailable`, `RegistryGasStarved`; group 3s: `NotAllowed`, `Denied` of another party, a list edit lifts them), after the consumption check, `error = REGULATED_REFUSED: <named error>` (group 3s: the job's own subject off the allow list or on the deny list is refused by name, `DENIED` / `NOT_ALLOWED`, zero sends, not queued; a list edit of the router's `mtxSetAllowed` / `mtxSetDenied` above the block gas limit names `LIST_BATCH_TOO_LARGE`; BUILT, UNAUDITED): never `dead` while the payload may still land (an unfreeze, an unpause, an attestation, another relayer; BUILT, ua-mtx-merge T35, [NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009)); a wrapped hybrid's wrap-limit refusal, `error = WRAP_LIMIT_REFUSED: <named error>` (a window ends, a member is added, a redeemer is granted; BUILT, group 3l): a wrapped token's job can now wait for a window (note for operators); any contract revert of the registry's `setPaymentKemKey` or `setPaymentRequest`, under the decoded error ([NODE-LANE-0023](submit-lanes.md#payment-write-refusals)); a direct public-wraps job between its sends or while one is unsettled, `error = PUBLIC_WRAPS_PENDING: …`, no attempt counted, as no put-back is ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014); [public wraps](#public-wraps-lane)) |
| `broadcast` | `queued` once, then `reverted` | outcome **included and billed** ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014)): at most one requeue per job, only where the family doc names the parameter the retry raises (gas or CU limit to its cap: Hedera, Aptos, Solana), or under the gate's limit where an earlier transaction of the job was not seen ([submit-lanes.md](submit-lanes.md#billed-revert-retry), BUILT, UNAUDITED); otherwise, or the second time, `reverted` with the decoded reason (consumption checked first) |
| `leased` | `signed` (`outer_nonce`, `tx_hash`, signer; `attempt_count + 1` = `attempt_count+1`; `lane.journal_max` bumped) | **journal, before send** |
| `leased`, `signed`, `broadcast` | `consumed` | consumption classification ([NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009)); a job sent before whose payload cannot be read, with `unknown:` ([unreadable in flight](#unreadable-in-flight)); a pool job from `signed` / `broadcast` only at its nonce's settlement ([NODE-JOB-0030](#pool-settlement)) |
| `queued` (a pool job waiting under a `POOL_*` reason) | `consumed` | its record read at each new block, no lease, no attempt counted ([NODE-JOB-0031](#NODE-JOB-0031); SPECIFIED) |
| `signed`, `broadcast` | `broadcast`, `mined`, `reverted`, `queued` (gap-filled), `dead` | submit / follow; a pool job leaves `signed` / `broadcast` only at its nonce's settlement, by its final receipt ([NODE-JOB-0030](#pool-settlement)) |
| `mined` | `reverted` | late receipt |
| `consumed` | (late `mined`/`reverted`/`consumed` = no-op, not stored) | `LATE_NOOP` |

A sponsored job that ends `dead`, `consumed` or `cancelled` before broadcast releases its reservation and its day, hour
and payer-hour `tx_count` (buckets of `sponsor_day`/`sponsor_hour`) in the terminal transaction; after broadcast it
books its measured cost and keeps its counts ([sponsorship.md#evaluation](sponsorship.md#evaluation)).

`final` is **not** a node job state: finality is a property of the event feed. A client marks its own job final when
a final `MetaTransactionExecuted(digest)` arrives on `/v1/events` (so a job is also final when someone else executed
it — `MODE_OPEN`, payee self-relay, a mesh peer). Node `cancelled` is reported to clients that have no such state as
`dead` with `error = 'cancelled'`. Terminal rows are purged only when `updated_at < now − job_retention_secs` (30 d)
**and** `valid_until < now − 86 400`: a purged origin key can never be re-accepted because its payload is expired.
Tombstones skip the 30 d ([NODE-JOB-0011](#NODE-JOB-0011)). `plan()` never aggregates over job rows (they are purgeable):
it reads `lane.journal_max`.

## <a id="cancel"></a>13. Cancel

<a id="cancel"></a><a id="NODE-JOB-0007"></a>**NODE-JOB-0007** — **Cancel is a node CAS, by uid or by origin.**
`POST /v1/jobs/{uid}/cancel` or `POST /v1/jobs/cancel {origin}` succeeds from `queued`/`leased` only if the job was
**never published on the bus**; otherwise `409 TOO_LATE` with `state` and `published`. A published, still-queued job
is put on local hold (never leased by us) but reported `TOO_LATE` because peers may land it. Cancel by origin with no
job writes a `cancelled` tombstone (bounded, [NODE-JOB-0011](#NODE-JOB-0011)), so a late push of that key returns
`created:false, state:cancelled`. A client kills a job locally only if it never attempted the push. During a node
outage a kill waits for the node; the window is ≤ the job's `valid_until` (e.g. an auto-pay signing window of 300 s).

| Node state | Result |
|---|---|
| `queued`/`leased`, never published | `cancelled` (reported as `dead`, `error = "cancelled"`) |
| no job yet for the origin | tombstone written; a late push of that key returns `created: false, state: cancelled` |
| `queued` but published on the bus | `409 TOO_LATE {state, published: true}`; job held (never leased by us) but a peer may still land it |
| `signed` or later | `409 TOO_LATE {state}` |
| a direct public-wraps job, `queued` or `leased`, with a send row `signed` or `broadcast` ([public wraps](#public-wraps-lane)) | `409 TOO_LATE {state, published}`; the send may land (BUILT in the store) |

A pool job's cancel, a dependent group's included, is answered by [NODE-JOB-0030](#pool-answers)'s table.

A subject can always invalidate its own pending intents with `cancelMetaNonce(batch)` (EVM, direct call) — the
authoritative cancel.

<a id="NODE-JOB-0011"></a>**NODE-JOB-0011** — **Cancel-by-origin tombstones are bounded.** Body `{origin, chain_key,
valid_until}` (`valid_until` = the client job's); the chain must be granted (`403 CHAIN_NOT_GRANTED`); `valid_until ≤
now + chain.max_valid_for_secs`, or `chain.pool_max_valid_for_secs` where the namespace's token subset on that chain
holds a pool token, so a pool job's origin can be cancelled before its intake ([NODE-JOB-0030](#NODE-JOB-0030)) (`422
VALID_TOO_LONG`); `valid_until ≤ now` ⇒ `cancelled` with no row (such a key
can never pass intake step 5). A tombstone stores that `chain_key`/`valid_until`, counts toward
`namespace.max_tombstones` (default 1000, over ⇒ `429 QUOTA`) until purged, and is purged at `valid_until < now −
86 400` (no 30-day retention). Tombstone-creating cancels: 2 rps per key, burst 10. Pin: a cancel by origin of a pool
job valid for two days, delivered before the job: a tombstone, and the delayed submission `created: false, state:
cancelled`. (A row per unknown origin with a
caller-chosen TTL and no quota would be ~1.7 M durable rows/day per key.)

<a id="NODE-JOB-0017"></a>**NODE-JOB-0017** (open; default applied) — A cancel of a published job reports "already sent"
and the client keeps its request open until final or expiry. (Client handling: `cancelled` ⇒ local dead + side
effects; `TOO_LATE` ⇒ already sent; transport error ⇒ `cancel_requested`, retried first on the next sync.)

<a id="NODE-JOB-0018"></a>**NODE-JOB-0018** (open; default applied) — Defaults: `max_tombstones = 1000`, tombstone
cancels 2 rps (burst 10).

## 14. Errors and limits

<a id="errors"></a>

| HTTP | Code | When |
|---|---|---|
| 400 | `BAD_REQUEST` | malformed JSON, batch > 50, `limit`/`wait` out of range |
| 401 | `UNAUTHORIZED` | missing/unknown key, bad signature, stale timestamp, replayed nonce |
| 403 | `FORBIDDEN`, `CHAIN_NOT_GRANTED`, `CALL_NOT_ALLOWED`, `CALL_TARGET_REFUSED`, `UNSIGNED_WRITE_NOT_PAID`, `SUBJECT_DENIED` | scope, grant, [NODE-JOB-0009](#NODE-JOB-0009), [call table](#call-table), [unsigned `PqChat` writes](#pqchat-calls), denylist |
| 404 | `NOT_FOUND` | job of another namespace or unknown |
| 409 | `IDEMPOTENCY_MISMATCH` (also a different attachment while one is usable, [NODE-JOB-0035](#NODE-JOB-0035), and a pool child naming another parent, [NODE-JOB-0032](#NODE-JOB-0032)), `PREVIOUS_GENERATION_LIVE`, `SUPERSEDED` (all with `uid`), `DUPLICATE_DIGEST`, `DUPLICATE_CALL` (with `uid`), `TOO_LATE` (with `state`, `published`), `CHAIN_HALTED`, `BLOCK_NOT_CANONICAL`, `READ_SOURCE_LOST` (the pool read route, [indexer-feeds.md](indexer-feeds.md#pqz-pool-rows)) | [intake](#intake), [cancel](#cancel) |
| 410 | `CURSOR_EXPIRED` | [indexer-feeds.md#cursors](indexer-feeds.md#cursors) |
| 413 | `TOO_LARGE` | body > 1 MiB; a `POST /v1/jobs` body > 1,310,720 B ([NODE-GW-0008](gateway.md#NODE-GW-0008)), or > 3,932,160 B carrying one dependent pool group ([NODE-JOB-0032](#NODE-JOB-0032)) |
| 422 | `BAD_PAYLOAD`, `HEX_DATA_REFUSED`, `HEX_ARGS_REFUSED`, `PQZ_VERDICT_NOT_EXPECTED`, `PQZ_VERIFIER_UNREACHABLE`, `PQZ_FEE_MISMATCH` ([NODE-JOB-0022](#NODE-JOB-0022)), `PROOF_HASH_MISMATCH`, `PROOF_FIELD_MISMATCH` ([`HASH` tokens](#pqz-proof-carry)), `POOL_NOT_ADMITTED`, `POOL_FEE_BELOW_QUOTE`, `POOL_FEE_NOT_TAKEN` ([NODE-JOB-0030](#NODE-JOB-0030)), `POOL_PARENT_MISSING` ([NODE-JOB-0032](#NODE-JOB-0032)), `REQUEST_AUTH_REFUSED` (with `reason`, [NODE-JOB-0035](#NODE-JOB-0035)), `ROLLOVER_SIGNED_ONLY`, `AUDITOR_KEY_MISSING`, `TX_EXCEEDS_CHAIN_LIMIT` ([NODE-JOB-0028](#NODE-JOB-0028)), `PQZ_KEY_ROTATION_PENDING` ([NODE-JOB-0023](#NODE-JOB-0023)), `SERVICE_PULL_SHAPE`, `SERVICE_TOKEN_MISMATCH` ([NODE-JOB-0025](#NODE-JOB-0025)), `UNKNOWN_ENTRY`, `ENTRY_AMBIGUOUS`, `OP_KIND_MISMATCH`, `MANDATE_LANE`, `UNKNOWN_CHAIN`, `UNKNOWN_TOKEN`, `EXPIRED`, `VALID_TOO_LONG`, `RELAYER_NOT_OURS`, `FEATURE_UNSUPPORTED`, `UA_NOT_REGISTERED`, `BAD_SIGNATURE`, `VALUE_OUT_TOO_HIGH`, `DEPOSIT_NOT_ALLOWED` | per item; `BAD_PAYLOAD` also when a job field differs from the signed payload |
| 429 | `RATE_LIMITED`, `QUOTA`, `SPONSOR_BUDGET`, `SPONSOR_RATE`, `SPONSOR_TOO_SHORT` (all three with `policy`), `SUBJECT_THROTTLED` (with `retry_after`) | per key: POST 20 rps (burst 40), GET 10 rps, tombstone-creating cancels 2 rps (burst 10); `Retry-After` |
| 503 | `NOT_READY`, `STORE_FULL`, `NOT_OWNER` | store not open; `max_rows`; fencing lost |

`PQZ_VERDICT_MISSING` at the gateway's door A is the fill's rule refusal with no source configured, 400 as built; with a
source that gives none it is the transport refusal, 503 as built ([NODE-JOB-0022](#NODE-JOB-0022)). With no source
configured, an operation whose own `pqz_verdict` at the token's epoch has expired (or is inside the margin) is refused
400 `PQZ_VERDICT_EXPIRED` at door A (BUILT, `scaas-node/src/pqz.rs`), not `MISSING`: ask a verifier again, post again.

Terminal reasons that are not HTTP codes: job `dead` with `error = ATTEMPTS_EXHAUSTED` (`attempt_count >
chain.max_attempts`); job `queued` (never `dead` while the op may land) with `PQZ_VERDICT_REFUSED: <error>`, `PQZ_VERDICT_EXPIRED`, `PQZ_VERDICT_MISSING` (`dead` for a `~gateway` job, NODE-JOB-0022), `PQZ_FEE_MISMATCH`, `PQZ_FEE_LOG_UNREAD`, `PQZ_VERIFIER_PROBE_UNREAD`, `PQZ_KEY_ROTATED`,
`PQZ_KEY_VERSION_UNKNOWN`, the pool's waits `POOL_PARENT_PENDING`, `POOL_QUORUM_UNFIT`, `POOL_REQUEST_AUTH`, `POOL_WORK_BUDGET`, `POOL_ROOT_STALE`, `POOL_INPUT_STALE` ([NODE-JOB-0031](#NODE-JOB-0031)), `PROOF_STORE_OVER_LANE_CAP` ([NODE-JOB-0024](submit-lanes.md#NODE-JOB-0024)), `UA_KEY_NOT_CACHED`
([NODE-JOB-0029](#NODE-JOB-0029)), `UA_VERIFY_GAS` (a starved registry check, [CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065)), `FAILOVER_ANSWER: <refusal>` (the
refusal was read while a failover `rpc_urls` endpoint answered: no verdict until the first endpoint answers; the gateway and DEX
intake answer it 503, [submit-lanes.md](submit-lanes.md#rpc-failover)); a lane stopped by
`SERVICE_ENTRIES_MISMATCH` ([NODE-JOB-0025](#NODE-JOB-0025)); a tree commit's set: job `queued` with `TREE_SET_SENDING`,
`TREE_SET_WAITING` or `EXIT_WAITING`, `consumed` with `TREE_SET_COMPLETE`, `dead` with `TREE_SET_REFUSED` or
`TREE_SET_SUPERSEDED` ([the whole-set guard](#tree-set-guard)); job `dead` before sending with `UA_VERIFY_ONLY` or
`UA_WRONG_GENERATION` (a registry write sent to the wrong generation of the line, its target named), and after a part's
revert with `UA_KEY_NOT_CACHEABLE` ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065)); a pool job `dead` with `POOL_REPROVE`, `POOL_PARENT_FAILED` or `POOL_PAIR_REFUSED` ([NODE-JOB-0031](#NODE-JOB-0031), [NODE-JOB-0032](#NODE-JOB-0032)); chain `halted` with reason `PROGRAM_UPGRADEABLE` ([NODE-STO-0007](store.md#NODE-STO-0007)).

## 15. Client conformance

<a id="client-tests"></a>What a client of this API must test (the reference client's suite runs against a fake node):

- Push: the outbox marker is committed before the HTTP call; a rollback after accept ⇒ the re-push applies the returned
  snapshot; feed items for an unknown uid are adopted by origin; permanent vs transient errors;
  `IDEMPOTENCY_MISMATCH`/`PREVIOUS_GENERATION_LIVE` ⇒ `attention`, never `dead`; a prerequisite job is not pushed
  until `mined`; paused chain; no route ⇒ creating the request raises; a copied database (bound values mismatch)
  refuses.
- Sync: the ladder from `queued` to every target state; `FEED_LATE_NOOP` (`final` absorbs a late `mined`); overlap
  no-op; poison item skipped; gap halts; straddle; unregistered contract dropped and counted; `balances` at the right
  height; `store_id`/`restore_epoch` change, `head_seq < cursor`, incarnation mismatch ⇒ halt; acknowledgement
  re-pushes.
- Cancel: never pushed ⇒ local; `cancelled`; `TOO_LATE` signed and published; transport error ⇒ `cancel_requested`
  retried first. Requeue bumps `generation`.
- Server-only node-sync fields on every client record (explicit values and default-context injection, as user and as
  superuser); transitional gates; cutover preconditions incl. tokens ⊆ node and journal continuity; the database
  neutralization effect; DEX mirror seq guard; the new UNIQUE constraints exist in the database catalog (checked with
  SQL, not trusted from code).

<!-- example:odoo -->
Reference client: `dms_blockchain/tests/test_node_client.py` (fake node via `_client()`), `push_attempted` false ⇒
local cancel, `bound_*` mismatch, `default_*` context, `action_switch_to_push` preconditions, `pg_constraint` check;
nightly `scripts/e2e_odoo_node.sh` (real Odoo test DB + node + anvil).
<!-- /example -->

## <a id="legacy-pull"></a>16. Legacy pull

<a id="legacy-pull"></a><a id="NODE-JOB-0010"></a>**NODE-JOB-0010** — **Per-chain pull/push flag, then one-step removal** (the decision on "flag or hard cut").
A client chain flag `node_transport ∈ pull|push` (default `pull`) selects the path. A transitional node runs both
paths in one process (legacy pull for `pull` chains, the store for `push` chains; same lane, same nonce counter, one
`lane.journal_max`). Legacy in-flight jobs drain on the legacy path; they are never imported into the store. After the
proof criterion ([runbooks.md#cutover](runbooks.md#cutover)) one release deletes the pull adapter, its config section,
the flag and the client's service methods; the final node refuses the legacy section ("removed"). A hard cut was
rejected: the in-flight journal lives in the client, so a hard cut means importing it (a one-off path that can
double-sign) or a stop-the-world drain (≥ one `valid_until` window per chain, payers re-sign), with no rollback.

Limit of this path: `relay_poll` hands a chain's oldest jobs and clamps `limit` to 50, with no notion of kind. So while Soroban
`call` jobs are stopped the node reads 50 and skips them, and a backlog over 50 `call` jobs can hide a payment, across windows
while it lasts. [NODE-JOB-0021](#NODE-JOB-0021) is the node's own queue, which has no such limit.

Transitional (BUILT). The node pulls work from the client database over the client's JSON-RPC (`POST
/json/2/<model>/<method>`, `Authorization: Bearer <api key>`, database header), and reports outcomes back:

| Method | Caller key | In | Out / effect |
|---|---|---|---|
| `node_config` | relay worker or indexer | `evm_chain_number, relayer_address?` | chain params, finality, `indexed_block`, token `[{address, decimals}]`, `journal_max_nonce` and `inflight` (jobs `nonce_leased/signed/broadcast` of the relayer, with payload) for cold start; `sent: true` inside a row's `payload` says that a transaction of the job earlier than the row's `tx_hash` was recorded, so how that hash ends does not alone end the job ([submit-lanes.md](submit-lanes.md#settle-sent)); without it the node takes `tx_hash` as the only one; `relay_poll_sent: true` declares that its `relay_poll` rows carry `sent`, absent = they do not ([unreadable in flight](#unreadable-in-flight)) |
| `relay_poll` | relay worker | `evm_chain_number, limit` (clamped to 50) | `queued` jobs with the full meta-tx (struct + signature + token), oldest first; `sent: true` on a job a transaction was recorded for before ([unreadable in flight](#unreadable-in-flight)); absent = none recorded, from a source whose `node_config` declares `relay_poll_sent`; from any other source absent says nothing. `sent` decides the end of a refused simulation too, not of an unreadable payload alone ([submit-lanes.md](submit-lanes.md#sent-before-refused-build)) |
| `relay_claim` | relay worker | `job_ids, worker` | the ids claimed (CAS `UPDATE … WHERE chain_state='queued' RETURNING id`) |
| `relay_report` | relay worker | `job_id, chain_state, tx_hash?, outer_nonce?, error?` | transition per the client's allowed-transition table; a job put back and claimed again may report `signed` with a hash and outer nonce it reported before, an earlier transaction of it that landed ([submit-lanes.md](submit-lanes.md#settle-sent)): the source takes it as any `signed` |
| `chain_event_ingest` | indexer | `evm_chain_number, from_block, to_block, to_block_hash, events[]` | record events + apply effects + advance the cursor, **one transaction** |

Each client method checks its service group explicitly and takes no tenant id from the caller. Further legacy methods:
`relay_stats` (readiness counts), `balance_report` (drift C), and the DEX book methods `dex_markets`,
`dex_book_load`, `dex_book_commit`, `dex_sync`, `dex_cursor`, `dex_fill_ingest`. Two service keys (relay worker,
indexer) with minimal scope; the indexer key can force bookings, so it is a separate user and is rotated.
The legacy pull rules: the signed report is idempotent ([NODE-LANE-0002](submit-lanes.md#NODE-LANE-0002)); `call` jobs
are checked against the [call table](#call-table) before simulation; a job the client moved to `dead` cannot be
journaled `signed` (the client refuses the transition), which acted as a client-side veto that the node CAS
([NODE-JOB-0007](#NODE-JOB-0007)) now replaces.

<!-- example:odoo -->
**Reference ERP client (Odoo) names.** The legacy pull path and the transitional node were built against one
reference ERP client, an Odoo addon (`dms_blockchain*`; DEX in `dms_blockchain_dex`). Its names, for readers of that
code (orientation only; line numbers as of 2026-10-07):

| Concept here | Reference client name |
|---|---|
| Legacy node client module (Rust) | `external_pull.rs` (`external_pull::ExternalPull`, `external_pull::Job`; before 2026-11-18 `odoo.rs`, `odoo::Odoo`, `odoo::Job`, `odoo.rs:90-108`), config section `[external_pull]` (`[odoo]` until 2026-11-18), marked with `// legacy(…)` comments until removal |
| Per-chain flag | `blockchain.chain.node_transport ∈ pull|push`; cutover `action_switch_to_push` sets `node_transport = 'push'`, rollback `node_transport = 'pull'` |
| Chain, its key and profile, DEX cursor, readiness counts | `blockchain.chain`, `blockchain.chain.chain_key`, `blockchain.chain.chain_profile`, `blockchain.chain.dex_indexed_block`, `blockchain.chain.relay_stats(chain_key)` |
| RPC endpoints (moved to `node.toml`) | `blockchain.rpc.endpoint` |
| Job (outbox row) and its payload builder | `blockchain.relay.job`, `blockchain.relay.job._payload` / `blockchain_relay_job._payload()` (`blockchain_relay_job.py:160-187`); allowed transitions `blockchain_relay_job.py:20-26`; idempotency `UNIQUE(company_id, origin_producer, origin_key)` (`blockchain_relay_job.py:99-101`); expiry cron `_cron_expire`; finality `_mark_final`; executed `_mark_executed`; dependents `_fail_dependents` / `_fail_dependents()` (`blockchain_subject_account.py`, `blockchain_subject_account.py:180-195`); autopay `blockchain_autopay.py:101-113`; durability around `blockchain_relay_job.py:121-138`; dependency field `prerequisite_job_id` |
| Locked `call` jobs (the client half of the call table) | group `group_blockchain_operator`; ACL `1,0,0,0`; `action_requeue` guarded by `has_group('dms_blockchain.group_blockchain_operator')` and `sudo()` (`blockchain_relay_job.py:249-262`); immutable fields `_MUTABLE` on `blockchain.metatx` (`blockchain_metatx.py:10,65`) |
| Legacy RPC methods | `relay_poll`, `relay_claim`, `relay_report(signed)` = `relay_report(job, 'signed', tx_hash, n)`, `chain_event_ingest` (`blockchain_chain_event.py:20-27`, `blockchain_chain_event.py:79`) |
| Digests the client stores | `blockchain.metatx.digest_hash`, `blockchain.signed.op.digest_hash` |
| Node record, route, attention state | `blockchain.node` (writable by `base.group_system` only), `blockchain.node.route` (`UNIQUE(company_id, chain_id)`), `blockchain.node.needs_attention` / `needs_attention`, acknowledgement `action_acknowledge_store_change`, event node `event_node_id`, crons `cron_node_push` / `cron_node_sync`, "never pushed" flag `push_attempted = False` |
| Copy protection | `neutralize.sql` deletes node secrets; push/sync compare `database.uuid` and `web.base.url` with the `bound_*` values stored when the secret was set |
| Secrets and server-only fields | node secrets in `ir.config_parameter`; `SERVER_ONLY` on every node-sync field; service users from `res.users.apikeys` |
| Bus scope per company | `res.company.blockchain_bus_scope` |
| Target acceptance policy (old design, now the node's `mesh_policy`) | `blockchain.target.policy`, `blockchain.target.policy.pool_visibility` |
| Old mesh client methods (superseded) | `mesh_config`, `mesh_publish_claim`, `mesh_report` |
| Payment request, settlement, tender | `blockchain.payment.request`, `blockchain.settlement`, `blockchain.tender`, `blockchain.tender.bid` |
| DEX mirrors | `blockchain.dex.order` / `blockchain.dex.order/trade` with server-only `node_seq`; `_apply_dex_order(item)`, `_apply_dex_trade(item)` (skip when `item.seq <= node_seq`), `_upsert`, `_create_from_node`, `_dex_ingest_range`, fee booking `_book_fees` with `move_ids`, errors as `UserError` (`dex_order.py:106-141`, `dex_order.py:151-152`, `dex_trade.py:58-76`, `dex_trade.py:195-198`, `dex_trade.py:203`, `dex_trade.py:207`) |
| Relayer address per chain | `chain_relayer_address` |
| Development custody | `dms_blockchain.allow_dev_custody` (`ir.config_parameter`), `is_dev_chain = True`, `signer_ref`; Python `cryptography` / `secp256k1.py` (`secp256k1.sign`, RFC 6979) |
| Roles | compliance officer `compliance_officer`; templates with flags 5–8 |
| Client-side family libraries and vectors | `lib/eip712.py`, `lib/fam_*.py` (`lib/fam_cosmos.py`, `lib/fam_sui.py`, `lib/fam_aptos.py`, `lib/fam_ton.py`, `lib/fam_solana.py`; also cited as `fam_sui.py`, `fam_aptos.py`, `fam_ton.py`, `fam_solana.py`), `dms_blockchain/lib/addresses.py`, vectors `dms_blockchain/tests/data/mesh-envelope-v1.2.json` run by `dms_blockchain/tests/test_mesh_vectors.py`; test data under `dms_blockchain/tests/data/` |
| Idempotency scope the client sends | `scope = "<database.uuid>:<company_id>"` |
| Tender client | models `blockchain.tender` (`tender_id`, `chain_id`) and `blockchain.tender.bid` (encrypted `(price, salt)`, `SERVER_ONLY`); purchase order only from the finalized `TenderSettled`; reveal reminder at `commitDeadline` |
| Payee fee request fields | `fee_paid_by_payee`, `payee_fee_amount`, digest `paymentDigest` |
| DEX book location (old choice "Odoo hay SQLite": ERP or SQLite) | built in the ERP; target the node store; mirrors keyed by `order_hash`/`trade_ref`, market gains server-only `node_market_id` |
| Revert root cause on the client | `blockchain.transaction.revert_reason` |
| Other models | `blockchain.chain.event` (event rows), `blockchain.dex.market`, DEX order helper `dex_order.py:144-149` |
| Identity provider of the reference deployment | ABP AuthServer (`addons/bamboo_abp_auth`, role claim `role`) |
<!-- /example -->
