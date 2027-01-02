# Gateway (door A)

The gateway is the node's public intake: anyone — a wallet, the console app, a partner, an agent — may post a signed
meta-transaction, a signed family op, a UA meta-transaction or a DEX order. It is served on `[modules] gateway_bind`
(default `127.0.0.1:8547`, normally behind a reverse proxy). Status: `/v1/op`, `/v1/ua-metatx` (EVM), `/v1/metatx` (a refusal by
name since the `ua*` / `mtx*` merge), `/v1/dex/*`, and `/v1/ops` with `GET /v1/intents/{intent_id}` (plan T28) **BUILT**, the EVM
doors' durable rows ([NODE-GW-0011](#NODE-GW-0011)) and `GET /v1/gateway` ([NODE-GW-0005](#NODE-GW-0005)) too; `/v1/ua/register`, the UA record cache, CORS and the error contract on the other routes
**SPECIFIED**.

**Contents**

1. [Auth](#auth)
2. [CORS](#2-cors)
3. [Routes](#routes)
   - 3.1 [UA record cache](#31-ua-record-cache)
   - 3.2 [Chain binding](#chain-binding)
   - 3.3 [EIP-7702](#eip-7702)
4. [Intake](#4-intake)
5. [Errors](#errors)

## <a id="auth"></a>1. Auth

<a id="auth"></a><a id="NODE-GW-0002"></a>**NODE-GW-0002** — **Gateway auth is `none`, `bearer` or `hmac`** (`bearer|hmac` off loopback)
(`[modules] gateway_auth = "none" | "bearer" | "hmac"`; secret from `gateway_secret_env`, ≥ 16 bytes). `bearer`:
`Authorization: Bearer <secret>`, compared in constant time. `hmac`: `X-Scaas-Timestamp` + `X-Scaas-Signature =
hex(HMAC-SHA256(secret, ts ‖ "." ‖ nonce ‖ "." ‖ METHOD ‖ " " ‖ path?query ‖ "\n" ‖ body))`, clock skew ≤ 300 s,
`X-Scaas-Nonce` (header names are case-insensitive: `X-SCaaS-Nonce` is the same; `[A-Za-z0-9_-]{1,64}`) remembered until its own timestamp expires (ts + 300 s), so nothing replays;
method and path are in the signed string, so a signature for one route is useless on another. **`none` is refused when
the bind is not loopback** (a config error fails fast). Every decoder of untrusted input (`WireMetaTx::to_sol`, the
gateway body, job payloads, every family adapter's decoder — BCS/XDR/protobuf/BOC) has `proptest` fuzz tests
(dev-dependency): no panic, every error is an `Err`. The job API extends the `hmac` mode with per-namespace key ids
([NODE-JOB-0005](job-api.md#NODE-JOB-0005)).

<a id="NODE-GW-0008"></a>**NODE-GW-0008** — **A job submission's body cap fits the largest PQZ debit, on every chain** (BUILT, branch
`sdk-complete`; controller call, owner auto-run 2026-11-19, P-T16-8). `POST /v1/op` takes a body of at most **1,310,720 B
(1.25 MiB)**, `OP_BODY_MAX` in `gateway.rs` and the same figure in scaas-rpc's `node::OP_BODY_MAX`; one byte more is refused
unread (`413`; scaas-rpc refuses it before sending, `BodyTooLarge`). The figure: a debit's proof and ciphertexts are at most
pqz-stmt's `MAX_INPUT`, 524,288 B at every set (5 + statement + proof; PQZH's `MAX_PROOF_PQZH` 327,680 B is inside it), so
1,048,576 hex characters; with the largest single-key `auth` and `pqzAuth` (7,872 B each, 31,488 hex) and the named fields the
body stays under 1,088,000 B, and the cap leaves ≈ 20 % above that. The decode stays bounded by this length and by serde_json's
nesting limit (128) for the depth. Every other gateway route keeps 64 KiB; the HMAC check reads each route's body up to its own cap.
Tests: `scaas-node` `op_body_cap_is_the_job_submission_cap`, `hmac_reads_each_route_up_to_its_cap`; scaas-rpc
`each_route_refuses_a_body_above_its_cap_unsent`. Before it, a PQZ debit was self-relay only, a breach of "every state-changing
`mtx*` is relayable".

Limits: body 64 KiB (a job submission's per [NODE-GW-0008](#NODE-GW-0008); `POST /v1/ua/register` 160 KiB: a PQZL holder registration with its proof and KEM key is ≈ 51–67 KB binary (largest: a PQ `msig` at `n2816-kmax65536`, 66.8 KB), ≈ 103–134 KB as hex, and PQZH proofs of ≈ 187 KB register directly, not through the gateway); a global concurrency limit (`tower`
`ConcurrencyLimitLayer`, default 32) because every request costs a simulation; a per-IP rate limit at the reverse
proxy in front of an open gateway ([runbooks.md#production-gates](runbooks.md#production-gates)).

## 2. CORS

<a id="cors"></a><a id="NODE-GW-0004"></a>**NODE-GW-0004** — **Gateway CORS only with gateway auth `none`.**
`[modules] gateway_cors_origins`: exact list, no `*`, no reflection, methods `GET, POST`, header `Content-Type`, no
credentials, `max_age = 600`. `Config::validate` refuses a non-empty `gateway_cors_origins` when the gateway auth is
`bearer` or `hmac`: the CORS profile allows only `Content-Type`, so a preflight would refuse `Authorization` and
`X-Scaas-*` anyway. Browser apps use an unauthenticated gateway behind a host proxy
([CLI-APP-0003](../clients/app.md#CLI-APP-0003)).

## <a id="routes"></a>3. Routes

<a id="routes"></a><a id="NODE-GW-0005"></a>**NODE-GW-0005** — **The gateway announces what it serves, allows exact-origin
CORS and answers with one error contract.** `GET /v1/gateway` lists the served chains, tokens (per pool token, the fee-0 pool entries it takes, NODE-GW-0003), fee recipient, DEX
address, relayer and order policy; without it a client cannot sign a bound DEX order, show the fee recipient, or reach
the gateway cross-origin. Every gateway route keeps the auth mode, the 64 KiB cap, `gateway_cors_origins` (auth `none`
only) and the error contract ([errors](#errors)).

`GET /v1/gateway` (gateway listener, gateway auth applies):

```json
{"api": 1, "chains": [
  {"chain": 100, "chain_key": "evm:100", "chain_uid": "0x…", "family": "evm", "routes": ["op", "ua-metatx", "dex"],
   "tokens": ["0x…"], "fee_recipient": "0x…", "breaker_open": false,
   "dex": {"address": "0x…", "relayer": "0x…", "markets": [{"id": 1, "min_base_amount": "1000", "maker_fee_ppm": 1000, "taker_fee_ppm": 2000}],
           "max_open_per_maker": 50, "min_ttl_secs": 5, "max_ttl_secs": 2592000}},
  {"chain_key": "soroban:testnet", "chain_uid": "0x…", "family": "soroban", "routes": ["ops"],
   "tokens": ["C…"], "breaker_open": false, "max_valid_for_secs": 3600}]}
```

Status: **BUILT**, UNAUDITED, except what is marked SPECIFIED. Shape: `{"api": 1, "chains": [{chain?, chain_key, chain_uid, family, routes,
tokens, fee_recipient?, breaker_open, max_valid_for_secs?, dex?: {address, relayer, markets: [{id, min_base_amount, maker_fee_ppm, taker_fee_ppm}],
max_open_per_maker, min_ttl_secs, max_ttl_secs}}]}`, the chains in the order of their keys. The answer holds what this node does now; a field
whose value is not enforced, or whose feature is not built, is left out.

- **`chain_uid`** is always there, and it is the word the node derived itself ([NET-ALL-0022](../networks/README.md#NET-ALL-0022)),
  configured or not: on an EVM chain from its RPC's block 0 and chain id, on Soroban from the network id once the `getNetwork` of any of
  its endpoints named the configured passphrase (an endpoint of another network never counts). One exception: for an RPC that serves no
  block 0 and matched its configured checkpoint, nothing is derived and the word is the configured one. **A chain whose identity was not
  read in this process, or is not the configured one, is not announced** ([chain binding](#chain-binding)); once read it stays announced
  while its RPC is down. The route waits at most 3 s for an identity not read yet, and for nothing else: what a venue announces is read
  without its book. A client compares it with its own pinned profile, never with this answer alone
  ([CLI-SGN-0033](../clients/signers-clientkeys.md#CLI-SGN-0033), [CLI-SGN-0035](../clients/signers-clientkeys.md#CLI-SGN-0035)).
- **`chain`** is the number of the `/v1/op` body, EVM chains only. Hedera (chain ids 295–298, [hedera.md](../networks/hedera.md)) has no gateway route and is
  not announced (SPECIFIED).
- **`routes`**: `op` and `ua-metatx` on an EVM chain, `dex` beside them where the node runs a venue, `ops` on a family chain. A family whose ops
  `/v1/ops` refuses (`FAMILY_NOT_SUPPORTED`: every one but Soroban today) is not announced. `/v1/metatx` only refuses, and is never
  listed; `ua-register` is listed once it is built (SPECIFIED).
- **`tokens`**: the registered tokens; none while the chain is paused. **`fee_recipient`**: left out when none is configured; an unbound
  fee then goes to the lane that submits. **`max_valid_for_secs`**: only `/v1/ops` refuses a longer validity, so only a family chain has
  it. **`breaker_open`**: new work on `op`, `ua-metatx` and `ops` and a new order on
  `POST /v1/dex/orders` are answered 503; DEX cancels and reads are not ([intake](dex-venue.md#intake)).
- **`dex.markets`**: the smallest base amount of a fill, and the two rates an order's signed `fee` must reach for the role it plays
  (`FEE_TOO_LOW`, [dex-venue.md](dex-venue.md)), in millionths.
  The first design's `relayer_fee_policy` (`modes`, `max_ppm`) is not announced: the relayer is paid its share of the signed DEX fee
  ([dex-venue.md#trade-orders](dex-venue.md#trade-orders)).
- **`dex.relayer`** is the address an order binds ([dex-venue.md](dex-venue.md#NODE-DEX-0018)), the chain's single lane there. Nothing else of a
  lane, and no endpoint, key or path, is in the answer.
- SPECIFIED: `pool_tokens` ([below](#NODE-GW-0003)), left out while this door takes no pool entry; `dex.addresses` in the place of `dex.address`,
  the chain profile's DEX list ([NET-ALL-0024](../networks/README.md#NET-ALL-0024)) with the venue's own DEX first.

Tests: `the_gateway_announces_what_it_serves` (the whole answer, held to a sample that the SDK's own gateway check reads in
`the_nodes_own_announce_passes_the_gateway_check`), `an_unbound_chain_is_not_announced`, `a_family_chain_is_announced_by_its_door`,
`a_venue_is_announced`, `the_announce_keeps_the_gateways_auth`, `soroban_ops_chain_uid_is_the_checked_networks_word`.

Unlike the job API, gateway doors **simulate before INSERT**. An accepted item is a `~gateway` job (origin key = node
digest = `intent_id`, [NODE-JOB-0002](job-api.md#NODE-JOB-0002); intake steps 3, 6 and 7a–7c and the in-transaction
authority re-check of [job-api.md#intake](job-api.md#intake) apply) answered `202 {"status": "queued", "intent_id"}`.
A duplicate returns `200` with the stored state (idempotent). ([NODE-GW-0011](#NODE-GW-0011) states what is stored, when, and what the EVM routes answer.) (SPECIFIED, plan SH-8.) For an entry whose highest-generation row is `dead`, the post is a first post and, passed,
is inserted at the next origin generation when [NODE-JOB-0022](job-api.md#NODE-JOB-0022) says so for its kind (the one
rule of that moment);
`GET /v1/intents/{intent_id}`
answers the highest generation's row.

| Route | Body / answer | Accept checks, in order |
|---|---|---|
| `GET /v1/gateway` | above | — |
| `POST /v1/op {chain, op}` (EVM, typed-signing N1; the merged entries ua-mtx-merge T15) | `202 {"status":"queued"}` with `intent_id` (NODE-GW-0011, BUILT) | `op` = one `mtx*` [named entry](job-api.md#named-entries) on a **registered token**, or one of the six `PqChat` topic records on a class-3 instance ([NODE-GW-0009](#NODE-GW-0009)), or on a pool token one pool entry of NODE-GW-0003's list (unsigned, or a Zether signed entry) or one dependent group of them ([NODE-GW-0003](#NODE-GW-0003), SPECIFIED): the merged entries with `auth` a `UASig` ([CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030)) and the address ones left (the wraps, `signature` 65–2048 bytes by `sig_bytes`); `token not served` otherwise, zero simulations: the factory, the registry, a DEX, a wallet, a relay fee and a router op are jobs of a namespace with the grant, never door A; parse; expiry (`expired`); the guard with its signature pre-check (none for a Zether signed pool entry, left to the token and the intake simulation, controller call 69), a derived `from` or `to` needing the token's UA ledger (`FEATURE_UNSUPPORTED` at `registry() == 0`); the simulation; the typed digest as the in-flight key, computed locally. Test: `op_door_takes_a_merged_entry_with_uasig` |
| `POST /v1/metatx {chain, token, contract?, …}` (an address `MetaTransfer`) | `400` | no token and no mandate wallet has that entry since the merge ([CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030)): a served token or `contract = wallet` ⇒ `OP_KIND_MISMATCH` by name, pointing at `/v1/ua-metatx` and `/v1/op`; any other token ⇒ `token not served`; the rest of the body is never read. Tests: `metatx_door_refuses_a_token_by_name`, `metatx_door_refuses_a_mandate_wallet_by_name` |
| `POST /v1/ops {chain, op}` | `op` = the job API `signed_op` payload; `202 {"status": "queued", "intent_id": "<digest hex>"}` | below |
| `POST /v1/ua-metatx {chain, token, contract?, struct?, m: WireUAMetaTransfer, auth}` (BUILT, ua-mtx-merge T15) | `202 {"status":"queued"}` with `intent_id` (NODE-GW-0011, BUILT) | the job API's `ua_metatx` struct job with the same checks: token served; `m` a `UAMetaTransfer` on ids and `auth` its `UASig`, relayed as `mtxExecuteTransfer` (any `entryRef`, no `PayMeta`: a pay with its metadata is the entry `mtxPay` on `/v1/op`); `struct = call` and a `data` field refused `HEX_DATA_REFUSED`; normalization ([NODE-LANE-0010](submit-lanes.md#NODE-LANE-0010)); expiry; the guard: a derived `from` or `to` needs `registry() ≠ 0` (`FEATURE_UNSUPPORTED`), an all-native transfer runs at `registry() == 0`; the simulation; the typed digest, computed locally. Tests: `ua_metatx_door_runs_an_eoa_at_registry_zero`, `ua_metatx_door_refuses_a_derived_side_at_registry_zero_by_name`. SPECIFIED: the registry-record read of a derived `from` (`from >> 160 ≠ 0`; [UA record cache](#ua-cache), `UA_NOT_REGISTERED`) and the local verify of cheap kinds ([NODE-GSP-0015](gossip.md#NODE-GSP-0015)) |
| `POST /v1/ua/register {chain, entry, …args}` (the [CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036) arguments as named fields, the shape of clientkeys `registrationArgs`: `{chain, entry, kind?, keyData? \| structure? \| key?, attrs: {pqzKey?: 0x…, pqzPopHash?: 0x…, kem?: {scheme: n, mlkemEk: 0x…, x25519: 0x…}, kemPkHash?: 0x…, paymentKems: [{family: n, version: "n", kem: {scheme, mlkemEk, x25519}, sig: {keyData, signature, members}}]}, pop, pqzPop?: 0x…}`; the PQZ and KEM attributes only for a PQ holder, [CTR-UA-0016](../contracts/accounts.md#CTR-UA-0016), [CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032); `paymentKems` (owner 2026-12-02; required, `[]` for none) with the bounds and checks of the job's field, stated once in [job-api.md](job-api.md#named-entries): at most 256 entries, each bounded as `setPaymentKemKey`'s arguments, everything else the registry's check (ZAP-0054 of the Zether anonymity design); `pqzPop` may be omitted and given later by a `storePqzPop` call job) | `call` job to `chain.ua_registry` ([NODE-GW-0003](#NODE-GW-0003)) with the entry's selector; a PQ registration whose full-call estimate exceeds min(block gas limit, relayer cap) is relayed split: `register` without the proof, then `storePqzPop`; with payment KEM entries, `register` without them, then one `setPaymentKemKey` per entry (SPECIFIED) | id recomputed, `>> 160 ≠ 0`; not registered (`UA_ALREADY_REGISTERED`, `UA_KEY_IN_USE`); the node recomputes `h = keccak256(GROUP(pqz-mlwe) ‖ pqzKey)` and the KEM record hash and verifies the PoP of cheap kinds over the portable `registrationDigest` ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007): no `chain_uid` in it); it never verifies `R_REG` locally (simulation does); body limit 160 KiB; per-chain registration quota |
| `GET /v1/intents/{intent_id}` (BUILT for `/v1/ops` rows, plan T28, and for EVM door rows, NODE-GW-0011; `consumed_kind` SPECIFIED; a pool row's `reason` SPECIFIED, [below](#pool-door-status)) | the `~gateway` job: `{"intent_id", "state", "consumed_kind"?, "tx_hash"?, "updated_at"}`, a pool row with `"reason"?` beside them | **only for gateway-origin rows**: rows from peers or from the job API (incl. private-chain intents) answer 404, the same as unknown or expired ids |
| `POST /v1/dex/orders`, `…/cancel`, `…/cancel-all`; `GET /v1/dex/{markets,depth,trades,ticker,orders}` (`GET /v1/dex/orders?maker=`), `GET /v1/dex/exchanges/{ref}` (SPECIFIED) | [dex-venue.md#routes](dex-venue.md#routes) | managed markets add `NOT_ELIGIBLE {reason}`, `UNBOUND_FORBIDDEN`, `FEE_FORBIDDEN`, `PAUSED`, `ATTESTATION_SHORTER`; mesh `route_order` ⇒ `MANAGED_LOCAL` ([dex-venue.md#managed-markets](dex-venue.md#managed-markets)) |
| `GET /v1/dex/depth?scope=network`, `GET /v1/dex/homes` | network depth and DEX homes ([dex-venue.md#gossip](dex-venue.md#gossip)) | — |
| `GET /v1/auditors/{chain_key}/{token}/listed`, `…/groups/{group}/members`, `…/entries/{auditor_ua}` (SPECIFIED) | a token's listed auditors, a group's members, an auditor's entries, from the auditor index, with the blocks covered | [NODE-IDX-0010](indexer-feeds.md#NODE-IDX-0010) |

`POST /v1/ops` (the non-EVM families; BUILT, plan T28: `scaas-node/src/gateway.rs` `post_ops`, the lanes' queue
`external_pull::OwnQueue`; tests `ops_accept_checks_in_order_each_by_its_code`, `a_client_digest_other_than_the_nodes_is_bad_payload`,
`the_build_refusal_is_named_and_a_transport_failure_is_503`, `ton_is_refused_by_name`, `ops_body_cap_and_depth`,
`the_own_queue_hands_out_claims_and_moves_gateway_rows`, `a_gateway_job_runs_on_the_lane_through_the_store`; UNAUDITED):

```json
{"chain": "sui:testnet",
 "op": {"family": "sui", "contract": "<account id | token | registry, family canonical>",
        "from": "<subject, family canonical>", "op_kind": "pay",
        "payload": "0x<MetaOp bytes / BOC, as the family encoder builds>",
        "signature": "<packSignature().signature>", "public_key": "<packSignature().publicKey | null>",
        "auth_kind": "seed | wallet | passkey", "digest": "0x… (optional; must equal the node's)",
        "valid_until": 1790000300, "extra": {"coin_type": "0x2::sui::SUI"}}}
```

`op` is exactly the `signed_op` payload of a job and what every adapter's `build` consumes; `op.family` must be the
chain's. Accept checks, in order:

```mermaid
flowchart TD
    A["POST /v1/ops"] --> C1{"1 chain served?"}
    C1 -->|no| E1["UNKNOWN_CHAIN"]
    C1 -->|yes| C2{"2 family = chain family?"}
    C2 -->|no| E2["BAD_PAYLOAD"]
    C2 -->|yes| C3{"3 payload decodes, digest matches?"}
    C3 -->|no| E2
    C3 -->|yes| C4{"4 token or asset registered?"}
    C4 -->|no| E4["TOKEN_NOT_SERVED"]
    C4 -->|yes| C5{"5 now < valid_until within max?"}
    C5 -->|no| E5["EXPIRED"]
    C5 -->|yes| C6{"6 family signature verify"}
    C6 -->|bad| E6["BAD_SIGNATURE"]
    C6 -->|ok or no verifier| C7{"7 bound relayer is a lane?"}
    C7 -->|no| E7["RELAYER_NOT_OURS"]
    C7 -->|yes| C8{"8 simulation passes?"}
    C8 -->|revert| E8["SIMULATION_REVERT"]
    C8 -->|yes| C9["9 INSERT signed_op job in ~gateway"]
    C9 --> OK["202 queued, intent_id"]
```

In words:

1. `chain` is served (`UNKNOWN_CHAIN`).
2. `family` equals the chain's family (`BAD_PAYLOAD`).
3. The payload decodes; the node computes the digest from the named fields; a family whose node computes none is refused by
   name (`FAMILY_NOT_SUPPORTED`); a client digest that differs fails (`BAD_PAYLOAD`).
4. The token or asset is registered (`TOKEN_NOT_SERVED`).
5. `now < valid_until ≤ now + max_valid_for_secs` (`EXPIRED`).
6. The family signature verify, where the node has one (`BAD_SIGNATURE`). A verifier that returns `None` (the key is
   not the payer's) goes on to simulation, which arbitrates ([NET-ALL-0014](../networks/README.md#NET-ALL-0014)).
7. A bound relayer must be a lane of the chain (`RELAYER_NOT_OURS`).
8. Simulation (`SIMULATION_REVERT`).
9. INSERT a `signed_op` job in `~gateway`, origin key = digest (G2 durable).

`BAD_PAYLOAD` is `400` at steps 2 and 3 (`payload_refused`) and `422` at steps 6 to 8 (a build refusal that keeps its code).

Soroban: accepted with its named `payload` ([job-api.md](job-api.md#soroban-signed-op)), never published on the mesh ([NODE-MESH-0007](mesh.md#NODE-MESH-0007)). GRAM: `attach_nanoton` is the
node's. Limits: 64 KiB body (a body nested past serde_json's depth limit is refused at parse), the per-chain breaker
(`BREAKER_OPEN`) and the gateway concurrency limit. Errors follow [NODE-GW-0006](#NODE-GW-0006) (`{error, code, detail}`).

As built (plan T28): the chain is the family's chain key (`sui:testnet`); Hedera is not served here (its EVM side is
`/v1/op`'s). **GRAM is refused by name**, `FAMILY_NOT_SUPPORTED`, before any other check, until its node computes the op's digest
([NET-TON-0014](../networks/ton.md#NET-TON-0014); the value its lane sends is metered now, [NODE-LANE-0013](submit-lanes.md#NODE-LANE-0013)). Step 3's digest is the family adapter's
`ChainAdapter::ops_digest`, never the client's `op.digest`: Soroban rebuilds the bytes its subject signed (`sha256` of the
main entry's `HashIdPreimage::SorobanAuthorization` on the chain's network id) and that digest is the intent id, the origin
key, the G2 key and the duplicate check's; the client's `op.digest` is compared with it and not stored. Every other family is
refused by name, `FAMILY_NOT_SUPPORTED`, until its node computes the digest (its T41 slice, after the freeze; owner
2026-11-22): the trait's default refuses, so no adapter inherits a client digest (the defect fixed 2026-11-22: the default
took the client's field, so step 3's comparison could not fail and the intent was client-chosen). Step 4 reads the chain's registered tokens
in the family's canonical form (refreshed every 30 s; none while the chain is paused). Steps 6–8 are the lane's own build on
lane 0 (build and simulation, as the lane runs it again at lease): a refusal starting `BAD_SIGNATURE`, `RELAYER_NOT_OURS`,
`TOKEN_NOT_SERVED`, `VALUE_OUT_TOO_HIGH` or `BAD_PAYLOAD` (a JSON copy that differs from the signed field, [NODE-LANE-0016](submit-lanes.md#NODE-LANE-0016)) keeps that code, any other is `SIMULATION_REVERT` (422), an RPC failure `RPC_UNAVAILABLE` (503). Step
9 inserts the `signed_op` row in `~gateway` (origin `gateway/gateway/<digest>`, `bus_scope = restricted`); a second
submission of the same op answers `200` with the stored state. (SPECIFIED, plan SH-8.) For a proof-carrying PQZ entry whose highest-generation row is `dead`, the
post is a first post and, passed, is inserted at the next origin generation ([NODE-JOB-0022](job-api.md#NODE-JOB-0022));
`GET /v1/intents/{intent_id}`
answers the highest generation's row. The family's lanes take these rows through the same calls as
the pull path (poll, claim = the store's `queued → leased` CAS by the lane's label, report = the store's transition, restart
recovery from the lane's live rows); on the lane a row's job id is `-uid`. The EVM doors (`/v1/op`, `/v1/ua-metatx`) write the
same rows ([NODE-GW-0011](#NODE-GW-0011)).

<a id="evm-door"></a><a id="NODE-GW-0011"></a>**NODE-GW-0011** — **The EVM doors are durable: an accepted item is a `~gateway`
job row, committed before its answer.** Status: **BUILT** on branch `node-evm-door`, UNAUDITED (`gateway::tests::evm_door_*`,
the door's tests in `submit::tests`), but for NODE-JOB-0022's later generations (plan SH-8, SPECIFIED). `POST /v1/op` and `POST /v1/ua-metatx` become what
`POST /v1/ops` is since plan T28: the same store calls, the same queue calls on the lane, the same status route. There is no
second mechanism, and the in-memory queue leaves the build.

- **What is stored.** An item that passed its route's accept checks (the route's row in the table above, unchanged, in that
  order, the simulation last) is one `job` row in `~gateway`: the row the job API holds for the same payload. `kind` and
  `payload` are the route's job form: for `/v1/op` the request's `op` under the kind its entry has in the
  [named entries](job-api.md#named-entries), for `/v1/ua-metatx` the `ua_metatx` struct job of the request's fields; `digest`
  is the node's typed digest (NULL for a `call`); `valid_until` is the deadline of the route's job form: the envelope's
  signed `validUntil`, and for a `PqChat` topic record, which carries no deadline of its own, the job's `validUntil`
  ([NODE-GW-0009](#NODE-GW-0009));
  `lane_hint` names the lane of a bound relayer ([NODE-JOB-0008](job-api.md#NODE-JOB-0008)); the other columns are written as
  `/v1/ops` writes them (`bus_scope = restricted`). Nothing the door computed is stored beside the payload: no calldata, no
  simulation result, no verdict it fetched. The lane builds the work from the row by the path that builds a pulled job and
  runs the guard and the simulation again at lease ([NODE-LANE-0023](submit-lanes.md#NODE-LANE-0023)). An item bound to a
  relayer is simulated at intake from the lane its `lane_hint` names, the only sender the contract accepts for it.
  **A relayer that is no lane of the node** (plan SH-1; accepted 2026-12-26, controller call; owner: no). An item
  bound to a relayer (`MODE_RESTRICT_RELAYER`, relayer not 0) that is none of the node's lanes on the chain is refused
  `400 RELAYER_NOT_OURS` ([NODE-JOB-0008](job-api.md#NODE-JOB-0008)), after the guard and before the simulation: no
  lane of this node can land it, so nothing is simulated and nothing stored. Relayer 0 is open: such an item is never
  refused by this name, whatever its mode, and has no `lane_hint`. When the node's lane list for the chain is empty
  or holds an entry that is no address, a bound item is refused `503 LANES_UNKNOWN`: the list says nothing about the
  relayer, and the client may post again. An open item is taken as before. *Test, with the door:* a bound item is
  simulated from its hinted lane; bound to an address that is no lane it is `RELAYER_NOT_OURS` with no simulation;
  relayer 0, restricted or not, is taken; with the list empty, and with one entry that is no address, a bound item is
  `LANES_UNKNOWN` and an open one is still taken.
  **Accepted cost:** for an `OFFCHAIN` PQZ debit posted without its own verdict the verifier checks the proof twice, once
  for the door's simulation and once at lease; a stored verdict would be a second authority that runs out in the store,
  and the door's limits bound the extra requests.
- **The store's schema.** The store holds these rows only from schema version 5: the built `job.kind` check admits
  `metatx`, `call`, `signed_op` and `tombstone`, and the doors' main kind is `ua_metatx`. One migration brings `job.kind`
  and the digest check to what [store.md](store.md#door-store) states; it is the pool round's store migration (plan
  SH-2), built before the door. No door row takes another kind in the place of its own: the queue stays one, and a row
  reads the same at this door and at the job API.
- **The key.** The origin is `gateway/gateway/<intent_id>`, generation 0 unless [NODE-JOB-0022](job-api.md#NODE-JOB-0022)
  says otherwise for the row's kind. `intent_id` is the lowercase hex of the node's typed digest, computed locally from the
  named fields; no client value is ever the key. A door item whose row has no node digest takes another node-computed value:
  a `PqChat` topic record ([NODE-GW-0009](#NODE-GW-0009)) its call key, `keccak256("scaas.node.call" ‖ target ‖ calldata)`
  of the call the node builds, the key the lane's in-flight set already holds for a call (the store keeps it as the origin
  key only; the door needs no `call_hash` column); a
  pool entry the id of its design's rule (written with the pool intake, [NODE-GW-0003](#NODE-GW-0003)).
- **When.** The row is committed before the answer: `202 {"status": "queued", "intent_id"}` leaves only after the insert
  transaction committed. A store that does not commit answers `503 SUBMIT_BUSY` and nothing is queued, in the store or in
  memory. The door hands no work to a lane; a lane finds the row in the store.
- **Deduplication.** As soon as the id is computed, before the guard's chain reads and the simulation, the door looks the
  origin key up: a stored row is answered `200 {"status": "<the row's state>", "intent_id"}`, a terminal state included, with
  nothing inserted, nothing simulated and the stored payload neither compared nor replaced (the exceptions are NODE-JOB-0022's
  `dead` rows). The insert transaction decides again, so two posts racing leave one row and one `202`, the other answered
  `200`, also when their bytes differ (one digest signed twice: a PQ signature is not unique): the store's answer for a
  different payload under one key is this door's `200` with the stored row's state, never a `400`. One live job per digest
  and chain ([NODE-GEN-0004](README.md#NODE-GEN-0004)) holds beyond the door: among store rows of every namespace by
  `job_live_digest` (an insert that meets it is answered `200` with `"queued"`, nothing inserted, as `/v1/ops` does; the status route
  answers `404` for that id while the live row is another namespace's, since the door shows no row of another origin, and
  the wallet reads the result on chain), and
  against a pulled job, which has no store row while the legacy pull path lasts, by the chain's in-flight set at lease: of a
  door row and a pulled job with one digest or one call key, the second to be leased is not sent while the first is in
  flight: a door row held back this way is skipped before the claim, so it stays `queued` with no write, no attempt and
  its place kept, and the lane reads past it ([the lease](#door-lease)).
- **The bound of the queue.** The `~gateway` namespace's `max_live_jobs` ([store.md](store.md#schema); default 10,000), read
  in the insert transaction and **counted per chain**: a chain holds at most that many live `~gateway` rows, of this door
  and of `/v1/ops` together; at the cap the answer is `429 QUOTA` and nothing is inserted. One chain's backlog never
  refuses another chain's items. The whole store's live `~gateway` rows are bounded by that cap times the number of
  chains the node is configured for, a number the operator computes from `node.toml` and the namespace's row (three
  chains at the default: 30,000). The built `/v1/ops` door changes with this: its cap was the namespace's over all
  chains and becomes the chain's (test: a family chain at its cap answers `429 QUOTA` while another chain's `/v1/ops`
  post is taken). The channel's `503 submit busy` and
  `submit stopped` go with the channel. In front of the insert nothing changes: the body caps, the concurrency limit, the
  breaker, [NODE-GW-0001](#NODE-GW-0001)'s rules, and a chain that is not `active` takes no item
  ([NODE-STO-0002](store.md#NODE-STO-0002)). Behind it the lane's `max_inflight`
  ([NODE-LANE-0024](submit-lanes.md#NODE-LANE-0024)) is unchanged.
- <a id="door-lease"></a>**The lease.** Which rows a lane is offered, in which order, and who ends a row that is never
  leased; the properties hold for every lane that takes `~gateway` rows, the family lanes' too:
  - *Offered.* The queue call gives a lane only rows it may send: `queued`, not held, `valid_until` not passed,
    `lane_hint` empty or the lane's own label. The filter is in the store's query, before the window's limit: a row
    hinted to another lane, or to a lane whose breaker is open, never takes a place in this lane's window. A row the
    lane skips because its digest or call key is in the chain's in-flight set takes no place either: the lane reads
    on past it, at most as many rows further as the set holds entries (bounded by the lanes' `max_inflight`,
    [NODE-LANE-0024](submit-lanes.md#NODE-LANE-0024)). Only a digest that enters the set between the read and the
    claim costs a lease and a put-back.
  - *Order.* By the time the row last entered `queued` (its insert, or its last put-back), oldest first, then by `uid`.
    A row put back goes behind every row that entered `queued` before the put-back: a row that entered at time *t* is
    offered before any row put back after *t*. Rows that wait under a named refusal therefore take turns with the rest
    and cannot hold the window; a write that is no entry into `queued` does not move a row's place. **Accepted cost:**
    a new row is offered after every row that entered `queued` before it, waiting ones included, so it waits one
    round more for each window of them.
  - *At lease*, in this order: the consumption read ([NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009): a spent nonce is
    `consumed`; a read that failed puts the row back, no verdict; a contract that gives no reading of the mark ends
    the row at once, `consumed` with `unknown:`), the deadline, the guard, the simulation. A refusal by the guard or
    the configuration ends the row by [the same read](submit-lanes.md#own-refusal).
  - *A row never leased still ends.* Each round a lane takes the chain's `queued` `~gateway` rows whose `valid_until`
    passed and that it may lease (not held, the hint empty or its own label), oldest first, and ends each **through
    a lease**, after the consumption read, taken at the latest block
    ([NODE-LANE-0009](submit-lanes.md#expiry-deadline), one rule for every row): spent, `queued → leased → consumed`;
    not spent, `queued → leased → dead`, "expired before submit" when that block is past the deadline the row's
    bytes sign ([unspent there, they cannot land](submit-lanes.md#expiry-read)), else `SEND_WINDOW_CLOSED` with the
    signed deadline named, or that the bytes sign none. No row waits for a deadline or for a block past it.
    Unreadable, no write, and the row is [held](submit-lanes.md#expiry-hold) under `EXPIRY_UNREAD` with the time of
    its next check, which the step and the lease skip it until. The store has no step from
    `queued` to `consumed` for these rows and gets none: the transitions the clients share
    ([job-api.md](job-api.md#states)) stay as they are, and the `queued → leased` compare-and-set makes two lanes
    end one row once. The step sends nothing, so it runs whatever the lane's breaker and its room in flight, apart
    from the poll. A round makes at most one window of consumption reads and goes on where the round before
    stopped, so rows that stay unreadable do not hold the step: of *k* expired rows each is read within
    ⌈*k* / window⌉ rounds. Two rows end with no read: one that carries no operation at all is `dead` "bad payload",
    and one with no mark by design (a registry write, a cancel) is `dead` on the block alone, by the same two
    reasons. One whose payload this build does not decode, and one of many orders, has no reading:
    [`consumed` with `unknown:`](submit-lanes.md#own-refusal). **The first two are for a row never sent**, one with no attempt counted
    ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014)). A row
    put back after a send is leased first, asked for by its transactions and ended as a claimed job
    ([the gate](submit-lanes.md#settle-sent), [the runner's rule](submit-lanes.md#sent-before-refused-build)):
    with no record to read it is `consumed` with `unknown:`, never `dead` on the block alone, and with a payload
    that cannot be read it is `consumed` with `unknown:` whatever else is journaled
    ([job-api.md](job-api.md#unreadable-in-flight)). BUILT on branch `node-sui-epoch`, UNAUDITED;
    test `adapter::tests::an_expired_own_row_that_was_sent_is_not_dead_without_a_record`. A row hinted
    to a lane the node
    does not run waits for that lane, since only it may lease the row. No other row stays live past its deadline for
    want of a lease, so expired rows do not fill the cap.
  - *Waiting is not an attempt.* A row put back with zero sends is not counted against the attempt cap
    ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014)): it waits until its deadline or a spent nonce.
- **The journal.** The EVM lane takes door rows by the store's `queued → leased` step under its lane label and reports by the
  store's transitions. `leased → signed`, with the lane, the outer nonce and the transaction hash, commits before
  `eth_sendRawTransaction` ([NODE-GEN-0002](README.md#NODE-GEN-0002), [the journal](submit-lanes.md#journal)). **Every
  hash at the row's outer nonce is kept:** the first, each replacement and the gap-filler are rows of `pool_nonce_tx`
  ([NODE-STO-0011](store.md#NODE-STO-0011): kind `operation` or `gap_filler`, the table's columns and rules as stated
  there), each committed before that hash is sent, the first in the `leased → signed` transaction, and kept until a
  receipt at that nonce. `job.tx_hash` holds the latest hash only and is what the status route shows. The table keeps
  its name; it holds the hashes of every journaled EVM door row, a pool job's or not. No row, no send.
- <a id="door-in-flight"></a>**In flight.** A `signed` or `broadcast` row has a transaction of this node that may
  land. It leaves that state for `queued` only once its outer nonce is taken, by a receipt at it (or by the unknown
  transaction of the last case below), whatever is decided for the nonce meanwhile. A passed deadline, or a replacement that the guard or the fill refuses, gives the nonce to the gap-filler
  ([NODE-LANE-0004](submit-lanes.md#NODE-LANE-0004)): its `gap_filler` row is that decision, the reason is written to
  the job row with it, only gap-fillers are sent at the nonce from then on, a restart included, and the row stays
  `broadcast` beside them. The receipt of one of the row's own transactions, the first or any replacement, settles
  it: `mined`; reverted, the consumption read, then `consumed`, `reverted`, or `queued` where the lane's rules name
  that revert as one that may lift. **Only the gap-filler's receipt puts a row that did not land back in `queued`**,
  under the stored reason, its deadline passed or not; there it is leased again or ended by
  [the lease](#door-lease)'s rules, after the consumption read. A subject nonce read as spent while the row is in
  flight is `consumed` at once: that is final whichever transaction lands. A lane nonce found used with no receipt
  of a kept hash (the lane's key signed outside this node) is read in this order at one node: the nonce, then every
  kept hash's receipt again; still none, a row with a consumption read is `consumed` when spent and returns to `queued`
  when not, and a row with none is `consumed` with kind `unknown` and the hashes sent, since nothing tells whether one
  of them landed. No row is dropped unreported.
  So a `queued` row never has a transaction of this node that can still land.
- **A restart.** Every accepted item is in the store, so a restart loses none. A `queued` row is leased again at its lane's first
  round (a door row has no cancel to wait for; `lease_hold_after_start_secs` is the job API's). A `leased` row has no journal entry, so nothing was sent for it: it returns to `queued`. A
  `signed` or `broadcast` row is read by its lane at start with its nonce and every hash kept for that nonce and tracked
  from there, as the family lanes' rows and the `~node` rows are. It is never requeued or ended at start, also when the
  chain shows none of its transactions: its nonce is gap-filled and the row waits for the receipt, as the legacy
  pull path's job does ([NODE-LANE-0004](submit-lanes.md#NODE-LANE-0004)). It settles as
  [in flight](#door-in-flight), by the receipt of any of its hashes: a replacement or a first transaction that landed
  before the restart is found by its own hash, never reported from the used nonce alone. What a restart does not keep
  is what its own rule keeps in memory: the buckets of NODE-GW-0001 (d) and NODE-GW-0009, the [UA record cache](#ua-cache).
- **Expiry and cancel.** No gateway route cancels a door row, and none is specified: the door knows no caller to cancel for.
  The subject's cancel is the contract's (`cancelMetaNonce`, [job-api.md](job-api.md#cancel)), and the lane's consumption
  check then ends the row ([NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009)). A `queued` or `leased` row whose `valid_until`
  passed is sent no more, and after the consumption read at the latest block is `dead`: "expired before submit" when
  that block is past the deadline its bytes sign, `SEND_WINDOW_CLOSED` otherwise
  ([NODE-LANE-0009](submit-lanes.md#expiry-deadline); a spent nonce is `consumed`, [the lease](#door-lease)):
  no transaction of this node can land for it, since it was never journaled or a receipt took its outer nonce
  ([in flight](#door-in-flight)). A
  `signed` or `broadcast` row is never `dead` by the clock: its nonce is gap-filled and the row stays `broadcast`; it is
  `mined`, `reverted` or `consumed` if one of its own transactions or another sender's lands first, and at the
  gap-filler's receipt it returns to `queued`, where the expiry above ends it
  (never `dead` while a transaction may still land). A terminal row is purged by the store's retention
  ([job-api.md](job-api.md#states)); from then on the status route answers `404`. **For a client:** a repeat of the same
  bytes is `200` with the row's state, a `dead` or `reverted` row included, until the row is purged, and is never queued
  again (the exceptions are NODE-JOB-0022's kinds); a wallet whose row ended `dead` or `reverted` signs again, and a new
  nonce or deadline is a new digest and a new row.

| Route | With the durable door |
|---|---|
| `POST /v1/op`, `POST /v1/ua-metatx` | the body and the accept checks unchanged; `202` gains `intent_id`; a repeat is `200` with the stored state, never a second `202`; `429 QUOTA` at the cap and `503 SUBMIT_BUSY` for a store that does not commit, both in the form of [NODE-GW-0006](#NODE-GW-0006); every refusal the routes give today keeps its status and body (the error contract on these routes stays SPECIFIED by its own line) |
| `GET /v1/intents/{intent_id}` | answers an EVM door row as it answers a `/v1/ops` row, the highest generation's; a row of another origin, an unknown id and a purged one stay `404` |
| `POST /v1/metatx` | unchanged: a refusal by name, nothing stored |
| `POST /v1/ops`, `/v1/dex/*` | unchanged; a venue's settlement is not a door item |
| the legacy pull path | unchanged: a pulled job is taken, journaled and reported as before |

A pool entry without an envelope stays `POOL_INTAKE_NOT_BUILT` at this door until the pool intake is built on it
([NODE-GW-0003](#NODE-GW-0003)). Tests (the build's, plan SH-1): an accepted item is a `~gateway` row before its `202`; an
item accepted and not yet sent survives a restart and lands; a second post answers `200` with one row; a digest is live
once across the door and the pull path; nothing is sent without a committed `signed` row; the status route answers an EVM
door row and `404` for a row of another origin; a pulled job is unchanged; a row hinted to another lane is not offered; a
row put back is offered behind the rows that entered `queued` before it; an expired row that was never leased ends, `consumed`
when its nonce is spent, through a lease, the shared transitions unchanged; one chain at its cap leaves another chain's
door open; a row whose re-fill is refused stays `broadcast` and is `mined` when its first transaction lands; a replaced
row whose first hash landed before a restart is settled by that hash; an expired row is not ended while the chain's
newest block is not past its deadline.

<a id="NODE-GW-0009"></a>**NODE-GW-0009** — **Door A takes the six signed `PqChat` topic records** (owner 2026-11-27,
[CLI-PQC-0018](../decisions/CLI-PQC-0018.md) F3: a topic write is relayed by default, fee 0 allowed; BUILT, UNAUDITED). `POST /v1/op`
takes an `op` with `contract: "pqchat"` and the entry `createTopic`, `updateTopic`, `setTopicWriter`, `postEntry`, `editEntry` or
`voteEntry` (each a record with its `UASig`, the job API's [PqChat call](job-api.md#pqchat-calls) form, `validUntil` required)
besides a registered token's entries: the intake below, then the guard's `pqchat` rule on the target (a contract the chain's
`token_factory` lists as class 3 with a release, else `CALL_TARGET_REFUSED`), then the simulation, then the queue, as every
door-A request. Every other `PqChat` write (a session, an epoch, an exit, a message, a tree write, the unsigned writes) stays a
job of a namespace with the grant (`token not served` at this door, nothing read). **Intake** (the review of 2026-11-28, C-1 =
E-3, C-2; NODE-GW-0001 (c) and (d) for these records): the operator's switch `params.relay_pqchat_topics` (a bool; default
`true` on a `private` chain, `false` on a `public` one, where a fee-0 door-A intent needs the operator's word;
`PQCHAT_TOPICS_NOT_RELAYED`), the signing key's hourly bucket `params.pqchat_topics_per_hour` (default 60, counted per
`sig.keyData`, a single key's UA being its hash; `PQCHAT_TOPICS_RATE`), and a call already queued this hour answered `200
{"status":"queued"}` without a second queueing (the lane would pay for a revert); in memory, counted once the request is
queued. A record carries no deadline of its own: `validUntil` is the job's. Test:
`gateway::tests::door_a_takes_a_pqchat_topic_write` (the six queued for a listed instance; the SDK's body taken and its repeat
answered queued once; the thirteen other `PqChat` writes refused unread; an unlisted address refused by the guard; the switch
off, a `public` chain by default, a key past its bucket refused, another key taken; nothing queued on a refusal). Clients: the
SDK's `AppCore::relay_app_call` ([scaas-sdk.md](../clients/scaas-sdk.md)).

<a id="ua-register"></a><a id="NODE-GW-0003"></a>**NODE-GW-0003** — **Gateway `call` jobs exist only for the UA
registry's writes and the pool entries listed below.** `POST /v1/op` takes a registered token's signed `mtx*` entries
(typed-signing N1), the six signed `PqChat` topic records of [NODE-GW-0009](#NODE-GW-0009) and, on a pool token, the
pool entries below (unsigned, and the Zether design's signed ones, controller call 69); no other `call` job. Gateway `call` jobs in `~gateway` go only to the chain's `ua_registry` (node config `[[chains]] ua_registry`), for the
writes of [CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036): `register` (`0xb0f5a5a1`), `registerMsig` (`0x0d379d6f`), `registerWebAuthn` (`0x4fabfcbe`), `registerMuSig2` (`0x0839f58c`),
`registerFrost` (`0x58c49db0`), `registerBlsMulti` (`0x8af5d800`), `setKemKey` (`0x6a3318f9`), `storePqzPop` (`0x9f7be2a3`), `setPqzKey` (`0xbd97b6a1`) and `acceptMembership` (`0x2c1ac986`, [CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037)), and since 3ze `updateMsig` (`0x533f2d73`, [CTR-UA-0044](../contracts/accounts.md#CTR-UA-0044)), and with the payment KEM record's registry release `setPaymentKemKey` (`0x3cbc8a46`, from the signature the Zether anonymity design's ZAP-0054 states; the PQZ design's PQP-0080 takes it with family 2; the job row BUILT, plan 2026-12-05-pqz-anonymity-l2 Task 25a, review X-8) and beside it `setPaymentRequest` (`0xd25ec809`, from the canonical signature ZAP-0054 states; the published payment request; the job row BUILT, plan 2026-12-05-pqz-anonymity-l2 Task 25b, owner 2026-12-02; `0x55904983` before the record's optional `kemPkHash`, owner 2026-12-13, BUILT, Task 25d, the earlier value not kept); with that release `UAAttrs` gains `paymentKems` (the payment KEM entry at registration, owner 2026-12-02; the field, the six selectors above, the rows and the topic BUILT on EVM, plan 2026-12-05-pqz-anonymity-l2 Task 25c, [CTR-UA-0075](../contracts/accounts.md#CTR-UA-0075); earlier `register` `0x4e229efb`, `registerMsig` `0x61947129`, `registerWebAuthn` `0xee03a1fe`, `registerMuSig2` `0xe1eddcdf`, `registerFrost` `0x7bd63410`, `registerBlsMulti` `0x5f0c0ad6`), so the six registration entries moved, the call-table, the `PLAIN` (`REG`) rows of `typed.rs`, `guard.rs`'s registry rule and `selector_audit/` with them, equal to the contract both ways (the earlier values are not kept: a registry of an earlier release is no target of that release, ZAP-0054), and `UARegistered`'s topic 0 moves (ZAP-0054 states both values), so the indexer's filter (`indexer.rs`, `abi.rs`) moves too (the O4 review's fifth round); operator note (the same round): with private receiving on by default a registration carries two payment KEM entries, each ≈ 2.5 M of state plus its signature by SSTORE2 (≈ 1,530 a byte) and its verify, so a classical UA's registration grows from ≈ 1.3–2.0 M to ≈ 7–8 M and a cached-path `mldsa65` one by ≈ 27.7 M (ZAP-0054's §10 rows), and a split adds up to two `setPaymentKemKey` jobs per registration; the per-chain registration quota and a registration sponsor policy count a registration with the follow-up jobs the node's own split creates from one `POST /v1/ua/register` as one; a `setPaymentKemKey` that arrives as its own job is counted and priced by its own row (the sixth round; [sponsorship.md](sponsorship.md)) — all relayable by anyone, gasless, no fee
([CTR-UA-0031](../contracts/accounts.md#CTR-UA-0031)); `POST /v1/ua/register` builds the entry's calldata from the checked body, as the plain rows of [the table](job-api.md#named-entries) do. A relayed PQ registration whose `eth_estimateGas`
of the full call exceeds min(block gas limit, relayer per-transaction cap) is split: `register` without `pqzPop`, then
`storePqzPop` (the SCaaS testnet: 200 M block, relayer cap `max_gas_per_tx` 64 M, so every PQ registration with its
proof, 84.7–108.9 M, is relayed split there). Owner 2026-10-30, ruling R-node: the node relays every registry write (call
table rows, guard rule `Rule::UaRegistry`; a relayed `register` / `registerMsig` with its proof over the cap is refused `UA_REGISTER_SPLIT: <why>;
send register without pqzPop, then storePqzPop`; one with payment KEM entries over the cap names them too, `send register without paymentKems (and pqzPop), then storePqzPop and setPaymentKemKey per entry`, SPECIFIED, owner 2026-12-02) and the sponsor policy below covers every write above; the call-table rows are built for every write above (`ua8` `64c233d4`, the typed rows in `typed-signing` Part R;
`setPaymentKemKey`, `setPaymentRequest` and the `paymentKems` field in plan 2026-12-05-pqz-anonymity-l2 Tasks 25a-25c),
and the refusal for a proof over the cap; **this route and the sponsor policy are not built** (no gateway route, no sponsor-policy code;
`TODO.md`), so relaying goes through job-API `call` jobs today (`op` with the entry and named `args`).
<a id="ua-standalone-writes"></a>**A registered UA's standalone write** (a key, a payment KEM version, a payment request,
a PQZ record, a membership, an `msig` update; controller call 304 of the PQZ anonymity spec's §17, 2026-12-14, which
replaces call 303; owner: no, the owner may override): no gateway route takes it and none is specified. It is that same
job-API `call` row ([the `registry`, plain row](job-api.md#named-entries), BUILT), which already states what such a
write needs, each once: named `args` and calldata the node builds ([NODE-JOB-0020](job-api.md#NODE-JOB-0020));
`op.validUntil`, the job's deadline, which a record with none of its own needs; `token`, the generation the registry
line names for the write (`holderOf(ua)` for a key write, `setPaymentKemKey` and `setPaymentRequest` among them,
`pqzHomeOf(ua)` for a PQZ write, any other generation refused `UA_WRONG_GENERATION` by name,
[CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065)); the job API's idempotency for a retry (the same origin and payload:
`200` with the existing job, [NODE-JOB-0004](job-api.md#NODE-JOB-0004)) and `job_live_call` for a distinct submission
of a call live in that namespace (`409 DUPLICATE_CALL {uid}`, the live job to follow,
[NODE-JOB-0013](job-api.md#NODE-JOB-0013); fix re-read 2, P-R15); and the [call table](job-api.md#call-table)'s
allow-list, held equal to the registry's entries in both directions (the scoped PQZ writes `setPqzScopedKey` and
`storePqzScopedPop` are rows of it too, [NODE-JOB-0028](job-api.md#NODE-JOB-0028)). Its sender is a job-API client (server side,
[NODE-ADM-0006](admin-auth.md#NODE-ADM-0006)) or the holder's own native payer; a client build with neither sends
nothing (`SubmitPathNone`, [CLI-SDK-0009](../clients/scaas-sdk.md#CLI-SDK-0009)); a signed record is public data,
anyone's to land. A second door for these writes (`POST /v1/ua/write`, call 303) was specified on 2026-12-14 and
withdrawn the same day: its review did not converge (the re-read's Z-R1 to Z-R5, P-R2 to P-R6), each open row being a
rule this job row already has. The gateway's own relaying of a registry write is a gateway
capability, not an `allow_call` grant ("gateway capability, not a namespace grant") ([NODE-JOB-0009](job-api.md#NODE-JOB-0009) is unchanged for namespaces);
`job_live_call` dedupes retries; every registration lives in `~gateway`, so the per-namespace index
([NODE-JOB-0013](job-api.md#NODE-JOB-0013)) dedupes them node-wide. Sponsored registration spam is bounded by the per-chain
registration quota and the sponsor budget; the one `~gateway` `call` sponsor policy shape allowed is `contract =
chain.ua_registry` (node config `[[chains]] ua_registry`), `selector` ∈ the writes above, `max_tx_per_payer_hour = 0`
([sponsorship.md#admin](sponsorship.md#admin)). The universal-account migration uses this route
([contracts/accounts.md#migration](../contracts/accounts.md#migration)).

**Unsigned pool entries at door A** (controller call 65, the owner may override; the anonymity SDK review's X-1, X-2;
Status: **SPECIFIED**, the node's pool round, nothing built: until it is, `POST /v1/op` refuses every pool entry that has
no envelope, both designs', as `POOL_INTAKE_NOT_BUILT` (400, nothing queued, no RPC call; BUILT,
`gateway::tests::op_door_refuses_a_pool_entry_without_an_envelope`)). On a registered token with the pool property,
`POST /v1/op` takes the pool entries that carry no signer as `call` jobs in `~gateway`, on
[NODE-JOB-0030](job-api.md#NODE-JOB-0030)'s wire rows: the PQZ design's step 2 `mtxPoolDepositComplete`,
`mtxPoolWithdraw`, `mtxPoolWithdrawHidden`, `mtxPoolWithdrawStepA`, `mtxPoolWithdrawStepB` and `mtxPoolLink`
(its PQP-0124), and the Zether design's `mtxPoolWithdraw` and `mtxPoolWithdrawHidden` (its ZAP-0084); and the Zether
design's signed pool entries (`mtxPoolDepositHidden`, `mtxPoolDepositPublic`, `mtxPoolRagequit`, `mtxPoolSetAspRoot`,
ZAP-0084: a direct call carrying its signer's signature, which the token checks; a Zether UA need not hold a native key;
controller call 69 of the anonymity specs): the hidden deposit pays this node when its `t.beneficiaryUA` is this node's fee
recipient and its inner fee meets the quote, the fee-0 ones under NODE-GW-0001's fee-0 rule. An end-user SDK has
no job API (NODE-ADM-0006), and a wallet that has no native account, or does not want its account tied to the withdrawal (a self-relay is
allowed, the wallet's choice), uses this door: it is the anonymous spend's
door. The proof is the authority for an unsigned entry; a Zether signed entry's signature is left to the token and the intake
simulation (the node pre-checks no Zether signature: replaced, [the signature check below](#pool-door-signed)). The checks, in order, each NODE-JOB-0030's rule:
the named fields parsed and bounded (`HEX_ARGS_REFUSED`); the job pays this node, the entry's bound `relayer` naming it
(PQZ: one of this chain's lane addresses, the only sender the token accepts, else `RELAYER_NOT_OURS`; Zether: this
node's fee recipient, `relayer` binding no sender) and its fee (`fee`, `feeB`, `feeL` by entry) at or above the node's
quote (`POOL_FEE_BELOW_QUOTE`); PQZ step 2, which names neither, under [NODE-GW-0001](#NODE-GW-0001)'s fee-0 rule (a
`private` chain takes it, a `public` one only under a matching sponsor policy); admission per operation
(`POOL_NOT_ADMITTED`); the `~gateway` namespace's proof-work budget (`pool_work_per_minute`), a unit reserved for the intake
simulation (none left: `QUOTA`, nothing simulated), which bounds junk proofs where NODE-GW-0001 (d)'s per-`from` bucket
cannot (an unsigned entry names no `from`); the simulation, a revert refused by
name (`POOL_ROOT_STALE` for `UnknownRoot` / `UnknownAspRoot`, else `SIMULATION_REVERT`); the queue. A dependent group of
[NODE-JOB-0032](job-api.md#NODE-JOB-0032) (a withdraw or step A with its link, a step A with its step B) arrives in one
body, `op` the parent and `children` its dependants in chain order, read within NODE-JOB-0032's group cap and inserted
all or none; on a link token a withdraw or step A without its link pays nothing and is refused
(`POOL_FEE_BELOW_QUOTE`). A PQZ entry on an `OFFCHAIN` token carries its `pqz_verdict`
([NODE-JOB-0034](job-api.md#NODE-JOB-0034); only an entry whose request its own signer authorizes, [below](#pool-door-no-verdict)): the node renews a `poolNoteOut` verdict on its own lane key, never a step
2's, to which no namespace of the depositor can attach a request ([NODE-JOB-0035](job-api.md#NODE-JOB-0035)), so the SDK
submits a door-A step 2 again with a fresh verdict once its own stops being usable. The PQZ design's signed pool entries (its
deposits, ragequit, ASP root) and both designs' exclusions stay jobs of a namespace with the grant (the PQZ ones have
their `UAEnvelope` twins on the ordinary signed door: this holds for step 1 only, [below](#pool-door-signed)). `GET /v1/gateway` (NODE-GW-0005) lists, per pool token, whether
this gateway takes the fee-0 entries (PQZ step 2, the Zether fee-0 signed entries) under its fee-0 rule (controller call 69). Never on the mesh.
Pins (build tests): a PQZ withdraw bound to this node's lane at its quote queued, the same bound to another address
`RELAYER_NOT_OURS` and one below the quote `POOL_FEE_BELOW_QUOTE`, zero sends each; a Zether withdraw whose `relayer`
is this node's fee recipient queued and one naming another refused; a PQZ step 2 queued on a `private` chain and
refused on a `public` one without a sponsor policy; a withdraw whose root left the window refused `POOL_ROOT_STALE`
with zero queued; a linked withdraw with its link in one body queued as a pair, the withdraw alone refused; the `~gateway`
namespace past its proof-work budget: the next withdraw refused `QUOTA` with no simulation, taken in the next minute.

<a id="pool-door-fee"></a>**Change (owner 2026-12-25): what a pool entry's fee rule makes this door do.** Status:
**SPECIFIED**. The payment check above reads the entry's fee rule, and the rule is
[NODE-JOB-0030's table](job-api.md#pool-fee-rule), not restated here: `POOL_FEE_BELOW_QUOTE` where the rule charges and the
job does not pay this node its minimum (every job on a chain whose `fee_recipient` is unset among them); an entry whose
rule is no fee token (`enabled = false`) is taken at fee 0, and only a fee above 0 in it is refused, `POOL_FEE_NOT_TAKEN`.
A fee-0 entry, whichever way it comes to be one (a row with no fee field, a priced row at fee 0 under a rule that asks
none), is under [NODE-GW-0001](#NODE-GW-0001)'s fee-0 rule: a `private` chain takes it; a `public` chain refuses it,
`FEE_ZERO_NOT_SPONSORED`, with no exception until sponsor policies are built (a round of their own), and from then on
unless a policy matches. `fee0_entries` of the announce lists per token the fee-0 entries this door takes by that rule, a
priced entry under `enabled = false` among them; on a `public` chain it is empty until sponsor policies exist.

<a id="pool-door-id"></a>**Change (2026-12-25; the pool node specs' PQP-0129, PQP-0169 and ZAP-0090, owner 2026-12-08 and
2026-12-13): the identity of a door-A pool job.** Status: **SPECIFIED**. A pool entry is a `call` job and a `call` job has
no node digest ([NODE-JOB-0013](job-api.md#NODE-JOB-0013)); for a pool entry posted at this door the node computes
`intent_id` from the named fields, and a client value that differs is `400 BAD_PAYLOAD`:

| Entry | `intent_id` |
|---|---|
| PQZ, an entry that carries no signer (step 2, the withdraws, step A, step B, the link) | `keccak256(abi.encode(chainUid, token, keccak256(calldata)))`, `calldata` the call the node builds with its verdict argument (`pqzVerdict`, the last one) zero-valued: every field zero, every `bytes` empty, on a `PRECOMPILE` token as on an `OFFCHAIN` one. No type tag: its preimage is 96 B, a typed digest's 66 B |
| PQZ, `mtxPoolRagequit`, `mtxPoolDepositPublic`, `mtxPoolPostAspRoot` | the typed digest its signature signs (`poolAuth`; the ASP root's `auth`) |
| PQZ step 1 (`mtxPoolDepositHidden`, an envelope entry on the ordinary signed door) | its envelope's typed digest, as every signed entry |
| Zether `mtxPoolWithdraw`, `mtxPoolWithdrawHidden` | the EIP-712 digest of its context struct (`ZetherPoolWithdrawCtx`, `ZetherPoolWithdrawHiddenCtx`), all 32 bytes, before the reduction that makes `ctx`; it does not cover the proof bytes |
| Zether `mtxPoolDepositHidden`, `mtxPoolDepositPublic`, `mtxPoolRagequit`, `mtxPoolSetAspRoot` | the typed digest its `auth` signs |

The id is the row's origin key in `~gateway` ([NODE-GW-0011](#NODE-GW-0011)), known to the wallet before it posts. A
PQZ verdict renewed over the same proof keeps the id; two proofs of one PQZ operation, or a Zether withdraw proved again
against a newer root, have two ids, and [NODE-JOB-0030](job-api.md#NODE-JOB-0030)'s claim still lets only one be live. A
post whose id names a stored row answers `200` with that row's state, is never compared with the stored body and never
replaces it (the one exception: a second post with a fresh `pqz_verdict`, a rule of the verdict part). A row `dead` is
followed by a first post at the next origin generation ([NODE-JOB-0022](job-api.md#NODE-JOB-0022), for every door-A pool
entry of both designs, signed or not). A dependent group answers one `intent_id` per member, in chain order.
Pins: one withdraw posted twice, `202` then `200` with one job; the same PQZ proof with another verdict, the same id; a
second proof of the same nullifier, another id, refused `POOL_NOT_ADMITTED: pending` while the first is live; a client
`intent_id` that differs refused; the id of a PQZ entry on a `PRECOMPILE` token (the empty verdict) pinned; each Zether
digest equal to the pool vectors' row for the same fields (`smartcontracts/vectors/zether-pool/`); each PQZ signed
entry's id equal to the digest the token builds for the same fields (its pinned typehashes).

<a id="pool-door-status"></a>**The status a wallet reads** (PQP-0131, ZAP-0091; SPECIFIED). For a pool row
`GET /v1/intents/{intent_id}` adds `reason`: while `queued` the waiting reason, one of
[NODE-JOB-0031](job-api.md#NODE-JOB-0031)'s names (Zether: `POOL_ROOT_STALE`, `POOL_WORK_BUDGET`); on a terminal row its
error (`POOL_REPROVE`, `POOL_PARENT_FAILED`, a contract error by name); absent otherwise. It is a hint: an operation
ends only on chain facts, so a wrong status changes what a wallet shows, never what is spent. Pin: a queued withdraw
under `POOL_ROOT_STALE` read with that reason; a `dead` one with `POOL_REPROVE`.

<a id="pool-door-signed"></a>**Change (2026-12-25; PQP-0169 and ZAP-0120, owner 2026-12-13): the signed direct pool
entries, their signature before any proof work.** Status: **SPECIFIED**. Beside the Zether design's four signed entries,
this door takes the PQZ design's `mtxPoolRagequit`, `mtxPoolDepositPublic` and `mtxPoolPostAspRoot` as `call` jobs in
`~gateway` on NODE-JOB-0030's wire rows: direct calls with the signature in their arguments and no envelope twin. Only
PQZ step 1 has its twin on the ordinary signed door; the exclusion stays the router's op.

- **The signature.** The node rebuilds the entry's typed digest from the named fields and checks the signature as the
  token does (`requireAuthorized(ua, PURPOSE_PQZ_POOL, digest, sig)`; Zether `PURPOSE_ZETHER_POOL` over `auth`), by the
  path of the [UA record cache](#ua-cache). A signer of a cheap kind is checked in the node right after the named
  fields are parsed and bounded: no unit of the work budget is reserved and nothing is simulated. A signer of any other
  kind (every PQ kind, `msig`, ERC-1271) is checked by a simulated call of the registry's check at the budget step:
  after the payment, fee-0, announce and admission checks the unit is reserved (none left: `QUOTA`, nothing
  simulated), then the simulated registry check, then the intake simulation on that same unit. A failure is
  `BAD_SIGNATURE`, zero sends, and no intake simulation runs for it. The rest of the order above is unchanged.
- **Fee 0.** The PQZ three, and the Zether public deposit, ragequit and ASP root, pay no relayer: each is a fee-0 entry
  under [the fee rule above](#pool-door-fee).
- **The entries taken.** Per token the door takes the fee-0 entries its fee-0 rule takes, the list `fee0_entries` of the
  announce names; an entry outside it is refused, zero sends. (The announce route itself is a round of its own; the
  list is applied here from the configuration.)

Pins: a PQZ ragequit, public deposit and ASP root, and a Zether public deposit, ragequit and ASP root, each queued on a
`private` chain at fee 0 and refused on a `public` one; each signed entry with a wrong signature from a cheap-kind UA
refused `BAD_SIGNATURE` with no work unit spent and no simulated call (Zether: the same entry correctly signed queued;
PQZ: a cheap kind holds no PQZ key, so the correctly signed entry passes the node's check and is refused by the intake
simulation, `SIMULATION_REVERT`, and the queued control is the `mldsa65` row); a wrong signature for an `mldsa65` signer
refused `BAD_SIGNATURE` with one unit spent, the same entry `QUOTA` with nothing simulated when no unit is left, and
correctly signed queued at exactly one unit (the registry check and the intake simulation share it); a PQZ public
deposit of an `mldsa65` UA whose job ended `dead` before its block bound, posted again with the same fields: the same
`intent_id`, inserted at the next origin generation and sent; posted while its row is live: `200`, one job; an entry
the list does not name refused.

<a id="pool-door-no-verdict"></a>**Change (2026-12-25; PQP-0170, controller call 2026-12-13, owner: no): a PQZ
`poolNoteOut` entry on an `OFFCHAIN` token arrives without a verdict.** Status: **SPECIFIED**. A withdraw, a hidden
withdraw, a step A, a step B and a link are of class `poolNoteOut`: their verdict request is signed by the lane key the
entry's `relayer` names ([NODE-JOB-0034](job-api.md#NODE-JOB-0034)), which no wallet holds, so the entry is posted
without `pqz_verdict` and nothing can simulate it before one exists. "Carries its `pqz_verdict`" above holds only for
an entry whose request its own signer authorizes (step 2, the ragequit), and "the simulation; the queue" does not hold
for this entry:

- **At intake** the order is unchanged up to the work budget (the named fields, the payment, the admission, the
  verifier's reachability, the unit reserved, `QUOTA` with none left). Then, in place of the simulation and on that
  unit, the node checks the proof itself, with the entry's op and `poolPsid()`, over the statement the token's view
  returns for the named fields at the block the intake reads. A proof that fails, or a view that reverts, is
  `422 POOL_NOT_ADMITTED: proof`, zero queued, no request signed. A proof that passes is queued, `202`. The intake
  reads no other state.
- **At the job's first lease**, in this order: (1) the first verdict request, signed by the lane key, its
  `pool_request_auth` row written before the dispatch; the intake's check stands for the one before the signature when
  the view's statement at the request's block equals the one the intake checked, else it runs again, a unit; (2) the
  verdict; (3) the simulation with that verdict, the job's first; (4) the broadcast. Nothing is sent without a verdict
  that passed (3). What (3) refuses is NODE-JOB-0030's by name with NODE-JOB-0031's waits: a root that left the window
  is `POOL_ROOT_STALE` on the queued job, read as `reason`, not an intake answer. A check that fails after intake (the
  statement moved) waits under `POOL_INPUT_STALE` and is `dead` with `POOL_REPROVE` only on final evidence.
- **An entry that carries a `pqz_verdict`** (a recipient's own request), and every entry on a `PRECOMPILE` token, keep
  the order above: simulated at intake, no proof check there.
- **A dependent group**: every member's named fields, payment, admission and the reachability check come first; the
  parent alone takes the intake's unit and proof check; a child takes none at intake (its statement reads the record
  its parent writes). The group is inserted all or none, each child under `POOL_PARENT_PENDING`; a child's proof
  check, first request and simulation run at its release, in the order (1) to (4), at a pinned block that holds its
  parent's record ([NODE-JOB-0032](job-api.md#NODE-JOB-0032)). A fee-deferred parent's link keeps NODE-JOB-0032's
  op-14 check before the parent's broadcast.
- **A stated limit.** A first spend queued here holds its `first_spend` claim from intake: a withdraw whose
  association root left the window is `202` and then waits under `POOL_ROOT_STALE` until either bound, and a re-proved
  attempt of the same note at this gateway is `422 POOL_NOT_ADMITTED: pending` meanwhile. On a `PRECOMPILE` token, or
  with a verdict, the same withdraw is refused at intake and holds no claim.

Pins: an `OFFCHAIN` withdraw with no verdict: `202`, one unit and zero simulations at intake, then one request signed
by the lane key, the verdict, one simulation and the send, in that order, one proof verify in all when the statement did
not move; one proof byte changed: `422 POOL_NOT_ADMITTED: proof`, zero rows, zero requests; a signer answering `202`
first: zero simulations and zero sends until its result is fetched; a valid proof whose root left the window: `202`,
then `POOL_ROOT_STALE` at its first lease, zero sends (the pin "refused `POOL_ROOT_STALE` with zero queued" above stays
for a `PRECOMPILE` token and for an entry carrying a verdict); the same withdraw re-proved and posted while the first
waits: `422 POOL_NOT_ADMITTED: pending`, queued once the first ends at its bound; a withdraw carrying a recipient's
verdict: simulated at intake, no proof check; a step A, its link and its step B in one body on an `OFFCHAIN` link
token, none with a verdict: `202` with three `intent_id`s in chain order, one unit at intake, zero requests for a child
before its parent's record is canonical, the three sent in order; the parent's proof changed: refused whole, zero rows;
the link's proof changed: accepted, then `POOL_PAIR_REFUSED` by the op-14 check, zero parent sends. The verdict half of
this rule (the request, its acceptance, the waits while no verdict has come) is built with the verdict part, which
waits for the lean verifier service's client.

### 3.1 UA record cache

<a id="ua-cache"></a>Per chain, `recordOf(from)` (the record and the PQZ key pointer, 0 = none) is read once from `chain.ua_registry`; records are immutable, so hits
stay in memory with no expiry and misses for 60 s; cheap kinds (webauthn-p256, p256, ed25519, bip340, schnorr-bn254)
are verified with the shared Rust kind library, the rest by simulation. No store table. Config per chain:
`ua_registry` address and generation; enabled kinds are read from the chain at onboarding. The node never holds UA
keys; lane keys are unaffected.

### <a id="chain-binding"></a>3.2 Chain binding

<a id="chain-binding"></a><a id="NODE-GW-0007"></a>**NODE-GW-0007** — **Every SCaaS contract the node relays for is bound
to the chain's `chain_uid`.** Status: **SPECIFIED**. At chain activation, at every start and on every RPC (re)connect, the node checks that the word derived from the RPC's genesis
block hash (EVM/Hedera: block 0, from ≥ `finality_quorum` endpoints) and its chain id ([NET-ALL-0022](../networks/README.md#NET-ALL-0022);
the derived word BUILT 2026-12-02) equals `chain.chain_uid`, and that every
registered SCaaS contract of the chain has code and a `chainUid()` equal to `chain.chain_uid`: each registered token
implementation and the factory, every `chain_contract` row (DEX, account factory, tender, role-holder contracts that
sign with a SCaaS domain) and `ua_registry`.

A token clone needs no own check — it runs its implementation's code and
the factory registers only implementations whose `chainUid()` equals its own. Contracts deployed per user —
`MandateWallet`, `SmartKeyAccount` — are read once before the node relays anything for them (cached; a mismatch ⇒
`403 CALL_TARGET_REFUSED`, [NODE-JOB-0019](job-api.md#NODE-JOB-0019)). Non-EVM families compare the family's network id
where the RPC exposes it (Soroban network id, Solana genesis hash), else trust the profile constant
([NET-ALL-0022](../networks/README.md#NET-ALL-0022)); the node derives a non-EVM `chain_uid` for Soroban only, for
`GET /v1/gateway` (BUILT, [NODE-GW-0005](#NODE-GW-0005)); the other families' is PLANNED with their `/v1/ops`. The word is derived with the
configured chain id, which the endpoint's `eth_chainId` must equal first. A mismatch of the derived word or of a chain-wide contract holds the
chain (readiness reason `chain_uid mismatch`, as `finality violated`): nothing is leased, UA routes answer
`UNKNOWN_CHAIN`.

Every EIP-712 domain `salt` the node computes (token, subject account, mandate wallet, DEX, registry),
and the `metatx-cancel` digest use `chain.chain_uid`, never the chain id alone (the registration PoP is portable and has no chain in it). The post-quantum Zether
chain profile adds the same binding for its registry and tokens (the word derived from the RPC's block 0 hash and
the chain id `==` `[[chains]] chain_uid` `==` `registry.chainUid()` `==` each token's `chainUid`, [ops.md#pqz](ops.md#pqz)). Why: a contract cannot read its own
genesis hash after block 256, so a wrong constructor value is caught only off chain; a wrong value makes correct
signatures fail, and is unsafe only if it equals another chain's `chain_uid`, which the comparison with the word derived
from the RPC's genesis hash and chain id excludes. Cost: one `chainUid()` read per contract at start, and one per user-deployed wallet or
account.

Built (P5, legacy pull path; the derived word BUILT 2026-12-02): a lane does not start when the word derived from the RPC's
block 0 and the chain id differs from `[[chains]] chain_uid` (unset: that derived word is the `chain_uid`); a profile that
keeps the raw hash is refused by name (`CHAIN_UID_RAW`, [ops.md](ops.md#operator-notes)); every contract a meta-transaction, order entry or `call` targets is checked at lease
(`chainUid()`, cached once equal; a mismatch is `dead` with `CHAIN_UID_MISMATCH`). The multi-endpoint quorum is not built.

### <a id="eip-7702"></a>3.3 EIP-7702

<a id="eip-7702"></a>An EIP-7702 delegated `from` (code `0xef0100 ‖ address`) is an EOA: only its own key's ECDSA
counts, never ERC-1271 through its delegate ([CTR-UA-0024](../contracts/accounts.md#CTR-UA-0024), owner ruling D1,
2026-10-30). In code today:
- `POST /v1/op` and `POST /v1/ua-metatx` run the guard's local pre-check over the typed digest (every lane runs it too): a 65-byte
  signature that recovers to `from` passes without a chain read; one that does not reads `from`'s code: none ⇒ `BAD_SIGNATURE`, nothing
  simulated; code, a designator's included, goes on to the simulation, where the contracts refuse a designator's signature that does not
  recover (`MetaTxBadSignature` ⇒ `400 simulation: …`). Any other length is the contract's (a Hedera account signature is 64 bytes).
- The mesh check (`check_evm`) is synchronous and has no chain access: `sig_kind = "eoa"` ⇒ a local low-s `ecrecover ==
  from` (`BAD_SIGNATURE` otherwise), `"erc1271"` ⇒ no local check, left to simulation, which refuses a designator `from`.
- The `~gateway` sponsor-policy door's local `BAD_SIGNATURE` check ([sponsorship.md#evaluation](sponsorship.md#evaluation))
  is not built; when built, a designator `from` whose signature does not recover is `BAD_SIGNATURE`.
- The DEX venue's `valid_sig` reads the signer's code and takes a designator by its key only
  ([dex-venue.md](dex-venue.md#oog-pairs)); the gas guard gives a designator payer no ERC-1271 gas floor (`Chain::is_contract_at`,
  `guard::gas`).

## 4. Intake

<a id="intake"></a><a id="door-a-intake"></a><a id="NODE-GW-0001"></a>**NODE-GW-0001** — **Door A is not a free gas
faucet.** At gateway intake: (a) a `transfer`/`pay` op with `value == 0` ⇒ `422 ZERO_VALUE`; (b) the `~gateway` door
applies its `min_fee` floor (the mesh policy row's `min_fee`, [mesh.md#acceptance](mesh.md#acceptance)) to the
**effective** fee; a matching sponsor policy waives it and caps the spend with its budget
([NODE-SPN-0001](sponsorship.md#NODE-SPN-0001)); (c) defaults: `profile = private` keeps fee 0 (the B2B default),
`profile = public` refuses fee-0 door-A intents unless a sponsor policy matches (the refusal's name:
`FEE_ZERO_NOT_SPONSORED`, SPECIFIED, 2026-12-25; no policy can match before sponsor policies are built); (d) a per-`from` token bucket
(default 60 per hour, in memory) on top of the reverse-proxy per-IP limit.

The hourly gas budget
([NODE-LANE-0005](submit-lanes.md#NODE-LANE-0005)) can then not be filled by unsponsored fee-0 traffic on public chains;
public fee-0 payers need a sponsor policy row. Every door also applies
[NODE-MESH-0016](mesh.md#NODE-MESH-0016), the node-wide grief score [NODE-LANE-0015](submit-lanes.md#NODE-LANE-0015) and
[NODE-LANE-0016](submit-lanes.md#NODE-LANE-0016)–[NODE-LANE-0018](submit-lanes.md#NODE-LANE-0018). Tests: `value == 0` ⇒
`ZERO_VALUE`; fee 0 on a `public` chain refused without a matching sponsor policy, accepted and booked with one; the
61st intent from one `from` within an hour refused.

The node may refuse fees below its floor; with a fee-taking intent whose `feeRecipient` is **not** bound, whoever
submits takes the fee — that is the open-relayer design (the signer binds the recipient to prevent it).

## <a id="errors"></a>5. Errors

<a id="errors"></a><a id="NODE-GW-0006"></a>**NODE-GW-0006** — **The gateway error contract is stable.** Every gateway route
(incl. `/v1/dex/*`, `/v1/ops`, `/v1/ua/*`) answers errors as `{"error": "<CODE>", "code": "<CODE>", "detail": "<≤ 300
chars>", "revert_data": "0x…"?}`; the legacy `"error"` keeps the code, so old clients still read a string. Codes:
`UNKNOWN_CHAIN`, `TOKEN_NOT_SERVED`, `BREAKER_OPEN`, `SUBMIT_BUSY`, `EXPIRED`, `BAD_SIGNATURE`, `BAD_PAYLOAD`,
`RELAYER_NOT_OURS`, `LANES_UNKNOWN` (BUILT on `/v1/op` and `/v1/ua-metatx`, [NODE-GW-0011](#NODE-GW-0011)), `SIMULATION_REVERT` (raw `0x…` revert
data), `RPC_UNAVAILABLE`, `QUOTA`, `ZERO_VALUE`,
`SUBJECT_DENIED`, `SPONSOR_BUDGET`, `SPONSOR_RATE`, `SPONSOR_TOO_SHORT`, `FEE_ZERO_NOT_SPONSORED` (SPECIFIED), `UA_NOT_REGISTERED`, `UA_ALREADY_REGISTERED`,
`UA_KEY_IN_USE`, `VALUE_OUT_TOO_HIGH`, `DEPOSIT_NOT_ALLOWED`, `SUBJECT_THROTTLED` (with `retry_after`), (SPECIFIED) `SELECTOR_NOT_ALLOWED`
([NODE-JOB-0020](job-api.md#NODE-JOB-0020)), `DEX_NOT_LISTED` and `FEE_TOO_LOW`
([dex-venue.md#trade-orders](dex-venue.md#trade-orders)), and the
managed-market codes above. Clients decode revert data with their own ABI and map codes (the console app maps
`errors.node.<code>`); no logic keys on free text. The shared Rust client of these routes is `scaas-rpc`'s
([CLI-RPC-0010](../clients/scaas-rpc.md#CLI-RPC-0010), BUILT for the routes the node serves). The gateway and the job API keep per-listener code sets over the same checks (gateway
`TOKEN_NOT_SERVED` and `EXPIRED` for too long a validity, job API `UNKNOWN_TOKEN` and `VALID_TOO_LONG`). No error text, of a
gateway reply or of a job's `error`, carries an endpoint URL (an RPC's, a verifier's: an internal host, a key in a path): each is
`<url>` (the whole token: a `,` or `;` inside it does not end it), a verifier endpoint is named by its index (`endpoint 1`), the
URL goes to the node's log only; the admin listener's `/readyz` reasons are redacted the same way (BUILT; Fable review of
ua-mtx-merge E N-8, recheck R-7; tests `gateway_errors_carry_no_endpoint_url`, `a_job_error_carries_no_endpoint_url`,
`ready_only_when_rpc_external_pull_and_lag_are_fine`). When the node's own queue replaces the pull path, its `last_error` sink redacts too.
