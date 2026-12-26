# Cosmos (CosmWasm)

Common rules for every family: [networks/README](README.md). Status: contracts, adapter and client verifier
**BUILT**; items marked SPECIFIED are normative and not yet in code; deploy tooling is PLANNED.

**Contents**

1. [Overview](#1-overview)
2. [Payload](#2-payload)
3. [Signatures](#3-signatures)
4. [Contracts](#contracts)
5. [DEX](#5-dex)
6. [Relayer](#6-relayer)
7. [Finality and events](#7-finality-and-events)
8. [Deploy](#8-deploy)
9. [Conformance](#9-conformance)
10. [Limitations](#limitations)

## 1. Overview

<a id="overview"></a><a id="NET-COS-0002"></a>**NET-COS-0002** — **Cosmos = a CW20 token with a contract-level meta
operation signed through ADR-036; `x/authz` is never used and `x/feegrant` is only a seam.** The subject signs a JSON
`MetaOp` with Keplr/Leap `signArbitrary` (ADR-036); the contract rebuilds the ADR-036 sign doc, hashes it with
`sha256` and verifies `secp256k1_verify`, and the address `bech32(ripemd160(sha256(pk)))` must equal `from`. Passkeys
use `secp256r1_verify` with our own WebAuthn decoder, not ADR-036. A relayer lane sends `MsgExecuteContract` with its
own account sequence. **feegrant** is used only for transactions the subject sends itself (depositing a native denom
into a wrapper). **authz** is not used: a relayer grantee would be an ordinary account as spender
([CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)), and a contract grantee is unnecessary since the funds
already sit in the contract. ICS-29 relayer fees for IBC are out of scope.

Three contracts in `smartcontracts/cosmos/` (own Rust workspace, `cosmwasm-std` 3, tests with `cw-multi-test` 3):
`scaas-token`, `scaas-mandate`, `scaas-dex`, plus the shared crate `scaas-metaop` (payload and signature checks).
Adapter `scaas-node/src/adapters/cosmos.rs`; devnet `cosmwasm/wasmd:v0.61.15` (wasmvm 3, module `x/wasm`), ports 31990–31999. Chains are
keyed `cosmos:<chain-id>`.

The built path (**Transitional (BUILT)**, see [payload](#payload)):

```mermaid
sequenceDiagram
    participant S as Subject (Keplr, Leap, passkey)
    participant R as Relayer lane
    participant T as scaas-token contract
    S->>S: sign sorted-key JSON MetaOp (ADR-036 signArbitrary)
    S->>R: payload bytes + auth
    R->>T: MsgExecuteContract Relay{payload, auth} (lane's own account sequence)
    T->>T: network, contract, domain, valid_until, nonce for (from, lane)
    T->>T: verify the scheme: sha256 of the sign doc and secp256k1_verify, or passkey
    T->>T: address from the public key equals from
    T-->>R: event meta_tx_executed (digest = sha256(payload))
```

## 2. Payload

<a id="payload"></a>

<a id="NET-COS-0012"></a>**NET-COS-0012** — **Target: `MetaCall`/`MetaTransfer` JSON and `Mtx` messages**
([NET-ALL-0026](README.md#NET-ALL-0026)–[NET-ALL-0029](README.md#NET-ALL-0029); owner 2026-10-08). Status: **SPECIFIED**. Both
kinds are sorted-key JSON with domains `"scaas.metacall.v1"`/`"scaas.metatransfer.v1"` (`network` = chain id), read as
the exact signed bytes as today; the `scaas-metacall` crate verifies them. Messages: `Relay{payload, auth}` with op
`pay` → `MtxPay`/`MtxTransfer`/`MtxExecuteTransfer{payload, auth}`; `MtxExecute{payload, auth}` with `payload.msg` = an
allowlisted inner message: op `trade` → `MtxTrade` (binding `relayer = to = info.sender` = the DEX unchanged), op
`revoke` → `CancelNonce{lane}`; the mandate's `PayUnderMandate{…, signature}` and its `"scaas.mandate.v1"` JSON →
`MtxExecute` on the mandate with `msg = PayUnderMandate{…}`. CW20 `Transfer`/`Send` and owner-only `Revoke`/`Withdraw`
keep their names. New code ids, `--no-admin` ([NET-COS-0007](#NET-COS-0007)). The `Relay`/`MetaOp` text on this page is
**Transitional (BUILT)**.

The subject signs **sorted-key JSON** (no whitespace, every field mandatory):

```json
{"amount":"1000","contract":"wasm1…token","domain":"scaas.metaop.v1","extra":"","from":"wasm1…payer",
 "lane":"<64 hex>","network":"<chain-id>","nonce":0,"op":"pay","pay_ref":"<64 hex>","relayer":"",
 "to":"wasm1…payee","valid_until":1790000000}
```

- `amount` is a decimal u128 string; `lane` and `pay_ref` are 32 bytes as lowercase hex without `0x`; `nonce` and
  `valid_until` (unix seconds) are numbers; `relayer` empty = any relayer, non-empty = must equal `info.sender`;
  `extra` = hex `sha256(params)` for `trade`, empty for every other op.
- **The contract receives the exact bytes** (`Relay{payload: Binary, …}`) and never rebuilds the JSON: the signature
  covers exactly what the contract reads, so there is no second normalisation layer to drift. Parsing is strict
  (`deny_unknown_fields`; serde refuses duplicate keys). The entry point is
  `Relay{payload, auth}` with `auth = {scheme (adr036 | passkey), pubkey, signature, authenticator_data?,
  client_data_json?}` (`cosmos/metaop/src/lib.rs`); the payload's `MetaOp.network` and `MetaOp.contract` carry the domain.
- **The domain lives inside the payload** (ADR-036 has `chain_id: ""`): `network == env.block.chain_id`,
  `contract == env.contract.address`, `domain == "scaas.metaop.v1"`; a payload for another contract or network is
  refused.
- **Digest** = `sha256(payload)`, emitted in the `meta_tx_executed` event; the client books its signed op by it.
- **Per-contract lanes/nonces**: `NONCES[(from, lane)]` starts at 0; each op must carry the current nonce, which then
  increments. The client uses a random lane per request (nonce 0), so each request is one lane and the chain executes
  at most one signature for it; the subject's account sequence is never involved (the subject sends no transaction).
- `valid_until` is checked against `env.block.time`; an expired op is refused, never left hanging.

<a id="NET-COS-0011"></a>**NET-COS-0011** — **`extra` must be empty outside `trade`**: the token refuses `pay`/`revoke`
with `extra != ""`, so the digest is the unique key of one business operation. SPECIFIED (as built the token ignores
`extra` for `pay`/`revoke`, `token/src/lib.rs:201-216`, so two payloads differing only in `extra` authorise one
`pay`). Test: `pay` with a non-empty `extra` ⇒ refused.

Assumption made explicit: a Cosmos chain id is not globally unique (`testing`, `localwasm`, restarted testnets,
forks keeping their chain id), and a classic wasmd contract address = `f(code_id, instance_id)` repeats across chains
with the same prefix, so a `pay` signed on one chain would run on a "twin" (`metaop/src/lib.rs:103-111`, mandate
`mandate/src/lib.rs:131-136`). [NET-COS-0007](#NET-COS-0007) makes the addresses differ and the node refuses duplicate
chain ids.

## 3. Signatures

<a id="signatures"></a>

| `scheme` | Who | Signed message | On-chain check | Address binding |
|---|---|---|---|---|
| `adr036` | Keplr/Leap `signArbitrary`; our seed signer | the ADR-036 sign doc around `payload` | `sha256(doc)`, `secp256k1_verify` | `bech32(prefix, ripemd160(sha256(pk33))) == from` |
| `passkey` | WebAuthn P-256 | `authData ‖ sha256(clientDataJSON)`, `challenge = base64url(digest)` | `secp256r1_verify(sha256(...))` | owner = the 32-byte `webauthn-p256` UA id ([NET-ALL-0021](README.md#NET-ALL-0021)) |

The ADR-036 sign doc is built from a **fixed byte template** (amino JSON, keys sorted at every depth, no whitespace):

```
{"account_number":"0","chain_id":"","fee":{"amount":[],"gas":"0"},"memo":"","msgs":[{"type":"sign/MsgSignData",
 "value":{"data":"<base64(payload)>","signer":"<from>"}}],"sequence":"0"}
```

Field by field: `account_number` `"0"`; `chain_id` `""`; `fee` `{"amount":[],"gas":"0"}` (keys `amount`, `gas`);
`memo` `""`; `msgs` a single element with `type: "sign/MsgSignData"` and `value: {"data": "...", "signer": "..."}`
(keys `data`, `signer`); `sequence` `"0"`. The hash is `SHA-256` of the UTF-8 JSON (32 bytes). The wallet returns a
`StdSignature`:

```typescript
{ pub_key: { type: "tendermint/PubKeySecp256k1", value: "<base64_33_byte_compressed_secp256k1_pubkey>" },
  signature: "<base64_64_byte_compact_r_and_s>" }
```

Leap exposes `window.leap.signArbitrary(chainId, signerAddress, data)` with the same ADR-036 behaviour. Our seed signer
signs exactly this doc with `m/44'/118'/0'/0/i`, so secp256k1 has one verification path. The verifier:

```rust
use cosmwasm_std::{Deps, StdResult, VerificationError};
use sha2::{Digest, Sha256};

pub fn verify_adr036(deps: Deps, canonical_json_bytes: &[u8], signature_bytes: &[u8] /* 64-byte r||s */,
                     pubkey_bytes: &[u8] /* 33-byte compressed */, expected_signer: &str) -> StdResult<bool> {
    let hash = Sha256::digest(canonical_json_bytes);
    let valid = deps.api.secp256k1_verify(&hash, signature_bytes, pubkey_bytes)
        .map_err(|_| VerificationError::InvalidSignature)?;
    if !valid { return Ok(false); }
    // address check: ripemd160(sha256(pubkey_bytes)) formatted to bech32 == expected_signer
    Ok(true)
}
```

A passkey key must be SEC1 uncompressed, 65 bytes (`x‖y` of the COSE key), so one key yields exactly one owner id; the
client normalises DER to `r‖s` with low-s.

<a id="passkey"></a>

<a id="NET-COS-0003"></a>**NET-COS-0003** — **A Cosmos passkey assertion is bound to the relying party, the origin and
user verification under the common WebAuthn rule.** The verifier reads `rpIdHash` from `authenticatorData` and requires
it to equal the `rpIdHash` inside the owner's `webauthn-p256` key data and to be listed for the contract; it parses the
origin through the shared `clientDataJSON` grammar ([NET-ALL-0004](README.md#NET-ALL-0004)); it requires UP **and** UV and
`s ≤ n/2` before `secp256r1_verify`. The owner is the 32-byte UA id ([NET-ALL-0021](README.md#NET-ALL-0021)), not a
truncated address (owner decision); v1 passkey addresses (dev chains only) are no longer accepted — as built the contract
checks `from == bech32(prefix, sha256("scaas.passkey.v1" ‖ pk)[..20])`.

SPECIFIED. Why: as built the decoder checks
only the UP flag (`ad[32] & 0x01`) and `type`/challenge by substring `contains` (`cosmos/metaop/src/lib.rs:130-148`;
`metaop/src/lib.rs:131-144`; no low-s check before `secp256r1_verify`, `cosmos/metaop/src/lib.rs:147`), with no rpIdHash, origin, UV or low-s check, so any page that can obtain an assertion
for the rpId (sibling subdomain, related origin, delegated iframe) signs any `MetaOp`. The low-s check closes
signature malleability (the digest identity never depended on the signature). Cost: Cosmos dev passkey accounts
change.

<a id="NET-COS-0009"></a>**NET-COS-0009** — **The Cosmos passkey verifier checks the stored relying-party hashes and
origins.** The next contract version stores `rp_id_hashes` and `origins` at instantiate (immutable), checks
`authData[0..32] ∈ rp_id_hashes` and `"origin":"<o>"` with `o ∈ origins`, flags UP **and** UV, and refuses
`"crossOrigin":true`. Tests (cw-multi-test): unknown rpIdHash, unknown origin, missing UV ⇒ refused. SPECIFIED.

There is no native P-256 account on Cosmos; a passkey owner is a ledger key inside our contracts, displayed only as
a URN. Until the UA owner ids land, connectors and clients **never** show a passkey owner as a `wasm1…` deposit
address (a bech32 form invites a bank `MsgSend` or IBC transfer to an address nobody holds a key for). Multi-key
accounts and key rotation need a dedicated account contract — a gap ([NET-ALL-0005](README.md#NET-ALL-0005)).

## <a id="contracts"></a>4. Contracts

<a id="contracts"></a>

**`scaas-token`** (CW20 + meta-tx):

- Minimal CW20: `Transfer`, `Send` (with the `Receive` hook — used to fund a mandate), `Mint` (minter), queries
  `Balance`, `TokenInfo`, `Allowance`, `QueryMsg::Nonce{owner, lane}`.
- `Pay{to, amount, pay_ref}`: `info.sender` pays and `payment_settled` is emitted. **`pay_ref` is not locked
  globally in the token** (as on the EVM `MetaToken`): a one-shot lock would let anyone `Pay` 1 unit with the payer's
  `pay_ref` (read from the mempool), burning it and breaking the real payment. Replay protection is the lane nonce;
  the client sums settlements per `entry_ref`.
- `Relay{payload, pubkey, signature, scheme, authenticator_data?, client_data_json?}` checks the payload and
  signature, then by `op`: `pay` moves `from → to` and emits `payment_settled` + `meta_tx_executed`; `trade` is a `pay`
  that **requires** `relayer == to == info.sender` (a leg bound `relayer = to = DEX`) and `info.sender` to be a contract (a DEX leg); `revoke` only
  consumes the nonce (cancels an op or order signed on that lane) and emits `meta_tx_executed`.
- `IncreaseAllowance`/`DecreaseAllowance`: the spender must be a contract (`query_wasm_contract_info` succeeds).
  `TransferFrom`: `info.sender` must be a contract **and** hold the allowance.
- Events (`wasm-<type>`): `payment_settled{from,to,amount,pay_ref}`, `meta_tx_executed{from,digest,lane,nonce}`.

**`scaas-mandate`**: one instance per delegated wallet — `owner`, `token`, `delegate_pubkey` (secp256k1, 33 bytes),
`max_per_payment`, `max_per_period`, `period_secs`, `payees`, `expires_at`. Funded through CW20 `Send` → `Receive`
(right token only). `PayUnderMandate{to, amount, pay_ref, valid_until, signature}`: the delegate signs `sha256` of the
sorted-key JSON `{"amount","contract","domain":"scaas.mandate.v1","network","pay_ref","to","valid_until"}`; the
contract checks not revoked, mandate and signature unexpired, payee allowed, per-payment and per-period limits (fixed
periods of `period_secs`), `pay_ref` once, then calls `token.Pay`, so `payment_settled` carries the same `pay_ref`.
`Revoke` and `Withdraw` are owner-only. The client-side mandate path is EVM-only today (seam).

## 5. DEX

<a id="dex"></a>

An order is a `MetaOp` with `op="trade"` on the sold token (`to = relayer = DEX`, `amount` = amount sold, `extra =
sha256(params)`) plus the verbatim `params` JSON `{"buy_amount_min","buy_token","dex","max_fee_ppm"}`.
`Settle{maker, taker}` (each leg: payload, params, signature): the DEX parses both, checks `extra`, cross-matching
token pair, a configured market (`SetMarket`), the price limit (`received − fee ≥ buy_amount_min`), the market's
maker/taker ppm fee (on/off, cap 10 000 ppm = 1 %, ≤ the signed `max_fee_ppm`), `FILLED[digest]` unset; then it
dispatches atomically `tokenA.Relay(maker)`, `tokenB.Relay(taker)` (the token checks signature, nonce, expiry and
`relayer == DEX`), the cross transfers to both sides and the fee to `fee_recipient`. Any failing step reverts the
whole transaction. Cancel: the subject signs `revoke` on the order's lane/nonce through the token, so the order can
never settle. Settlement relayer binding: [dex per family](README.md#dex-per-family).

<a id="NET-COS-0005"></a>**NET-COS-0005** — **Cosmos DEX orders are fill-or-kill, and a multi-pair batch is atomic as a
whole.** A leg is a fixed transfer, so it fills completely or not at all (`FILLED` + the token nonce stop a re-fill);
a batch of several pairs is several `MsgExecuteContract` in one transaction, atomic **for the whole batch**, not per
pair — the off-chain book sends single pairs when it needs failure isolation. BUILT.

<a id="NET-COS-0004"></a>**NET-COS-0004** — **The Cosmos DEX has no `Sweep`**: the DEX never holds balances between
transactions, as on EVM ("no owner, no sweep"); tokens sent to it directly are lost, as on EVM. Admin keeps
`SetMarket` only. SPECIFIED (as built an admin `Sweep` exists, `cosmos/dex/src/lib.rs:137-143`). Test: `Sweep` is no
longer in the message enum; settle/cancel tests unchanged.

## 6. Relayer

<a id="relayer"></a>

- Lane = secp256k1 account `m/44'/118'/0'/0/i`, address `bech32(prefix, ripemd160(sha256(pk)))`.
- `build`: reads `account_number` and the **committed** sequence (REST `/cosmos/auth/v1beta1/accounts`), builds
  `MsgExecuteContract{sender=lane, contract, msg=Relay{…}}`, simulates through `/cosmos/tx/v1beta1/simulate`. gRPC
  Unknown(2) / InvalidArgument(3) (contract refusal, malformed tx) ⇒ `Revert` (the job dies); sequence mismatch,
  Unavailable / Deadline / ResourceExhausted, gateway errors ⇒ `Transport`. Gas = simulation × 1.3; fee = gas × the
  lane's `gas_price`.
- `sign`: protobuf `TxBody/AuthInfo/SignDoc` (SIGN_MODE_DIRECT), `sha256(SignDoc)`, 64-byte low-s signature;
  protobuf encoded by hand (a few types, no `cosmrs` dependency).
- `submit`: `broadcast` SYNC; code 19 (already in mempool) ⇒ ok; 20 (mempool full) ⇒ resend the same bytes; any other
  CheckTx code (32 sequence, 13 fee, 4 signature, 5 balance…) ⇒ `Rejected` ⇒ the job returns to `queued` for a rebuild
  and does not hold the lane until expiry. Start-up refuses an empty `network` and `gas_price` ≤ 0 unless
  `params.zero_fee = true` (devnet).
- **Classes** ([NODE-LANE-0014](../node/submit-lanes.md#NODE-LANE-0014)): CheckTx refusal ⇒ `Rejected` (not in a block, not
  billed) ⇒ `queued`; DeliverTx failure ⇒ final `Reverted` (billed the full `gas_limit × gas_price`); bounded by
  `max_attempts`. A failure in a block before the sequence was used is not final:
  [NET-COS-0014](#NET-COS-0014).
- `tx_status`: REST `GetTx` (the tx indexer may be disabled or late) — found is certain; not found ⇒ scan `block` +
  `block_results` from the head at submission for `sha256(tx bytes)`. End-to-end tests run a devnet with
  `indexer = "null"`.
  **For operators:** the first CometBFT endpoint of `rpc_urls` must keep its block results: `discard_abci_responses = false`
  (CometBFT's `[storage]`), and no pruning of the blocks and results of the last hours. With none, as built, the
  status of a transaction that the index does not show cannot be read once a block of the range holds any
  transaction: its job stays `broadcast` and holds its lane until the endpoint answers again. The rule for it is
  [NET-COS-0013](#NET-COS-0013) (SPECIFIED): the job then ends by its nonce, a minute late and without the failure's
  log.
- **Head-of-line**: one transaction in flight per lane; sequence read from the chain before each job; the subject
  sends no transaction; nonces are `(contract, from, lane)`, so an op stuck on contract 1 never blocks contract 2
  (anti-lock tests in the contract suite and end to end). An expired transaction is refused by the contract, so the
  lane sequence never hangs.
- **Fees**: the relayer pays in the lane's native denom.
- Configuration: `rpc_urls = [CometBFT RPC, …]`, `params = {rest = [REST gateway, …], prefix, denom, gas_price, zero_fee?}`:
  `rest` is a list like `rpc_urls` ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md), owner 2026-11-18; no single-URL form).
- Endpoints (BUILT, scaas-rpc T21): both lists are read through the crate's family clients (16 MiB, depth 64, no redirect,
  20 s a request). `build`'s REST reads (the lane's account, the simulate) fail over across `rest`
  ([CLI-RPC-0004](../clients/scaas-rpc.md#CLI-RPC-0004)): the next gateway must answer `node_info` with the configured chain id and
  a latest block at or above the height the first CometBFT endpoint last showed; an answer other than 2xx from it decides
  nothing and a refusal read while it answered requeues the job. From the first gateway only an error with gRPC code 2 or 3 (a
  refused simulate, a smart query's error) is its verdict; any other answer (503 code 14, a rate limit, a 404) fails over
  (scaas-rpc T24.3). The transaction status (REST `GetTx` and the block scan), the
  send, `op_consumed`, the lane sequence, the router's executor (kept for the process) and the signing account number (kept
  from a read outside `build`, scaas-rpc T24.14) are the first gateway's only; the
  CometBFT reads (`status`, `block`, `block_results`) are the first endpoint's, as before. Before its first read each first
  endpoint passes its identity (CLI-RPC-0003, scaas-rpc T24.8): the first gateway `node_info`'s network, the first CometBFT
  endpoint `status`'s `node_info.network`, each the configured chain id; another network answers nothing.

<a id="NET-COS-0008"></a>**NET-COS-0008** — **`contract` and `valid_until` come from the signed payload**
([NODE-LANE-0016](../node/submit-lanes.md#NODE-LANE-0016)): `relay_msg` parses the payload; a job whose JSON differs ⇒
`422 BAD_PAYLOAD` at the door and `Revert` at `build`; `op_consumed` uses `payload.contract`. SPECIFIED (as built
`relay_msg` reads them from the job JSON, `cosmos.rs:177-198`, and `build` signs for the payload's `valid_until`, refusing nothing; `op_consumed` asks `op["contract"]`,
`cosmos.rs:414-426`). Tests: a job whose JSON `valid_until` exceeds the signed one ⇒ refused; a different JSON
`contract` ⇒ refused and never a false `consumed`.

<a id="NET-COS-0010"></a>**NET-COS-0010** — **A transaction dropped from the mempool is resent**: `Unknown` for longer
than a minute while the send succeeded ⇒ resend the identical bytes (code 19 makes
it idempotent); never new bytes, never a new sequence. BUILT on branch `node-sui-epoch`, UNAUDITED;
before it `follow` resent only when the send had failed (`adapter.rs:313`), so a transaction CometBFT evicted on recheck
left the lane waiting until `valid_until + grace`.
Test: `adapter::tests::an_accepted_transaction_that_vanishes_is_sent_again`. The rule is
every family's, with one figure ([submit-lanes.md](../node/submit-lanes.md#resend-unseen)): the wait was
`params.resubmit_after_blocks` (default 5) here, a parameter that was never built.

<a id="NET-COS-0013"></a>**NET-COS-0013** — **A transaction that a block lists was executed; where that block's results
are not answered the job ends by its nonce, never `dead` and never held past a minute by the missing results**
(controller call 2026-12-26; owner: no, the owner may override; **SPECIFIED**, no code. As built `tx_status` asks
`block_results` of every block of the range that holds any transaction, `cosmos.rs` `tx_status`: an endpoint that
keeps no results stops the scan at the first such block, the one of the job or not, and the job stays `broadcast`
without end).

- The scan asks a block's results only where the block's own list (`block.data.txs`) holds the transaction's hash. A
  block that does not list it is passed without its results.
- A transaction that a block lists was executed in that block, whatever its result. From that read on its status is
  not `Unknown`, so it is not sent again ([NET-COS-0010](#NET-COS-0010)). Its job ends there when it succeeded, or
  when its sequence was used ([NET-COS-0014](#NET-COS-0014)).
- Where that block's results are answered the end is as today: `mined`, or `reverted` with the log.
- Where they are not (an error, a height the endpoint pruned or discarded, an answer without the transaction's entry),
  the job stays `broadcast` and says `RESULTS_UNREAD: block <h>` once. The results are asked again at each look for
  one minute from the first such answer, by the node's clock, the figure of the resend.
- After the minute, and once the lane's sequence has passed the transaction's and
  [NET-COS-0014](#NET-COS-0014)'s two reads show that this transaction used it (one that lost the sequence is built
  again there), the job ends by [the families' read](../node/submit-lanes.md#expiry-family-read) of its nonce at a
  height at or above the block's. Spent: `consumed` with
  `unknown: block_results of <h> not answered; sent <hash>, in block <h>`; not `mined`, since another sender's
  transaction may have spent the nonce while this one failed. Unspent: `reverted`,
  because a transaction that is in a block and moved no nonce failed in DeliverTx; it is billed the full `gas_limit ×
  gas_price`, its reason is `unknown: block_results of <h> not answered; in block <h>`, and it counts as every billed
  failure whose nonce did not move ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)). No reading of the nonce
  (the contract refuses the query, a kind without one): `consumed` with the same `unknown:`, as a followed job with no
  record of how it ended ([the holds](../node/submit-lanes.md#expiry-hold)).
- Where the nonce's read is not made (the endpoint does not answer, or answers for a lower height or for none), the
  job stays `broadcast` and is read again at the next look. No timer ends it, and no attempt is counted.
- No path of this rule ends the job `dead`: the block's list shows that the transaction was executed, the lane's
  sequence that it cannot be included again, and the nonce what it did.

Tests, each against an endpoint that answers `block` and refuses `block_results`: a block of other transactions does
not stop the scan (the job's transaction, listed two blocks later, is found); a listed transaction is not sent again,
with the resend's minute passed (zero sends); before the minute the job is `broadcast` with `RESULTS_UNREAD` and no
end; after it a spent nonce gives `consumed` with the `unknown:` and the hash, an unspent one `reverted` and billed, a
refused query `consumed`, and a failed read no end at all; results answered within the minute give `mined` or
`reverted` with the log, as before; no case reports `dead`. Mutants, each red on one of these: the results asked of
every block that holds a transaction (as built); the end taken before the minute; the nonce read at a height below the
block's; a listed transaction sent again; an unspent nonce ended `consumed`; a failed read ended.

<a id="NET-COS-0014"></a>**NET-COS-0014** — **A transaction that a block holds but that failed before its sequence was
used is not settled, and one that lost its sequence to another transaction of the lane is built again** (controller
calls 2026-12-26; owner: no, the owner may override; **BUILT**, `scaas-node/src/adapters/cosmos.rs`, UNAUDITED; the
localnet runs have not run; [as built](#ante-failure-built)). It is the Cosmos case of the common rule,
[NODE-LANE-0026](../node/submit-lanes.md#NODE-LANE-0026). A transaction that fails in the ante handler is listed in
its block, uses no sequence, and the same bytes can be included again, sent by anyone, until the lane account's
sequence moves. So a listed
transaction that did not succeed (its result a failure, or its block's results not answered,
[NET-COS-0013](#NET-COS-0013)) ends its job only after the lane account's sequence, read at a height at or above the
block's, is above the sequence `s` the transaction signs. Until then the job's state is `broadcast`, neither
`reverted` nor `dead`, and the scan goes on behind that block for the same hash, a later listing judged as the first
was. **The lane does not wait with it,** since one such job would stop the lane until a deadline that its payer chose:
this is the one case beside "one transaction in flight per lane". The lane's next job is built at the chain's standing
sequence as usual, which is `s`. Whichever of the two transactions takes `s`, the other can never land. The node
sends nothing of the job again before the pause said below.

**Which transaction used the sequence** is read from two heights, never from the sequence having passed alone, since
the lane's next transaction signs `s` too. For a listing in block `h` the lane account's sequence is read at `h − 1`
and at `h` (`abci_query` with `height`, the answer naming it; a read not made ends nothing):

- `s` at both: the transaction failed before its sequence was used. Not settled, as above.
- `s` at `h − 1`, above `s` at `h`, and block `h` lists no other transaction of the lane signed at `s`: this
  transaction used it. It was executed and failed, and its job ends by its nonce's read at or above `h` as
  NET-COS-0013 says: unspent, `reverted` and billed, with the results' log where they were answered.
- Above `s` at `h − 1`, or another transaction of the lane signed at `s` succeeded in block `h`: this one lost the
  sequence. It was never executed, it paid nothing, and its bytes can never land. Its job is neither `reverted` nor
  billed and counts against nobody. The nonce is read at or above `h`: spent, `consumed` (another sender landed the
  payment); unspent, back to `queued` with no attempt counted and built again at the standing sequence, as after any
  sequence mismatch. This holds for the earlier job when the next job's transaction took `s`, and for the next job
  when the earlier bytes took it.
- `s` at `h − 1`, above `s` at `h`, and block `h` lists two transactions of the lane signed at `s`, neither shown as a
  success (both failed, or the results are not answered): the reads do not say which of them used it. Neither job is
  `reverted`: each is settled as one that lost the sequence, and the fee that block took is the lane's cost, booked to
  no subject ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)). Where the results are answered and one of
  the two carries the SDK's wrong-sequence code (codespace `sdk`, code 32; read at the pinned release, below), that
  one lost the sequence and the other used it.

**What leaves the sequence unused, and whose it is** (controller call 2026-12-27; read at Cosmos SDK v0.53.6 and
CometBFT v0.38.21, the releases of the devnet's `wasmd` v0.61.15, and not run; a chain on another release, or with a
handler of its own, is read again). The ante handler runs on a copy of the state that is written only when the whole
handler passed. Before the sequence is raised it checks the gas limit against the block's maximum (`sdk` 41), a
timeout the node does not sign and the memo (`sdk` 12), meters the transaction's size, takes the fee (`sdk` 5), reads
the key, and compares the sequence (`sdk` 32) before it verifies the signature (`sdk` 4); out of gas in any of them
is `sdk` 11. After it only IBC's check of a redundant relay runs. The order decides nothing: a failure anywhere in
the handler drops all of it, so no fee is paid, no sequence is raised, and the result carries no event. A failure
before the handler leaves the same (`sdk` 11, no block gas left to run the transaction). A failure of the messages
comes after the handler's write: the sequence is raised, the fee is paid, and the result carries the handler's events
(`tx` with `fee` and `acc_seq`). **Codespace and code do not tell the two sides apart:** `sdk` 11 (out of gas) and
`sdk` 5 (insufficient funds) come from both. So the two heights above decide and never the code. A second sign
(BUILT, for where that state is kept no more): where the block's results are answered, a failed result that carries
the handler's events passed the handler and has used its sequence, whatever state the endpoint still keeps; a result without events shows nothing by itself, since a
chain's own handler may emit none. Of a failure that left the sequence unused:

- `sdk` 32 is raised in one place: the account's sequence was not `s` when the transaction ran. It is the slot's
  own. It does not say on which side: with the sequence above `s` the bytes can never land, and the job lost the
  sequence; with it at or below `s` they still can, and the job is not settled.
- `sdk` 5 is the fee: the lane account's balance did not cover the fee that the bytes sign, and nothing else in or
  before the handler raises it. It is the balance kind of the common rule, the lane's by what the chain itself
  computed, and holds that job alone until the lane's balance covers the fee (BUILT: the bank's
  balance of the lane account at the head, in the denom of its fee).
- Any other is the chain's or the lane's and no job's. A block holds a transaction only after a node's `CheckTx` ran
  the same handler on the same bytes: what a job's fields move, the size and the gas of the bytes, is refused
  there, at the send, and what fails at delivery is what moved in between (the block's gas, a parameter of the
  chain, the lane's account) or what a proposer listed unchecked. Where the application has a mempool of its own,
  the SDK's default proposal handlers run the handler on each transaction of a proposal and keep such a one out of
  a block; `wasmd` sets none, so there a block can list it.

On a node that does not keep invalid transactions in its cache (CometBFT's default) the same bytes can be sent and
listed again. Tests, on the localnet: a transaction that passes `CheckTx` and fails in the handler at delivery, once
by the sequence and once by the fee's balance, carries no event, pays no fee and leaves the sequence; one whose
messages run out of gas carries `tx` events, pays its fee and has raised the sequence, under the same code 11.

**Before a nonce's read ends a job** the scan has covered every block up to the height of that read: a later listing
of the same hash that succeeded is `mined`, and the nonce alone would call it `consumed`. **At most two unsettled jobs
a lane, and no lane stops for a payer's deadline** (controller calls 2026-12-26; review row ALL-8). When the next
job's transaction too is listed with the sequence unused, the cause is the lane's (its balance for the fee, its key,
the chain's id) or the chain's, and no job's: the lane claims no third job, under an error of its own that comes with
the code. After a pause it builds the older unsettled job again at the standing sequence, in place of a third job, and
again a pause later while the sequence stands; a lane whose one unsettled job has no next job behind it does the same
with that job. It is the same sequence and the same nonce, so at most one transaction of the job lands. Built with the
same fields the bytes are the same bytes, and that is allowed here: what the rule refuses is a resend with no pause.
The job keeps every hash it was sent under and the scan looks for each. A rebuild counts no attempt of the job; what
it costs is the lane's, metered by the breaker and booked to no subject. The pause is a setting of the lane with a
default of 60 s (its name comes with the code). The rebuilds end when the job is settled, and at the latest at the
read at its own deadline ([the families' read](../node/submit-lanes.md#expiry-family-read)): past it the contract
refuses the bytes, so nothing of the job can execute. **Not billed, to be shown:** a failure before the sequence was
used should have paid no fee, the ante handler's writes being dropped as a whole, so it is not billed and counts
nothing ([NODE-LANE-0014](../node/submit-lanes.md#NODE-LANE-0014),
[NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)); that is read from the Cosmos SDK and not run, and the
localnet test `an_ante_failure_in_a_block_pays_no_fee` (the lane account's balance and sequence before and after such
a block) decides it before the code relies on it. Tests: a block lists the transaction with a failed result while the
lane's sequence equals the transaction's: `broadcast`, no end, and the lane's next job is built at that sequence; the
next job takes the sequence and the first job's nonce is unused: the first job is back in the queue, unbilled, and
lands at a later sequence, never `reverted` (`a_listed_failure_that_lost_its_sequence_is_built_again`); the first
job's bytes take the sequence after the next job was sent: the next job is built again, never `reverted`; two of the
lane's transactions at one sequence in one block, neither a success: neither `reverted`; a later listing of the same
hash succeeds below the sequence read's height: `mined`, not `consumed`; the next job's transaction too is listed with
the sequence unused: no third job is claimed, and after the pause the older job is built again and lands once the lane
can pay; with no next job the one unsettled job is built again after the pause, never before it, and is `broadcast`
until then; a failure alone at its sequence in the block where the sequence moved: `reverted` and billed at once, as
before; the sequence read failing: no end; the node sends nothing of an unsettled job again before the pause. Mutants:
every failure in a block final (as built); the sequence having passed read as used by this transaction; the lane
waiting for the unsettled job; a rebuild with no pause; a lane with two unsettled jobs stopped until a deadline; the
scan stopped at the first listing; the sequence read below the block's height; the nonce's end taken before the scan
reached the read's height; a third job claimed; an unused sequence billed.

<a id="ante-failure-built"></a>**As built** (branch `node-final-failure`; UNAUDITED). What the text above leaves open:

- Of a failure that left the sequence unused, `sdk` 32 is the slot's own and `sdk` 5 the lane's balance: the job waits by
  itself until the balance covers the fee its bytes sign. Any other is the chain's: a node's `CheckTx` ran the same
  handler on the same bytes before a block held them.
- Where the endpoint keeps the state one block below or at the listing no more, the handler's events (`tx` with `fee`
  and with `acc_seq`) say that the transaction used its sequence. Without them the head's sequence decides: not above
  the transaction's, it was never used; above it, nothing tells by which transaction, and the job is settled as one
  that lost it.
- The lane's balance is now read every 15 s as on other families, so `min_relayer_balance` and the balance metric work on
  a Cosmos lane; before, both were ignored there without a word.
- A look covers 50 blocks. While blocks are left to look at the job is pending, and no mark ends it.
- A kind with no mark is built again only where every block since its send was looked at: a restart, or a block the
  endpoint keeps no more, ends that.
- A block whose results are not answered still leaves the status unread, asked again:
  [NET-COS-0013](#NET-COS-0013) is not built.
- A send refused at `CheckTx` keeps no hash: the bytes go to one endpoint only.

<a id="NET-COS-0006"></a>**NET-COS-0006** — **Subject-caused grief after simulation is metered, and throttled where the
nonce did not move, not excluded; the DEX re-reads both legs' nonces before settling.** A subject is an x/auth account and can send its own
transactions: between `simulate` and inclusion it can `Transfer` its whole balance (`token/src/lib.rs:126-130`), or
`Relay` the same payload itself, or send a `revoke` on the same `(from, lane)` (an empty `relayer` lets anyone send,
`token/src/lib.rs:191`) — the lane's transaction then fails in DeliverTx and pays the full fee; a new lane per request
makes it repeatable at no cost to the subject (no relayer fee off EVM).

Node: the failed DeliverTx fee feeds the breaker ([NODE-LANE-0013](../node/submit-lanes.md#NODE-LANE-0013)) and a billed
failure whose nonce did not move counts
against the payload's `from` ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)); a `Relay` of the same payload
by someone else, or a `revoke` on the same
`(from, lane)`, spends the nonce: that outcome is `consumed` and counts nothing, the lane bears it. DEX: right before signing `Settle`, re-read `Nonce{owner, lane}` of **both** legs
on both tokens; a consumed nonce ⇒ drop the pair, do not send. Residual, stated: by a balance drain each new `from` can cost a lane up to 3 failed transactions per 24 h before
throttling; by a spent nonce, no count: only the operator's gas budget, where one is set, bounds it (NODE-LANE-0015). Tests: a subject empties its balance after simulation ⇒ the failed
transaction counts in `subject_grief`; the third time in 24 h ⇒ only one live job; a maker revokes before settle ⇒
nothing sent; the same payload relayed first by another sender ⇒ `consumed`, 0 in `subject_grief`. SPECIFIED (as built the runner only reports a revert, `adapter.rs:280-291`; the breaker meters only
mined fees, `adapter.rs:270-276`; `Settle` is open, `dex/src/lib.rs:145`).

Node-wide rules apply as written: billed failures metered, CheckTx/DeliverTx classes, grief per `from`, local
signature verification on the mesh ([NODE-MESH-0016](../node/mesh.md#NODE-MESH-0016): ADR-036 secp256k1 or passkey before
any `simulate`; as built `mesh/digest.rs:205-225` checks domain, network and contract but no signature, so every peer
pays one REST `simulate` per garbage intent), signed fields from the payload. Cosmos has no value out beyond fees and
no lane-paid deposits (both 0).

## 7. Finality and events

<a id="finality"></a>

CometBFT is final at once: `final_head` = the newest block (`/status`). `events(from,to)` reads `block_results` per
block (stored at commit; **not** `tx_search`, because the tx indexer runs asynchronously after commit, so the newest
block may not be indexed yet and an event would be missed forever) and `block` only for blocks with our events
(`tx_hash = sha256(tx bytes)`), filtered by the registered tokens (node store, in bech32; formerly the client's `node_config.tokens`; an empty list never advances
the cursor, [NET-ALL-0006](README.md#NET-ALL-0006)), normalised to `{event, contract, block_number, block_hash, tx_hash,
log_index, from, to, amount, entry_ref, digest}`; `log_index` = the event's position in the transaction, so
`(tx_hash, log_index)` is unique. Event attributes: CometBFT < 0.38 returns base64, detected through
`_contract_address` (wasmd always sets it) and decoded. Quorum: head and events are agreed across the configured
`quorum` endpoints (`status` + `block` at the minimum height and the tx events of the range) — SPECIFIED; as built a
single trusted RPC.

## 8. Deploy

<a id="deploy"></a>

<a id="NET-COS-0007"></a>**NET-COS-0007** — **Cosmos contract addresses differ between chains, contracts are instantiated
without an admin, and duplicate chain ids are refused.** New deployments use `instantiate2` with salt
`sha256("scaas.cosmos.salt.v1" ‖ chain_id ‖ genesis_hash)` (the deploy script reads the genesis hash from RPC), so
the payload's `contract` is unique per chain even when chain ids collide; contracts are instantiated `--no-admin`
(no migrate admin on a contract that holds value, [CTR-GEN-0002](../contracts/README.md#CTR-GEN-0002)) and the deploy gate
fails if the admin is not empty ([deploy gate](README.md#deploy-gate)); the node records `chain_uid`
([NET-ALL-0022](README.md#NET-ALL-0022)) and refuses two Cosmos chains with the same chain id in its store. Payload v1 is
unchanged. Deploy tooling is PLANNED (`deploy.sh` exits 2 for Cosmos); older classic `instantiate` deployments rely on
the node's duplicate-chain-id refusal. Tests: the deploy script yields different addresses on two devnets with the
same chain id and different genesis; the node refuses a duplicate chain id.

**Formatted build (2026-11-18).** The contracts' Rust was formatted (rustfmt, code-format plan F1); panic locations
moved, so `scaas_mandate.wasm`, `scaas_relayfee.wasm` and `scaas_token.wasm` from `build-wasm.sh` differ from the
earlier build (`scaas_dex.wasm`, `scaas_relayexec.wasm` unchanged); no hash of them is pinned. The next redeploy carries
the formatted build.

## 9. Conformance

<a id="conformance"></a>

One fixed payload and a test secp256k1 key: the client verifier, the contracts (`cw-multi-test`) and the Rust adapter
all assert the same `digest`, ADR-036 doc bytes and bech32 address. Self-review findings designed in: no global
`pay_ref` lock (test: a `Pay` with the same `pay_ref` before the relay); `block_results`, not `tx_search`; only
65-byte passkey keys; a payload expiring within one block passes simulation and then `reverted` (accepted: fail-safe,
the payer signs again); wasmvm 3 refuses the bulk-memory feature that Rust ≥ 1.87 emits, so `build-wasm.sh` lowers it
with binaryen and checks MVP.

## <a id="limitations"></a>10. Limitations

<a id="limitations"></a>

- No key rotation or guardian ([NET-ALL-0005](README.md#NET-ALL-0005)); a passkey account contract is a design task.
- Single-provider finality as built (SPECIFIED quorum above).
- <a id="NET-COS-0001"></a>**NET-COS-0001** — **IBC token transfers (ICS-20) and interchain accounts (ICS-27) are an open
  owner requirement.** Not specified; ICS-29 relayer fees out of scope. Status `open`.
- Confidential payments: CosmWasm 2+ has native `bls12_381_pairing_equality` and BLS12-381 G1/G2 operations but no
  bn254; a Bulletproofs verifier compiled to wasm runs but costs much gas (point multiplication in pure wasm).
  Technically feasible for the BLS12-381 variant with a matching prover; not built (confidential payments are
  EVM-first).

## <a id="paymeta-relayfee"></a>Pay-meta and relay fee (metatx split)

Spec `docs/superpowers/specs/2026-10-27-metatx-split-design.md` §6.2 / §7.2; rules [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026) and [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027); decisions CTR-MTX-0026 / -0027 (commit per family below). Status BUILT unless a line says owed.

- **Pay-meta.** Token `ExecuteMsg::RelayPayMeta { payload, auth, salt, meta }`: verify, `op == "pay"`, `pay_ref == metaPayId`,
  `lane == payLane(pay_ref)`, `nonce == 0`, then `relay`'s pay arm; event `payment_meta` before `payment_settled`. Lanes are
  per payer already (`NONCES[(from, lane)]`).
- **Repeat payments of one `pay_ref`** (PLANNED, round `ua-cosmos`; owner 2026-12-16, owner: yes; re-review 7, PR-25; re-review 8, O:PR-28, O:PR-29). `RelayPayMeta` accepts, beside `lane == payLane(pay_ref)`, a further payment on another lane at nonce 0 ([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)), so a payer may pay one `pay-request` several times; the first payment stays on `payLane(pay_ref)` at nonce 0, as built, and the round sets the family's chain-profile capability `pay_meta_any_lane`. Until then a second payment of one `pay_ref` is refused on chain. The change covers the contract, the node's Cosmos adapter (its pay-meta shape check) and the `clientkeys` and `ua-rs` builders. Test: a second-payment fixture, two payments of one `pay_ref`, the first on `payLane(pay_ref)` and the second on another lane, both at nonce 0 and both settled, beside one signed payment resent, settled once.
- **Relay fee.** Contracts `relayfee` (router) and `relayexec` (executor). `Relay { target, msg, token, payload, auth }`:
  `ref = keccak256("scaas.relayfee" ‖ chain id ‖ target ‖ keccak256(msg))`, no salt (the signature and nonce of a SCaaS
  fee-less entry live inside `msg`). Messages in order: executor `Exec`, token `Relay`, in open mode token `Transfer` to the
  sender; any failure reverts all. Entries authorised by `info.sender` (mandate `Revoke` / `Withdraw`, DEX admin) fail through
  the router, so nothing is paid. Re-entry into the router is refused by a stored flag.
- **No admin (client check).** The router refuses `Relay` while it has an admin (`relayfee: the router has an admin`): a
  migrated router is the bound relayer of every payment signed to it and could settle one without the call. Deploy with
  `--no-admin`; a client checks `ContractInfo.admin == None` of the router before signing `relayer = router`.
- Event `relay_fee_paid` (`ref, target, token, payer, payee, amount`) is the router's own and exists only on success.
- **Owed.** Gas of `Relay` and of the executor on a wasmd localnet (cw-multi-test has no gas): measure in the e2e run
  (TODO.md). Node config `params.relay_fee = { router }`; the fee settings in the fee file ([NODE-JOB-0037](../node/job-api.md#NODE-JOB-0037); no conversion on Cosmos).
- Commits: T12 `9dfcc559`, fix 1 `47c926d6`.

<a id="bls12381-multi"></a>**`bls12381-multi` (`0x0121`) — PLANNED** in the `ua-cosmos` round: the family must support it
([ARCH-POS-0018](../decisions/ARCH-POS-0018.md), [CTR-UA-0054](../contracts/accounts.md#CTR-UA-0054)): its BLS12-381 host functions where
present, else software, with the same checks (subgroup, infinity, the minimal form on stored paths) and the 64-member cap; the
round measures its path and brings infeasibility to the owner with numbers.
