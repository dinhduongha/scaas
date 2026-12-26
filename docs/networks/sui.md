# Sui (Move)

Common rules for every family: [networks/README](README.md). Status: Move package, adapter and client verifier
**BUILT** (Move at `smartcontracts/move/sui/`, package `scaas`, edition 2024, Sui 1.85; adapter
`scaas-node/src/adapters/sui.rs`); items marked SPECIFIED are normative and not yet in code.

**Contents**

1. [Overview](#1-overview)
2. [Objects](#objects)
3. [Payload](#3-payload)
4. [Signatures](#4-signatures)
5. [Keys](#5-keys)
6. [Lanes](#6-lanes)
7. [Mandate](#7-mandate)
8. [DEX](#8-dex)
9. [Relayer](#9-relayer)
10. [Finality and events](#10-finality-and-events)
11. [Deploy](#11-deploy)
12. [Client key verification](#12-client-key-verification)
13. [Conformance](#13-conformance)
14. [Limitations](#limitations)

## 1. Overview

<a id="overview"></a><a id="NET-SUI-0001"></a>**NET-SUI-0001** — **Sui = a shared `Account<T>` per subject holding the
balance, signed through `signPersonalMessage`; DEX settlement is two signed legs.** The subject's balance sits in a
shared object of our package (owned coins on Sui cannot be spent by anyone else, so funds a subject pays by meta-tx
must be inside `Account<T>`); contention is limited to one subject. The subject signs the readable personal message
of [NET-ALL-0023](README.md#NET-ALL-0023) (built: `signPersonalMessage(BCS(MetaOp))`); Move recomputes the digest
`blake2b256([3,0,0] ‖ bcs(vector<u8>))` and
verifies ed25519, secp256k1 (`secp256k1_verify(hash=SHA256)`), secp256r1 or a passkey; the domain is the network
string set in the root config plus `object::id(account)`. A relayer lane sends a PTB calling
`meta::relay_pay<T>` with its own gas coin. **Sponsored transactions** (dual signature, the sponsor owns `GasData`) are used only for transactions
the subject sends itself (deposits, creating a mandate) — a seam, never as the gas mechanism of a meta operation. Keys
move to a per-subject `Keys` object ([NET-SUI-0002](#NET-SUI-0002)).

## <a id="objects"></a>2. Objects

<a id="objects"></a>

| Object | Kind | Created by | Role |
|---|---|---|---|
| `meta::Root` | shared, one | `init` | holds `network` (string, set **once** with `AdminCap`); parent of every `Registry<T>` |
| `meta::AdminCap` | owned (`key`, no `store`) | `init` → publisher | `set_network` once, create `Dex`, list DEX markets; production publishes from a Sui multisig address; the `UpgradeCap` is destroyed in the deploy run ([NET-SUI-0015](#NET-SUI-0015)), so `AdminCap` cannot upgrade code |
| `meta::Registry<T>` | shared, **derived** from `Root` with key `TypeName(T)` | anyone calls `new_registry<T>` (once per T) | the client's "token": a token address = the `Registry<T>` id; every event carries it as `contract` |
| `meta::Account<T>` | shared, **derived** from `Registry<T>` with key `owner: address` | `open` / `open_passkey` | one subject's `Balance<T>`, ≤ 8 keys, ≤ 8 WebAuthn origins, guardian, lane table |
| `mandate::Mandate<T>` | shared | the subject (native tx) | as `MandateWallet` |
| `dex::Dex` | shared | `AdminCap` | parent of the `Market`s (admin only) |
| `dex::Market` | shared, **derived** from `Dex` per type pair | `AdminCap` (`list_market`) | fees, `filled`, `min_nonce` of ONE market |

```mermaid
flowchart TD
    AC["AdminCap (owned)"] -->|"set_network once"| RT["meta::Root (shared, one)"]
    RT -->|"derived by TypeName(T), anyone: new_registry"| RG["meta::Registry&lt;T&gt; (shared)"]
    RG -->|"derived by owner address: open"| AX["meta::Account&lt;T&gt; (shared)"]
    AC -->|creates| DX["dex::Dex (shared)"]
    DX -->|"derived per type pair: list_market"| MK["dex::Market (shared)"]
    MD["mandate::Mandate&lt;T&gt; (shared)"] -.->|"take / put (package only)"| AX
    DX -.->|"take / put (package only)"| AX
```

<a id="NET-SUI-0003"></a>**NET-SUI-0003** — **`Account<T>` and `Registry<T>` are derived objects.** The id of
`Account<T>` = `derive_address(registry_id, owner)` =
`blake2b256(0xf0 ‖ registry ‖ u64le(32) ‖ owner ‖ bcs(TypeTag 0x2::derived_object::DerivedObjectKey<address>))`. So (1)
the client and the relayer compute the id **without RPC** from the registry id and the payer address; (2) `claim`
refuses a second derivation, so the chain itself enforces **one account per (subject, coin type)** — nobody can open
a decoy account to trap funds, and no separate mapping table is needed; (3) `Registry<T>` derives from `Root` by
`TypeName`, so there is one registry per coin type and nobody can create a second one to split accounts. Cross
vectors: Move tests, the client verifier and Rust compute the same id. BUILT.

Token operations (`scaas::meta`): `relay_pay<T>(account, op fields…, auth, clock, ctx)` checks `op = pay`, domain,
expiry, relayer, lane/nonce and signature, `amount > 0` and sufficient balance; transfers `Coin<T>` to `to`; emits
`MetaTransactionExecuted { contract: registry, account, from, digest, lane, nonce }` then
`PaymentSettled { contract: registry, from, to, amount, pay_ref }`. There is no allowance: balances change only through
`public(package)` functions (`take`, `put`) callable only by `mandate`/`dex` of the same package — "the only spender is
a contract" at module level ([CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)).

Funds **leave** an account always as `Coin<T>` transferred straight to the receiving address
(`transfer::public_transfer`), usable at once by an ordinary Sui wallet. `deposit<T>(account, coin)`: anyone can fund.
Withdrawal: the owner signs `pay` with `to` = itself.

## 3. Payload

<a id="payload"></a>

<a id="NET-SUI-0018"></a>**NET-SUI-0018** — **Target: `MetaCall`/`MetaTransfer` in BCS and `mtx_` entries**
([NET-ALL-0026](README.md#NET-ALL-0026)–[NET-ALL-0029](README.md#NET-ALL-0029); owner 2026-10-08). Status: **SPECIFIED**. Both
kinds are BCS structs (domains `b"scaas.metacall.v1"`, `b"scaas.metatransfer.v1"`, `network` = `Root.network`) signed
with `sui:signPersonalMessage` as the readable text of [NET-ALL-0023](README.md#NET-ALL-0023); `scaas::metacall::verify` is
`public`. Entries: `relay_pay<T>` → `mtx_pay<T>` (+ `mtx_transfer<T>`, `mtx_execute_transfer<T>`; a batch is one PTB);
`manage` + `KeyOp` → `mtx_add_key`, `mtx_remove_key`, `mtx_add_origin`, `mtx_remove_origin`, `mtx_set_guardian`,
`mtx_cancel_recovery`; `forward_signed` + `ForwardOp` → `mtx_forward`; mandate `pay<T>` → `mtx_mandate_pay<T>`,
`revoke_with_sig` → `mtx_revoke`; DEX `settle`, `cancel`, `invalidate_nonces` → `mtx_settle`, `mtx_cancel`,
`mtx_invalidate_nonces` (order structs unchanged). Owner-native calls (mandate creation, `withdraw`, `set_payee`, the
owner's `revoke`) and recovery keep their names. A fresh immutable package ([NET-SUI-0015](#NET-SUI-0015)). The `MetaOp`,
`KeyOp`, `ForwardOp` and entry text on this page is **Transitional (BUILT)**.

```move
public struct MetaOp has copy, drop {
    domain: vector<u8>,     // b"scaas.metaop.v1"
    network: vector<u8>,    // = Root.network at open, copied into Account (e.g. b"localnet", b"mainnet")
    contract: address,      // object id of Account<T> (pay) / Mandate<T> (mandate_pay, revoke)
    op: u8,                 // 0 pay · 1 trade (reserved) · 2 mandate_pay · 3 revoke
    from: address,          // owner of the funds (Account.owner / Mandate.owner)
    to: address,            // receiver (revoke: @0x0)
    amount: u128,           // ≤ u64::MAX (Sui Coin is u64)
    pay_ref: vector<u8>,    // 32 bytes — the client's entryRef
    lane: vector<u8>,       // 32 bytes — random lane per entryRef
    nonce: u64,             // nonce within the lane (client: 0)
    valid_until: u64,       // unix seconds; compared with Clock (ms / 1000)
    relayer: address,       // @0x0 = any relayer; non-zero = only ctx.sender()
    extra: vector<u8>,      // 32 bytes — H(op-specific parameters) or 32 zero bytes
}
```

- **Signed message** as built = `bcs(MetaOp)`, signed with Wallet Standard **`sui:signPersonalMessage`**; the
  signature is over the **digest** `blake2b256([3,0,0] ‖ bcs(vector<u8>)(msg))` (intent PersonalMessage, V0, app Sui;
  `bcs(vector<u8>)` = ULEB128(length) ‖ bytes). Move rebuilds `bcs::to_bytes(&op)` from typed arguments (never raw
  bytes), so a relayer cannot change a field and keep the signature valid. The target form is the readable text of
  [NET-ALL-0023](README.md#NET-ALL-0023) rebuilt on chain from the same fields.
- The **`digest`** is the op key: emitted in `MetaTransactionExecuted.digest`, used by the client to book the signed op,
  and the passkey challenge.
- **Domain separation:** `network` (differs between mainnet/testnet/localnet) + `contract` = an object id (never equal
  between two objects, even across networks, since ids derive from transaction digests) + `op` ⇒ no replay across
  contracts, networks or op kinds. Expiry: `clock.timestamp_ms() / 1000 <= valid_until`. Replay: `lanes[lane] == nonce`
  then increment (pay); `pay_ref` once (mandate).

## 4. Signatures

<a id="signatures"></a>

`auth::Auth { sig, authenticator_data, client_data_json }`, by Sui flag:

| Flag | Scheme | Address | Move check |
|---|---|---|---|
| 0 | ed25519 (Sui wallets; our seed key `m/44'/784'/i'/0'/0'`) | `blake2b256(0x00 ‖ pk32)` | `ed25519_verify(sig64, pk, digest)` |
| 1 | secp256k1 | `blake2b256(0x01 ‖ pk33)` | `secp256k1_verify(sig64, pk, digest, SHA256)` — Sui wallets sign the SHA-256 of the blake2b digest |
| 2 | secp256r1 | `blake2b256(0x02 ‖ pk33)` | `secp256r1_verify(sig64, pk, digest, SHA256)` |
| 6 | WebAuthn passkey | `blake2b256(0x06 ‖ pk33)` — Sui's own passkey address | below |

Wallet facts (`MystenLabs/sui` `crates/sui-types/src/crypto.rs`, `MystenLabs/fastcrypto`): intent bytes
`[0x03, 0x00, 0x00]` (`IntentScope::PersonalMessage = 3`, `IntentVersion::V0 = 0`, `AppId::Sui = 0`); BCS
`PersonalMessage { message: Vec<u8> }` = `ULEB128(length) || message_bytes`; digest = 32-byte Blake2b-256 of
`[0x03, 0x00, 0x00] ‖ ULEB128(len) ‖ message`. Returned signatures are base64 `flag || signature || public_key`:
Ed25519 (`flag = 0x00`) 1 + 64 + 32 = **97 bytes**; Secp256k1 (`flag = 0x01`) 1 + 64 compact (`r ‖ s`) + 33 compressed =
**98 bytes**. The secp256k1 signature is over **`sha256(blake2b_digest)`** = `SHA-256(blake2b_digest)` (`fastcrypto::secp256k1::Secp256k1KeyPair`
signs with `DefaultHash = Sha256`), which is why Move uses hash flag 1 (`HASH_SHA256: u8 = 1`; 0 = KECCAK256):

```move
module my_pkg::verifier {
use sui::ed25519; use sui::ecdsa_k1; use sui::address; use sui::hash;
const HASH_SHA256: u8 = 1; // 0 = KECCAK256, 1 = SHA256
public fun verify(flag: u8, sig: vector<u8>, pk: vector<u8>, blake2b_digest: vector<u8>, expected_signer: address): bool {
    let mut pk_buf = vector[flag];
    vector::append(&mut pk_buf, pk);
    let derived_addr = address::from_bytes(hash::blake2b256(&pk_buf));   // address = blake2b256(flag || pk)
    assert!(derived_addr == expected_signer, 100);
    if (flag == 0) { ed25519::ed25519_verify(&sig, &pk, &blake2b_digest) }
    else if (flag == 1) { ecdsa_k1::secp256k1_verify(&sig, &pk, &blake2b_digest, HASH_SHA256) }
    else { false }
}
}
```

Every ECDSA check enforces `s ≤ n/2` in Move (not relying on the native). Wallet signatures arrive in Sui's serialized
form (`flag ‖ sig ‖ pk`, base64; passkey: `0x06 ‖ bcs(PasskeyAuthenticator{authenticator_data, client_data_json,
user_signature = 0x02‖sig64‖pk33})` — Sui's native passkey format, so a Sui passkey wallet and our passkey signer
produce the same bytes). The relayer splits it into `Auth`; the public key is taken from the `Account`, never from the
signature (`parse_signature`, `sui.rs:199`, still requires and forwards a pk — harmless, Move does not use it to
decide). Connectors refuse zkLogin and multisig accounts (keys not 32/33 bytes, or a flag other than 0/1/2/6).

<a id="passkey"></a>

**Passkey** (common rule [NET-ALL-0004](README.md#NET-ALL-0004)): challenge = base64url(**digest**) without padding; Move
checks that `client_data_json` contains `"type":"webauthn.get"`, `"challenge":"<b64url(digest)>"` and a registered
origin; `authenticator_data[0..32] == rp_id_hash` registered; flags `authenticator_data[32] & 0x05 == 0x05` (UP + UV);
low-s; `secp256r1_verify(sig, pk, authenticator_data ‖ sha256(client_data_json), SHA256)`. Strict grammar, exact
origin and the `crossOrigin`/`topOrigin` refusal: SPECIFIED. Merkle batching is not on Sui (one signature per op); a
seam.

<a id="NET-SUI-0004"></a>**NET-SUI-0004** — **`open_passkey` requires an assertion; origin and rpIdHash come from that
assertion.** A plain `open` (flags 0/1/2) needs no signature — its only parameter is the pk and the address must
equal its hash. A passkey also carries `rp_id_hash`/`origin`: if anyone could set them, an attacker could pre-open the
account for a victim's pk with a wrong origin, and the (unique, derived) account could never sign, trapping deposits.
So `open_passkey(registry, pk33, auth)` requires an assertion over the challenge
`blake2b256("scaas.open.v1" ‖ registry_id ‖ pk33)`; `rp_id_hash` = the first 32 bytes of `authenticatorData`, and the
`origin` is read from **that assertion's** `client_data_json`. BUILT.

## 5. Keys

<a id="keys"></a>

<a id="NET-SUI-0005"></a>**NET-SUI-0005** — **A Sui account has many keys, many origins and a guardian with delayed
recovery.** `owner` (and the derived id) is the **first** key's address and never changes; `keys` (≤ 8) are the keys
that can sign now; `origins` (≤ 8, including `android:apk-key-hash:…`) are the accepted WebAuthn origins.
`manage(action…)` signs `KeyOp{domain=b"scaas.keyop.v1", network, account, action, scheme, public_key, rp_id_hash,
origin, guardian, nonce = key_nonce, valid_until}` with **one current key**: add/remove a key, add/remove an origin,
set the guardian, cancel a recovery — one action per call. Never zero keys; an account with a passkey never has zero
origins. Recovery as the EVM `SmartKeyAccount`: the guardian (native tx) calls `start_recovery(key)`, then
`finish_recovery` after `RECOVERY_DELAY` = 172 800 s (2 days); a current key can cancel. BUILT per `Account<T>`. The
`owner` is an **identity**, not a receiving address. Client verification is [NET-SUI-0016](#key-verification).

<a id="NET-SUI-0002"></a>**NET-SUI-0002** — **Sui keys belong to the subject, not to a coin type.** A shared `Keys` object
per subject (owner, keys, origins, guardian, recovery, `key_nonce`, policy) is created by the first `open`; every
`Account<T>` stores its `Keys` id; `verify_by`, `manage` and recovery take `&Keys`; `dex::cancel` and
`invalidate_nonces` take the maker's `&Keys` (`order.maker == keys.owner`; today `dex::cancel/invalidate_nonces` accept
any account). Why: as built keys live in each
`Account<T>` (`meta.move:93-105`), so rotating a key on one coin type leaves the old key alive on another, and
`dex::cancel`/`invalidate_nonces` accept any `Account<X>` of the maker (`dex.move:275-294`). A struct-layout change is
a fresh package publish, and every publish is fresh and immutable anyway ([NET-SUI-0015](#NET-SUI-0015)). SPECIFIED.
Tests: rotate a key on `Keys` ⇒ the old key fails on `Account<USDC>` and `Account<SUI>` and cannot cancel orders on any
market. The `Keys.policy` bit `POLICY_PASSKEY_FOR_VALUE` is defined in [NET-ALL-0023](README.md#NET-ALL-0023).

<a id="NET-SUI-0011"></a>**NET-SUI-0011** — **`forward` never returns to a removed key.** Anyone may call
`receive<T>(account, Receiving<Coin<T>>)` to pull a coin sent straight to the account id into the balance, and
`forward<T, O>` sends objects of other types to `owner`. Permissionless `forward<T, O>` works only while the first key
(`owner`) is still in `keys`; otherwise it aborts `EOwnerKeyRemoved`, and `forward_signed<T, O>(account, r, to, auth)`
with `ForwardOp{domain=b"scaas.forward.v1", network, account, object, to, nonce = key_nonce, valid_until}` signed by a
current key is used. Why: as built `owner` never changes and `forward` is permissionless (`meta.move:257-261`), so
after the owner removes a leaked first key (the main reason for key removal and recovery), anyone can forward objects
sent to the account id (e.g. a `Coin<U>` of another type) to the leaked key's address. `Mandate.forward`
(`mandate.move:118-120`) is not affected: a mandate's owner is the native address that created it. SPECIFIED. Move
tests: remove the first key ⇒ `forward` aborts; `forward_signed` with a current key ⇒ sent to the right `to`.

## 6. Lanes

<a id="lanes"></a><a id="NET-SUI-0012"></a>**NET-SUI-0012** — **The Sui lane table is pruned under an on-chain horizon,
and the storage rebate returns to the lane.** The lane table stores `{nonce, valid_until}` (the highest executed);
`relay_pay` refuses `valid_until > now + LANE_HORIZON_S` (30 days) on chain; permissionless `prune(account, lanes)`
deletes entries when `now > valid_until + LANE_HORIZON_S`, with the storage rebate to the sender of the `prune`
transaction (the node collects it with its lanes, [NODE-LANE-0018](../node/submit-lanes.md#NODE-LANE-0018)). Two ops
replacing each other on one lane/nonce signed more than `LANE_HORIZON_S` apart are the client's obligation (the client
signs one op per lane; [NET-ALL-0001](README.md#NET-ALL-0001)). Why: as built there is no `prune` in
`smartcontracts/move/sui/sources`; every lane is one dynamic field (`meta.move:285-287`) whose storage fee the lane
pays and never recovers. SPECIFIED. Move tests: prune before the horizon aborts; after it deletes and rebates;
`valid_until` beyond the horizon is refused.

## 7. Mandate

<a id="mandate"></a>

`create<T>(registry, coin, delegate_scheme, delegate_pk, max_per_payment, max_per_period, period_s, expiry_s, payees,
clock, ctx)`: the owner (`ctx.sender()`) sends a native transaction — on Sui a subject has **no account sequence**
(only gas-coin versions), so the owner's transaction locks no other contract. Owner operations: `deposit`,
`withdraw`, `set_payee`, `revoke` (check `ctx.sender() == owner`). `pay<T>(mandate, op fields…, auth, clock, ctx)`: the
delegate signs `MetaOp{op: mandate_pay, contract: mandate_id, from: owner}`; checks mandate expiry, signature expiry,
payee, per-payment and per-period caps (reset when the period ends), `pay_ref` once; emits
`PaymentSettled{contract: registry,…}` + `PaidUnderMandate`. `revoke_with_sig`: the delegate signs
`MetaOp{op: revoke}` (the platform's kill switch, as `revokeWithSig`).

## 8. DEX

<a id="dex"></a>

`Order` (BCS, signed as a personal message like `MetaOp`): `domain=b"scaas.order.v1", network, market (Market id),
maker, taker (@0x0 = any), sell_type, buy_type (ASCII of type_name::with_defining_ids), sell_amount: u64, buy_amount:
u64, nonce: u128, expiry: u64 (seconds), max_fee_ppm: u32, flags: u8 (bit0 FOK, bit1 IOC), relayer`; order hash = the
personal-message digest. `settle<A,B>(market, maker_sell: &mut Account<A>, maker_buy: &mut Account<B>, taker_sell: &mut
Account<B>, taker_buy: &mut Account<A>, maker: Order, maker_auth, taker: Order, taker_auth, maker_fill, taker_fill, ref,
clock, ctx)` checks flags, expiry, `nonce >= min_nonce[maker]`, relayer, taker, signature (key of `maker_sell.owner`),
cross-matching tokens (by type, enforced by generics), distinct parties, a listed market; `fill > 0`,
`filled + fill <= sell_amount`, FOK; cross-multiplied price on u128; fee `ppm <= max_fee_ppm`, cap 10 000 ppm (1 %)
checked at `set_market`.

Funds move account → account (the fee recipient receives a `Coin`); IOC closes the remainder.
Events `OrderFilled` (each side) + `Matched`; the indexer normalises only `MetaTransactionExecuted`/`PaymentSettled`
(`sui.rs:383-392`), so Sui DEX fills are **not** in the event feed until the non-EVM venue exists
([CLI-APP-0021](../clients/app.md#CLI-APP-0021)). Cancel: `cancel(market, &Account<A>, order, auth)` signs
`Cancel{domain=b"scaas.cancel.v1", network, market, order_hash}` ⇒ `filled = sell_amount`;
`invalidate_nonces(market, &Account<A>, min_nonce, auth)` signs `InvalidateNonces{…, market, maker, min_nonce}` — per
(maker, market), strictly increasing, `<= 2^128` as built (u128), capped by
[CTR-DEX-0010](../contracts/dex.md#CTR-DEX-0010); no expiry.

<a id="NET-SUI-0009"></a>**NET-SUI-0009** — **One shared `Market` per pair.** Derived from `Dex` by the pair key, so there is
one market per pair, and settle/cancel/`min_nonce` touch only that market (Sui's per-shared-object transaction limit
per commit never spreads to other markets). `list_market<A,B>` is open (once); `set_market(cap, &mut Market, …)`
edits fees and listing; `min_nonce` is per (maker, market). BUILT.

<a id="NET-SUI-0006"></a>**NET-SUI-0006** — **Sui DEX differences from EVM**: (1) Move has no try/catch, so a batch is one PTB
of several `settle` calls, **atomic as a whole**; the relayer dry-runs and drops a failing pair before sending (no
`MatchFailed`); (2) no relayer fee off EVM, so `Order` has no relayer-fee field; (3) four accounts per pair (two per
side) because balances are per coin type; (4) IOC closes its remainder inside its own `settle`, so an IOC order matches
**one** maker per transaction ([NODE-DEX-0009](../node/dex-venue.md#NODE-DEX-0009)); the Sui matcher groups IOC into one pair.
BUILT.

## 9. Relayer

<a id="relayer"></a>

- **Lane**: ed25519 `m/44'/784'/i'/0'/0'`, address `blake2b256(0x00 ‖ pk)`. Each lane is sender **and** gas owner: it
  pays with its own SUI coin (no sponsorship needed).
- **Simulation**: `sui_dryRunTransactionBlock`; `failure` ⇒ `Revert` (job dies); network error ⇒ `Transport`. A
  `failure` after inclusion in a checkpoint is final `Reverted` (bounded by `max_attempts`,
  [NODE-LANE-0014](../node/submit-lanes.md#NODE-LANE-0014)); a `failure` in no checkpoint yet is pending, as a success
  is ([NODE-LANE-0026](../node/submit-lanes.md#NODE-LANE-0026)). The payer's lane is read once the first endpoint's
  latest checkpoint is that failure's or later: an object's answer names no checkpoint of its own.
- **Signing**: `blake2b256([0,0,0] ‖ tx_bytes)` (intent TransactionData) with the lane's ed25519 `Signer`; serialized
  `0x00 ‖ sig ‖ pk`. `tx_id` = the Sui digest (`blake2b256("TransactionData::" ‖ tx_bytes)`) as `0x` + hex; the RPC uses
  base58.
- **Ordering**: Sui has no account nonce, so `sequence()` = 0. One transaction in flight per lane (`lane_runner`):
  the lane's gas coin is in exactly one signed transaction. A resend uses **the same bytes**; a second transaction on
  the same gas-coin version is never signed (no equivocation, no object lock until the epoch ends). The subject's
  shared `Account` goes through consensus without a sequence, so one stuck op never blocks another op of the same
  subject.
- **Configuration** (`[[chains]] family="sui"`): `params.package` (call target); `params.type_package` = `package` always (the
  package never upgrades); `params.upgrade_cap` (the destroyed `UpgradeCap` id, checked by the node); `rpc_urls`. The
  token list is the node store's set (no `params.registries`).
- **Residual risks**: (a) a transaction cancelled by shared-object congestion (`…SharedObjectCongestion`) is a
  `failure` ⇒ the job is `reverted` and the payer signs again (no new transaction inside the same job); (b) if a lane
  transaction reached only some validators and its job then died on expiry, the next transaction on the same gas-coin
  version may be locked until the epoch ends — rare, other lanes keep running; operations: fund the lane with another
  coin or wait for the epoch.

<a id="NET-SUI-0007"></a>**NET-SUI-0007** — **The relayer builds the PTB BCS locally and resends the same bytes.** The PTB is
built in Rust (`TransactionData::V1`, two commands: `auth::new` → `meta::relay_pay<T>`), **never** with
`unsafe_moveCall` (blind-signing bytes built by an RPC lets the RPC take the gas coin). Inputs: the account (shared,
mutable, `initial_shared_version` read from RPC), Clock `0x6` (shared, immutable, version 1), pure arguments. Gas: the
lane's largest SUI coin (re-read per job), `gas_price = suix_getReferenceGasPrice`, budget = dry-run × 1.2 (capped by
`max_gas_per_tx`). BUILT.

<a id="lane-journal"></a><a id="NET-SUI-0010"></a>**NET-SUI-0010** — **The Sui lane journal is the set of every unresolved
transaction per lane, kept in the node store; no second transaction is ever signed on one gas-coin version.** Each
lane keeps **every** signed, non-final `(gas coin, version, tx bytes, signature, digest)` — final = included in a
checkpoint, or the coin is at a **later** version or deleted, or the epoch it was signed for ended while it was in no
checkpoint, so the transaction can run no more; an earlier version, or no such object, is an endpoint that is behind and frees nothing. Entries are never overwritten and never dropped for
their age or number; coin selection skips **every** coin
in the set (`gas_coin` selection); an entry is deleted only when its transaction is final. The set has a bound, 16 per
lane: a lane at it signs nothing more, its jobs `queued` under `LANE_JOURNAL_FULL`, no attempt counted, until an entry is resolved. The set is the store's `outer_tx` rows (signed
bytes + object ref + version), written in the `leased → signed` transaction, so it follows the owner lock on failover
([NODE-LANE-0019](../node/submit-lanes.md#NODE-LANE-0019)); `pay_tx` sets `TransactionExpiration::Epoch(current epoch + 1)`,
so a held-back transaction never surfaces after one epoch: validators refuse it from the epoch after the one it names
(`TransactionExpired`; Sui source `mainnet-v1.81.1`, `sui-types/src/transaction.rs`, `validity_check`, read 2026-12-26).
Its job then goes back to `queued` and its coin is free. `build()` processes the journal first: landed, or the coin
moved on (the old transaction can never run) ⇒ delete; still pending ⇒ resend the identical bytes and build the new
transaction on ANOTHER coin (none free ⇒ wait). **The end of a job frees no coin:** a job that ended while its
transaction was unseen (also one whose payload cannot be read,
[submit-lanes.md](../node/submit-lanes.md#unreadable-family-limits)) leaves its coin reserved, over restarts, until
the coin's version moved or it is deleted; the lane goes on with another coin, and `scaas_lane_reserved_coin`
names the reserved one. **With an epoch expiration there is a third way out** (controller call 2026-12-26; owner:
no, the owner may override; BUILT on branch `node-sui-epoch`, UNAUDITED). A transaction past
the epoch it was signed for never lands, so its coin never moves, and 16 such entries would stop the lane
(`LANE_JOURNAL_FULL`). An unseen transaction has ended when the first endpoint alone answers, in this order: a
checkpoint of a later epoch than the one it names; the transaction not found; its gas coin at the version it was
signed on. The entry then leaves the journal and its job, where it is still in flight, goes back to `queued`, at
a restart too. A moved or deleted coin ends the entry as before, its job as one not seen. An entry of an earlier
build names no epoch and stays reserved as above. Tests (on that branch):
`a_transaction_whose_epoch_ended_frees_its_coin_and_its_job`,
`an_ended_transaction_never_ran_only_while_its_coin_stands`, `another_endpoints_epoch_ends_no_transaction`,
`a_job_whose_transactions_epoch_ended_is_queued_at_the_restart`.

The set with its bound is BUILT on branch `node-generic-lane` (UNAUDITED) in a local directory
(`params.lane_journal/<chain>-lane<i>.json`, fsync + rename, written by `sign()` before the signed report and before
sending). Before it the file held **one** entry per lane: job B's `sign` overwrote job A's, and a later job could sign a
second transaction on A's coin version, an equivocation that locks the coin until the epoch ends. The end of a job frees no
coin, over restarts too, also when its payload cannot be read; `scaas_lane_reserved_coin` names each coin kept
(BUILT on the same branch). SPECIFIED: the store's
`outer_tx` rows (the directory does not follow the owner lock on failover).

The epoch expiration is BUILT on branch `node-sui-epoch`, UNAUDITED. The epoch is the latest checkpoint's; the
journal entry keeps the one signed (`expires`). An unseen transaction has ended when the first endpoint alone
answers, in this order: a checkpoint of a later epoch; the transaction still not found; its gas coin at the version it was
signed on. Not found alone is no proof, since a pruned node also answers it for a transaction that ran: that one moved its
coin, and a moved or deleted coin ends the entry as before, its job as one not seen. An entry an earlier build wrote names no
epoch: its bytes never expire and its coin stays reserved as before. A job whose payload cannot be read ends once its
transaction was unseen until the end of the next epoch, counted in checkpoint epochs. Not yet run on a network. Tests:
`sui::tests::{pay_tx_bytes_vector, a_transaction_whose_epoch_ended_frees_its_coin_and_its_job,
an_ended_transaction_never_ran_only_while_its_coin_stands, another_endpoints_epoch_ends_no_transaction,
a_job_whose_transactions_epoch_ended_is_queued_at_the_restart, an_ended_unreadable_jobs_coin_stays_reserved}`.

Tests: `sui::tests::{an_ended_jobs_coin_is_not_signed_again, a_journal_entry_leaves_only_when_it_can_run_no_more,
a_full_journal_ends_no_job_and_counts_no_attempt, an_ended_unreadable_jobs_coin_stays_reserved}`; to
write with the store: A `Unknown` + failed resend, B signed on C2, job C never picks C1 vN; a restart on a fresh disk
with the same store ⇒ no equivocation.

<a id="NET-SUI-0013"></a>**NET-SUI-0013** — **Grief after dry-run uses the node rules, no Sui-specific mechanism.**
`relay_pay` is permissionless when `relayer == @0x0`; the subject (or anyone holding the payload) can submit another op
that drains the account, or the same op, before the lane's transaction, which then aborts (`EInsufficient` /
`EBadNonce`) and still pays computation + storage; each new op adds one `lanes` dynamic field paid by the lane. The failed fee and lane storage feed the breaker ([NODE-LANE-0013](../node/submit-lanes.md#NODE-LANE-0013)), the score
is per `from` ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015); an abort
`EInsufficient` counts, an abort `EBadNonce` after dry-run is a `consumed` outcome and counts nothing), lane
storage is refunded through `prune` ([NET-SUI-0012](#NET-SUI-0012)). SPECIFIED (as built the breaker sees only mined fees, `adapter.rs:270-276`). Test: a lane transaction aborts `EBadNonce` after dry-run ⇒ `consumed`, 0 in `subject_grief`, its fee in the
breaker; one that aborts `EInsufficient` ⇒ counted in `subject_grief` and the breaker.

<a id="NET-SUI-0014"></a>**NET-SUI-0014** — **The mesh checks a `sui_op` signature before any dry-run**
([NODE-MESH-0016](../node/mesh.md#NODE-MESH-0016)): the `Account`'s keys are read once (cached, `sui_getObject` as in
`build`). SPECIFIED (as built `mesh/digest.rs:245-255` checks no signature). Signed fields come from the payload
(`work()` already decodes it).

Endpoints (BUILT, scaas-rpc T20): `rpc_urls` are read through the crate's family client (16 MiB, depth 64, no redirect,
20 s a request). `build`'s reads (the Account's shared version, the gas price, the lane's coins, the dry run) fail over
([CLI-RPC-0004](../clients/scaas-rpc.md#CLI-RPC-0004)): the next endpoint must answer `sui_getChainIdentifier` as the first
endpoint did (with no `params.chain_identifier` configured, none is taken before the first endpoint's was read once; with one,
every endpoint, the first included, must answer it before its first read: scaas-rpc T24.11, owner 2026-11-18) and a latest
checkpoint at or above the one the first endpoint last showed; an error answer from it decides nothing and a refusal read
while it answered requeues the job. From the first endpoint only an invalid-params error (-32602) is its answer; any other
error (a rate limit, a server error) fails over (scaas-rpc T24.3). The transaction status, the send, the lane journal's checks and re-send (inside `build`
too), and `op_consumed` are the first endpoint's only; the lane sequence is 0.

## 10. Finality and events

<a id="events"></a>

A certified checkpoint is final (BFT): `final_head` = the newest checkpoint (quorum across endpoints when several RPCs
are configured), hash = the checkpoint digest (base58 → `0x` hex). `tx_status`: `effects.status` success/failure; with a
`checkpoint` ⇒ `Mined{height}`, without ⇒ `Pending`; unknown ⇒ `Unknown`.

<a id="NET-SUI-0008"></a>**NET-SUI-0008** — **The Sui indexer filters by event type and by the registered tokens.** It scans
checkpoints `[from, to]` (`sui_getCheckpoints` + `sui_multiGetTransactionBlocks{showEvents}`), keeps type
`<type_package>::meta::{MetaTransactionExecuted,PaymentSettled}` **and** `contract ∈` the `Registry<T>` ids of the
registered tokens (node store per namespace; an empty list holds the cursor, [NET-ALL-0006](README.md#NET-ALL-0006)). Every
transaction of the range must be present with its events, else the range is not committed. Normalised:
`block_number` = checkpoint, `block_hash` = checkpoint digest, `tx_hash` = transaction digest, `log_index` = `eventSeq`,
addresses `0x` + 64 hex. Every transaction of a checkpoint is scanned (`ponytail:` a ceiling — move to gRPC/GraphQL
filtered by package under load). BUILT; event-set agreement across the quorum per checkpoint range SPECIFIED.

## 11. Deploy

<a id="deploy"></a><a id="NET-SUI-0015"></a>**NET-SUI-0015** — **The Sui package is immutable from deploy.** The deploy
script (`smartcontracts/move/sui/scripts/`, not yet written) publishes and calls
`0x2::package::make_immutable(upgrade_cap)` in the same run; **deploy gate**: the `UpgradeCap` must be deleted
(`sui_getObject` ⇒ deleted) before `params.package` is recorded. The node re-checks at chain activation and at every
start (`params.upgrade_cap`); a live cap ⇒ chain `halted`, `PROGRAM_UPGRADEABLE`
([NODE-STO-0007](../node/store.md#NODE-STO-0007)). Consequences: `type_package = package`; every fix is a new package with
new `Root`/`Registry<T>`/`Account<T>` ids, and owners move funds by signing `pay` from the old account (old code keeps
running) to the new one; the deployment's vectors are regenerated. Owner ruling 2026-10-07; application of
[CTR-GEN-0002](../contracts/README.md#CTR-GEN-0002); confirmed by owner ruling 2026-10-28. The deploy step is BUILT:
`smartcontracts/scripts/deploy.sh sui <env>` publishes and calls `make_immutable` on the created `UpgradeCap` in the same
run (untested against a network). The node's `params.upgrade_cap` re-check stays SPECIFIED.

## 12. Client key verification

<a id="key-verification"></a>

Facts: `Account<T>` id = `derive_address(registry, owner)` with `owner` = the first key's address, never changing;
`keys` ≤ 8; `manage(KeyOp…)` signed by any current key, one action per call; recovery `start_recovery(key)` then
`finish_recovery` after 172 800 s; `MetaOp.from` = owner; `relay_pay` accepts any key in `keys` (vectors `a2_pay_sui` —
an added ed25519 key — and `a3_pay_sui` — a recovered secp256k1 key — pass `sui move test`). A client verifier follows
[NET-ALL-0014](README.md#NET-ALL-0014): `False` for a malformed signature or one invalid under its own key; `True` when
`blake2b256(flag ‖ pk)` = the payer address — "the payer's own key", **not** "will pass" (an owner key removed by
KeyOp still returns `True`); `None` for a valid signature by any other key (added by `KeyOp ADD_KEY` or by
`finish_recovery`), and the node's simulation decides ([INT-ERP-0021](../integration.md#INT-ERP-0021)). The passkey path
also refuses `"crossOrigin":true` and `"topOrigin"`.

<a id="NET-SUI-0016"></a>**NET-SUI-0016** — **Every signed Sui payload is encoded in every client language byte-identical to
Move, with the domain as a parameter** — the target `MetaCall`/`MetaTransfer` ([NET-SUI-0018](#NET-SUI-0018)) as the built
`KeyOp` (`keyop_digest`), whose encoding (Transitional, BUILT) is:

```python
ADD_KEY, REMOVE_KEY, ADD_ORIGIN, REMOVE_ORIGIN, SET_GUARDIAN, CANCEL_RECOVERY = range(6)
KEYOP_DOMAIN = b'scaas.keyop.v1'          # callers pass `domain`

def keyop_bytes(network, account, action, scheme, public_key, rp_id_hash, origin, guardian, nonce, valid_until,
                domain=KEYOP_DOMAIN):
    return (_vec(domain) + _vec(network.encode()) + addr(account) + bytes([action, scheme])
            + _vec(public_key) + _vec(rp_id_hash) + _vec(origin.encode()) + addr(guardian)
            + nonce.to_bytes(8, 'little') + valid_until.to_bytes(8, 'little'))

def keyop_digest(*a, **kw):
    return personal_digest(keyop_bytes(*a, **kw))
```

JS: clientkeys `fam/sui.js` exports `metaOpBytes`, `personalDigest`, `deriveAccount`, `addressOf`, `parseSignature`,
`serializeSignature`, `serializePasskey`, `keyOpBytes(…, {domain})`, `keyOpDigest` and
`verifyKeyOp(account, op, signature, {now})`, whose check covers membership, `op.nonce == key_nonce`, `op.account`,
`op.network`, the `valid_until` window and, for passkeys, origin ∈ `account.origins`. Clients build KeyOps from what the
user asked for; servers issue none ([CLI-SGN-0005](../clients/signers-clientkeys.md#CLI-SGN-0005)). Why: one encoding, local
check before submit ([CLI-APP-0009](../clients/app.md#CLI-APP-0009)).

<a id="NET-SUI-0017"></a>**NET-SUI-0017** — **One generator run feeds every language's Sui vectors.** `gen_vectors.py --json`
writes `smartcontracts/move/sui/vectors/sui_vectors.json` in the same run as `tests/vectors.move` (ECDSA signatures are
random per run); the JSON carries `sha256(vectors.move)` (`vectors_move_sha256`) and every client test compares it with
the file (a partial regeneration fails). Every `pay` and `keyop` vector is `{name, signer {flag, pk}, owner, account,
payload_hex | keyop fields, digest, signature_b64, expect_odoo: true | null | false}`. `scaas-node/src/adapters/sui.rs`
pins only the deterministic ed25519 `a_pay_sui_0` vector and is unaffected. Client tests: an added key's and a
recovered key's signatures are left to the node (`None`); a flipped byte from an added key is refused (`False`); the
own key is still verified; passkey `crossOrigin` refused; KeyOp bytes match Move for every `k_*` vector; the vector file
matches Move (sha256); a signature from another wallet is refused only when invalid under its own key; `keyOpDigest`
matches every `k_*` vector; `verifyKeyOp` is true for the right signer and nonce and false for a wrong nonce, a
non-member key, a flipped byte, a wrong account, a wrong network, an expired op, a foreign origin.

Reach: in a portal without chain reads, a non-EVM signer pays with the **owner key only** (a Sui `Account<T>` has no
reverse index from key to account); added keys pay through the app (find-my-account), or through the portal once the
vault stores `{family, account, owner, key_index}` next to the phrase (optional).

## 13. Conformance

<a id="conformance"></a>

- `sui move test`: pay (real ed25519 / k1 / r1 / passkey vectors), replay, expiry, wrong domain (network / contract /
  op), relayer binding, duplicate account refused, `open_passkey` against a fake origin, mandate (per-payment and
  per-period caps, payee, ref once, revoke), DEX (price, overfill, FOK/IOC, fee on/off, `max_fee_ppm`, cancel,
  `min_nonce`), **anti-lock** (X on account 1 held; Y on account 2 passes; X passes later), cross vectors (derived id,
  `MetaOp` digest).
- Rust: payload / serialized-signature decoders (proptest), BCS transaction vector, end-to-end `tests/e2e_sui.rs`
  (`#[ignore]`) on `sui start --force-regenesis --with-faucet` (RPC 31970, faucet 31971): two lanes from a 24-word
  mnemonic, payment through `lane_step`, final through `index_step`, anti-lock end to end.
- Client: cross vectors client = Move = Rust; issue → accept → `signed_op` job.
- Review lessons kept: substring checks in `clientDataJSON` are not forgeable — the browser builds the JSON and the
  only page-controlled value is the challenge (base64url, no `"`), every other string is escaped (`\"`); connectors
  refuse malformed hex (`fromHex`).

## <a id="limitations"></a>14. Limitations

<a id="limitations"></a>

- **RPC transport (checked 2026-11-08):** the adapter (`scaas-node/src/adapters/sui.rs`) and `tests/e2e_sui.rs` speak only
  JSON-RPC (11 methods: `sui_getObject`, `suix_getCoins`, `suix_getReferenceGasPrice`, `sui_dryRunTransactionBlock`,
  `sui_executeTransactionBlock`, `sui_getTransactionBlock`, `sui_multiGetTransactionBlocks`, `sui_getCheckpoint(s)`,
  `sui_getLatestCheckpointSequenceNumber`, `suix_getDynamicFieldObject`). The public fullnodes of testnet and mainnet now refuse
  every JSON-RPC method ("JSON-RPC on public fullnodes has been deprecated"; read data through gRPC or GraphQL). A local
  `sui start` (Sui 1.81) still serves JSON-RPC, so the local tests pass, but the node cannot use a public fullnode until the
  adapter moves to gRPC (or GraphQL for reads). PLANNED for the Sui UA round `ua-sui` (owner 2026-11-08). The client stack's
  reads have a GraphQL transport since 2026-11-21: `scaas-rpc` `sui::SuiGraphql` (identity `chainIdentifier`, the genesis
  checkpoint's digest in base58; JSON-RPC's identifier is its first 4 bytes in hex), BUILT; the node adapter still speaks JSON-RPC.
- Key rotation per subject (`Keys`), `prune`, `forward_signed`, immutable deploy, journal in the store and the mesh
  signature check are SPECIFIED; the DEX `min_nonce` cap ships with the same new package.
- Rotating the owner is invisible to a client that sees only the first key's address; the mesh `from` is that address.
  Kept as a seam until Universal Account `key_owner` tables.
- Confidential payments: Sui has no EVM-style bn254 pairing precompile but has `sui::groth16` (bn254 + BLS12-381
  verify) and `sui::group_ops` (`bls12381` G1/G2/GT, add/scalar mul, pairing). ElGamal on BLS12-381 G1 with Bulletproofs
  (many multi-scalar multiplications) is possible in principle at high Move compute gas; the practical route is
  Groth16 range/ownership proofs (native, cheap) instead of the EVM Σ-protocols + Bulletproofs. Feasible with a
  dedicated Groth16 circuit; not built.

## <a id="paymeta-relayfee"></a>Pay-meta and relay fee (metatx split)

Spec `docs/superpowers/specs/2026-10-27-metatx-split-design.md` §6.2 / §7.2; rules [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026) and [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027); decisions CTR-MTX-0026 / -0027 (commit per family below). Status BUILT unless a line says owed.

- **Pay-meta.** `meta::relay_pay_meta<T>(account, to, amount, salt, meta, valid_until, relayer, extra, auth, clock, ctx)`:
  `pay_ref = meta_pay_id(salt, meta)`, `lane = pay_lane(pay_ref)`, `nonce = 0` derived on chain; `PaymentMeta` between
  `MetaTransactionExecuted` and `PaymentSettled`; once per `(payer, payId)` in the payer's `Account.lanes`.
- **Repeat payments of one `pay_ref`** (PLANNED, round `ua-sui`; owner 2026-12-16, owner: yes; re-review 7, PR-25; re-review 8, O:PR-28, O:PR-29). `meta::relay_pay_meta` takes the lane as a named signed parameter in place of the lane derived on chain and accepts a further payment on another lane at nonce 0 ([CTR-MTX-0010](../contracts/metatx.md#per-payment-lane)), so a payer may pay one `pay-request` several times; the first payment stays on `payLane(pay_ref)` at nonce 0; the built `MetaOp` already carries the lane, so the call shape changes and the first payment's digest stays the same for identical fields unless the round changes the signed encoding, an equality the round pins beside its new fixtures (regenerating its rows in `smartcontracts/vectors/` for every client at once where bytes move; re-review 9, RR9-9; re-review 10, RR10-5); the round also sets the family's chain-profile capability `pay_meta_any_lane`. Until then a second payment of one `pay_ref` is refused on chain. The change covers the contract, the node's Sui adapter (its pay-meta shape check) and the `clientkeys` and `ua-rs` builders. Test: a second-payment fixture, two payments of one `pay_ref`, the first on `payLane(pay_ref)` and the second on another lane, both at nonce 0 and both settled, beside one signed payment resent, settled once.
- **Relay fee.** Module `scaas::relayfee`, one static wrapper per fee-less signed entry: `relay_manage`, `relay_revoke_with_sig`,
  `relay_cancel` (a refused cancel aborts `ECallRefused`: nothing is paid), `relay_invalidate_nonces`. Each runs the entry
  then `meta::pay_routed` (package-only): `pay_ref = ref`, `lane = pay_lane(ref)`, `nonce = 0`, `relayer = marker` fixed on
  chain. `ref = keccak256("scaas.relayfee" ‖ network ‖ original package id ‖ keccak256(call) ‖ salt)`, `salt` = the
  payment's payer-signed `extra`. Marker = the shared `RelayFee` object; plain `relay_pay` / `relay_pay_meta` refuse it
  (`EWrongRelayer`). Never pay the marker: plain pay to it strands funds, and the node refuses it.
- **Client rules.** The payer of `relay_manage` / `relay_cancel` / `relay_invalidate_nonces` is the call's own account (Move
  allows one `&mut` per object per PTB command); a sponsor needs `_from` variants (not built). `RelayFee` exists only if
  `relayfee` is in the package's first publish (no `init` runs for a module added by an upgrade).
- **Upgrade authority.** `relayfee` shares the `scaas` package; the deploy makes the package immutable (NET-SUI-0015,
  owner ruling 2026-10-28: `deploy.sh sui` destroys the `UpgradeCap` in the same run), so nobody can change token or
  router after the deploy.
- Commits: T13 `8a033b0e`, fix 1 `3c70e5ba`.

<a id="bls12381-multi"></a>**`bls12381-multi` (`0x0121`) — PLANNED** in the `ua-sui` round: the family must support it
([ARCH-POS-0018](../decisions/ARCH-POS-0018.md), [CTR-UA-0054](../contracts/accounts.md#CTR-UA-0054)): its BLS12-381 host functions where
present, else software, with the same checks (subgroup, infinity, the minimal form on stored paths) and the 64-member cap; the
round measures its path and brings infeasibility to the owner with numbers.
