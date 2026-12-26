# Hedera (HSCS)

Common rules for every family: [networks/README](README.md). Status: contracts, adapter and client verifier
**BUILT**; the items marked SPECIFIED below are normative and not yet in code.

**Tier 3: not yet eligible** ([NET-EVM-0020](evm.md#NET-EVM-0020), owner 2026-11-26). Its gas limit is small: a transaction at most
15 M gas, below EIP-7825's 2^24 ([§4](#4-relayer)), at least 80 % of the gas limit charged (HIP-185), runtime 24,576 B on the
public testnet; Zether and PQZ refuse it ([§8](#wrappers)). No SCaaS contract set is deployed on a Hedera network. The code below
exists and stays unchanged (owner 2026-11-26), so a deployment needs no new code if the chain becomes eligible. Inside Hedera's EVM
the contracts use HIP-632 native-account signatures and HTS (precompile `0x167`), behind `IS_HEDERA`; HCS (Hedera Consensus
Service) is outside the EVM and SCaaS has no HCS code (an HCS message store for PqChat is only SPECIFIED, and HCS anchoring is
open, [NET-HED-0001](#NET-HED-0001)).

**Contents**

1. [Overview](#1-overview)
2. [Payload](#payload)
3. [Signatures](#3-signatures)
4. [Relayer](#4-relayer)
5. [Finality and events](#5-finality-and-events)
6. [Mandate and DEX](#6-mandate-and-dex)
7. [HTS tokens](#7-hts-tokens)
8. [Wrappers](#wrappers)
9. [Conformance](#conformance)
10. [Limitations](#10-limitations)

## 1. Overview

<a id="overview"></a><a id="NET-HED-0004"></a>**NET-HED-0004** — **Hedera is the EVM family on the Hedera Smart Contract
Service: the same Solidity contracts behind a Hedera JSON-RPC relay, plus HIP-632 for ED25519 accounts; the
payer-sponsored path is not used.** HSCS runs EVM bytecode (Besu), so the Solidity set is reused unchanged:
the token kinds with `IS_HEDERA`, `HederaMandateWallet`, `SCaaSDex` (P5; the v1 line is in `legacy/p5/`). There is **no
`SmartKeyAccount` and no EVM pipeline on Hedera** (as built: `DeployHedera.s.sol`, `adapters/hedera.rs:4-6`): native Hedera accounts already rotate keys, and the relayer runs
the one-transaction-per-lane runner ([NET-HED-0008](#NET-HED-0008)). ED25519 accounts need a raw signer
([NET-HED-0015](#NET-HED-0015)). Payer-account sponsorship (the subject sends a Hedera account transaction whose gas fee
someone else pays) is **not** used: it orders operations by the subject's account, exactly the lock
[NET-ALL-0002](README.md#NET-ALL-0002) removes. Chain ids 295 (mainnet), 296 (testnet), 297 (previewnet), 298
(localnet); `chain_key` is always `hedera:<chainId>`.

| Piece | Hedera-specific part | File |
|---|---|---|
| Token | every kind with `IS_HEDERA`: a Hedera account's **ED25519** signature verified through HIP-632 `isAuthorizedRaw` (`0x16a`); `WrappedToken` on HTS tokens ([wrappers](#wrappers)) | `smartcontracts/evm/src/hedera/HederaLib.sol` (v1 `HederaMetaToken` in `legacy/p5/`) |
| Account auth | library calling `isAuthorizedRaw` with `CALL` (100 000 gas cap); a revert or garbage ⇒ `false` | `smartcontracts/evm/src/hedera/HederaAccountAuth.sol` |
| Mandate | `HederaMandateWallet is MandateWallet` checks HIP-632 signatures on every entry ([NET-HED-0003](#NET-HED-0003)) | `smartcontracts/evm/src/hedera/HederaMandateWallet.sol` |
| DEX | a SCaaS leg's `UATradeOrder` is checked by the Hedera token (HIP-632 included); `DexOrder` and DEX cancels have no HIP-632 branch ([Mandate and DEX](#mandate)) | — |
| Relayer | EVM adapter pointed at the JSON-RPC relay, run under `lane_runner`; gas fee `eth_gasPrice × 1.2`, priority 0 | `scaas-node/src/adapters/hedera.rs` |
| Client | long-zero payer `0.0.N` ⇒ native ED25519 path ([client families](../integration.md#families)) | — |

## <a id="payload"></a>2. Payload

<a id="payload"></a>

On Hedera the `MetaOp` v1 **is** the token's EIP-712 `UAMetaTransfer` (P5; salted domain; since the `ua*` / `mtx*` merge,
[CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030)) — there is no second format. `from` is the account's EVM address
zero-padded to a native id: the long-zero address for an ED25519 account, its alias for an ECDSA account:

| `MetaOp` v1 | EIP-712 (`UAMetaTransfer`) |
|---|---|
| `domain="scaas.metaop.v1"` | `EIP712Domain{name:"SCaaS MetaToken", version:"1"}` |
| `network` | `chainId` = 295 / 296 / 297 / 298 |
| `contract` | `verifyingContract` = the token clone |
| `op` | the struct: a `UAMetaTransfer` with `entryRef` for a transfer or a payment (a pay entry with its `PayMeta`, [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026)), a `UAMetaTransaction` whose `data` is an allowlisted self-call, or a named entry's own struct ([CTR-MTX-0015](../contracts/metatx.md#CTR-MTX-0015), [NODE-JOB-0020](../node/job-api.md#NODE-JOB-0020)) |
| `from, to, amount` | `from, to, value` (`bytes32` ids; `from` = `pad(account address)`) |
| `payRef(32)` | `entryRef` (for a pay: `metaPayId(meta)`) |
| `lane(32)`, `nonce` | `batch`, `nonce`: any lane of `(from, batch)` (pay-meta-tax spec §2.2, O3); `payLane(entryRef)` with nonce 0 is a client convention ([CTR-MTX-0010](../contracts/metatx.md#CTR-MTX-0010)) |
| `validUntil` | `validUntil` |
| `relayer` | `relayer` + flag `MODE_RESTRICT_RELAYER` |
| `extra` | `data` of a `UAMetaTransaction` (hashed as `keccak256(data)` in the struct) |

Target domain (SPECIFIED): `EIP712Domain{name, version, chainId, verifyingContract, salt = chain_uid}`
([NET-ALL-0022](README.md#NET-ALL-0022)). On Hedera `chain_uid` is derived from the block-0 hash the JSON-RPC relay reports and the chain id
295–298 ([NET-ALL-0022](README.md#NET-ALL-0022), 2026-12-02, BUILT in the node and `scaas-rpc`, plan T4); before a
Hedera chain profile fixes that hash, the operator confirms that the value is the same across mirror-node and relay restarts and
across two independent relays (the relay derives blocks from mirror-node record files, so this is checked, not
assumed); an unstable value keeps the chain profile `draft`.

Cross-network replay: `chainId` in the domain (Hedera mainnet 295 differs from every other EVM chain). Cross-contract:
`verifyingContract`. Cross-use: the token's own `(from, batch) → nonce`. Expiry: `validUntil` against
`block.timestamp` (Hedera consensus seconds). Digest = `keccak256(0x1901 ‖ domainSeparator ‖ structHash)`; the
client, Solidity (`mtxTransferDigest`, `test/hedera/HederaKat.t.sol`) and Rust (`UaMtx::digest`,
`adapters/hedera.rs` `hedera_kat_is_ua_meta_transfer`) compute the same value against the shared vectors
`smartcontracts/evm/test/vectors/hedera_kat.json` (a `UAMetaTransfer` signed by the ED25519 account 0.0.1234567, `from` its
long-zero address zero-padded).

## 3. Signatures

<a id="signatures"></a>

| Subject kind | `from` | Signature | Verified by |
|---|---|---|---|
| ECDSA account with an EVM alias (EIP-6963 wallet, seed key `m/44'/3030'/0'/0/i`) | alias `0x…` | 65 bytes `r‖s‖v`, low-s | `ecrecover` (as EVM) |
| Hedera account with a **single ED25519** key (seed key `m/44'/3030'/0'/0'/i'`) | long-zero `0x000…N` (= `0.0.N`) | **64 bytes** ed25519 over **exactly the 32-byte digest** | HIP-632 `isAuthorizedRaw(from, digest, sig)` |
| Smart account (wallet contract) | contract address | the account's blob | ERC-1271 |

<a id="NET-HED-0009"></a>**NET-HED-0009** — **A token with `IS_HEDERA` verifies a 64-byte signature from an account without code
through HIP-632 `isAuthorizedRaw`; a precompile revert means "not authorised"; everything else is the common check.**
Branching in `MetaTokenBase._requireValidSignature` (as in v1 `HederaMetaToken`): `from` has code ⇒ ERC-1271; no code **and** exactly 64 bytes ⇒
HIP-632; otherwise the parent's `ecrecover`. The length is unambiguous: OZ 5.2 `ECDSA.tryRecover(bytes)` accepts
only 65 bytes (no EIP-2098), so 64 bytes are never ECDSA here, and the precompile itself classifies by length (65–72
= EC, 64 = ED). Key ↔ account is bound **on chain** by the precompile (it reads the account's key from Hedera state),
so a public key sent by a client is never a basis for authority.

```mermaid
flowchart TD
    V["MetaTokenBase._requireValidSignature (IS_HEDERA)"] --> Q1{"from has code?"}
    Q1 -->|yes| E1271["ERC-1271 (unchanged)"]
    Q1 -->|no| Q2{"signature exactly 64 bytes?"}
    Q2 -->|yes| H["HIP-632 isAuthorizedRaw at 0x16a<br/>CALL, capped at 100 000 gas"]
    H -->|"true"| OK["authorised"]
    H -->|"false or revert"| NO["not authorised"]
    Q2 -->|no| EC["parent ecrecover (65 bytes)"]
```

Precompile behaviour (read from the consensus node's `IsAuthorizedRawCall.java` and tried on testnet on
2026-10-03):

```solidity
// Selector: 0xb2a31da4 (decl: "isAuthorizedRaw(address,bytes,bytes)")
function isAuthorizedRaw(address account, bytes memory messageHash, bytes memory signature)
    external returns (bool authorized);

// Selector: 0xb2526367 (decl: "isAuthorized(address,bytes,bytes)")
function isAuthorized(address account, bytes memory message, bytes memory signature)
    external returns (int64 responseCode, bool authorized);
```

- Address `0x000000000000000000000000000000000000016a` (`0x16a`); `isAuthorizedRaw(address,bytes,bytes) returns (bool)`, selector `0xb2a31da4`. `isAuthorizedRaw` returns a bare ABI `bool`;
  `isAuthorized` returns `(int64 responseCode, bool authorized)` with `responseCode == 22` = `SUCCESS`.
- ED25519: the account must hold a **single** ED25519 key (no KeyList/threshold); `messageHash` exactly **32 bytes**
  (`KECCAK_256_HASH must be 32 bytes long`); signature exactly **64 bytes** (`ED_SIGNATURE_LENGTH = 64`); pure RFC 8032
  verification over those 32 bytes as-is (no prefix, no re-hash): `IsAuthorizedRawCall.java` and `SignatureVerifierImpl.java`
  build a `TransactionSignature(signedBytes, keyBytes, signature, ED25519)` and call `verifySync`; `AppSignatureVerifier.java`
  enforces the 32-byte length.
- ECDSA secp256k1: **65-byte** `[r (32), s (32), v (1)]` (recovery id stripped internally); `messageHash` 32 bytes;
  the account must have an EVM alias — `isLongZero(address)` is refused with `INVALID_ACCOUNT_ID`, so ECDSA
  accounts always use their `0x…` alias (`ecrecover` path).
- A missing account, a compound key or a wrong key type ⇒ **revert** (not `false`); our library maps a revert to
  "not authorised". Testnet: `eth_call` to `0x16a` for a real ED25519 account `0.0.6000019` with a garbage
  signature ⇒ `false`; a non-existent account ⇒ `execution reverted: INVALID_ACCOUNT_ID`. The positive path (valid
  signature ⇒ `true`) is not yet tried on a live network ([conformance](#conformance)).
- Gas: the fee is the `ecrecover` fee (**3 000** gas, `HederaGasCalculatorImpl.getEdSignatureVerificationSystemContractGasCost()`
  delegates to Besu's `getEcrecPrecompiledContractGasCost()`), but a **rejected** call charges the frame's **entire**
  remaining gas (`reversionWith(rce, frame.getRemainingGas())`), so our call is capped at **100 000** gas (`hedera/HederaAccountAuth.sol:18-21`): a bad
  signature that passes simulation never burns the relayer's whole transaction gas.
- Network status: `isAuthorizedRaw` shipped in services **v0.52**; the finalized Hedera Account Service (HIP-632)
  in **v0.56.7**; both active on mainnet and testnet. Local tooling: `solo` / `hiero-solo` (the `hedera-local-node`
  v2.36.0+ bundled services ≥ 0.52 and was deprecated in September 2024).

<a id="NET-HED-0011"></a>**NET-HED-0011** — **The HIP-632 system contract is called with `CALL`, never `STATICCALL`.**
`IsAuthorizedRawCall` does not implement `allowsStaticFrame()` (default `false`), and `AbstractNativeSystemContract` HALTs a
system contract in a static frame. Tested on testnet (initcode through `eth_call`, 2026-10-03): same arguments, STATICCALL ⇒
`ok = false` with no data; CALL ⇒ `ok = true` + `false`. Because `MetaTxBase._requireValidSignature` is `view`,
`HederaLib.requireValid` calls through a function pointer cast to `view` (`HederaAccountAuth.asView`) — safe because the
only caller is `executeMetaTransaction` (non-view) and `0x16a` writes no state and calls back nothing; the forge
mock writes storage, so it too HALTs under STATICCALL (a regression test). BUILT. Removing `view` from the parent so
the cast disappears is an open clean-up item, done only when the parent signature changes for another reason (the
cast sits in `HederaLib.sol` (`requireValid`), marked in `HederaAccountAuth.sol:31`).

<a id="NET-HED-0015"></a>**NET-HED-0015** — **Hedera ED25519 subjects need a raw signer.** The contracts accept raw
ED25519 over the 32-byte EIP-712 digest only. HashPack/WalletConnect `hedera_signMessage` (HIP-820) signs
`"\x19Hedera Signed Message:\n" + len(message) + message` and returns a base64 protobuf `SignatureMap`:

- **ED25519: incompatible.** The wallet signs the full prefixed string (longer than 24 bytes); `isAuthorizedRaw`
  refuses any `messageHash` that is not exactly 32 bytes and verifies against those 32 bytes, not the prefixed
  string.
- **ECDSA: compatible after a transformation.** A dApp computes `keccak256("\x19Hedera Signed Message:\n" +
  len(message) + message)`, extracts the raw 65-byte signature from the `SignatureMap` and passes both; passing the
  protobuf blob reverts.

Supported signers for ED25519 subjects: the clientkeys seed (`m/44'/3030'/0'/0'/i'`) with raw signing, or an
ECDSA-alias account. A `MandateWallet` owned by an ED25519 account pays through `mtxExecuteAsOwnerRaw`
([NET-HED-0003](#NET-HED-0003)).

Passkeys on Hedera go through ERC-1271 smart accounts with OpenZeppelin P-256 (Solidity verifier when the `0x100`
precompile is absent; `has_p256_precompile` is probed per chain).

## 4. Relayer

<a id="relayer"></a>

- **Lanes** are **ECDSA** secp256k1 accounts (`m/44'/3030'/0'/0/i`, [NODE-LANE-0008](../node/submit-lanes.md#NODE-LANE-0008))
  used through their EVM alias; the JSON-RPC relay accepts only ECDSA-signed Ethereum transactions. A lane account
  must **exist** on the ledger (created by sending HBAR to the alias — HIP-583 auto-create); the adapter checks the
  lane balance before every job, and a lane with balance 0 (not yet created, or out of HBAR) sends the job back to
  the queue with a clear error, unsigned and unsent. The relayer pays gas in HBAR from its lane; the subject needs no
  HBAR and sends no transaction.
- **Fees.** Hedera has a **fixed gas price** set by its fee schedule (testnet recorded `eth_gasPrice =
  0xca900a7c00`, the 870-gwei equivalent; `eth_maxPriorityFeePerGas = 0`; `eth_feeHistory` returns a constant base
  fee and reward 0). The adapter signs type-2 with `maxFee = gasPrice × 1.2`, `priority = 0`; Hedera charges only the
  scheduled price, so the margin is not lost. The relay's balance precheck uses `gasLimit × maxFee`, so a lane needs
  ≈ `gasLimit × 1.2 × gasPrice` HBAR per transaction (not double, as alloy's `eth_feeHistory` estimate would assume —
  the reason the adapter does not use the generic `Chain::fees`).
- **Gas limit**: estimate + 20 %. Hedera charges **at least 80 % of the gas limit** (HIP-185), so never set a high
  limit "to be safe"; cap `max_gas_per_tx` (the network allows 15 M per transaction).

<a id="NET-HED-0008"></a>**NET-HED-0008** — **Hedera runs `lane_runner` (one transaction in flight per lane), with no
pipeline and no replacement; a slot is gap-filled only past its job's deadline.** Hedera has **no mempool**: the relay forwards a transaction to one consensus
node; it reaches consensus in seconds or is refused at precheck. So there is no replacement of a stuck transaction (a nonce never hangs
in a mempool), and pipelining several nonces in one lane is dangerous: nonce N+1 can
reach consensus (through another node) before N ⇒ `WRONG_NONCE`, and the relayer still pays the node fee — so Hedera does not run the EVM runner (`submit.rs`). The runner
reads the committed nonce before each job; lanes run in parallel. The lane checks `chain_uid` at start (a mismatch stops it), refreshes the token list every 15 s and reports a `MinNonceNotIncreasing` revert on an invalidation already in force as consumed `already_invalidated` (P5).
The expiry read ([NODE-LANE-0009](../node/submit-lanes.md#expiry-read)) is an `eth_call` at a block named by hash
(`{blockHash, requireCanonical}`), which the JSON-RPC relay answers from version 0.80 on: the relay must be 0.80 or
newer. An older one refuses the read, and the job waits under `EXPIRY_UNREAD`, [held](../node/submit-lanes.md#expiry-hold),
never `dead` (BUILT). The version is from the relay's public source and was not tested live.

**One gap-fill** (controller call 2026-12-26, from the recheck of `f8d4e7a52`, row RC-2; **BUILT** on branch
`node-pool-round`, UNAUDITED: `ChainAdapter::filler`). A transaction the relay took (it
returned a hash) can still miss consensus: its nonce stays unused while the lane has that one transaction in flight.
Past the job's own `validUntil`, with the committed nonce still showing the slot unused, the lane sends a 0-value
transfer of the lane key to itself at that nonce. Whichever of the two reaches consensus takes the slot: the job's own
transaction settles the job as ever; the fill's receipt, whatever its status, puts the job back in `queued`, where
[NODE-LANE-0009](../node/submit-lanes.md#expiry-deadline) ends it. The job is not `dead` before the slot is taken, no fill is sent before
the deadline of a job the lane can read (the runner's grace of 30 s after it), and a subject nonce read as spent ends the job `consumed` with no fill. The fill is a send of the lane's own key under its
usual gas cap and balance rule. One that cannot be made (a lane with no HBAR, a relay that refuses it) leaves the job
`broadcast` under `GAP_FILL_WAITS` with the cause, reported once per slot (each later refusal is in the log) and tried again after 1 s, then twice as long
each time, to a cap of 60 s. A fill the relay took and nothing shows for 5 s is sent again, signed at the current price; every hash
sent stays asked for its receipt, also when the relay refuses the second send. A PQZ debit's deadline here is its verdict's `validUntil`, when sooner than its
envelope's: its slot is filled then, and the job is sent again under a new verdict.
<a id="hedera-unreadable-in-flight"></a>A job in flight whose payload this build cannot read (a job shape of another
release, met at a restart) has no deadline the lane can read, and 0 is no deadline (controller call 2026-12-26; owner:
no; **BUILT** on branch `node-sui-epoch`, UNAUDITED; before it the slot was filled at once when its transaction was not
seen, so a transaction of it still on its way lost the slot to the fill). The lane fills the slot only after the transaction was unseen for 10 minutes by the time of the chain's newest
block, read from the first endpoint, never by the node's clock. The 10 minutes count from the first round after the
restart in which it was unseen, and anew when it is seen pending; the fill is sent only while the lane account's
committed nonce still stands at the slot. A transaction on Hedera is valid for at most 180 seconds (the network's
setting `transaction.maxValidDuration`; Hedera's documentation, transaction properties, read 2026-12-26), so no
transaction the relay made of the job is still on its way then. The signed bytes themselves carry no time, and
whoever holds them can have them wrapped again until the nonce is used: which is why the fill is sent only at the
standing nonce and the job ends `consumed`, never `dead`. The job ends by
[the rule of a job in flight that cannot be read](../node/job-api.md#unreadable-in-flight): its own successful receipt
makes it `mined`, at any time, after the fill too; anything else ends it `consumed` with `unknown`; it is never `dead`,
never back in the queue and never sent again. Test:
`hedera::tests::an_unreadable_hedera_job_in_flight_waits_for_its_slot` (the node's clock an hour ahead of the chain's);
mutants `hedera-unread-slot-filled-before-ten-minutes`, `hedera-unread-slot-by-the-node-clock`.
A slot found used on two rounds with the job's transaction still not seen ends by the
[consumption read](../node/submit-lanes.md#NODE-LANE-0009): spent `consumed`, unspent `queued`, no read `consumed` with
kind `unknown` and the hash sent. After a fill was sent its receipt is waited for first, for one minute. "Used" is a committed nonce above the slot; a lower one is an endpoint behind. That the relay admits such a transfer is from its public source (0.80.0
and 0.83.2) and was not tested live. Tests:
`hedera::tests::an_unseen_hedera_transaction_gives_its_slot_to_a_filler` (a hash returned, no receipt, the job's
`validUntil` passed: one 0-value self-transfer at the slot; its receipt: the job `queued` and the lane leases the next
one; before the deadline: no fill), `a_refused_hedera_filler_leaves_the_job_broadcast_by_name`,
`a_refused_resend_keeps_the_hedera_filler_sent_before`,
`an_unreadable_hedera_job_in_flight_waits_for_its_slot` (with the job's own receipt first: settled by it),
`a_used_hedera_slot_is_judged_by_the_subject_nonce`; mutants `hedera-fill-before-the-deadline`,
`hedera-slot-never-filled`, `hedera-a-refused-resend-drops-the-sent-fill`.

The subject has no sequence on the path: the
meta-tx lane is `batch = H(entryRef)` inside each contract, so an op held back on contract 1 does not block the same
subject on contract 2 (anti-lock test in forge and end to end). Routing: `main.rs` picks the runner by
`ChainCfg::uses_adapter()` (= `family != "evm"`), so Hedera goes through `adapters::build` → `HederaAdapter` +
`lane_runner`/`index_runner`; `is_evm()` stays for config checks (Hedera needs only `evm_chain_number`, no `network`);
`chain_key()` ignores `network` for EVM-like families, so it is always `hedera:<chainId>`. The open gateway and the
DEX matcher HTTP routes are EVM-only until the gateway goes through `ChainAdapter`. BUILT.

<a id="NET-HED-0005"></a>**NET-HED-0005** — **Each Hedera status code maps to one outcome class; a billed failure is never
requeued without limit** ([NODE-LANE-0014](../node/submit-lanes.md#NODE-LANE-0014)). SPECIFIED (built: every known code
except `CONTRACT_REVERT_EXECUTED` requeues — `hedera.rs:96-98` `requeues`, `:183-195` `tx_status`, runner
`adapter.rs:293-299` — with no attempt cap: the client only counts `attempt_count`, the store only counts,
`store/sqlite.rs:162`):

| Code | Reached consensus / billed | The lane's nonce (read at v0.79.4, not run) | Class |
|---|---|---|---|
| `CONTRACT_REVERT_EXECUTED`, ABI revert data | yes | used | `Reverted` (final; the consumption check `op_consumed` runs first, [NODE-LANE-0009](../node/submit-lanes.md#NODE-LANE-0009)) |
| `INSUFFICIENT_GAS` in a receipt, `MAX_CHILD_RECORDS_EXCEEDED` | yes | used | `Reverted` (final) — no parameter change makes the next attempt different |
| `INVALID_ACCOUNT_ID`, `CONSENSUS_GAS_EXHAUSTED` | yes | unused as the consensus node's own code; used where a callee's bytes spell it (the paragraph below) | never `Reverted` (was `Reverted` with the row above, which was wrong: the transaction never ran); built again one a pause as `WRONG_NONCE` is, to the job's deadline: the chain's throttle, and an account of the lane or of the relay that is missing |
| `INVALID_SIGNATURE` | yes | either | the nonce's read decides (the paragraph below); never `Reverted` on the code alone |
| `WRONG_NONCE` | yes (node fee) | unused as the consensus node's own code; used where a callee's bytes spell it (the paragraph below) | requeue with the committed nonce re-read, one build a pause; never `Reverted` (the paragraph below; was: once, the second time ⇒ `Reverted`) |
| `BUSY`, `PLATFORM_TRANSACTION_NOT_CREATED`, `THROTTLED_AT_CONSENSUS`, `DUPLICATE_TRANSACTION`, `TRANSACTION_EXPIRED`, `INVALID_TRANSACTION_START`, every other relay precheck error (`submit_outcome`) | no | not established as a result at consensus; `INSUFFICIENT_GAS` as a precheck refusal: unused | requeue (free), still bounded by `chain.max_attempts` |
| the relay's three names for an outcome it does not know: code `-32010` (its request timed out), code `-32603` (its internal error), a message with `Consensus node error` (BUILT on branch `node-sui-epoch`, UNAUDITED) | unknown: the bytes may have gone out | unknown | no requeue: the same bytes are sent again, as after a transport error, and the job is not put back as refused ([the gate](../node/submit-lanes.md#settle-sent)); test `hedera::tests::a_hedera_fill_is_sent_once` |
| `INSUFFICIENT_PAYER_BALANCE`, `INSUFFICIENT_ACCOUNT_BALANCE`, `INSUFFICIENT_TX_FEE`, `PAYER_ACCOUNT_NOT_FOUND`, `MAX_GAS_LIMIT_EXCEEDED`, `INVALID_ETHEREUM_TRANSACTION` | lane-side fault | `INSUFFICIENT_PAYER_BALANCE`, `INSUFFICIENT_TX_FEE`: either (given before the nonce is raised, and by the execution itself after it); `MAX_GAS_LIMIT_EXCEEDED` as a precheck refusal: unused; `INVALID_ETHEREUM_TRANSACTION`: either; `INSUFFICIENT_ACCOUNT_BALANCE`, `PAYER_ACCOUNT_NOT_FOUND`: not established | requeue + lane balance breaker ([NET-HED-0012](#NET-HED-0012)); not counted in the subject's grief score |

**Not implemented** (owner 2026-12-27): Hedera is not supported yet, and the paragraphs below stay SPECIFIED text with
no code and no `solo` run; they are taken up only if Hedera becomes eligible ([NET-EVM-0020](evm.md#NET-EVM-0020)).
**A `Reverted` row is final only under [NODE-LANE-0026](../node/submit-lanes.md#NODE-LANE-0026)** (controller calls
2026-12-26 and 2026-12-27; SPECIFIED, and it holds before this table is built). A failure at consensus can leave the
lane's Ethereum nonce unused, and the same Ethereum bytes can then be wrapped again by whoever holds them. **The
nonce column** is read from the consensus node's source at v0.79.4 and the assertions of its `NonceSuite`, not run:
the nonce is raised in one place, after the check of the accounts, of the callee and of the nonce and after the gas
is charged, so a failure before that place leaves it unused and one after it has used it. The run on the local
network (`solo`), each code forced and the nonce read after it, is the open check; it takes the place of "each code
forced before the table is built". *A code read as using the nonce:* its row stands, and `Reverted` ends the job
once the nonce reads past the transaction's and the subject's mark was read, both at or above the failure's block.
*A code read as leaving the nonce unused,* which `WRONG_NONCE` is: that transaction never ran, and it never ends a
job `reverted`. The job is `broadcast` and is built again with the committed nonce re-read, one build a pause (the
lane's setting, default 60 s) and none after the job is settled or past the read at its deadline: that is the bound
of the rebuilds, and it takes the place of "the second time ⇒ `Reverted`", which goes. Once the nonce is past that
transaction's, the mark decides: spent `consumed`, unspent built again. Each rebuild's node fee is the lane's, metered
by the breaker; none counts as the job's attempt. *For every other code* (either, not established, one the list does
not know) the code does not decide and the lane's nonce does, read at a block at or above the failure's (controller
call 2026-12-27). Not past the transaction's nonce: unused, whatever the code, since a nonce only grows. Past it:
used, but the read does not tell this transaction from another of the lane that signed the same nonce (a fill, a
rebuild, the same bytes wrapped again), and no read of the nonce at a past time exists to tell them apart, so the
job is not `Reverted`: the mark decides, spent `consumed`, unspent built again once (the end of this paragraph), the
fee the lane's (NODE-LANE-0026, point 2). A nonce not read, or read below the failure's block, ends nothing; so does a
code read as using the nonce
whose nonce reads not past. **The nonce is the mirror's own, at a named block:** the relay's answer at `latest` may
be its own count, raised at every receipt whatever the result, so the node asks at the head's number and takes the
answer only where the head read before and after are within the relay's range of each other; else unread (read at
relay v0.83.2 and mirror v0.169.1, not run). A code that leaves no receipt (the relay's `-32003`) is no receipt yet
and ends by the slot's own path ([NET-HED-0008](#NET-HED-0008)), not by this table. Of the codes that leave the
nonce unused, three are beyond a job's fields and are rebuilt every pause, to the job's deadline, with no second
failure refused by the node (controller call 2026-12-27): `WRONG_NONCE` (the nonce is the node's field),
`CONSENSUS_GAS_EXHAUSTED` (the chain's throttle) and `INVALID_ACCOUNT_ID` (the lane's account, or the relay's own, is
missing; the node warns the operator of it once, naming the lane). Any other that a job's fields may force past the
simulation counts as the job's until the `solo` run shows
otherwise: one rebuild, and its second such failure is the node's own refusal, ended after the mark's read
(NODE-LANE-0026, point 2; review row ALL-11). A relay's refusal of the send keeps the hash the same way.
**The three are never counted only while the lane's nonce reads not past the transaction's** (controller call
2026-12-27): there the code can only be the consensus node's own, and the attempt cost the lane a node fee and no gas.
The reason in a receipt is not the consensus node's alone. A contract that reverts with the bytes of a code's name,
and an execution that halts under a name this table does not know, give the relay the same reason with the nonce used
and the gas paid (read at v0.79.4, not run), and a callee chooses those bytes: counted never, it would make the lane
pay the gas every pause until the job's deadline. So a failure that is not `Reverted`, whatever its code, whose nonce
reads past the transaction's is built again once, and the job's second such failure is the node's own refusal: the job
ends as a refused job that was sent, mark spent `consumed`, unspent by
[the rules of a sent job](../node/submit-lanes.md#settle-sent) and never sooner. That is the rule of the sentence
before for a code that counts as the job's (NODE-LANE-0026, point 2), not a second one; "at most two unsettled jobs a
lane" bounds slots, not this fee. A true `WRONG_NONCE` below the standing nonce reads past too and counts the same:
the reads do not tell it from a callee's bytes. The count is kept by job in memory. A restart starts it again, so a
restart can cost the lane one more such attempt, bounded as before by the pause and the job's deadline. Tests
(SPECIFIED): a receipt of reason `WRONG_NONCE` with the nonce read not past is built again a second and a third time,
nothing counted; the same receipt with the nonce read past is built again once, and the job's second ends it,
`consumed` with the mark spent and else no sooner than a sent job ends; a halt's name the table does not know, the
same; the count is by job and gone after a restart. Mutants: the count taken with the nonce not past; no count with it
past; the second failure ends the job `reverted`, or `dead` while a kept hash may land.

Every "yes" row feeds the breaker ([NODE-LANE-0013](../node/submit-lanes.md#NODE-LANE-0013)). A "yes" row whose
consumption read shows the subject nonce not moved
feeds the `from` subject's grief score ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)); one reported
`consumed` (the nonce moved: the op landed through
another relayer, or the subject spent it) counts nothing there, the lane bears it. Why: a wallet contract as `from` whose
`isValidSignature` burns ≈ 0 gas under `eth_estimateGas` but the full 50 k ERC-1271 cap (`MetaTokenBase._erc1271Gas`,
`SigCheck.ERC1271_GAS`) at consensus makes an out-of-gas, which as built requeues until `validUntil`, each round costing the lane ≥ 80 % × (estimate × 1.2).
Tests: receipt `INSUFFICIENT_GAS` ⇒ `reverted`, no requeue; `WRONG_NONCE` twice ⇒ second `reverted`; a job beyond
`max_attempts` ⇒ `dead ATTEMPTS_EXHAUSTED`; a failed receipt's fee lands in `spent`. Other outcomes: no receipt at
the mirror yet ⇒ `TxStatus::Unknown` (the runner waits until the payload expires; the relay's `-32003` in place
of a receipt is no receipt yet, not a failed read:
[submit-lanes.md](../node/submit-lanes.md#send-not-taken), BUILT); receipt `status 0x0` with ABI revert data or
`CONTRACT_REVERT_EXECUTED` ⇒ `Reverted{reason}` (permanent); a relay precheck refusal of `eth_sendRawTransaction` ⇒
`adapter::Rejected`; "duplicate" = that very transaction landed ⇒ treated as sent; an expired
payload ⇒ `dead` at `build`, before the lane-balance check. Only strings from the known code set are read as Hedera
codes.

<a id="NET-HED-0012"></a>**NET-HED-0012** — **`HederaAdapter` reports `tx_fee` (`gasUsed × price` of every receipt,
including `status 0x0`) and `lane_balance`**, which the runner feeds to the breaker
([NODE-LANE-0013](../node/submit-lanes.md#NODE-LANE-0013)). SPECIFIED. Why: as built the adapter implements neither (both
default to `None`, `adapter.rs:112-118`; `hedera.rs` implements only `op_consumed/build/sign/submit/tx_status/…`), so
neither `gas_budget` nor `min_relayer_balance` ever sees a Hedera sample; only the zero-balance check in `build`
(`hedera.rs:163-166`) stops a drain loop. Tests: a failed receipt still adds to `spent`; a balance below
the floor stops the lane taking work.

<a id="NET-HED-0013"></a>**NET-HED-0013** — **Mesh and gateway verify a 64-byte Hedera ED25519 signature locally under
`sig_kind = "hedera_ed25519"`** before any simulation ([NODE-MESH-0016](../node/mesh.md#NODE-MESH-0016)): the decoder checks
length 64, `from` in long-zero form, and ed25519 over the digest with the account key read once from the mirror node
(`/api/v1/accounts/0.0.N` → `key`, cached). Genuine `erc1271` stays subject to the per-peer simulation budget.
SPECIFIED. Why: as built, `sig_kind` is only `eoa`/`erc1271` and `check_evm` returns `Ok` for every non-EOA intent
(`mesh/digest.rs:193-195`), so garbage intents force every peer to
simulate.

Residual risk, stated: a subject can change state after simulation — an ED25519 subject `CryptoUpdate`s its key to a
KeyList (HIP-632 reverts, burning the 100 k cap), dissociates or removes KYC from the receiver, or spends the balance
with its own `ContractCall`; Hedera charges ≥ 80 % of the gas limit. Each signature works at most once
(`CONTRACT_REVERT_EXECUTED` is final), but fresh signatures are free, so the bound is per subject through the grief
score (`subject_grief`; not yet in code) ([NODE-LANE-0015](../node/submit-lanes.md#NODE-LANE-0015)). The node-wide adapter rules apply as written: signed
fields from the payload ([NODE-LANE-0016](../node/submit-lanes.md#NODE-LANE-0016)), `max_value_out = 0` for meta-tx jobs
([NODE-LANE-0017](../node/submit-lanes.md#NODE-LANE-0017)), no adapter journal of its own, and one custody key per family
([NODE-LANE-0020](../node/submit-lanes.md#NODE-LANE-0020)); the lane-deposit and immutable-program rules do not apply
(no lane-paid rent; factory implementations are already immutable).

Endpoints (BUILT, scaas-rpc T14): the relay is read through the chain's `rpc_urls` pool as on EVM. `build`'s reads (the lane
balance, the simulation, the views) fail over ([CLI-RPC-0004](../clients/scaas-rpc.md#CLI-RPC-0004)); the receipt status, the
lane nonce, `op_consumed` and the gas price are the first endpoint's only, so no failover endpoint's answer makes a job `dead`.

## 5. Finality and events

<a id="finality"></a>

Hashgraph aBFT: a transaction in a record file is **final**. The relay's "block" is a record file (~2 s), read from
the mirror node (a few seconds behind). `final_head` = the newest block the mirror returns (mode `instant`, depth 0),
with the head-hash quorum across `rpc_urls` as on EVM. The relay truncates the 48-byte record-file hash to 32 bytes
(`0x` + 64 hex) — stable and equal to `block_hash(height)`. The node accepts `finality.mode = "instant"`
for `hedera` (= depth 0). Events are `PaymentSettled` and `MetaTransactionExecuted` of registered tokens, normalised
exactly as on EVM (`indexer::encode_event`) (lowercase `0x`; an ED25519 account
without alias in long-zero form; tokens and ECDSA accounts at their real EVM addresses). The relay's `eth_getLogs`
allows 1 000 blocks per call, equal to the indexer's step cap. The token list is the node store's per-namespace set
(no `params.tokens`; the legacy pull path read it from `node_config`); an empty list never advances the cursor ([NET-ALL-0006](README.md#NET-ALL-0006)).

## 6. Mandate and DEX

<a id="mandate"></a><a id="NET-HED-0003"></a>**NET-HED-0003** — **`HederaMandateWallet` checks HIP-632 64-byte signatures on every entry** (controller ruling, pending the owner). Since the
merge the wallet is `MandateWallet` on `UAMetaTxBase` with `IS_HEDERA` (T3b, [mandates.md](../contracts/mandates.md#mandatewallet)): on
the native branch of every named entry (`mtxSetMandate`, `mtxSetPayee`, `mtxRevokeMandate`, `mtxPayUnderMandate`,
`mtxDelegateRevoke`, `mtxExecute(UAEnvelope, …)`) a 64-byte signature from an address without code (a native ED25519
account), owner or delegate, is checked through HIP-632 `isAuthorizedRaw` over the entry's digest, on the same lanes
([CTR-ACC-0006](../contracts/mandates.md#CTR-ACC-0006)); every other signature takes the EVM path, and a contract never takes
HIP-632. The flat `mtxExecuteAsOwnerRaw` is in legacy (MD-11 (a)). `isValidSignature` (ERC-1271) stays ECDSA: it runs under
STATICCALL, where HIP-632 halts, and the token is not special-cased. So an ED25519 owner pays by hand through its signed
`mtxExecute(UAEnvelope, token, 0, payWithFee…, UASig)`, never with `from = wallet`. The owner's entry is relayed as a named
job ([NODE-JOB-0020](../node/job-api.md#NODE-JOB-0020)) or submitted by the owner. Tests: forge with a `vm.etch` HAS mock
(`test/wallet/MandateWallet.t.sol` `HederaMandateWalletTest`, `MandateWalletMerged.t.sol`
`test_hederaEd25519OwnerSignsHip632`, `test_hip632RefusedForAContract`) — an ED25519 owner sets the mandate and pays by
hand, an ED25519 delegate pays and revokes, a pay with a mismatched `PayMeta` is refused; a meta-tx with `from = wallet`
fails ERC-1271. BUILT.

DEX (BUILT, P2b–P5; `MetaTxDex` and `SCaaSDexV1` are in `legacy/p5/`): `SCaaSDex.mtxSettle` pulls each SCaaS leg through the sell token's
`mtxTrade`, whose signature check is the Hedera token's own (HIP-632 for a 64-byte ED25519 signature, ECDSA,
ERC-1271), so an ED25519 subject trades with no allowance ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015)). HIP-632
signers are not contracts, so they can never call `approve` on a SCaaS token
([CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)); they wrap a SCaaS underlying by signature
([CLI-SGN-0036](../clients/signers-clientkeys.md#CLI-SGN-0036)).

## 7. HTS tokens

<a id="hts"></a>

An HTS token (e.g. USDC on Hedera) has an ERC-20 facade at its long-zero address (HIP-218/376). It is used only
behind a **tier-2 wrapper** (an `WRAPPED` token with `IS_HEDERA`) with the HTS token as `underlying`; the
contract must **associate** the HTS token before receiving it (`SUCCESS (22)` or `TOKEN_ALREADY_ASSOCIATED_TO_ACCOUNT (194)`;
`HederaLib.sol` (`checkAndAssociate`), [wrappers](#wrappers)); users grant the HTS allowance **to the wrapper
contract** (valid under [CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)). Risk, stated: protocol-level HTS
allowances cannot be restricted to contracts, so the system never uses an HTS allowance outside a wrapper.

<a id="NET-HED-0007"></a>**NET-HED-0007** — **Wizards and wallets read every key of the HTS issuer and warn before a
wrapper is created.** Beyond the fee-schedule key: a **wipe** key erases the wrapper's underlying balance (backing
lost); a **freeze**/**KYC** key or **pause** blocks the wrapper and so every holder; a **supply** key does not touch
the wrapper's balance but is a value risk. None is refused on chain (Hedera USDC carries these keys); the wizard and
wallets read `getTokenKey(u, k)` for each of ADMIN, KYC, FREEZE, WIPE, SUPPLY, FEE_SCHEDULE, PAUSE and show the
warning, which also goes into the wrapper's risk disclosure. SPECIFIED.

## <a id="wrappers"></a>8. Wrappers

<a id="wrappers"></a>

<a id="NET-HED-0014"></a>**NET-HED-0014** — **Hedera v2 wrappers check every underlying in `initialize`, fail-closed,
through the HTS precompile `0x167`.** There are no Hedera wrapper children (P1d): `WrappedLib` init calls
`HederaLib.checkAndAssociate` under `IS_HEDERA`, and a native (HBAR) leg has 8 decimals, the tinybar (controller ruling, pending the owner): a native wrap's `amount` is in tinybars while the relay's transaction `value` is in weibars (18 decimals), so a client passing an 18-decimal amount gets `NativeValueMismatch` (it fails safe); the HIP-632 signature rule is the `IS_HEDERA` branch in `MetaTokenBase`
(`HederaLib.requireValid`), as the v1 `HederaMetaToken` (`legacy/p5`) did, and kind `NORMAL` on Hedera is `NormalToken` with `IS_HEDERA`. In `initialize`, for every underlying `u`:

1. `isToken(u)` → `(rc, isHts)`; `rc ≠ SUCCESS` ⇒ `HtsQueryFailed(u, rc)`.
2. If `isHts`: `getTokenCustomFees(u)` with `rc ≠ SUCCESS` or an undecodable result ⇒ `HtsQueryFailed(u, rc)`; any
   fixed, fractional or royalty fee entry ⇒ `UnderlyingInvalid(u)`.
3. If `isHts`: `associateToken(this, u)`; anything but `SUCCESS` (22) or `TOKEN_ALREADY_ASSOCIATED_TO_ACCOUNT` (194)
   ⇒ `AssociateFailed(rc)`. There is no separate associate function: a token whose legs cannot be associated is never
   born.

A fee-schedule key can still add a fee later; it is not refused on chain (major HTS stablecoins carry one) — the
wizard and wallets read `getTokenKey(u, FEE_SCHEDULE)` and warn ([NET-HED-0007](#NET-HED-0007)). Domain, ABI, events and
tests are the EVM ones. BUILT.

<a id="NET-HED-0006"></a>**NET-HED-0006** — **The v1 HTS wrapper checks custom fees and associates in `initialize`,
fail-closed, and the permissionless associate function is removed.** Why: an HTS underlying with any fixed,
fractional or royalty fee breaks a wrapper — `MetaToken.wrap` measures what actually arrived (fine for receiver-side fees)
but `unwrap` sends exactly `amount` (`MetaToken.sol:134-139`), so a fixed fee in the same token or a fractional fee with `netOfTransfers = true` is
taken from the wrapper again (`balanceOf(this) < totalSupply`, the last redeemer is stuck), and a fixed fee in HBAR
makes every `unwrap` revert (the wrapper holds no HBAR), locking the reserve. v2 refuses these in `initialize`
([NET-HED-0014](#NET-HED-0014)). The v1 `HederaMetaToken`, which only associated (the permissionless
`associateUnderlying()`), was removed from the build in P5: it, `OpenFactoryV1` and their tests are in `legacy/p5`;
`DeployHedera.s.sol` registers no `META v1`, so no v1 Hedera token can be created. BUILT (P5).

Forge tests (`HederaV2.t.sol`, mock `0x167`): any custom fee ⇒ creation reverts; every HTS leg is associated; a
failed or undecodable query ⇒ `HtsQueryFailed`.

**Hedera is not a deployment target while HSCS lacks EIP-2537** (owner 2026-12-05, [NET-EVM-0006](evm.md#NET-EVM-0006)'s Change
of that day): it is treated as every other EVM chain without the BLS12-381 precompiles. The per-kind refusals below stay
in the code as built; they follow from that rule and are not a separate disablement. `deploy.sh hedera` runs the live
fork gate before anything is sent and is refused there, `FORK_NO_EIP2537`, nothing sent
([NET-EVM-0006](evm.md#fork-live-gate)'s Change of 2026-12-21; BUILT, `bf679b7a3`, `test_fork_live_gate.py`).

Classical Zether never runs on Hedera: HSCS has the bn254 precompiles (`0x06`–`0x08`) but not BLS12-381 (EIP-2537),
and classical Zether is BLS12-381 only ([CTR-ZTH-0032](../contracts/zether.md#CTR-ZTH-0032); the bn254 line is legacy,
`smartcontracts/evm/legacy/ua6/`). `ZetherLayer` refuses a Hedera env, `DEPLOY_ZETHER` a Hedera deploy, and the Hedera
registry gets no `zether-bls12381` ([CTR-ZTH-0052](../contracts/zether.md#CTR-ZTH-0052)). `bls12381-multi` (`0x0121`) is **disabled** on Hedera for
the same reason (owner-confirmed 2026-11-19, [ARCH-POS-0018](../decisions/ARCH-POS-0018.md), Q-SW1: a software BLS12-381 registration
would cost 5 to 23 times the 15 M per-transaction limit): the deploy probe fails, the registry gets no `0x0121` verifier and the
deploy book names the kind's path (`ua_kind_0x0121`), BUILT; [CTR-UA-0054](../contracts/accounts.md#CTR-UA-0054). PQZ never runs on Hedera either
(`PqzLayer` refuses a Hedera env; HSCS has no `PQZ` precompile), in both verifier modes: the refusal is the release flag
`env.hedera`, independent of `pqzVerifyMode`, a retained exception to the one-rule wording of the verifier mode until a later
Hedera item ([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)).

## <a id="conformance"></a>9. Conformance

<a id="conformance"></a>

- **Forge** (`smartcontracts/evm/test/hedera/`): precompile `0x16a` mocked with `vm.etch`. Forge 1.3.5 has no ed25519
  cheatcode, so the mock models the account key having signed exactly these 32 bytes with a 64-byte compact secp256k1
  signature; real ed25519 is checked by the client verifier and Rust against the shared KAT vectors; the account → key
  mapping mirrors Hedera state; unknown accounts revert (as on the network); HTS `0x167` mocked. Cases: ED25519 pay;
  bad signature / other key / unknown account; ECDSA still works; ERC-1271 still works; DEX ED25519 leg; mandate with
  ED25519 owner; associate; **anti-lock**; shared KAT vectors.
- **Rust**: receipt/log/block decoders on **vectors recorded from the testnet relay**
  (`scaas-node/tests/vectors/hedera_testnet.json`), decoder proptest; end-to-end `tests/e2e_hedera.rs` (`#[ignore]`) on
  anvil `--chain-id 298`: two lanes from a 24-word mnemonic, payment through `lane_step`, finality through
  `index_step`, anti-lock end to end.
- **Results (2026-10-03):** forge 24 Hedera tests (157 overall) green; client verifier suite 118 tests green (4 Hedera); Rust
  9 adapter tests (including proptests of 2 × 2 000 cases) + `e2e_hedera` green (anvil 298, port 31960); connector
  `node --test` 4 green — a Node.js ed25519 signature equals the Python one byte for byte on the shared vector.
- **Smoke on real Hedera EVM without an account or HBAR** (v1, `legacy/p5/script/hedera/HederaSmoke.sol` +
  `testnet_smoke.py`; not ported to the token tree): constructors run as initcode through `eth_call` on the testnet relay (the mirror node's web3
  runs the services' EVM library and system contracts). Result 2026-10-03: `OpenFactory` + `HederaMetaToken` + clone
  deploy (TSTORE/MCOPY available); an ECDSA meta-tx payment ⇒ `ok`, the shop receives 100; a wrong ED25519 signature
  for the real ED25519 account `0.0.6000019` through the real `0x16a` ⇒ `MetaTxBadSignature`; a non-existent account
  ⇒ `MetaTxBadSignature`; `EXTCODESIZE` of an EOA = 0 (the `_isContract` branch is right); `0x16a` answers CALL and
  HALTs on STATICCALL.
- **Smoke on every services release:** the `_isContract(from)` branch relies on `EXTCODESIZE(EOA) == 0`, measured
  once. Hedera already has account facades (HIP-719 for tokens, HIP-906 for HBAR allowances); if an EOA ever had
  code, an ED25519 account would fall to ERC-1271 and could not spend (fail closed, funds stuck). `HederaSmoke` runs
  again on every services upgrade (the chain profile records the version checked); a mismatch ⇒ chain `paused` until
  reviewed.
- **Gaps:** `solo` (≥ 8 GB RAM, many containers) does not run on the shared build host. Anvil differs from Hedera:
  it has a mempool, no real `0x16a`/`0x167`, and does not charge 80 % of the gas limit. The positive HIP-632 path is
  untried on a live network. With a funded testnet account: deploy a v2 `IS_HEDERA` token, pay once with an ED25519
  account and once with an ECDSA alias; confirm that `msg.sender` (and the receiving/signing address) of an ECDSA
  account with an alias is the alias, not the long-zero form; confirm the relay returns Hedera codes (`WRONG_NONCE`…)
  in `revertReason` / precheck errors as the adapter reads them.

## 10. Limitations

<a id="limitations"></a>

- <a id="NET-HED-0010"></a>**NET-HED-0010** — **HashPack `signMessage` and threshold/KeyList accounts are seams.** HIP-820
  messages and compound keys could be verified with `isAuthorized(address, message, SignatureMap protobuf)` (which
  also supports threshold keys and KeyLists); that needs a `SignatureMap` decoder in Solidity and a live-network test
  — a follow-up investigation, not scheduled work.
- <a id="NET-HED-0001"></a>**NET-HED-0001** — **HCS anchoring is an open owner requirement.** Consensus Service topics as
  a tamper-evident audit log (hashes of decisions submitted with `TopicMessageSubmitTransaction`, timestamped by
  consensus) are a candidate transport for anchoring commitments ([client data protection](../integration.md#data-protection));
  not specified. Status `open` (PLANNED where the anchoring seam exists).
- <a id="NET-HED-0002"></a>**NET-HED-0002** — **The Hedera Schedule Service is an open owner requirement.** Scheduled
  transactions (`ScheduleCreateTransaction` / `ScheduleSignTransaction`, multi-signature collection over time) are a
  candidate for high-risk approvals; not specified. Status `open`.
- The payer-account sponsorship and HTS-token relayer rewards described in early requirements are not used
  ([NET-HED-0004](#NET-HED-0004)); a relayer is paid back by token fees in the meta-tx, as on every EVM chain
  ([contracts/metatx](../contracts/metatx.md)).

## <a id="paymeta-relayfee"></a>Pay-meta and relay fee (metatx split)

Spec `docs/superpowers/specs/2026-10-27-metatx-split-design.md` §6.2 / §7.2; rules [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026) and [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027); decisions CTR-MTX-0026 / -0027 (commit per family below). Status BUILT unless a line says owed.

Hedera runs the same EVM contracts, so the pay entries with `PayMeta` (`mtxPay`, `mtxPayWithPayeeFee`, `payWithFee`,
`payWithFeeToUA`; `mtxPayMeta` / `uaPayMeta` are in legacy since the merge) and `RelayFeeRouter` (CTR-MTX-0026 / -0027) are the EVM ones
([evm.md](evm.md#paymeta-relayfee)). What differs is the signature rule, which the split keeps inside `MtxPipelineLib`
(`requireSignature`): a 64-byte signature from an address with no code goes to the HIP-632 `HederaLib.requireValid`
(a library the pipeline library links); otherwise the ERC-1271 / ECDSA rule. The Hedera mandate wallet and
`SmartKeyAccount` keep their own composition (they do not link the library). No Hedera-specific figure was measured; the
EVM figures stand as an upper bound for the token paths. Gas is priced by the node's simulation as for any call. The node's
relay-fee rules are the EVM ones ([NODE-JOB-0037](../node/job-api.md#NODE-JOB-0037)): the Hedera lane runs the EVM guard, so a
token's `convert = true` converts at its `rate` against the quote, and a derived payer is refused unless its token has a
`rate` and `convert = true` (owner 2026-12-04).
