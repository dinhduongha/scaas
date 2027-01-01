# Signers and clientkeys

How a subject's keys are created, stored and used on the client: wallet standards, passkeys, the seed vault, role
keys, the backup-key switch, family encoders and connectors, Zether keys, and the rules for what a signer may sign.
`clientkeys` is the JavaScript library for a browser client and for any ERP portal, and the JavaScript reference for the byte formats; it signs
on the user's device and never sends secrets anywhere. Status: passkeys, the seed vault (v2), Zether keys, the UA tree with its UA
signers, the UA KEM key, seal and containers **BUILT** (clientkeys 1.0.0, EVM-only family encoders; §9); everything else here **SPECIFIED** unless marked.
The one signer of every client other than a browser is `ua-rs` ([CLI-UAL-0001](ua-libraries.md#CLI-UAL-0001)), which reproduces clientkeys' rows.

**Contents**

1. [Scope](#1-scope)
2. [Custody axes](#custody-axes)
3. [Signing policy](#signing-policy)
4. [Wallet standards](#wallet-standards)
5. [What a signer may sign](#5-what-a-signer-may-sign)
   - 5.1 [Meta-transaction calls and trade orders](#51-meta-transaction-calls-and-trade-orders)
6. [Passkeys](#6-passkeys)
7. [Seed vault](#7-seed-vault)
8. [Backup-key switch](#8-backup-key-switch)
9. [Derivation and role keys](#9-derivation-and-role-keys)
   - 9.1 [The UA KEM key, seal and containers](#91-the-ua-kem-key-seal-and-containers)
10. [Connectors](#10-connectors)
11. [Zether keys](#zether-keys)
12. [Zether balance reading](#12-zether-balance-reading)

## 1. Scope

<a id="scope"></a>

In scope: (1) a deployment switch "backup key required" (default off); (2) vault v3, bound to the device by a
non-extractable WebCrypto key; (3) one scrypt cost, with the mobile failure mode handled; (4) Sui verification of added
and recovered keys (payload encoding in every client language, [NET-SUI-0016](../networks/sui.md#NET-SUI-0016)); (5) role keys
(`deriveRoleKey`) and seed signers for Soroban, Aptos and Solana; (6) non-EVM passkey signers; (7) wallet connectors for
every family as one implementation shared by app and portals.

Out of scope: UA ids, the registry, kind tags, `UAKey`/`signUA` internals and credentials
([contracts/accounts](../contracts/accounts.md#universal-account)); new contract code (an on-chain backup bit on
EVM/Sui/Aptos, Soroban/TON guardians, a Soroban duplicate-key check — the switch is only a toggle and client
de-duplication covers duplicates); KMS/HSM, the signing-policy service and FROST/MuSig2 signers (below, PLANNED);
WalletConnect and the TON Connect HTTP bridge (seams); ERP mirrors of non-EVM key sets (the node's simulation decides);
Argon2id (no WebCrypto primitive, and a wasm dependency without a measured need); vault export between devices and
showing the phrase again (the phrase on paper is the transfer format).

<a id="CLI-SGN-0028"></a>**CLI-SGN-0028** — **The signer rules add no account id, registry or key kind.** The backup
predicate takes "active key set + guardian" and works unchanged over Universal Account key sets; "Native single-key ⇒ outside" (the predicate) maps to the unregistered native kinds; `deriveRoleKey` is the UA tree path
([CLI-SGN-0030](#CLI-SGN-0030)). Account identity stays the family derivations as built (EVM CREATE2 salt, Sui
`derive_address`, Aptos object address, Solana PDA, the Cosmos passkey id); key-management entries ([NET-ALL-0029](../networks/README.md#NET-ALL-0029)) keep their
domains now and a `keyop` purpose bumps their version later.

## <a id="custody-axes"></a>2. Custody axes

<a id="custody-axes"></a>

| Axis | Key | Purpose | Custody | Status |
|---|---|---|---|---|
| `auth_custody` | secp256k1 / ed25519 / P-256 signing keys | authorises spending (EIP-712, `MetaCall`/`MetaTransfer`, WebAuthn) | the subject's device (passkey, seed vault), a wallet extension, or — for entrusted custodial/delegated wallets — a KMS/HSM (FIPS 140-3 Level 3) behind a custody adapter | device BUILT; KMS/HSM adapters PLANNED |
| `conf_custody` | Zether `x` (bn254 / BLS12-381); post-quantum Zether 32-byte leaf | decrypts balances, builds proofs | the subject's device (seed path `…/7`; the PQ leaf sealed in the key worker); for organizations a threshold-MPC or enclave **key oracle** ([CLI-SGN-0031](#CLI-SGN-0031)) — commercial HSMs do not support these curves | device BUILT; key oracle PLANNED |

Leaking one axis does not compromise the other: a leaked signing key cannot read balances; a leaked `x` cannot move funds
(except `SELF_SCHNORR` accounts). Relayer lane keys are a third, unrelated class (gas only,
[NODE-LANE-0008](../node/submit-lanes.md#NODE-LANE-0008)); the node never needs `x`. "Keys in an HSM" applies to spending
keys; a Zether decryption key cannot be held by a commercial HSM.

<a id="organization-custody"></a>

<a id="CLI-SGN-0032"></a>**CLI-SGN-0032** — **A server-side key-oracle lane exists only when an organization holds a Zether
account.** Three separate axes: (1) custody of **users'** keys — non-custodial means no user `x` on any server; (2) the
organization's **own** Zether account — self-custody is still a key that must live somewhere; (3) whether Zether is used
at all — no Zether ⇒ no `x` exists. Per money flow: loyalty/rewards and end-user payments at a counter keep `x` on the
device (the prover runs there; no oracle); treasury mint/pause is ECDSA only; hot relayer EOAs need none; an auditor's
`y_audit` is a 3-of-5 threshold ElGamal key (decryption needs no proving); B2B settlement **without** Zether (the default
— Zether for B2B is optional, owner) needs none; B2B settlement **with** Zether uses `x` split Shamir 2-of-3, of which the
platform holds **one share** — it cannot spend alone. A treasury that only **receives** still needs `x` to read its own
balance (the value is `C · D^{-x}`; the memo key derives from `D^x`), so dropping the oracle there drops reconciliation:
the reconciliation result stays partial instead of clean. Owner decision. PLANNED.

<a id="key-oracle"></a>

<a id="CLI-SGN-0031"></a>**CLI-SGN-0031** — **The key oracle keeps no persistent state.** Two kinds of server key must never
share one interface: a **custody broker** (group A: `sign_digest_secp256k1`, `sign_raw_tx`, `attest`, key lifecycle — an
ordinary process proxying to KMS/HSM/MPC, used by lane signing and treasury operations, always present) and a **key
oracle** (group B: `zk_mul_by_x`, `zk_nonce_commit`, `zk_response`, `elgamal_decrypt` — an **enclave**, < 300 lines,
vsock only, called by the broker on the client's behalf, only when Zether is on). A relayer never needs `x`: it cannot
decrypt amounts, build proofs or change anything signed — its blindness is the security model. The oracle runs in its own
process, never inside the node (the node parses strangers' bytes; one memory bug next to `x` drains every account it
serves) and never inside the ERP (an ERP administrator can run arbitrary code; the ERP keeps a `signer_ref` handle,
never key material). The oracle interface is narrow and fixed — `zk_mul_by_x(points, ctx)`, `zk_nonce_commit(bases, ctx)`,
`zk_response(nonce_id, challenge)` — with no arbitrary `decrypt(C, D)`: with an attacker-chosen `D` it returns the log of
`C·D^{-x}`, an ECDH oracle on `x`, so `elgamal_decrypt` requires a `ChainWitness` proving that `(C,D)` is real on-chain
state. Between the relay process and the custody broker (mTLS, or a Unix socket on one host) the broker takes the tenant
from the client certificate only, never from a `tenant_uuid` in the body. What it stores:

| State | Where | After a restart |
|---|---|---|
| `x` | never in clear: a wrapped blob in KMS/HSM, unwrapped into enclave memory at start, conditioned on PCR0 | unwrapped again; another image (PCR0) ⇒ KMS refuses ⇒ the enclave does not run |
| the signer's own transaction nonce | enclave memory | re-read from the chain (`getTransactionCount`) |
| replay cache `digest → seen` | enclave memory, TTL 24 h | **empty, and safe**: RFC 6979 ECDSA re-signs identically |
| open `nonce_id`s of `zk_nonce_commit` | enclave memory | **empty, and fail-closed** |
| `sendCounter` for the `s` PRF | not kept: read from the chain (`IZetherToken.sendCounter`) | nothing to lose |
| audit log of who asked to sign what | written **outside**, through the custody lane, to the client's security events | not lost |

The one rule that must never break: answering `zk_response` twice for one `k` with two challenges leaks `x = (s₁ − s₂) /
(c₁ − c₂)`, so an unknown or used `nonce_id` is **refused**:

```
zk_response(nonce_id, c):
    k = open_nonces.remove(nonce_id)     # remove, not get — single use
    if k is None: reject("unknown or already used nonce_id")
    return k + c * x mod r
```

Persisting that table would let an attacker roll the enclave back and get a second answer, so not persisting it is a
security feature. Operations note: restarting the oracle lane voids every proof being built (a 300-recipient payout
rebuilds the unfinished proofs at 30–50 ms CPU each; no signed transaction is lost, since transactions are signed only
after proofs complete). Owner decision. PLANNED.

## <a id="signing-policy"></a>3. Signing policy

<a id="signing-policy"></a>

Every signature not made by a human on a device — custodial wallets, delegated mandates, AI agents — passes a policy check
**co-located with the signer** (not in the ERP), with an idempotency key per request. Agents use the same custody path as
users, bounded by policy. Checks before any signature:

1. Destination contract ∈ allowlist (token, mandate wallet, DEX).
2. Operation ∈ allowed ops/selectors (a payment `MetaTransfer`, the `MandateWallet` `payUnderMandate` call (with the current epoch),
   `mtxExecute` with an allowed self-call selector, [CLI-SGN-0034](#CLI-SGN-0034); as built on v1 tokens
   `executeMetaTransaction` with an allowed op);
   never `approve` on a SCaaS token — an EOA never approves one ([CLI-SGN-0036](#CLI-SGN-0036),
   [CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)).
3. Amount ≤ per-call cap; cumulative ≤ hourly and daily caps (velocity, in the signer's own store).
4. `validUntil − now ≤ 300 s`.
5. Risk-class routing: class 1 (no value), class 2 (small value), class 3 (above the class-2 threshold, treasury or
   B2B outflow) ⇒ maker-checker, class 4 (governance/keys) ⇒ a quorum of ≥ 2 approvers distinct from the requester. Rescue/exit operations
   are never throttled.

```mermaid
flowchart LR
    R["sign request"] --> C1{"1 contract"} --> C2{"2 operation"} --> C3{"3 caps"} --> C4{"4 validUntil"} --> C5{"5 risk class"} --> S["signature"]
```

Today an ERP client applies checks 1–4 in process before calling the dev-only environment custody adapter
([INT-ERP-0008](../integration.md#INT-ERP-0008)); the mandate path enforces caps on chain. The service itself (`SigningPolicyService`) is PLANNED; the dev adapter is the
`env:` custody adapter.

## <a id="wallet-standards"></a>4. Wallet standards

<a id="wallet-standards"></a>

EVM browser wallets are used only through open standards (EIP-1193, EIP-6963, EIP-712, EIP-1271, WalletConnect):

1. **Discovery (EIP-6963).** Dispatch `eip6963:requestProvider`, listen to `eip6963:announceProvider` for 400 ms,
   de-duplicate by `rdns`, show a chooser (names with `textContent`; icons only when `data:image/{png,jpeg,gif,webp,svg+xml}`
   and only through `<img src>` — never `innerHTML`). Remember the chosen `rdns` in `localStorage` (try/catch). No wallet
   answers ⇒ fall back to `window.ethereum` (EIP-1193). No JS library.
2. **Typed data** stays standard: the domain has `chainId` + `verifyingContract`, and (SPECIFIED) `salt = chain_uid`
   on every SCaaS domain ([CLI-SGN-0033](#CLI-SGN-0033)); every EIP-712 wallet can sign it. Wallets such as MetaMask sign
   the domain they are given and check only `chainId`, so the salt is checked by clientkeys, and enforced by the
   contract.
3. **Events:** `chainChanged`/`accountsChanged` cancel the running flow and tell the user (no polling); code `4001` = the
   user refused ⇒ a soft message, not an error.
4. **EIP-1271 (contract wallets):** on chain `ERC20MetaTx._requireValidSignature` calls `isValidSignature` (magic
   `0x1626ba7e`) when `from` has code (`_isContract(from)`, first written as `from.code.length > 0`; an EIP-7702
   designator counts as an EOA and signs by its own key only, its delegate's ERC-1271 is never asked,
   [CTR-UA-0024](../contracts/accounts.md#CTR-UA-0024)). A client without RPC does not know whether `from` has code, so the browser asks
   `eth_getCode` through the wallet's own provider and sends a `wallet_kind` hint: `eoa` ⇒ the signature must recover to
   the wallet as before; `contract` ⇒ the signature is accepted unchecked and the node's simulation (a real
   `isValidSignature`) decides ([INT-ERP-0003](../integration.md#INT-ERP-0003)). A wrong hint opens no path to funds: an
   invalid signature cannot execute on chain. A key of a `SmartKeyAccount` or a `MandateWallet` owner signs the
   ERC-7739 `erc7739TypedData(td, {wallet, address, chainId, chainUid})` of the app's typed data (its fields stay readable),
   never the digest itself, and sends `erc7739Signature(inner, td)` ([accounts.md CTR-ACC-0002](../contracts/accounts.md#erc1271-wrap));
   the account's own entries are signed as they are. `ua-rs` the same (owner 2026-11-16, T21 O6): `TypedData::erc7739` /
   `erc7739_signature`, signed through `Expect::Erc7739` (the nest of the confirmed app typed data only), same KAT.

<a id="CLI-SGN-0006"></a>**CLI-SGN-0006** — **WalletConnect v2 is a seam behind a configuration flag; no SDK is loaded by the
core.** A `providerFactories` registry; the WalletConnect option appears only when a project id is configured **and** an
optional asset has registered a `walletconnect` factory. Why: the SDK is ~400 KB, needs a pinned version + SRI, cannot be
tested in offline CI, and a third-party script inside a payment page is supply-chain surface. Cost: mobile wallets need a
small add-on that registers the factory (pinned `@walletconnect/ethereum-provider` + SRI) first. The same holds for
Hedera HashPack (also a seam) and the TON Connect HTTP bridge.

## 5. What a signer may sign

<a id="signing-review"></a><a id="rendering"></a>

<a id="CLI-SGN-0005"></a>**CLI-SGN-0005** — **A client never signs server-built typed data as is; it rebuilds the operation
first.** The server supplies only the nonce (none for a QR or chat `pay-request` payment,
whose lane and nonce are the client's own), a `validUntil` inside the window and a fee within the user's `maxFee`.
`checkPayment` rebuilds the payment `MetaTransfer` from the required `payee`, `entryRef` (the request's; for a QR or chat
`pay-request` the lane and nonce the client chose when it prepared the payment, by default `payLane(entryRef)` at nonce 0
for the first payment and another lane at nonce 0 for a further one
([lanes of a `pay-request` payment](../contracts/metatx.md#per-payment-lane)), never a server's; `checkPayment` checks
no lane derivation and requires no particular lane, and a payment on a used lane fails on chain; one request may be
paid several times, one confirmation and one signed payment each, a resend reusing its bytes; owner 2026-12-16,
SPECIFIED: the built `checkPayment`, the `ua-rs` policy and the SDK's `prepare_pay` still require `payLane(entryRef)` at
nonce 0, a later code task), `expectedToken` and `amount` (× 10^`tokenDecimals`), bound as
the request's [token policy](../superpowers/specs/2026-11-28-qr-payloads.md#token-policy) says (`exact` and `listed`: the token
and amount, under `listed` those of the row the payer picked in the review, never another listed row; `free`: payee and `entryRef` only, the token the payer's choice, still pinned
as CLI-SGN-0008 says, and the amount its confirmed choice): `from` = the account, the right
chain, fee ≤ `maxFee` (default 0), expiry ≤ 1 day, the right type; `checkPayeeFee` likewise for a payee's fee co-signature (both paths):
`paymentDigest` = the expected payment's digest, fee ≤ the payee's `maxFee`, to its `feeRecipient` ([CTR-MTX-0006](../contracts/metatx.md#CTR-MTX-0006)); `checkOwnerCall` accepts only a `SmartKeyAccount` `MetaTransaction` (`from` = the account itself,
[CTR-ACC-0010](../contracts/accounts.md#CTR-ACC-0010)) whose `data` is `addKey(the key just created)` on the right
account/chain with expiry ≤ 1 hour; anything else ⇒ refused. An owner call is signed only after a form showing the account, the selector and value 0. BUILT.

<a id="CLI-SGN-0008"></a>**CLI-SGN-0008** — **`checkPayment` pins the expected token client-side.** It takes `expectedToken`
(required, with its `decimals` and `symbol`) from the signer's own chain profile (an app/extension build-time or user-pinned
registry), never from the server response, and refuses `verifyingContract ≠ expectedToken`. A portal page served by the
same server that serves the typed data cannot be defended this way (it ships the signer code); that case is out of scope.
Test: server data with a different token but the expected symbol ⇒ refused. BUILT in clientkeys (P5, `expectedToken`).

<a id="CLI-SGN-0027"></a>**CLI-SGN-0027** — **Check, then sign exactly what was checked.** `fam.checkTerms(start, shown)`
rebuilds the payload with `fam/<family>.js` and returns a frozen `checked` object `{ payload, walletInput, signingBytes
}`; a wallet's `sign()` and `signFamily` accept **only** `checked`, never `start`. Must-check lists:

| Family | Checks before anything is signed |
|---|---|
| EVM / Hedera ECDSA | `checkPayment` / `checkOwnerCall` ([CLI-SGN-0005](#CLI-SGN-0005)) |
| Sui | `message_b64 == payload_hex`; the payload decodes to `op == PAY`, `from == owner`, `to`, `amount == shown`, `relayer == 0x0`, `extra == 0³²`, `valid_until` within the window; `contract == deriveAccount(registry, from)`; `network == config` |
| Solana | `text == "scaas.metaop.v1:" + hex(sha256(payload))`; payload fields as Sui (op, from, to, amount, asset, lane, window); `account == PDA(["acct", owner])`; `network` = the configured genesis |
| Aptos | payload fields (op, from, to, amount, asset, window); `account == account_of(root, owner)`; `message` = the digest text; `application == location.origin` (portal: the configured `aptos_application`); `chainId`; `nonce == lane` |
| Soroban | decode the invocation: contract = token, function, args (from, to, amount); `network_id` = the configured passphrase hash; `signature_expiration_ledger` ≤ current + window |
| Cosmos, GRAM, Hedera ED25519 | the payload rebuilt from terms == `payload_hex`; `from`; chain/network; contract; amount |
| EVM named operations (every struct of `typed_ops.json`, `typed_ops_second_auditor.json` and `typed_ops_second_auditor_pqz.json`, [CLI-SGN-0042](#CLI-SGN-0042)) | `checkOp(td, {op, contract, chainId, chainUid, message, maxFee, feeRecipient, relayer})` checks **per struct**: the typed data is rebuilt from the fields the client built from the user's input (`from` too), every one present (nothing omitted reads as zero); the server supplies only the lane, nonce, deadline and fee fields of the envelope, the fee within `maxFee` (PERCENT only on an AMOUNT op, on the op's own amount, [CTR-MTX-0020](../contracts/metatx.md#CTR-MTX-0020)), a bound fee recipient or relayer the one named. Any other struct (an order, a cancel, `UAPayeeFee`, `UARelayFee`, `PqzAuth`) is all the client's. `checkWrapOrder` / `checkUAWrapOrder`, `checkCancel`, `checkPayeeFee` and `checkTradeOrder` carry their own rules; `checkOp` refuses a wrap order. `checkCall` (the generic `MetaTransaction`) stays beside it |
| Portable UA records (`UARegistration`, `UAKemRecord`, `UAPqzKeyRecord`, `UAMembership`; a native `msig` member) | the typed data rebuilt from the record's fields by `portableTypedData` ([CLI-SGN-0041](#CLI-SGN-0041)) equals what is shown: domain `name` + `version` only, `ua`, the `uint16 kind` with its name, the key and proof hashes. SPECIFIED for `checkTerms`; today the builder is the check |

NEAR secp256k1 (kind `0x0108`, raw op digest): the token's `env::ecrecover` takes the recovery id, so the client sends
`v ∈ {0, 1}` (a wallet's 27 / 28 minus 27; accounts.md §1.6 writes 27 / 28 for the EVM form) ([NET-NEAR-0003](../networks/near.md#NET-NEAR-0003)).

When a family's signed text becomes the readable message of [NET-ALL-0023](../networks/README.md#NET-ALL-0023), its
encoder renders the same text and `checkTerms` compares it byte for byte. The rows above check the built `MetaOp`; the
target `MetaTransfer` is checked the same way, a `MetaCall` against the contract's allowlist (`function` known,
arguments decoded and shown, `args_hash` recomputed) ([NET-ALL-0026](../networks/README.md#NET-ALL-0026)). Portal limitation: `shown` comes from the same
server response as the terms, so in a portal the check is internal consistency (bytes ⇔ displayed fields), not protection
from a malicious issuer; in the app, `shown` is the user's own input. Why: it closes the gap between checking
`payload_hex` and signing `text`. Cost: a terms change must land with its `fam/*.js` change (shared KATs catch it).

### 5.1 Meta-transaction calls and trade orders

<a id="CLI-SGN-0033"></a>**CLI-SGN-0033** — **Every SCaaS EIP-712 domain is built with `salt = chain_uid` from the
signer's own chain profile, and a different salt is refused.** Status: clientkeys **BUILT** (P5), the app **SPECIFIED**. The app, the portal signer and
clientkeys fill `domain.salt` with the chain profile's `chain_uid` ([NET-ALL-0024](../networks/README.md#NET-ALL-0024)),
which works offline, or from the contract's `eip712Domain()` read once and cached; clientkeys refuses typed data whose
`salt` differs from its pinned chain profile, or a domain without one for a SCaaS contract. This covers tokens (transfers,
payments, self-calls, trade orders), mandate wallets, subject accounts, the DEX and the registry. What protects the
user is the contract — a contract on another chain computes its digest with that chain's `chain_uid`, so the signature
fails there whichever wallet made it; the client check catches a wrong chain profile or a hostile server before the user is
asked. Built (P5): clientkeys builds and checks `salt` for the Universal Account (PoP flow,
[integration.md](../integration.md)), the owner call, payments, self-calls and trade orders; no unsalted check is left.

<a id="CLI-SGN-0034"></a>**CLI-SGN-0034** — **A meta-transaction's `data` is decoded and shown before the user signs;
a selector outside the token's allowlist is refused.** Status: clientkeys `checkCall` **BUILT** (P5: the allowlist pinned by the caller; the `call = {contract, data}` the client built must equal `verifyingContract` and `data`; fee ≤ `maxFee`, PERCENT only on an `AMOUNT` selector, a bound `feeRecipient`/`relayer` the one named; the fee is returned for the review). clientkeys and the app encode
`mtxExecute` calldata themselves, and before any signature decode `data` against the implementation's published
allowlist (`mtxSelectors()`, pinned per implementation version in the chain profile, cross-checked with the chain):
the selector's function name and every argument in human terms (amounts with the token's decimals, recipients,
`minOut`), the fee and its class (a fixed fee on a call that moves no amount of this token is shown as an exact
amount). Transfers and payments are `MetaTransfer`s, shown by their typed fields (recipient, amount, reference)
([CTR-MTX-0023](../contracts/metatx.md#CTR-MTX-0023)); clients build both structs ([CTR-MTX-0015](../contracts/metatx.md#CTR-MTX-0015)).
An unknown selector, a `transfer`/`pay` selector inside a `MetaTransaction`, or `approve`/`transferFrom` ⇒ refused,
with no override. The same applies to `MandateWallet`, `SmartKeyAccount` and any SCaaS contract on `MetaTxBase`
([CTR-MTX-0022](../contracts/metatx.md#CTR-MTX-0022)). [CLI-SGN-0005](#CLI-SGN-0005) and
[CLI-SGN-0027](#CLI-SGN-0027) apply: the shown call is the one rebuilt and signed. The meta-transaction lane (`batch` of
the meta-transaction) and an order lane (`batch` of a trade order) are labelled differently wherever both appear.

<a id="CLI-SGN-0035"></a>**CLI-SGN-0035** — **A trade order names a DEX on the chain profile's list, or the client refuses
to build and sign it.** Status: clientkeys `checkTradeOrder` **BUILT** (P5: the `order` and `sellToken` the client built from the user's input must hash to the server's order, which adds only the nonce and an in-window `validUntil`; no ESCROW on an outside token; a cancel is the user's own `orderHash` or lane, `checkCancel`). Before signing a `TradeOrder` (in the app, clientkeys or a portal)
the review shows `dex`, `relayer`, `destination`, the price limit both ways, the signed `fee` rate and the effective
minimum fill per settlement (`minFill`, [CTR-DEX-0014](../contracts/dex.md#CTR-DEX-0014): no protocol floor, owner
2026-10-29; the client defaults it to the market's minimum size; `minFill = amount` as fill-or-kill; BUILT in the DEX
round, 2026-10-30: `checkTradeOrder` returns the signed `minFill` as it is, a `minFill` below half is shown as itself).
By default the client **refuses** to build or sign when `dex` is not on its pinned chain
profile's DEX list ([NET-ALL-0024](../networks/README.md#NET-ALL-0024); a listed DEX is `isDex` and of a non-deprecated version, [CTR-DEX-0024](../contracts/dex.md#CTR-DEX-0024)) — for a signature wrap, when `dex` is not a
registered wrapper of that underlying — with a warning that a contract named there can take the signed amount;
overriding needs an explicit expert setting and is never offered in a portal. It warns when `destination ≠ from`
(someone else receives the proceeds), and it defaults `relayer` to the venue node's lane from the gateway profile
(with `relayer = 0` anyone who submits can earn the relayer share of the fee, and the order can be copied from the
mempool). Why: the token requires only that `dex` is a contract (owner decision 2026-10-08, accepted residual risk);
the signer is the last place a phishing `dex` can be stopped. Cost: a new DEX needs a chain profile update before users can
trade on it.

**`minFill` in base units (owner 2026-10-29).** `minFill` is counted in the **sell** token
([CTR-DEX-0014](../contracts/dex.md#CTR-DEX-0014)): on a market base / quote an ask (sells base) signs it in base, a bid
(sells quote, `amount` = quote, `receiveAmount` = base at the limit) in quote. The client takes the user's minimum in
**base** for both sides and converts a bid's before signing:

```text
ask:  minFill = minBase
bid:  minFill = ceil(minBase · amount / receiveAmount)        // quote units; refused if minFill > amount
show: bid minimum in base = ceil(minFill · receiveAmount / amount)
```

`ceil` on the way in makes every fill of a bid deliver at least `minBase` base at the limit price (the price limit
gives `receiveFill ≥ sellFill · receiveAmount / amount`, and `receiveFill` is an integer); the shown figure is that
same guaranteed base. At a better price a fill of `minFill` quote buys more base, so a fill that buys exactly
`minBase` base spends less than `minFill` and is refused: the review says "at least `minBase` at your limit price".
`decimals` of both tokens are applied before the formula (amounts are raw units). The venue counts a bid's minimum
the same way ([NODE-DEX-0015](../node/dex-venue.md#NODE-DEX-0015)). Status **BUILT** (DEX round, 2026-10-30, T14
and its fix round): the two helpers are exported from clientkeys `evm.js` — `bidMinFill(minBase, amount,
receiveAmount)` (refused above `amount` and for `amount = 0`) and `bidMinBase(minFill, amount, receiveAmount)` — with
tests for the ceilings (exact and inexact divisions), the round trip and the zero guards.

<a id="CLI-SGN-0036"></a>**CLI-SGN-0036** — **A client never asks an EOA to approve a SCaaS token; wrapping a SCaaS
underlying is signed, not approved.** Status: **BUILT** in clientkeys (P5: no approve builder; `checkTradeOrder` with `wrappers`, a flat list: defence in depth, the wrapper itself checks the underlying). On a SCaaS token only a contract may call `approve`
([CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)), and `approve` is on no token allowlist, so no client offers
an approve screen, typed data or permit for one. A wrap whose underlying is a SCaaS token is a `WrapOrder` (typed-signing C6, TS-D19) signed in
the **underlying's** domain with `wrappedToken` = the wrapper, `minMinted` = the minimum to mint,
`minFill = amount` and `fee` = what the submitting relayer earns from the minted units; it is submitted as an `mtxWrapOrder`
job ([job-api.md#metatx-entries](../node/job-api.md#metatx-entries)). `checkWrapOrder` / `checkUAWrapOrder` check it; `checkTradeOrder` no longer takes a wrap (it refuses every order with `dex == receiveToken`, whatever the `dexes` list says, and has lost its `wrappers` option), and `checkCancel` refuses a `CancelOrder` / `CancelUAOrder` of such an order, which can no longer verify: a wrap order is cancelled as `CancelWrapOrder` / `CancelUAWrapOrder`, sent through `mtxCancelOrder` / `uaCancelOrder`. A wrap of an **outside** underlying (e.g. a
stablecoin) still needs the holder's allowance on that outside token, to the wrapper only, for the exact amount
([CLI-SGN-0036](#CLI-SGN-0036)); trading an outside token needs the allowance to a listed DEX's `DexPuller`, never to the DEX ([CLI-SGN-0037](#CLI-SGN-0037)). A contract account
that must approve a SCaaS token for another contract does so through its own call path (`mtxExecuteAsOwner` →
`execute(token, approve)`, or a Safe transaction), never by a signature the token checks. Why: an EOA allowance is a
standing permission any later bug or phishing page can spend; the order-based wrap gives the wrapper exactly one
signed pull at a signed minimum.

<a id="CLI-SGN-0037"></a>**CLI-SGN-0037** — **Exchange-path orders: listed pools, cycles, the puller, surplus.** Status:
**SPECIFIED**. The review offers `LISTED_POOLS` ([CTR-DEX-0023](../contracts/dex.md#CTR-DEX-0023)) as a toggle "only audited
pools" (default off); allows `receiveToken` = the sell token with a "cycle" label and a warning when `receiveAmount ≤
amount`; asks an outside-token holder to approve the listed DEX's `DexPuller` ([CTR-DEX-0022](../contracts/dex.md#CTR-DEX-0022)),
never the DEX; and checks each `ExchangeLegSettled` against `limitReceive`, showing `surplus` as price improvement.

<a id="CLI-SGN-0038"></a>**CLI-SGN-0038** — **A pay-meta payment is signed only when its `entryRef` is `metaPayId` of the payment
metadata the client holds, and the decoded metadata is shown next to the typed data.** Status: clientkeys **BUILT** (EVM:
pay-meta-tax T41, plan T83; non-EVM families: metatx split T18; [CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026)).
**Change (pay-meta-tax T41 / plan T83, review E C-2):** on the EVM the separate `mtxPayMeta` / `uaPayMeta` entries are gone
and the v1 helpers with them (`metaPayId(salt, meta)`, `decodeMeta`, `buildMtxPayMeta`, `buildUaPayMeta`). The EVM API is
`payMeta({salt, payNo, save, schema, body | fields})` (the checked `PayMeta`: a non-zero salt from the CSPRNG when absent,
`schema == 0` iff the body is empty, no `save` without a `payNo`; `payNo` 32 bytes, recommended a right-aligned UUIDv7,
`payNoFromUuid` / `payNoToUuid`), `metaPayId(PayMeta)` (`keccak256("scaas.pay.meta.v3" ‖ salt ‖ keccak256(abi.encode(bytes32
payNo, bool save, uint16 schema, bytes body)))`), `encodeMetaBody` / `decodeMetaBody` (schema 1 a UTF-8 note, 2 `{creditorRef,
invoiceNo, dueDate}`, 3 `{chainId, target, callHash}`, 4 encrypted (its length only; not decrypted here); any other schema
refused), `payMetaWarning` (a clear `payNo` or a schema 1 or 2 body is public forever, once per payee per session),
`buildPay` / `buildPayWithPayeeFee` / `buildPayWithTax` (the `UAMetaTransfer` of `mtxPay` / `mtxPayWithPayeeFee` /
`mtxPayWithTax` with `entryRef = metaPayId(meta)`, by default the lane `payLane(payId)` at nonce 0 (BUILT; for a further payment of a QR or chat `pay-request` another lane at nonce 0 the caller chose, CLI-SGN-0005, SPECIFIED), `PayMeta` last in the
calldata) and `checkPayMeta(td, {meta, entryRef, …})` (the server's `UAMetaTransfer` must carry that `payId`, then every
[CLI-SGN-0005](#CLI-SGN-0005) `checkPayment` check). A request whose `entryRef` differs from `metaPayId(meta)` is refused before
anything is signed. Vectors `smartcontracts/vectors/metatx/paymeta.json`, written by forge; also read by `scaas-ua`
`pay::meta_pay_id_v3` / `json::meta_pay_id_json`, ua-c `scaas_ua_meta_pay_id`, ua-cxx and ua-dart-frb `metaPayId`, QML
`UaKinds.metaPayIdV3`. The non-EVM families keep the v1 form (`keccak256("scaas.pay.meta" ‖ salt ‖ keccak256(meta))`, their
own `MetaOp`): `metaop.js` `checkPayMeta(op, salt, meta)` over `metaPayIdV1`, the NEAR / Algorand `buildPayMeta`, `scaas-ua`
`meta_pay_id` and QML `UaKinds.metaPayId(salt, meta)`, vectors `smartcontracts/vectors/metatx/legacy/ua-mtx-merge/paymeta.json`.
A body sent on chain is public forever ([CTR-MTX-0003](../contracts/metatx.md#CTR-MTX-0003)); private metadata uses schema 4.
**TON**: a pay-meta whose payee bounces still uses up that `(payer, payId)` (its lane is spent), so a retry picks a new
`salt` (a new `payId`) (BUILT; once the `ua-ton` round accepts another lane, a bounced `pay-request` payment is paid
again on its own `payId` on another lane at nonce 0, keeping the request's commitment, PLANNED, [ton.md](../networks/ton.md)).

<a id="CLI-SGN-0039"></a>**CLI-SGN-0039** — **A relay-fee payment is built for exactly one signed call, shown together with
it, and never pays or approves the router's executor or marker.** Status: clientkeys (EVM) **BUILT** (metatx split T18;
[CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027)). `relayRef(chainId, target, callData)` (`keccak256("scaas.relayfee" ‖
uint256 chainId ‖ target ‖ keccak256(callData))`, vectors `smartcontracts/vectors/metatx/relayref.json`, written by forge
against `RelayFeeRouter` itself; `scaas-ua` `relay_ref`, QML `UaKinds.relayRef`), `mtxExecuteCalldata(td, signature)` and
`buildRelayFee`: it returns the inner call's typed data to sign first (an inner `MetaTransaction` with
`MODE_RESTRICT_RELAYER` gets the **executor** as its relayer; left open it stays open; bound to anything else, or on
another contract than `target`, refused), one `prompt` with both intents (the call: target, data, signer, relayer; the
payment: token, amount, payee), and `payment(callData)`: the router-bound `MetaTransfer` / `UAMetaTransfer` `{to: router
(open mode, the default: the submitting relayer is paid) or the payee, value: amount, entryRef: ref, batch: payLane(ref),
nonce: 0, mode: RESTRICT_RELAYER, relayer: router, fee: 0}` and the `relay` / `uaRelay` calldata. Refused: a payee that is
the executor, the zero address or the token itself; a target that is the router or the executor; an inner call whose
domain names another chain (`chainId`, `salt`) or whose `validUntil` is later than the payment's. Clients build relay payments only for SCaaS targets. Rules for
the family wallets, which build their own router payments (each family's `ref` form is its own: EVM `chainid ‖ target ‖
keccak(callData)`; Soroban + the payer-signed salt; Solana the accounts with their flags + salt, a wrapper `ref` with the
router marker in the lane slot; Cosmos `chain id ‖ target ‖ keccak(msg)`; Sui / Aptos the BCS of the entry name and every
argument + salt; TON the call cell's representation hash + salt, known SCaaS targets only — each family's suite pins
its vectors):
1. never pay or approve the router, its executor or the router marker (a PDA, object or contract address that only the
   router's code path spends; open mode is expressed as `to = router`, never as an approval);
2. **Cosmos**: read the router's `ContractInfo` and sign `relayer = router` only when its `admin` is `None` (a migratable
   router could settle the payment without the call);
3. **Aptos**: open the payer's Account first (`meta::open` or any plain pay): the node refuses a relay-fee job while it
   is not open;
4. **TON**: do not queue an op at lane nonce `n + 1` behind a revocable order at `n`: a revoke moves the lane to `n + 2`,
   so the queued op fails.

<a id="service-pull-builder"></a>**Service pull** ([CTR-MTX-0032](../contracts/metatx.md#CTR-MTX-0032)). `clientkeys`
`buildServicePull` (`src/evm.js`, **BUILT**, group 3i T78, `test/servicepull.test.js` reading
`smartcontracts/vectors/metatx/servicepull.json`) builds the pull at fee `NONE`, `entryRef` from the operation's typed data
in the service's domain; it refuses an operation outside the node-relayable field types (and `intN`), another payer, another
chain and a zero amount; with a fee, `buildRelayFee` on the same lane at `nonce + 1`. The `ua-rs` builder and its display
(recompute `entryRef`, refuse a mismatch) land with branch `ua-rs-sign`: SPECIFIED here.

<a id="CLI-SGN-0041"></a>**CLI-SGN-0041** — **A portable UA record is signed as typed data, and a registry call is built from named fields, by one
builder per library** (owner 2026-10-31, the portable records and the explicit-parameter rule; builder names are controller calls, owner may
override). Status: clientkeys, `ua-rs`, the wrappers and the reproducers **BUILT** (`typed-signing`). `portableTypedData(primaryType, message)` (`clients/clientkeys/src/ua.js`)
returns the exact JSON for `eth_signTypedData_v4`: `{domain: {name, version}, types, primaryType, message}`, with `EIP712Domain` of `name` and
`version` only ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007)); `PORTABLE_DOMAIN`, `PORTABLE_TYPES`, `PORTABLE_TYPEHASH`, `portableDomainSeparator`, `kemRecordStruct`,
`portableRecordStruct` are its parts, and `holderPopMessage` / `pqzKeyRecordMessage` return `typedData` next to the digests. A native `msig` member
signs that JSON (`signTyped`), never `personal_sign` and never a raw digest; a derived member signs its `memberDigest` as before. An `msig`
at structure version ≥ 1 signs with its 8-byte version tag (`ua.versionTag(msigStateOf(ua).version)`) in `UASig.signature`, and each signing
`msig` member slot's `sig` carries that member's; at version 0 both stay empty ([CTR-UA-0074](../contracts/accounts.md#CTR-UA-0074); after an
`updateMsig` a signature built without the tag is `UAUnauthorized` on every path, and a reader verifies a kept record at the version its tag
names, [the reader rule](../contracts/accounts.md#msig-reader-rule)).
`registrationArgs({kind, keyData, pqzKey, pqzPopHash, pqzPop, kemPk, pop, kemCommit, inner})` (`inner`: an `msig` member's key data by id, [CTR-UA-0038](../contracts/accounts.md#CTR-UA-0038)) refuses an `msig` `pop` that is not a minimal slot set at both levels (`UAPoP`, as `portableMemberSigs`; `scaas-ua`: `registration_args`) and returns `{entry, args, kemFill}`, the
[CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036) call as named fields: `registerMsig`, `registerWebAuthn`, `registerMuSig2`, `registerFrost` for their kinds
(the recommended path; the registry also takes `register` with packed key data for all but `msig`) and `register` for the rest, the
KEM key in full, or the hash commit plus `kemFill` = `setKemKey(ua, 0, kem, UASig())` only when `registryCalldataLength` is over
`REGISTER_CALLDATA_LIMIT` (261,909 B) or `kemCommit: true` ([CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)). A front-runner can land the commit form of a full
`register`, so after `register`, or on `UAAlreadyRegistered`, a client reads `registrationOf` and `kemKeyAt(ua, 0)` and sends what
`kemRepair({ua, kemPkHash, stored, kemPk})` returns: that fill when `attrs.kemPkHash != 0` and the stored key is empty, else null. `kemKeyOf` (which refuses a malformed key
as the registry does, before a form is chosen) / `kemPkOf`, `msigStructure`, `typedKey` and
`uaSig` convert between the packed bytes and the typed forms. `portable.json` carries every row's `typedData` and `args`, so each library is checked
against them ([ua-libraries.md](ua-libraries.md)).

<a id="CLI-SGN-0042"></a>**CLI-SGN-0042** — **Every named EVM operation is built from one table of typed structs, one builder pair per struct** (owner option B and the explicit-parameter rule, 2026-10-31; builder names are controller calls, owner may override). Status: clientkeys **BUILT** (typed-signing C1, C6; `zether-prover` C7). `src/evm.js` holds one table of type strings (`TYPED_OPS`); `<op>TypedData({name, contract, chainId, chainUid, message})` returns the exact JSON for `eth_signTypedData_v4` and `<op>Calldata(td, sig, extra)` the entry's calldata (`extra`: `pqzAuth`, `ownerSig`, `payerSig` where an entry takes one), exported by name (`unwrapTypedData`, `uaUnwrapCalldata`, `executeTypedData`, `payeeFeeTypedData`, `relayFeeTypedData`, …) and collected in `OP_BUILDERS`; `zether.js` builds the confidential envelopes from the explicit structs and the `ZetherRollOver` / `ZetherSetRollOverMode` digests. `smartcontracts/vectors/typed/typed_ops.json` (74 structs; `scripts/typed-ops-vectors.mjs`) pins type string, typehash, domain per contract kind, message, struct hash, digest and calldata, and `scripts/typed-ops-cast-check.mjs` compares every row with `cast`. `buildRelayFee` builds the `RelayFee` and the router's `relay` call; the generic `metaTxTypedData`, `uaMetaTxTypedData`, `mtxExecuteCalldata` and `checkCall` stay (TS-D14: a mixed batch and an operation with no named entry). `zether-prover` has `typedDigest` over the 47 Zether rows and `namedCall` for the relayed named entries; the other `ua-*` libraries build no EVM op digest, only portable records and registry arguments ([ua-libraries.md](ua-libraries.md)). The legacy builders are in `clients/clientkeys/legacy/typed-signing/`.

<a id="CLI-SGN-0040"></a>**CLI-SGN-0040** — **A wallet never signs an EIP-7702 authorization, and clientkeys refuses a raw
digest unless the caller opts in.** Owner rule 2026-10-30 after the EIP-7702 hot-wallet drain
([CTR-UA-0024](../contracts/accounts.md#CTR-UA-0024); the EIP-7702 audit of 2026-10-30, §9). Status: clientkeys **BUILT**
(`b76b168c`). The opt-in guards against integrator mistakes (an accidental blind signature), not against
attacker-controlled code: a compromised page already holds the key (`deriveKey`). The real defences are EIP-7702 off on
the SCaaS chains ([NET-EVM-0007](../networks/evm.md#NET-EVM-0007)) and the contract rules D1–D5 (a designator signs by its
own key only and never acts as a direct caller, [CTR-UA-0024](../contracts/accounts.md#CTR-UA-0024)). Wallet rules:
1. never sign an EIP-7702 authorization (magic `0x05`, `keccak256(0x05 ‖ rlp([chainId, address, nonce]))`) or a type-4
   transaction, and never anything with chain id 0;
2. never sign a raw 32-byte digest whose preimage the wallet did not build and show;
3. if the user's address has code `0xef0100…` (a 7702 delegation), warn and offer **"clear delegation"**: a type-4
   transaction authorising `address(0)` on the current chain id, built by the wallet itself — the one allowed
   authorization. SCaaS refuses a delegated direct caller (`CallerDelegated`), so its balances are safe but frozen for
   direct calls until the delegation is cleared; relayed `mtx*` signed by its key still work (fee may be 0).

clientkeys API (`seed.js`, exported by `seed-signer.js`): `signTyped(key, td)` signs `hashTypedData(td)` (preimage
`0x1901 ‖ …`, never `0x05`), after the caller checked `td` (`checkPayment`, `checkOwnerCall`, …); `signKeyProof(key,
challenge)` signs `keyProofMessage(challenge)`; `signDigest(key, digest, { allowRawDigest: true })` signs a raw digest
of exactly 32 bytes (`Argument` otherwise, as `ua-rs`'s `&[u8; 32]`; ua-rs-native T13 C2) only with the opt-in (else it throws), for a digest the caller built itself from a checked SCaaS message (a Merkle batch
root, a digest a `check*` function returned). **Migration note (2026-10-30, no7702):** `signDigest(key, digest)` without the
option now throws. An integrator that vendors the clientkeys bundle (`seed-signer.js`) switches at its next rebuild to
`signTyped(key, typed)` after its `check*` call (the same bytes) and to `signKeyProof(key, challenge)` for key proofs, or
passes `{ allowRawDigest: true }` where it builds the digest itself.

<a id="portal-signer-rules"></a>**Portal signer rules.** A portal or ERP page that hosts a signer also:

1. shows the operation in human terms (amount, payee, token, chain, expiry) **before** invoking the authenticator;
2. never sends mnemonics, `x`, PRF outputs or PINs to any server; tokens and keys live in memory or the encrypted vault;
3. never runs the signer in a cross-origin iframe — assertions with `crossOrigin: true` or a `topOrigin` are refused
   ([NET-ALL-0004](../networks/README.md#NET-ALL-0004)).

## 6. Passkeys

<a id="passkeys"></a>

<a id="CLI-SGN-0009"></a>**CLI-SGN-0009** — **Portal and mobile subjects sign value operations with WebAuthn P-256 passkeys.**
A "use passkey" button appears when `window.PublicKeyCredential` exists; `navigator.credentials.create` at registration,
`get` at signing with `challenge = digest`; an EIP-6963 wallet stays an alternative. The client decodes the DER signature
into `(r, s)` and normalises low-s; a batch is one assertion over a Merkle root of digests (EVM and Soroban only). The
on-chain rules are [NET-ALL-0004](../networks/README.md#NET-ALL-0004) and
[CTR-ACC-0008](../contracts/accounts.md#CTR-ACC-0008). Tests use real WebAuthn vectors from a software authenticator
(fixed P-256 key) and a public vector set where available. BUILT (EVM). `clients/clientkeys/src/passkey-signer.js`:
`creationOptions` (PRF enabled by default), `requestOptions`, `derToRS`, `encodeAssertion = abi.encode(authenticatorData,
clientDataJSON, r, s)` (the canonical encoding, the only one any verifier accepts: [CTR-UA-0033](../contracts/accounts.md#CTR-UA-0033) C), `merkleBatch`, `accountSignature = abi.encode(keyIndex, bytes32[] proof, sig)`. `signCount` is not
checked (synced passkeys always return 0).

<a id="CLI-SGN-0004"></a>**CLI-SGN-0004** — **Each passkey gets a random 16-byte WebAuthn user handle.** Not one per partner;
`excludeCredentials` = the account's live passkeys (server-provided; failed keys excluded); adding a passkey on a new
device first opens and checks the approval phrase, **before** `navigator.credentials.create()`; `InvalidStateError` ⇒
"this device already has a passkey". BUILT.

<a id="CLI-SGN-0023"></a>**CLI-SGN-0023** — **Non-EVM passkeys reuse one WebAuthn ceremony plus one encoder per family**:
Sui flag 6, Solana `passkey_blob` (precompile), Soroban `WebAuthn{…}` (CAP-51), Aptos blob (pure-Move `scaas::p256`,
UNAUDITED, shown as such). Order: Sui → Solana → Soroban → Aptos. Cosmos and GRAM passkeys are not offered yet (Cosmos and
GRAM users use a seed or an extension). Why: verifier maturity.

<a id="CLI-SGN-0024"></a>**CLI-SGN-0024** — **The passkey challenge is base64url (no padding) of the family's op digest.** The
open challenges (Sui `scaas.open.v1`, Solana `scaas.open.v1`, the Soroban constructor, the Aptos first-key rule) are built
by `fam/*`; passkeys stay origin-bound ([CLI-APP-0014](scaas-sdk.md#CLI-APP-0014)).

| Family | On-chain P-256 | Account | pk | Origin binding | Status |
|---|---|---|---|---|---|
| EVM, Hedera | RIP-7212 `0x100` or OZ Solidity | `SmartKeyAccount` | `(x, y)` + `rpIdHash`, `keccak(origin)` | per key | BUILT |
| Sui | native `secp256r1_verify`, flag 6 | `Account<T>` (`open_passkey`) | 33 B | `origins` ≤ 8 | contract BUILT; signer first |
| Solana | precompile `Secp256r1SigVerify1111…` (SIMD-0075), low-S, ≤ 8 per instruction | PDA (`open_passkey`) | 33 B | `origins` ≤ 8, same-rpId rule | contract BUILT; second |
| Soroban | host `secp256r1_verify` (CAP-51) | `SmartKeyAccount` `C…` | 65 B | per key | contract BUILT; third |
| Aptos | pure-Move `scaas::p256` (UNAUDITED, ≈ 4 100 gas per signature) | `Account` object | 65 B | `origins` | contract BUILT (unaudited); fourth |
| Cosmos | cosmwasm `secp256r1_verify` | none (passkey id only) | 33 B | none | not yet |
| GRAM | TVM `P256_CHKSIGNS` | jetton wallet, one passkey | 33 B + `rpIdHash` + `originPrefix` | prefix | not yet |

Encoders (`src/fam/<family>.js`):

| Family | Open (first key) | Pay signature | Submit `public_key` |
|---|---|---|---|
| Sui | assertion over `blake2b256("scaas.open.v1" ‖ registry ‖ pk33)`; `open_passkey` | base64 `0x06 ‖ uleb ad ‖ uleb cd ‖ uleb(98) (0x02 ‖ r‖s ‖ pk33)` | — |
| Solana | assertion over `sha256("scaas.open.v1" ‖ program_id ‖ pk33)`; owner per [NET-ALL-0021](../networks/README.md#NET-ALL-0021) (as built `sha256("scaas.owner.p256" ‖ pk33)`) | `[2, key_index] ‖ r‖s ‖ u16le(len ad) ‖ ad ‖ cd` + precompile instruction | pk33 hex |
| Soroban | `__constructor(first_key)` (no auth) | `Signature::WebAuthn{key_id, authenticator_data, client_data_json, signature, proof}` XDR | — |
| Aptos | the first-key rule ([NET-APT-0003](../networks/aptos.md#NET-APT-0003)) | `r‖s ‖ u16be(len ad) ‖ ad ‖ cd` | pk65 hex |

`r‖s` comes from `derToRS` (strict DER, low-s); `pk33` is the SEC1 compression of `publicKeyFromSpki`; `pk65` is
`0x04 ‖ x ‖ y`. Merkle batching stays EVM-only (and Soroban on chain). Tests: the chain-side software-authenticator
vectors (Sui `d_*`, Solana/Soroban/Aptos suites) re-encoded by `fam/*` from `(authenticatorData, clientDataJSON, DER,
SPKI)` must match the chain bytes; **cross-family separation** — every family's pay and open challenge preimages are
pairwise prefix-distinct (one credential may serve several chains); JS refusals (wrong challenge, missing UV, high-s
normalised, cross-origin, wrong pk length); the client verifier's answers on client-encoded vectors; end to end with a
virtual authenticator per family.

## 7. Seed vault

<a id="vault"></a>

Several seeds on one device, each a set of v2 vaults below, are kept in the `scaas.keystore` container of
[CLI-SDK-0003](scaas-sdk.md#CLI-SDK-0003) (BUILT in clientkeys, `ua-rs` and `scaas-sdk`; SDK plan T2a–T2c, T13b): the same bytes in clientkeys, `ua-rs`, `scaas-sdk` and scaas-app, each seed's public
fields and vault texts authenticated by an index MAC computed in clientkeys and `ua-rs`; each vault's AAD binds its seed's id
(vault v2, owner 2026-11-19, scaas-sdk T13b ruling 3).

<a id="CLI-SGN-0011"></a>**CLI-SGN-0011** — **A non-custodial seed wallet lives on the client, and one subject account holds
several keys (passkey + seed).** Owner decision: both passkeys and seed words. A 24-word BIP-39 mnemonic (256 bits;
import accepts 12–24 valid words, checksum checked) is generated or imported **on the device**; the mnemonic and keys
**never** leave it and are never sent to an ERP or a relayer. It is shown **once**, with a mandatory confirmation
(re-enter 3 random words; `SeedBackup` states `fresh → revealed → challenged → verified → taken`) before use. After use,
secret buffers are overwritten (`fill(0)`) within JS limits (strings cannot be wiped — stated). Libraries: `@noble/hashes`,
`@noble/curves` (secp256k1, ed25519), `@scure/bip39`, `@scure/bip32`, pinned and vendored as ESM bundles (`static/lib/` in a portal), **loaded only
when the seed wallet is chosen**. The seed key and the passkey back each other up (each is the natural recovery key when
the other is lost). Signing uses each family's typed digest like every other signer. BUILT.
One key per family: derived keys differ by coin type, and the seed wallet tags an **imported** key with its family and
refuses to reuse it in another, so one key never signs raw digests for two families
([NODE-LANE-0020](../node/submit-lanes.md#NODE-LANE-0020)).

<a id="CLI-SGN-0002"></a>**CLI-SGN-0002** — **The vault encrypts the seed under a random data key wrapped by a passphrase
envelope and, when available, a passkey PRF envelope.** A random DEK encrypts the seed with AES-256-GCM (a fresh 12-byte
IV each time); the DEK is wrapped by the passphrase through scrypt (16-byte salt) **always**, and additionally by a PRF
envelope (`extensions.prf`) when the passkey supports it — PRF is the **default** when a passkey of the account offers it
(the passphrase envelope still always exists). Wrapping keys are never stored. v2 format (`vault.js`; owner 2026-11-19,
scaas-sdk T13b ruling 3): `{ v: 2, id, label, data: {iv, ct}, pin: {kdf: 'scrypt', N, r, p, salt, iv, ct}, prf?: {credentialId,
salt, iv, ct} }`, `id` a lower-case UUID v4 (a keystore seed's id, else a fresh one), every AAD `<id>|<label>|<part>`; v1 is
`VaultVersion`, no migration. BUILT. The device-bound outer layer of [CLI-SGN-0017](#CLI-SGN-0017) (SPECIFIED) is vault v3 (owner
2026-11-19).

<a id="CLI-SGN-0021"></a>**CLI-SGN-0021** — **New passphrase envelopes use scrypt `N = 2^17, r = 8, p = 1` (128 MiB; `clients/clientkeys/src/vault.js:14,40-45`; helpers
`needsRewrap`/`rewrapPin`), replacing the earlier `N = 2^15`; a new
passphrase has ≥ 8 characters and is not digits only.** Measured on Node 26: noble 501 ms, native 334 ms at `2^17`
(131 / 86 ms at `2^15`). The passphrase is the fallback unlock (PRF is the default) and `scryptAsync` yields to the event
loop. On low-memory phones the failure is an **allocation error or a renderer kill**: a thrown error at creation stops the
flow with "this device cannot create a passphrase vault", and nothing weaker is written. Old vaults (`2^15`, 6-digit PIN)
still open and are re-wrapped (a weak PIN ⇒ choose a new passphrase); the `2^15` → `2^17` re-wrap runs **after the
payment is submitted**, never inside the unlock that precedes it, guarded by a marker `rewrap-attempt:<id> = N` written
before the attempt — a marker present on the next load skips the re-wrap (no crash loop); the app's key worker uses the
same marker ([CLI-APP-0024](scaas-sdk.md#CLI-APP-0024)). On open, a pin envelope outside `N ∈ {2^15, 2^16, 2^17}, r = 8, p = 1` is
refused (`dekFrom` bounds check). `SCRYPT = { N: 2^17, r: 8, p: 1, dkLen: 32 }`. Why: one number in code and docs, and no
device locked out by its own upgrade. Cost: very low-memory phones use a paper backup or an extension wallet. BUILT
(parameters, re-wrap, and the open-time bounds check with its test, 2026-11-05, PR #16 `b3650dbf`; `ua-rs` refuses the same parameters, `VaultParams`); the failure and marker tests SPECIFIED.

<a id="CLI-SGN-0017"></a>**CLI-SGN-0017** — **Vault v3 is an outer AES-256-GCM layer under a per-origin non-extractable device
key, wrapped around the unchanged v2 vault ([CLI-SGN-0002](#CLI-SGN-0002)).** The device key is WebCrypto `AES-GCM` 256, `extractable: false`, kept as a
structured clone in IndexedDB; it is the default for new vaults where the IndexedDB/`CryptoKey` probe passes (otherwise a
v2 vault is written, with a notice); it applies to every label (`seed`, `zether-conf:…`); `kid` exists only for a future
format bump (no rotation flow). Format:

```json
{ "v": 3, "label": "seed", "kid": "device-v1", "iv": "<b64url, 12 B>", "ct": "<b64url>" }
```

`ct = AES-256-GCM(deviceKey, iv, utf8(JSON.stringify(v2)), aad = "<label>|device|<kid>")`, a fresh IV per seal; `label`
is repeated outside, so a swapped blob fails both the outer and the inner AAD; the device key is required **in addition**
to the passphrase or PRF.

<a id="CLI-SGN-0018"></a>**CLI-SGN-0018** — **Device binding relaxes nothing.** The passphrase policy and scrypt stay. WebCrypto
keys are **not hardware-backed** on Chromium and Firefox (the key bytes sit in the profile's IndexedDB files); Safari
wraps them under a Keychain key (stronger). The gain is narrow: a blob that leaks **without** the profile's IndexedDB
cannot be attacked offline. PRF from a passkey reported as not synced (BE = 0) is preferred, but it is not
"hardware-bound" either: the PRF output reaches page JS, so a script running during one unlock gets a permanent unwrap key
for that blob — v3 still demands the device key on top.

<a id="CLI-SGN-0019"></a>**CLI-SGN-0019** — **Vault storage, precedence and migration.** The vault and the device key share one
IndexedDB database (`scaas-clientkeys`, store `kv`), so eviction removes both together:

| Key | Value |
|---|---|
| `device-key:v1` | the `CryptoKey` (`extractable: false`) |
| `vault:<id>` | v3 (or v2 on fallback); a portal `<id>` = `<portal-prefix>:<subject>`, where `<subject>` is an opaque per-partner tag issued by the server; the app `seed:<account label>`; Zether `zether-conf:<curve>:<coin>:<account>`; PQ Zether `pqz:registry:<account>:<index>:<version>` ([CLI-SGN-0055](#CLI-SGN-0055)) |
| `rewrap-attempt:<id>` | the `N` being attempted |
| `persist-notice` | `true` once the refusal notice was shown |

Replacing a stored phrase under an existing `vault:<id>` must be confirmed by the user; a vault is never overwritten
silently.

Precedence: an existing `vault:<id>` in IndexedDB wins, and migration never `put`s over it. A migrated portal
`localStorage` vault is **replaced by a tombstone** `{ "v": 2, "moved": "indexeddb" }`, not deleted, so old cached portal code
fails with "Unknown vault version." instead of offering "create a new phrase"; `openDevice` rejects it. The post-write
check is `openDevice(readBack)` deep-equal to the in-memory v2 object (AES-GCM only: no second scrypt, no second unlock).
`navigator.storage.persist()` is requested at creation; a refusal is shown once per device. Migration: (1) new vault:
`createVault` (v2) → `sealDevice` → `put('vault:<id>')` → `openDevice(get(...))` deep-equals v2 → done; (2) existing v2
(app IndexedDB, or a portal `localStorage` vault including the older per-subject key): after a successful `openVault`,
check whether `vault:<id>` already exists — if so it wins: open it and only write the tombstone; else seal v3 and `put`
it, read it back with `openDevice` and compare, **then** write the tombstone (a failure at the put or the read-back keeps
the `localStorage` entry); the `2^15` re-wrap is a separate step after the payment; (3) opening: IndexedDB `vault:<id>`
first, then `localStorage` (v2 ⇒ migrate; tombstone ⇒ "this vault moved; reload"); a v3 blob without the device key means
a cleared profile — phrase import only; (4) no downgrade to v2 is ever written; `openDevice` output never leaves memory.
Interface (`src/device.js`, exported from `seed-signer.js` and `zether-keys.js`, used inside the app key worker):

```js
export async function openStore(indexedDB = globalThis.indexedDB) // → { get, put, del } or null (probe fails)
export async function deviceKey(store)                             // get, or generate + put
export async function sealDevice(vaultV2, key)                     // → v3
export async function openDevice(vaultV3, key)                     // → v2, memory only; tombstone ⇒ throws
export function needsBinding(stored)                               // stored.v === 2
```

Why: no rollback to a stale weaker blob, no silent new seed, no second 128 MiB KDF.

<a id="CLI-SGN-0020"></a>**CLI-SGN-0020** — **Recovery after device loss is the recovery phrase.** It is re-imported on the new
device (same keys, a new device key and vault); the alternative is another key or guardian recovery on chain; there is no
vault export. Clearing the site's data, or Safari ITP's 7-day script-storage eviction, equals losing the device — the
create flow says so. **The phrase is never shown again**, by any flow: a user who lost the paper creates a new backup key
and removes the old one. Why: a re-reveal path would undermine "written down" ([CLI-SGN-0013](#CLI-SGN-0013)).

Threat model of the vault:

| Threat | v2 | v3 | Control that actually helps |
|---|---|---|---|
| Same-origin script: XSS, **or a browser extension with host access** (content scripts reach IndexedDB and `crypto.subtle`) | reads the blob, phishes the passphrase or waits for unlock | same: the device key is a decrypt oracle | CSP, no third-party scripts, key worker ([CLI-APP-0015](app.md#CLI-APP-0015), [CLI-APP-0024](scaas-sdk.md#CLI-APP-0024)) |
| **Portal origin as trusted base**: every theme or module script on the portal origin | as XSS | as XSS | deployment note: serve payments from a dedicated payment subdomain with only the payment bundle |
| Blob leaked alone (storage dump, log, support export, one-store file sync) | offline scrypt attack | **useless** without the profile's IndexedDB | [CLI-SGN-0017](#CLI-SGN-0017) |
| Browser profile copy (both stores) | offline scrypt attack | same on Chromium/Firefox (key bytes in the copy); Safari: Keychain-wrapped | passphrase strength, scrypt `2^17`, OS disk encryption |
| Stolen disk without OS encryption | as profile copy | as profile copy | OS full-disk encryption |
| Stolen device, locked / unlocked browser | passphrase or PRF + UV | same | idle lock (5 min in the app) |
| PRF from a synced passkey + leaked blob | opens anywhere the passkey syncs | needs the device key too | [CLI-SGN-0017](#CLI-SGN-0017) |
| PRF output captured by a script during one unlock | permanent unwrap key for that blob | still needs the device key (same origin ⇒ available to that script) | as the XSS row |
| Device lost, site data cleared, Safari ITP 7-day eviction | phrase re-import | phrase re-import; the blob never opens again | [CLI-SGN-0020](#CLI-SGN-0020), `persist()` |

Tests: v2 → v3 → v2 round trip with an in-memory store (Node 26 has WebCrypto, no IndexedDB); tampered outer `ct`,
swapped `label`, swapped `kid`, wrong device key, tombstone — each fails and returns nothing; `deviceKey` stable across
calls, `extractable === false`, `exportKey` rejects; `test/vectors/vault_v3_fixture.json` (a committed v3 blob plus raw
device-key bytes imported with `extractable: false`) opens to known entropy; `openStore` returns `null` under a stub
`indexedDB` that throws on a `CryptoKey` `put` and the caller writes v2; migration failure paths (put fails, read-back
mismatch, tombstone write fails, both copies present — IndexedDB wins, no overwrite — and a stale v2 next to a newer
v3); scrypt — a KDF that throws at creation returns no vault, a present marker skips the re-wrap, out-of-bounds
`N`/`r`/`p` refused on open, a `2^15` vault still opens (`vault.test.js` pins the parameters and the re-wrap); **real
browsers** — one Playwright run of create → reload → unlock → migrate on Chromium, Firefox and WebKit (a structured-clone
`CryptoKey` in IndexedDB is not exercised by a `Map` store); a portal tour (a legacy `localStorage` vault unlocks, becomes
v3 in IndexedDB, leaves a tombstone; the second unlock opens v3); `bundle.test.js` covers the new module.

## 8. Backup-key switch

<a id="backup-switch"></a>

<a id="CLI-SGN-0012"></a>**CLI-SGN-0012** — **"Backup key required" is one boolean deployment switch, default off.** It exists
once per onboarding surface: the app's `config.json` `policy.requireBackupKey`; an ERP configuration parameter (absent =
off); an argument to the clientkeys helper (clientkeys reads no configuration). There is no per-account mode list. Owner
decision ("only a switch"). Cost: per-company rules later would need a company field. SPECIFIED.

<a id="CLI-SGN-0013"></a>**CLI-SGN-0013** — **An account has a backup iff it holds ≥ 2 distinct active keys, or exactly 1 and
an independent guardian.** **Distinct** = the normalised public keys differ: P-256 `x`, secp256k1 address (EVM
`SECP256K1` keys are addresses) or x-only, ed25519 `pk`; one credential on two origins counts **once**, as do a Soroban key
added twice and a Sui key under two `rp_id_hash` values. **Active** = final on chain (pending keys do not count).
**Independent guardian** = neither the account itself nor the native address of any key in the set (EVM key address; Sui
`blake2b(flag ‖ pk)`; Aptos auth keys; Solana pk; …). An **`msig` UA** is backed up iff `Σweights − max(weight) ≥
threshold`. A seed key counts as "written down"; only phrases that passed the 3-word
check (`SeedBackup`) or were typed in by their holder reach a key. Why: duplicates and self-guardians are exactly the
false "backed up" state the switch exists to prevent. Cost: two passkeys in one password manager still count as two
([CLI-SGN-0016](#CLI-SGN-0016) warns).

<a id="CLI-SGN-0014"></a>**CLI-SGN-0014** — **The backup rule is enforced by clients and issuers, never by contracts or node
intake.** With the switch on: (1) **value ops are refused** from a subject account without a backup — pay, transfer,
unwrap, DEX order, mandate open, Zether transfer/fund — and its receive address, QR and "fund your account" are hidden; (2)
**issuers refuse to issue terms** that pay from or to an account they can check (today only an ERP holding EVM/Hedera
mirrors); (3) **key operations stay open** — add key, set guardian and add origin are always allowed (add origin never
creates a backup), and **remove key and clear guardian are always allowed**, with a warning; afterwards the account may be
in the no-backup state. Revoking a stolen key or a hostile guardian is never blocked. The node does not check. Solana's
on-chain policy bit stays per account and owner-set ([NET-SOL-0007](../networks/solana.md#NET-SOL-0007)); clients offer "make
this permanent on chain" on Solana only, never automatically. Why: the switch protects users from loss and is not a
security control. Cost: a third-party client ignores it, by design.

<a id="CLI-SGN-0015"></a>**CLI-SGN-0015** — **Exits are never blocked, in any state.** "Move the whole balance out" (with a
warning) is allowed on a satisfiable account without backup (funded before the switch or after a key removal), next to
the backup flows, and on an **unsatisfiable** account as its only value op. Unsatisfiable kinds: a Cosmos passkey-derived
account, a passkey-only native address (Sui flag 6 without `Account<T>`), a single-key derived UA. Native single-key
accounts with a seed-vault or extension key are outside the predicate (an EOA, `G…`, Cosmos secp256k1, a Solana or Aptos
wallet, a Sui address, Hedera native). Unsatisfiable kinds are not offered at creation while the switch is on. Why: rescue
is never throttled.

<a id="CLI-SGN-0016"></a>**CLI-SGN-0016** — **Backup warnings are non-blocking, in both switch states.** BE/BS
(`authenticatorData` bits 3 and 4) are read from each creation and assertion and cached client-side only (nothing stored
server-side); a BE = 0 passkey is labelled "this device only (as reported)"; "These passkeys may share one password
manager" is shown when ≥ 2 passkeys of one `rpId` all report BS = 1; "No backup" is shown with the add-backup action. Why:
the flags are the only sync signal and are self-reported (`attestation: 'none'`). Cost: a misreporting authenticator
mislabels a key; counting is unaffected.

| Switch | Account | Value ops | Exit | Receive / fund | Key ops |
|---|---|---|---|---|---|
| off | any | allowed | allowed | shown | all; "no backup" warning |
| on | subject, has backup | allowed | allowed | shown | all; removals warn when they break the backup |
| on | subject, no backup, satisfiable | refused: "Add a backup key first" | allowed | hidden | all; add-backup offered first |
| on | unsatisfiable | refused | allowed (only value op) | hidden | as the kind allows |
| on | native single-key (seed vault or extension) | allowed | allowed | shown | n/a |

Reading the key set (clients re-read after any key change reaches finality and cache nothing across sessions):

| Family | Read | Active keys (then de-duplicate) | Guardian |
|---|---|---|---|
| EVM, Hedera | `nextKeyIndex()`, `keyAt(i)` for `i ∈ [0, nextKeyIndex)`, skipping `kind == NONE` (slots are sparse after `removeKey`); `guardian()` | non-NONE slots | `guardian() != 0x0` |
| Sui | `Account<T>` fields `keys`, `guardian` (`sui_getObject`) | `keys` | `guardian != @0x0` |
| Aptos | `Account` resource | `keys` | `option::is_some(guardian)` |
| Solana | `SmartKeyAccount` PDA (Borsh) | `keys` | `guardian`; also `policy & 1` |
| Soroban | `SmartKeyAccount` key map | values (no duplicate check on chain) | none |
| GRAM | jetton wallet `pubkey`, `passkey` | the bound ones | none |

Per-family applicability is in [networks/README](../networks/README.md#key-lifecycle) (Soroban and GRAM are satisfied by
**≥ 2 keys** and **both keys**: they have no guardian — owner). clientkeys interface (`src/backup-policy.js`, exported from
both signer entries):

```js
/** account: { kind: 'subject' | 'native' | 'msig', satisfiable: boolean, address: string,
 *   keys: Array<{ scheme, pub }>,   // ACTIVE keys; pub = normalised public key hex: P-256 x, secp256k1
 *                                   // address or x-only, ed25519 pk
 *   nativeAddresses: string[],      // native address of each key (guardian independence)
 *   guardian: string | null, msig?: { threshold, weights: number[] } } */
export function hasBackup(account)            // distinct pubs ≥ 2, or 1 + independent guardian, or the msig rule
export function backupStatus(account, { required }) /* → { ok, reason: null | 'NO_BACKUP' | 'UNSATISFIABLE',
    allow: { value, receive, exit: true, addKey: true, setGuardian: true, addOrigin: true,
             removeKey: true, clearGuardian: true },
    warnings: Array<'NO_BACKUP' | 'SAME_KEYCHAIN' | 'DEVICE_ONLY' | 'BREAKS_BACKUP'> } */
export function passkeyFlags(authenticatorData) // → { up, uv, be, bs } (bits 0, 2, 3, 4)
export function deriveRoleKey(seed, { kindNo, account, i }) // caller wipes privateKey
```

`BREAKS_BACKUP` is set on a planned removal when `hasBackup(after)` is false; the signer UI calls `backupStatus` first and
the signer refuses a value op when `allow.value` is false. An ERP mirror (EVM/Hedera) applies the same predicate over its
key rows, de-duplicated by `public_x` for passkeys and the address for seed keys, then ≥ 2, or 1 with a guardian ∉ {zero
address, the account address, any key's address}; its accepted blind spots: a later `setGuardian` and removals done
outside the portal are not mirrored (it over-counts) — the switch is soft. Non-EVM families: client enforcement only.

Flows: **add a backup** — seed primary ⇒ add a passkey; passkey primary ⇒ a paper seed key ([CLI-SGN-0025](#CLI-SGN-0025));
or ask the operator for a guardian (EVM/Sui/Aptos/Solana); **revoke** — EVM offers `rotateKey(index, newKey)` (one owner
call: add, then remove) as the default when replacing a key, elsewhere "add new key, then remove"; plain remove and
clear-guardian are always possible, with `BREAKS_BACKUP` shown; **lost paper** — create a new paper key, then remove the
old one. Tests and vectors: `clients/clientkeys/test/vectors/backup_policy.json` — each row `{name, families, account, required}`
→ `{has_backup, ok, reason, allow, solana_onchain?}`, covering 0/1/2/8 keys; guardian set, unset, equal to its own key,
equal to the account; the same passkey on two origins ⇒ 1; a Soroban key twice ⇒ 1; a Sui pk under two `rp_id_hash` ⇒ 1;
`msig` weights; native; unsatisfiable; remove-key and clear-guardian **allowed** and yielding `NO_BACKUP`; exit allowed in
every row; both switch states. Consumers: clientkeys `backup-policy.test.js` (all rows); the ERP mirror's tests (EVM
rows); the Solana Rust `has_backup` unit test (rows with `solana_onchain`; where the on-chain count without de-duplication
differs it is pinned as `solana_onchain` ≠ `has_backup`). Other tests: `deriveRoleKey` path strings and **role key ≠
native key** for one seed on every family (the UA `derivation.json` rows must agree); `passkeyFlags` against
`test/softauthn.js` with BE/BS set and clear; issuer — start refused (on, 1 key, no guardian), refused with guardian = own
key, allowed after a second distinct key, allowed when off, a pending key does not count; a portal tour (fake
authenticator, switch on): payment blocked → paper backup flow → pay; then remove the passkey → value refused, exit
offered; an app end-to-end test.

## 9. Derivation and role keys

<a id="derivation"></a>

| Use | Path | Curve / scheme |
|---|---|---|
| Native account keys | the family paths below: EVM `m/44'/60'/0'/0/i`, Solana `m/44'/501'/i'/0'`, … | family |
| Every derived UA kind and every account-role key | `m/22776'/0'/<account>'/<kindNo>'/<i>'` | BIP-32 (secp256k1, P-256 via SLIP-10 nist256p1), SLIP-10 ed25519 |
| `SmartKeyAccount` SECP256K1 key (role of `evm-contract`) | `m/22776'/0'/<account>'/2'/<i>'` | secp256k1 |
| Non-native subject-account owner keys (Sui/Aptos/Solana/Soroban role keys) | `m/22776'/0'/<account>'/<native kindNo>'/<i>'`: Solana 16, **Soroban `C…` 18** (`soroban-contract` 0x0012 = 18, not `stellar-account` 0x0011 = 17; owner 2026-10-07), Aptos 19, Sui 20 | ed25519 |
| `musig2-secp256k1` participant keys | `m/22776'/0'/<account>'/272'/<i>'` (kind 0x0110; never a `bip340` key); `musig2-bn254` as the bn254 row | secp256k1 |
| FROST shares | **not seed-derived**: DKG polynomial secrets are fresh randomness; the share is kept in the vault; a lost share is a lost participant | — |
| `schnorr-bn254`, `musig2-bn254` keys from seed | EIP-2333-style `m/254/0/<account>/<kindNo>` (salt `"SCAAS-UA-BN254-v1"`), index 0 only ([CLI-UAL-0015](ua-libraries.md#CLI-UAL-0015)) | bn254 |
| Identity UA for credentials | its own `<account>'` in the UA tree, never the paying account's | per kind |
| `bls12381-minsig`, `schnorr-bls12381` | EIP-2333 `m/12381/0/<account>/<kindNo>`, index 0 only | BLS12-381 |
| `bls12381-multi` member keys | EIP-2333 `m/12381/0/<account>/289` (kind 0x0121), index 0 only; `0x0106`-format, never a `bls12381-minsig` key ([CTR-UA-0055](../contracts/accounts.md#CTR-UA-0055); BUILT in ua-rs and clientkeys) | BLS12-381 |
| Zether conf key / viewing key | `m/254|12381/<coin>/<account>/7`, `…/8` ([CLI-SGN-0010](#CLI-SGN-0010)) | bn254 / BLS12-381 |
| PQ seeds | `ξ = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.pq.v1", info = kind_tag ‖ u32 account ‖ u32 i)` → FIPS 204 `KeyGen_internal(ξ)` (32 B) / Falcon-512 keygen from a 48-byte seed (implementation-specific: pinned by the vectors, which `@noble/post-quantum` 0.7.1 made and 0.8.0 reproduces; PQClean's seeded keygen, vendored in `ua-rs`, equals it byte for byte, 102 comparisons); `mldsa87` (0x0134, [CTR-UA-0039](../contracts/accounts.md#CTR-UA-0039)) as `mldsa65` (32 B seed, `ml_dsa87`); `fndsa1024` (0x0135, [CTR-UA-0040](../contracts/accounts.md#CTR-UA-0040)) as `fndsa512` (48 B seed, `falcon1024padded`, 1,280 B signatures); `slhdsa128s`: output length 48 → `SK.seed ‖ SK.prf ‖ PK.seed` (16 B each) → FIPS 205 `slh_keygen_internal`. `signUA(kind, sk, purposeTag, digest)` signs `pq_msg = keccak256(TAG(kind) ‖ ua_msg)` with the empty FIPS 204/205 context (Falcon: `ua_msg`) ([CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)); BUILT (P6a): `src/pq.js` with the EIP-8051 expanded key `mldsaExpandedKey`, not in the portal bundle; registry vectors `pq_signatures.json` from `scripts/ua-sig-vectors.mjs` (P6c) | ML-DSA, FN-DSA, SLH-DSA |
| Passkeys | one credential per `rpId`; the same credential on several chains is the same kind (`webauthn-p256` or a family's native passkey) — allowed, the challenges are domain-separated digests | P-256 |

**Status: BUILT** in clientkeys (`deriveUAKey`, `src/uakey.js`, `ua-rs-sign` T1a): the UA tree for every derived kind, the EIP-2333 UA paths, `solana`, the UA signers for `0x0101` and `0x0108`, the transaction rows; vectors
`smartcontracts/vectors/ua/keys.json` and `sign.json`, which `ua-rs` reproduces and whose randomized rows are checked both ways (`rs_signatures.json`). The vector generator passes `extraEntropy: false` explicitly on every deterministic
ECDSA row: noble 2.4.0's default is already `false`, and the explicit value keeps a later default change from passing silently.

In general form the tree is `m/22776'/0'/<account>'/<kind>'/<i>'`. `22776'` is the SCaaS BIP-43 purpose for UA trees (owner; `7622'` until 2026-11-05, [CLI-SGN-0030](#CLI-SGN-0030)); the coin level is `0'` because a UA id is chain-independent
(one derived key ⇒ the same UA on every chain). clientkeys API rules: `signTyped` / `signKeyProof` / `signDigest(key, digest, { allowRawDigest: true })` are for
**native** keys only ([CLI-SGN-0040](#CLI-SGN-0040): a raw digest needs the opt-in); UA keys are `UAKey` objects from `deriveUAKey(seed, {kind, account, index})` whose only signing method is
`signUA(purpose, digest)` (it builds `ua_msg` itself), so no raw signature over arbitrary 32 bytes ever comes from a UA key;
`deriveUAKey` refuses a `kind` whose curve group equals a native path's curve **and** whose path would equal it (impossible
with `22776'`, asserted in tests) and refuses the Zether `use` indices 7/8 for non-Zether kinds; `deriveConfKey` accepts only
`use` 7 and 8; MuSig2/FROST are `UAKey` session objects (`musig2.start/partial/aggregate`, `frost.dkg*/commit/sign/aggregate`)
that only ever sign `ua_msg` (vectors BIP-327, RFC 9591 Appendix E.5, `frost.json`); a Zether `x` is never reused as an
independent same-curve BLS key (it would make G1 DDH decidable and leak balances) — the BLS and Zether trees are disjoint
and a test asserts `deriveUAKey` never yields a Zether conf scalar (foreign wallets are a residual risk); one PRF/PIN
wrapping covers the seed and the conf key, separated by AAD labels; wallets show the kind and role of every key and never
offer "use this EOA as a passkey/Schnorr/multisig member key".

<a id="group-kind-verifiers"></a>**Group-kind verifiers** (`0x0110`–`0x0113`; **BUILT** 2026-11-26, UNAUDITED). `src/ua-group.js` checks
the group kinds as the registry does ([accounts.md §1.6.1](../contracts/accounts.md#musig2-and-frost-what-the-registry-checks),
§1.9; [ARCH-POS-0018](../decisions/ARCH-POS-0018.md): no kind goes unchecked off chain for want of a verifier), mirroring the EVM verifiers
and ua-rs `groups.rs`: `verify` on the stored vk (the key data's head: 33-byte SEC1 or 64-byte bn254; `musig2-secp256k1` BIP-340 by
`x(Q)`, `frost-secp256k1` RFC 9591, the bn254 kinds the scaas Schnorr) and `verifyPop` on the key data (validated, then KeyAgg with
the hints compared by address, or the bn254 port; the DKG PoKs, the repeated or cancelling `C_i0` refused on secp256k1, `Y = Σ C_i0`;
then the group signature). `src/ua-verify.js` uses them wherever it judges a UA signature: a group UA's registration and portable
records (`verifyPop`, the registry's `_single`), an `msig` slot (the vk, [CTR-UA-0033](../contracts/accounts.md#CTR-UA-0033)), and so the
tree reader's signers. `test/ua-groups.test.js` reads every `groups.json` row with the verdicts ua-rs `tests/groups_verify.rs` gives;
mutants in `clients/runs/2026-11-26-clientkeys-group-verify-mutants.py`. Not mirrored, unreachable by any signer: the contract's
fail-closed refusals of a `musig2-secp256k1` partial sum equal to ±H_i, and of `x(Y)`, `x(C_i0)` ≥ N or `c = 0` in
`FrostSecp256k1Verifier`'s `ecrecover` checks (ua-rs does not have them either). The bn254 kinds stay single-implementation kinds
(§1.16): clientkeys and ua-rs agreeing on them is self-consistency only.

<a id="role-keys"></a>

<a id="CLI-SGN-0029"></a>**CLI-SGN-0029** — **One key, one purpose, starting at the wallet layer.** Wallets and clientkeys derive
a separate hardened path per kind and per account role and expose no generic "sign this digest with that key" for UA keys;
the registry, tagged messages and EOA rules are the other three layers ([CTR-UA-0010](../contracts/accounts.md#CTR-UA-0010)).
The registry layer keeps `keyOwner[keyHash] → ua` and refuses the same public key under another kind (`UAKeyInUse`). Why:
ECDSA and Schnorr over one secp256k1 key leak through nonce relations; a Schnorr signing oracle on an ElGamal key is a
decryption-adjacent oracle; untagged digests replay across protocols. Owner decision.
Change (owner 2026-11-08): **an imported native key may register and sign as the derived kind of its own scheme**, a secp256k1
secret (`evm`, `cosmos`, `hedera_ecdsa`) as `secp256k1` (0x0108), an ed25519 seed as `ed25519` (0x0102), id `keccak256(TAG(kind) ‖
key_data)`, a separate account from the native id ([CTR-UA-0006](../contracts/accounts.md#CTR-UA-0006)); no other kind on that key
(`bip340` included: `Argument`, and the registry's `UAKeyInUse`), no raw-digest call on it, no KEM key (not a holder), never a backup
or link sender; listed in the manifest's `importedUas` (never in `entries`) and carried by the backup ([CLI-SGN-0044](#CLI-SGN-0044)). The
key's native use is unchanged, its raw-digest opt-in included; the S23-class residual in both directions is in
[accounts.md §1.14](../contracts/accounts.md#security). A key the wallet derives on a native path stays its network's alone
([CLI-SGN-0030](#CLI-SGN-0030)). BUILT (ua-rs-sign T20c): clientkeys `importedUAKey`, ua-rs `Wallet::imported_ua_key`, C
`scaas_ua_wallet_imported_ua_key`, and `ua-cxx`, `ua-dart-frb`, `ua-py`, `ua-go`, `ua-cs`.

<a id="CLI-SGN-0030"></a>**CLI-SGN-0030** — **The EVM seed path is the EOA only; every subject-account key that is not the
native owner and every derived kind comes from the UA tree `m/22776'/0'/<account>'/<kindNo>'/<i>'`.** The role `kindNo` is
the kind of the account the key serves: EVM/Hedera `SmartKeyAccount` 2, Solana 16, Soroban `SmartKeyAccount` `C…` 18
(`soroban-contract`), Aptos 19, Sui 20. Owner decisions (one chain-independent tree under purpose `22776'`; Soroban
`kindNo` 18). Existing dev accounts whose SECP256K1 key is the EOA key rotate at the UA migration.

<a id="CLI-SGN-0025"></a>**CLI-SGN-0025** — **Every seed key added to a subject account is a role key; a backup seed key lives
on paper only.** `deriveRoleKey(seed, {kindNo, account, i})` derives `m/22776'/0'/<account>'/<kindNo>'/<i>'` (all hardened;
BIP-32 for secp256k1, SLIP-10 for ed25519) — plain derivation that `UAKey` later wraps without changing the path. The
**native** path is used only for a native account and for the owner/first key of a Sui/Aptos/Solana account derived from
the user's own native address; every other key added by a seed is a role key (backup, added device, a passkey-first
account's seed key, a Soroban `C…` key). **Backup flow:** generate a phrase, show it once, run the 3-word check, derive the
role key, sign `addKey`/`mtx_add_key` with the existing key, then `abandon()` — **nothing is stored** unless the user asks to keep
it on this device, and no scrypt runs, so low-memory phones can comply. Why: a backup in the same browser profile as the
primary key is not a backup. Cost: one derivation per role; wallets show the role.

<a id="CLI-SGN-0007"></a>**CLI-SGN-0007** — **New seed keys of subject accounts use the role path.** New `SECP256K1` keys
registered by an ERP or clientkeys are derived on `m/22776'/0'/<account>'/2'/<i>'`, never the subject's EOA key; existing
dev keys stay until rotated. Tests: a clientkeys vector for the role path; the issuer refuses registering a key whose
address equals the subject's own payer address (`payer_address`) on the same account.

<a id="CLI-SGN-0022"></a>**CLI-SGN-0022** — **Seed signers sign the family's own envelope, built and checked by clientkeys
`fam/*`**, never a server digest as such: Soroban `G…` — ed25519 over `sha256(HashIdPreimage::SorobanAuthorization)`;
Soroban `C…` — `Ed25519{key_id, signature}` over `signature_payload`; Aptos — ed25519 over the client-built AIP-62
`fullMessage`; Solana — off-chain message v1 (kind 1) only (kind 0 is for extension wallets,
[CLI-APP-0006](app.md#CLI-APP-0006)). Why: the seed signs silently. SPECIFIED for Soroban, Aptos, Solana.

<a id="CLI-SGN-0001"></a>**CLI-SGN-0001** — **Short-lived agent session keys (1–8 h) are an open owner requirement.** The
design today issues no session keys to agents: agents use the same custody path as users, bounded by the signing policy
above; a session-key mechanism would map to Universal Account key purposes. Status `open`.

| Family | `NETWORKS` key | Native path | Curve | Native address | Adds to a subject account | Seed signer signs | Status |
|---|---|---|---|---|---|---|---|
| EVM | `evm` | `m/44'/60'/0'/0/i` (EOA only) | secp256k1 | keccak address | role `m/22776'/0'/a'/2'/i'` (SECP256K1 key) | EIP-712 digest | native BUILT; role SPECIFIED |
| Hedera ECDSA | `hedera_ecdsa` | `m/44'/3030'/0'/0/i` | secp256k1 | EVM alias | role `…/2'/i'` (HSCS `SmartKeyAccount`) | EIP-712 digest | as EVM |
| Hedera ED25519 | `hedera_ed25519` | `m/44'/3030'/0'/0'/i'` | ed25519 | `0.0.N` | — | raw ed25519 over the EIP-712 digest (HIP-632) | BUILT |
| Cosmos | `cosmos` | `m/44'/118'/0'/0/i` | secp256k1 | bech32 | — (no subject account) | ADR-036 doc | key BUILT; envelope SPECIFIED |
| Sui | `sui` | `m/44'/784'/i'/0'/0'` | ed25519 | `blake2b(0x00 ‖ pk)` | native if owner; else role `…/20'/i'` | personal-message digest, flag 0 | key BUILT; envelope SPECIFIED |
| GRAM | `ton` | `m/44'/607'/i'` | ed25519 | pubkey (wallet-bound) | — (wallet-bound) | `MetaCall`/`MetaTransfer` cell hash | key BUILT; envelope SPECIFIED |
| Soroban Stellar | `stellar` | `m/44'/148'/i'` | ed25519 | `G…` | role `…/18'/i'` (`C…` key) | `G…`: sha256(auth preimage); `C…`: `Ed25519{key_id, sig}` | SPECIFIED |
| Soroban Pi | `stellar` + 314159 | `m/44'/314159'/i'` | ed25519 | `G…` | as Stellar | as Stellar, Pi passphrase | SPECIFIED |
| Aptos | `aptos` | `m/44'/637'/i'/0'/0'` | ed25519 | `sha3_256(pk ‖ 0x00)` | native if owner; else role `…/19'/i'` | AIP-62 `fullMessage` | SPECIFIED |
| Solana | `solana` | `m/44'/501'/i'/0'` | ed25519 | base58 pk | native if owner; else role `…/16'/i'` | OCMS v1 (kind 1) | key BUILT; envelope SPECIFIED |

`a` = the user's account number. GRAM keys from `m/44'/607'/i'` are "BIP-39/Ledger path" imports, not native GRAM mnemonics.
Interface (`src/fam/<family>.js`, used by the seed signer and wallets):

```js
export function checkTerms(terms, shown)       // → frozen { payload, walletInput, signingBytes }, or throws
                                               //   "Refusing to sign: …"
export function packSignature(checked, key, sig) // → { signature, publicKey } in the submit format
```

The seed signer's `signFamily(key, family, checked)` signs `checked.signingBytes` (ed25519; secp256k1 `signDigest` with `{ allowRawDigest: true }` for
32-byte inputs, [CLI-SGN-0040](#CLI-SGN-0040)) and packs the result; a wallet passes `checked.walletInput` to the wallet API, then compares what the
wallet reports as signed against `checked.signingBytes`.

| Family | `signingBytes` (seed) | `packSignature` |
|---|---|---|
| Soroban `G…` | `sha256(XDR(HashIdPreimage::SorobanAuthorization{network_id, nonce, signature_expiration_ledger, invocation}))`; a self-paid envelope hash is signed only via the adapter's `buildSelfPaid` | 64-byte hex; `publicKey` = `G…` StrKey |
| Soroban `C…` | `signature_payload` (32 B) | XDR hex of `Signature::Ed25519{key_id, signature}` |
| Aptos | UTF-8 `fullMessage` built by the client (`application`, `chainId`, `message = "scaas.metaop.v1:0x<digest>"`, `nonce = <lane hex>`), self-checked with the JS port of `parse_envelope` | `sig64 ‖ fullMessage` hex; pk hex |
| Solana | `0xff ‖ "solana offchain" ‖ 0x01 ‖ 0x01 ‖ pk32 ‖ "scaas.metaop.v1:" ‖ hex(digest)` | `[1, key_index] ‖ sig64` hex (key index 0 for the owner); pk hex |

Vectors: `solana_derivation.json` (the BIP-39 test mnemonic → pk/address for `i = 0, 1, 2` at `m/44'/501'/i'/0'`, from
`solana-keygen` (`prompt://?key=i/0`) and confirmed by an independent SLIP-10 implementation before commit);
`role_keys.json` (the same mnemonic → `deriveRoleKey` for `kindNo ∈ {2, 16, 18, 19, 20}`, `account ∈ {0, 1}`, `i ∈ {0, 1}`,
each different from every native key of that seed; the UA derivation vectors must agree); per family one **seed-signed**
vector (fixed seed and path, terms → `checked`, signature, packed value), asserted in JS and re-verified by the client
verifier (owner key ⇒ `True`); Soroban `C…`: one `Ed25519` ScVal vector from the account contract's `cargo test` (real
`set_auths`), compared byte for byte; every must-check row has a failing case per family; wallet `sign()` throws when given
anything but a `checked` object.

### 9.1 The UA KEM key, seal and containers

BUILT in clientkeys (`src/kem.js`, `src/seal.js`) and `ua-rs` (`wallet/kem.rs`, `seal.rs`, `aead.rs`); both reproduce
`smartcontracts/vectors/ua/kem.json` and `seal.json`, and ACVP ML-KEM-1024 and RFC 7748 from `pq_external.json`. UNAUDITED.

<a id="CLI-SGN-0043"></a>**CLI-SGN-0043** — **The UA KEM key is derived from the seed, per UA and version; of its secrets only `ss` reaches a
caller.** Scheme 1 only ([CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)): `kemPk = 0x01 ‖ ek (1,568) ‖ pk_X (32)`, 1,601 B.
`kemSeed = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.kem.v1", info = "scaas.kem.1" ‖ ua (32) ‖ be64 version, L = 96)`; `(ek, dk) =
ML-KEM-1024.KeyGen_internal(d = kemSeed[0:32], z = kemSeed[32:64])`; `sk_X = kemSeed[64:96]`. KEM holders only: `mldsa44`, `mldsa65`, `fndsa512`,
`mldsa87`, `fndsa1024`, else `KemHolder`. Combiner: `ss = SHA3-256(ss_M ‖ ss_X ‖ E ‖ pk_X ‖ "scaas.kem.1")`. Encapsulation checks scheme, length and
the FIPS 203 §7.2 modulus and refuses an all-zero `ss_X`; decapsulation checks both lengths and refuses a small-order `E` (`KemCheck`) and keeps ML-KEM's
implicit rejection, never a distinct error. `decaps` returns the 32-byte `ss`, zeroizing: a per-encapsulation secret from which a client core builds its own
KEK; `dk` and `sk_X` never leave. So a handle is a decapsulation oracle, and a binding never exposes it to page scripts. A random KEM key is
possible (vault label `kem:<ua>:<version>`) for an owner who wants deleting a version to bound something; nothing produces one in this
round. The call shape: [CLI-UAL-0014](ua-libraries.md#CLI-UAL-0014). BUILT.
The pool's payment KEM key (Change of 2026-12-02, [ZAP-0054](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0054)): the same scheme-1 key pair from ZAP-0054's own seed path (its root and per-version seed, family 1 `zether-pool` or 2 `pqz-pool`), never in this key's record space; the `KemHolder` restriction is lifted for that key only, so any kind that signs `uaMessage` holds one, a Zether UA included; the chat KEM key keeps it. BUILT in `ua-rs` (`Wallet::payment_kem_key`, `wallet/kem.rs`; zether-pool L3 Task 9, `d71740420`) and clientkeys (`src/zether-pool.js`, Task 5), rows `zether-pool/derivations.json`; family 2: pqz-pool L3 Task 4 (`e6f6d2d56`), rows `pqz-pool/<set>/seeds.json`. UNAUDITED.

<a id="CLI-SGN-0044"></a>**CLI-SGN-0044** — **Seal is HPKE-like with a single-use key; a container adds the sender's signature under an off-chain
purpose.** `seal(kemPk, purpose, aad, pt)`: `kem_encaps`, `key = HKDF-SHA256(ikm = ss, salt = empty, info = "scaas/seal/v1" ‖ u8 scheme ‖ be16
len(purpose) ‖ purpose ‖ keccak256(kemPk), L = 32)`, AES-256-GCM under a zero nonce (safe: every key encrypts once, `m` and `e` fresh from
the OS RNG inside the library). `purpose` is ASCII `[a-z0-9./-]`, 1 to 64 B; `pt` may be empty, at most 1 MiB; no length hiding. Any failure of
`open`: `SealOpen`; another version or scheme: `SealVersion`. **Seal authenticates no sender.** The **container** (named fields, base64url, JSON) carries
`{v, purpose, recipient, sender: {ua, auth}, created, sealed}`; `aad = u8 v ‖ be16 len(purpose) ‖ purpose ‖ recipientId ‖ be64 version ‖ senderUa ‖ be64 created`, rebuilt by
the opener; `scaas/link/v1` appends `sha256(shortCode)` (it binds the code, not the key: the link key needs an authenticated channel, [CLI-UAL-0012](ua-libraries.md#CLI-UAL-0012)). `sender.auth` is a full `UASig` of the sender over `uaMessage(kind, seal, keccak256(aad ‖ wire form))` under
`scaas.ua.purpose.seal.v1`, an **off-chain purpose**, never in a contract's list and outside `PURPOSES` (`seal_purpose_tag()`, clientkeys `SEAL_TAG`). Purposes
today: `scaas/backup/v1`, `scaas/link/v1`, `scaas/pqz-share/v1`. Acceptance, trust anchors, replay and rollback: [CLI-UAL-0011](ua-libraries.md#CLI-UAL-0011),
[CLI-UAL-0012](ua-libraries.md#CLI-UAL-0012). The backup payload: `{v, generation, entropy, secrets, manifest}` in this field order; malformed is `Argument`. BUILT.
`manifest` is `{entries: [{kind, account, index, ua}]}`, then `importedUas: [{kind, source, ua}]` only when the wallet has the UA of an imported key
(owner 2026-11-08, [CLI-SGN-0029](#CLI-SGN-0029)'s Change; absent otherwise, so earlier payloads keep their bytes): each entry names a `native-import:<network>:<n>`
secret of the same payload once, with that network's scheme kind and the id the secret gives (recomputed on restore and link, never trusted); one secret
under two sources is two entries of one `ua`; a present empty list or any mismatch is `Argument`. BUILT (ua-rs-sign T20c: clientkeys `encodeBackup` /
`decodeBackup`, ua-rs `BackupPayload`).

<a id="CLI-SGN-0045"></a>**CLI-SGN-0045** — **An `msig` UA has no KEM key of its own, client side.** Sealing to an `msig` means sealing to each of its
accepted members ([CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037)), two levels ([CTR-UA-0038](../contracts/accounts.md#CTR-UA-0038)), each a single-key UA with
its own KEM key. The caller reads `msigOf` and `memberAccepted` and expands before `seal`, skipping and reporting a member without a key. BUILT for `kem_key` (it takes a single-key handle; a wallet has
no `0x0120` handle) and the seal callers (`Recipient::ua` refuses an `msig`, `KemHolder`). PLANNED for the record builders (clientkeys `ua.js` `holds`,
`registrationArgs`, `kemRecordMessage`; `ua-rs` `ua_portable.rs`): they refuse together with the registry's own refusal
([CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)) in one step, plan task T66b on branch `ua-mtx-merge`, where the contract e2e, the `portable.json` `msig-pq` and `kemRecords` rows
and the binding tests move to refusal rows (owner 2026-11-07, who moved it there and confirmed the rule). Until then those builders still build the rows that harnesses read,
and a registry can still store an `msig` KEM key.

<a id="CLI-SGN-0046"></a>**CLI-SGN-0046** — **The production nonce of scaas Schnorr (`0x0104`, `0x0105`) is hedged over the 512-bit map.**
`k = hashToScalar(keccak256("scaas.ua.schnorr.nonce.v1" ‖ be32(sk) ‖ Y ‖ ua_msg ‖ aux))`, `aux` 32 B from the OS RNG inside the library, and
`hashToScalar(s) = (keccak256(s ‖ 0x02) · 2^256 + keccak256(s ‖ 0x03)) mod r`, the one function the verifier calls, so a biased 256-bit reduction cannot appear; `k = 0` redraws
`aux`. Vector rows fix `aux`, so they are byte-equal; a `nonceMap` row, computed by the generator, kills a 256-bit map. BIP-340 takes `aux` from the OS RNG. Every multiplication
by `sk` or `k`: [CLI-UAL-0008](ua-libraries.md#CLI-UAL-0008). BUILT.

<a id="CLI-SGN-0047"></a>**CLI-SGN-0047** — **An `msig` PQZ holder's operator key has a k-of-n seed backup, and its absence is a warning, not a refusal.** For an `msig` holder the PQZ key is one key
held by an operator; if the operator loses it or leaves, the balance under that key's version is stuck. A rotation (group 3g's client rule, plan task T57) adds a version: the members register version v+1 under the `msig`'s m-of-n and new credits go to it, while the old versions stay readable and are never deleted; the balance under v moves to v+1 only by a migration proof under v, which needs v's `seed32`, so the backup is what lets the members rebuild it and migrate (spec 3g O4, O5). `PqzKey::seal_seed_backup`: Shamir over GF(2^8) of the PQZ
`seed32` only, never wallet entropy; one share to each direct, distinct member's own single-key UA KEM key, a container of purpose `scaas/pqz-share/v1` signed by the operator, payload `{v, msigUa, version, pqzKeyHash, k, n, index, share}`, `k` the `msig`'s threshold by default. **Direct members only:** a member that
is itself an `msig` gets no share ([CLI-SGN-0045](#CLI-SGN-0045)) and its members are not reached. `Wallet::keep_pqz_share` keeps a share and `Wallet::reseal_pqz_share` hands it on, the plaintext inside, both on the caller's agreed read of the group ([MOK-0005](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0005)); the rebuild takes the key's record from such a read. `Wallet::reconstruct_pqz_seed` refuses fewer than `k`, mixed or unexpected headers and repeated indices before combining, and installs only a key
that hashes to the registered `pqzKeyHash`; the rebuilder is the new operator. **The rebuilt key persists** in the rebuilder's encrypted vault and backup under `pqz-held:<ua>:<version>:<pqzKeyHash>` (vault v1 unchanged), listed in the manifest's public `pqzHeld`, hash-checked on every reopen, reachable by `Wallet::pqz_held_key`. The new operator should rotate to a new key version soon: the old operator and every member
who held `k` shares can read under the rebuilt version. `seed_backup_warning` is what a client calls before `register` / `setPqzKey`; it warns and the client still builds them. Every refusal is `Argument`; the format is `ua-rs`'s own, pinned by known answers. BUILT in `ua-rs`; the C ABI deals the shares and checks a backup, and refuses the reseal and the rebuild by name (`PQZ_BACKUP_NEEDS_READS`: they take no read of the registry); no other binding wraps it yet. **On a token with the sealed opening** (owner 2026-12-23; BUILT in `ua-rs`, UNAUDITED) the format, the purpose and the rebuild are unchanged and four things are added around them ([MOK-0005](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0005), [MOK-0012](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0012)): the backup is made from the held handle, for the members in force by an agreed read; the operator's wallet keeps a bounded record of each backup and warns from it, never refusing; a share is kept, resealed and rebuilt under the registry it came with, a reseal only where that registry shows the key's record; a reseal and a rebuild take the kept shares the person chose, so one false share does not stop a rebuild; the rebuilt seed is installed only if its derived opening key hashes to the record's `openKemHash`.

<a id="CLI-SGN-0048"></a>**CLI-SGN-0048** — **A service pull signs one `UAMetaTransfer` bound to the service, with `entryRef` the digest of the operation the
signer rebuilt and showed.** ([service-pull spec](../superpowers/specs/2026-11-09-service-pull.md) §3, §4 A, §10; owner-approved 2026-11-09.)
The builder takes the operation's typed data `{domain, types, primaryType, message}` in the service's own domain, the pulled
token, the payer, the amount, the lane, the nonce and `validUntil`, and refuses unless: the typed data hashes under the
signer's own EIP-712 encoder within C3 (at most 16 fields of atomic types, `bytes` or `string`, no array, no nested struct, no
`int` in the reference builders, the first field `bytes32 payer`, every field present and none extra); `op.payer` is the payer;
the domain's chain id is the chain's and its `verifyingContract` is the service; the amount is above 0. It then sets
`t = {from, to = pad(service), value, entryRef = the operation's digest, batch, nonce, validUntil, mode = MODE_RESTRICT_RELAYER,
relayer = the service, fee = 0, feeRecipient = 0}` in the token's salted domain (canonical, `MetaTxLib.canon`), and builds the
entry's calldata `<entry>(op, t, auth)` (`op`'s `bytes` / `string` raw) and the node job's named fields. With a fee it builds
the relay-fee wrap after `t` is signed: `UARelayFee` over `keccak256(calldata)` in open mode (payee `pad(router)`), never on the
pull's own lane and nonce in the pulled token (the pull spends it first: the fee takes `nonce + 1` on the same lane, §2.4).
**Display:** the service's domain name and address, every field of the operation, the token, the amount and `validUntil`; the
operation itself is never signed (§3.1). A signer other than `ua-rs` commits blind to the operation (§7, the accepted residual,
as for `PayMeta`). Status: clientkeys `buildServicePull` (the JS reference, `ua-mtx-merge` T78) BUILT; `ua-rs`
`wallet::service_pull` and `json::service_pull_json`, the C entry `scaas_ua_service_pull`, `ua-cxx` `servicePull`, `ua-dart-frb`
`servicePull` BUILT (ua-rs-sign T20e2), held to `smartcontracts/vectors/metatx/servicepull.json`; not yet the warning for a
service off the chain profile's list (§10: the chain profile has no service list yet), `ua-qt` (its `scaas-ua` is built with `json`
only) and the native ports (`ua-py`, `ua-go`, `ua-cs`, `ua-dart` carry no pay surface). UNAUDITED.

### 9.2 Native networks of an app's native backend: BUILT

Networks with no SCaaS family, for an end-user app that signs native chains through `ua-rs`
([CLI-UAL-0001](ua-libraries.md#CLI-UAL-0001) Scope). Design and vectors: spec
[`2026-11-17-ua-rs-native.md`](../superpowers/specs/2026-11-17-ua-rs-native.md); the `ua-rs` side:
[CLI-UAL-0044 to CLI-UAL-0047](ua-libraries.md#native-networks-of-the-apps-backend-built). The controller's clauses below are
recorded in [CLI-UAL-0063](../decisions/CLI-UAL-0063.md). Built in clientkeys (`NATIVE_NETWORKS`, `substrate.js`, `native-vectors.mjs`:
T2 `d2089cd69`, T3 `ca2fa2e3b`, T4 `7e752faa2`, T6a `290021791`) and `ua-rs` (T5 to T11c). UNAUDITED.

<a id="CLI-SGN-0052"></a>**CLI-SGN-0052** — **Four native networks, one name per path and scheme.** clientkeys keeps `NETWORKS` (the
nine networks above, the set of `keys.json`, `importKey` and `importedUAKey`) and adds `NATIVE_NETWORKS` with these four; `ua-rs`
`Network` lists all thirteen. Key `i`, coin type `c` ∈ {0, 1} (1 on Bitcoin testnets, signet and regtest; any other refused),
Bitcoin chain `k` ∈ {0 receive, 1 change}:

| `NATIVE_NETWORKS` key | Path | Curve, scheme | Address |
|---|---|---|---|
| `bitcoin_p2wpkh` | `m/84'/c'/0'/k/i` (BIP-84) | secp256k1, ECDSA (RFC 6979, low-s) | BIP-173 bech32, witness v0, `RIPEMD-160(SHA-256(pk))`, hrp `bc` / `tb` |
| `bitcoin_p2tr` | `m/86'/c'/0'/k/i` (BIP-86) | secp256k1, BIP-340 over the BIP-341 key-path tweak `t = H_TapTweak(x(P))` (no script tree) | BIP-350 bech32m, witness v1, `x(P + t·G)` |
| `near` | `m/44'/397'/i'` (SLIP-10 ed25519; index 0 is `near-seed-phrase`'s default); no coin-type override | ed25519 | implicit account id: lower-case hex of the 32-byte key |
| `polkadot` | the bare mnemonic, optional junctions ([CLI-SGN-0053](#CLI-SGN-0053)); no index but 0, no coin type | sr25519 (schnorrkel, context `substrate`) | SS58, prefix 0 (any other on request) |

On these four: no key proof, no import of a secret, no imported UA (each refused `Argument`); a Bitcoin key signs a sighash only,
never an EVM record. Controller clauses: the names, the change chain, the NEAR coin-type refusal, the key-proof refusal. BUILT
(clientkeys T2; `ua-rs` T6 `1416fc4d9`, T7 `cebe014f1`, T8a `1fd30d957`).

<a id="CLI-SGN-0053"></a>**CLI-SGN-0053** — **A Polkadot account is the bare mnemonic under `substrate-bip39`, as polkadot.js; junctions
are an optional per-account setting** (owner 2026-11-17). `mini = PBKDF2-HMAC-SHA512(entropy, "mnemonic" ‖ UTF-8(passphrase), 2048,
64)[0..32]` over the BIP-39 **entropy** and the BIP-39 passphrase **as given** (no NFKD, as `substrate-bip39` and polkadot.js; an NFC
and an NFD form of one non-ASCII passphrase are two Polkadot accounts); the key is schnorrkel's `Ed25519`-mode expansion of `mini`.
Junction path `("//" j | "/" j)*`, hard and soft: each `j` 1 to 64 bytes of printable ASCII other than `/`, not starting `0x` or `+`;
a digit-only `j` is a `u64` written without a leading zero (`//0` yes, `//007` refused: one spelling per key); at most 16 junctions
and 512 bytes; `///` refused. Chain code: `u64` little-endian for a digit-only `j`, else the SCALE string (compact length: one byte
below 64, two bytes at 64); zero-padded to 32 bytes, or BLAKE2b-256 when longer. Hard step `hard_derive_mini_secret_key`, soft
`derived_key_simple`, as `sp-core`. A path is public: it names an account, it is no password. SS58: `base58(pre ‖ pk ‖
BLAKE2b-512("SS58PRE" ‖ pre ‖ pk)[0..2])`, one-byte `pre` below 64, two bytes to 16,383, 46 and 47 refused; the prefix belongs to a
chain (0 Polkadot, 42 generic Substrate), not to mainnet / testnet. Mainnet and testnets share the key. Controller clauses: the
grammar and its bounds. BUILT (clientkeys T3; `ua-rs` T8a, T8b `940e9b876`).

<a id="CLI-SGN-0054"></a>**CLI-SGN-0054** — **The caller's half of the guard on raw native signing.** A raw digest or message
(`signDigest` / `signMessage` with `{ allowRawDigest: true }`, `ua-rs` `sign_digest` / `sign_message` with `AllowRawDigest`) is signed
only when the caller (1) built it in-process with its own encoder from a transaction of named fields, never from bytes a page,
server, link or other app handed it; (2) showed the user the decoded transaction (recipient, amount, fee, chain and the chain's other
value-moving fields) and signs only what was shown; (3) never pairs the opt-in with a UA key or an SCaaS kind, never signs an EVM
transaction hash or an EIP-7702 authorization raw ([CLI-SGN-0040](#CLI-SGN-0040)); (4) keeps each key on its network's own path
([CLI-SGN-0029](#CLI-SGN-0029) Change); (5) signs an off-chain message only inside the chain's own envelope built in-process (a NEP-413
payload, a Substrate `<Bytes>` wrapping, a Solana off-chain message, an Aptos `APTOS\n` message), never a user's raw bytes: ed25519
and sr25519 have no domain separation of their own. Item (5) is a controller clause. The libraries enforce the rest:
[CLI-UAL-0044](ua-libraries.md#CLI-UAL-0044). SPECIFIED: a documented obligation of the caller; the library half is BUILT.

## 10. Connectors

<a id="connectors"></a>

<a id="CLI-SGN-0026"></a>**CLI-SGN-0026** — **One connector implementation in clientkeys, shared by the app and every portal.**
The per-family wallet glue and the EIP-6963 part of a portal's payment script live in clientkeys `src/wallets/<family>.js`
and `wallets/evm.js` (pure ESM, `win` injected), built as **per-family esbuild entries** `wallets-<family>.js` and
`fam-<family>.js` with stable names for `import()`; the portal and the app's extension signers import the same modules;
portal copies and their tests are deleted in the same change. Owner decision. Cost: clientkeys gains browser glue.
SPECIFIED (as built, the portal connectors are seven node-tested scripts that nothing loads; the portal's payment script is
EVM only — EIP-6963, EIP-1193 fallback, the WalletConnect seam, `eth_signTypedData_v4`, the `wallet_kind` hint — and reads
`start.typed_data.message.validUntil`, which a non-EVM start lacks; the issuer side is already family-ready:
`{family, valid_until, payload_hex, digest, …terms}` plus `public_key`).

Built entry points (BUILT; load only what the chosen signer needs):

| Entry | Exports (main) | Use |
|---|---|---|
| `passkey-signer.js` | `passkeySupported`, `creationOptions` (PRF on), `requestOptions`, `publicKeyFromSpki`, `derToRS`, `encodeAssertion`, `hashTypedData`, `passkeySubjectKey`, `accountSignature`, `merkleBatch`, `checkOwnerCall`, `checkPayment`, `checkCall`, `checkTradeOrder`, `checkCancel`, `payLane`, `metaTransferTypedData`, `tradeOrderTypedData`, `orderCancelTypedData`, the UA ledger's `uaMetaTxTypedData`, `uaMetaTransferTypedData` and `padId` (UA-4, accounts.md CTR-UA-0026), the pay-meta and relay-fee helpers `metaPayId`, `decodeMeta`, `checkPayMeta`, `buildMtxPayMeta`, `buildUaPayMeta`, `relayRef`, `mtxExecuteCalldata`, `buildRelayFee` ([CLI-SGN-0038](#CLI-SGN-0038), [CLI-SGN-0039](#CLI-SGN-0039)) (both bundles) | create a passkey, sign `challenge = digest`, encode for `SmartKeyAccount.isValidSignature` |
| `seed-signer.js` | `normalizeMnemonic`, `wordsToEntropy`, `seedFromEntropy`, `deriveKey`, `signTyped`, `signKeyProof`, `signDigest` (raw digest only with `{ allowRawDigest: true }`, [CLI-SGN-0040](#CLI-SGN-0040)), `NETWORKS`, `createVault`, `openVault`, `enablePrf`, `rewrapPin`, `SeedBackup`, `wipe` | 24-word vault: generate, back up (3-word challenge), unlock by PRF or PIN, derive per family, sign digests |
| `zether-keys.js` (`zether.js`) | `deriveConfKey`, `confPublic` (the tagged UA, `zetherKind`), `zetherPop(curve, x)` (the UA registry PoP, CTR-UA-0007; portable since UA-8, no chain context; `popMessage` removed in UA-3), `zetherOwnerAuth` (a self account's roll-over / mode signature), `sealConfKey`/`openConfKey`, `checkBalance`, cache helpers, `readBalance` | confidential keys and balance cache; proofs via the prover WASM `zetherCall(cmd, json)` (`keygen`, `encrypt`, `decrypt`, `decryptPending`, `checkBalance`, `proveTransfer`, `proveBurn`, `verifyTransfer`, `verifyBurn`, `pop`, `ownerAuth`, `fundCalldata`, `envelope`) |

EVM extension wallets also use `wallet_switchEthereumChain`/`wallet_addEthereumChain`. A UA or role key signs only
through `UAKey.signUA(purpose, digest)`: there is no raw "sign these 32 bytes" for a UA key.

Per-family connector behaviour (loaded only when the payer chooses that network; no third-party library unless stated):
EVM/Hedera EIP-6963; Sui and Aptos the Wallet Standard event protocol (`wallet-standard:*`: `wallet-standard:register-wallet` /
`wallet-standard:app-ready`; Sui chooses a wallet with `sui:signPersonalMessage`, refusing zkLogin/multisig accounts —
keys not 32/33 bytes or flags other than 0/1/2/6; Aptos with `aptos:connect` + `aptos:signMessage`, checking
`aptos:network` against the terms' chain id, refusing non-ed25519 keys, asking `signMessage({message, nonce, application:
true, chainId: true})` and checking `fullMessage` before returning); Solana the Wallet Standard (`standard:connect` +
`solana:signOffchainMessage` v1 or `solana:signMessage`, the account's `chains` containing `solana:<genesis32>`;
preferring the off-chain message, checking `signedMessage` before sending); Cosmos `window.keplr || window.leap`
(`enable(chainId)`, `getKey`, `signArbitrary(chainId, signer, payloadString)`); Soroban Freighter (`@stellar/freighter-api`
pinned, vendored, lazy-loaded; `requestAccess`, `signAuthEntry(preimage_b64, {networkPassphrase, address})`); GRAM the
embedded TON Connect JS bridge (`window[<jsBridgeKey>].tonconnect`: `connect(2, {manifestUrl, items:[{name:'ton_addr'}]})`,
`send({method:'signData', …})`); Hedera ED25519 a page-provided raw signer `{accountId, publicKey, signBytes(Uint8Array)}`
seam plus the seed path; HashPack/WalletConnect are seams. A passkey is an option in every family whose account supports
passkeys. Connectors are tested against fake wallets per family; vendored libraries that need a real wallet are not run in
CI (stated).

Layout and interface:

```text
src/fam/<family>.js       encoders + checkTerms/packSignature      → entry fam-<family>.js
src/wallets/<family>.js   extension glue                            → entry wallets-<family>.js
src/wallets/evm.js        EIP-6963 discovery + walletKind           → entry wallets-evm.js
```

`package.json` `build` lists every entry explicitly (same `--splitting`, same out dir); shared code goes to
`chunk-[hash].js` and entry names stay stable; `bundle.test.js` keeps its byte-identical check.

```js
export function create(win = globalThis) {
  return { family, label, available(), wallets(),
           connect(name?) /* → { address, publicKey } */,
           sign(checked) /* → { signature, publicKey }; only a checkTerms result */ };
}
```

Portal payment flow:

```
options = payment_options(order)                                   // + family, network
signer  = family ∈ {evm, hedera ECDSA} ? the EVM chooser (wallets-evm.js)
        : choose among [wallets-<family>.js wallet(s), seed vault family path]
start   = payment_start(order, signer.from, wallet_id)              // owner key only
checked = (await import('…/fam-<family>.js')).checkTerms(start, shown)
{signature, publicKey} = await signer.sign(checked)
validUntil = start.typed_data ? start.typed_data.message.validUntil : start.valid_until
status  = payment_submit(start.reference, validUntil, signature, kind, publicKey)
```

`shown` is the amount, currency and payee text the portal displayed. Polling, terminal failures and the EIP-1193 chain
switch guard stay; the issuer adds `'family'` and `'network'` to the payment options and nothing else. In a portal without
chain reads, a non-EVM signer pays with the **owner key only**; added keys pay through the app. Tests: connector tests in
`clients/clientkeys/test/wallets/*.test.js` with an injected `win`; payment-script unit tests (dispatch, a `checkTerms` refusal
stops before `sign`, `validUntil` from `start.valid_until`); an issuer test that the options carry family and network;
tours (Sui and Solana with fake Wallet Standard wallets end to end to a queued `signed_op`; Aptos with one seed-vault tour).

## <a id="zether-keys"></a>11. Zether keys

<a id="zether-keys"></a>

<a id="CLI-SGN-0010"></a>**CLI-SGN-0010** — **Zether confidential keys come from the same seed on their own paths.** Owner
decision ("seed words generate a separate Zether key on another path"). `auth_custody` and `conf_custody` are separate: a
leaked signing key reveals no balances. `x` is not a viewing-only key: in Zether, transfer, unshield and burn authenticate by
the proof alone (knowledge of `x`), and `x` signs the account's UA-ledger writes (`uaSig` in `clients/zether-prover/src/api.rs`),
so a leaked `x` loses the funds and the privacy together (accepted, CTR-UA-0030; [ZTH "The key is the
authority"](../contracts/zether.md#registry)). `x` has its **own path** and never equals any signing scalar. BIP-32/SLIP-10 have no bn254 or BLS12-381, so derivation is **hardened-only EIP-2333-style** (HKDF-SHA256,
`r` = the group order, domain-separated):

- **BLS12-381:** exactly EIP-2333 (`derive_master_SK`, `derive_child_SK`, salt `"BLS-SIG-KEYGEN-SALT-"`), EIP-2334-style
  path `m/12381/<coin>/<account>/7` — `<use> = 7` reserved for Zether conf (EIP-2334 uses 0 = withdrawal, 0/0 = signing;
  7 is untouched); `<coin>` = the network's SLIP-44 (EVM 60).
- **bn254:** the same EIP-2333 structure with bn254's `r` and salt **`"SCAAS-ZETHER-BN254-v1"`**; HKDF-Expand to **48
  bytes** (L = ceil(3·ceil(log2 r)/16) = 48), then `mod r`, retried if 0 — as EIP-2333. Path `m/254/<coin>/<account>/7`
  (root 254 so it never touches the 12381 tree).
- The key depends on (seed, curve, network/coin, account), **not** on the token (one UA per (curve, network, account));
  changing the verifier's curve ⇒ another tree ⇒ no scalar reuse.
- The audit view/disclosure key (`ITransferDisclosure`): `<use> = 8`, on both trees.
- Short forms: `m/12381/<coin>/<acct>/7` and `m/254/<coin>/<acct>/7` (`m/254/…`).
- `y = g^x` (G1 of the curve); `UA = keccak256(TAG(kind) ‖ encodedY)` (`ZetherTypes.toUA`, tagged; `encodedY`: bn254 64 bytes
  `x‖y`, BLS12-381 128 bytes per EIP-2537); the proof of possession binds the UA and its attributes, no chain
  ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007); an earlier Schnorr PoP over `keccak256(registry ‖ encodedY ‖
  account)` bound to the caller account is replaced; the legacy registry's (`legacy/ua3/`) challenge had no chain id). Zether protocol: [contracts/zether](../contracts/zether.md).
- Stored like the seed: client only, encrypted at rest, never sent to a server or a relayer.
- Tests: the published EIP-2333 vectors (BLS12-381); self-generated pinned bn254 vectors; one seed on different paths ⇒
  independent keys; `x` ≠ every signing scalar of the same seed; `y`/UA round trip.

<a id="CLI-SGN-0003"></a>**CLI-SGN-0003** — **Zether keys are derived in clientkeys JavaScript.** `@noble/curves` (bn254 +
BLS12-381) and `@noble/hashes` HKDF — no prover wasm is needed only to register. Byte-exact with the Rust prover (`zether-prover`): vectors
`r33_keys.json` and `schnorr_*.json` copied verbatim into `clients/clientkeys/test/vectors/`, plus 4 published EIP-2333 vectors. The
Schnorr nonce is hedged `sha512(x ‖ msg ‖ CSPRNG) mod r` (different from the prover's, but only cross-verification is
needed; with a fixed `k` the bytes match). A separate lazy entry `zether-keys.js` keeps the seed bundle small; `x` is sealed
in the vault like the seed. BUILT.

Post-quantum Zether keys: the BIP-39 seed lives only in the key worker, so the PQ `seed32` is derived there and nowhere
else. `sealPqKey({account, index, version})` (key worker) derives `seed32` once and seals it as a 32-byte PQZ leaf in vault v2
under the label `pqz:registry:<account>:<index>:<version>` (AES-256-GCM with the device key and its own AAD label, the
`sealConfKey` pattern); `openPqKey({account, index, version})` (Zether worker) opens that leaf only, never the seed
([CLI-SGN-0055](#CLI-SGN-0055)); `pqz-cli` (and `pqz-cli serve`) reads
the 32-byte leaf from stdin, exported on the user's own machine, never the BIP-39 seed; organizations keep the leaf in the
key oracle and the ML-DSA key in an HSM with FIPS 204 firmware where available. `sealPqKey`/`openPqKey` join the vault v2 API
next to `sealConfKey`/`openConfKey`. clientkeys uses `deriveUAKey(seed, {kind: 'mldsa65', account, index})` /
`signUA('zether-auth', authDigest)` with a vetted JS/WASM ML-DSA package; **the register flow** builds the PQZ key from the
sealed leaf (`openPqKey`), computes `h = keccak256(GROUP(pqz-mlwe) ‖ pqzKey)`, hands the leaf to the native prover for `pqzPop` (the `R_REG` proof over
`pqzRegMessage({ua, kind, pqzKey, kemPk})` = `uaMessage(0x0142, PURPOSE_POP_V2, portableRecordDigest(ua, kind, h, kemRecordHash))`), then signs the signer's `pop`
over `holderPopMessage(kind, {ua, keyData, pqzKey, pqzPop, kemPk})` (`registrationDigest`, which covers the proof's hash; the KEM key is version 0) and submits
the call `registrationArgs` builds ([CLI-SGN-0041](#CLI-SGN-0041)), `register(kind, keyData, attrs, pop, pqzPop)` or the kind's typed entry; **the PoP carries no chain context, so the same `pop` and `pqzPop` register the UA on any chain** and
a copy elsewhere re-sends the fields unchanged (read from `registrationOf` or the logs; an `msig`: the `pop` from its `UAMemberSig` events, checked against `memberSigHashOf` / `popOf`, [CTR-UA-0033](../contracts/accounts.md#CTR-UA-0033) A). When `eth_estimateGas` of the full call exceeds the block gas
limit (through a relayer: min(block gas limit, the relayer's per-transaction cap), owner 2026-10-30 ruling R-node) the client registers
with an empty `pqzPop` and then calls `storePqzPop(ua, pqzPop)`. A PQ signer is registered together
with its PQZ key by default; a holder registered without one may add it later, once, with `pqzKeyRecordMessage` + `setPqzKey` (**one PQZ key per UA,
ever** on chains of one PQZ parameter set — a copied unproven key of another set's length may be replaced by `setPqzKey` where `0x0142`
has a verifier (it then emits `UAPqzKeyAdded`; the replaced `register` key stays in `registrationOf`, so read the current key with
`pqzKeyOf`), owner 2026-10-30 ruling R-cross-set; and one KEM key per KEM version, the initial record included; [accounts.md](../contracts/accounts.md#CTR-UA-0016)). An `msig` quorum's derived members sign `memberDigest(ua, message)`; a native (EOA) member — code-less, or EIP-7702-delegated, always with its own key (owner 2026-10-30 ruling D1: the registry never takes a designator's ERC-1271) — signs
the record's typed data through `eth_signTypedData_v4` for the portable purposes only (`pop` v2, `kem`, `pqz-key`, `membership`; `isPortablePurpose`), so the
wallet shows the record's fields. KEM versions ≥ 1 come by `kemRecordMessage` + `setKemKey` ([CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)); `kemPk` is `0x01 ‖ ML-KEM-1024 ek ‖ X25519 pk` (1,601 B: its first byte is the KEM scheme id, scheme 2 is reserved and refused with `UAKemScheme`; `KEM_SCHEME`, `KEM_PK_LENGTH`, `kemPkLength` in `ua.js`, the same constants in every client). An explicit export of the 32-byte leaf (never the
seed) feeds the native prover or the organization's key oracle — PQ Zether proving is **not** in JS; envelopes reuse the
existing `MetaTransaction` EIP-712 builder (address path, domain `("SCaaS PqzToken", "1", …)`) and the
`UAMetaTransaction` builder (UA path, `salt = chainUid`) with `signUA('metatx', digest)` by the dedicated `mldsa65` fee UA — no new signing code; the UA
vectors (`smartcontracts/vectors/ua/kinds.json`) carry the `pqz-mlwe` scheme row (seed → pk, keyHash, `pqz_reg_message`). Protocol detail:
[contracts/pq-zether](../contracts/pq-zero-knowledge.md). SPECIFIED.

<a id="CLI-SGN-0055"></a>**CLI-SGN-0055** — **The registry-class PQZ leaf is sealed alone and opened alone: `sealPqKey` in the key
worker, `openPqKey` beside the prover; every refusal of the opener is one class, `VaultOpen`.** Owner 2026-11-22 (P6h (3) in
the round before the pre-freeze tag). Status: **BUILT** in `clientkeys` (`src/pq.js` `sealPqKey`, `openPqKey`, `pqzLeafLabel`),
`ua-rs` (feature `pqz`: `Wallet::seal_pq_key`, `facade::pqz::PqzKey::open_leaf`, `pqz_leaf_label`), `ua-c`
(`scaas_ua_wallet_seal_pq_key`, `scaas_ua_pqz_open_leaf`) and the bindings over them; rows
`smartcontracts/vectors/ua/pqz_leaf.json` (`clients/clientkeys/scripts/pqz-leaf-vectors.mjs [--check]`). UNAUDITED.
- **What is sealed.** The `registry` key class only ([CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)): the leaf is
  `seed32` of [CLI-SGN-0049](#CLI-SGN-0049) at `(account, index, version)`, both indices below 2^31. The `offchain-shared` and
  `offchain-token` keys with the opening stay in their key handles ([CLI-SGN-0051](#CLI-SGN-0051)) and have no leaf here.
- **Bytes.** A vault v2 ([CLI-SGN-0002](#CLI-SGN-0002)) of the 32 bytes under the label `pqz:registry:<account>:<index>:<version>`
  (decimal, canonical; [CLI-SGN-0050](#CLI-SGN-0050)'s leaf key with the class named), stored under `vault:` + the label; its `id`
  is the seed vault's, so the AAD binds the leaf to its seed. New passphrase policy and PRF envelope as any vault.
- **Seal.** `sealPqKey({seed, account, index, version = 0, pin, prf, id})` / `Wallet::seal_pq_key(account, index, version,
  vault_passphrase, prf)` derive the leaf where the seed is (the arena in `ua-rs`) and return the vault; the seed never leaves.
- **Open.** `openPqKey(vault, {account, index, version, pin | prfOutput})` returns the 32 bytes; `PqzKey::open_leaf(vault_json,
  unlock, account, index, version)` puts them in a store of their own (mlock, zeroized on drop) and returns the key handle,
  with no wallet and no seed. The vault must carry exactly the label of the asked `(account, index, version)` and a 32-byte
  payload. A wrong passphrase or PRF output, another leaf's label (account, index or key version), an altered or truncated box
  or JSON, another payload length, another vault version or the tombstone, envelope parameters outside CLI-SGN-0021 (still
  refused before scrypt runs), an id not a UUID v4: all `VaultOpen`, nothing else ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).
- `pqz-cli` reads the leaf from stdin as before ([CTR-PQZ-0013](../contracts/pq-zero-knowledge.md#CTR-PQZ-0013)); it is the
  32 bytes `openPqKey` returns.

<a id="CLI-SGN-0049"></a>**CLI-SGN-0049** — **A PQZ key has versions: the seed of version v ≥ 1 appends `be64(v)`, an `msig` draws
each version fresh, vault and backup keys name `(ua, version, pqzKeyHash)`, and the builders refuse a broken sequence.** Status:
**BUILT** in `clientkeys` (group 3g T54; `src/pq.js` `pqzKeySeed(seed, account, index, version)`, `src/ua.js`
`pqzKeyVersionRecordMessage`, `pqzKeyVersionRecordOf`, `pqzDecoyCandidates`, `pqzVaultKey`, `src/evm.js` `checkPqzDebit`,
`src/ua-verify.js` `verifyPqzKeyVersionRecord`; `test/pqz-versions.test.js`, `pq_kat.json` `pqzSeeds`); **SPECIFIED** for
`ua-rs` (branch `ua-rs-sign`) and the other `ua-*`. Registry rule [CTR-UA-0042](../contracts/accounts.md#CTR-UA-0042).
- `seed32_v = HKDF-SHA256(BIP-39 seed, "scaas.ua.pq.v1", "scaas.ua.pqz-mlwe.v1" ‖ u32 account ‖ u32 index [‖ be64 v])`:
  version 0 keeps the info without the suffix (today's keys stay), every v ≥ 1 appends `be64(v)`. An `msig` operator draws
  each version's `seed32` fresh, never from this.
- A vault or backup entry is keyed by `(ua, version, pqzKeyHash)`, so two keys at one number stay apart.
- Decoys: never a UA whose latest version is pending (stored, its proof not yet stored), `pqzDecoyCandidates`.
- `checkPqzDebit(td, {current})`: at the current version every debit; a stale version only migrates (op 1 to the UA itself)
  or refreshes (a burn of 0); above current none. The pool's hidden deposit (`UAPqzPoolDepositHidden`, PQP-0020) is its own
  kind `poolDeposit`: to `POOL_SINK` only (`PoolSinkRequired`), at the current version only, never a migration.
- The version builders refuse a replacement of version 0, a gap (`v ≠ latest + 1`), a version without version 0, and a key
  the UA already holds at another version. This replaces "one PQZ key per UA, ever" above for versions ≥ 1; version 0 stays
  write-once.
- **Change (owner 2026-11-13, three-key model; SPECIFIED):** this rule is the `registry` key class; the `offchain-shared` and
  `offchain-token` seeds, the opening KEM key and their vault leaves are [CLI-SGN-0050](#CLI-SGN-0050).

<a id="CLI-SGN-0050"></a>**CLI-SGN-0050** — **One PQZ seed per key class, version and (for `offchain-token`) token, and one opening KEM
key per scoped record, each domain-separated and derived from the wallet seed** (owner 2026-11-13; spec
[`2026-11-13-pqz-three-keys.md`](../superpowers/specs/2026-11-13-pqz-three-keys.md) K3-0002, K3-0006b; key classes
[CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037), records [CTR-UA-0043](../contracts/accounts.md#CTR-UA-0043)). Status:
**SPECIFIED** for `clientkeys`, `ua-rs` and every `ua-*`; the debits under an `offchain-token` key without the opening **BUILT** in
`ua-rs` (`Wallet::pqz_token_key_without_opening`, UNAUDITED: every call that decrypts under
the key takes the holder's explicit acceptance of CTR-PQZ-0037's exposure for that chain and token
([PQP-0142](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0142)), and runs only when the token's raw words say `OFFCHAIN`,
own key and no opening). Extends [CLI-SGN-0049](#CLI-SGN-0049); the `registry` key is byte for byte
its rule.
- `seed32 = HKDF-SHA256(ikm = BIP-39 seed, salt = "scaas.ua.pq.v1", info)`, `pk = KeyGen(seed32)` at the scope's set:
  `registry` `"scaas.ua.pqz-mlwe.v1" ‖ u32(account) ‖ u32(index) [‖ be64(v) for v ≥ 1]` (unchanged); `offchain-shared`
  `"scaas.ua.pqz-mlwe.offchain-shared.v1" ‖ u32(account) ‖ u32(index) ‖ chainUid(32) ‖ be64(v)` (the version always, `v = 0`
  too); `offchain-token` `"scaas.ua.pqz-mlwe.offchain-token.v1" ‖ u32(account) ‖ u32(index) ‖ chainUid(32) ‖ token(20) ‖ be64(v)`.
  Only the `registry` key stays chain-independent. An `msig` operator draws each class and version fresh.
- **Opening KEM key** of a scoped record of an opening scope: `openKemSeed = HKDF-SHA256(ikm = BIP-39 seed, salt =
  "scaas.ua.kem.v1", info, L = 96)` with `info = "scaas.kem.pqz-opening.1" ‖ ua ‖ chainUid(32) ‖ be64(v)` (`offchain-shared`) or
  `"scaas.kem.pqz-opening-token.1" ‖ ua ‖ chainUid(32) ‖ token(20) ‖ be64(v)` (`offchain-token` with the opening), `v` the
  record's version; `(ek, dk) = ML-KEM-1024.KeyGen_internal(d = openKemSeed[0:32], z = openKemSeed[32:64])`,
  `sk_X = openKemSeed[64:96]`, `kemPk = 0x01 ‖ ek ‖ X25519(sk_X, 9)`. It is never given to chat code; the chat KEM key is a
  different key.
- Derived only in the key worker; vault leaves `vault:pqz:<class>:<account>:<index>[:<chainUid>[:<token>]]:<v>`, one per version
  for the opening KEM key beside it. `seed_enc`, the memo key and `ownTag`'s key keep their formulas with `pqzKeySeed` = the seed
  of the token's class and version.
- **`ownTag` on an opening token's op 1 covers `u_f`** ([CTR-PQZ-0034](../contracts/pq-zero-knowledge.md#CTR-PQZ-0034)'s Change).
- **Key handles carry their class**: a wallet never loads a `registry` or `offchain-shared` secret into a code path that handles
  an `offchain-token`'s ciphertexts, or the reverse; a mismatch is refused before any arithmetic.
- KAT rows in `pq_kat.json`: the three classes, two tokens, two chains, versions 0 and 1 give pairwise distinct seeds (`registry`
  rows unchanged); `openKemSeed` for both classes. Restore test: mnemonic only → the opening KEM keys of versions 0 and 1 equal the
  stored records and every opening opens.

<a id="CLI-SGN-0051"></a>**CLI-SGN-0051** — **On an opening token a wallet never applies its PQZ secret to a credit: it re-encrypts
from the sealed opening and compares bytes; every failure is one outcome, "skip"** (owner 2026-11-13; spec K3-0007; opening
[CTR-PQZ-0040](../contracts/pq-zero-knowledge.md#CTR-PQZ-0040)). Status: the check **BUILT** in `clientkeys` and `ua-rs`; the debits
and the signed rollover **BUILT** in `ua-rs`, for a single key and for an `msig` ([below](#pqz-opening-debits)); the SDK's part and
the bindings not built; UNAUDITED. Mandatory in `clientkeys`, `ua-rs` (the only signer) and every binding through it; no opening-token "decrypt credit" entry exists in release builds. For a pending entry of
`(ua, version)` read from state:
1. TRIVIAL entry: accept (the amount is public).
2. Read the slot, the blob, the entry's `u`, `v_t`, `[v_a]`, `O_t`, `[O_a]`.
3. Derive the opening KEM secret of this account's key version ([CLI-SGN-0050](#CLI-SGN-0050)).
4. `ss = Decaps(O_t)` (ML-KEM with implicit rejection; an X25519 low-order point is the same outcome, skip, on no separate path);
   `kek`; open `sealedSeed` with the `aad` of CTR-PQZ-0040. Tag fails: skip.
5. `(r, e1, e2_t, e2_a) = Enc-expand(seed_leg)` with the pinned sampler; the relation's norm bounds must hold, else skip.
6. `P(Aᵀr + e1)` byte-equal to the stored `u`, else skip.
7. `w = v_t − pkᵀr − e2_t (mod q)` on the 16 plaintext coefficients with the holder's own `pk` (the token's scope) of that
   version, derived from the handle's seed; in `clientkeys` through the wallet module's key export, never a caller input;
   every `w_i = Δ·d_i` exactly with `d_i ∈ [0, 16)`, else skip. The amount is `Σ d_i·16^i`.
8. Recompute `O_t` from `seed_leg` and compare with the stored bytes, else skip.
9. With the auditor on: `v_a = pk_aᵀr + e2_a + Δ·d` byte-equal with the auditor's key from the registry, and `O_a` recomputed from
   `seed_leg` and the auditor's opening KEM key of its key version (the blob's `kv` tail) byte-equal to the stored bytes, else
   skip. So no credit is spendable by an honest wallet while the auditor is blinded.
10. Accept.

- **Key handle** (owner 2026-11-14, the Change of this rule in `decisions.md`; Fable review of the round P1-1; in the wallet's
  store owner 2026-11-16, T21 O5 (b) as proposed; design [2026-11-16-pqz3k-handle-store.md](../superpowers/specs/2026-11-16-pqz3k-handle-store.md)).
  Status: **BUILT**, **UNAUDITED**; no binding in this repository proves through it yet (the matrix's wallet simulator
  `smartcontracts/evm/script/pqz/wallet` decrypts its `T` through it). "No bare class-2 decrypt" is enforced here, in the
  clients, not in pqz-ffi. `clientkeys` `pqzKeyHandle` and `ua-rs` `pqz3k::PqzKeyHandle` (feature `pqz`), one per key with the
  opening (`offchain-shared`, or `offchain-token` of a token with the opening) and key version:
  - It derives and holds that key's PQZ seed and its opening KEM secret; no member returns either. In `ua-rs` only
    `Wallet::pqz_scoped_key(&Scope { account, index, ua, kind, chain_uid, token, version })` makes one (an `msig`'s `kind` is refused:
    its key is held, [MOK-0014](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0014)): both seeds are derived from the
    wallet's seed into its `SecretStore` arena (one slot, `KeyId::PqzScoped`), the handle holds a store handle and public data
    (`pk`, the opening KEM key), and `lock()` revokes it for good (`Refused::KeyRevoked`; spec §8.2). Every entry that uses a
    secret holds a read lease of the store for its copy's whole use, so `lock()` waits for it
    ([CLI-UAL-0009](ua-libraries.md#CLI-UAL-0009)'s read lease, T21 L82). The raw-seed derivations `open_kem_seed` and
    `pqz_token_key_seed_without_opening` and the test constructors `PqzKeyHandle::vectors_from_seed` / `vectors_from_secrets`
    are `pub` under the test feature `vectors` only (a release build cannot name them; `compile_fail` checks). `clientkeys`
    keeps its constructor from the BIP-39 seed (its custody is [CLI-SGN-0002](#CLI-SGN-0002)'s). The scoped seed of a key with the
    opening is no public export (`pqzScopedKeySeed` / `pqz_scoped_key_seed` removed); only an `offchain-token` key of a token
    **without** the opening keeps one, `pqzTokenKeySeedWithoutOpening` / `pqz_token_key_seed_without_opening` (the accepted
    exposure of [CTR-PQZ-0037](../contracts/pq-zero-knowledge.md#CTR-PQZ-0037)). The KAT reads the handle's
    `seedCommitment = keccak256(seed32)`.
  - `check(credit)` reads the blob itself (`pqzOpeningBlobOf` / `pqz3k::opening_blob`), refuses a slot whose offsets are not an op
    1 credit's (`uOff = 16`, `vOff = 16 + P(u)`, as the contract writes them), a blob that does not end with the origin of a payment
    from a balance ([PFS-0003](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0003); one written before the origin included), a credit of another token (class 3), recipient or
    key version, and builds both `aad`s from the blob's own bytes; `clientkeys` runs steps 2–4, 8 and the
    auditor's opening of step 9 itself, the binding's check (pqz-ffi `opening::check_recipient`) the PQZ arithmetic of steps
    5–7 and `v_a`; `ua-rs` runs pqz-ffi `opening::check_recipient` itself on the blob's bytes, its own `pk` and opening KEM key
    and the auditor's keys as given (no caller code sees the opening KEM seed). The result is an **acceptance** bound to the
    handle, the token, the index and `h(i)` (slot and blob bytes), or a skip.
  - **The debit** (the review of the handle, owner 2026-11-16, decision (a): in `ua-rs` no caller code sees the PQZ seed in a
    release build). One entry per debit, the own part and the window together (`T = own (u_f, v_f) + Σ pending[p_last, p) +
    Trivial(shieldIn)`, [CTR-PQZ-0033](../contracts/pq-zero-knowledge.md#CTR-PQZ-0033)): `{ token, lastDebit, own: { pu, pvf, ownTag }
    | none, window: [{ token, index, slot, code, accepted }], shieldIn }`, refused in this order: revoked (`KeyRevoked`, first
    for every entry); another token than the handle's (`NotThisHandle`); `lastDebit > 0` without the own part (`OwnRequired`: a
    window of zero entries never skips it); an own part at `lastDebit = 0` (`Input`); no own part, no window entry and `shieldIn =
    0` (`EmptyDebit`; a first debit of `Trivial(shieldIn)` alone passes); the own part's parts not of the set's lengths (`Input`;
    the counter `lastDebit − 1` has no bound: it enters `ownTag` as the 32-byte word, owner 2026-12-02); more than `K_MAX − 2` window entries, an entry of another token, indexes not
    strictly ascending, or an entry neither skip-marked, TRIVIAL nor accepted by this handle for that token, index and bytes
    (`Window`); the own part's `ownTag` at counter `lastDebit − 1` not verifying under the handle's key, compared in constant time
    (`OwnTag`). `ua-rs` `open_debit` then builds `T` from exactly those parts and decrypts it inside the handle (`{ t, balance }`),
    and `prove_reg(id)` proves the record's own `R_REG` message inside; the seed-taking closures (`with_secret_debit(d, f(seed,
    T))`, `with_secret_keygen`) are test-only (`vectors`). `clientkeys` `withSecretDebit(debit, f)` and `withSecretKeygen(f)` keep
    the closure (clientkeys has no PQZ arithmetic; its custody is CLI-SGN-0002's). The handle's id binds its class, derivation
    account and index and its keys (`keccak256(pk)` in `ua-rs`, the seed commitment in `clientkeys`, `keccak256(kemPk)`), so an
    acceptance of one key never opens another's debit. Nothing inside an entry may lock (or wipe) the same wallet.
- <a id="pqz-opening-debits"></a>**The debits and the rollover in `ua-rs`.** Status: **BUILT**, **UNAUDITED**, for a holder with a
  single key (`src/pqz3k/handle/{debit,sign,roll}.rs`, `src/facade/pqz/opening.rs`; tests `tests/pqz3k.rs`; run on a local chain
  copy, a single key only: `smartcontracts/evm/runs/2026-12-24-pqz-opening-debits-copy.txt`) and for an `msig` (`src/pqz3k/handle/propose*.rs`, `shield.rs`,
  `kept.rs`; tests `tests/handle/`). The SDK's reads, `prepare` and `submit` on these tokens
  are BUILT for a holder with a single key ([scaas-sdk.md](scaas-sdk.md), P-T16-7) and PLANNED for an `msig`.
  - **Send, migrate, burn, unwrap, refresh** (`prove_transfer`, `prove_burn`, `prove_refresh`): one call takes the debit `open_debit`
    takes, the public terms by name and, for a send, each reader's keys (`ReaderKeys`): from a scoped key record verified for that
    UA, or, on the JSON call's path, as the caller read them, which rests on the caller's reads alone
    ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)). The gates, `T`, the balance, the encryption, the openings and the proof run in one lease of the store. The
    window has no gap and starts at the last debit's cut; a balance below the amount and its fee is refused before a salt is
    drawn. A send to the holder's own UA goes to a newer key version only: the migration.
  - **The signature** (`sign_debit`) takes what those calls built and the terms the wallet showed, compares them and signs
    `PqzAuth`; a debit that names the PQZ pool's sink is refused (PQP-0005).
  - **The rollover** (`sign_roll_over`) takes, for each index it rolls or marks, the outcome this handle's `check` gave: an
    accepted, TRIVIAL or already marked entry is rolled, a mark needs this handle's own skip. Marks are signed only from reads
    of a finalized block under the strict-majority option. The caller names `n` and the marks; nothing here estimates gas.
  - **An `msig` holder** ([MOK-0009, MOK-0010](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0009)): the operator's
    handle proves; `propose_debit` puts what goes on chain in a container signed by its own UA key, with the leg seed of a hidden
    leg, one to each cosigner in force. A cosigner's `DebitProposal` uses no secret of the group: it rebuilds the statement from its
    own agreed reads, verifies the proof, checks the amount and the openings from the leg seed, shows every term, then signs its
    slot; any difference is one refusal. That the credits folded in are good is the proposer's word, and it is shown so. A
    migration (`prove_migration`) goes only to a current version whose key the operator holds; a shield to the group's own UA is
    signed by a cosigner only over its own read (`GroupShield`). `sign_debit` refuses an `msig`'s key (`MsigSigner`). An `msig` is
    sealed to as a recipient and as an auditor; a taxed payment still refuses it as a credited party (`MsigRecipient`).
  - **A group's own part and its key record** ([MOK-0012, MOK-0013, MOK-0017](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0012)):
    a cosigner's wallet hands each container it signs to the application to store (`KeptProposal`), in no backup of the wallet. A group's own
    part whose tag fails is refused (`OwnPartUnproven`) until `own_by_proof` verified the proof of the very debit that wrote it.
    `propose_record` proposes the key the operator holds with its registration proof; a cosigner's `RecordProposal` verifies that proof
    and shows that the keys are the proposer's word. A later version is neither proposed nor signed without the person's word while
    the old one's value could not move (`RotationRisk`). `pqz_backup_warnings` tells the operator what the key's backups lack, and refuses
    nothing.
- <a id="pqz-wallet-wasm"></a>**The browser wallet's check** (TODO 3zf, owner 2026-11-15). Status: **BUILT**, **UNAUDITED**. A
  browser wallet holds an opening token through the wallet module: `pqz-core/ffi/wallet-wasm` (pqz-ffi
  `opening::check_recipient` / `check_auditor` in wasm32, one module per parameter set, built by its `build.sh`; no built `.wasm`
  is committed) and its loader `clientkeys` `src/pqzopenWasm.js`. It is not the test harness `pqz-core/ffi/wasm` (review P-E).
  - **Exports**: only `memory`, `input_ptr`, `input_cap`, `out_ptr`, `pk_bytes`, `check_recipient(n)`, `check_auditor(n)`,
    `public_key(n)` (the key handle's own PQZ key, core-l0 F-CPZ-1) (`strip-exports.mjs` drops pqz-ffi's C ABI from the
    module). The build line of each set's module names its size and `sha256` (cx A-10): the digest an application pins. The module owns its buffers: the caller writes a frame of `n`
    bytes into the module's input; no export takes a caller's pointer; the crate has no `unsafe` code. The frame (named
    fields, each with its length; `lib.rs` states it) is checked field by field (every fixed field its exact length, the
    frame's end, the cap, depth 1), and a malformed one is the outcome of a failed check. Every call zeroes the output first
    and the input (the opening KEM seed) after.
  - **One outcome per failure, as the Rust API**: the recipient's `null` (skip) or `{ digits, amount }`; the auditor's `read`,
    `recipient-unreadable`, `unreadable`. A malformed input to the loader (a wrong length, type or key version) is that
    outcome, never a throw with detail. A check that did not run (the module's code 3, the Rust API's `Err(NodeFault)`, or a
    trap: a fault of the wallet, never of the credit) is no outcome: the loader re-instantiates the module and throws, never a
    skip; `ua-rs` `PqzKeyHandle::check` refuses it (`Input`) (early audit 2026-12-02, PQH-1). The loader tests the cap on the
    fields' lengths before it decodes or copies one (PQH-6). No error detail or step number leaves
    ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)).
  - **Loader**: `loadPqzWallet(bytes | WebAssembly.Module)` takes what the caller gives and fetches nothing; it refuses a module
    whose exports or imports are not the wallet's. `pqzUnpack(P, packBits)` gives the lanes of a stored form. The module is
    caller-custody code: an application pins the bytes it loads ([CLI-SGN-0051](#CLI-SGN-0051), Change of 2026-12-03).
  - **Handle**: `pqzKeyHandle(...).check(credit, wallet)` with a wallet of `loadPqzWallet` runs steps 2–4, 8 and the auditor's
    opening of step 9 as before (the auditor's keys with their version,
    [the rule of every reader](../superpowers/specs/2026-11-16-pqz3k-handle-store.md#versioned-keys)), then hands its opening KEM seed and the credit read from the blob (`u`, `v` unpacked,
    the auditor's `pk`) to the module, which runs steps 3–9; the seed goes
    to no other `verify`. A module of another set than the handle's layout is an error before the check.
  - **Tests** (`pqz-core/ffi/wallet-wasm/run.sh`, `mutants.py`; summary `pqz-core/ffi/runs/2026-11-15-wallet-wasm.txt`): at the
    four sets, `opening.json`'s rows rebuilt natively and checked field by field, every case (the rows and their one-change
    variants) wasm = native, the raw ABI's and the loader's malformed inputs, a trapped instance replaced, code 3 and a trap
    thrown, the cap before the decoding, the handle with a planted `u*`; 17 mutants of the wrapper, loader and handle, each red. `pqz-core/ffi/run.sh` runs it as its part
    `ffi/wallet` at the run's set, so every gate covers it; the set lines of its `Cargo.toml` are `gen_set.py`'s. `clientkeys` `test/pqz-wallet-wasm.test.js` is skipped without the built modules
    (`PQZ_WALLET_DIR`).
- **A skip is no reason to mark on one read** (Fable P2-1): a mark is irreversible, and the auditor's key and opening KEM key that
  decide step 9 are bound by nothing the holder signs. A wallet signs a skip mark only for a skip reproduced with the registry
  reads taken at a finalized block from the node list in strict-majority mode
  ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)) (`pqzMarks` / `PqzKeyHandle::marks` refuse every other skip). Inputs missing or
  malformed locally (no auditor keys for an audited leg, a blob of another length) are an error before the check, never a
  skip. An auditor `kemPk` of an audited leg, and the recipient's own `kemPk`, that are absent or not of the registered
  shape (1,601 bytes with scheme byte 1), and a recipient `pk` that is not the set's `PK` bytes where a client still
  takes it as an input, are such an error (`Input`), in every client and every binding that forwards the handle; a key
  of the right shape that fails later in the check stays a skip. **The auditor's `pk` and `kemPk` of an audited leg are
  read as a mark's reads are: at a finalized block, from the node list in strict-majority mode
  ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)).** `check` does not confirm that today: it accepts an audited leg on the
  auditor keys it is given, so a caller that passes keys from one unconfirmed read can accept a credit the real auditor
  cannot read (no holder secret is applied to those keys; core-l0 audit XPQZ2-1). Whether `check` refuses an audited
  leg without such reads, as `marks` does, is the owner's decision for the next round. `h(i)` is hashed by the wallet from the bytes it checked (`pqzEntryHash` / `pqz3k::entry_hash`), never taken from a
  node's code-hash answer.
- **Shared rows** (Fable P2-2): `smartcontracts/vectors/ua/pqz3k_kat.json` (`clientkeys/scripts/pqz3k-vectors.mjs`): the handle's
  seed commitments, `ownTag` over `u_f`, `h(i)` and `entriesHash`, the `UAPqzScopedKey` / `UAPqzScopedKeyRecord` digests and
  both messages, and an opening blob with its offsets; read by `clientkeys` and `ua-rs` and checked against the contracts by
  `test/pqz/PqzClientRows.t.sol`. The K3-0007 differential of spec §14.19 between `clientkeys` and `ua-rs` waits for a client that
  carries steps 5–7; today both hand them to pqz-ffi. Every row of `pqz/opening.json` `rejects` is read by `clientkeys` (JS and
  the wasm module) and by `ua-rs` (T21 O5 (b), `tests/pqz3k.rs`: pqz-ffi `check_recipient` / `check_auditor` on the row's credit
  rebuilt from its seeds, both outcomes the row's; the rows whose field the handle takes from the credit also through
  `PqzKeyHandle::check`, a skip on each, the unchanged credit accepted). The rows hold
  §14.19's named cases (T21 L66b: a low-order X25519 point, an `mlkemCt` of another UA's key, the auditor's sealed seed given to
  the recipient), a flipped `mlkemCt` bit, an `aad` of another chain and of another key version, and a malformed auditor
  `kemPk`, beside the wrong lengths, the flipped tag, `O_a` under role 0's coins and the malformed recipient `kemPk`.
- Inputs are public bytes and the opening KEM secret; `s` is not an input. No error detail, step number or timing class leaves
  the wallet. The PQZ secret is applied only to the holder's own `(u_f, v_f)` after its `ownTag` verifies, and to a `T` whose
  every part is that, an accepted credit, a TRIVIAL entry or a marked slot (zero); the prover refuses a window with an
  unaccepted, unmarked credit **before** the secret is loaded.
- **Debit**: the wallet picks `p` so that every entry of the window is accepted, TRIVIAL or skip-marked; a failing entry below
  the wanted `p` is skip-marked first by the signed rollover ([CTR-PQZ-0041](../contracts/pq-zero-knowledge.md#CTR-PQZ-0041)). A bad
  unmarked entry inside a materialised `acc` (a wallet fault only): at an index `≥ floor` the wallet debits (a refresh) at
  `p ≤ index`, which un-rolls `[p, rolled)`, then marks it; below `floor` the wallet stops using that account version, says so
  locally and does not decrypt.
- **Restore** from state alone: last debit record → blob → `ownTag` → own balance; then every later entry by the check above.
- **The auditor tool** runs the same steps with its roles swapped (opens `O_a`, checks `v_a` with its `pk_a`, recomputes `O_t`
  and `v_t` with the recipient's public key) and never applies `s`. Its outcomes per credit are public and named: `read` (both
  openings good); `recipient-unreadable` (`O_a` good, `O_t` or `v_t` bad; an honest recipient skips it); `unreadable` (`O_a`
  fails; an honest recipient skips it too, and the outcome alone says nothing about the recipient); `unreadable, taken` (an
  `unreadable` or `recipient-unreadable` entry, unmarked, that a recipient-signed rollover or debit has taken: its index is below
  the account's `rolled` or `floor`). Only `unreadable, taken` shows that the recipient's wallet bypassed the check, and it names
  both UAs; it is a compliance event for the issuer, with no contract action (owner 2026-11-13).
- An accepted credit is an honest encryption with the sampler's noise, so `K_MAX·B ≤ E` holds as on `PRECOMPILE`; whether its
  amount is backed is the verifier's soundness (T27), unchanged.

<a id="CLI-SGN-0089"></a>**CLI-SGN-0089** — **What a group's cosigner is shown of a hidden PQZ amount: the amount it checked
from the sender's seed when its handle holds the group's PQZ key, else the building member's word, flagged**
(controller 2026-12-23; the owner may override). Status: **BUILT** in `ua-rs`, UNAUDITED: op 1 and op 7 by `CosignTerms`
(`src/facade/pqz/cosign.rs`; `checked` with the group's key, `stated` flagged without it), the hidden deposit's step 1 by the PQZ
pool's cosigning call (`src/facade/pqz_pool/deposit.rs`), both over one check of a leg (`src/facade/pqz/leg.rs`); the SDK, the
bindings and `clientkeys`: not built. `CosignTerms` refuses a token with the sealed opening and a debit to the pool's sink. It covers every write of an `msig` on a PQZ token whose signed words hold ciphertexts and no amount: a
single transfer (op 1), a multi-recipient transfer (op 7), and step 1 of a hidden deposit into the pool (op 1 to
the sink, [PQP-0112](../superpowers/specs/2026-11-30-pqz-anonymity-ua-rs.md#PQP-0112)). `PqzAuth` binds the
ciphertexts; a pool deposit's custody attestation binds the deposit's digest and the payee's terms, with no
separate amount. So the amount a proposal states is not
covered by anything a cosigner signs.
1. **A cosigner whose handle holds the group's PQZ key** recovers each amount and checks it before it signs, and
   what it is shown is the checked amount. From the sender's encryption seed
   ([CTR-PQZ-0019](../contracts/pq-zero-knowledge.md#CTR-PQZ-0019)'s `seed_enc`: the group's PQZ key seed with the
   statement's `sendCounter` and salt) it derives each leg's randomness again (for a hidden deposit the sink leg),
   recovers the leg's digits, re-encrypts and compares the leg's `u` and `v` with the transaction it is asked to
   approve, byte for byte. A leg that does not compare is refused with nothing signed.
2. **A cosigner without that key** cannot check. Its terms carry a flag that the amount is the building member's
   word, and the amount is never shown to it as checked. On a token with the sealed opening points 1 and 2 are
   replaced (owner 2026-12-23, [CTR-PQZ-0037](../decisions/CTR-PQZ-0037.md)'s Change): every cosigner checks the amount
   from the leg seed, with no use of the group's key, and refuses when it cannot
   ([MOK-0010](../superpowers/specs/2026-12-23-pqz-msig-opening-keys.md#MOK-0010)).
3. **No oracle** ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)): the check applies the PQZ secret key to no
   ciphertext; off a token with the sealed opening, a leg the group's own seed did not make fails the comparison
   whatever its bytes, by the one refusal, and the result goes to this cosigner's review alone.

<a id="pqz-verdict-clients"></a>**PQZ verifier mode in the clients** (group 3f). `clientkeys` builds the `PqzVerdict` digest,
the empty and the signed `PqzSignedVerdict` and the proof-carrying entries with the verdict last (**BUILT**, T46: `test/pqz-verdict.test.js`, reading
`smartcontracts/vectors/pqz/n2304-kmax4096/verdict.json`); `ua-rs` and its wrappers sign `PqzVerdict` under the `pqz-verdict` purpose like any
other UA message (**SPECIFIED**, branch `ua-rs-sign`). Contract rule:
[pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md#pqz-verifier-mode). **The verifier fee** (group 3t,
[CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); **BUILT**): `clientkeys` has the router type `UASetVerifierFee`
(`typed_ops.json`), `pqzFeeWord({confidentialFee, beneficiaryUA, verifierFee, legs, decoyFee})` for display and the node /
verifier parity (a witness takes word 256 of the token's statement view, never this sum) and `decodePqzVerifyConfig` with the
four fee fields (`test/pqz-verifier-fee.test.js` reads `smartcontracts/vectors/pqz/n2304-kmax4096/verifier_fee.json` (the set's own directory, T-05)); `ua-rs` `src/pqzfee.rs`
the `UASetVerifierFee` struct hash and digest and `pqz_fee_word` (`tests/pqzfee.rs`). Neither has a `TokenConfig` encoder: the
creation fields `pqzVerifyMode`, `pqzVerifierUA`, `pqzVerifierFixed`, `verifierFee`, `verifierFeeMax` are the wizard's when it is
built.

<a id="pqchat-signing"></a>**What a wallet shows before signing a PqChat record** (SPECIFIED; contract records
[CTR-CHAT-0003](../contracts/pqchat.md#CTR-CHAT-0003)). A session or an epoch: the instance (chain name, address, listed by the
factory as class 3), the member UAs with their KEM fingerprints (`kemPkHash`), the admins, and "plain rekey" or "membership
change: adds X, removes Y"; a warning when two UAs list the same KEM key. A message posted on chain: "public forever and costs
gas", and the device id's kind (a v7 id shows the device's creation time, [CTR-CHAT-0012](../contracts/pqchat.md#CTR-CHAT-0012)).
A topic write: "public forever, nothing can be removed".

An `msig` member accepts its place with `membershipMessage({ ua, member })` (`digest` for a native member, `memberDigest` under `member` for a derived one), sent as `acceptMembership` by anyone ([CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037)). Listing in `msigOf` is no consent: a client adds the weights of the slots where `memberAccepted` is true, shows the `msig` as not active below the threshold, and does not name it as a signer, party, role holder or payer until then (**SPECIFIED**: no client reads `memberAccepted` yet; `membershipMessage` is built in clientkeys and every library has the digest). Below the threshold it can authorize nothing on a registry with this rule, for any purpose on any contract.

## 12. Zether balance reading

<a id="zether-balance"></a>

The wallet reads a classical Zether balance by decrypting `(C, D) = ([b]G + [r]Y, [r]G)`: the owner computes `[b]G = C −
[x]D` and finds `b` (a discrete logarithm) with baby-step giant-step (BSGS). The limits on chain are in
[contracts/zether](../contracts/zether.md#decryption-bound); the client side:

| Limit | Default |
|---|---|
| Balance a wallet reads by itself **without** a cache | mobile 2^44; desktop up to 2^54 |
| Balance read and spendable **with** a cache | up to 2^54 |
| Incoming funds between two `mtxRollOver`s that a mobile wallet decrypts by itself (`pending`) | 2^44 |

For a 2-decimal USD token: 2^40 base units ≈ $11 billion, 2^44 ≈ $176 billion, 2^54 ≈ $180 trillion. Beyond the mobile
`pending` limit nothing is lost: roll over more often, or read with a desktop/CLI.

- **The baby-step table is public data** (multiples `[j]G`, no secret, identical for every account): generated on the
  client or downloaded precomputed and checked; stored and regenerated at will.
- The client picks `table_bits` by RAM; the number of search steps = 2^(bound_bits − table_bits); entries are 16 bytes.
  Desktop ≈ 0.35 µs per step, Android ≈ 4× slower — **estimates** (no benchmark in `zether-prover` yet), and every time below
  derives from them:

  | `table_bits` | Memory | Table build (once) | Worst-case search to 2^54 (desktop) |
  |---|---|---|---|
  | 22 | ~64 MiB | ~1.5 s | ~25 min |
  | 24 | ~256 MiB | ~6 s | ~6 min |
  | 25 | ~512 MiB | ~12 s | ~3 min |
  | 26 | ~1 GiB | ~24 s | ~1.5 min |
  | 27 | ~2 GiB | ~47 s | ~47 s |

- Defaults: mobile/wasm `table_bits 22, bound_bits 44`; desktop 24–26 by RAM with `bound_bits 54`; wasm refuses a 2^27
  table (exactly 2 GiB — a 32-bit `Vec` cannot hold it) and stops at 2^24 (256 MiB) unless called with `allowLargeTable`;
  the native API refuses a table larger than the available RAM; the native CLI `zether-read-balance` allows up to 27.
- **Device balance cache:** `{ua, token, accSeq, balance}` is stored in the wallet's encrypted vault (the same protection
  as the seed) — never on chain, never sent to a server. Check: `[b]G == C − [x]D` on the current `acc` — one point
  multiplication, a few ms; a wrong or stale cache is detected at once and can never lead to a wrong spend (the prover and
  the contract both refuse a proof built on a wrong balance). Update: `mtxRollOver` ⇒ `b += pending` (BSGS only on `pending`);
  own spend ⇒ `b −= v + fee`. When `acc` changed without the wallet knowing (anyone may call `mtxRollOver`/`mtxRollOverBatch`
  — `mtxShield(victim, 1)` + `mtxRollOver` is a nearly free grief; late credits are merged by `mtxRollOverSigned`; an own spend
  not yet recorded), the last verified value stays the anchor and the wallet solves BSGS on the **difference**
  `(C − [x]D) − [b_cache]G` (trying increase, then decrease) within the device bound, re-checks and updates — no CLI needed
  even when the balance exceeds 2^44. Cache lost: a balance within the device's BSGS bound is re-read; above it, use a
  desktop/CLI.
- Post-quantum Zether never uses BSGS or `zether-read-balance`.
