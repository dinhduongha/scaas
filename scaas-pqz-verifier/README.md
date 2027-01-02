# scaas-pqz-verifier

The reference **PQZ verifier (off-chain)** of the PQZ verifier mode (group 3f,
[spec §11.2](../docs/superpowers/specs/2026-11-06-attested-verify.md)). **UNAUDITED.**

A token created in `OFFCHAIN` mode names a verifier UA; a proof-carrying operation on it is accepted with that UA's
signed `PqzVerdict` instead of the precompile's answer. This binary is one such verifier: it signs a verdict only when

- the token is a proxy of a configured release (release address → parameter set; this build verifies the set of its
  `set-<set>` feature only, `n2304-kmax4096` by default) whose code names the configured registry and `chainUid`, names
  this verifier, is `OFFCHAIN`, and is at the request's `pqzVerifierEpoch`;
- the statement has one of the set's lengths, and word 32 is the token's own `proofSystemId`: `PQZL_SPLIT_ID` on a token
  with the sealed opening (its split transfer, `u_f` appended), the set's PQZL id otherwise (three-key spec K3-0004); the
  token's own statement view, called with the request's named arguments at the current state, builds exactly these bytes;
- `pqz-offchain` answers `…01`: pqz-ffi's verifiers (byte for byte the precompile) plus `PQZL_SPLIT_ID` and
  `PQZL_TAX_SPLIT_ID`, which the precompile never serves;
- for the taxed payment `mtxConfidentialPayWithTax` (op 16, kinds 12 and 13): the statement has one of the eight taxed
  lengths, of the token's opening flag, and word 32 is the token's tax id (`proofSystemIdTax()`), which the verdict then
  carries; the keys checked are the sender's, the payee's, the tax account's, a fee payee's and, when on, the auditor's
  ([VS-0003](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0003)'s Change of 2026-12-22, on this route:
  no `pqzAuth` in the request, the token checks it);
- a payment (op 1, op 7, op 16) names its auditor in three required fields, `op.auditorUA`, `op.auditorKeyVersion` and
  `op.auditorCheck` ([ABS-0010](../docs/superpowers/specs/2026-12-24-auditor-by-sender.md#ABS-0010)); the token's statement
  view holds them against the chain as the landing does, and the key checked is the named auditor's at the named version,
  never the token's `auditorUA()`;
- every key the statement names passes spec §6 per key version (3g KV-12): its `pqzPop` bytes are stored and hash to
  its `pqzPopHash`, its `R_REG` proof verifies over that version's message, and no other UA or version owns it. The
  keys of an `OFFCHAIN` token are scoped records (CTR-UA-0043): scope 0 (class 2) or, with `pqzOwnKey`, the token
  (class 3), read with `pqzScopedKeyOf` / `pqzScopedKeyAt` / `pqzScopedPopOf`; the `R_REG` message is
  `uaMessage(0x0142, PURPOSE_PQZ_SCOPED_KEY, pqzScopedKeyDigest(ua, class, chainUid, scope, version, keyHash))`.
- The verdict carries the token's `proofSystemId` (a taxed payment's: its tax id).

The list above is the kept route `POST /v1/pqz-verdict`; [`POST /v1/pqz-verify`](#post-v1pqz-verify-a-request-with-its-subjects-authentication)
checks what [VS-0018](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0018) lists, and leaves to the token what the token
refuses itself.

**What it signs.** One process serves one chain, pinned in its configuration: `chain_id` (the RPC must answer it at start),
`chain_uid`, and the UA `registry` with its `registry_generation` (1 to 16, [CTR-UA-0070](../docs/contracts/accounts.md#CTR-UA-0070)). The only thing signed is a
`PqzVerdict` digest, built locally from those pinned values; a hash an RPC or a contract returns is never signed (Fable
C-1). A post-quantum key ([VS-0014](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0014), `mldsa65` by
default, `mldsa44`) signs `uaMessage(kind, PURPOSE_PQZ_VERDICT, digest)` through `ua-rs`'s per-key signer
(`MlDsaSigner`; the service holds no signing code of its own for it): a `UASig` with empty `keyData` (the registry holds
the key), the 3,309-byte (`mldsa65`) or 2,420-byte (`mldsa44`) signature and no `members`. The native `secp256k1`
control signs the `UAAuth` digest (`UAKinds.uaAuthDigest`: `UAAuth{ua, PURPOSE_PQZ_VERDICT, digest}` in the registry's
domain `"SCaaS UARegistry"`, the generation, the chain id, the registry, salt `chainUid`). UNAUDITED. A token whose code names another registry or `chainUid` is refused
(`FOREIGN_REGISTRY`, `FOREIGN_CHAIN_UID`).

It verifies public bytes only and decrypts nothing ([ARCH-POS-0013](../docs/decisions/ARCH-POS-0013.md)). A refusal is a
named JSON error, never a signature. Every signature is logged with the token, `statementHash` and `proofHash`.

## A separate trust role

A verifier that signs a false proof can create value and drain the token's shielded pool (spec §2). Run it as its own
process, under its own operator, with its own key custody: never a relayer lane key, never a key of `scaas-node`, which
stays keyless and only carries or fetches verdicts. The key comes from exactly one source per run: an encrypted JSON
keystore with its password, or a BIP-39 seed in a secret file; the configuration names the key's kind, the paths and the
variables, never a secret ([`pqz-verifier.example.toml`](pqz-verifier.example.toml)). **The seed is the verifier's
own:** made for this role and used for nothing else, never a person's wallet seed, never the node's lane mnemonic.

**Before a token names the verifier** (VS-0014; the operator's, not the service's: the service signs verdicts and
nothing else). Per key source:

- **Seed file** (the operator's path): make 24 words (`scaas-cli vault generate`, or the operator's own words, then
  `scaas-cli vault import-words`); add the key's row with `scaas-cli account add-ua` (kind `0x0131` for `mldsa65`, the
  `account` and `index` the configuration names), which prints its UA id (no key bytes); then `scaas-cli account prepare-register`, which on a
  chain whose verifier for the kind has no precompile first adds each missing `cacheExpandedKey` part (two for
  `mldsa65`, one for `mldsa44`) and then `register` (the registry accepts no other order), sent with `account
  quote-registry-write` and `account submit-registry-write`; check with `account registration-of`.
- **Keystore** (**PLANNED** for operators): the service reads a v3 keystore whose 32 bytes are the ML-DSA seed ξ of
  this key only (never the BIP-39 entropy), the configuration naming the kind, but no tool yet writes such a keystore
  or caches and registers its key; the seed file is the path until one exists.

**At start, once,** the service reads its own UA's record at the pinned registry, by `rpc_policy` as a request's reads
(`failover`: the first node that answers; `strict_majority`: the reads agreed by a majority at one block), and refuses to start
unless the UA is registered with this key and of this kind and, where the registry checks it with the cache, every part
of its expanded key is cached at the generation holding the record: where that generation's verifier for the kind has no
precompile, or, for a kind verify-only at the pinned registry (checked there by its own verifier), where that verifier's
key form is 1 (`KEY_FORM()`); `strict_majority` with one node is refused. The refusal names the UA id and the kind. A keystore's 32 bytes do
not say their kind: under a post-quantum kind a wrong one derives another UA (`uaOf(kind, pk)`), refused at start as not
registered. Under the `secp256k1` setting nothing is read at start and a wrong kind is not detected: the keystore signs
as a native UA of its own, its verdicts and ordinary probes only for a token that names that UA, and the token meant for
the post-quantum UA is refused `NOT_THIS_VERIFIER` (a proposal probe signs the fixed probe statement whatever verifier
the token names, as for every kind). The start line prints the UA and the kind: compare it with the token's
`pqzVerifierUA`.

**Keystore rules at start** ([CTR-PQZ-0028](../docs/decisions/CTR-PQZ-0028.md)'s
Change of 2026-11-28): the `secp256k1` control key signs with k256 0.14 (a post-quantum key signs through `ua-rs`). The
keystore is read once, and must be a v3 JSON file of at most 64 KiB,
`aes-128-ctr` with a 16-byte `iv`, a 32-byte ciphertext and MAC, `dklen` 32 to 64, and scrypt (`n` a power of two up to
2^18, `r` ≤ 8, `p` ≤ 4) or PBKDF2-HMAC-SHA256 (`c` ≤ 2^22), its `kdfparams` of the declared `kdf`'s shape only; anything
else is refused by name at start. **A keystore whose
plaintext is 24 to 31 bytes** (some tools drop a key's leading zero bytes) loaded before this change and is refused now:
re-export the key as 32 bytes. Errors name the reason only, never the password or the file's content; the password may be
any bytes, and the process environment keeps its own copy of it while the verifier runs.

**The password from a file** ([CTR-PQZ-0028](../docs/decisions/CTR-PQZ-0028.md)'s Change of 2026-12-16): the
variable `<keystore_password_env>_FILE` (e.g. `SCAAS_PQZ_VERIFIER_PASSWORD_FILE`) names a file whose bytes are the
password, exactly: nothing is trimmed, so write the file without a trailing newline (`printf %s`). Exactly one of the
two forms: both set is refused, never a preference; the variable form alone works as before. The file must be a regular
file (not a directory, FIFO or device; a link is followed to its target) of 1 to 1,024 bytes with no group or other
permission bit; its type, mode and size are checked before it is read, and anything else is refused by name at start,
with no byte of the file in the error. Its owner is not checked: set mode 0400 and make it owned by the user the
verifier runs as. The password buffer is zeroed after the key is built. The same reader
serves the verifier's seed file. UNAUDITED.

**The key from a seed file** ([VS-0014](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0014), key source
(b)): instead of `keystore`, the variable `<mnemonic_env>_FILE` (`SCAAS_PQZ_VERIFIER_MNEMONIC_FILE` by default) names a
secret file holding a BIP-39 seed of exactly 24 English words (a trailing newline is fine), under the password file's
rules (a regular file of 1 to 1,024 bytes, mode 0400). `ua-rs` checks the words and the checksum and derives the key of
`key_kind` at `account` / `index` (0 / 0 by default, each below 2^31, else refused by name) by the UA PQ rule with an
empty BIP-39 passphrase, the key a wallet derives from that seed. Exactly one source per run: the keystore and the seed
file both named, or neither, is refused; so is a seed in the plain variable `<mnemonic_env>`, and a non-zero `account`
or `index` beside the keystore. No refusal carries a word of the seed. UNAUDITED.

**Normal mode** (VS-0014): the service signs with `mldsa65` (the default) and `mldsa44` keys, which start with no
setting. A `secp256k1` key is
refused at start, before any key, RPC or listener, unless `allow_non_post_quantum_key = true` (tests and the control
only); a seed in the plain variable `<mnemonic_env>` is read only with `allow_seed_in_variable = true` (local tests
only). The two are separate keys of the configuration file, never environment variables, and neither allows the
other's case; the start line names the key's kind and every setting that is on. Any other kind (`p256`, `mldsa87`,
`fndsa512`, ...) is refused with or without a setting.

## Operator rule: trusted nodes, or a majority

**Under `rpc_policy = "failover"` (the default) every `rpc_urls` endpoint must be a node the verifier's operator trusts**
(owner ruling 2026-11-11): the service reads one node per request and fails over; it does not compare nodes. **Under
`rpc_policy = "strict_majority"`** (two endpoints or more; [CLI-RPC-0012](../docs/clients/scaas-rpc.md#CLI-RPC-0012)) every read of
a request is agreed by ⌊n/2⌋ + 1 endpoints at one block by hash before the proof is checked, and the operator trusts that fewer
than ⌊n/2⌋ + 1 endpoints lie together (`n = 2` detects one liar and tolerates no failure; tolerance of one needs `n ≥ 3`). That
path reads every key before the proof check: a request costs up to the key count (at most 9) × about 7 reads per key × `n`
before `VERDICT_ZERO`; `concurrency`, `queue` and `rate_per_minute` bound it, sized for it by the operator who turns it on. The signed digest never
depends on an RPC answer, but the key checks do: a lying RPC could pass a key check (§6, CTR-PQZ-0030: the key record, its stored `pqzPop` bytes, `keyOwner`) that `OFFCHAIN` tokens trust the verifier for, and the token does not repeat them. Under `failover` the
block of a request is pinned by number (R-6); under `strict_majority` by hash.

## Interface

- `POST /v1/pqz-verdict` `{token, chainId, op: {entry, args, binding, amount?, recipient?, unwrap?, auditorUA?,
  auditorKeyVersion?, auditorCheck?}, statement, proof, pqzVerifierEpoch}` → `{pqzVerdict, pqzVerdictSig}`, and for a token whose transactions may carry the
  proof's hash alone `kept` and `keptReason` as [below](#what-a-signer-keeps); `entry` one of the PQZ proof-carrying entries
  (`mtxConfidentialTransfer[Compact]`, `mtxConfidentialTransferSingle[Compact]`, `mtxUnshield`, `mtxUnshieldUnwrap`,
  `mtxConfidentialPayWithTax`;
  `binding` 0 for a direct call, the envelope's binding for a relayed one) or `verifyTransferAmount`. `args` is the entry's
  argument struct by its field names (`IPqzToken.sol`; group 3h: `ownTag` in `PqzTransferArgs`, `PqzMultiArgs`,
  `PqzBurnArgs`); a disclosure reads the leg owner from the op blob `R ‖ P(v_f) ‖ ownTag ‖ kv(8·n) ‖ [origin] ‖ u8(n)`,
  of a taxed payment by the entry's record (`taxedEntry`, PTX-0034: leg 2 in the fee blob, kind 2's owner the record's
  `auditorUA`), under the token's ordinary `proofSystemId`.
  A named auditor the chain refuses is a named refusal (422) before any proof is run, its `detail` the contract's error with its
  words, public state only: `AUDITOR_REFUSED` (`AuditorNotListed`, `AuditorNotAssigned`): ask again later, the list or the
  assignment may flip back; `AUDITOR_KEY_MOVED` (`AuditorKeyMoved`): final when `signedVersion` is below `currentVersion`, else
  ask again. They are the node's two classes for the same errors. A flag above 2 is `BAD_REQUEST`; an auditor named on a statement
  without the auditor's copy is `STATEMENT_VIEW_REVERTED`.
- `POST /v1/pqz-verdict/probe` `{token, chainId, proposal?}`: a verdict over the fixed probe statement
  `SCAAS-PQZ-VERIFIER-PROBE-V1` and an empty proof, for an `OFFCHAIN` token of the pinned chain, registry and `chainUid`
  that names this verifier (else `NOT_OFFCHAIN`, `NOT_THIS_VERIFIER`; what the node's `refuse_shield_when_unserved`
  asks), whose `proofSystemId` is its class's PQZL id of this build's set, as a verdict requires (else `PROOF_SYSTEM`: a
  release of another set labelled with this one is never probed as served). With `proposal: true` (spec §4.2's typo guard, asked of the proposed `next` before `pqzSetVerifier`) the token
  may name another verifier or none; every other refusal stays. Only the probe statement is signed on this route, and
  no token builds it: 27 bytes, while every statement a token hashes is at least 640 bytes, so a real debit's
  `_check` refuses a probe verdict `PqzVerdictMismatch(3)` (`tests/anvil.rs`).

Chain reads ([ARCH-POS-0015](../docs/decisions/ARCH-POS-0015.md)): `rpc_urls` is a list, asked in order; every read of one
request comes from one node at one block number (its head when the request starts); a node that does not answer within
10 s (`RPC_TIMEOUT`), or answers with an error that is not a revert (`header not found`, a rate limit), sends the whole
request to the next one; a revert (revert data, or `execution reverted`) or a refusal is an answer. At start every
endpoint must answer the pinned `chain_id`, and the pinned registry its `registry_generation` (1 to 16, [CTR-UA-0070](../docs/contracts/accounts.md#CTR-UA-0070)) and `chain_uid`, or the
service does not start. Before those reads the service runs `OP_SELFTEST` (every relation's specialised-verifier setup,
the KAT, the `R_REG` proofs) and starts only if it gives the hash of its set's `selftest.json` (the Nethermind plugin's
`ExpectedHash`): a broken build refuses to start instead of answering every proof of a relation "invalid". With `rpc_policy = "strict_majority"` the reads of a request are agreed first (the operator rule above;
no majority is `RPC_NO_MAJORITY`, 503, nothing signed). Both policies read an error answer by `scaas-rpc`'s classifier: revert
data, a "revert", or an execution error that is not a node's own limit is a revert (a refusal by name).

Bounds: a per-address rate limit; the body read within 15 s (`BODY_TIMEOUT`, else 408), a body limit set from the set's
largest statement and proof, JSON nesting at most 4 below the request object, all checked before decoding; only then a
place in the bounded queue (a slow body never holds one); bounded verification concurrency.

### `POST /v1/pqz-verify`: a request with its subject's authentication

The request is the one of [VS-0001](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0001), in JSON
(`application/json`) or in ABI (`application/x-scaas-pqzv-abi`, [VS-0007](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0007));
its id is the hash of its ABI form (VS-0002). What it adds to the statement, the proof and the operation: the verifier it asks,
the end it wants for the verdict (`verdictValidUntil`), its own end (`expiresAt`, a multiple of 60) and its subject's signature,
in the field its entry decides (`pqzAuth`, `poolAuth` or `requestSig`,
[VS-0003](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0003)). The answer:

| Status | Body |
|---|---|
| `200` | the final result of [VS-0010](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0010), in the encoding of the request that made its record: a verdict with its `UASig`, a member's part, or a refusal by its code |
| `202` | `{"status": "pending"}`: the work goes on; ask again with the same request or by its id |
| other | `{error, code, detail}`: refused before a record was made (VS-0020 names each status) |

`GET /v1/pqz-verify/{requestId}` answers the same record without a credential, `404 UNKNOWN_REQUEST` for none. A request has one
record: a repeat, in either encoding, at any endpoint over the same `record_store`, gets the same bytes. The checks run in the order
of [VS-0018](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0018), at one pinned block of one node (or of a
strict majority). The service repeats none of the token's own refusals (freshness, the fee, the epoch's end, the pool's state): it
checks what would otherwise make a wrong verdict acceptable.

**Entries.** `entries` names what a deployment serves: the debits (`mtxConfidentialTransfer` and its three forms,
`mtxConfidentialPayWithTax`, `mtxUnshield`, `mtxUnshieldUnwrap`), the disclosure `verifyTransferAmount`, and the pool's
(`mtxPoolDepositHidden`, `mtxPoolDepositComplete`, `mtxPoolWithdraw`, `mtxPoolWithdrawStepA`, `mtxPoolWithdrawHidden`,
`mtxPoolWithdrawStepB`, `mtxPoolRagequit`, `mtxPoolLink`, `mtxPoolPayWithTax`); any other is `OP_NOT_SERVED`. No `OFFCHAIN` token
takes `mtxPoolWithdrawHidden` or its twin with a second auditor: its payout is step A and step B. The set `n2816-kmax65536` has no pool.

**Entries with a second auditor** ([SAU-0073](../docs/superpowers/specs/2026-12-27-second-auditor.md#SAU-0073); BUILT, UNAUDITED): each of
six has its own name, its built twin's with `SecondAuditor` at the end (`mtxConfidentialTransferSecondAuditor`,
`mtxConfidentialPayWithTaxSecondAuditor`, `mtxPoolWithdrawStepASecondAuditor`, `mtxPoolWithdrawStepBSecondAuditor`,
`mtxPoolWithdrawHiddenSecondAuditor`, `mtxPoolPayWithTaxSecondAuditor`), and the disclosure of such a payment is
`verifyTransferAmountSecondAuditor`. This route serves them; `POST /v1/pqz-verdict` does not (`UNKNOWN_ENTRY`).

- `op.args` is the entry's own structs by their names: `{t, a}` for the two debits, `{w, out, a}`, `{w, a}`, `{b, out, a}` and `{b, out}`
  for the pool's. A debit names the token's auditor in `a`, and nowhere beside it.
- A verdict names the id of the payment's own relation (`secondAuditorPsid()`, `poolSecondAuditorPsid()`, `poolTaxSecondAuditorPsid()`),
  never the built one; step A with a second auditor is the built step A's relation and keeps its id.
- The second auditor's key is read at the version the request names and held to one owner, as every other key. A second auditor the
  landing would refuse is a 422 before any proof is run, the contract's error in the `detail`. Two have the node's classes:
  `SECOND_AUDITOR_KEY_MOVED` (the version named is not the key's current one) and `SECOND_AUDITOR_REFUSED` (no usable key, or one
  another party has too). The others are `STATEMENT_VIEW_REVERTED`: none named, or one who is another party of the payment, the payee,
  the token's auditor, the tax account and the fee payee among them. `KeyReused` of two other parties is no refusal of the second
  auditor and has that code too. The pool's views check no state, so for its four payouts the service makes these checks itself, at
  the block it reads everything else at.
- A disclosure reads whom the entry names as its second auditor first. `subjectRole` 4 is that party, and on a token without the sealed
  opening it has `kind` 3 alone and nobody else has it. Either name of the disclosure on an entry of the other sort is
  `SUBJECT_MISMATCH`.

### A mailbox

A store of request rows and result rows ([VS-0030](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0030) and the
rules after it), none by default. A row carries the request as the direct route takes it and goes through the same steps; the result
row is put after the record is final, once per store the request came through, and again after a restart until the store has
taken it. A disclosure is on no store: its amount is on no chain. A store is trusted with nothing but its availability. The
interface is `scaas_rpc::verify::Mailbox`; `Dir`, rows as files in a directory local processes share, is the one adapter a
configuration names.

### The record store

One SQLite file (`record_store`) on a disk that outlives the process, **one for all endpoints of a signer**: each request's one
answer, which UA every accepted PQZ key belongs to (`key_claims_max`; nothing is evicted), the rows already read from a store and
the results still owed to one. Losing it loses the claims: a key the chain does not index could then be accepted for a second UA.

### What a signer keeps

**On by default** ([VS-0027](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0027); BUILT, UNAUDITED), in tables of
their own in the `record_store` file, public data only:

| Switch, `true` by default | What it keeps | What it is for |
|---|---|---|
| `keep_signing_keys` | the kind and the public signing key of each UA the signer served | the operator's own copy |
| `keep_pqz_keys` | each public PQZ key that passed its check, with the pointer and the hash of the record it passed under | after a restart under the same `rpc_policy`, no second check of its registration proof |
| `keep_kem_keys` | the public KEM keys of each UA served: the registry's own record and the PQZ pool's payment record | the operator's own copy |
| `keep_proofs` | the arguments and the proof of each request answered valid | each is served by the routes below |

- **A disclosure (`verifyTransferAmount`, `verifyTransferAmountSecondAuditor`) is never kept**: its request holds a plain amount.
- **A UA served** is a request's subject and each UA whose PQZ key was checked for it. Its signing key and KEM keys are read after the
  answer, by an endpoint once a day and after a start; no answer waits for them. A kept key holds nothing of the request.
- **Nothing kept decides.** The owner of a key and the record of its version are read from the chain on every request; under
  `strict_majority` every other read is made too.
- **No route serves a key.** A kept proof is served by the record of state that names its hash:
  `GET /v1/pqz-kept-proof/{token}/{recordKey}/{proofHash}`, `recordKey` = `keccak256(abi.encode(nullifier))` for a pool payout, its step A
  and a link, `keccak256(abi.encode(ua, counter))` for a debit, the deposit's number as a word for `mtxPoolDepositComplete`
  (`stateKeys` of `smartcontracts/vectors/pqz/verdict_wire.json`). `200` is the item, `abi.encode` of the chain id, the token, the
  request's operation and the proof, or a link's as below; `404 UNKNOWN_KEPT_PROOF` is a normal answer. A pool link (`mtxPoolLink`) has
  a route of its own beside it:
  `GET /v1/pqz-link-proof/{token}/{linkKey}/{proofHash}`, `linkKey` = `keccak256(abi.encode(nullifier))`, the state key of the link's
  record, `proofHash` the word that record holds. `200` is `abi.encode` of
  `PqzPoolLinkProofWire(uint256 chainId,address token,PqzPoolLinkOpen l,PqzPoolLink link,bytes proof)`
  (`application/x-scaas-pqzv-abi`); `404 UNKNOWN_LINK_PROOF` is a normal answer. A reader verifies an item against the chain's state
  before it uses it.
- **Bounds:** `keep_keys_bytes`, 268,435,456 (256 MiB) by default, for all kept keys together: 12,103 UAs at 22,178 B, one PQZ key, two
  KEM records and a signing key each. `keep_proofs_bytes`, 4,294,967,296 (4 GiB) by default, for all kept proofs together: at least
  9,959 items of 431,232 B, the longest, or 21,277 of a lattice proof's 201,856 B. Both by arithmetic, not measured. A full store drops
  its oldest items, never a record or a claim, and refuses no request. **A disk smaller than both bounds fills**, and then no record is
  written either and requests end `VERIFIER_FAULT`: size the disk for both, or lower them.
- **A token whose transactions may carry the proof's hash alone** (`pqzProofCarry` `HASH`,
  [VS-0081](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0081); BUILT, UNAUDITED): the chain may hold no copy of its
  proofs. The proof is in the store before the verdict over it is signed; a store that fails is `VERIFIER_FAULT`, and nothing is signed. The
  answer ends with `kept`, and with `keptReason` where it is false: `PROOF_STORE_FULL`, or `PROOFS_NOT_KEPT` with `keep_proofs` off and for a
  disclosure. The same holds for `POST /v1/pqz-verdict`. A full store signs as always. `kept: true` says that the proof is stored now, not
  for how long; `keepProofsSecs` 0 says that no time is stated.
  - `keep_proofs_secs` states the shortest time a landed proof is kept, answered by `GET /v1/pqz-keeping`
    (`{"keepProofs": true, "keepProofsSecs": "0"}`), unsigned, your own word; 0, the default, states none and holds nothing. Where a time is
    stated, a landed proof leaves only after it, and one that has not landed only once its verdict has ended and a final block after that
    does not name it. To know that, the service reads the records of up to 32 such proofs a pass, each at most once a minute.
  - Within `keep_proofs_bytes` those not landed have a share, `keep_proofs_unlanded_share` (an eighth), and each token one,
    `keep_proofs_token_share` (a quarter). The proofs of other tokens, which the chain carries, go out first.
  - `POST /v1/pqz-kept-proof` takes a landed proof that is not kept again: the body is the request as it was sent, its authentication not
    checked. Its hash must be the word of state at the final block, else `PROOF_NOT_LANDED`. Where this signer holds the record
    of that request and it ended in a verdict over the proof, it is taken without another check; else, the same operation under another
    request id included, `?block=` names a block before the landing, at which the arguments give the statement the proof is checked against
    (`STATEMENT_BLOCK` for none, one after the final block or one the nodes do not hold). Four proofs of one hash may fail in an hour, then
    `HAND_OVER_LIMITED`; what ends before the check is none of them, and `rate_per_minute` bounds it.
  - `finality` says which block is final for these reads: `{ mode = "tag" }`, the default, the `finalized` tag, or
    `{ mode = "depth", depth = N }`, N blocks behind the head, at least 1, for a chain whose nodes serve no such tag (the SCaaS testnet:
    depth 1). Neither stands in for the other: a tag that gives an error, no block or block 0 is a fault of that node whose text names the
    setting, and until it is mended no landing is noted and no hand-over is taken.
  - Each hour the log says the bytes of all kept proofs, of those not landed and of the 16 fullest tokens against their shares, a warning
    from 80 %.
- **Nothing is promised:** no backup, no warning, no guarantee. What is kept may be dropped or lost, which is the operator's own matter.
  With a switch off nothing of its kind is kept or served; what the file holds already stays in it. State which switches are on
  where you publish your endpoints.

### Bounds

| Key | What it bounds |
|---|---|
| `rate_per_minute`, `queue`, `concurrency` | requests per client address, in flight, proofs verified at once |
| `sig_max` | the longest single signature; the body limits of both encodings follow from it and the set |
| `request_max_secs`, `valid_max_secs` | how far ahead `expiresAt` and `verdictValidUntil` may lie |
| `sync_wait_ms` | how long an answer waits before it says pending |
| `result_keep_secs` | how long a final record and its rows are kept past the request's own ends |
| `keep_keys_bytes`, `keep_proofs_bytes` | what the signer keeps: all kept keys together, all kept proofs together |
| `keep_proofs_unlanded_share`, `keep_proofs_token_share` | within it, of tokens whose transactions may carry the hash alone: what has not landed, what one token has |
| `key_claims_max`, `list_max`, `poll_ms` | keys held, rows processed in one pass over a store, the pause between two passes of a store |

**Quota:** a deployment's own bound on what it does for a subject is a hook, `Quota` of the library (`Service::with_quota`), asked
once per record after the request's authentication; none by default, and the binary sets none.

**Rows of a mailbox pass neither `rate_per_minute` nor `queue`:** a store does not say who left a row. What bounds them is the two
expiry windows, one row at a time for each store, `list_max` rows a pass, and the quota. Without a quota one key that signs its
requests can open a record a row, each kept at least `result_keep_secs`: set one where a store takes rows from anyone.

### Operator rules of the lean routes

- **One durable `record_store` for each signer**, shared by its endpoints and by nobody else.
- **An `msig` verifier's threshold** ([VS-0050](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0050)): above half the
  total weight of its enabled, accepted members, where it serves keys the chain does not index; any two quorums then share a
  member, whose claim refuses the second UA. The service cannot check it and does not. It is as safe as its honest majority, and
  the rule does not survive a verifier transfer: the new verifier's members hold none of the old claims.
- **A member's key does not rotate in place** ([VS-0054](../docs/superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0054)): a new
  key is a new member (`updateMsig`), which changes the shape the token froze, and the token refuses every verdict until the
  verifier is assigned again through the notice period. A token with a fixed verifier stays frozen for ever. Plan a member change
  as a verifier transfer.

### Start one signer, step by step

What a landing against this service starts from; `tests/anvil.rs` runs the same configuration on a local chain
(`lean_routes_on_a_local_chain`).

1. **The binary:** `../scripts/capped cargo build --release --offline --locked -j2`, or the container of
   [`docker/`](../docker/README.md). One parameter set per build.
2. **The key:** a seed file or a keystore, as "The key from a seed file" above says. Register its UA before a token names it
   ("Before a token names the verifier").
3. **The configuration:** copy [`pqz-verifier.example.toml`](pqz-verifier.example.toml) and fill in the nodes, the chain
   (`chain_id`, `chain_uid`), the registry with its generation, the releases and `record_store`. The entries of the pool are
   served once `entries` names them.
4. **A mailbox**, where clients leave their requests in a store instead of calling the service: a table a store.

   ```toml
   [mailbox.local]
   adapter = "dir"
   path = "/var/lib/scaas-pqz-mailbox"
   ```

   The directory's permissions are its only credentials: whoever may write to it may delete a row.
5. **A member of an `msig` verifier:** each member runs its own service with its own key, record store and nodes, and this table.

   ```toml
   [msig]
   ua = "0x…"    # the msig the token names as its verifier
   index = 0     # this signer's slot in it
   ```

   Every member serves the same request, direct or from the one row that names the `msig`; the client puts the parts together
   as `UASig {keyData: "0x", signature: "0x", members: [part, …]}`, ascending by `index`.
6. **Start it:** `scaas-pqz-verifier <config.toml>`. The start line prints the UA and the kind.

**A chain without the precompile** (BUILT, UNAUDITED; every PQZ token there is `OFFCHAIN`): the same steps. The service checks each
proof in its own software and asks the chain for no precompile. Two things are the chain's:

- **The verifier's key is cached before it is registered.** The registry checks an `mldsa65` verdict in the contract, about 5.8 M gas
  on the cached expanded key. On the key alone it is 18.9 M, over the 2^24 regular gas of one transaction, so the registry refuses to
  register the UA first (`UAKeyNotCached`), and the service does not start on a key with no cache. The figures are those of the
  reference table (`clients/scaas-sdk/gas/reference/UARegistry.json`).
- **The chain's four values** come from its row of `smartcontracts/evm/chain-uids.json` (`chainId`, `chainUid`; the local chain
  `scaas-testnet-noprecompile` has one) and from the deploy's book (`ua_registry`, and the PQZ implementations under `[releases]`);
  `registry_generation` is the registry's `generation()`.

`tests/anvil.rs` runs this on a chain without a precompile that holds a transaction to 2^24: each pool entry's verdict, by the `dir`
store and directly, taken by the token; and the program itself from such a file, which refuses a false proof.

## Known limits

- Under `failover` every endpoint must be a node the operator trusts (the operator rule above), and the block is pinned by
  number, not by hash (R-6): a reorg at that height between two reads of one request mixes two blocks; the token recomputes
  `statementHash`, so only the off-chain key checks could see it. `strict_majority` closes both (CLI-RPC-0012).
- On the kept route the key ownership record (`pqzKeyHash` → `(ua, version)`) lives in memory (the lean routes keep theirs in
  `record_store`): bounded at 2^18 keys (`KEY_RECORD_FULL`
  when full), not persisted, lost on restart. Single ownership of a key the chain does not index rests on `R_REG`'s
  message, which names the UA; the service's record (`pqzKeyHash` → `(ua, version)`) is a second guard, per process.
- No factory lookup of "is a factory instance": a token is an EIP-1167 proxy of a configured release whose code names the
  pinned registry and `chainUid`.
- One registry, one generation, one chain per process: tokens naming the other generation's registry are refused
  `FOREIGN_REGISTRY`; run a second process for them.
- `tests/anvil.rs` stubs pqz-ffi (`…01` for every input): there is no prover in the test and no `R_REG` proof of its keys;
  `tests/service.rs` runs pqz-ffi on the set's vector rows.
- **Gas without the ML-DSA precompile:** the verdict's signature is checked in software on the cached key (cap
  5,950,000 for `mldsa65`). The per-shape gas of a debit with an `mldsa65` verdict on the stock Nethermind copy is
  measured (Q10, the Docker plan's Part C, `runs/2026-12-16-verifier-pq-sign-gas.txt`): direct 13.6 M regular + 21.6 M
  state, relayed through a classical envelope signer 13.9 M regular + 21.2 M state; both fit 2^24 regular gas, and a chain
  includes them only with a block gas limit above their sums, 35.2 M and 35.1 M (the copy's: 200 M; EIP-8037). A relayed debit whose envelope signer, holder and verifier are all
  `mldsa65` does not fit the 2^24 transaction cap (3 × 5,950,000 at the caps; a known limit, owner 2026-12-16): a
  post-quantum holder relays through a classical envelope signer.

## Build and test

Container: one image per parameter set, beside the node in one compose bundle: [`docker/`](../docker/README.md) ([ops.md §15](../docs/node/ops.md#container-bundle)).


```bash
../scripts/capped cargo test --offline --locked -j2
../scripts/capped cargo clippy --offline --locked --all-targets -- -D warnings
../scripts/capped cargo build --release --offline --locked -j2
# one parameter set per build (default n2304-kmax4096): set-n2048-kmax1024, set-n2304-kmax4096, set-n2560-kmax16384,
# set-n2816-kmax65536
../scripts/capped cargo build --offline --locked -j2 --no-default-features --features set-<set>
# opt-in, against a real OFFCHAIN token on a local anvil (needs anvil and forge in PATH, smartcontracts/evm/lib installed):
# the repo's deploy script, the PQZ release on deps = [0], the service's verdict sent with a transfer and accepted on chain,
# under the secp256k1 control and under an mldsa65 key from a seed file in normal mode (one signature byte changed:
# PqzVerdictRejected()); the start check of the verifier UA (Q11); every pool entry under an mldsa65 signer with a dir store
../scripts/capped cargo test --offline --locked -j2 --test anvil -- --ignored --nocapture
```
