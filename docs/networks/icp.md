# Internet Computer (ICP; Rust canisters)

Common rules for every family: [networks/README](README.md). Status: **SPECIFIED**; BUILT: the `icp` rows of `chain_uid.json` and the native kind `icp-principal` (§3, §4, §10); nothing is deployed.
This page is the frame of the UA family round `ua-icp` (owner 2026-12-03: the UA base and the token family first; classical
Zether and PQZ on ICP are later rounds, as on Soroban). Design, with the options weighed, the tasks, the tests and the open
questions for the owner: [2026-12-03-ua-icp-design.md](../superpowers/specs/2026-12-03-ua-icp-design.md). Rulings:
[decisions.md §36a](../decisions.md#36a-networks--icp). The owner ruled on the design's eleven questions on 2026-12-03
([NET-ICP-0020](#NET-ICP-0020)); every other choice below is the spec writer's, inside those rulings. External figures
(limits, prices, versions) were read on 2026-12-03 and are listed with their sources in the design's §16. Revised
2026-12-03 after two reviews and their verifications.

**Contents**

1. [Overview](#1-overview)
2. [Canisters and immutability](#2-canisters-and-immutability)
3. [Network identity](#3-network-identity)
4. [Holders, kinds and verifiers](#4-holders-kinds-and-verifiers)
5. [Payload, replay and the registry call](#5-payload-replay-and-the-registry-call)
6. [Cycles: who pays, and durability](#6-cycles-who-pays-and-durability)
7. [Log and token interface](#7-log-and-token-interface)
8. [Relayer](#8-relayer)
9. [Finality and events](#9-finality-and-events)
10. [Clients and vectors](#10-clients-and-vectors)
11. [Toolchain, local network, test order](#11-toolchain-local-network-test-order)
12. [Limitations and later rounds](#12-limitations-and-later-rounds)

## 1. Overview

Status: SPECIFIED.

<a id="NET-ICP-0001"></a>**NET-ICP-0001** — **ICP is a SCaaS family; its first round is the UA base and the token.** Scope of
`ua-icp`: a `ua_registry` canister with the portable `register` ([CTR-UA-0007](../contracts/accounts.md#CTR-UA-0007)), a
`token` canister (ICRC-1, the UA ledger, `mtx_transfer`, `mtx_pay`), the `scaas-node` adapter, `ua-rs` and `clientkeys`
signing, the SDK chain profile, vectors, a PocketIC local network and tests. The subject signs a `MetaTransfer`
([NET-ALL-0026](README.md#NET-ALL-0026)); anyone submits it as an ICP update call; the canister checks the signature through
the registry; the submitter gets no role ([NET-ALL-0002](README.md#NET-ALL-0002)). Out of scope, PLANNED with the reason in
[§12](#12-limitations-and-later-rounds): KEM and PQZ attribute records (`ua-portable-icp`), the relay fee, mandate and DEX,
classical Zether (`zether-icp`), PQZ (`pqz-icp`), the mesh (job API only), the asset suite, wrappers and the tender
([NET-ALL-0017](README.md#NET-ALL-0017)–[19](README.md#NET-ALL-0019)). The family id and the chain-identity label are `icp`.

```mermaid
sequenceDiagram
    participant S as Subject (derived UA key)
    participant R as Relayer lane (a principal with cycles credit)
    participant T as token canister
    participant G as ua_registry canister
    S->>S: sign ua_msg over the MetaTransfer digest
    S->>R: named fields and signature
    R->>T: update call mtx_pay (ingress signed by the lane key)
    T->>T: check and debit the caller's cycles credit, decode, debit the signature part
    T->>G: authorize, with the registry's share of the charge attached
    G-->>T: authorised or refused
    T->>T: expiry, lane nonce, metadata, balances, log block (one message, atomic)
    T-->>R: reply, certified by the subnet
```

What differs from every other family, in one place: the **canister pays** for execution and storage (reverse gas), so a
caller needs no ICP coin and a relayer pays no gas ([NET-ICP-0010](#NET-ICP-0010)); storage is rented by the second and an
unfunded canister is deleted ([NET-ICP-0011](#NET-ICP-0011)); a canister is upgradable by its controllers unless it has none
([NET-ICP-0002](#NET-ICP-0002)); there are no event logs, so each canister keeps a certified log
([NET-ICP-0012](#NET-ICP-0012)); a call to another canister is asynchronous ([NET-ICP-0009](#NET-ICP-0009)); and there is no
signature host function, so every verifier runs in wasm ([NET-ICP-0006](#NET-ICP-0006)).

<a id="NET-ICP-0020"></a>**NET-ICP-0020** — **Owner rulings of 2026-12-03 on the `ua-icp` design.** (1) Durability is
[NET-ICP-0011](#NET-ICP-0011) as worded there: state prepaid for 20 years absent abuse; under abuse the guarantee is the
two-year freezing reserve, a public alarm and public top-up; a frozen canister is unreadable until topped up; the
threshold stays two years; `pqz-icp` and `zether-icp` are ruled at their own rounds. (2) The caller pays, from a cycles
credit ([NET-ICP-0010](#NET-ICP-0010)). (3) A key principal cannot fund its own credit; a canister funds it; a standard
ICRC-1 wallet's transfer fails until then. (4) No controller, with the three-row `canister_info` history check and no
attestation canister ([NET-ICP-0002](#NET-ICP-0002)). (5) The public run is approved as the round's last step, on a 13-node
mainnet application subnet. (6) The Candid and agent libraries of the node and `scaas-rpc` are decided after the first
task's numbers, leaning to `candid` plus an own client with its own certificate verification (UNAUDITED). (7) The native
kind `icp-principal` (`0x0019`) is added with the vectors task and its EVM gates. (8) The token first; relay fee,
mandate and DEX later. (9) The canisters link `scaas-ua`, verify-only. (10) The register keeps section 36a. (11) On
ICP a certified read with a fresh `/time` counts as ARCH-POS-0015's agreement option, and a discovered endpoint may serve
a read that feeds a decryption under it; fresh means the certificate's `/time` is no more than 5 minutes behind the
reader's clock; for plain queries the agreement option is a strict majority returning the same reply bytes
([NET-ICP-0015](#NET-ICP-0015); the ICP Change of [ARCH-POS-0015](../decisions/ARCH-POS-0015.md)).

## 2. Canisters and immutability

Status: SPECIFIED.

| Canister | Holds | Why there |
|---|---|---|
| `ua_registry` (one per network deployment) | the UA-8 records (`Registration`), the per-kind UA lists ([CTR-UA-0029](../contracts/accounts.md#CTR-UA-0029)), the `keyHash` groups ([CTR-UA-0011](../contracts/accounts.md#CTR-UA-0011)), its log, the callers' cycles credit | one place for chain-wide `keyHash` uniqueness and for every verifier ([NET-ALL-0084](README.md#NET-ALL-0084) row 1) |
| `token` (one per token) | the ICRC-1 ledger of native holders, the UA ledger, lanes, pay records, its log, the callers' cycles credit; the registry's principal, fixed at `init` (none = the UA ledger is off) | balances and the lanes that guard them change in one message |

No factory canister, no router, no mandate and no DEX in this round ([§12](#12-limitations-and-later-rounds)).

<a id="NET-ICP-0002"></a>**NET-ICP-0002** — **A SCaaS canister has no controller, and its history shows one install of a
release module and nothing else.** ICP lets a canister's controllers replace its code, change its settings and load a
memory snapshot they uploaded; "nothing deployed is upgraded" ([CTR-GEN-0002](../contracts/README.md#CTR-GEN-0002)) is met by
four facts, each checked:

1. **No controller.** The deploy run creates the canister, installs the module with its `init` arguments, then sets
   `controllers = []`. From then on nobody can upgrade, reinstall, load a snapshot, stop or delete it, or change a
   setting.
2. **No upgrade into a release.** Every release module exports `canister_post_upgrade` and traps in it, so the certified
   module hash cannot be reached by an upgrade from other code. This closes the upgrade path only.
3. **A three-row history.** The management canister's `canister_info` must report `total_num_changes == 3` and, in
   order: `creation`; `code_deployment` with mode `install`, the release's `module_hash` and the `args_hash` of the
   `init` arguments in the deployments book (a null `args_hash` fails); `controllers_change` to an empty list. Any
   other row fails, `load_snapshot` first. The `creation` row's `environment_variables_hash` is null. This closes the snapshot path, and the `args_hash` covers what the module hash does not: the charge schedule,
   `ENDOWMENT_YEARS`, the minting account, the supply and the registry binding. With no controller the three rows stay
   three for good.
4. **The gate.** The deploy script ends with a gate that fails (non-zero exit) unless a certified `read_state` shows
   `/canister/<id>/controllers` empty and `/canister/<id>/module_hash` equal to the release's hash, the history is the
   one of fact 3, the canister's status is `running` (a stop is no history row and would be final), its settings
   ([NET-ICP-0011](#NET-ICP-0011)) are the configured ones (status and settings read from `canister_status` in its query
   form; the ingress form is charged to the canister), its `chain_uid()` is the chain's word, and for every kind the token's `charges()` covers
   the registry's ([NET-ICP-0009](#NET-ICP-0009)).
   PocketIC is not exempt; negative tests: the controller kept, another module, other `init` arguments, state loaded from
   an uploaded snapshot. The node repeats the whole check at chain activation and at every start and holds a chain that
   fails it `halted` ([NODE-STO-0007](../node/store.md#NODE-STO-0007), which gains its ICP row with the adapter).

The history is a plain query, signed by one node and not certified ([NET-ICP-0015](#NET-ICP-0015)): a false answer needs a
lying node that colludes with the deployer. No helper canister is added to certify it. No admin entry exists: the registry
is monotonic and admin-free ([CTR-UA-0015](../contracts/accounts.md#CTR-UA-0015)); a token's only privileged principal is its
minting account, fixed at `init` ([NET-ICP-0013](#NET-ICP-0013)). Cost: settings are final (the freezing threshold included),
and a fix is a new canister plus a voluntary migration by the holders. Residual: the Network Nervous System governs the
protocol itself and is outside this rule, as a chain's own governance is on every family.

<a id="NET-ICP-0003"></a>**NET-ICP-0003** — **A release is a module hash; the catalogue is a list of hashes; no factory in this
round.** A release row is `{name, version, module_hash, candid_hash, build pins}` in `smartcontracts/icp/releases.json`,
produced by a reproducible build (a pinned container image, capped). `module_hash` is the SHA-256 of the wasm exactly as
installed: not gzipped, and installed in chunks, since a module that links every verifier is above the 2 MiB ingress
limit. An instance's version is read from the chain: its certified `module_hash` looked up in the catalogue; the canister
also answers `version()`. A new version is a new canister; versions never change in place. The deployments book
(`deployments/icp-mainnet.json`, `deployments/icp-local.json`) lists each canister with its release row, its `init`
arguments and their hash. Why no factory canister: on EVM the factory gives chain-neutral bytecode at one address and
proves what an instance runs; on ICP the subnet assigns canister ids and the protocol itself certifies the module hash, so
a factory would add custody of cycles and nothing else. A factory that creates, installs and drops the controller in one
call is PLANNED with the round that brings token creation by users to ICP.

## 3. Network identity

Status: SPECIFIED; BUILT: the label `icp` with its 96-byte width in the family helper and the known answers below as rows of
`chain_uid.json`.

<a id="NET-ICP-0004"></a>**NET-ICP-0004** — **The identity of an ICP network is its root public key; the canister derives the
`chain_uid` word itself and binds it in every signed payload.** In the non-EVM formula of
[NET-ALL-0022](README.md#NET-ALL-0022): label `icp`, `identity` = the root key as the raw 96-byte BLS12-381 G2 public key (the
133-byte DER form with its fixed 37-byte prefix removed; the prefix is compared, not skipped), chain id 0.

```text
genesisHash = sha256( "icp" ‖ 0x00 ‖ root_key_raw(96) )
chain_uid   = keccak256( "scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(0) )
```

Each canister reads the root key from the system API (`ic0.root_key_*`, replicated execution only) once, in `init`, stores
the word and answers `chain_uid()`; the `network` field of `MetaTransfer` is that word. So on ICP the signed payload and
the chain profile name the chain by the same value (other non-EVM families bind a native identity and derive the word off
chain). Not the subnet id: a subnet is a shard, and a subject's signature must not change meaning with the subnet a
canister runs on. Read from the RPC: `GET /api/v2/status` → `root_key` on a development instance; on mainnet the key is a
chain profile constant and the client proves the endpoint by verifying a certificate against it
([NET-ICP-0015](#NET-ICP-0015)). Known answers (BUILT: the rows `icp-kat` and `icp-mainnet` of the `family` section of
`smartcontracts/vectors/chainuid/chain_uid.json`, and its negative row `icp-mainnet/der-prefix-kept`): identity `00 01 … 5f` (96 bytes) gives `genesisHash`
`0x12e8297657f3cb6e07762c144fa6caecf3ca7140cfb4986f24a891e55f825eab` and `chain_uid`
`0x43e80763a206b8099f4aed2013daba0e6345d3c5fabc463144198701e56c459f`; the mainnet root key (`0x814c0e6e…0baaae`, as the
`ic-agent` source carries it, read 2026-12-03) gives `chain_uid`
`0xf91d7be57eda22e9e8f729808222c6e76b637f5fec586b29a8d28979157b0a00`. A PocketIC instance has a fresh root key, so a
signature from a test instance is worthless anywhere else. ICP has no public test network: chain keys are `icp-mainnet` and
`icp-local`. If a network's root key were ever replaced, deployed canisters keep the word of the old key while certificates
verify under the new one: that is a new chain with a new chain profile and new canisters
([NET-ALL-0025](README.md#NET-ALL-0025)); the old chain profile is withdrawn.

## 4. Holders, kinds and verifiers

Status: SPECIFIED; BUILT: the native kind `icp-principal` (`0x0019`) in `kinds.json`, `clientkeys`, `ua-rs` and the other
`ua-*` tables, EVM's `UAKinds` and Soroban's `kind_name`, its id and its refusal rows.

<a id="NET-ICP-0005"></a>**NET-ICP-0005** — **A holder is a native ICRC-1 account or a UA id; a UA's balance is the ICRC-1
account `(token canister, subaccount = UA id)`.** A native holder is `(principal, subaccount)`; the IC authenticates it as
the caller of a direct entry, and it never signs an `mtx_` entry ([NET-ALL-0028](README.md#NET-ALL-0028): the signed entry takes
the subjects the host cannot authorise for a call someone else submits, here the derived ids). A derived UA
([CTR-UA-0002](../contracts/accounts.md#CTR-UA-0002)) holds its balance under the token's own principal with the 32-byte id as
subaccount: `icrc1_balance_of` and the log show it with standard tooling, `icrc1_total_supply` needs no pool correction,
and no key can sign as a canister principal, so only an `mtx_` entry debits it. A native `icrc1_transfer` to that account
credits the UA (nothing is burnt, [NET-ALL-0012](README.md#NET-ALL-0012)) after the registry confirms the UA can spend here
([NET-ALL-0084](README.md#NET-ALL-0084) row 9); the token's default account (no subaccount) is refused as a payee. Clients
display a UA only as `urn:scaas:ua:v1:<kind>:<hex32>` ([NET-ALL-0021](README.md#NET-ALL-0021)), never as an ICRC-1 text
account. Native kind `icp-principal` (`0x0019`, assigned in `kinds.json`): id =
`u8 n ‖ 0x00 × (31 − n) ‖ principal bytes` (`1 ≤ n ≤ 29`, injective); accepted signature: the member is the caller of the
entry, which the token passes to the registry. The empty principal (`n = 0`, the management canister; its id would be the
zero word) and the anonymous principal (`0x04`) are refused as a holder, as a member, in the id and in `H(to)`, each with
a vector row. Limit: ICP or another ledger's tokens sent to the principal of a `token` or `ua_registry` canister cannot be
moved, since the canister has no controller and no sweep entry; none is offered because a sweep needs an authority, and
these canisters have none.

Decoding a `0x0019` id (SPECIFIED, task T2). T1 builds the id from a principal (`native_id(raw)`), which holds the three
refusals above; nothing yet reads a 32-byte `0x0019` id back. The task that first decodes one (T2: the registry, the token,
`H(to)`, an msig member) brings the canonical-id check in every implementation: `1 ≤ id[0] ≤ 29`, the `31 − n` pad bytes
zero, and the principal not the anonymous `0x04`. Its refused-id vector rows: the zero word, the anonymous id, `n = 0`
with non-zero bytes, `n` = 30, 31 and 255, a non-zero pad byte, and an id of the EVM space. The msig member exception for
`0x0019` (a native member, checked as the caller of the entry) requires that check: without it, two words name one
principal.

<a id="NET-ICP-0006"></a>**NET-ICP-0006** — **Every verifier runs in wasm, from the one Rust implementation, and every kind is
enabled.** ICP offers a canister no signature-verification host function, so by
[ARCH-POS-0018](../decisions/ARCH-POS-0018.md) each kind is checked in software with the same checks and caps. The registry
links `scaas-ua` (`clients/ua-rs`) with `default-features = false, features = ["pq"]`, the crate's verify-only layer (its
default features bring the wallet, Zether and PQZ, which a canister must not link): `verify`, key-data validation and the
portable digests are the code `ua-rs` and the node already run, so one implementation is read by a cryptography review
instead of two. Enabled in the first generation: every derived kind of
[accounts.md §1.6](../contracts/accounts.md#kinds) that `scaas-ua` verifies (`0x0100`–`0x0108`, `0x0110`–`0x0113`,
`0x0120` `msig`, `0x0121` `bls12381-multi`, `0x0130`–`0x0135`), ML-DSA and SLH-DSA over `pq_msg`
([CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023)); `0x0141` only with a Zether token on the chain
([NET-ALL-0084](README.md#NET-ALL-0084) row 13). Limits: `register` is an update entry (40 billion instructions);
`authorize` and `receivable` are query entries, and a query entry called by a canister runs under the query limit of 5
billion. The first task measures each kind on PocketIC (instructions, by `ic0.performance_counter`) against those two
limits, the module against the 100 MiB and 12 MiB code-section limits, and the module's imports (`ic0` only: no
randomness or other host import). A kind whose `authorize` fits 40 billion and not 5 makes `authorize` an update entry; a
kind over 40 billion goes to the owner with its numbers; the round never disables a kind. `scaas-ua` is UNAUDITED. A
passkey is checked by the one rule of [NET-ALL-0004](README.md#NET-ALL-0004).

## 5. Payload, replay and the registry call

Status: SPECIFIED.

<a id="NET-ICP-0007"></a>**NET-ICP-0007** — **ICP signs `MetaTransfer` from its first build, in a fixed byte layout hashed
with SHA-256; no Candid byte is ever signed; the reference says which entry a signature is for.** Fields as
[NET-ALL-0026](README.md#NET-ALL-0026), every field mandatory, in that order:

```text
MetaTransfer = "scaas.metatransfer.v1" ‖ 0x00 ‖ network(32) ‖ P(contract) ‖ P(asset) ‖ from(32) ‖ H(to) ‖ amount(u128)
               ‖ entry_ref(32) ‖ lane(32) ‖ nonce(u64) ‖ valid_until(u64) ‖ P(relayer)
MetaCall     = "scaas.metacall.v1"     ‖ 0x00 ‖ network(32) ‖ P(contract) ‖ L(function) ‖ args_hash(32) ‖ from(32)
               ‖ lane(32) ‖ nonce(u64) ‖ valid_until(u64) ‖ P(relayer)
P(x) = u8 length ‖ principal bytes (1 to 29; length 0 only for "no relayer bound")      L(s) = u8 length ‖ ASCII name
H(x) = 0x00 ‖ P(owner) ‖ subaccount(32, zero = default)  |  0x01 ‖ ua(32)       integers big-endian, fixed width
digest = sha256(encoding);  the subject signs ua_msg(kind, purpose, digest)     (CTR-UA-0012)
```

`network` = `chain_uid` ([NET-ICP-0004](#NET-ICP-0004)); `contract` = the canister's principal; `asset` = the token canister
(equal to `contract` on a token); `from` = the signing UA's id; `valid_until` in seconds (an ingress envelope's
`ingress_expiry` is in nanoseconds, and is the submitter's, not the subject's). Both signed entries of this round take a
`MetaTransfer` under the purpose tag EVM's `UAMetaTransfer` path uses ([CTR-UA-0012](../contracts/accounts.md#CTR-UA-0012);
pinned by the vectors), and `entry_ref` separates them: `mtx_transfer` requires `entry_ref == 0`; `mtx_pay` requires
`entry_ref == metaPayId(meta)`, with `meta: PayMeta` its last argument, never empty
([CTR-MTX-0026](../contracts/metatx.md#CTR-MTX-0026)). So a signature for one entry is refused by the other, and a relayer
cannot settle a payment without the metadata its payer signed for. The commitment is the EVM's v3 form, byte for byte,
and it is keccak256, not the SHA-256 of the layouts above (it is family-neutral, as `chain_uid` is):

```text
PayMeta   = { salt: 32 bytes, pay_no: 32 bytes, save: bool, schema: u16, body: bytes }     a Candid record, named fields
metaPayId = keccak256( "scaas.pay.meta.v3" ‖ salt ‖ keccak256( abi.encode(bytes32 payNo, bool save, uint16 schema, bytes body) ) )
abi.encode(...) = payNo(32) ‖ word(save) ‖ word(schema) ‖ word(0x80) ‖ word(len(body)) ‖ body, zero-padded to 32
shape     : salt ≠ 0; schema == 0 iff body is empty; no save without a pay_no; else a named error
```

Clients, the node and the canister read the existing v3 rows of `smartcontracts/vectors/metatx/paymeta.json`; a v1 or
v2 commitment over the same bytes is refused. `MetaCall` is laid out for the entries later steps add
(key and mandate operations, [NET-ALL-0029](README.md#NET-ALL-0029)); no entry of this round takes one, and its `args_hash`
layouts are fixed with those entries. Candid carries the call's arguments as named, typed fields
([CTR-MTX-0029](../contracts/metatx.md#CTR-MTX-0029)) and the canister rebuilds the layout from them: Candid's binary form is
not unique for a value, so it is never an input of a digest. No token-fee field ([NET-ALL-0026](README.md#NET-ALL-0026)). The
authorisation argument mirrors EVM's `UASig` (the UA, its kind, the signature, member signatures for `msig`); its shape is
fixed in code, test first. Verification is one library (`smartcontracts/icp/common`) and one typed entry per function
([NET-ALL-0027](README.md#NET-ALL-0027)). A native wallet's readable form ([NET-ALL-0023](README.md#NET-ALL-0023)) does not
apply: natives never sign an operation.

<a id="NET-ICP-0008"></a>**NET-ICP-0008** — **Replay protection is the token's own: lanes that are never pruned, a payment on any
lane of its payer, an expiry against the canister's time, and the caller as the bound relayer.** `(ua, lane) → next nonce`
(`u64`), kept for good, so [NET-ALL-0001](README.md#NET-ALL-0001) and [CTR-MTX-0004](../contracts/metatx.md#CTR-MTX-0004) hold by
construction. Both entries run on a lane their signer chose, at its next nonce; `mtx_pay` takes any lane of its payer (the
rule every family takes in its round, [NET-ALL-0084](README.md#NET-ALL-0084) row 7). The lane nonce is the only replay
guard: a payment id may be paid many times, a payment is found by `(token, payer, payee, entry_ref)` and its amounts add
up ([CTR-MTX-0031](../contracts/metatx.md#CTR-MTX-0031)); there is no pay-once rule. The parity name `mtx_execute_transfer`
([NET-ALL-0028](README.md#NET-ALL-0028)) is not offered in this round: `mtx_transfer` and `mtx_pay` cover a transfer and a
payment with a token fee of 0, so nothing relayable is missing, and without it no signature made for `mtx_pay` can land
without its metadata. It arrives with the service pull ([§12](#12-limitations-and-later-rounds)). Expiry: `valid_until ≥
ic0.time() / 10^9`; ICP exposes no block height, and the time a canister sees is the subnet's, constant within a message
and never decreasing. `relayer` empty = any caller; else it must equal the caller the IC authenticated. The ingress
message's own replay guard (its request id until `ingress_expiry`, at most 5 minutes ahead) protects the submitter's
envelope only and is no part of this rule. Other network ⇒ other `chain_uid`; other canister ⇒ other `contract`.

<a id="NET-ICP-0009"></a>**NET-ICP-0009** — **A signed entry makes exactly one inter-canister call, `authorize` on the registry,
paid by the cycles attached to it, and changes nothing but the caller's credit before it.** A call to another canister is
asynchronous on ICP: what a message wrote before the call stays written whatever the reply. So an `mtx_` entry (and a
native credit to a UA account, which calls `receivable`) runs in this order:

1. the caller's attached cycles or credit cover step 2's amount (not a maximum over signature kinds), checked before
   anything is decoded;
2. that amount is debited: the base, the raw argument's length, and the entry's maximum of new state;
3. the argument is decoded under its caps; a failed decode returns a named error and never traps, so the debit stays;
4. the signature part, the kind's rate times the number of members (every signature the registry will verify, over
   both levels of an `msig`), now known from the decoded argument, is debited; credit too low is a named error and
   the debit of step 2 stays. In both refusals the whole step-2 debit is kept, the state part included, on purpose:
   it is what makes garbage cost;
5. the call to the registry, with the registry's share of the charge attached as cycles; a call that cannot be made (a
   full queue, too little liquid balance) returns a named error, keeps the base and byte part and returns the rest to
   the caller's credit;
6. in the reply, one message that completes or changes nothing: the answer, the expiry, the relayer, the lane nonce, the
   metadata's shape and commitment, the balances; every effect; the state prepayment the entry did not use and the
   cycles the registry did not accept go back to the caller's credit.

`authorize` and `receivable` are charged entries: in replicated execution the registry checks that the attached cycles
cover its base before any decode and the kind's rate times the members after the decode and before verifying,
accepts exactly that and
refuses by name otherwise; both write nothing else. The charge applies in replicated execution only: called directly as
a query (the node's simulation, [NET-ICP-0013](#NET-ICP-0013)) they make no cycles call and charge nothing. They are query
entries, which canisters call in replicated mode under the 5-billion limit of [NET-ICP-0006](#NET-ICP-0006). Two
submissions of one signed op both reach the registry; the second finds the nonce spent and is refused, its charge kept as
a billed failure elsewhere. The registry may run on another subnet than a token (a few seconds more per operation). An
unreachable or frozen registry refuses every derived-UA operation (fail closed); native entries that touch no UA account
keep working. Limit: an `msig` whose members change between the registry's answer and the token's reply is judged by the
earlier state (one call's delay).

## 6. Cycles: who pays, and durability

Status: SPECIFIED.

<a id="NET-ICP-0010"></a>**NET-ICP-0010** — **The caller pays: every update entry is charged to its caller's attached cycles
or prepaid cycles credit in that canister** (owner 2026-12-03, [NET-ICP-0020](#NET-ICP-0020)). The two charged query entries
of the registry take attached cycles only (a credit debit made in a query would not persist); plain views are not
charged. ICP charges the canister, not the sender, so
a free entry lets anyone spend a canister's cycles and grow its storage for ever. Each canister keeps
`credit: principal → cycles`:

- `fund(beneficiary)`: a canister calls it with cycles attached; the canister accepts them into its balance and credits
  `beneficiary`. This is the only path: only a canister can attach cycles, and the cycles ledger has no call that
  forwards them to another canister's entry, so an operator funds its lanes from a canister it controls. Credit is not
  withdrawable and not transferable; the anonymous principal cannot hold any. `credit_of` is public, so a lane's
  spending per canister is readable by anyone, and one lane key is one principal in every canister, as an address is on
  other chains.
- Each entry debits a charge from a schedule served by `charges()`: a base per entry, a rate per argument byte, a rate
  per signature kind and member, and a rate per byte of new state that prepays its storage for `ENDOWMENT_YEARS`
  ([NET-ICP-0011](#NET-ICP-0011)). The schedule is an `init` argument of each deployment, from measured figures times a
  margin (a 34-node subnet costs about 2.6 times a 13-node one, so it cannot be a constant of the module); it is fixed
  from then on and covered by the history check's `args_hash` ([NET-ICP-0002](#NET-ICP-0002)). Cycles attached by a calling
  canister are taken first. The order of check, debit and decode is [NET-ICP-0009](#NET-ICP-0009)'s, on every entry.
- `canister_inspect_message` refuses an ingress message whose caller's credit is below step 2's amount for the entry, whose
  method is not an update entry, or whose argument exceeds the entry's cap. It is a cost filter only: one node runs it,
  against its last state, and it is not run for calls from canisters; the update re-checks everything.

So the common model holds unchanged ([NET-ALL-0084](README.md#NET-ALL-0084) rows 8 and 12): a relayer lane is a principal with
credit and pays for what it submits, the registry's part included, with a token fee of 0 too; users and UAs hold no ICP
and no cycles; a native holder calls a direct entry with its own credit, as it pays gas elsewhere. `icrc1_fee` is 0. A
relayer is repaid by a token fee through the relay fee ([CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027), PLANNED on ICP,
[§12](#12-limitations-and-later-rounds)) or by the node's sponsorship policy.

Limits, stated plainly. (1) The rule makes honest use and stored bytes pay for themselves; it does not stop someone from
burning a canister's liquid cycles down to its freezing threshold: a canister that calls an entry with nothing attached
still costs the target its base execution fee (about 5 million cycles a call, and about as much to the attacker), a
view called by a canister included; a burst of ingress from a principal holding one charge of credit passes the filter
many times before the first debit lands; a subnet node that skips the filter needs no credit; and, because the funding
state is public, anyone can send `canister_status` to the management canister as ingress, which the network charges to
the canister named (about 1.5 to 1.9 million cycles a message, about 4 million messages for a fresh canister, nothing
for the sender, no filter run). No canister code closes the first, the third and the fourth, on any canister of ICP and
under either payer; the fourth closes only by giving up the public status the rule of
[NET-ICP-0011](#NET-ICP-0011) rests on. What such a burn reaches is [NET-ICP-0011](#NET-ICP-0011)'s limit; the first task measures the cost
of each path. (2) A standard ICRC-1 wallet's transfer fails with a named error until someone with a canister funds its
principal. (3) If the network raises its prices above the schedule's margin the canister under-recovers and lives on
top-ups until a new release.

<a id="NET-ICP-0011"></a>**NET-ICP-0011** — **Durability: state is prepaid, a two-year reserve is never spent on execution,
anyone can top up, and the funding state is public** (owner 2026-12-03, [NET-ICP-0020](#NET-ICP-0020)). On ICP storage costs cycles every second. Below its freezing
threshold a canister is frozen: it rejects update calls and answers no query; the management canister's
`canister_status`, by query or from a canister (not by ingress, which a frozen canister cannot pay for), and the
certified `read_state` paths (controllers, module hash) still answer. At zero cycles its code
and all its state are deleted, irreversibly. The rule:

1. **Prepaid state.** A byte of new state is charged to its writer for `ENDOWMENT_YEARS` = 20 years of storage at the
   schedule's rate ([NET-ICP-0010](#NET-ICP-0010)); the deploy run funds the module and the base fee for the same period.
2. **A two-year reserve, fixed at deploy.** `freezing_threshold` = 63,072,000 s (2 years; the platform's default is 30
   days). Execution cannot spend below it, calls to a frozen canister are rejected and not charged, so a frozen
   canister still holds two years of storage cost.
3. **Public top-up.** Any canister tops up any canister (the management canister's `deposit_cycles`), so anyone does
   through a canister; no controller is needed. A top-up above the reserve unfreezes the canister and its data are
   readable again.
4. **Public funding state.** `status_visibility` is `public`, set before the controllers are removed, so anyone reads
   the cycle balance, the idle burn per day and the settings from `canister_status`. `log_visibility` is `public` too;
   a canister's log lines carry no argument bytes and no key material.
5. **The node watches.** For every configured canister the node reads `canister_status` by the management canister's
   query form, a plain query under [NET-ICP-0015](#NET-ICP-0015) (never by an update call, which is charged to the watched
   canister and refused when it is frozen; never a canister's own view, which a frozen canister cannot serve), exports
   the runway (balance over idle burn) and alerts below 4 years and when the canister is frozen. It is an alarm read,
   not a decision read: ARCH-POS-0015's default failover serves it, and it does not need the agreement option (a
   status reply holds counters that move between rounds). If the first task finds that the query form does not
   answer for a frozen canister, the frozen alert's source is the refusal itself (a call rejected for the frozen
   reason); no helper canister is added
   ([NODE-OPS-0008](../node/ops.md#NODE-OPS-0008), which gains its ICP row with the adapter); it never tops up by itself
   (a lane holds no funds beyond its credit).

What this guarantees, and what it does not. Absent abuse, state is paid for 20 years at today's price. Under abuse
([NET-ICP-0010](#NET-ICP-0010)'s limit 1) the liquid balance can be burned, and the guarantee is the reserve: nothing is
deleted before two more years pass without a top-up, the freeze is a public alarm, and anyone can end it. There is no
liveness guarantee: a frozen canister takes no update and is unreadable until topped up, and the burn can be repeated.
ICP has no storage that is paid once and kept for ever.

Figures (13-node application subnet, rates of 2026-05-22; a 34-node subnet costs about 2.6 times as much): storage
317,500 cycles per GiB per second, about 10 trillion cycles ≈ US$13.7 per GiB per year, 9,325 cycles per byte per year;
a canister's base fee about 0.32 trillion cycles ≈ US$0.43 per year. A fresh canister is deployed with about 7.3 trillion
cycles (US$10), of which the reserve holds 0.73 trillion (US$1.00) and 6.56 trillion (US$9.0) are liquid. A registry of
100,000 classical UAs (about 35 MB) costs about US$0.5 per year, of 100,000 ML-DSA-65 UAs (about 540 MB) about US$7; a
token with a million holders and ten million log blocks (about 2.4 GiB) about US$33, its reserve about US$66. ESTIMATE:
sizes are not measured.

## 7. Log and token interface

Status: SPECIFIED.

<a id="NET-ICP-0012"></a>**NET-ICP-0012** — **Each canister keeps a hash-chained log in the ICRC-3 form and certifies its
tip; the log is the family's event feed and the proof of an operation's outcome.** ICP has no event logs. Every state
change appends one block (ICRC-3 value encoding, `phash` = the previous block's hash, the canister's time, the block
type, the named fields); the canister's certified data is the root hash of a tree that holds the last block's index and
hash, so `icrc3_get_tip_certificate` proves the tip under the root key and the chain of hashes proves every block below
it. A token writes the standard ICRC-1 block types unchanged for plain native moves and SCaaS block types, named in
`icrc3_supported_block_types`, for `payment_settled` (with the `PayMeta` fields by name), `ua_transfer` and every signed
entry; only the
SCaaS types carry a signed entry's `digest`, `from`, `lane` and `nonce`. The registry writes `registered` with `popHash`
([CTR-UA-0033](../contracts/accounts.md#CTR-UA-0033)). A refused operation writes no block. `op_block(digest)` answers the
block of a signed entry (a lookup for a positive answer, which the block's hash under the tip proves; never evidence of
absence, [NET-ICP-0015](#NET-ICP-0015)). Blocks stay in the canister's stable memory; no archive canister in this round (a
canister that spawns canisters would hold cycles and controllers). The task that builds the log reads the ICRC-3 text
first: it is cited here from memory.

<a id="NET-ICP-0013"></a>**NET-ICP-0013** — **Token entries: ICRC-1 and ICRC-3, the direct and the signed entry per operation,
and no allowance.**

```text
standard:  icrc1_name, icrc1_symbol, icrc1_decimals, icrc1_fee (0), icrc1_metadata, icrc1_total_supply,
           icrc1_minting_account, icrc1_balance_of, icrc1_transfer, icrc1_supported_standards (ICRC-1, ICRC-3),
           icrc3_get_blocks, icrc3_get_tip_certificate, icrc3_supported_block_types, icrc3_get_archives (empty)
direct:    pay(from_subaccount, to, amount, meta)                            caller = the payer; meta: PayMeta
signed:    mtx_transfer, mtx_pay (meta last)                                 each with a *_check query
views:     chain_uid, registry, version, lane_nonce, payment_count, payments_of, op_block, credit_of, charges
credit:    fund(beneficiary)
registry:  register(kind, key_data, attrs, pop, pqz_pop, relayer), registration, kind_name, uas_of_kind,
           authorize, receivable, chain_uid, version, op_block, credit_of, charges, fund, icrc3_*
```

Minting is the ICRC-1 form: a transfer from the minting account, a principal fixed at `init` (none = a fixed supply
minted at `init`); a transfer to it burns. `icrc1_transfer` deduplicates as ICRC-1 specifies (`created_at_time`,
`TooOld`, `Duplicate`), read from the standard's text at the build. Pay records are CTR-MTX-0026's: with `save` a pay
entry appends `{to, amount, log block index}` under `pay_no` (`to` is the payee in the `H(to)` form of
[NET-ICP-0007](#NET-ICP-0007), an account or a UA; ICP has no block height), its storage prepaid by the caller like any new
state; `payment_count(pay_no)` and `payments_of(pay_no, offset, limit)` read them. A client that wants one payment per
`entry_ref` uses the EVM client convention unchanged ([CTR-MTX-0010](../contracts/metatx.md#CTR-MTX-0010)): it signs on
`lane = keccak256("scaas.pay.lane" ‖ entry_ref)` at nonce 0. The token derives no lane and enforces nothing; the
lane bytes are pinned by a vector row. ICRC-2 (`approve`, `transfer_from`) is not offered:
no ordinary account is ever a spender ([CTR-TOK-0001](../contracts/token-wrappers.md#CTR-TOK-0001)); it arrives with the DEX
round, a canister principal the only spender allowed. `register` is the CTR-UA-0007 form with named arguments
([CTR-UA-0036](../contracts/accounts.md#CTR-UA-0036)); this round accepts only empty `attrs`, the record type has the full
layout ([§12](#12-limitations-and-later-rounds)). Every entry is declared in the canister's Candid service
([ARCH-POS-0029](../decisions/ARCH-POS-0029.md)) and takes its argument raw, so it can charge before it decodes
([NET-ICP-0009](#NET-ICP-0009)), under a length cap and Candid's decoding quota. Simulation is two queries, since ICP runs
an update entry only in an update call and a query cannot call another canister: the token's `*_check` covers the
token's own checks (expiry, relayer, nonce, metadata, balance, credit), and the registry's `authorize` (or
`receivable`) with the same arguments covers the signature. If the first task makes `authorize` an update entry
([NET-ICP-0006](#NET-ICP-0006)), the simulation is the token's query alone and the signature is left to the update, charged
to the lane.

## 8. Relayer

Status: SPECIFIED.

<a id="NET-ICP-0014"></a>**NET-ICP-0014** — **Adapter jobs, lanes and outcomes.** `[[chains]]` key `icp-mainnet` or
`icp-local`, `network` = the raw root key in hex, `tokens` and `registry` = canister principals in text form. Jobs arrive
through the job API only (not on the mesh in this round):

- **Kinds.** An `mtx_` entry is a `ua_metatx` job, a registry write a `call` job
  ([NET-ALL-0084](README.md#NET-ALL-0084) row 16). The job carries named fields (`contract`, `function`, `args` by name, `auth`
  by name; a key, a signature or `meta` each its own `0x` hex field); the node builds the Candid arguments and rebuilds
  the digest from them; a hex bundle is refused (`HEX_ARGS_REFUSED`). The node's allow-list rows (`typed.rs`,
  `guard.rs`) equal the canister's Candid service per kind, both directions, checked by a test against the `.did` file.
- **Lane.** An ed25519 key at `m/44'/223'/0'/0'/i'` (SLIP-10, every level hardened), from the node's mnemonic
  ([NODE-LANE-0008](../node/submit-lanes.md#NODE-LANE-0008)); the lane is its self-authenticating principal. It signs ingress
  envelopes and pays nothing to the network; what it spends is its cycles credit in each configured canister, which
  `lane_balance` reports (the lowest) and the breaker meters; it holds no canister role and no token.
- **Build.** The two simulation queries of [NET-ICP-0013](#NET-ICP-0013), with the lane as caller. Whose refusal counts is
  ARCH-POS-0015's rule as it stands: the first endpoint's refusal is final and a failover endpoint's never is
  ([NET-ICP-0015](#NET-ICP-0015) (d) for certified reads). One refusal is
  not final: a nonce ahead of the lane's next nonce (another job of the same `(ua, lane)` is in flight; an ICP sender
  has no sequence to order them) is retried, by the same free queries, until the earlier of `valid_until` and the job's
  own lifetime; a nonce behind goes to `op_consumed`.
- **Submit.** One update call; the same signed envelope may go to several endpoints (the request id is the transaction
  id, `0x` + 64 hex). A lane has any number of calls in flight ([NET-ALL-0003](README.md#NET-ALL-0003): no head-of-line by
  construction; the anti-lock test still runs). A nonce-ahead refusal in a reply is retried as at build.
- **Outcome.** Every conclusion follows the evidence rule of [NET-ICP-0015](#NET-ICP-0015) and the common rule of a
  failed transaction, [NODE-LANE-0026](../node/submit-lanes.md#NODE-LANE-0026) (controller call 2026-12-26 for what
  follows the first sentence; SPECIFIED). **Mined:** a certified `request_status` of `replied` with an `Ok`, or a log
  block for the digest under a tip certificate. **A refusal** (`replied` with an `Err`, or `rejected`) is `reverted`
  only after `op_consumed` was read to a tip certified at or after the time of the certificate that showed the
  refusal. Spent: `consumed`, since an `Err` that says the nonce is spent follows a payment that went through
  ([NET-ICP-0009](#NET-ICP-0009)), and a reject says nothing of how far the call got. Unspent: `reverted`, but for a
  `rejected` whose code names a passing state of the system (`SYS_TRANSIENT`; from the interface specification by
  knowledge, read at the pinned release): that is no outcome of the operation, and a new envelope is built as for
  one that can never land. `reverted` voids nothing the subject signed: the operation stays good until its
  `valid_until`, and any caller may send it when `relayer` is empty, so a client that pays again signs on the same
  `(ua, lane, nonce)`, or after `valid_until`
  ([for a client](../node/submit-lanes.md#final-failure-client)). **`done`**
  says that the call ended and not how: a subnet may turn `replied` or `rejected` into `done` at any time, before
  `ingress_expiry` too. It is never `mined` or `reverted` by itself. The log is read to a tip certified at or after
  the time of the certificate that showed `done`: a block for the digest is `mined`; a block that spent the nonce,
  `consumed`; neither, `reverted`, with `tx_fee` unknown. **No status:** an envelope can never land once a
  `read_state` certificate whose own time is past its `ingress_expiry` shows no status for the request, **and** the
  log, searched as `op_consumed` searches it, holds no block for the digest up to a tip certified at or after the time
  of that certificate. The expiry alone is not that time: a call that began before the expiry may end after it, and a
  block written between the two would be missed and a paid job ended. Until both hold the envelope may still land. A
  call that was refused after its status was pruned looks the same (a refusal writes no block): nothing but the lane's
  credit changed, and `tx_fee` is unknown for it; the credit meter shows the charge. **An envelope that can never land
  does not end the job.** It lives at most five minutes; the subject's signed operation stays good until its
  `valid_until`, and any caller may send it when `relayer` is empty. So the job ends by the one rule of every job's
  end by time ([submit-lanes.md](../node/submit-lanes.md#expiry-deadline)): before the job's own `validUntil` a new
  envelope is built, one a pause at most (the lane's setting of NODE-LANE-0026, point 3), so that an endpoint which
  withholds a refusal's status costs the lane one envelope a pause and not one a look;
  past it the job is `dead` with `SEND_WINDOW_CLOSED` and the signed deadline named, and "expired"
  only on a certified time past the signed `valid_until`; a nonce found spent is `consumed` at any point. No end is
  taken while another envelope of the job is unsettled: each has its own request id and its own status. **No
  certificate, no outcome:** an HTTP error, or one replica's reject without a certificate, concludes nothing, since
  another endpoint may take the same envelope. A frozen canister answers no query ([NET-ICP-0011](#NET-ICP-0011)), so
  its log cannot be read: its jobs are held, never `dead`.
- **`op_consumed`.** From the log blocks under the same rule: a block for the digest, or a block that spent the same
  `(ua, lane, nonce)`. The search covers the node's whole index of the canister's log and then the blocks up to a tip
  certified at or after the time the conclusion needs, not only the blocks after the tip the node held at submission:
  a nonce that another relayer spent before that tip lies below it. The view `lane_nonce` is a plain query for the
  simulation and decides nothing.
- **Quote.** The entry's charge from `charges()`, the registry's part included, in cycles; `tx_fee` reports the credit
  debited where the reply is seen.

<a id="NET-ICP-0015"></a>**NET-ICP-0015** — **Endpoints are a list under ARCH-POS-0015 with its ICP row; a certificate proves
content, not freshness, so every negative conclusion rests on the time inside the certificate that carries the
evidence.** `rpc_urls` lists HTTPS API endpoints (boundary nodes), named, default or discovered
([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)). An endpoint answers for the configured network only if a certificate it
serves verifies under the chain profile's root key ([CLI-RPC-0003](../clients/scaas-rpc.md#CLI-RPC-0003)); on `icp-local` its
`status` root key must equal the chain profile's.

- **Certified reads** (`read_state` certificates; log blocks under a tip certificate): an operation's outcome,
  `op_consumed`, the index, the controllers and module hash of the gate and the start checks. An endpoint can withhold
  them and cannot forge them; it can serve a true but older one, and a lagging node does so without any malice. So:
  (a) a status of "unknown" counts only in a certificate whose own `/time` is past the request's `ingress_expiry`;
  (b) "no block" counts only when read from the blocks themselves, the node's whole index of the canister's log and
  then on to a tip certificate whose own `/time` is at or after the time the conclusion needs, never from `op_block`;
  that time is the `/time` of the certificate that carried the status the conclusion starts from (a refusal, `done`,
  or no status), never the envelope's `ingress_expiry` alone; (c) a second `h` of the index
  is closed for a canister only by a tip certificate whose own `/time` is past `h`; (d) as on EVM, a failover
  endpoint whose certified time is behind the newest the first endpoint served is a transport error for that read (it
  passes once its time has moved on; (a) to (c) carry the safety).
- **Plain queries** (signed by one node of the subnet): the simulation, the quote, `canister_info` of
  [NET-ICP-0002](#NET-ICP-0002), `canister_status` of the gate, the start check and the funding watch (default failover; with the agreement option
  on, only the named fields are compared: the settings and the status), SDK balance reads. Uncertified; failover by
  default, the agreement option available ([CLI-RPC-0005](../clients/scaas-rpc.md#CLI-RPC-0005)): ICP gives a read no block
  hash, so there a strict majority must return the same reply bytes, else the read is refused (owner 2026-12-03,
  [NET-ICP-0020](#NET-ICP-0020)).
- **The ICP row of ARCH-POS-0015** (owner 2026-12-03, [NET-ICP-0020](#NET-ICP-0020)): a read verified under the root key
  whose certificate is fresh counts as the agreement option, and a discovered endpoint may serve a read that feeds a
  decryption under it. Fresh: the certificate's own `/time` is no more than 5 minutes (the ingress window) behind the
  reader's clock, and (d) holds. No read of this round feeds a decryption; the row binds from `zether-icp` and
  `pqz-icp`.
- **Certificate verification** is cryptographic code (UNAUDITED) with these required properties: a subnet delegation's
  own certificate verifies under the root key (two BLS12-381 signature checks when a delegation is present, one
  without); the canister id lies inside the delegation's canister ranges; the two domain separators (state root,
  request) are the specification's; a pruned node of the hash tree is "unknown", never "absent"; `/time` is read under
  the rule above; length and depth are bounded before decoding ([CLI-RPC-0007](../clients/scaas-rpc.md#CLI-RPC-0007): CBOR,
  hash trees, Candid). One positive vector per certificate shape and one negative per property; the task reads the
  specification's current text first.

Writes send the same signed envelope to one or more endpoints. An answer that carries no certificate (an HTTP error,
a single replica's reject) is no evidence of an outcome ([NET-ICP-0014](#NET-ICP-0014)).

## 9. Finality and events

Status: SPECIFIED.

<a id="NET-ICP-0016"></a>**NET-ICP-0016** — **Final = certified; the adapter's height is the certified time in seconds.** A
certified answer is signed by the subnet's threshold key and is never reverted, so finality is instant (depth 0). ICP
exposes no chain-wide block height, and each canister has its own log, so the adapter's height `h` is a second of
certified time: `final_head` = the lowest, over the configured canisters, of the `/time` inside each one's newest tip
certificate, minus one second ([NET-ICP-0015](#NET-ICP-0015) (c): a second is closed by the log's own certificate, never by
another read's time); the events of `[from, to]` are the log blocks whose timestamp falls in that range, per canister in
block order; `block_hash(h)` = `sha256("scaas.icp.head.v1" ‖ u64 h ‖ for each configured canister by principal: P(id) ‖
u64 count ‖ tip hash)` over the blocks at or before `h`. Event rows carry the canister, the log block's index
(`log_index`) and hash (the transaction hash of the row), and the entry's `digest`; addresses are principals in text form,
UA ids `0x` + 64 hex. The quorum rule of [NODE-IDX-0001](../node/indexer-feeds.md#NODE-IDX-0001) applies as written to the
list of endpoints.

## 10. Clients and vectors

Status: SPECIFIED for `ua-rs`, `clientkeys`, the SDK chain profile and the vectors; PLANNED where marked; BUILT: the `icp`
rows of `chain_uid.json` and the `icp-principal` rows of `kinds.json`, read by every reader of those files.

<a id="NET-ICP-0017"></a>**NET-ICP-0017** — **Clients sign the fixed layout with the shared vectors; `ua-rs` takes no ICP
library.** `clientkeys` (the byte reference) and `ua-rs` feature `fam-icp` build the `MetaTransfer` layout and the digest of [NET-ICP-0007](#NET-ICP-0007), the principal text form and the `icp-principal` id, and sign `ua_msg` with the
existing kinds; `metaPayId` is the v3 function both already have; none of that needs Candid. The ingress envelope, the request id and the Candid arguments are built in
this round by the node only (through its `scaas-rpc` client); `ua-rs` gets them, hand-written as it writes Soroban's XDR,
with the SDK's self-relay slice, PLANNED. Vectors: `smartcontracts/icp/vectors/icp-vectors.json` from the family vector
generator, read by the canisters' tests, the node, `clientkeys` and `ua-rs`. Its Candid bytes come from the `candid`
crate and its principal and request-id rows from the reference agent's types (`ic-agent`), both pinned
([NET-ICP-0018](#NET-ICP-0018)) and used by the generator only,
so no hand-written encoder is checked against itself. Layout and digest rows use the `icp-kat` word of
[NET-ICP-0004](#NET-ICP-0004) as `network` (a PocketIC instance has a fresh root key, so canister tests compute the word at
run time and no digest of a run is a pinned vector). Rows include a non-zero unbound `relayer`, a non-default `to`
subaccount, `H(to)` of each tag, the refused principals of [NET-ICP-0005](#NET-ICP-0005), and for each positive row its
refusal by the other entry; the pay commitment reads the shared `paymeta.json` v3 rows. Also the `icp` rows of `chain_uid.json` and the `icp-principal` row of `kinds.json`. SDK:
`FamilyParams::Icp { root_key }` (hex, exactly 96 bytes), the chain profile check at `Sdk::open` by a certificate under
that key, balance reads (plain queries, [NET-ICP-0015](#NET-ICP-0015)); SDK writes, self-relay and the native ICP coin are
PLANNED with the family's SDK slice ([chain-support.md](chain-support.md)). Which Candid and agent libraries the node and
`scaas-rpc` take is decided after the first task's numbers ([NET-ICP-0020](#NET-ICP-0020)).

## 11. Toolchain, local network, test order

Status: SPECIFIED.

<a id="NET-ICP-0018"></a>**NET-ICP-0018** — **Pins and test order.** Canisters are Rust 1.100.1 for `wasm32-unknown-unknown`
on `ic-cdk` 0.20.3 with `candid` 0.10.41 and `ic-stable-structures` 0.7.2 (records and the log in stable memory, 500 GiB
per canister; the 4 GiB wasm heap holds only caches); built by `smartcontracts/scripts/build.sh icp`. Local network:
PocketIC server 16.1.0 with the `pocket-ic` crate 16.1.0, the server binary fetched and checked by hash, run through
`scripts/capped`; no `dfx`. The vector generator alone takes `ic-agent` (0.50.0 once it is 14 days old, else 0.49.3). Order: unit tests, then PocketIC (two subnets, so a token and the registry are tested across
subnets; its HTTP gateway for the node's end-to-end run), then the public network. ICP has no public test network, so the
public run is test-only canisters on a 13-node mainnet application subnet, paid in real cycles (approved by the owner
2026-12-03, [NET-ICP-0020](#NET-ICP-0020)); it is the round's last step and nothing waits for it. Versions were read on 2026-12-03 and are re-checked against
[ARCH-POS-0030](../decisions/ARCH-POS-0030.md) when the plan is written.

## 12. Limitations and later rounds

Status: PLANNED, each row with its reason.

<a id="NET-ICP-0019"></a>**NET-ICP-0019** — **What `ua-icp` leaves out, and what is already known about it.**

| Item | Round | Reason, and the measured fit |
|---|---|---|
| KEM records, PQZ attributes stored unproven, the `checked` mark | `ua-portable-icp` | the order Soroban took; the record layout is final from the first build, and every byte stays in state |
| Relay fee ([CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027)) | the step after `ua-icp` | the payment and a wrapped entry of the same token fit one message; a target in another canister needs an escrow, as on NEAR |
| Key and recovery operations, mandate, DEX, ICRC-2 for canister spenders, service pull ([NET-ALL-0085](README.md#NET-ALL-0085)) with `mtx_execute_transfer` | the step after `ua-icp` | two tokens are two canisters: a DEX is asynchronous, as on NEAR; these bring the first `MetaCall` entries |
| Classical Zether | `zether-icp` | BLS12-381 runs in wasm (no host function); to be measured; never lumped with PQZ |
| PQZ | `pqz-icp` | the lattice verifier's raw wasm count at `n2304-kmax4096` is 5.53 billion instructions cold and 1.06 billion warm for a TRANSFER, 0.138 and 0.026 of an update call's 40 billion (0.117 to 0.157 across the four sets); a canister's heap persists, so the caches (about 10.4 MB) are built once; a proof of about 66 KB fits the 2 MiB ingress limit. ESTIMATE: no ICP runtime ran it, and ICP weighs some instructions above 1. Ciphertexts stay in state, so the round brings its own durability ruling ([NET-ICP-0020](#NET-ICP-0020)) |
| Token creation by users, a factory | later | [NET-ICP-0003](#NET-ICP-0003) |
| Readable consent text for native wallets (ICRC-21) | later | native wallets call direct entries; SCaaS clients show their own fields |
| The mesh | later | job API only, as NEAR and Algorand began |
| Threshold signatures, HTTPS outcalls, timers | not used | a canister never signs for a subject and holds no key; nothing here needs a timer |
