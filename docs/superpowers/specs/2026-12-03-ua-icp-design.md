# Internet Computer (ICP): the UA base and the token family (`ua-icp`): design

**Status:** ruled by the owner 2026-12-03 (all eleven recommendations of §15 accepted; decisions
[NET-ICP-0020](../../decisions.md#net-icp-0020--icp-the-owners-rulings-of-2026-12-03-on-the-ua-icp-design)), after two
reviews and their verifications ([ARCH-POS-0037](../../decisions.md#ARCH-POS-0037)): four P1 and fifteen P2 rows fixed by
narrowing or removing. Not committed, nothing built. Written by the spec
writer ([ARCH-POS-0036](../../decisions.md#ARCH-POS-0036)) on the owner's word of 2026-12-03: write the ICP spec in
parallel; scope = the UA base and the token family, as the first round of every other family; classical Zether and PQZ on
ICP are later rounds, as on Soroban. Every choice below marked **spec writer** stands inside the owner's rulings of §15; a
choice an owner ruling decides cites the ruling. The normative text is
[networks/icp.md](../../networks/icp.md) (rules NET-ICP-0001 to NET-ICP-0020, all SPECIFIED or PLANNED); this file holds the
options weighed, the reasons, the tasks, the tests, the owner's rulings and the sources. A review of this spec follows the
skill `scaas-review` and [review.md](../../review.md); the plan follows, the owner having answered §15.

**What the round is.** `ua-icp` is ICP's UA family round ([NET-ALL-0084](../../networks/README.md#NET-ALL-0084)). ICP has no
SCaaS code yet, so the round also brings the family's first token, as NEAR's and Algorand's first round did. Later
rounds, by the names of NET-ALL-0084: `ua-portable-icp`, `zether-icp`, and a PQZ round `pqz-icp`.

**Inputs.** [AGENTS.md](../../../AGENTS.md) (the rules that do not bend); [networks/README](../../networks/README.md)
(NET-ALL-0001 to -0004, -0020 to -0029, -0084); [accounts.md](../../contracts/accounts.md) (CTR-UA-0002, -0007, -0011, -0012, -0015, -0023, -0029,
-0033, -0035, -0036); [metatx.md](../../contracts/metatx.md) (CTR-MTX-0003, -0004, -0026, -0027, -0029); the node docs
([job-api](../../node/job-api.md), [submit-lanes](../../node/submit-lanes.md), [gateway](../../node/gateway.md),
[store](../../node/store.md)) and the adapter trait `ChainAdapter` (`scaas-node/src/adapter.rs`); the `chain_uid` spec
[2026-12-02-chain-uid-derived.md](2026-12-02-chain-uid-derived.md) §9; [key-schemes.md](../../networks/key-schemes.md);
the specs this one is modelled on, [2026-10-30-ua-soroban-design.md](2026-10-30-ua-soroban-design.md) and
[2026-10-28-near-algorand-design.md](2026-10-28-near-algorand-design.md); the research note
[2026-12-03-soroban-pqz-measure.md](../../research/2026-12-03-soroban-pqz-measure.md) §5 (the ICP estimates, fees and
durability). ICP facts were read on the web on 2026-12-03 (§16); a figure that could not be confirmed says so.

## 0. Decisions

Rows I1 to I21 answer the checklist of NET-ALL-0084 in its order; I22 to I30 are ICP's own. Each row: the options weighed,
the choice and why, the cost if it is wrong, who decided.

| # | Decision | Options | Choice and why | Cost if wrong | Who |
|---|---|---|---|---|---|
| I1 | Where the records live | (a) a stand-alone registry canister; (b) key records per token (NEAR: reading another contract is asynchronous there, and it is on ICP too); (c) no registry, a lazy open (a derived id commits to its key data, so a token could verify without one) | **(a)** `ua_registry`, one per network deployment. The shared answer asks for one registry per chain with chain-wide `keyHash` uniqueness; (b) repeats PQ keys of up to 2.6 KB (and 16.8 KB `bls12381-multi` records) in every token at ICP's per-second storage price; (c) cannot hold the UA-8 records or the "can spend here" rule. The price of (a) is one asynchronous call per signed entry (I23) | a slower hot path (one more round, more across subnets); (b) would be a token redesign | spec writer |
| I2 | Registration form | — | the portable `register(kind, key_data, attrs, pop, pqz_pop, relayer)` on the CTR-UA-0007 digests, named arguments (CTR-UA-0036), `kind_name` (CTR-UA-0035), from the first build; `ua-icp` accepts only empty `attrs`, the record type has the full layout (as Soroban's S2) | none found | owner (UA-8 P1, P2); split spec writer |
| I3 | Kinds of the first generation | (a) classical first, PQ later (Soroban's S3); (b) every kind `scaas-ua` verifies, at once | **(b)**: `0x0100`–`0x0108`, `0x0110`–`0x0113`, `0x0120`, `0x0121`, `0x0130`–`0x0135`. ARCH-POS-0018 (owner 2026-11-19, after Soroban's S3) forbids a round from disabling a kind, and ICP's limits are far above Soroban's: 40 billion instructions for `register` (an update entry), 5 billion for `authorize` (a query entry, which a calling canister runs under the query limit [S14]). `0x0141` only with a Zether token (row 13 of the checklist). T0 measures every kind against both; a kind whose `authorize` fits 40 billion and not 5 makes `authorize` an update entry; one over 40 billion goes to the owner with numbers | a kind found over the limit at T0 waits for the owner | owner (ARCH-POS-0018); list spec writer |
| I4 | PQ verifier | host function (none on ICP); pure Rust in wasm | **pure Rust in wasm, the `scaas-ua` verifiers** (`ml-dsa` 0.1.2, `slh-dsa`, `falcon-rs` round 3 with `fpemu`, no float instructions needed). Instruction cost: not known for ICP; the research note assumed about 10 million for a classical check; a third-party figure for ML-DSA-65 on Soroban's wasm is 77.5 million; T0 measures all | a kind over 5 billion makes `authorize` an update entry (one more state-changing message per operation) | spec writer |
| I5 | SDK, toolchain, network pins | — | Rust 1.100.1, `wasm32-unknown-unknown`; `ic-cdk` 0.20.3 (2026-09-15); `candid` 0.10.41 (2026-11-19); `ic-stable-structures` 0.7.2 (2025-09-22); PocketIC server and crate 16.1.0 (2026-10-08). `ic-agent` 0.50.0 (2026-11-20) is 13 days old today: the plan takes it once it is 14 days old (ARCH-POS-0030), else 0.49.3 | a pin moves before the plan | spec writer |
| I6 | UA ledger in tokens | (a) a separate `ua → balance` map with `ua_*` views (EVM, Soroban); (b) a `Holder` enum in every entry (NEAR); (c) the ICRC-1 account `(token canister, subaccount = UA id)` | **(c)**. ICRC-1 accounts already are `(principal, 32-byte subaccount)`; a canister principal cannot send ingress, so no key signs for those accounts; standard tooling reads the balance and the log; the supply needs no pool correction; a native transfer to the account credits the UA instead of burning (NET-ALL-0012). Display stays the URN (NET-ALL-0021) | none found; (a) is the fallback | spec writer |
| I7 | Replay protection | (a) lanes never pruned; (b) lanes pruned after the horizon | **(a)** `(ua, lane) → next nonce`, kept for good, their storage prepaid by the writer (I25); a payment on any lane of its payer, the rule every family takes in its round; the lane nonce is the only replay guard and a payment id may be paid many times (CTR-MTX-0031; an earlier draft's pay-once `(payer, pay_ref)` rule contradicted it and is gone). NET-ALL-0001 holds by construction | storage grows with lanes; (b) is a later optimisation | spec writer |
| I8 | Relayer binding | — | `relayer` empty = any caller; else it equals the caller the IC authenticated (the ingress sender or a calling canister). The fee in the token may be 0 on every entry | none found | shared answer (owner) |
| I9 | Who may receive | — | only a UA the registry says can spend on this network (`receivable`: registered, kind enabled, `pop` checked, an `msig` with enough verifiable weight); a transfer to a UA account asks the registry first (I23) | — | shared answer (owner) |
| I10 | `msig` members | derived kinds only; plus the native `icp-principal` | **the enabled derived kinds, plus `icp-principal`**, which authorises by being the caller of the entry (NEAR's predecessor rule); the stored-signature rule (minimal, `T ≥ N`) as CTR-UA-0007 | a native member must submit the call itself | spec writer |
| I11 | Storage, expiry, archival | wasm heap (4 GiB, persists while nothing upgrades) / stable memory (500 GiB) | **stable memory** for records, balances, lanes and the log (`ic-stable-structures`); the heap for caches. Nothing expires and nothing is archived; a `bls12381-multi` record (about 12.6 KB of key data) is far below every limit. ICP's "rent" is the cycles rule, I25 | — | spec writer |
| I12 | Who pays fees and storage | (a) the canister, funded by its operator, with an ICRC-1 token fee to the operator; (b) the caller, from prepaid cycles credit in the canister | **(b)**, §6. It is the shared answer (the relayer pays; users and UAs need no native coin) made to hold on a reverse-gas chain: honest use and stored bytes pay for themselves, the registry's part included. Neither option stops someone from burning a canister's liquid cycles, and one path is free under both (§6) | (a) is simpler | owner 2026-12-03 (Q2); mechanism spec writer |
| I13 | Classical Zether | — | its own later round, `zether-icp`; PLANNED; kind `0x0141` disabled until then | — | owner 2026-12-03 |
| I14 | PQZ | — | its own later round, `pqz-icp`; PLANNED with the measured fit (§12); until `ua-portable-icp` no PQZ attribute is stored at all, and no PQZ ciphertext exists on ICP, so the never-lose rule is met vacuously in this round | — | owner 2026-12-03 |
| I15 | Code authority | — | a key account signs with its own key. ICP's ways to hand authority to code: a controller (removed, I22), an ingress delegation chain (the IC checks it and shows the canister only the delegating principal; a native holder's own choice, as a session key anywhere), a canister signature (a principal that *is* code: it is a canister-held account, never a key account's delegate). A UA is a key, never code. NET-ALL-0083 gains no ICP analogue | — | owner (D1–D5, 2026-10-30) |
| I16 | Node job kinds | — | `ua_metatx` for the `mtx_` entries, `call` for registry writes | — | shared answer |
| I17 | Upgrade and admin | (a) no controller; (b) a "blackhole" canister as controller (publishes the status); (c) a controller canister with one fixed rule (for example, only raising the freezing threshold) | **(a)**, with `status_visibility = public` so (b)'s only benefit is had without it, the upgrade trap and the three-row history check (§3). (c) is code that must itself be immutable and reviewed; nothing in this round needs it | a setting can never change; see Q4 | spec writer; CTR-GEN-0002, CTR-UA-0015 (owner) |
| I18 | Test order | — | unit tests, PocketIC, then the public network, which on ICP is mainnet (no public test network exists); last step, blocks nothing | — | owner 2026-10-29 pattern; Q5 |
| I19 | Order inside the round | — | §13: one branch `ua-icp` from `dev`; T0 (measurements) gates the rest | — | spec writer |
| I20 | Explicit parameters | — | Candid records with named, typed fields per entry; one entry per operation; a key, a signature, a proof or `meta` each its own `blob`; node JSON the same names; no packed bytes | — | owner 2026-10-31 |
| I21 | Signed entries per operation | — | a direct entry (the caller is the native holder) and one `mtx_` entry (derived ids); natives never sign an `mtx_` entry: a native call costs the caller no ICP, so a native holder needs no relayer, and a key that wants one uses its derived id | — | NET-ALL-0028 (owner) |
| I22 | Canister model and immutability | — | two canisters, `ua_registry` and `token`; no controller; a module that traps on upgrade; a history of exactly creation, one install, controllers emptied; a deploy gate on certified state plus that history; a release is a module hash; no factory (§3) | a deploy mistake is permanent: the gate dry-runs on PocketIC first | spec writer |
| I23 | The asynchronous registry call | (a) verify in the token from key data sent with the call, no call; (b) one call to the registry before any state change | **(b)**, §5: check the caller's credit, debit, decode, debit the signature part, call `authorize` with the registry's share of the charge attached, then every check and every effect in the reply's one message. (a) cannot enforce registration or `msig` membership | a registry on another subnet adds seconds; a stalled registry stalls derived-UA entries (fail closed) | spec writer |
| I24 | The signed bytes | Candid bytes / a fixed layout | **a fixed layout hashed with SHA-256**, `MetaCall` and `MetaTransfer` of NET-ALL-0026 from the first build (no `MetaOp` v1: that form is transitional and ICP has nothing built on it). Candid's binary form is not unique per value, and signing needs no Candid library this way | none found | owner (NET-ALL-0026); encoding spec writer |
| I25 | Durability | §7 | prepaid state (20 years), a freezing threshold of 2 years, public top-up, public status, a node watch | a threshold found too low cannot be raised | owner 2026-12-03 (Q1) |
| I26 | `chain_uid` | identity = the root key / the NNS subnet id / a network label | **the raw 96-byte root key**, label `icp`; the canister derives the word in `init` and binds it in every payload (§4) | none found | owner (2026-12-02 formula); identity spec writer |
| I27 | Events and index | request status only / a certified log per canister | **an ICRC-3 log per canister, tip certified**; the adapter's height is certified time in seconds (§9) | the height mapping is new: the node task confirms it against the indexer's rules first | spec writer |
| I28 | Libraries | §10 | `ua-rs`: none, hand-written `fam-icp`; canisters: `ic-cdk`, `candid`, `ic-stable-structures`, `scaas-ua`; node and `scaas-rpc`: decided after T0's numbers (Q6, owner 2026-12-03) | — | owner 2026-11-22 (no chain libraries in `ua-rs` without the owner's word) |
| I29 | Scope beside the token | the full set at once (NEAR) / the token first | **the token first**: relay fee, mandate, DEX and service pull are the step after (§12): on ICP two canisters never share a message, so each needs its own escrow design | a relayer has no token fee until then (sponsorship policy only); Q8 | owner 2026-12-03 (scope); order spec writer |
| I30 | The on-chain verifier's source | a new crate under `smartcontracts/icp/` / link `scaas-ua` | **link `scaas-ua`** with `default-features = false, features = ["pq"]` (the crate's verify-only layer; its default features bring the wallet, Zether, PQZ and `getrandom`, which a canister must not link): its `verify`, `validate_key_data` and `ua_portable` digests already serve `ua-rs` and the node; one implementation to review; a fix of a verifier bug lands in every user at once | `clients/ua-rs` becomes contract code: its changes need the canisters' tests; Q9 | spec writer |

## 1. Scope and non-goals

**In scope.** `smartcontracts/icp/` (a cargo workspace: `ua-registry`, `token`, `common`); the rules of
[icp.md](../../networks/icp.md); the node adapter `scaas-node/src/adapters/icp.rs` and its `scaas-rpc` family client;
`clientkeys` and `ua-rs` `fam-icp`; the SDK chain profile and balance reads; vectors; PocketIC tests and the node's
end-to-end run; deploy and gate scripts; docs.

**Not in scope** (PLANNED, [NET-ICP-0019](../../networks/icp.md#NET-ICP-0019)): KEM and PQZ attribute records
(`ua-portable-icp`); relay fee, mandate, DEX, ICRC-2, service pull; classical Zether (`zether-icp`); PQZ (`pqz-icp`); a
factory; the mesh; the asset suite, wrappers, the tender; SDK writes, self-relay and the native ICP coin (the family's SDK
slice); a public deployment (the owner's word).

## 2. ICP in ten facts the design rests on

1. **Reverse gas.** The canister pays for execution, ingress and storage in cycles (1 trillion cycles = 1 XDR); the
   sender pays nothing and needs no account [S2]. A canister called by another canister pays for its own execution;
   the calling canister pays only for the call [S2].
2. **Limits.** 40 billion instructions per update call, 5 billion per query (also when a canister calls a query
   entry, which then runs replicated and may accept cycles [S14, S15]), 200 million per `inspect_message`; ingress
   payload 2 MiB; module 100 MiB with a 12 MiB code section; wasm heap 4 GiB, stable memory 500 GiB [S1].
3. **Storage is rent.** 317,500 cycles per GiB per second on a 13-node subnet [S2]; below the freezing threshold a
   canister rejects update calls and queries alike (replica source [S13]; the guide [S4] says queries succeed and is
   wrong or out of date); at zero the code and the state are deleted, irreversibly; any canister may top up another
   [S3, S4].
4. **Controllers.** A canister's controllers install code, change settings and can upload and load a snapshot of its
   memory, whose content is not checked [S16]; a canister with none is immutable [S3]. `canister_info` reports every
   change of code, memory and controllers ever made, to anyone, as a plain query [S16].
5. **Callers.** The IC authenticates an ingress sender (a self-authenticating principal, 29 bytes ending `0x02`, or the
   anonymous principal `0x04`) and gives the canister only the caller's principal; canister ids are opaque principals
   [S5].
6. **No host cryptography.** A canister has no signature-verification call; threshold signing exists (the canister
   *signs*, at about 26 billion cycles per signature on the production key [S2]) and is not used here.
7. **Asynchronous calls.** A call to another canister returns in a later message; state written before it is kept
   [S6].
8. **Certified state.** A subnet signs its state tree with a threshold BLS key that chains to the network's root key;
   `read_state` serves certificates for a call's status, a canister's controllers and module hash, and 32 bytes of
   certified data per canister [S5, S6]. A plain query is signed by one node only [S7].
9. **Time, not height.** A canister reads the subnet's time (nanoseconds, never decreasing); no block height is exposed
   [S6]. An ingress message expires at most 5 minutes after it is made [S1, S7].
10. **No public test network.** The docs list none [S8]; tests run on PocketIC, a deterministic local IC [S9].

## 3. Canister model, immutability, releases (NET-ICP-0002, NET-ICP-0003)

**Canisters.** `ua_registry` and `token`; `common` is a library crate (the `MetaCall` / `MetaTransfer` layout and
verification glue of NET-ALL-0027, the credit ledger, the log). A token binds its registry's principal at `init`; none =
the UA ledger is off, as EVM's registry 0.

**Deploy run** (one script, `smartcontracts/scripts/deploy.sh icp`, PocketIC first):

```mermaid
flowchart LR
    A["create_canister<br/>controllers = deployer<br/>freezing_threshold, status and log visibility public,<br/>reserved_cycles_limit"] --> B["install_code mode install<br/>release wasm, init arguments"]
    B --> C["fund the module's prepaid storage<br/>and the lanes' credit"]
    C --> D["update_settings<br/>controllers = empty"]
    D --> E["gate: certified controllers empty and<br/>module_hash = release; canister_info history =<br/>creation, one install (args_hash), controllers emptied;<br/>chain_uid, registry, settings"]
```

- **No upgrade into a release.** Each module exports `canister_post_upgrade` and traps there. Without it a deployer
  could install other code, write balances into stable memory, then upgrade into the release and drop the controller.
  The trap closes that path under the certified module hash, and only that path.
- **The history.** A controller can also upload a snapshot (wasm memory, stable memory, globals, certified data) and
  load it behind the release's module hash; no hook runs on a load [S16] (T0 confirms on PocketIC). So the gate and the
  node read `canister_info(id, 20)` and require `total_num_changes == 3` and the rows, in order: `creation`;
  `code_deployment { mode = install, module_hash = release, args_hash = the book's }`; `controllers_change { [] }`.
  Every change of code or memory is a recorded row, at least 20 rows are kept, the count covers all ever made, and
  settings changes are not rows, so the deploy run's `update_settings` calls do not disturb it; with the controllers
  empty the three rows stay three. The read is a query signed by one node, not a certificate; the residual is a lying
  node colluding with the deployer. A snapshot left behind cannot be loaded by anyone once the controllers are empty.
- **`init` arguments** (the charge schedule, `ENDOWMENT_YEARS`, the minting account, the supply, the registry) are
  outside the module hash; the `args_hash` of the install row is compared with the hash of the arguments in the
  deployments book. The schedule is an argument, not a module constant, because 13-node and 34-node prices differ 2.6
  times [S2].
- **Settings are final.** `freezing_threshold` (I25), `status_visibility` and `log_visibility` public,
  `reserved_cycles_limit` (cycles the subnet may move to a reserve when a canister allocates storage on a subnet above 750
  GiB of use; default 5 trillion; a value too low makes later writes fail, and it can never be raised: T0 fixes a
  generous value), default `wasm_memory_limit`, no compute or memory allocation.
- **The gate** reads `/canister/<id>/controllers` and `/canister/<id>/module_hash` by a certified `read_state`, the
  history by `canister_info` (a null `args_hash` fails; the `creation` row's `environment_variables_hash` is null),
  the settings and the status `running` by `canister_status` (public; a controller's stop is no history row and
  would be final), and the canister's own views, among them that the token's `charges()` covers the registry's for
  every kind. It fails the run on any difference; its negative tests: controller kept; another module hash; other
  `init` arguments; state loaded from an uploaded snapshot; a stopped canister; a settings difference; a token
  schedule below the registry's; a wrong `chain_uid`.
- **Releases.** Reproducible build (a container image pinned by digest, `--memory` capped); the module is installed
  in chunks (it is above the 2 MiB ingress limit) and not gzipped, so `module_hash` is the SHA-256 of the built wasm;
  `releases.json` rows
  `{name, version, module_hash, candid_hash, pins}`; the module carries its name and version in a public custom section
  (`icp:public scaas:release`), served certified as canister metadata. No built wasm on GitHub (ARCH-POS-0027): the hash
  and the build script are published.
- **No factory** (reasons in NET-ICP-0003). Cost: a token is deployed by an operator's script, not by a user's call.

## 4. Network identity (NET-ICP-0004)

`identity` = the raw root key, 96 bytes; label `icp`; width 96 in `FAMILY_WIDTH` (`deploybook.py`) and in
`scaas_ua::chain_uid_family`. The canister reads the DER key once in `init` (the call traps outside replicated
execution, so not in a query), checks the 37-byte prefix
`308182301d060d2b0601040182dc7c0503010201060c2b0601040182dc7c05030201036100`, hashes the rest, stores the word.

Why the root key and not something else: the NNS subnet id and any label are names an operator could repeat; the root
key is what every certificate of the network is verified against, so an endpoint that serves a valid certificate under it
*is* that network. It does not change when the NNS subnet's membership changes (the key is re-shared, not replaced).

**KAT plan** (rows for the `family` section of `chain_uid.json`; computed by the spec writer with `eth.py`'s Keccak and
`hashlib`, after reproducing the `solana` known answer as a positive control; a review recomputes them independently):

| Row | `identity` | `genesisHash` | `chain_uid` |
|---|---|---|---|
| `icp-kat` | `00 01 … 5f` (96 B) | `0x12e8297657f3cb6e07762c144fa6caecf3ca7140cfb4986f24a891e55f825eab` | `0x43e80763a206b8099f4aed2013daba0e6345d3c5fabc463144198701e56c459f` |
| `icp-mainnet` | `814c0e6ec71fab583b08bd81373c255c3c371b2e84863c98a4f1e08b74235d14fb5d9c0cd546d9685f913a0c0b2cc5341583bf4b4392e467db96d65b9bb4cb717112f8472e0d5a4d14505ffd7484b01291091c5f87b98883463f98091a0baaae` (source: `ic-agent` `IC_ROOT_KEY` [S10], read 2026-12-03) | `0x3bd2c4486c0308fb639272bac07b0eb996f27b6d931c62e6cb62d46ee1c7f6e2` | `0xf91d7be57eda22e9e8f729808222c6e76b637f5fec586b29a8d28979157b0a00` |

Negative rows: `der-as-identity` (the 133-byte DER form: `CHAIN_UID_IDENTITY_WIDTH`), `other-family` (the `icp-kat`
identity's first 32 bytes under `solana` against the `icp` word), `no-label`, `label-upper-case` (`ICP`:
`CHAIN_UID_FAMILY_UNKNOWN`). The base readers' literal count of rows that are not theirs moves with the new rows.

`FamilyParams::Icp { root_key }` (hex of the raw key; `fits`: exactly 96 bytes). The SDK's check at `Sdk::open`: fetch a
`read_state` certificate of `/time` and verify it under `root_key` (through the subnet delegation); on `icp-local` also
`status.root_key` = the profile's. The node derives no non-EVM word today; with ICP it must at least compare each
canister's `chain_uid()` with the chain row (start check, with NET-ICP-0002's); T8 adds that, and T12 writes it into
`store.md` and `gateway.md`. If a network's root key were ever replaced, that is a new chain and a new chain profile.

## 5. Holders, payload, replay, the registry call (NET-ICP-0005 to NET-ICP-0009)

- **Accounts.** Native: `(principal, subaccount)`. UA: `(token, ua)`; `icrc1_transfer` with `to.owner == token`: a zero
  or absent subaccount is refused, else one `receivable` call to the registry before the credit. Burn and mint are the
  ICRC-1 minting-account forms.
- **Native kind `icp-principal`.** One more row of `kinds.json`, `ua-rs` `KINDS`, `clientkeys` and EVM's `UAKinds`
  (bytecode changes, so the SCaaS testnet's registry learns it at its next reset, as with NEAR's `0x0017`; T1 runs the
  EVM gates that go with it: the size gate, the pins, every forge directory at the default set and the set-sensitive
  tests at the other three). Needed for an `msig` member reference and for the URN of a native holder; Q7. The empty
  principal (its id would be the zero word, and `P(relayer)` of length 0 means "no relayer") and the anonymous
  principal are refused everywhere.
- **Layouts.** [NET-ICP-0007](../../networks/icp.md#NET-ICP-0007). The purpose tag is the one EVM's `UAMetaTransfer` path uses
  ([CTR-UA-0012](../../contracts/accounts.md#CTR-UA-0012)), unchanged. Both entries of this round sign a `MetaTransfer`, and
  `entry_ref` separates them (0 for `mtx_transfer`; `metaPayId(meta)` for `mtx_pay`, `meta: PayMeta` last, CTR-MTX-0026):
  without that a relayer could settle a payment and drop the metadata its payer signed for. `metaPayId` is the EVM's
  v3 form byte for byte (`scaas.pay.meta.v3`, keccak256, `PayMeta` a named Candid record, the shared `paymeta.json`
  v3 rows): `ua-icp` is ICP's own round and I24 takes no transitional form, so the v1 two-argument form an earlier
  draft wrote was wrong. The pay records and the views `payment_count` / `payments_of` come with it; a record's third
  field is the log block's index. No `mtx_pay_meta` and no `mtx_execute_transfer`: the first is CTR-MTX-0026's one
  entry; the second is not needed (`mtx_transfer` and `mtx_pay` cover a transfer and a payment, token fee 0) and
  leaving it out means no signature made for `mtx_pay` can land without its metadata; it arrives with the service
  pull. `MetaCall`'s `args_hash` layouts are fixed with the entries that
  first use it (same primitives: `P`, `H`, `L`, big-endian integers, `u32 length ‖ bytes` for a blob).
- **Entry flow** (`mtx_pay`): the caller's attached cycles or credit cover the entry's maximum charge → debit it (from
  the raw argument's length) → decode under caps (a failed decode is a named error, never a trap, so the debit stays;
  entries therefore take their argument raw) → debit the signature part, `PER_SIG[kind] × members`, now known (credit
  too low is a named error, the first debit stays) → `registry.authorize(ua, kind, purpose, digest, signature,
  caller)` with the registry's share attached (a call that cannot be made is a named error that keeps the base and
  byte part and returns the rest) → in the reply: authorised; `valid_until`; `relayer`; lane nonce; the metadata's
  shape and commitment; balance; debit and credit; the pay record if `save`; append the log block; certify the tip;
  return the unused state prepayment and the cycles the registry did not accept to the caller's credit; reply. A trap in the reply's message changes
  nothing but the charge already taken.
- **The registry is paid.** On ICP the callee pays its own execution [S2]. Unpaid, a registry deployed with 7.29 T
  cycles has 6.56 T liquid and freezes after 262,000 to 437,000 ed25519 `authorize` calls (15 to 25 M cycles each; 26
  to 44 days at 10,000 operations a day over all tokens), about 80,000 at an ML-DSA-65 cost of 77.5 M, and with it
  every derived-UA operation of the network. So `authorize` and `receivable` are charged entries: the token attaches
  the registry's part of what it already debited; the registry checks its base before the decode and the kind's rate
  after it, and accepts exactly that (allowed and kept in a replicated query [S15]; T0 confirms). The cycles calls
  exist in replicated execution only [S18], so the charge applies there only: called directly as a query (the node's
  simulation) the two entries make no cycles call and charge nothing. Query entries take attached cycles only (a
  credit debit in a query would not persist); plain views are not charged. The caller's price does not change.
- **Simulation.** A query cannot call another canister, so `*_check` covers the token's own checks and the node asks
  the registry's `authorize` (a query entry) itself, with the same arguments. If T0 makes `authorize` an update
  entry, the simulation is the token's query alone and the signature is left to the update, charged to the lane.
- **Reentrancy.** Nothing but the charge is written before the call, so no partial state exists while the call is out;
  two interleaved entries of one UA are ordered by which reply runs first; the loser is refused on its nonce.
- **Bounded decode.** Per-entry argument caps; Candid decoding quotas on every entry; `meta` capped by the node's
  `max_pay_meta_bytes` and a canister constant; `msig` depth two (CTR-UA-0038).

## 6. Cycles: who pays (NET-ICP-0010)

**The problem.** With the platform's default (the operator funds the canister), three holes open on a canister nobody
can administer: anyone can send signed-looking garbage and make the canister pay for the checks; anyone can register
valid UAs for free and make the registry pay their storage for ever (CTR-UA-0025 has no registration gate, and on ICP no
node sponsorship limit stands in the way of a direct call); and a holder can grow the log with dust transfers.

**The choice.** Caller pays, from cycles attached by a calling canister or from a prepaid credit kept per principal in
each canister (I12 (b)). `fund(beneficiary)` is the one way to add credit: a canister calls it with cycles attached.
The cycles ledger has no call that forwards cycles to another canister's entry and `deposit_cycles` credits nobody
[S16, S17], so an operator funds its lanes from a canister it controls (0.5 T ≈ US$0.68 to create, about 0.32 T ≈
US$0.43 a year to keep); the runbook row and the PocketIC test use that path. The schedule (`charges()`) is an `init`
argument, fixed from then on and covered by the gate's `args_hash`:

```text
charge(entry) = BASE[entry] + PER_ARG_BYTE × argument bytes + PER_SIG[kind] (× members for msig)
              + PER_STATE_BYTE × new state bytes            PER_STATE_BYTE = storage rate per byte-year × ENDOWMENT_YEARS × margin
```

The entry's maximum of new state is debited before the call and what was not written goes back to credit in the
reply. Constants come from T0's measurements (instructions per kind, bytes per record) and the published rates [S2],
times a margin (proposed 2). An ESTIMATE of one `mtx_pay` signed with ed25519, on a 13-node subnet: ingress 1.2 M +
2,000 per byte (≈ 2.4 M); three message executions at 5 M (the entry, the registry's `authorize`, the reply); the call
0.26 M + 1,000 per byte; the signature check (assumed 10 to 20 M); a new lane's prepaid storage (about 100 B × 9,325 ×
20 ≈ 19 M): about 60 M cycles ≈ US$0.00008, the registry's part included. A registration of an ML-DSA-87 key (about
7.5 KB stored) prepays about 1.4 G cycles ≈ US$0.002.

**What it gives.** The relayer pays for what it relays, fee 0 included, and the registry is paid for every check it
runs; a lane has a balance the node's breaker can meter (`credit_of`); stored bytes are prepaid by their writer.

**What it does not give.** It does not stop someone from burning a canister's liquid cycles down to the freezing
threshold. Figures for a fresh canister (6.56 T liquid, 13-node), ESTIMATE until T0 measures each path:

| Path | Why it works | The canister pays, per message | The attacker pays | To burn 6.56 T |
|---|---|---|---|---|
| A canister calls with nothing attached | `inspect_message` is not run for calls from canisters; the callee pays its base fee [S6, S2] | 5 M or more | about 5.3 to 10.3 M per call | 1.31 M calls; US$9.5 to 18.5 |
| An ingress burst from a principal with one charge of credit | the filter runs on one node against its last state and writes nothing | 7 to 8.6 M | one charge (40 to 60 M) per round | 0.76 to 0.94 M messages; under US$0.10 |
| A subnet node skips the filter | one node decides what ingress enters its blocks [S6] | as above | nothing | as above, in its own blocks |
| `canister_status` sent to the management canister as ingress, by anyone | the status is public; the network charges the reception fee to the canister named, and no filter runs [S18] | 1.5 to 1.9 M | nothing; no credit, no race | 3.5 to 4.4 M messages; free |
| Garbage arguments | closed by this spec: the debit comes before the decode and a failed decode never traps | — | its credit, one charge per message | — |

The first, the third and the fourth cannot be closed by canister code, on any canister of ICP and under either payer.
The fourth closes only with a non-public status, which takes away the watch, the public funding state the owner's
durability ruling names, and the gate's settings read; so the status stays public and the path is a stated limit. The burn
stops at the freezing threshold: calls to a frozen canister are rejected and not charged, so no state is deleted by
it; what remains is the reserve of §7 and a canister that serves nobody until someone tops it up, after which the
burn can be repeated. Not taken: a floor of several charges in `inspect_message` (a new constant that narrows only the
second path, the one that already costs something); the node may alert on the burn rate beside the runway (one more
threshold on a metric it exports).

**What it costs.** One more ledger per canister; a schedule fixed per deployment; every funder needs a canister; and
standard ICRC-1 wallets cannot call `icrc1_transfer` until someone with a canister funds their principal (Q3). Credit is
not refundable: a withdraw entry would let a compromised lane key drain its operator's prepayment, and nothing needs
it; so credit is stranded at every migration to a new release.

**The alternative, not taken (owner 2026-12-03).** (a) Operator-funded, `icrc1_fee = F > 0` collected to the operator's account, who
converts it and tops up. It keeps ICRC-1 wallets working and needs no credit ledger; it leaves the registry (which has no
token) unpaid, makes the burn free (one garbage `mtx_pay` costs the canisters 28 to 38 M and its sender nothing: about
200,000 messages freeze a fresh token), makes storage spam free (100,000 ML-DSA-87 registrations add about 7 T ≈ US$9.6
a year of rent for ever), and adds a token-fee field that NET-ALL-0026 keeps off the non-EVM payloads.

## 7. Durability (NET-ICP-0011)

The collision: an unfunded canister freezes, then is deleted with its state; "never lose ciphertext" and every balance
depend on funding for as long as the data must live. The proposal has five parts (prepaid state, a two-year freezing
threshold, public top-up, public status, a node watch), stated in NET-ICP-0011. Numbers behind it:

| Quantity | 13-node subnet | 34-node subnet |
|---|---|---|
| Storage, per GiB per second [S2] | 317,500 cycles | 830,384 cycles |
| Storage, per GiB per year [S2] | ≈ 10.0 T cycles ≈ US$13.7 | ≈ 26.2 T ≈ US$35.8 |
| Storage, per byte per year | ≈ 9,325 cycles | ≈ 24,390 cycles |
| Canister base fee, per year [S2] | ≈ 0.32 T ≈ US$0.43 | ≈ 0.82 T ≈ US$1.13 |
| Registry, 100,000 classical UAs (≈ 350 B each, ≈ 35 MB), per year | ≈ 0.33 T ≈ US$0.45 | ≈ US$1.2 |
| Registry, 100,000 ML-DSA-65 UAs (≈ 5.4 KB each, ≈ 540 MB), per year | ≈ 5.0 T ≈ US$6.9 | ≈ US$18 |
| Token, 1 M holders (≈ 100 MB) + 10 M log blocks (≈ 2.5 GB), per year | ≈ 24 T ≈ US$33 | ≈ US$86 |
| Two years of that token's storage (what the freezing threshold holds back) | ≈ 48 T ≈ US$66 | ≈ US$172 |
| Deploy funding per canister (base fee and a 5 MiB module for 20 years) | ≈ 7.3 T ≈ US$10 | ≈ US$26 |
| of which the two-year reserve holds back, at deploy | 0.73 T ≈ US$1.00 | ≈ US$2.6 |
| of which liquid: what execution can spend before the freeze | 6.56 T ≈ US$9.0 | ≈ US$23.5 |
| One more year of threshold, for a fresh canister | 0.36 T ≈ US$0.50 locked | ≈ US$1.3 |

Record and block sizes are ESTIMATE (not measured; T0 measures them). XDR at US$1.366 (2026-05-22 [S2]).

Why two years: the default (30 days) and the docs' production advice (90 days or more [S4]) size a team that watches
its own canister; a canister without controllers needs a window in which *anyone* who cares can notice and act. The
price of a long threshold is that more of the balance is locked and the canister freezes earlier; no cycle is lost.
A frozen canister answers neither updates nor queries [S13]; `canister_status` by query or from a canister, and the
certified `read_state` paths, still answer; `canister_status` by ingress does not (the frozen canister cannot pay for
it [S18]). So the funding watch reads `canister_status` by the management canister's query form, a plain query under
ARCH-POS-0015, never by an update call (charged to the watched canister, refused when frozen) and never a canister's
own view. Why 20 years of
prepayment: at these prices it is cents per record, and a longer promise would rest on prices nobody controls.

What the rule does not give: permanence, and liveness under abuse. The 20 years are a prepayment in the absence of
abuse; against someone who burns the liquid balance (§6) the guarantee is the two-year reserve, a public alarm and
public top-up, and a frozen canister is unreadable until topped up. The owner accepted this for balances and records (2026-12-03);
`pqz-icp` and `zether-icp` are ruled at their own rounds.

## 8. Log and token interface (NET-ICP-0012, NET-ICP-0013)

The ICRC-3 block log is ICP's own answer to "no events" [S12]: blocks are generic values hashed by a
representation-independent hash, chained by `phash`, and the tip is certified. SCaaS adds block types for its events and
the signed entry's `digest` (in SCaaS block types only, named in `icrc3_supported_block_types`; standard blocks stay
unchanged), so `op_block(digest)` finds an outcome long after the call's status is gone; the block's hash under the
tip proves it. The certified data is 32 bytes: the root hash of a tree holding the last index and hash. T2 reads the
ICRC-3 text first. The registry
uses the same log for `registered`. Archives are left out: an archive is a canister the ledger would create and
control. At about 250 B a block, 500 GiB of stable memory holds some 2 billion blocks; a token that outgrows one canister
is a later design.

## 9. Node adapter (NET-ICP-0014 to NET-ICP-0016)

Mapping of `ChainAdapter`:

| Method | ICP |
|---|---|
| `build` | named fields → Candid arguments and the digest; two queries with the lane as caller, the token's `*_check` and the registry's `authorize`; whose refusal counts is ARCH-POS-0015's rule as it stands (first endpoint final, failover never, stale = transport); a nonce ahead is retried until the earlier of `valid_until` and the job's lifetime |
| `sign` | the lane's ed25519 key signs the envelope (`"\x0Aic-request"` ‖ request id); `ingress_expiry` = now + 4 minutes |
| `submit` | the update call; the same bytes to every listed endpoint that takes them |
| `tx_status` | certified `request_status`, then the log; `dead` only when a certificate whose own `/time` is past `ingress_expiry` shows no status **and** the blocks from the tip held at submission to a tip certified at or after that time hold no block for the digest |
| `sequence` | none (a constant); nothing orders two calls of a lane, so a nonce-ahead refusal of a subject lane is retryable, not final |
| `final_head`, `block_hash`, `events` | NET-ICP-0016: certified time in seconds; log blocks by timestamp |
| `lane_balance`, `tx_fee` | the lane's lowest `credit_of`; the charge debited |
| `op_consumed` | from the log blocks: a block for the digest, or one that spent the same `(ua, lane, nonce)`; the view `lane_nonce` is uncertified and decides nothing |
| `digest`, `ops_digest` | the digest the node rebuilds from the named fields, never the client's |

What a lane key pays: nothing to the network. It is needed because a bound `relayer` and the credit ledger need a
principal, and because the IC rejects an unsigned call from any principal but the anonymous one. `scaas-node addresses`
prints each lane's principal with the note that it is funded by `fund`, not by a coin transfer.

**Freshness.** A certificate proves content, not freshness: a lagging node serves an older, valid one. So a negative
conclusion uses only the `/time` inside the certificate that carries the evidence, absence is read from the blocks
(never from `op_block`), and a failover endpoint whose certified time is behind the newest the first endpoint served
is a transport error for that read, which is ARCH-POS-0015's 2026-11-12 rule stated for ICP (scoped to failover
endpoints: honest nodes of one subnet differ by a round, and the first three rules carry the safety). A nonce-ahead
job is retried by the free check queries until the earlier of `valid_until` and the job's lifetime. A call refused after its status was pruned is reported `dead` (a
refusal writes no block); its charge shows in the credit meter.

Start checks per canister: no controller, a catalogue module hash and the three-row history (NET-ICP-0002), `chain_uid()` = the chain row,
a token's `registry()` = the configured registry, every lane's credit above the floor.

Ops: the runway metric and the two alerts of NET-ICP-0011; a runbook row "top up a canister" (who may, how, from which
budget); the job-shape note for operators (a new family, new named fields).

## 10. Clients, SDK, vectors (NET-ICP-0017)

- **`clientkeys`** (the byte reference) and **`ua-rs` `fam-icp`**: the `MetaTransfer` layout, `metaPayId`, digests;
  principal text form (base32 with CRC-32), the self-authenticating principal of a key and the `icp-principal` id.
  Hand-written and vector-checked; no `candid`, no `ic-agent` in `ua-rs`. The request id (SHA-256 over sorted hashed
  field pairs), the CBOR envelope and the Candid argument bytes are built in this round by the node only, through
  `scaas-rpc`; `ua-rs` gets them (a type table constant plus LEB128 and length-prefixed fields) with self-relay,
  PLANNED.
- **Other `ua-*` bindings** (`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`): they bind
  `ua-rs`; each reads the ICP vector rows in its own test. PLANNED in the family's SDK slice with the other families'.
- **`scaas-rpc`**: an `icp` family client (HTTPS, CBOR, certificate verification), Candid decoding of replies. Certificate
  verification is UNAUDITED cryptographic code with the property list of NET-ICP-0015: hash-tree reconstruction; two
  BLS12-381 signature checks when a subnet delegation is present; the canister id inside the delegation's ranges; the
  two domain separators; a pruned node is "unknown", never "absent"; `/time` under the freshness rule; bounds. One
  positive vector per shape, one negative per property. Libraries: Q6.
- **SDK**: the chain profile and its `Sdk::open` check; `balances` of a principal and of a UA; `KindDisabled` never
  fires on ICP in this round but for `0x0141`. Gas table: the SDK holds no cycles figures; a quote reads `charges()`.
- **Vectors**: `icp-vectors.json` (positive and negative rows; every negative row able to fail: one change at a time,
  with a positive control), the `chain_uid.json` rows of §4, `kinds.json`'s native row. The generator takes Candid
  bytes from the `candid` crate and principal and request-id rows from the reference agent's types (pinned, generator
  only), so a hand-written encoder is never checked against itself. Layout rows use the `icp-kat` word (a PocketIC
  instance has a fresh root key, so no digest of a run is a vector). Rows: a non-zero unbound `relayer`, a non-default
  `to` subaccount, each `H(to)` tag, the refused principals, each positive row refused by the other entry. Editing one reproducer alone
  is a defect: the generator writes, every language reads.

## 11. Tests and the local network (NET-ICP-0018)

- **T0 measurements** (PocketIC, `ic0.performance_counter`): instructions of `register` and `authorize` per kind, of
  each token entry, and of `inspect_message`; module sizes against 100 MiB and the 12 MiB code section; bytes per
  record, lane and block; `scaas-ua` (`default-features = false, features = ["pq"]`) builds for
  `wasm32-unknown-unknown` with no host import but `ic0` (the dependency tree and the module's import section are
  checked: no randomness import). Each kind against 5 billion (`authorize`) and 40 billion (`register`). Confirmed on
  PocketIC: a replicated query accepts and keeps cycles; a snapshot load runs no hook and shows as `load_snapshot`;
  a frozen canister rejects queries; the measured cost to the canister of each burn path of §6. For the status path,
  on a canister with no controller: with `public`, the balance before and after one `canister_status` ingress from a
  non-controller and from the anonymous principal against the envelope's length; with the default visibility the same
  message is refused and the balance does not move (the positive control); `canister_status` by query answers and
  the balance does not move; frozen, the ingress form is refused with no charge and the query form and a call from a
  canister still answer. Whether the setting `minimum_incoming_canister_call_cycles` exists on PocketIC and what a
  rejected call costs the callee (it may close the first burn path by a setting). `cargo tree` counts
  and binary size for Q6's two options. Output: a run summary under `smartcontracts/icp/runs/` and the schedule's
  constants.
- **Unit and PocketIC tests**, each negative one with a positive control: every refusal by name (expired, wrong
  network, wrong canister, a signature for the other entry, relayer bound to another caller, nonce reuse, a metadata shape or commitment mismatch, a v1 commitment, not
  receivable, credit low, argument over the cap, a decode bomb); replay of one signed op twice in one round; the
  reply-side atomicity (a refused op leaves balances, lanes and the log untouched); an `msig` at depth two; every
  enabled kind's positive and negative vector; supply conservation over native and UA accounts; the log's hash chain
  and tip certificate verified from outside; the deploy gate's negative tests; an upgrade attempt into the release
  module fails; a frozen canister (cycles below the threshold) rejects updates and queries while `canister_status`
  still answers, and a top-up by a third party's canister revives it; an undecodable argument is charged and returns
  a named error; an `authorize` call with too few cycles attached is refused by name, and `authorize` as a direct query answers with
  nothing attached; an ed25519 payment needs no more credit than its own kind's rate; two partial payments under one
  `entry_ref` both land and `payments_of` lists them; the pay-lane convention still works (a payment signed on
  `keccak256("scaas.pay.lane" ‖ entry_ref)` at nonce 0 lands once), its lane bytes pinned by a vector row; `fund` from an operator's canister.
- **Anti-lock** (NET-ALL-0003): op X on token 1 held back, op Y on token 2 lands, then X lands.
- **Mutants** through `scripts/mutant_guard.py`: the checks of the reply path (nonce, expiry, relayer, the metadata commitment,
  balance), the charge, the principal class checks.
- **Node end to end** on PocketIC's HTTP gateway: a `call` job (register), `ua_metatx` jobs per entry, a job whose
  status is pruned and is found through `op_block`, a job that expires and only then is `dead`, "fresh time, stale tip" (a
  current `/time` with an older tip certificate must not give `dead` nor close an index second), two jobs at nonces n
  and n + 1 of one subject lane submitted in the wrong order both land, endpoint failover, a forged certificate
  refused.
- **Cross-subnet**: the registry on one PocketIC subnet, a token on another.
- **Public run**: Q5; recorded in `smartcontracts/icp/runs/`, summary only.

## 12. Later rounds: what is known (NET-ICP-0019)

- **PQZ (`pqz-icp`).** From the research note §5 (ESTIMATE, raw wasm operator counts; no ICP runtime ran it): a TRANSFER
  verify at `n2304-kmax4096` is 5.53 billion instructions cold and 1.06 billion warm, 0.138 and 0.026 of an update
  call's limit; BURN and REGISTER 0.135 and 0.083; across the four sets 0.117, 0.138, 0.149, 0.157. The heap persists
  between calls, so the caches (about 10.4 MB, about US$0.13 a year) are built once. A cold verify is over a query's 5
  billion. Cost of a warm TRANSFER about 1.2 G cycles ≈ US$0.0016. So PQZ fits an update call; the round's open point is
  not compute but durability (Q1), since ciphertexts must stay in state. No design here.
- **Classical Zether (`zether-icp`).** BLS12-381 in wasm (arkworks, already in `scaas-ua`'s graph); not measured. No
  design here.
- **Relay fee, mandate, DEX.** Reasons in NET-ICP-0019; each is a design of its own.

## 13. Tasks outline

For the plan to refine (a plan states required properties and tests, not signatures; ARCH-POS-0036). One branch `ua-icp`
from `dev`; each task runs its own suites and mutants; the round's matrix runs once at the end (ARCH-POS-0032).

| Task | What | Gate |
|---|---|---|
| T0 | workspace, pins, PocketIC fetch and check, `scaas-ua` on wasm32, the measurements of §11 | a hard gate: a kind or module over a limit stops the round and goes to the owner with numbers |
| T1 | vectors: generator rows, `chain_uid.json` `icp` rows, `kinds.json` `icp-principal` with EVM's `UAKinds` row; `chain_uid_family` label and width | every reader fails on a changed byte; the EVM gates of a non-PQZ contract change (size gate, pins, every forge directory at the default set, the set-sensitive tests at the other three) |
| T2 | `common`: layouts, digests, the credit ledger, the log and its certificate | unit tests, vectors |
| T3 | `ua_registry`: `register`, `authorize`, `receivable`, lists, views | per-kind vectors, refusals |
| T4 | `token`: ICRC-1, the UA accounts, `pay`, the two `mtx_` entries, `PayMeta` and the pay records with their two views, `*_check` | §11's token tests, mutants |
| T5 | `inspect_message`, raw-argument entries (debit before decode), argument caps, decode quotas | a decode bomb is charged to its sender; the canister's cost per burn path of §6 is measured and recorded |
| T6 | deploy script (chunked install), releases, the gate with the history check and its negative tests | PocketIC dry run |
| T7 | `scaas-rpc` `icp` client: envelope, certificates (the specification's current text read first), bounded decode | one negative vector per property of NET-ICP-0015; forged, stale and oversized answers refused |
| T8 | node adapter, config row, allow-lists against the `.did` files, start checks, the funding watch | adapter tests |
| T9 | `clientkeys` and `ua-rs` `fam-icp` | the shared vectors, a non-zero unbound `relayer` row |
| T10 | SDK chain profile, `FamilyParams::Icp`, balance reads; bindings regenerate | profile tests |
| T11 | node end to end and cross-subnet on PocketIC; anti-lock | §11 |
| T12 | docs: `icp.md` statuses, `chain-support.md`, `job-api.md`, `submit-lanes.md`, `store.md` (NODE-STO-0007's ICP row), `gateway.md`, `ops.md` (NODE-OPS-0008's ICP row), `runbooks.md`, the shared tables of `networks/README.md`, decisions | `docs_check` |
| T13 | review loop until no P0, P1 or P2; the round's matrix on CI | — |
| T14 | the public run (Q5), on the owner's word; blocks nothing | — |

## 14. Layer coverage (ARCH-POS-0022)

| Layer | Status in this spec | What, or why not |
|---|---|---|
| Core math | PLANNED | no proof system in this round; PQZ and Zether mathematics arrive with their rounds. The signature schemes are existing ones, unchanged |
| Verification | SPECIFIED | no precompile and no verifier service: the `scaas-ua` verifiers in wasm (NET-ICP-0006); interface below: `verify`, `validate_key_data`, the `ua_portable` digests |
| Contract | SPECIFIED | `ua_registry`, `token`, `common` (NET-ICP-0002 to -0013); interface below: the verification layer; EVM and the other families are unchanged but for the `icp-principal` kind row |
| `ua-rs` and the other signers | SPECIFIED | `fam-icp` and `clientkeys` (NET-ICP-0017); interface below: the layouts and the Candid entries of the contract layer, through the vectors |
| SDK | SPECIFIED for the chain profile, its check and balance reads; PLANNED for writes, self-relay and the native coin | the family's SDK slice, as the other non-EVM families ([chain-support.md](../../networks/chain-support.md)) |
| App cores (`pqvault-core`, `pqchat-core`) | PLANNED | they reach chains through the SDK's writes, which ICP does not have in this round; no PqChat or PqVault contract on ICP |
| Node (side service) | SPECIFIED | adapter, `scaas-rpc` client, start checks, funding watch (NET-ICP-0014 to -0016) |
| CLI, bindings, clients | PLANNED | bindings regenerate for the new `FamilyParams` variant (T10); CLI and app screens for ICP come with the SDK slice |
| Vectors | SPECIFIED | §10; `clientkeys` is the byte reference |
| Operations | SPECIFIED | deploy script and gate, releases, the charge schedule as the family's "gas row", the funding watch and runbook |

## 15. The owner's rulings, and what stays open

The owner accepted all eleven recommendations on 2026-12-03; the register entry is NET-ICP-0020, with the ICP Change of
ARCH-POS-0015 for Q11. Nothing is open for the owner. One decision waits for a measurement: Q6. Figures are for a
13-node subnet at the rates of 2026-05-22 (1 T cycles = 1 XDR = US$1.366); multiply by 2.6 for a 34-node subnet.

1. **Q1, durability: accepted.** NET-ICP-0011 as worded: state is prepaid for 20 years absent abuse; under abuse the
   guarantee is the two-year reserve, a public alarm and public top-up; a frozen canister is unreadable until topped
   up; the threshold stays two years; `pqz-icp` and `zether-icp` are ruled at their own rounds. The table the owner
   saw, with two rows corrected by the second review's verification (figures only; the ruling stands, since the
   reserve is still what a burn cannot reach):

   | | Fresh canister | Token with 1 M holders, 10 M blocks |
   |---|---|---|
   | Prepaid | 7.29 T (US$10.0): 20 years of base fee and module | about 24 T (US$33) a year, paid by writers for 20 years |
   | What execution can burn before the freeze | 6.56 T (US$9.0) | whatever is above the reserve |
   | Reserve the freeze keeps, 2 years | 0.73 T (US$1.00) | about 48 T (US$66) |
   | Price to freeze it (§6) | nothing for anyone by `canister_status` ingress, about 3.5 to 4.4 million messages; nothing for a subnet node; under US$0.10 by an ingress burst; US$9.5 to 18.5 by a canister | in proportion |
   | While frozen | no update, no query; `canister_status` by query or from a canister, and the certified module hash, still answer; `canister_status` by ingress is refused | same |
   | To unfreeze | any top-up above the reserve, by anyone through a canister | same |
2. **Q2, who pays: (b), the caller, from a cycles credit.** One row corrected after the ruling (the cheapest freeze of
   (b) is free too; the difference to (a) is then a count of messages, about 4 million against about 200,000, and
   who pays for honest use and for stored bytes):

   | | (b) caller pays from credit | (a) operator funds, token fee |
   |---|---|---|
   | Honest use | paid by the lane, the registry included: about 60 M ≈ US$0.00008 per `mtx_pay` | the operator pays; the registry has no income and freezes after 262,000 to 437,000 ed25519 operations (26 to 44 days at 10,000 a day), about 80,000 for ML-DSA-65 |
   | Cheapest freeze of a fresh canister | nothing: about 3.5 to 4.4 million status messages; or under US$0.10 with one charge of credit; or US$9.5 to 18.5 from a canister | nothing: about 200,000 garbage messages, no credit, no race |
   | Storage spam | prepaid by the writer | free: 100,000 ML-DSA-87 registrations add about 7 T (US$9.6) a year of rent for ever |
   | Extra parts | a credit ledger; every funder needs a canister | a token-fee field NET-ALL-0026 keeps off non-EVM payloads |
3. **Q3, ICRC-1 wallets: accepted.** A key principal cannot fund its own credit; a canister funds it (0.5 T ≈ US$0.68
   to create one, about US$0.43 a year to keep); a standard wallet's `icrc1_transfer` fails until then.
4. **Q4, controllers: none**, with the three-row `canister_info` history check in the gate and the node's start
   check; no attestation canister; the residual (a lying node colluding with the deployer) is stated.
5. **Q5, the public run: approved** as the round's last step, test-only canisters on a 13-node mainnet application
   subnet, about 6 to 20 trillion cycles (≈ US$8 to 27).
6. **Q6, libraries in the node and `scaas-rpc`: decided after T0's numbers**, leaning to (a): `candid` (Apache-2.0)
   plus an own client, which means SCaaS writes and owns certificate verification (UNAUDITED); (b) is `ic-agent`
   with its own HTTP and CBOR stack. T0 brings dependency counts (`cargo tree`) and binary sizes for both.
7. **Q7, the native kind: yes.** `icp-principal` (`0x0019`) in T1, with the EVM gates.
8. **Q8, scope: the token first**; relay fee, mandate and DEX later.
9. **Q9, the verifier's source: the canisters link `scaas-ua`**, verify-only.
10. **Q10: the register keeps section 36a.**
11. **Q11, ARCH-POS-0015 on ICP: both accepted.** A read verified under the root key whose certificate is fresh counts as
    the agreement option, and a discovered endpoint may serve a read that feeds a decryption under it. Fresh: the
    certificate's own `/time` no more than 5 minutes behind the reader's clock, and the failover rule of NET-ICP-0015.
    The agreement option for plain queries is a strict majority returning the same reply bytes (ICP
    gives a read no block hash). The owner confirmed both definitions on 2026-12-03. The funding watch's status read
    is an alarm read under the default failover and does not use the option.

## 16. Sources (read 2026-12-03)

- [S1] ICP docs, "Resource limits" (instruction, message, memory and module limits):
  <https://docs.internetcomputer.org/building-apps/canister-management/resource-limits>
- [S2] ICP docs, "Cycles cost formulas" (rates of 2026-05-22, 1 XDR = US$1.366430; 13- and 34-node columns; storage
  per year; threshold signing): <https://docs.internetcomputer.org/references/cycles-cost-formulas>
- [S3] ICP docs, "Canister settings" (freezing threshold default 2,592,000 s; deletion at zero; controllers, at most 10;
  a canister with none is immutable; `reserved_cycles_limit`, 750 GiB; `wasm_memory_limit`; log visibility):
  <https://docs.internetcomputer.org/guides/canister-management/settings>
- [S4] ICP docs, "Cycles management" (anyone can top up any canister; frozen: updates fail, queries succeed, which
  [S13] contradicts; 90 days or more for production; `status_visibility`; no built-in alerting):
  <https://docs.internetcomputer.org/guides/canister-management/cycles-management>
- [S5] IC interface specification, overview and state tree (principal classes; `read_state` paths `module_hash`,
  `controllers`, `metadata`, `/time`; a deallocated canister keeps its id, balances and controllers):
  <https://docs.internetcomputer.org/references/ic-interface-spec>
- [S6] IC interface specification, canister interface (`inspect_message` for ingress only, run by one node; `ic0.time`;
  `root_key` only in replicated execution; certified data at most 32 bytes; `performance_counter`; liquid cycle balance;
  state on a trap): <https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface>
- [S7] IC interface specification, HTTPS interface (request id, envelope and delegations, the anonymous sender,
  `ingress_expiry`, call status kept for minutes, query replies signed by one node, `status.root_key` on development
  instances only): <https://docs.internetcomputer.org/references/ic-interface-spec/https-interface>
- [S8] ICP docs index (no public test network page): <https://docs.internetcomputer.org/llms.txt>
- [S9] PocketIC releases (16.1.0, 2026-10-08): <https://github.com/dfinity/pocketic/releases>; crates.io versions read
  from its API: `pocket-ic` 16.1.0, `ic-cdk` 0.20.3, `candid` 0.10.41, `ic-agent` 0.50.0 (2026-11-20) and 0.49.3,
  `ic-stable-structures` 0.7.2; `ic_cdk::api::root_key`: <https://docs.rs/ic-cdk/0.20.2/ic_cdk/api/fn.root_key.html>
- [S10] `ic-agent` source, `IC_ROOT_KEY` (the mainnet root key, 133 bytes DER):
  <https://github.com/dfinity/agent-rs/blob/main/ic-agent/src/agent/mod.rs>
- [S11] ICP docs, Rust CDK "Message inspection" (not run for queries or calls from canisters; meant against cycle
  drain), as returned by a search; a forum reading of the replica source says a rejected *inter-canister* call still
  costs the 5 M execution fee: <https://forum.dfinity.org/t/inter-canister-messages-and-inspect-message-cycles-burn-with-no-way-to-reject/66149>
- [S12] ICRC-1 and ICRC-3 (ledger and block log standards): <https://github.com/dfinity/ICRC-1>

- [S13] Replica source, the frozen-canister check in `execute_query` (a query to a frozen canister is rejected before
  any wasm runs): <https://github.com/dfinity/ic/blob/master/rs/execution_environment/src/query_handler/query_context.rs>
- [S14] Replica source, `execute_canister_input` (a query entry called by a canister gets the query instruction limit)
  and the constants (40 billion, 5 billion):
  <https://github.com/dfinity/ic/blob/master/rs/execution_environment/src/execution_environment.rs>,
  <https://github.com/dfinity/ic/blob/master/rs/config/src/subnet_config.rs>
- [S15] Replica change "accept and burn cycles in replicated queries" (2025-01-22; summary only, diff not read):
  <https://github.com/dfinity/ic/pull/363>; the modes of `msg_cycles_accept128` in [S6]
- [S16] IC interface specification, management canister (`canister_info`: no access control, callable as a query,
  `total_num_changes`, at least 20 changes kept, `code_deployment { mode; module_hash; args_hash }`, `load_snapshot`;
  the snapshot upload and load methods; `canister_status`; `deposit_cycles`):
  <https://docs.internetcomputer.org/references/ic-interface-spec/management-canister>
- [S17] Cycles ledger service (`deposit`, `withdraw`, `withdraw_from`, `create_canister`; no call that forwards
  cycles to an entry): <https://github.com/dfinity/cycles-ledger/blob/main/cycles-ledger/cycles-ledger.did>

- [S18] Read by the verifier of the second review: the management-canister page of [S16] (`canister_status` by
  ingress, by query and from canisters; the cost of an ingress to the management canister is charged to the canister
  managed; `status_visibility`; `minimum_incoming_canister_call_cycles`); the system API's mode table
  (`msg_cycles_available128` and `msg_cycles_accept128` in replicated modes only, `in_replicated_execution`):
  <https://raw.githubusercontent.com/dfinity/portal/master/docs/references/ic-interface-spec.md>; replica source
  (the ingress induction cost, charged against the freezing threshold; the ingress filter for management methods):
  <https://github.com/dfinity/ic/blob/master/rs/cycles_account_manager/src/cycles_account_manager.rs>

[S13] to [S18] were read by the verifiers of the two reviews, not by the spec writer.

**Not confirmed on the pages read:** that a rejected ingress message costs the canister exactly nothing (the
specification read does not state the charge; [S11] is a guide); the upper bound of `freezing_threshold` (none
stated); the ICRC-3 text itself (cited from memory of the standard: block schema, `phash`, tip certificate) and
ICRC-1's deduplication fields; that no ICP update entry can be run as a query (the specification's mode table says so;
no other page was read); the per-instruction weights ICP applies above 1; the per-block ingress bound (about 1,000
messages) and the 500-message queue per canister pair behind §6's figures; the certification threshold 2f + 1; that no
hook runs on a snapshot load (the specification describes none); the canister-range layout in the state tree; every
verifier's instruction count; whether the management canister's query form answers for a frozen canister, whether an
anonymous sender passes the status filter, and the status envelope's exact length; every size marked ESTIMATE. T0 confirms each before the plan relies on it.
