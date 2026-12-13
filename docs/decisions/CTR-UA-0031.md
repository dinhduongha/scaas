### CTR-UA-0031 — A registration is portable: same bytes on every chain, every field in state, `checked`
- old: — · status: current · owner: yes · date: 2026-10-25 · normative: contracts/accounts.md#CTR-UA-0031 · superseded-by: —

**Rule.** Owner request 2026-10-25: when an account is registered in `UARegistry` on Ethereum, anyone can take exactly that information and
register it on another chain; a UA account does not depend on the chain (its transactions do), and neither do the KEM keys. Scope: every family
(owner 2026-10-29); the order of families EVM → Soroban → NEAR → Cosmos / Sui / Aptos / Solana → Algorand → TON, **plans for steps 1–2 only**
(owner 2026-10-29: do steps 1 and 2 first); PQ verification per family and the relayer-checked mode wherever a chain cannot verify (owner 2026-10-29,
spec P10 / P11). The design rulings of the spec `superpowers/specs/2026-10-25-ua8-portable-registrations.md`, by date, all **owner 2026-10-25**
unless marked (the spec calls P1–P9 "controller proposals, owner may override" and marks which parts the owner stated):
**P1** the PoP is portable (CTR-UA-0007); **P2** one `register(kind, keyData, attrs, pop, pqzPop)` with everything in one call, anyone may submit
(owner: not two steps), and **all of it is stored** — `pop`, `pqzPop`, the KEM record and its signature in contract state as SSTORE2 blobs, so a
registration is rebuilt from state when logs are gone; **P3** what must match — the same kind enabled in the target generation (a PQ kind needs its
verifier there; a PQZ key does *not* need the PQZ verifier, it is stored unproven — the spec's first sentence "a PQZ key on a chain without the
verifier reverts like a disabled kind" is superseded by P8, corrected in the spec 2026-10-30), `msig` members sign `registrationDigest` (ruling A1-c1, CTR-UA-0007);
**P4** only the KEM key changes, the PQZ key is set once (owner), any order, no revocation (owner); **P5** a version names the same key on every
chain (owner); **P6** `keyOwner` uniqueness stays per chain, for signer keys and proven PQZ keys (owner); **P7** the KEM record in `UARegistry`,
signed, versioned, stored with its signature (owner; CTR-UA-0032); **P8** the balance-key proof is optional (owner; CTR-UA-0016); **P9** the later writes
`setKemKey` and `storePqzPop` are mtx-style, chain-free and without a fee, relayable by anyone (owner: no `mtxRegister` / `mtxSetKemKey` /
`mtxStorePqzPop` forms — there is no token to take a fee from); **P10** every family (owner 2026-10-29); **P11** per-family PQ verification and the
relayer-checked mode (owner 2026-10-29 for NEAR `mldsa65` via the host function, Algorand `fndsa512` after AVM v14, Cosmos / Soroban / Sui in part).
**Plan decisions of 2026-10-30** (all controller calls, owner may override; status decided; built on branch `ua8`, not merged, not pushed; the label in
brackets is the plan's, never used here without its content):
- *Encoding* [UA8-D1] and *One signed digest* [UA8-D2] — see CTR-UA-0007 (commits `6f72d0ba`, `6572e679`, `e8a6a711`, `e1b33079`).
- *Native `msig` members stay chain-bound* [UA8-D6]: the plan's first reading — a native member signs the registry's EIP-712 `uaAuthDigest` (CTR-UA-0024
  unchanged: an EOA never signs a raw digest), so a PoP whose signing set has a native member is valid only on its own registry; derived members are
  portable. **Overridden by ruling C7** (CTR-UA-0007 (c)): a native member signs chain-free with `personal_sign` for the portable purposes; the EIP-712
  path remains for everything else. Status: superseded by C7 before being built (the first A1 draft, `6f72d0ba`, already carries C7).
- *Every field in state, chunked* [UA8-D7]: `register` stores `abi.encode(keyData-rest, pop, kemVersion)` (`keyData` once: the stored-kind key stays in its
  existing `keyPtr`, ruling "no second copy"), `pqzPop` and each KEM version's `pk ‖ sig` as SSTORE2 chunks of at most `BLOB_CHUNK = 32,768` B (the largest
  `msig` PoP the gas bound admits on a chain with a larger `verifyBudget` exceeds one 64 KiB code blob); `registrationOf(ua)` returns exactly the `register`
  arguments (the initial `attrs.kemVersion` is stored with the blob, ruling C2, so the view is exact after later `setKemKey`s); the PQZ key keeps its own
  single pointer (`PqzCore` checks its code length). Status: built in `e1b33079`.
- *`checked` on EVM is derived, not stored* [UA8-D10] with ruling C8: every part the EVM registry stores is verified on chain, except a PQZ proof not yet
  proven. Code points shared by every family (in `portable.json`): `NONE = 0`, `CHAIN = 1`, `RELAYER = 2` (+ the relayer id). `checkedOf(ua) → (pop, pqzPop,
  kem)` = `(CHAIN, proven ? CHAIN : NONE, KEM record stored ? CHAIN : NONE)` — an unproven proof reads `NONE` (not yet stored or not yet checked) — and
  the events carry them where the verdict varies — as built, `UARegistered` emits all three (`checkedPop`, `checkedPqzPop`, `checkedKem`) and `UAPqzPopStored` emits `checkedPqzPop`; `UAPqzKeyAdded` has no `checked` field (NONE until its `UAPqzPopStored`) and `UAKemKeySet` has none (CHAIN on EVM); this is how ruling C8's "the same values in the events" was realised (the plan's first wording "the events carry `proven` not `checked`" is replaced by C8). This is the EVM form of spec P11.3. Status: built in `e1b33079`, `b7ba0284`, `13c74c23`.
- *Generations* [UA8-D11]: gen 2 forwards the new views (`registrationOf`, `popOf`, `pqzPopOf`, `pqzKeyOf`, `pqzKeySigOf`, `checkedOf`, `kemKeyOf`, `kemKeyAt`) to
  gen 1 for records it does not hold; `setKemKey` / `storePqzPop` / `setPqzKey` for such a UA revert `UAUnauthorized(ua)` (they go to the generation that holds the
  record) — refined for the PQZ attachment by CTR-UA-0016 (d). Indexers read **both generations** (gen 2 emits PQZ events for UAs registered in gen 1). Status: built
  in `fd4719d2`, `b7ba0284`, `a41dc869`.
- *Legacy* [UA8-D13] (owner rule: back up, do not delete; ruling C9): the pre-UA-8 `UARegistry.sol`, `UAKinds.sol`, `IUARegistry.sol` are copied to
  `smartcontracts/evm/legacy/ua8/` (not built), with the tests that only exercised the chain-bound PoP; clientkeys' chain-bound `popDigest` / `holderPopMessage` /
  `pqzRegMessage` / Zether PoP go to `clients/clientkeys/legacy/ua8/`; the other client libraries keep their old files as `.txt` under their own `legacy/ua8/`; the
  old vector JSONs go to `smartcontracts/vectors/ua/legacy/`; a local tag `ref/pre-ua8` marks the start (not pushed). Status: built, `9bbfd06a` and each client commit.
- *`pqz-core` untouched* [UA8-D14]: the `R_REG` relation, statement and precompile do not change, only the 32-byte message's pre-image; the doc comment of
  `pqz-core/stmt/src/lib.rs` that names `popDigest` is **not** edited now (a core file change would force the full pqz-core gate, owner rule: the full gate only for core
  changes) and is updated with the next core change — recorded in `TODO.md`. Status: decided, TODO entry in this commit.
- *EVM relaying* [UA8-D16]: the three later writes are ordinary node `call` jobs (`kind = "call"`, `call.target`, `call.calldata`): no new job kind, no fee. The node
  test pins the four selectors `0x0c936361` (`register`), `0x2d21c58e` (`setKemKey`), `0x7fac161a` (`storePqzPop`), `0xbde71760` (`setPqzKey`). Status: the selector pins built in
  `10214629`, `2a453057`, `5a970b4c`; the final review (2026-10-30, part 1 I1) found that the node's call table had no registry row, so its guard refused all four writes
  (`CALL_TARGET_REFUSED`) — closed by owner ruling R-node below.
- **Owner rulings of 2026-10-30** (final whole-branch review of UA-8 step 1; built on branch `ua8` in the final fix wave, `e6cdc13e` … `128becef`):
  - **R-node — the node relays all four registry writes, built now.** The node's call table (`CALL_TABLE` then, the `PLAIN` rows of `typed.rs` with `guard.rs` since, [NODE-JOB-0019](../node/job-api.md#NODE-JOB-0019)) gets a row for each of
    `register`, `setKemKey`, `storePqzPop` and `setPqzKey` with the chain's UA registry as target, tested through the guard itself; the gateway's `~gateway` sponsor
    policy shape ([NODE-GW-0003](../node/gateway.md#NODE-GW-0003)) is extended from `register` to all four selectors (gasless, no fee, spec P9). A relayed PQ registration
    splits (`register` without `pqzPop`, then `storePqzPop`) when `eth_estimateGas` of the full call exceeds **min(block gas limit, relayer per-transaction cap)**; the
    SCaaS testnet relayer cap (`max_gas_per_tx`) **stays 64 M**, so a relayed PQ registration with its proof (84.8–109.1 M) always splits there, while a direct
    submitter compares with the 200 M block. Why: UA8-D16 asserted relaying the code did not deliver (part 1 I1), and the node caps every transaction at
    min(`max_gas_per_tx`, block limit) (part 2 O1); options were to build it now or defer it with a TODO; the owner chose to build it. Cost if wrong: four rows and a
    sponsor-policy shape to maintain; a relayed PQ registration always takes two transactions on the SCaaS testnet. As built (`64c233d4`, `4d4509e7`, `51b0c027`): node
    config `[[chains]] ua_registry` (unset ⇒ all four refused), guard rule `Rule::UaRegistry` (target = `ua_registry`, bound to this chain, not a token or the
    token factory), `CALL_TABLE` 11 → 15 rows; a relayed `register` with a non-empty `pqzPop` whose estimate exceeds min(`max_gas_per_tx`, block gas limit, the
    protocol caps), or whose estimate is refused for gas, is dead with `UA_REGISTER_SPLIT: <why>; send register without pqzPop, then storePqzPop` (test
    `ua8_relayed_pq_register_over_the_cap_is_split`); a `storePqzPop` over the cap gets the ordinary refusal (no split option, TODO watch item). Not built: the
    gateway route `POST /v1/ua/register` and the `~gateway` sponsor policy (neither exists in code; node-stream TODO item).
  - **R-cross-set — `setPqzKey` may replace a stored PQZ key only when its length is not this chain's PQZ set** (the chain can never prove it); keys of this chain's set
    stay write-once. Built in `cc965914` (unproven, `0x0142` verifier present, length ≠ `PqzSet.PK`). Full text in CTR-UA-0016 (g).
  - **R-7702 — the portable path follows CTR-UA-0024** (**superseded the same day by D1**): a native `msig` member with code — root-key ECDSA (`personal_sign`) first for
    the EIP-7702 designator, then ERC-1271; superseded controller ruling A5-m m2. Built in `cc965914`, replaced in `0c113cfc`.
  - **D1 (EIP-7702 owner ruling) — a 7702 designator account: ECDSA by its own key only, never ERC-1271**, in the registry on both native paths (`_native`,
    `_nativePortable`, one `_byCode`); other code ⇒ ERC-1271 only. Built `cc965914` → `0c113cfc` → `128becef`. The address path (`SigCheck`, `MetaTxBase`,
    `RelayFeeRouter`, the node's DEX venue, clientkeys `signDigest`) followed on branch `no7702` (`5ddc577d`..`dad611dc`, rulings D1–D5). Full text in CTR-UA-0007 and CTR-UA-0024.
  - **R-fs3** (process): merge `fs3-t12` (fs3 Task 6, the reproduction package) into `main` locally; push later together with UA-8 on the owner's word to push.
- *Proof vectors are not proofs* [UA8-D17]: `pqzPop` in `portable.json` is deterministic filler of a real proof's length per parameter set (forge mocks the PQZ
  precompile per exact bytes; non-EVM families store it unchecked); the real `R_REG` path stays in `script/pqz/e2e.py` (fs3 Task 13). Status: built in `6f72d0ba`.
- Process rulings that shaped the build (recorded for traceability): the PQZ attach step moves into the registry task (C1, built `e1b33079`); every commit compiles — the portable digests
  and the new interface land beside the old `popDigest` and the old path is removed in the registry commit (C3, `e1b33079`); `portable.json` carries PQZ rows for all four sets,
  no per-set skips (C4, `6f72d0ba`, `6572e679`); the gas pins are a regression guard re-pinned in the gas task (C5, `699776eb`, `0e3a9fb4`); `chain_key_hash` stays in every client library
  (ruling A10-ckh: "no callers is not a reason to drop an API").
**Why.** A UA is derived from key data and is the same on every chain; only its registration depended on the chain. A portable PoP lets anyone place the
same record elsewhere, from logs or from state, so a UA works on a new chain without its owner; transactions stay chain-bound (CTR-UA-0024).
**Cost if wrong.** The registry's PoP, interface and storage change again; all ten UA libraries and the vector file move with it (test chains only: no migration).
Registration state grows (every field stored; a PQ registration with a stored proof is 84.8–109.1 M gas and splits across two calls on a 60 M block).
**Source.** owner, 2026-10-25 (request and P1–P9 rulings, recorded in `superpowers/specs/2026-10-25-ua8-portable-registrations.md`); owner 2026-10-29 (P10, P11,
families and order); plan `superpowers/plans/2026-10-30-ua8-portable-registrations.md` (Part A, tasks A1–A13). Status: decided; step 1 (EVM) built on branch `ua8`
(`6f72d0ba` … `5a970b4c`, tasks A1–A11; A12 docs), not merged; step 2 (Soroban) was waiting for the Soroban UA base; **Change (2026-11-01):** it is built on branch `ua8-soroban` (ua8-soroban M3, B1 to B9a), local end-to-end passed, done only after B10, the Stellar testnet run (NET-SOR-0027, CTR-UA-0034).

Change (2026-11-08, owner, status: decided): the family order becomes EVM → Soroban → **Cosmos → NEAR** → Sui / Aptos / Solana → Algorand → TON (Cosmos moves before NEAR); the Sui round also moves the node's Sui adapter off JSON-RPC to gRPC.

Change (owner 2026-11-19, ruling R8 Q8; status: BUILT in the node, `multi-gen-verify` `d019be659`, UNAUDITED): the relaying paragraph's "the node binds one registry per chain, so once a chain runs a generation 2 the writes for generation-1 records cannot be relayed" is resolved: the node lists every generation (`ua_registries`) and refuses a write sent to the wrong one by name ([CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065)).
