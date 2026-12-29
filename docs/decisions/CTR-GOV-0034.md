<a id="CTR-GOV-0034"></a>
### CTR-GOV-0034 — Excluding a pool deposit: the token's direct entry `poolExclude`, relayed by a GovernanceRouter op per entry shape
- old: — · status: current · owner: yes · date: 2026-12-01 · normative: decisions/CTR-GOV-0034.md#CTR-GOV-0034 · superseded-by: —

**Rule.** Exclusion follows the regulated `freeze` pattern exactly ([contracts/asset-suite.md §2.3](../contracts/asset-suite.md#23-interface)). **The token** (contract layer) holds all logic and state: a direct entry `poolExclude`, PQZ `poolExclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] path, bytes32 chainUid_)` (PQP-0037), Zether `poolExclude(bytes32 label, bytes32 ref, bytes32[32] siblings, bytes32 chainUid_)` (ZAP-0025), gated through `GovernanceBase` by bit 5 `FREEZE` (CTR-GOV-0010's band 0–127) with `freeze`'s two checks in its order (`_holderOnChain(FREEZE, chainUid_)`, then `GovernanceUse.use(FREEZE, subject, 0)`) and the chain word ([CTR-GOV-0028](CTR-GOV-0028.md)'s Change), then `ref ≠ 0`, the record not already excluded, the path check, the leaf set to 0, the root recomputed, `assocEpoch + 1`, the event; no `mtx` twin on the token, and `poolExclude` is on no `mtxSelectors()` or `_uaAllowed` list of the token (`selector_audit.json`: a governance direct entry). **The `GovernanceRouter`** carries the relay of a holder that is no native account, by a typed op forwarding to `poolExclude` as `mtxFreeze` forwards to `freeze`. The two entries take different arguments, so there is one router op per entry shape, named so they do not clash:

| Router op | Typehash constant (pinned) and type string | Forwards to `target` |
|---|---|---|
| `mtxPqzPoolExclude(MetaTxLib.UAEnvelope e, address target, uint64 depositNo, bytes32 ref, PqzPoolDigest[] path, bytes32 chainUid, IUARegistry.UASig auth)` | `UA_PQZ_POOL_EXCLUDE` = `UAPqzPoolExclude(bytes32 from,address target,uint64 depositNo,bytes32 ref,PqzPoolDigest[] path,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)PqzPoolDigest(uint256 w0,uint256 w1)` | `poolExclude(depositNo, ref, path, chainUid)` |
| `mtxZetherPoolExclude(MetaTxLib.UAEnvelope e, address target, bytes32 label, bytes32 ref, bytes32[32] siblings, bytes32 chainUid, IUARegistry.UASig auth)` | `UA_ZETHER_POOL_EXCLUDE` = `UAZetherPoolExclude(bytes32 from,address target,bytes32 label,bytes32 ref,bytes32[32] siblings,bytes32 chainUid,uint256 batch,uint256 nonce,uint256 validUntil,uint32 mode,address relayer,uint256 fee,address feeRecipient)` | `poolExclude(label, ref, siblings, chainUid)` |

Both join the router's closed table of typed ops ([contracts README §8](../contracts/README.md#governance)): the chain word the last op field before `batch`, fee mode `NONE`, relayable at fee 0. Each array is signed as EIP-712 encodes it (`keccak256` over the encoded members: the 32 words of `siblings`, the members' `hashStruct`s of `path`) and forwarded inline, so each op builds the signed words and the call apart, as `mtxSetAllowed` does (`_uaCall`), not `mtxFreeze`'s single byte string (`_ua`). The router's generic `mtxSelectors()` stays empty (typed ops are outside it). **Node:** two `gov_router` rows of `typed.rs` `TYPED` ([NODE-JOB-0019](../node/job-api.md#NODE-JOB-0019)) built from named fields, and their `guard.rs` rules: `path` empty or 32 digests, `siblings` exactly 32 words, every decode bounded by length and depth. **Vectors** in `smartcontracts/vectors/typed/typed_ops.json` (`clientkeys`; read by every `ua-*`, the node and forge): each typehash, the full digest of an op with 32 distinct siblings or path members through the router, the direct and the relayed exclusion with a sibling chain's word refused with nothing written and no grant debited. **Build:** the router's size-gate row is run with the ops (`scripts/size_gate.py`, `size-baseline.json`), its move recorded old → new.
**Status.** BUILT on EVM, **UNAUDITED** (2026-12-06, plan 2026-12-05-pqz-anonymity-l2 Task 2, commit `a259094a9`): both ops in one `GovernanceRouter` release, their typehashes, the vectors in `typed_ops.json`, the node's two `gov_router` rows and `guard.rs` rules; `test/governance/GovRouterPoolExclude.t.sol`, against a stub target (`PoolExcludeStub`). The PQZ design's `poolExclude` and the run through a real pool token are BUILT on branch `pqz-pool-l2`, **UNAUDITED** (plan 2026-12-05-pqz-anonymity-l2, Tasks 18 and 27: `test/pqz/pool/PqzPoolExclude.t.sol`, `test/pqz/pool/PqzPoolExcludeRouter.t.sol`; [PQP-0110](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0110)); the Zether design's with its own round ([ZAP-0025](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0025)).
**Why.** The router's ops belong to the router's rules, in one place, as the regulated controls' do. The two designs had written the relay in their own specs, under one name, `mtxPoolExclude`, for two different parameter lists (the PQZ one as the token's own entry).
**Cost if wrong.** Two more router ops, two typehashes and two node rows in the router's release, and the router's code size; a design that needs another governance op adds it to the router the same way.
**Source.** Owner ruling 2026-12-01 on controller call 52 of the PQZ anonymity spec's layer split: exclusion follows the regulated `freeze` pattern; all logic and state in the token's direct entry `poolExclude` (PQZ's PQP-0037 renamed from `mtxPoolExclude`); the GovernanceRouter gains the relay op, specified in the router's own rules and linked from both contract layers; one op per entry shape where the arguments differ. Replaces controller call 52.

Change (owner 2026-12-01, the contract-layer review's X-2; status: SPECIFIED): both ops belong to the contract release
before the pre-freeze tag and land with the next testnet reset. The router is immutable CREATE2 code, so two more ops
are a new router address, and the factory takes its router once (`configureChain`): the release is a reset of each
chain (factory, router, compliance registry, every kind's environment, the node's `governance_routers`). "A design that
needs another governance op adds it the same way" holds only before the freeze; after it no live factory takes a new
router.

Change (controller, 2026-12-01, the same review's X-5, X-6, X-8, X-10; owner: no; status: SPECIFIED): **Gas:** each op
has its forge gas pin and its `reference.json` / `sdk_gas.json` rows per chain profile and holder key class, beside its
size-gate row. **Authority vectors** (the shared set; each design runs it direct and relayed, each negative with its
positive control): bit 5 disabled (`FeatureNotSet`); a stranger with the bit enabled `MissingRole` whatever its word; a
role holder with a sibling chain's word `ChainUidMismatch`, nothing written and no grant debited; an expired grant
(`GrantExpired`); a one-use grant spent on one deposit and refused on a second (`GrantExhausted`); `ref = 0`
(`RefRequired()`); the own word as the control. **Encoding vectors:** the empty `path` (`keccak256("")` as EIP-712
encodes an empty array, the form used where `poolAssocStep() = 2`), and refusals of a `path` of 31 or 33 digests and of
a `siblings` array of the wrong length in the node's guard; per op, a relayed digest built with a non-zero `relayer`
and `feeRecipient`, which fee mode `NONE` leaves unbound, equal to the zeroed form (`MetaTxLib.canon`; controller
addition 2026-12-02, the anonymity `ua-rs` layers' review X-1). **Node rows:** the PQZ row is written in
[NODE-JOB-0030](../node/job-api.md#NODE-JOB-0030); the Zether row comes with the node's round for the Zether design (its
ZAP-0057).

Change (controller, 2026-12-02, the anonymity contract layers' re-review, R2-X-2; owner: no; status: SPECIFIED):
the router may be fixed before either contract layer is built, so three pins hold its forwarded calls to the tokens.
(a) The router release defines `PqzPoolDigest` and pins as constants, each with a test, the two forwarded selectors,
`poolExclude(uint64,bytes32,(uint256,uint256)[],bytes32)` (PQZ) and `poolExclude(bytes32,bytes32,bytes32[32],bytes32)`
(Zether), and `PqzPoolDigest`'s typehash. (b) Each contract layer's first merge pins its token's `poolExclude.selector`
(and, for PQZ, `PqzPoolDigest`'s typehash) against the router's constant and runs this entry's relayed vectors through
the router against the real token, which must decode and land the forwarded call. (c) A router-only release runs the
relayed vectors against a test stub implementing exactly the two signatures. A mismatch is a red test; after the freeze
no new router is taken.

Change (controller, 2026-12-06, the review of the two pool L2 plans, X-5; owner: no, the owner may override; status:
SPECIFIED): **both `gov_router` node rows land with the router release**, the Zether one included (old, the Change of
2026-12-01: "the Zether row comes with the node's round"). The release's commit adds both ops' rows to
`typed_ops.json` and both router entries to `selector_audit.json`, and the node's equality tests read those files
(`guard.rs`, `typed.rs`), so the same commit adds the two `typed.rs` `TYPED` rows and their `guard.rs` rules. One rule
for both designs: [PQP-0124](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0124) and
[ZAP-0084](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0084). The release is built once, by the PQZ
pool's L2 plan (its Task 2, [ARCH-POS-0031](ARCH-POS-0031.md)'s Change of 2026-12-05); the node's round keeps the job kinds
and the relayer's checks.

Change (owner 2026-12-27; owner: yes; status: BUILT, UNAUDITED, tests `smartcontracts/evm/test/zether/pool/PoolExclude.t.sol`, `pqz/pool/PqzPoolAssoc.t.sol`, `v2/Wrapped.t.sol`): an exclusion's reference is kept in state
beside the excluded deposit's record, one word, in each pool
([PFS-0023](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0023), [ARCH-POS-0049](ARCH-POS-0049.md)). The
entry, its signed struct and its event do not change. `disableWrap`'s reason is kept beside its leg by the same
ruling, optional as today. Its layout is a controller call (2026-12-27; owner: no, the owner may override): each word
is appended to its record and written once; the deposit views and `legOf` return it as their last field; a zero reason
writes no word.
