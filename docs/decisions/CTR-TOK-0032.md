<a id="CTR-TOK-0032"></a>
### CTR-TOK-0032 — Public wraps: `createPublicWraps` makes the ownerless confidential wraps of an underlying, `publicWraps` reads them
- old: — · status: current · owner: yes · date: 2026-12-04 · normative: decisions/CTR-TOK-0032.md#CTR-TOK-0032 · superseded-by: —

**Rule.** `OpenFactory` carries one entry, `createPublicWraps(address underlying, PublicWrapKind kind) returns
(address[3])`, with its own `enum PublicWrapKind { ZETHER, PQZ }` (`ZETHER = 0`, the default; not `TokenKind`, where 0
is `NORMAL`), and one view, `publicWraps(address underlying) returns (address[6])`.
- **The entry.** Anyone calls it. A call creates the missing wraps of the three decimals `d ∈ {0, 2, 6}` of that
  kind, in that order, as many as its gas allows: `ZETHER` → kind 3 `WRAPPED_ZETHER`, `PQZ` → kind 5 `WRAPPED_PQZ`. A
  wrap that exists is skipped, not reverted: its address is returned. The call returns the three addresses, with
  zero only where no wrap of that `d` is possible for the underlying, or where the call stopped for gas before it.
- **As many as the gas allows** (it replaces "one call makes the three"). Before each creation the entry compares
  `gasleft()` with a fixed reserve of the kind, a named constant; if the gas is short it stops and returns, and it
  never reverts for lack of gas between two creations. **A call that creates nothing reverts, whatever the reason:**
  `PublicWrapGasLow(reserve)` when wraps are missing and the gas stopped it, `PublicWrapsComplete()` when nothing can
  be created (every wrap exists, or the remaining ones are impossible for the underlying: `D < d`, `D − d > 28`).
  Skipping a `d` inside a call that creates at least one stays. Zether and PQZ follow the same rule; for Zether one call normally creates the
  three. **The reserve is the release's:** the constant `PUBLIC_WRAP_GAS` of each kind 3 / 5 release, served by its
  view `publicWrapGas()` and read by the factory in the call, so the pool release and every later one change it with
  no factory change. It is the measured gas of one public creation of that release (the op 6 and op 15 self-tests and the sink check
  of PQP-0005 for PQZ, the verifier set's probes for Zether, the pool's first writes), on a stand-in that burns the
  schedule's prices, times 1.25 (a controller call; the owner's figure was 10 %); **regular plus state gas, measured with no EIP-8037 reservoir** (the state gas comes
  out of `gasleft()` for every gas limit at or under 2^24 and on a chain without EIP-8037, and the check cannot see a
  reservoir). The constant is a literal of the release's source, per set by `PqzSet.NAME`, never a set parameter: an
  ordinary gas pin, old → new, held by one forge test that measures one creation and asserts `PUBLIC_WRAP_GAS ≥
  measured × 1.25`. **The sender chooses the gas; neither the contract nor the node searches for a limit.** A direct
  send goes out at 2^24, or at the chain's `tx_gas_cap` or the cap where lower, and a sender that builds its own
  transaction may name more up to the block gas limit (the cap: the lowest of the chain's block gas limit, its `tx_gas_cap` where it has no EIP-8037,
  the lane's `max_gas_per_tx`, and what the sender's balance and choice allow; the regime is the node's per-chain
  reading), with no `eth_estimateGas`; a client's own direct transaction steps down by
  one reserve on an out-of-gas simulation, at most 3 tries (a controller call). A reserve above 2^24 means no
  public wrap of the kind on that chain and goes to the owner with the numbers. The SDK, a wallet and the node lane
  repeat the call until a simulated call reverts `PublicWrapsComplete` or the kind's three places are set (PWR-0005,
  PWR-0013). The SDK's and the CLI's `CreatePublicWraps` action: the create call itself is the caller's word on gas,
  with no gas field and no prepare step; the SDK keeps choosing the limit as built (owner 2026-12-21, PWR-0013 rule 1). **Relay:** the
  entry may be the inner call of `RelayFeeRouter.relay`, beside the node's direct unsigned row (an operator flag,
  default off). `relay` reverts as a whole on an inner failure, so a replay after completion, or a relay with too
  little gas, takes no fee. That form follows the node's generic relay-fee rules, with nothing specific to this function: the client names a
  `gas_limit` and its simulation of the signed `relay` at exactly that limit decides; on a revert it sends directly
  or waits. The fee's value is the node's (a generic fee quote read, PLANNED; the node's per-token fee rule, never a
  market price). Relay client and lane details belong to the SDK and node plans. The node has one generic
  rule for every relay-fee job that names a `gas_limit`: one `eth_call` at exactly that limit, then a send at exactly
  that limit, or a named refusal. A fee of 0 follows the node's generic fee-0 policy; sponsoring is the direct
  unsigned row. What remains: the relayer chooses the gas, so one paid
  signature may buy one to three creations; the SDK signs again per send. "Done"
  for the SDK and the node: the simulated call reverts `PublicWrapsComplete`, or `publicWraps` is complete. `PQZ` on a chain without the PQZ precompile reverts with a
  named error; there is no `OFFCHAIN` public PQZ wrap. A public PQZ wrap is PQZL: a public creation whose proof system
  is not the release's `PqzSet.PQZL_ID` reverts `PublicWrapNeedsPqzl()`. A PQ UA's signatures still work on the public side of the Zether
  wrap; that wrap's confidential side is classical ([CTR-ZTH-0051](../contracts/zether.md#CTR-ZTH-0051)).
- **The config is the release's.** The entry never encodes `TokenConfig`: the token release builds its own public
  default config (admin 0, no role, `features = lockedFeatures = 0x20001`, i.e. bit 0 `PAYABLE` and bit 17 `RESCUABLE`,
  `rescueTo` 0 = the `RescueVault` of [CTR-GOV-0025](CTR-GOV-0025.md), one leg `(underlying, 1, 10^(D − d))`, `decimals = d`,
  `shieldScale = 1`, the pool at state 0 of [ARCH-POS-0038](ARCH-POS-0038.md)), so the factory entry is unchanged by the pool
  release and by any later one.
- **Addresses.** CREATE3, one per `(underlying, kind, d)`, under the public creator id.
- **Which release, and when.** The kind's latest release only; the caller chooses none and there is no fallback to an
  older one. The entry has its own notice, in place of `createToken`'s `usableFrom`: the kind's first release is usable
  at once; a newer release 7 days after its publication (the block timestamp of its deployment, read as `usableFrom −
  noticePeriod`), and never later than its `usableFrom`. One catalogue field is added for it, the kind's first version.
  `createToken`'s `usableFrom` is unchanged.
- **A chain that gains the PQZ precompile later.** The factory stores no per-chain capability: the `PQZ` call is
  decided each time by the kind 5 release's own `initialize` (its env's verifier and the precompile's live self-test),
  and a refused call reverts, so no address is spent. Once the chain has the precompile and a kind 5 release whose env
  names its verifier is published, the same entry creates the PQZ wraps with no factory change; a precompile that
  differs from ours takes only a new kind 5 release with its verifier or adapter. The registry's rule is untouched: a
  registry generation lists the PQZ key kind only if deployed with it (CTR-UA-0005), so such a chain's first PQZ release
  comes with a registry generation that does (PWR-0019).
- **A public wrap has a pool.** A public creation whose pool would resolve to off reverts `PublicWrapNeedsPool`, and a
  release that predates the pool is refused by the entry: the one address is not spent on a wrap without a pool. Nor
  on a PQZ wrap nobody can key: a public PQZ creation whose env registry has no home for the PQZ key kind `0x0142`,
  or whose `0x0142` verifier is not of the release's set, reverts `PublicWrapNeedsKeyKind` (spec review 2026-12-04).
  Nor on a Zether wrap nobody can shield into: a public Zether creation whose env registry has no home for the Zether
  account kind `0x0141` reverts `PublicWrapNeedsKeyKind(0x0141)` (Codex spec review 2026-12-07, a controller ruling;
  owner: no). The approval of a kind 5 pool release whose env names a `PqzKeyVerifier` is created only after one PQZ
  key has been registered and proven on the env's registry line (the same review; PWR-0016).
- **Size.** The entry does not fit `OpenFactory`'s size line (measured: 36,799 B against 35,286 B). The lever is two
  moves of factory code into its linked library `OpenFactoryLib`, both taken: (a) the creation engine (`_instance`,
  `_index`, the rest of `_create`), working on the factory's index through a struct storage pointer, never a
  hard-coded slot; (b) the three view-only checks (`_checkImplementation`, `_checkModules`, `_checkRelease`). Measured
  on a sketch: 33,213 B, about 2,073 B under the line, the library 9,344 B, about +7,900 regular gas per `createToken`.
  The build keeps the factory suites, the CREATE3 known answers and the state vectors passing unchanged, corrects the
  library's header (it no longer is "no storage, view only"), and moves `size-baseline.json` and the gas pins old →
  new (PWR-0018).
- **The read.** `publicWraps` answers in the fixed order `[Zether d = 0, d = 2, d = 6, PQZ d = 0, d = 2, d = 6]`;
  `address(0)` means not created, or not possible on this chain. It returns no predicted address (`predictAddress`
  exists). It is [CTR-TOK-0016](CTR-TOK-0016.md)'s provenance lookup, "the wrap the
  public creator made". The two names state provenance only (the public creator, no admin): no text, interface or
  client calls a public wrap "official" or "safe".
- **Remainder.** A wrap pulls only the multiple of the leg's rate; the rest stays with the sender (`WrappedLib`, every
  wrapped kind; built apart, plan task T2d on branch `core-l0-t2`).

The public creator id, the release-side hook, the refusals, the gas and size figures and the layers are in
[the public-wraps spec](../superpowers/specs/2026-12-04-public-wraps.md) (rules PWR-0001 … PWR-0019).
**Status.** Factory half and token half (the kind 3 and kind 5 hooks, the public default config, PWR-0008 … PWR-0012) BUILT on branch `public-wraps-build`, not merged, UNAUDITED: factory half 899cef518 (A3; with A1 b9d6e4c30, A2 1c3d639a5), token half 2454ee7fb (kind 3 hook, B3) and 68b8bc3c2 (kind 5 hook, B4), node 2cbaf014d and 7954c8213 (A7), SDK 56e451e72 (A8) and 68cab691f, ac6ddb0a3 (B2), deploy 0e9777689 (A9), e51a80197 (B6) and 6e4c7004f; review fixes R1 68b205858, 4fc6f14bf, aac17a44a, 41b809f9a, R2 01f5530ea, e73560a3d, e68a26edb; tests: `smartcontracts/evm/test/v2/PublicWraps*.t.sol`, `test/zether/pool/PublicWrapsKind3.t.sol`, `test/pqz/pool/PublicWrapsKind5.t.sol`, `test/{zether,pqz}/pool/PublicWrapsTest21.t.sol`, `test/factory/PublicWrap*.t.sol`, `PublishGuardHooks.t.sol`, `scaas-node` `submit::tests` (the public wraps rows) and `tests/e2e.rs`, `clients/scaas-sdk/tests/public_wraps.rs`; chain records: `smartcontracts/evm/runs/2026-12-21-public-wraps-b7-anvil.txt` (anvil, kind 3 and the node e2e), `smartcontracts/evm/runs/2026-12-21-public-wraps-b7-pqz-copy.txt` (kind 5 on the local PQZ Nethermind copy). PLANNED: the node row on the PQZ copy (the e2e harness deploys through forge, which cannot run the PQZ precompile; a row there needs a harness entry that takes an external chain); the relay's exact `gas_limit` rule (the plan's open point 2); the relay of an underlying whose decimals push the creation's estimate above 2^24 (refused by the lane's `max_gas_per_tx` until that rule exists). The spec review of 2026-12-04 (four Fable agents) and the round-end code review of 2026-12-21 are applied.
**Why.** Without it every wallet makes its own wrap of the same stablecoin and each anonymity set is one wallet's
users; one address per `(underlying, kind, d)` that nobody administers lets every wallet meet in the same token. The
config stays with the release because the factory is immutable and `TokenConfig` moves with releases (the pool adds
fields).
**Cost if wrong.** A public wrap is created once and can never be changed: a wrong default config is permanent for that
`(underlying, kind, d)` on that factory. A name that sounded like an endorsement would turn a fact of provenance into
SCaaS vouching for an underlying it never looked at. **What the config adds up to** (spec review 2026-12-04): the whole reserve
of a public wrap rests on its kind's proof systems, the pool's included (for Zether the pool's reference string too),
with no admin, no cap under the kind's maximum and no switch; a wrap made by a release that is later deprecated keeps
its address, and only a new factory generation makes another. A surplus on a public wrap is not locked: bit 17 is
locked on, so anyone sweeps it to the `RescueVault`, and a rebasing underlying loses its yield there. The first caller
picks when the underlying's `decimals()` and `symbol()` are read. **Gas:** measured before the pool, one creation is
about 0.5–0.75 M regular and 3.3 M state gas; on a chain each PQZ creation also pays the op 6 self-test (2,012,000,
2,567,000 or 3,337,000 by schedule) and, with the pool, op 15 (not priced yet: the pool release pins it), so three PQZ
creations are not shown to fit EIP-7825's 2^24 in one transaction (7.4–11.3 M with op 6 alone; 13.4 / 16.7 / 21.4 M if
op 15 costs the same). A reserve set too low for a chain makes a call revert and create nothing; it never leaves a
wrap half-made.
**Source.** Owner rulings. 2026-12-02 (on `research/2026-12-02-public-default-wrap.md`): placement (A), an `OpenFactory`
entry, its size lever the owner's call with measured sizes; the remainder pulls only the multiple; no public PQZ wrap on
a chain without the PQZ precompile; the CTR-TOK-0016 lookup accepted as provenance, never "official"; `features =
lockedFeatures = 0x20001`; the rate `10^(D − d)`, not 1:1; the public wrap waits for the pool. 2026-12-04: the entry
and its enum as above (one call, three decimals, an existing wrap skipped, `PQZ` without the precompile a named revert,
no `OFFCHAIN` public PQZ wrap, the entry never encodes `TokenConfig`, CREATE3 under the public creator id); the read as
above (six addresses in the fixed order, `address(0)`, no predicted address); the names `createPublicWraps` and
`publicWraps`, final, stating provenance only and never "safe" or "official". 2026-12-04, on the spec's open questions:
the size lever approved, as a move into `OpenFactoryLib`, and after the two candidate moves were measured, both taken,
(a) the creation engine with a struct storage pointer and (b) the three view-only checks, with the build's obligations
above; the case of a chain that gains the PQZ precompile later, as in the rule; the latest release only, with the notice rule above (first release at once, a newer one 7 days after publication, for
`createPublicWraps` only); the refusal of a public wrap without a pool approved. 2026-12-04, on the one question of
that day's spec review (three PQZ creations may not fit 2^24 once op 15 is priced): `createPublicWraps` creates as many of
the missing wraps as the remaining gas allows, in the order `d` = 0, 2, 6; before each creation it checks `gasleft()`
against a fixed per-kind reserve, a named constant, and if short it stops and returns the three addresses with zero for
the uncreated ones; it never reverts for lack of gas between creations; Zether and PQZ follow the same rule, and for
Zether one call normally does all three; a call that creates zero wraps while some are missing reverts with a named
error; the SDK, the wallet and the node lane repeat the call until `publicWraps` equals the simulated final state (since the
later ruling of that day, below: until a simulated call reverts with the new error). The
reserve read from the release is the spec's choice among the ways to set it (the one that survives the pool release
with no factory change). 2026-12-04, on the relay row of the second spec review (which had removed the relay-fee
path): the relay path stays open, `createPublicWraps` may be the inner call of `RelayFeeRouter.relay` with any fee
including 0, beside the direct unsigned row; a call that creates nothing reverts whatever the reason, with
`PublicWrapGasLow(reserve)` when wraps are missing and the gas stopped it and a new named error when nothing is
creatable, so a replay after completion takes no fee; per-`d` skipping inside a call that creates at least one stays;
the relayer choosing the gas is the stated residue, with the SDK's duties above. 2026-12-04, on the third spec
review: "as many as the gas allows" is kept, and a switch to one creation per call was offered and declined; the
reserve holds regular plus state gas, measured with no reservoir; (superseded, see the two entries after the next:) the relay form always priced, with a fee of 0
only as a sponsored job behind a lane flag, its limit found by the lane's simulation of `relay` for `k`
= missing … 1; the order sign, simulate, send; a public PQZ creation requires the release's PQZL id. 2026-12-04:
a faulty precompile is outside the threat model, so the Zether probe floor stays the bisected one and no per-call
floor is added. 2026-12-04, controller call on the fourth spec review, under the owner's rule of 2026-12-01 (a
mechanism that does not converge in review is removed): the relay form of `createPublicWraps` has no rule of its own
on the node; the `k` search, its named refusal, the always-priced rule and the sponsored-fee flag of the third review
are removed; the owner's residue (one to three creations per paid signature) stands. 2026-12-04, after the fifth
spec review: "as many as the gas allows" stays, and the client computes the gas, not the contract and not the node.
The contract, for `d` = 0, 2, 6 in turn, skips a wrap that exists, stops if `gasleft() < PUBLIC_WRAP_GAS`, else
creates; zero created reverts as before. `PUBLIC_WRAP_GAS` is the measured gas of one creation (regular plus state,
no reservoir) plus 10 %, an ordinary gas pin, a literal in the release source per set; the bisection procedure and
the five-step pin are removed, the pin being one forge test. A direct send goes out at the chain's cap (2^24 or the
lane's `max_gas_per_tx`, whichever is lower), reads `publicWraps` and repeats while some are missing, with no
`eth_estimateGas` and no formula. In the relay form the client chooses the gas limit, simulates the signed `relay`
at exactly that limit and names it in the job's `gas_limit`; the node's one generic rule for a relay-fee job that
names a `gas_limit` is an `eth_call` at exactly that limit, then a send at exactly that limit, or a named refusal
(an addition to NODE-LANE-0023, written into the node docs with the build). The probe floor, the must-succeed rule,
`PublicWrapsComplete`, the residue and the generic fee-0 policy are unchanged. Two controller calls of 2026-12-04 on
that ruling (not owner rulings; owner may override): the margin is 25 %, not 10 % (the measured figure is gas used,
and the 63/64 kept back over five or six call levels adds about 5 to 10 %; a larger reserve costs at most one
creation fewer per call; "and never a revert" as first written does not hold next to 2^24 for kind 5, see the
ceiling in PWR-0013), the forge pin asserting `≥ measured × 1.25`; and the client's
step-down before every send (an out-of-gas simulation lowers the limit by one `PUBLIC_WRAP_GAS`, at most 3 tries;
narrowed by the sixth review, below, to a client's own direct transaction),
which changes neither the contract nor the node. 2026-12-04, owner: pricing the relay fee is the node's operation,
not the SDK's; the SDK computes only the gas limit (it picks the limit, simulates and steps down); the node prices a
job at the given `gas_limit` by its own policy (as first ruled: gas price, token, margin; replaced by the next
ruling, the fee file and no market price) and tells the client, which signs that fee;
where the node has no generic way to tell a client the fee of a relay job, one generic read is specified, a fee quote
for any relay-fee job at a given `gas_limit`, not specific to public wraps. 2026-12-04, owner: a relay fee is never
tied to a market price of a token; the node prices from an operator-set per-token fee file (`node.fee.toml`: per
token `{ enabled, charge, convert, rate, min_amount }`, per-function entries keyed by ABI signature; some job kinds
carry no fee and never read it), built on branch `relay-fee-per-token`; this entry refers to it and defines no
pricing; the quote read takes the signed-job fields the node needs. Controller calls on the sixth spec review
(owner may override): the relay limit is `missing × PUBLIC_WRAP_GAS + fee leg + overhead` bounded by the cap, and
the step-down is for a client's own direct transaction only; the relay's `payee` is bound to the lane, to exactly the value the quote read returns (as first written, the lane's fee recipient on
that chain; corrected by the seventh review to the address of the lane that will send; a quote with no payee is refused by the SDK with a named error); the caller
confirms the quoted fee or passes a ceiling; the cap is defined once (the lowest of 2^24, the block gas limit, the
lane cap, and the sender's balance and choice); the last arm of the per-set literal is `type(uint256).max`. 2026-12-04, owner: the fee file's conversion key is
`rate`, one name on every family; the spec lists none of the file's fields and refers to the node's fee rule only.
Controller calls on the seventh spec review (owner may override): 2^24 bounds the whole gas limit only on a chain
without EIP-8037, elsewhere regular gas, and the simulation at exactly the limit decides; the relay limit counts
creatable places and the 1/64 kept back at `relay`'s two calls, with no fallback limit and no search; the quote's
`payee` is the address of the lane that will send and a job bound to a lane's address is sent by that lane; the SDK
refuses a quote whose `payee` is zero or the open-mode value; `max_fee` is per signature and a refused fee is
re-quoted once per send. 2026-12-04, owner: the review ends after its eighth round, and the relay of
`createPublicWraps` follows the node's generic relay-fee rules with nothing specific to this function; the client's
simulation at exactly the job's `gas_limit` decides, and on a revert the client sends directly or waits; relay
client and lane details belong to the SDK and node plans. **This ruling supersedes the controller calls above on
the relay form:** the relay limit (`missing × PUBLIC_WRAP_GAS + fee leg + overhead`, the `(63/64)²`), the quote's
`payee` and routing by payee, the refusal of a quote without a payee, the caller's fee ceiling and the re-quote
rule. Kept: the contract's in-turn loop and one check, `PUBLIC_WRAP_GAS` at × 1.25 per set with
`type(uint256).max` as the last arm, the direct send, and the client's step-down for its own direct send. From the
eighth review (controller calls): the chain's `tx_gas_cap` in place of a 2^24 literal; two ceilings for the
reserve, a direct call's and the lower one through `relay`, the lower being the figure that goes to the owner and
that the pin test asserts; an empty revert counts as out of gas in the step-down. 2026-12-21, on the round-end code
review's question (rows E-5 = C-5 = Codex C-2 = Codex E-9): for the SDK's `CreatePublicWraps` the create call itself is
the caller's word on gas; no gas field and no prepare step; the SDK keeps choosing the limit as built.
