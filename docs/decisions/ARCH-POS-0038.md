<a id="ARCH-POS-0038"></a>
### ARCH-POS-0038 — The anonymity pool is on by default on an eligible plain confidential token; the pool field has three states
- old: — · status: current · owner: yes · date: 2026-12-04 · normative: decisions/ARCH-POS-0038.md#ARCH-POS-0038 · superseded-by: —

**Rule.** The pool field of `ConfidentialConfig` (`pqzPool`, `zetherPool`) carries `uint8 mode` in place of `bool
enabled`: 0 `DEFAULT`, the all-zero config, the pool **on if the token is eligible**, with the pool spec's defaults; 1
`CUSTOM`, on with the creator's own parameters; 2 `OFF`. `DEFAULT` turns the pool on for the plain kinds 2 / 3 (Zether)
and 4 / 5 (PQZ) only; the regulated kinds 10–13 stay opt-in (`DEFAULT` resolves to off there, `CUSTOM` turns it on).
**PQZ eligibility:** the PQZ precompile (`PRECOMPILE` mode, with the precompile's pool self-test passing), a set other
than `n2816-kmax65536`, and a release that publishes the pool verifier set. **Zether eligibility:** the release
publishes its pool verifier set, on a chain where Zether runs. On a token or chain that is not eligible `DEFAULT`
resolves to off and never reverts for what the chain cannot verify. **A probe's answer is the chain's, never the
sender's gas** (the public-wraps spec review of 2026-12-04): an eligibility probe that lacks the gas of its
whole price reverts `ProbeGasLow`, and is never read as "not eligible"; otherwise whoever sets the gas limit of a
creation (a relayer of a signed `mtxCreateToken`) would choose "pool off" for the token's life. `CUSTOM` takes the
same rule: a probe that failed for gas is `ProbeGasLow`, not "unsupported on this chain". **Accepted assumption: the
chain's precompiles answer correctly; a faulty precompile is outside the threat model** (owner 2026-12-04): a chain
whose precompile answers wrongly breaks everything else as well, so no rule guards against one, and on a compliant
chain a starved refusal call of a support probe fails exactly as a real refusal does. The Zether probe floor
`probeGas()` is therefore the least gas at which the probe answers `true` on a supporting chain, found by bisection,
a presence check with all gas forwarded; the
guards that stay cover a missing precompile and gas; inside the Zether probe a must-succeed call that fails reverts
`ProbeGasLow`, as op 15 does, so a chain that prices those calls above the bisection's does not read as "not
eligible". `OFF` is accepted wherever
the kind's own field exists, also on a release that does not build that kind's pool. An eligible token
builds its pool as `CUSTOM` would, so a broken environment still reverts (`PoolSinkKeyMismatch`). The set condition is
read from the set's own flag (`PqzSet.HAS_POOL`). **An auditor does not change the resolution:** on a token with `auditorMode ≠ NONE`
`DEFAULT` turns the pool on with the auditor link off, so the auditor is blind across pool withdrawals (it cannot link
a deposit to the withdrawal that spends it); a creator who wants no blind spot chooses `CUSTOM` and sets `auditorLink`.
`CUSTOM` keeps the refusals the pool specs had for `enabled = true`
(`PoolConfigInvalid`, `PoolUnsupportedSet`, `PoolUnsupportedOnThisChain`, `VerifierUnsupportedOnThisChain`). The
resolution happens once, at `initialize`, and is immutable; a token created before the pool release never gets a pool.
The exact checks are PQP-0001 / PQP-0002 of
[the PQZ pool's contract layer](../superpowers/specs/2026-11-30-pqz-anonymity-contract.md#PQP-0001) and ZAP-0001 / ZAP-0002 of
[the Zether pool's](../superpowers/specs/2026-11-30-zether-anonymity-contract.md#ZAP-0001), changed with this entry;
[the public-wraps spec](../superpowers/specs/2026-12-04-public-wraps.md) §3 lists the change by layer.
**Status.** PQZ: BUILT on EVM, **UNAUDITED** (branch `pqz-pool-l2`, plan 2026-12-05-pqz-anonymity-l2, Tasks 3, 6,
24b and 27): the three-state field and `DEFAULT`'s resolution with `ProbeGasLow` (`test/pqz/pool/PqzPoolCreate.t.sol`,
`PqzPoolInit.t.sol`); the publish order of the Changes of 2026-12-14 on-chain, the release's `validateEnv`
(`test/pqz/pool/PqzPoolPublishOrder.t.sol`), and in the repository's harnesses, `script/pqz/PublishGuard.sol` and
`script/pqz/publish_guard.py` with the kind 5 key rule on the registry line and the fresh deployment's continuation
(`test/pqz/pool/PqzPoolRelease.t.sol`, `test/governance/GovDeploy.t.sol`, `script/test_publishers.py`;
[pq-zero-knowledge.md §9.6](../contracts/pq-zero-knowledge.md#pqz-pool)). Zether: with its own round (branch
`zether-pool-l2`, [ARCH-POS-0031](ARCH-POS-0031.md)).
**Why.** A pool nobody turns on hides nobody: the anonymity set of a token is the tokens' users, and a creator who
leaves the field alone should get the protection, not lose it. One rule on every chain: the same all-zero config is
valid everywhere and gives the pool wherever the chain can run it.
**Cost if wrong.** A creator who did not want a pool gets one unless the config says `OFF`: more code paths live on the
token, and on a token with an auditor the default pool runs without the auditor link. A `DEFAULT` that reverted where
the chain cannot run the pool would make one config valid on some chains only. **What default-on adds, stated** (spec review
2026-12-04): every plain kind 2 / 3 / 4 / 5 token of a pool release then rests its whole shielded total on the pool proof
system, holders who never use the pool included, with no way to turn it off after creation: a forged pool withdrawal
draws on the token's one shielded total (PQP-0060's bound). For PQZ that is the pool's new PQZH relations; for Zether it
adds a structured reference string (ZAP-0041) to a token whose transfer proofs needed none. The first pool release of
each kind is UNAUDITED until an audit round covers it. **Gas:** every `PRECOMPILE` kind 4 / 5 `createToken` that leaves
the field alone pays one more precompile call, the pool self-test op 15 (`poolSelftestGas`, not priced yet; the
smallest row's price, 2,012,000 on the SCaaS testnet schedule, where the schedule has no pool rows and the token then
gets no pool); the creation gas pins move with the pool release. **The silent case:** a chain whose precompile passes
op 6 while its schedule has no pool rows yet creates `DEFAULT` tokens without a pool, for ever and with no error; the
pool release is approved and published on a chain only after its pool schedule is active at the head block; anyone
with a live approval publishes, so the order is bound to the approval.
**Source.** Owner ruling 2026-12-04: the pool is on by default when the token is eligible, on kinds 2 / 3 and 4 / 5,
the regulated kinds 10–13 opt-in; three states 0 default, 1 the creator's own parameters, 2 off; the two eligibility
lists above; a token created before the pool release never gets a pool; on an ineligible chain state 0 resolves to off
and never reverts; state 1 keeps the existing refusals. 2026-12-04, on the spec's question: state 0 on a token with an
auditor stays as specified, the pool on and the auditor link off; the blind spot is stated in the pool specs and shown
by a wallet that creates such a token. 2026-12-04, on the probe-floor row of the third spec review: the chain's
precompiles are assumed to answer correctly, a faulty precompile is outside the threat model, and no per-call floor
is added to the Zether probe.

Change (controller, 2026-12-07, the Codex review of the public-wraps spec, rows K-4 = X-21 = A-3, verified wording;
the owner may override; owner: no; status: SPECIFIED in
[PWR-0016](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0016)): **the scope of "The silent case"**. Its publish
order (approved and published only after the pool schedule is active at the head block) binds a pool release of
kinds 4 / 5 whose env names a `PqzKeyVerifier`. A release with an env that names no `PqzKeyVerifier`
(`deps[ENV_PQZ_VERIFIER]` zero; a chain without the precompile) has no silent case: a `PRECOMPILE` creation reverts
there and an `OFFCHAIN` token is never `DEFAULT`-eligible, so it is approved on the sink pointer check alone. Old:
the sentence named every pool release, which would forbid the release on a chain without the precompile. The
rule's reason is unchanged.

Change (owner, 2026-12-14; owner: yes; status: SPECIFIED in
[PWR-0016](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0016)): **the publish order of "The silent case",
by the release's env and the chain's precompile.** It supersedes the Change of 2026-12-07 where the two differ; the
rule text above is unchanged, and its sentence "approved and published on a chain only after its pool schedule is
active at the head block" is read with these rows. A pool release of kinds 4 / 5 is approved and published:
- **its env names no `PqzKeyVerifier`** (`deps[ENV_PQZ_VERIFIER]` zero; the zero-dependency env of a chain without
  the precompile, the `OFFCHAIN` pool): after the sink pointer check, and nothing is asked of the chain's
  precompile. There is no silent case: a `PRECOMPILE` creation reverts there and an `OFFCHAIN` token is never
  `DEFAULT`-eligible;
- **its env names a `PqzKeyVerifier`, on a chain with this set's precompile:** only after the pool gas schedule is
  in force at the head block, and after the sink pointer check; a kind 5 release also only after at least one PQZ
  key is registered and proven on the env's registry line (the `0x0142` list);
- **its env names a `PqzKeyVerifier`, on a chain with no precompile or another set's:** never; refused by name
  (`PUBLISH_ENV_VERIFIER_NO_PRECOMPILE`). The env is wrong for the chain, and the release is published there under
  the zero-dependency env, so no kind is disabled ([ARCH-POS-0018](ARCH-POS-0018.md));
- **its env names a `PqzKeyVerifier`, and the chain's precompile could not be read:** never; refused by name
  (`PUBLISH_PRECOMPILE_UNREAD`). A failed or starved read is not an absence (the probe rule above).

The chain's precompile is read by the call `06 00000000` to its address, which returns this set's self-test word
(op 6). **Why the third row is a refusal:** `PqzKeyVerifier` is a contract on the chain that wraps the precompile
(op 3), and its constructor runs `PqzSafety.requirePqz` and a probe, so it cannot be deployed on a chain without
this set's precompile. An env that names a verifier on such a chain is therefore a misconfigured env (an address
with no code, or another set's verifier) or a chain that removed or switched its precompile after the verifier was
deployed. Old (the Change of 2026-12-07 with the pool review of 2026-12-13, as PWR-0016 stated them): a release
whose env names a verifier was published after the sink pointer alone on a chain without the precompile, and the
kind 5 key rule was open there. The rule's reason is unchanged.

Change (owner, 2026-12-14; owner: yes; status: SPECIFIED in
[PWR-0016](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0016), "The publish order on-chain"; nothing
built): **the publish order of "The silent case" is enforced on-chain, by the pool release's own code; the
off-chain check is an extra layer.** In a build whose set has a pool (`PqzSet.HAS_POOL`), the kind 4 / 5 release
refuses an env that names a `PqzKeyVerifier` unless the chain's precompile answers this set's self-test (op 6) and
the pool self-test (op 15) in the transaction that enters the release in a factory's catalogue. `OpenFactory` calls
that check (`validateEnv`) at every deploy of a token implementation, the native admin's own and one under an
approval, and a refusal reverts the deploy by name. So no tool publishes such a release before the pool schedule is
in force: not the deploy script, not the SDK's or the CLI's approval entry, not their native send, not a tool
outside this repository. The rows of the Change above map to on-chain refusals: no precompile or another set's,
and a precompile that could not be read, each refused by name. The off-chain guard of PWR-0016 stays, as an extra
layer, and binds the repository's publishing harnesses only (the deploy script, `script/pqz/e2e.py`, the on-chain
run's scripts); the SDK and the CLI are generic signing tools and take no publish-order check. Old (controller
calls of the review of 2026-12-14; owner: no; never built): the SDK's approval entry made the guard's checks before
its signature; withdrawn, since an approval's hashes name no parameter set, an SDK build with the admin entry may
carry no PQZ set, and the native send passes beside the entry. **What the contract does not check** stays with the
harness check and the operator: the sink pointer at publication (a wrong pointer is not silent: every creation
with the pool on reverts `PoolSinkKeyMismatch`), the kind 5 key rule, and the approval itself, which holds hashes
only and publishes nothing, so an approval made early cannot publish early. The rule's sentence "the pool release
is approved and published on a chain only after its pool schedule is active at the head block" is read with this:
the publication is the part the chain enforces. Nothing deployed is upgraded: the check ships in the pool
release's code, a new version in the catalogue, and `OpenFactory` is unchanged by it.
