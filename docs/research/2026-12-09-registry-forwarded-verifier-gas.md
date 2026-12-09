> **Research note — background and rationale only, not normative; the current rules are in docs/ (see decisions.md).**

# The registry forwarding its caller's gas to a verifier: the alternative not chosen (2026-12-09)

On 2026-12-09 the Falcon precompile spec was revised (commit `7e45855ad`, revision 10) to drop the PQ precompile
no-rise rule and to let the UA registry forward its caller's gas to a verifier instead of calling it with exactly
`verifyCap[kind]`. The owner then chose to keep both the no-rise rule and the capped call; the revision was reverted
(`4dca227fa`). This note records the alternative, the reasons it exists and what it would need, for later use. It
is not a rule.

## 1. The question

The no-rise rule ([2026-12-08-fndsa-precompile.md](../superpowers/specs/2026-12-08-fndsa-precompile.md) §0 item 5,
FP-4): a later schedule of a running chain never raises the price of an activated PQ verify precompile key
(`mldsa44Gas`, `mldsa65Gas`, `mldsa87Gas`, `fndsa512Gas`, `fndsa1024Gas`); the plugin refuses such a chain spec at
start-up (`PQ_PRICE_RAISED <key> <timestamp> <old> <new>`) and `add-schedule.py` refuses to write one. A lower price is
allowed. On a reset the genesis schedule carries the calibrated price.

It exists only because of the registry's call. `smartcontracts/evm/src/ua/UAKinds.sol` `_precompile` checks
`gasleft() < cap + cap / 63 + 5_000` (else `UAVerifyGas`) and then calls `p.staticcall{gas: cap}(input)`;
`UAStore.capped` and `UAStore.voCall` do the same with `SigCheck.GAS_MARGIN` (5,000) for verifier contracts and
verify-only verifiers. `verifyCap[kind]` is a constructor immutable of a registry, and registries are never upgraded.
A wrapper such as `MldsaVerifier` calls the precompile through `PqUA.callBool`, which forwards all its gas and folds any
failure into `false`. So a price above the cap of a deployed registry makes every holder-path verify of that kind run
out of gas inside the cap and return `false`: a refusal of a valid signature, for good, on that registry.

## 2. Precedent: gas prices change on Ethereum

Ethereum reprices by hard fork, in both directions:

- Raised: EIP-150 (Tangerine Whistle, 2016; `SLOAD` 50 → 200, `CALL` 40 → 700, `BALANCE` 20 → 400, `EXTCODESIZE` 20 →
  700, and the "all but one 64th" rule), after denial-of-service attacks on under-priced state reads; EIP-1884
  (Istanbul, 2019; `SLOAD` 200 → 800, `BALANCE` 400 → 700, `EXTCODEHASH` 400 → 700); EIP-2929 (Berlin, 2021; cold
  `SLOAD` 2,100, cold account access 2,600, warm read 100).
- Lowered: EIP-1108 (Istanbul; BN254 `ECADD` 500 → 150, `ECMUL` 40,000 → 6,000, pairing 80,000·k + 100,000 → 34,000·k
  + 45,000); EIP-2565 (Berlin; `MODEXP` cheaper on every listed test case, with a new 200-gas floor).

The lesson after EIP-1884: contracts must not hard-code the gas of an external call. EIP-1884 itself warns that
fallback functions reading storage may need more than the 2,300 stipend and that contracts assuming a fixed gas cost
"may cease to function"; ConsenSys Diligence published "Stop Using Solidity's transfer() Now" (September 2019); EIP-2929
lists "fixed gas limits to sub-calls in contracts" among its risks and notes that EIP-1884 broke a small number of
contracts. The registry's `staticcall{gas: cap}` with an immutable cap is such a hard-coded limit; the no-rise rule is
the chain-side promise that makes it safe.

## 3. A price on a multi-node chain is consensus

A precompile's price is part of the state transition: every node must charge the same gas, or blocks diverge. A
change is a coordinated chain-spec change that every node applies at one timestamp (a new schedule entry), as a hard
fork is on Ethereum. The no-rise check is a local start-up guard: a node refuses a chain spec that raises an activated
price. It coordinates nothing; it keeps an operator from shipping a rise by mistake, and it does not make a rise safe
or unsafe for the other nodes.

## 4. The three directions

1. **Keep no-rise and the capped call** (chosen, owner 2026-12-09). The registry calls with exactly the cap, starvation
   is `UAVerifyGas`, and a price above an installed cap cannot occur on a running chain. A price found too low reaches
   a chain only through a reset's genesis schedule (every chain is test-only today) or a new registry generation.
2. **Drop no-rise, keep the capped call.** Prices may rise; a rise above a deployed registry's cap breaks that kind on
   that registry (valid signatures refused, §1). Each rise then needs an inventory of the deployed caps.
3. **Drop no-rise and forward the caller's gas** (the text of `7e45855ad`). `verifyCap[kind]` stays the measured,
   published registration-time figure (a PQ kind's enablement against `UA_VERIFY_BUDGET`, the `msig` fit, the PQZ
   worst-case bound MD-13); a verifier call forwards what the caller supplied, so after a rise callers supply more gas
   and the only hard limit is the transaction gas cap. The keep rule and the genesis guard stay.

## 5. What direction 3 would need (the open design points)

Found while writing `7e45855ad`; none was designed or built.

- **Starvation never becomes a verdict.** Today the hold proves it: the registry checks `cap + cap / 63 + margin` and
  then gives exactly `cap`, so an out-of-gas inside the call means the verifier needed more than its cap. With
  forwarding, a pre-check against `cap` no longer proves the verifier had enough, since the needed figure may exceed
  `cap`; and `PqUA.callBool` folds an out-of-gas into `false`. Telling "the signature is bad" from "the caller gave too
  little" needs a new mechanism (for example reading `gasleft()` after the call against the 1/64 kept, as the
  registry line's gen-1 path does for `UAVerifyGas`), on every verify path: `UAKinds._precompile`, the verifier-contract
  path (`UAStore.capped`), the verify-only path (`UAStore.voCall`) and the wrappers' own calls.
- **The verify-only wrapper** ([CTR-UA-0068](../contracts/accounts.md#CTR-UA-0068)): `MlDsaVerifyOnly` calls the
  precompile with an explicit `CALL_GAS` (a constructor argument, so part of its CREATE2 address) and on a failure
  re-runs its valid row as an alive-check under the same limit; the registry's cap covers the failed call at its limit
  plus the alive-check. A price above `CALL_GAS` makes the wrapper answer `PqNoAnswer` and the check fall back to the
  holder whatever the registry forwards; its sizing rests on the cap.
- **The wrappers' probe** (fndsa-precompile FP-6): `probeGas` is a function of the registry cap and is in the wrapper's
  CREATE2 address; the revision kept it, as a fact about the creation, with the registry no longer bound by it.
- **The `msig` and `txGasCap` bounds**: registration's worst-case verify gas of an `msig` counts each member's
  `verifyCap`, a handed member `cap + cap / 63 + 5 k` (accounts.md, the register checks under
  [CTR-UA-0046](../contracts/accounts.md#CTR-UA-0046); `UARegistryRegLib`), and a consumer check over the registry line
  counts the holder's `verifyCap` plus one hand-off ([CTR-UA-0060](../contracts/accounts.md#CTR-UA-0060), "an `msig`
  fits `txGasCap`"). After a rise these figures understate the real cost; an `msig` that fit at registration may no
  longer fit the transaction cap.
- **The text that restates the capped call or its `UAVerifyGas` meaning.** About ten places: accounts.md
  [CTR-UA-0017](../contracts/accounts.md#CTR-UA-0017) (`UAVerifyGas` when too little gas is left for a verifier's
  cap), [CTR-UA-0023](../contracts/accounts.md#CTR-UA-0023) (the hold `cap + cap / 63 + margin`, the 75 % rule),
  [CTR-UA-0037](../contracts/accounts.md#CTR-UA-0037) (an acceptance starved of gas is `UAVerifyGas`, never a verdict),
  [CTR-UA-0046](../contracts/accounts.md#CTR-UA-0046) (the register checks and "every verifier `staticcall` is capped at
  `verifyCap[kind]`", test T-AUTH-4), [CTR-UA-0060](../contracts/accounts.md#CTR-UA-0060),
  [CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065) (the node sends up to `txGasCap()` and waits `queued` on
  `UAVerifyGas`), [CTR-UA-0068](../contracts/accounts.md#CTR-UA-0068);
  [docs/contracts/dex.md](../contracts/dex.md) (gas starvation: `UAVerifyGas` below `cap + cap/63 + margin`);
  [docs/networks/evm.md](../networks/evm.md) and [NET-EVM-0011](../decisions/NET-EVM-0011.md) (a verifier checked
  "within `cap + cap / 63` gas"); the ML-DSA cache spec
  ([2026-11-15-mldsa-precompile-cache.md](../superpowers/specs/2026-11-15-mldsa-precompile-cache.md)). `7e45855ad`
  edited only CTR-UA-0023 (a SPECIFIED change paragraph) and CTR-UA-0046's sentence, with a note that the rest
  described the built code.
- **The code**: `UAKinds._precompile` (and the same pattern for the BLS `msm` call), `UAStore.capped` /
  `voCall` and their hold, the wrappers, the tests of each path (a verifier needing more than `verifyCap` verifies when
  the caller supplies the gas; the same call with too little gas is `UAVerifyGas`, not a refusal; the registration
  checks that read `verifyCap` unchanged), and the gas pins of the verify paths (old → new). Storage layout and
  typehash pins would not move. On the chain side: `PQ_PRICE_RAISED`, `add-schedule.py`'s refusal and their tests and
  mutants would leave the build.

## 6. Status

Not chosen (owner 2026-12-09: keep the no-rise rule and the capped verifier call). Direction 3 is a contract-level
redesign of every verify path; if someone needs it, it gets its own spec and review, and its first question is §5's
starvation rule.

## Sources

- Commits `7e45855ad` (the alternative's text: accounts.md CTR-UA-0023 / CTR-UA-0046, the fndsa-precompile spec §0
  item 5, FP-4, FP-6, §5, §7, the Merkle hash plan's Task 9b) and `4dca227fa` (its revert).
- EIP-150 <https://eips.ethereum.org/EIPS/eip-150>, EIP-1884 <https://eips.ethereum.org/EIPS/eip-1884>, EIP-2929
  <https://eips.ethereum.org/EIPS/eip-2929>, EIP-1108 <https://eips.ethereum.org/EIPS/eip-1108>, EIP-2565
  <https://eips.ethereum.org/EIPS/eip-2565>.
- ConsenSys Diligence, "Stop Using Solidity's transfer() Now", September 2019,
  <https://diligence.consensys.io/blog/2019/09/stop-using-soliditys-transfer-now>.
