### NET-EVM-0006 — Every profile compiles for Amsterdam (Glamsterdam required on every chain)
- old: — · status: current · owner: yes · date: 2026-10-21 · normative: networks/evm.md#NET-EVM-0006 · superseded-by: —

**Rule.** Every Foundry profile (default, scaas-testnet, zether, gnosis, celo, bsc, polygon, base) uses `evm_version = "amsterdam"` (Foundry 1.8.5, `experimental = true`); every chain that runs these contracts requires Glamsterdam, and a public chain is deployed only after its fork. No contract reads `block.slotnum` (EIP-7843 is off on the SCaaS testnet: Clique has no slot).
**Why.** The SCaaS testnet runs Nethermind 2.2.0 with Amsterdam from block 1, and owner ruling 2026-10-21 makes Glamsterdam mandatory everywhere, so one set of gas bounds priced as the chain prices them is enough.
**Cost if wrong.** Gas bounds pinned for another schedule would pass in CI and fail on the chain.
**Source.** Owner 2026-10-21 (Task F185, agreed).
**Change (owner 2026-11-03, CTR-GOV-0019).** The SCaaS testnet runs every Amsterdam EIP but EIP-7954, by removing `eip7954TransitionTimestamp` from its chainspec, because with EIP-7954 active the code limit is 65,536 B whatever `maxCodeSize` says (`pqz-core/nethermind/runs/2026-11-03-code-size-probe.txt`). `maxCodeSize` is `0x20000` (131,072 B); the init code limit is then 262,144 B, twice `maxCodeSize` (measured, governance plan T0b `dc14ebbe`). Old rule: Amsterdam from block 1 with every EIP of the fork. 22776 stays the owner's at launch; every other chain keeps the rule above. Status: executed 2026-11-04 (SCaaS testnet reset 1): `patch-chainspec.py --testnet-reset` wrote it (plan T16 `52ef7d22`); `pqz-core/nethermind/chain/RUNBOOK.md` "Code size 128 KiB on the SCaaS testnet: reset 1" holds the run; the SCaaS testnet's limit is 131,072 B since. Why: `WrappedPqzToken` (72,160 B) and the regulated kinds run only on a chain whose configuration its operator controls. Cost if wrong: one more key a customer chain has to change; every jump above 65,536 B widens. Source: owner 2026-11-03, two statements; [CTR-GOV-0019](CTR-GOV-0019.md).

**Addendum (review C5-1, 2026-10-27; controller proposal, owner may override).** A release needs a block gas limit of
`runtime × 1,530 + 2^24` (EIP-8037 state gas for the code deposit plus the EIP-7825 regular-gas cap): about 75.8 M for
`NORMAL`, about 110.9 M for `WRAPPED_PQZ` (table in [networks/evm.md](../networks/evm.md#NET-EVM-0006)), from
`size-baseline.json`. The deploy scripts read the chain's `block.gaslimit` and refuse a release deployment below the
kind's need. No code-size work (owner: not before Glamsterdam).
**Addendum 2 (metatx split, 2026-10-28; controller call, owner may override; commit: metatx-split T8 69fce983).** The split moved the runtimes: `NormalToken` 38,195 B (needs 75.2 M), `WrappedToken` 48,068 B (90.3 M), `NormalZetherToken` 48,313 B (90.7 M), `NormalPqzToken` 49,067 B (91.8 M), `WrappedZetherToken` 60,282 B (109.0 M), `WrappedPqzToken` 61,137 B (110.3 M); the table in networks/evm.md and the `DeployBase` comment follow `size-baseline.json` (its T8 comment entry; size gate 0 errors; the gate log `runs/2026-10-27-metatx-split-sizes.txt` holds only the verdict, the per-kind figures are in the baseline and `git show 69fce983`). Information for deployers: `MtxPipelineLib` is a linked library of every release (the release link closure is pinned, T6 `c213e24a`), and `RelayFeeRouter` with its executor is a separate `DeployBase` CREATE2 contract (CTR-MTX-0027). The ceiling stays 64 KiB; no code-size work (owner).
**Addendum 3 (typed-signing, 2026-11-01; a measurement, no ruling).** The table in [networks/evm.md](../networks/evm.md#NET-EVM-0006) now carries forge's simulated Amsterdam gas (not receipts) from `runs/2026-11-01-typed-signing-deploy-gas.txt` next to the gate, and the registry. Gates: `NormalToken` 77.8 M, `WrappedPqzToken` 112.6 M. `UARegistry` simulates at 77.24 M, 81.1 M at × 1.05, so a plain stack asks about 81.1 M and the full stack about 114.1 M, and a 60 M chain no longer holds the smallest plain kind (it never gets past the registry). No registry gate was added: the owner has not ruled.

Under "Clients — signers":
Change (2026-11-02, typed-signing CD; controller correction of the text, no code change; status: documented; the `main` merge commit is added when it lands): **EIP-8037 inclusion and accounting.** A transaction is included only if its `tx.gas`, regular plus state, fits the block gas limit; the block's `gas_used = max(execution, state)` is accounting, not inclusion; the sender pays `max(total, floor)`. `accounts.md` "charged their sum" (registration gas table) is corrected to an upper bound, `pq-zero-knowledge.md` and the evm table follow. **`_requireReleaseGas` is not changed**: it reserves all of 2^24 as regular gas and so over-refuses (`UARegistryLib` 64.7 M against 54.7 M simulated, `UARegistry` 59.6 M against 46.5 M, `runs/2026-11-01-typed-signing-r2-deploy.txt`). Open for the owner: whether to tighten it. The evm.md table now lists the registry as two gated contracts (owner ruling 2026-11-01) and marks the simulated figures of the other kinds as measured at `daacd49a`, not re-measured.
Change (2026-11-10, the `ua*` / `mtx*` merge, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030), spec row R40, owner answer Q4 as recommended; status: the testnet gate BUILT (`script/DeployBase.sol`, `STATE_GAS_PER_BYTE = 1530`, `runtime x 1,530 + 2^24`), the public-chain gate SPECIFIED): the owner's formula stays the testnet gate; a public deploy is gated on the measured regular + state gas x 1.05 of the release transaction, with regular x 1.05 < 2^24.

Change (2026-11-15, owner, TODO 3zh MD-5; status: BUILT on branch `3zh-mldsa`): the same inclusion rule gates the ML-DSA expanded-key cache at deploy time: `DeployBase._cacheFits` enables an ML-DSA kind on the cache only where each part transaction's least working regular gas × 1.05 < 2^24 and (regular + state) × 1.05 ≤ the chain's block gas limit (`script/DeployGas.sol`, measured by `UARegistryPq.t.sol`); otherwise the kind gets no verifier, by name. A deploy-time snapshot: a later cut under a part stops new keys of that kind from being cached (fail closed), the chain operator's change. forge's `enable_tx_gas_limit` stays off (owner ruling (4) on CTR-UA-0023's Source line of 2026-11-15): tests assert regular × 1.05 < 2^24 explicitly.

**Change (owner 2026-11-30; SPECIFIED).** Every EVM chain that runs these contracts has EIP-2537 (BLS12-381), on top of
Glamsterdam and for a contract deployed under NET-EVM-0018 too; a chain without it is not a deployment target, so no EVM
software path for BLS12-381 is built (ARCH-POS-0018 is met by the requirement). Glamsterdam includes it (Prague). The
deploy-time probe is PLANNED. Normative: [networks/evm.md](../networks/evm.md#NET-EVM-0006).

**Change (owner 2026-12-21; owner: yes; BUILT on branch `pq-kind-path`, the commits and tests in [networks/evm.md](../networks/evm.md#fork-live-gate); passed on a Nethermind copy; UNAUDITED).** Every EVM deploy target runs Amsterdam, and the deploy
checks on the live chain that EIP-2537 (BLS12-381 precompiles) and EIP-8037 (state gas) are active; without either
the deploy is refused. The declared fork is not enough: `forkcheck.py set-gate` reads the chain profile's `evmFork` only and
exempts `scaas-testnet` and `local-…-testnet` from a chain profile file, and a chain can declare Amsterdam and lack one of
its EIPs (the SCaaS testnet runs it without EIP-7954). So two live checks run before any transaction, by zero-send
calls, one named refusal each, `FORK_NO_EIP2537` and `FORK_NO_EIP8037`, on every EVM chain, the SCaaS testnet and the
local chains included, and a check that cannot be made refuses. They bind every entry that sends a creation of these
contracts, not `deploy.sh evm` alone. The EIP-8037 check is a slope of two estimates inside 1,400 to 1,700 gas per
runtime byte, both ends inclusive (4,200,000 ≤ E2 − E1 ≤ 5,100,000 for 1,000 and 4,000 bytes); the owner accepted
this window on 2026-12-21, and only the owner widens it. `forkcheck.py`'s check (4), which runs cases on a throwaway
anvil at an older fork, is no deploy target and the gate does not bind it (owner 2026-12-21). A declared PQ verify
kind that does not fit the chain's budget is not installed and the deploy JSON records it (owner 2026-12-21;
[accounts.md](../contracts/accounts.md#pq-kind-path)). [ARCH-POS-0046](ARCH-POS-0046.md) is the
Zether-specific name of the EIP-2537 half. This is the deploy-time probe the Change of 2026-11-30 left PLANNED.
The single-contract path of [NET-EVM-0018](NET-EVM-0018.md) was already superseded
([ARCH-POS-0033](ARCH-POS-0033.md), owner 2026-11-30), so no sender runs on a chain before Amsterdam. Normative:
[networks/evm.md](../networks/evm.md#fork-live-gate); properties and tests: the
[spec](../superpowers/specs/2026-12-21-pq-kind-path.md) §7 (KP-23 to KP-25). Source: owner 2026-12-21.

**Change (owner 2026-12-05; SPECIFIED).** Hedera has no exception to the rule above: HSCS has no EIP-2537, so Hedera is not a
deployment target, like every other EVM chain without it, until it gains the precompiles. The Hedera-specific per-kind
refusals (classical Zether, PQZ, `bls12381-multi`) stay in the code as built and are no longer a separate disablement:
they follow from this rule. Normative: [networks/hedera.md](../networks/hedera.md) and [networks/evm.md](../networks/evm.md#NET-EVM-0006).

**Change (owner 2026-12-05; SPECIFIED).** Every EVM chain that runs these contracts has the standard precompiles `0x01`–`0x08` (`ecrecover`,
SHA-256, RIPEMD-160, identity, MODEXP, bn254 add, mul and pairing), which the required Glamsterdam fork carries, as
well as EIP-2537; a chain without them is not a deployment target, and no software path is built for them
([ARCH-POS-0018](ARCH-POS-0018.md) is met by the requirement, as for EIP-2537). P256VERIFY (`0x100`) stays optional: a
software verifier exists. The deploy probes (`bn254G2` and the BLS12-381 probe of `script/UAPrecompileProbe.sol`) stay
as safety checks. Normative: [networks/evm.md](../networks/evm.md#NET-EVM-0006).

**Change (owner 2026-12-08, [ARCH-POS-0044](ARCH-POS-0044.md) item 1; status, 2026-12-14: the plugin BUILT; the deploy side BUILT on branch `pqz-pool-l2-u` (`2f6699397`); UNAUDITED).** A Falcon verify precompile is optional on a chain, as an ML-DSA one is: the SCaaS chains serve `FNDSA512` and `FNDSA1024` ([NET-EVM-0015](NET-EVM-0015.md)); a chain without them keeps both Falcon kinds on the Solidity verifier, which fits every EVM chain whose verify budget is at least 7,000,000 ([ARCH-POS-0018](ARCH-POS-0018.md)), so the precompile is a cost change and never a deployment requirement. As built, `DeployBase` installs the Solidity verifier for a kind whose flag is `off`, that the chain profile does not list, or whose listed activation is ahead (`test/ua/UADeploy.t.sol` `test_profile_lists_none_or_keeps_none_is_solidity`, `test_before_activation_is_solidity`, `test_one_flag_off_is_solidity_for_its_kinds`). The tree's prices: `fndsa512Gas` 18,000 and `fndsa1024Gas` 21,904, each plus 64 per message word ([CTR-PQZ-0011](CTR-PQZ-0011.md#pq-verify-keys)). Normative: [networks/evm.md](../networks/evm.md#NET-EVM-0006) and its [§3](../networks/evm.md#precompiles).
