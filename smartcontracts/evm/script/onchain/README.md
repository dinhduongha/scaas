# The on-chain matrix

Every external entry of every deployed contract, called on a real node. One run targets exactly one chain: **local**
(fresh chains of its own), the **SCaaS testnet** (its RPC only), or **another testnet** (its RPC only); nothing is read
from another target's run. Plan: [ua-mtx-merge](../../../../docs/superpowers/plans/2026-11-04-ua-mtx-merge.md) T66b Step 5b;
deploy and layout: [T66b spec](../../../../docs/superpowers/specs/2026-11-09-t66b-library-organisation.md) §12. Results: the
runs notes `runs/2026-11-10-ua-mtx-merge-t66b-step5b-<target>.txt` and
[records, coverage.json](../../runs/2026-11-10-ua-mtx-merge-t66b-step5b/). Test chains only. **UNAUDITED.**

## Groups

`coverage.json` lists every contract of [groups.json](groups.json) with its entries (signature, selector, state-changing or
view; a token kind's body module). Each group is one script with its own book (address -> contract label):

| group | script | what |
|---|---|---|
| tokens | `Tokens.s.sol` | kinds 0-3, 8-11: ERC-20, pay, relay fee, wrapped, tax, owner governance, an ML-DSA-65 signer; round 3zb `BURNER` on kinds 0, 8 (the seat's `burn`, a UA holder's `mtxBurn`, a limited grant within and beyond, a non-holder's `MissingRole(30, id)`, `disableFeature(30)` then `FeatureNotSet(2)`); the wrapped kinds' two caps set direct (bit 31); the role-holder level (CTR-GOV-0038): `setRoleHolderLevel` raised and read back, a grant to a key at that level `RoleNotContract` |
| gov | `Gov.s.sol` | GovernanceRouter by UA signature, regulated powers, SmartKeyAccount, ComplianceRegistry; round 3zc `mtxSetMaxSupply` / `mtxSetMaxWrapSupply` on kind-1 hybrids with bit 31 (`grantDelay` 0: at once; 1 day: proposed, `GrantNotReady`), a sibling's word, `mtxDisableFeature(31)` then `FeatureNotSet(31)`; the keyed cancel `mtxCancelNonceFor` (CTR-GOV-0033) on a token of the router's registry, `TargetHasNoCode` for a code-less target; `mtxSetRoleHolderLevel` (CTR-GOV-0038) |
| dex | `Dex.s.sol` | SCaaSDex and its module D, the token trade entries; the DEX's `DexPuller` booked (its `pull` reached inside the settlements), a stranger's `rescue` of an outside token sent to it, `pull` by a non-DEX (`NotDex`); the DEX's own `setRoleHolderLevel` |
| liquidity | `Liquidity.s.sol` | `mtxLiquidity` (CTR-DEX-0030): a v2-style pair created in the plan, adds, a withdraw, a v4-style position minted through its reader, a partial and a whole withdraw; the views and negatives of spec 2026-11-10-dex-liquidity.md §15 |
| misc | `Misc.s.sol` | registry (every vector UA kind; `registerBlsMulti` of groups.json's `blsMulti` n2t2; a payment KEM record and a payment request of the secp256k1 UA, ZAP-0054, with a KEM key the public check refuses, `UAKemCheck`, CTR-UA-0079; `updateMsig` of the msig, CTR-UA-0044), own factory's release paths, MandateWallet, RefServiceEscrow |
| zether | `zether.sh` | `script/ZetherE2E.s.sol`, `ZetherMore.s.sol` and their regulated twins (kinds 2, 3, 10, 11); round 3zb a `BURNER` token of kinds 2 and 10 (an unshield by a non-holder, not gated, `totalSupply()` kept; the seat's `burn`; a non-holder's `MissingRole(30, id)`, by `coverage.py neg`); set-auditor (CTR-ZTH-0095) an `AUDITOR` token of kinds 2 and 10: bit 32 granted to the sender's native id and to an `msig` of two native ids, `setAuditorKey` with the new key's proof of possession (`zether-cli auditorPop`) applied at once where the delay `max(noticePeriod, grantDelay)` is 0 (the deploy's `NOTICE_PERIOD=0`; with a notice period the rest is `NOT RUN`, which fails the group), audited transfers at epochs 0 and 1 with an `AUDITOR` disclosure of each by its epoch's key only, the msig's replacement through the router (`mtxSetAuditorKey`); `setAuditorKey` on a WRAPPED_ZETHER `AUDITOR` token of its own (kind 11 in the twin); the list of auditors (CTR-GOV-0037, every kind, direct and through the router): enrol, enable, disable, a UA's and a group's auditor, `auditorOf` at each level, a payment to a UA of its own auditor and its refusals; part `tax` (`ZetherTax.s.sol`, kinds 10, 11): the tax setters (class, minimum, fee floors, the tax account and a seller's own) and `mtxConfidentialPayWithTax` relayed with fee 0 and with a fee, with and without an auditor, refusals beside each |
| zetherpool | `zetherpool.sh`, `ZetherPool.s.sol` (`--ffi`, on `ZetherE2E`) | zether-pool L2 Task 36 (first slice): on a pool token `P` of each Zether kind 2, 3, 10, 11 (`CUSTOM` 1000, `LINEAGE`, `ALL`, link off; kind 10 KYC as the zether group's twin), every proof under the release keys (`zether-pool-vectors release <entry>`): a hidden deposit, two public deposits, a `PUBLIC` withdraw (its test-key proof refused `BadProof` first), a ragequit, a `ZETHER` withdraw to bob through a paid relayer (bob's credit by decryption); every pool view read back; the negatives by `coverage.py neg` (sibling chain word, expired, `PoolPayee`, `UnknownRoot`, `AspRootForbidden`, `AuditorLinkForbidden`, `NullifierSpent`, `BadProof`, `PoolNonce`, another key's signature, `PoolDisabled`). Not yet: the tokens with the auditor link, `NAMED_ASP`, `CHAIN_DERIVED` (the exclusions) and the hidden withdraw; `ZetherTax.s.sol` `taxed()`: `mtxPoolPayWithTax` on kinds 10 and 11, fee 0 and a fee, with and without the auditor copy, the credits read back, the nullifier spent, a wrong tax refused |
| publicwraps | `zetherpool.sh publicwraps`, `PublicWraps.s.sol` (`--ffi`, on `PublicWrapsE2E`) | public wraps (CTR-TOK-0032), kind 3 on the deploy's factory and release: `PublicWrapsE2E.wraps()`'s path (test 13's reference `createPublicWraps` of a 0-decimal ERC-20, one place; the d = 0 and d = 2 public wraps of a 6-decimal ERC-20; on the d = 2 wrap: wrap, shield, roll-over, a hidden pool deposit, a stranger's `rescue(U)` moving 0, the note's `PUBLIC` withdraw, the unshield, `unwrap` in full), the third place (d = 6) and `publicWraps(U)` read back; the negatives by `coverage.py neg` (`PublicWrapsComplete` twice, `DecimalsUnreadable` for a code-less underlying, `UnderlyingConfidential` for a public wrap, `VersionUnknown` for kind 5 on a factory without its release). zetherpool's provers |
| pqzpublicwraps | `pqzpublicwraps.py` (on `script/pqz/public_wraps_e2e.py`) | public wraps, kind 5 on the copy, after pqzpool: its own `e2e.py` deploy with the kind 5 release behind the publish guard (the schedule rows not this run's: the copy's pool schedule is in force from genesis), test 13's reference creation, the value path on the d = 2 public wrap as the kind 3 group's (the pool deposit and withdraw by Task 9's stage, the unshield by `pqz_prove` op 2). Records `records-<net>-pqzpublicwraps.jsonl`; pqzpool's provers and copy |
| pq | `pq.py` | `script/pqz/e2e.py` (its own deploy) + kinds 12, 13 + the public entries signed by ML-DSA-65 (PRECOMPILE mode); `pqztax.py`: the PQZ list of auditors on kinds 4, 5, 12, 13, the PQZ tax setters and op 16 (`mtxConfidentialPayWithTax`), fee 0 and a fee, three auditor cases, a tax one unit off refused |
| pqoff | `pq.py --offchain` | the PQZ `OFFCHAIN` verify mode: fixed / transferable verifier UA, the change through GovernanceRouter, negatives; verifier-pq-sign: a fixed verifier that is an ML-DSA-65 UA, every verdict its signature (an ECDSA verdict for it refused, `PqzVerdictRejected`); op 16 on an `OFFCHAIN` token, its verdict by the fixed verifier (`pqztax.py`) |
| pqzpool | `pqzpool.py` (on `script/pqz/pool_e2e.py`) | pqz-pool L2 Task 29: the PQZ pool entries of kinds 4, 5, 12, 13 on the copy, after `pq` and `pqoff`, with real proofs (Task 9's stage `pqz-pool-vectors entries --script` on a fixture written from the tokens' views, op 1 by `pqz_prove`). Two `e2e.py` deploys: `precompile` (the copy keeps the SCaaS testnet's ML-DSA precompiles) with the tokens D (kinds 4, 5 `DEFAULT`), D0 (12, 13 `DEFAULT`: pool off), R (12, 13 `CUSTOM`), C (one denomination: the public deposit and the public withdraw of its note), L (12, 13 `CHAIN_DERIVED`, the auditor link, the exclusions direct by the issuer seat and through the GovernanceRouter, the excluded depositor's ragequit), A (`NAMED_ASP` where the kind takes it), O (`OFFCHAIN`, a verdict per proof), a paid relayer's form and step 1's signed twin on D and R; `cache` (the ML-DSA cache path: `poolAssocStep() = 2`, the step 2s out of order). Each accepted call alone in its block, its negatives by `eth_call` at the state it met (sibling chain word, expired, proof byte, statement input, old signature, verdict under the PQZL id, `PAUSE`, `FREEZE`, a stranger's / a bit-less / a second exclusion, the one-use grant spent), the replay on the final state, `PoolDisabled`, `PoolDenomination`, `PoolFieldForMode`, `PageTooLarge`; every pool view read. Records `records-<net>-pqzpool-<phase>.jsonl`. `ONCHAIN_PQZ=offchain`: the O tokens only; group T: `mtxPoolPayWithTax` (op 17) on kinds 12 and 13 and on an `OFFCHAIN` token, two steps, with and without a fee and an auditor |
| verifiers, views | `verifiers.py`, `coverage.py views` | every verifier with the vectors (`bls12381-multi`: `BlsMultiBls12381Verifier` over every row of `vectors/ua/groups.json` `blsMulti`, `verify` / `verifyMinimal` / `verifyPop` as each row's column) (the ML-DSA ones through the registry's path on that deploy: the precompile, or `verifyCached` on the parts placed by the eth_call's state override, never the uncached FIPS-key verify; round 3zh); every static-argument view of every booked contract, on the node that holds it (the target, then a local run's PQ copy); a view that needs real arguments reverts at zero arguments and counts as not answered |
| mldsa-on | `mldsa_on.py --set mldsa-on` | the rows forge cannot run on deploy set `mldsa-on` (ML-DSA on the precompiles, `R_REG` through 0x0142), by real transactions: [README-mldsa-on.md](README-mldsa-on.md) |
| mldsaalt | `MldsaAlt.s.sol` through `mldsaalt.sh` | round 3zh (owner 2026-11-15, MD-8): a throwaway gen-1 UA registry built by `DeployBase` in the opposite `MLDSA_PRECOMPILE` mode of the target's main deploy, its own `DEPLOY_SALT` per run; per ML-DSA kind it enables: the cache parts, `register`, a `requireAuthorized` transaction, the `UAKeyNotCached` refusals (no part, part 0 only), or on a precompile `register`, `requireAuthorized` and the cache's `UAKeyCache` refusal. The `on` side needs an ML-DSA precompile (`pq_verifiers.py` builds its verifiers): on anvil it is not run, by name |
| pqzkeys | `PqzKeys.s.sol` through `pqzkeys.sh` | owner 2026-11-16 (D1): first `PqzKeysPublic.pub()`, the rows with no ML-DSA signer and no `R_REG` proof (factory and releases, the public layer of the PQZ kinds but its `_pq` rows, trades, pulls, regulated powers, wrap limits, factory negatives), the only run on a remote target (its ML-DSA / 0x0142 rows: [README-mldsa-on.md](README-mldsa-on.md)); locally then `setup()` and `roll()`: the PQZ three-key model (spec 2026-11-13-pqz-three-keys §15.2) on kinds 4, 5, 12, 13 of its own factory in the `OFFCHAIN` verify mode (round 3zb: a `BURNER` token of kinds 4 and 12, as zether's; set-auditor (CTR-PQZ-0043): an `AUDITOR` token of kind 4 (and one each of kinds 5, 12, 13, bob naming dave once), class 2, bit 32 granted to bob and to the msig, `mtxSetAuditorUA` through the router with the new auditor's consent under `PURPOSE_AUDITOR_CONSENT`, at once (notice 0), `auditorUAOf` of an audited op 1 at epochs 0 and 1, the msig naming the first auditor back) (releases on deps `[0]`, a verifier EOA signs each verdict): ML-DSA-65 holders with scoped key records (class 2 scope 0 with the opening KEM key, class 3 with and without it), the public layer of every PQZ kind (`Tokens`' sweep), shield, op 1, op 7, unshield, unshield-unwrap, wrap-shield, a key rotation and migration, the owner's verifier ops; then, after `ROLL_AGE` blocks (a second forge run, the signed form binding the slots as they are on chain), the holder's signed rollover with skip marks (direct, by the UA and the address envelopes, fee 0) and the public one; the record, factory and rollover negatives. Filler ciphertexts and proofs: what a wallet checks of an opening needs pqz-ffi (the pq group); the rotation lists read after each record (CTR-UA-0078) |
| rescue | `rescue.sh`, `Rescue.s.sol` | local, scaas-testnet and the two local chains (the same genesis alloc): the RescueVault (CTR-GOV-0025) at `RescueLib.SCAAS_DEV_RESCUE` with admin test key 1 and rescuer test key 2 (never the real admin's key): locally deployed by `script/DeployRescueVault.s.sol` from the committed `rescue-vault-init.hex` and set by `anvil_setStorageAt`; on the SCaaS testnet its genesis alloc (NET-EVM-0014, code checked against `vectors/governance/rescue_vault_testnet_alloc.json`; one run per chain, it leaves seq 3); `withdraw` of an ERC-20 and the native coin on both branches, `setRescuer` and `rotateAdmin` by the admin's signature submitted by other keys, the refusals (seq, signature, zero rescuer, non-native admin) |
| pqchat | `PqChat.s.sol` (`--ffi`) | PqChat and PqChatTopics (plan 3c T95): its release from the deploy (`DEPLOY_PQCHAT`) or made by the script with the deployer key, two instances, three ML-DSA-65 members (keys by node), sessions, rekeys, messages, topics, the negatives; `PqChatStore` (CTR-CHAT-0022, a fresh instance): two envelopes under one hint read back, a version other than 1 refused (`PqChatShape`); the tree mode (CTR-CHAT-0025..0027): a `groupMode` 1 session of the three members, modelled in the script as test/pqchat/PqChatTreeModel.sol does, A's commit staged then completed by `addPathList`, `addPathKeys`, `addPath`, C's `treeLeave`, A's `treeRemove` of B, its replay refused (`PqChatNotMember`); `PqVaultPart.sol`: PqVault (its release from `DEPLOY_PQVAULT` or by the deployer key) with the same members, both signing domains, every state-changing entry and its refusals |
| wraplimits | `WrapLimits.s.sol` through `wraplimits.sh` | the wrap and unwrap limits (group 3l, spec 2026-11-10-wrap-limits.md §11) on hybrids of kinds 1, 5, 13 of its own factory (a non-zero `noticePeriod()`; the PQZ kinds `OFFCHAIN`): windows per user and token-wide, the net rule and its decay at day 0, H/2, H, the redeemer's budget, the lists, the router's setters at once and after the notice, the named refusals, the pure-wrap refusal of bits 25-27; in p6 round 3zc's counter and cap per kind (a pure wrap with bit 31: `setMaxWrapSupply`, `totalWrapped()` = `totalSupply()` after a wrap, an unwrap, a signature wrap, `MaxWrapSupplyExceeded` at the cap; a hybrid's `setMaxSupply`). Seven forge runs. Local: profile `full` (notice 1 hour, windows 1 hour / 1 day, decay 2 days), the chain's clock set between the runs (last in the default order: it moves the clock two days). A remote target: profile `short` (owner 2026-11-15: notice 5 min, windows 5 min / 15 min, decay 1 day), the run waits for the chain's clock; setup and p1-p4 (~1 h), then p5 (H/2) and p6 (H) by a later call: `WRAPLIMITS_PHASES=p5` (then `p6`) with the same `MATRIX_OUT`, the earliest start in the summary row (`WRAPLIMITS_PROFILE`, `WRAPLIMITS_PHASES`: `wraplimits.sh`); its outputs in `runs/2026-11-10-ua-mtx-merge-3l-onchain/` |

## Before any target

From `smartcontracts/evm`: Foundry 1.9.0 on `PATH`, python3, node with `clients/clientkeys/node_modules`, a built
`zether-cli` (release, `--features hazmat`: `matrix.sh` builds it for the zether group, `zether.sh` refuses a missing, stale or
non-hazmat one: `ZETHER_CLI_MISSING`, `ZETHER_CLI_STALE`, `ZETHER_CLI_NO_HAZMAT`), for zetherpool and publicwraps also `zether-pool-vectors` (release, `--features test-hooks`, `clients/zether-prover/pool`: `matrix.sh` builds it, `zetherpool.sh` refuses a missing, stale or release-less one: `ZETHER_POOL_VECTORS_MISSING`, `ZETHER_POOL_VECTORS_STALE`, `ZETHER_POOL_VECTORS_NO_RELEASE`) and `pqz_prove` (their READMEs), for pqzpool and pqzpublicwraps `pqz-pool-vectors` at the copy's set (`--features prove,test-hooks,pqzh`, `pqz-core/ffi`, target `target/<set>`: `matrix.sh` builds it and `pqz_prove`; `pqzpool.py` refuses a missing or stale one: `POOL_VECTORS_MISSING`, `POOL_VECTORS_STALE`, `PQZ_PROVE_MISSING`, `PQZ_PROVE_STALE`), `lib/` (`../scripts/evm_libs.sh install`), and for the PQ groups a build at
the default set in `EVM_OUT` (default `out/t66b-e2e`: `FOUNDRY_OUT=out/t66b-e2e script/release.sh forge build src
test/helpers/Mocks.sol script/onchain/OnchainForwarder.sol script/onchain/OnchainWallet.sol`, the forwarder pqoff's kind-13 issuer and pqzpool's issuer seat, the wallet pqzpool's grantee of bit 5; never while `src/pqz/PqzSet.sol` is modified by an
at-set run). Every build that deploys is the release build (controller call 21,
owner 2026-12-13: `script/release.sh`, the faces of kinds 5, 11, 12 and 13 on via-IR): `deploy.sh evm`, the PQ groups' `EVM_OUT`
(e2e.py refuses another), `wraplimits`, `pqzkeys`, `pqzwallet`; the verification reads it (`verify.sh`, `vcheck.py`).
Run `matrix.sh` itself in the foreground, never inside `timeout`, and outside `scripts/capped`: it puts a local target
wholly under `capped`; a remote target (the SCaaS testnet, another testnet) compiles under `capped` first, then runs its
broadcasts without a slot under a memory scope (`MATRIX_REMOTE_MEM`, default 1G, no swap), where forge must print "No
files changed, compilation skipped" or the step fails (owner 2026-11-10). A remote target sends each forge run at once
(no `--slow`), so every transaction carries a gas fee with headroom (`fee.sh`, before each forge run): tip `ONCHAIN_TIP`
(wei, default 1 gwei), max fee `ONCHAIN_MAXFEE` (wei, default 2 x the base fee + the tip); forge's own estimate (1 wei on
a quiet chain) stranded a batch once the base fee rose. A local target keeps forge's gas fee.

Groups in parallel on a remote target (owner 2026-11-16: many transactions per block, groups in parallel; NET-EVM-0012's
Change): `sched.py plan` puts the groups in waves, a group after the ones it needs (`pqzwallet` after `pqzkeys`, `pqoff`
after `pq`: both write e2e's `deployments/<key>-pqz.json`; `zetherpool` after `zether`, `publicwraps` after both: one payer
key and the same six test UAs; `views` alone after the groups whose books it reads; `verify`
last), and a list that names a group before one it needs is refused (`GROUP_ORDER`). The groups of a wave run at the same
time, each with its own key set: `ONCHAIN_K1..K3` (and `PRIVATE_KEY` = K1, `ONCHAIN_PQ_KEYS` for e2e.py) from indexes of
`SCAAS_TESTNET_MNEMONIC_FILE` fixed by the group's name (from index 10; `sched.py plan` prints them), topped up to
the group's budget (`sched.py` `FUND`: twice the busiest key's measured spend, at least 2 ETH; `MATRIX_FUND_ETH` overrides; the
pqoff group's e2e deployer key spent ~2 ETH in its first 67 transactions on the SCaaS testnet) from its index 0 in one batch before the first wave (`sched.py fund`); `rescue` and `wraplimits` keep
the target's own keys (the vault's genesis admin and rescuer, wraplimits' state) and never run at once. Each group has its own
log (`matrix-<target>-<group>.log`), result line and 30 s heartbeat; a failing group stops no other, and the run's rc is
non-zero. `MATRIX_PARALLEL=0` runs one group after the other (the default on `local`: one anvil, wraplimits moves its clock).
Tests: `sched.py self-test` (no two groups of a wave share a key set, no mnemonic index twice, the order kept, the named
refusals); `MATRIX_TEST_FAIL=<group>` makes that group's command fail (the scheduler's own check).

## Local

Fresh chains only; no other RPC is read (`RPC_SCAAS_TESTNET` may point nowhere):

```sh
cd smartcontracts/evm
RPC_SCAAS_TESTNET=http://127.0.0.1:9 COPY=$PWD/../../scratchpad/onchain-copy sh script/onchain/matrix.sh local
```

- a fresh anvil (chain 31337, Amsterdam, 200 M block gas, 128 KiB code) with anvil's dev keys, `deploy.sh evm` on it with
  every option (wrapped, regulated, Zether; `DEPLOY_NAME=local-31337-testnet`: `deployments/local-31337-testnet.json`,
  `local-31337-testnet-releases.json`, NET-EVM-0013), then tokens, gov, dex, misc,
  zether, zetherpool, publicwraps, verifiers, mldsaalt, pqchat, rescue, pqzkeys, pqzwallet, views, wraplimits;
- a fresh Nethermind copy under `COPY` (git-ignored; `copy.sh init`, `genesis0 engine-pqz.json`, `copygen.py`: the
  Amsterdam transitions `init`'s chainspec lacks, test keys 0x…01-0x…03, the CREATE2 deployer; then `up`) for pq and
  pqoff, pqzpool and pqzpublicwraps, which need its PQZ and ML-DSA precompiles; e2e.py signs for chain id 22779, so the copy keeps it. Its compose
  file caps each container (1700 MB per node, 64 MB nginx); `matrix.sh` stops it after (`copy.sh down`).
- Without `COPY`: `LOCAL_PQ_RPC` names a copy already up, or the PQ groups are listed as not run.
- The defaults serve every PQ group: `COPY_ENGINE` `pqz-core/nethermind/chain/engine-pqz.json` (ops 1-5, 7-12, 14, 16-22)
  and `COPY_IMAGE` `scaas/nethermind-pqz:2.2.0-taxcal-n2304-kmax4096`, which `pqz-core/nethermind/build-image.sh
  taxcal-n2304-kmax4096` builds. An image from before 2026-12-24 (`2.2.0-pqz7` to `2.2.0-pqz11`, `2.2.0-pooll2-*`) has no
  op 16 (its plugin does not hold the id): the taxed payments of `pq` and `pqoff` fail on it, and those before
  `2.2.0-pooll2-*` have no pool op either. `matrix.sh`,
  `ragequitfit.sh`, `mldsa_on_copy.sh` and `scripts/e2e-public-wraps-pqz.sh` refuse an image whose PQZ library is not the
  tree's before they start anything (`copy.sh image`: `COPY_IMAGE_STALE`, `COPY_IMAGE_MISSING`). Name the image in the runs note.

## SCaaS testnet

Its RPC only; never its containers, config or port. It builds on the Step 5 deploy (`deployments/scaas-testnet.json`,
`scaas-testnet-t66b-releases.json`, the Step 5 runs note's deploy rows); test keys 0x…01-0x…03 sign (genesis-funded):

```sh
cd smartcontracts/evm
RPC_SCAAS_TESTNET=http://127.0.0.1:8545 sh script/onchain/matrix.sh scaas-testnet
```

`MATRIX_GROUPS="tokens misc"` runs some groups. What the run needs of the deploy and the node:

- the node's image has op 16 (`pq`, `pqoff`; the image note above);
- `deploy.sh evm` ran with every option, `DEPLOY_PQCHAT=1` and `DEPLOY_PQVAULT=1` with the others: without them `pqchat`
  publishes the class itself, which only the factory's registrar may (`PRIVATE_KEY`; a group's own key here is not);
- and with `NOTICE_PERIOD=0`: otherwise the auditor key and the auditor list wait, `zether` names what did not run and fails.

## The two local chains

`scaas-testnet-pre` (22780, the PQZ plugin) and `scaas-testnet-noprecompile` (22781, the stock Nethermind) keep their data
between runs (`pqz-core/nethermind/chain/local-chain.sh`; its section in the RUNBOOK there). From `smartcontracts/evm`:

```sh
C=../../pqz-core/nethermind/chain/local-chain.sh; N=scaas-testnet-noprecompile   # or scaas-testnet-pre
sh $C $N init && sh $C $N up && sh $C $N stop && sh $C $N backup clean           # once
sh $C $N up && sh script/onchain/matrix.sh $N; sh $C $N stop
```

`matrix.sh` starts and stops no chain here. It signs with the genesis test keys 0x…01-0x…03, deploys when
`deployments/<name>.json` is missing, and runs the groups one after the other.

- **`scaas-testnet-pre`** runs every group but `pqzwallet`; `pqzkeys` its public phase, as every remote target. The deploy
  is the set `mldsa-off`: forge simulates without the ML-DSA precompiles.
- **`scaas-testnet-noprecompile`** has no PQZ precompile (`ONCHAIN_PQZ=offchain`; `precompile` is refused): `pqoff` and
  `pqzpool` run their `OFFCHAIN` tokens, `pq`, `pqzpublicwraps` and `pqzwallet` are listed as not run.
- **The book belongs to the chain's state.** It is three files, git-ignored in the work tree that deployed:
  `deployments/<name>.json`, `deployments/<name>-releases.json` and the deploy's plan
  `broadcast/Deploy.s.sol/<chain id>/dry-run/run-latest.json`. Keep a copy of the three beside the chain's data
  (`local-chain.sh <name> dir`) with the backup of the same moment. After a `restore` to before the deploy, remove
  `deployments/<name>*.json`; from another work tree, copy the three there first: without the book `matrix.sh` deploys
  the same salt again, without the plan it stops (`basebook.py`).
- **One run at a time.** `matrix.sh` holds the chain until it ends: a second run, and `stop`, `up`, `backup` or `restore`
  meanwhile, is refused `CHAIN_BUSY`. The run's first lines name the head and the last restored label.
- **Memory.** Each step runs in a 3 GB scope outside `capped` (`MATRIX_REMOTE_MEM`; any other remote target keeps 1 GB):
  leave one build slot empty meanwhile. The run prints each step's peak (page cache included).
- `rescue` passes once per state (it leaves seq 3); `restore` gives it back.

## What a green run means

Every transaction sent succeeded; every listed refusal is the node's answer (`coverage.py neg`), and so is every view a
script lists for the chain (`OnchainReads.sol`: the bytes its simulation read, compared after the broadcast); a missing
broadcast record or list fails its group. A run of every group also fails when a state-changing entry was not called and
`notrun.json` has no reason for it (`note-<target>.txt`: `NO REASON RECORDED`); a run of some groups prints the count, and
`coverage.py note --net <target>` over all of them (one `MATRIX_OUT`) is then the check. `script/test_onchain_checks.py` shows
each of these red.

## Several targets in one call

Each target in turn, in its own process (its env, temp dir, anvil / copy, teardown); one that fails does not stop the
next; a summary (target | group | ok / fail / not run) at the end, exit non-zero if any target failed. Local, then the
SCaaS testnet:

```sh
cd smartcontracts/evm
RPC_SCAAS_TESTNET=http://127.0.0.1:8545 COPY=$PWD/../../scratchpad/onchain-copy \
  sh script/onchain/matrix.sh local scaas-testnet
```

A named target `<name>` reads `ONCHAIN_RPC_<NAME>`, `PRIVATE_KEY_<NAME>`, `ONCHAIN_K1_<NAME>`… (upper case, `-` as
`_`); the plain names only when it is the only named target; else the mnemonic file as below.

## Another testnet through RPC

- **The chain must have:** the Amsterdam rules (NET-EVM-0006, EIP-8037 included); a code size limit and a block gas limit
  that take the releases (`CHAIN_CODE_LIMIT`, default 131072; a release is one transaction, regular + state gas within
  the block, NET-EVM-0011), and every transaction here asks at most 60 M; the deterministic CREATE2 deployer
  `0x4e59b44847b379578588920cA78FbF26c0B4956C` (NET-EVM-0005); its `chain_uid` chain profile (a `chain-uids.json` row, or
  `CHAIN_UID` for `deploy.sh`: the word derived from block 0 and the chain id, `deploybook.py chain-uid`, NET-ALL-0022); funded accounts.
- **Deploy first:** `MATRIX_DEPLOY=1` runs `deploy.sh evm` as for local when `deployments/<key>.json` is missing (a chain not in `chain-uids.json`
  needs `DEPLOY_NAME`).
- **Keys:** `PRIVATE_KEY_<NAME>` (the deployer) and `ONCHAIN_K1_<NAME>..K3` (the plain names when it is the only named
  target), or else indices 0-3 of the testnet-only mnemonic in
  `SCAAS_TESTNET_MNEMONIC_FILE` (`source ~/.profile`): `matrix.sh` copies its `mnemonic:` line into its private temp dir
  for `cast` and keeps the keys in its own environment; never printed, never written into the repo. Fund the four first.
- **PQZ:** with the PQZ precompile, PRECOMPILE mode (`ONCHAIN_PQZ=precompile`: pq and pqoff); without it, a PQZ token runs
  only in the `OFFCHAIN` verify mode (`pqzVerifyMode` 1: a verifier UA signs a `PqzVerdict` per proof, the releases on
  deps `[0x0]`; `ONCHAIN_PQZ=offchain` runs pqoff alone). Today `pq.py` (through e2e.py) still needs the precompile for
  the holders' registration proofs and signs for chain id 22779, so another chain takes the fallback, the default:
  `ONCHAIN_PQZ=off`, PQZ left out, its contracts at 0 in the table; record why in the runs note.

```sh
cd smartcontracts/evm
source ~/.profile
ONCHAIN_RPC_SEPOLIA=https://<rpc> MATRIX_DEPLOY=1 sh script/onchain/matrix.sh sepolia
```

## Gas

Forge asks each transaction's limit as its simulated gasUsed × `ONCHAIN_GAS_MULTIPLIER` / 100. That gasUsed is after
the storage refund, so a call that frees storage needs headroom above it: 130 (× 1.30, the default; at 1.10 the
GovernanceRouter's `mtxCancelGrant` ran out of gas on chain). `matrix.sh` uses 200 for tokens (anvil's Amsterdam
simulation undershot a CREATE by 19 % and a relay at 1.30); a call that would ask more than 60 M, or that frees storage
in the scripts' own runs, carries a fixed `{gas: …}` (Misc's `REFUND_GAS`, `DEX_RELEASE_GAS`; Tokens' ML-DSA key cache).
`pq.py` asks Nethermind's estimate × 1.5 + 300 k, at most 60 M and the block's limit (e2e.py's own × 1.15 + 50 k left an
ML-DSA-signed `mtxShield` short: 448 k asked, 453 k needed).

The setters of a tax account (`setConfTaxAccount`, `setTaxAccountOf`, and both through the GovernanceRouter) on a token with
`KYC` ask the compliance registry last. `RegulatedLib.regCall` refuses with less than 55,793 gas left
(`ComplianceRegistryGasStarved`: a relayer cannot starve the call), and gas left over is no part of a simulated gasUsed: at
1.3 times gasUsed one local run failed with a limit of 160,287 and another landed with 169,734. `ZetherTax.s.sol` gives them
`ACCOUNT_GAS` = 500,000: the most measured is 225,069 used, so 280,862 with what must be left. An operator who sends such a
setter by hand sets a limit of at least that; a limit taken from the gas used by an earlier transaction is too low.

## Outputs

Stdout is never silent and stays short: one line per event, `[target] start` (chain id, PQZ mode), anvil / copy up and
down, `[target] deploy …` / `deploy ok N txs`, `[target/group] start`, then `ok N/M txs, negatives n/m (Xs)` or
`FAIL <entry>: <named error>`, and a heartbeat every 30 s (`[target/group] … 42 txs, 95s`). Public ids only (chain id,
addresses, tx hashes), never a key or a mnemonic; forge's and every step's full output go to the git-ignored
`runs/…/matrix-<target>.log` and `<group>-<target>.log`.

Every output goes to the run's own directory, `MATRIX_OUT` (default `runs/<today>-matrix`; never an earlier round's
committed run note: the stacked gate 2026-11-11 found the old fixed directory overwritten), seeded with the committed
coverage list `runs/2026-12-26-onchain-tax/entries/coverage.json` (`coverage.py gen` at the build; was pqz-pool L2's); wraplimits under `$MATRIX_OUT/wraplimits/`.
Named by target: `$MATRIX_OUT/records-<target>-<group>.jsonl` (one line per transaction:
contract, selector, tx hash, gasUsed, status; a negative with the error expected and got), `table-<target>.txt`,
`coverage.json`; books `deployments/onchain-<target>-<group>.json` (git-ignored). Logs are git-ignored `.log`. No key,
no machine path. `python3 -I script/onchain/coverage.py note --net <target>` prints the runs note's body: the table,
every state-changing entry not called with its reason (`notrun.json`), the negatives, the heaviest transactions.

## One group by hand

`ONCHAIN_RPC=<url> DEPLOY_JSON=deployments/<key>.json ../../scripts/capped script/onchain/run.sh <target> <Group>
--tc <Group>`; without `ONCHAIN_RPC`, `run.sh local` forks `FORK_RPC` on `PORT` for that run. `zether.sh` (`NET`, `RPC`,
`PRIVATE_KEY`, `ZETHER_PARTS`) and `pq.py --net <target> --rpc <url> [--offchain] [--extra-only]` print their usage at the
top of the file.

## Adding a group

Add the contracts under a group name in `groups.json`, `coverage.py gen`; write `<Group>.s.sol` on
`OnchainBase` (`_init("<group>")`, `_book` every address, `_neg` the refusals, `_negData` where the whole revert data is
fixed, `_writeBook`), add it to `matrix.sh`'s groups and run it with `run.sh`; add a reason to `notrun.json` for each
entry it cannot call.

## Safety

Test chains only. Never the live stack's containers, config or port: RPC only. A contract bug stops the run: report it,
do not fix `src/` here.
