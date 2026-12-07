# smartcontracts/evm

The SCaaS contracts of the EVM family (Foundry; the other families are under `smartcontracts/<family>/`). Normative
rules: `docs/contracts/` (start at `docs/contracts/README.md`); reasons and old ids: `docs/decisions.md`
(`python3 scripts/docs_check.py resolve <id>`). **Unaudited.**

## What is here

| Area | Files (`src/`) | Status |
|---|---|---|
| Token kinds `NORMAL` / `WRAPPED` | `metatx/NormalToken.sol`, `metatx/WrappedToken.sol` on `MetaTokenBase` (`MetaTxBase`, `ERC20MetaTx`, `WrappedLib`, `GovernanceLib`) | built; EIP-1167 clones; meta-tx (address path and UA path), UA ledger, wrapper legs ([token-wrappers.md](../../docs/contracts/token-wrappers.md), [metatx.md](../../docs/contracts/metatx.md)) |
| Zether kinds `NORMAL_ZETHER` / `WRAPPED_ZETHER` | `zether/` (`ZetherLayer`, `ZetherLib`, `ZetherStatements`, per curve the transfer / burn / inner-product verifiers (`ZetherTransferVerifier*`, `ZetherBurnVerifier*`, `ZetherInnerProductVerifier*`), `ZetherDisclosure`) | built; unaudited, any chain with EIP-2537 ([zether.md](../../docs/contracts/zether.md)) |
| PQZ kinds `NORMAL_PQZ` / `WRAPPED_PQZ` | `pqz/` (`PqzLayer`, `PqzStateLib`, `PqzTransferLib`, `PqzBurnLib`, `PqzViewLib`, `PqzCore`, `PqzCt`, `PqzKeyVerifier`, `PqzSafety`) | built; any chain whose `PQZ` precompile passes the self-test (`PqzSafety`); op 7 multi-recipient transfers (`mtxConfidentialTransfer*`) and op 1 single (`mtxConfidentialTransferSingle*`) over the `PQZ` precompile ([pq-zero-knowledge.md](../../docs/contracts/pq-zero-knowledge.md)) |
| Factory | `factory/OpenFactory.sol` (`IOpenFactory`, `IFactoryToken`) | built; open creation, versioned catalogue, the Zether / PQZ gates |
| Universal Accounts | `ua/UARegistry.sol` (views, `requireAuthorized`) with its linked `ua/UARegistryCoreLib.sol` and `ua/UARegistryAuxLib.sol` (the writes, the reads off the hot path), `ua/UAKinds.sol`, `ua/verifiers/`, the PQ verifiers (`MlDsa`, `FnDsa`, `SlhDsa`) | built; admin-free registry, kinds `0x0100`–`0x0108`, groups, `msig`, Zether / PQZ kinds, per-kind list ([accounts.md](../../docs/contracts/accounts.md)) |
| DEX | `dex/SCaaSDex.sol` (`DexPuller`), `trade/` | built; clone per DEX, `mtxSettle` one taker / many makers ([dex.md](../../docs/contracts/dex.md)) |
| Accounts and wallets | `account/SmartKeyAccount.sol` (+ factory), `wallet/MandateWallet.sol` | built |
| Hedera | `hedera/` | built and kept unchanged (owner 2026-11-26): HIP-632 / long-zero helpers and the HTS calls (`0x167`) behind `IS_HEDERA`; Hedera is a tier-3 chain, not yet eligible, nothing deployed there ([networks/hedera.md](../../docs/networks/hedera.md)) |
| Shared | `common/` (`MetaTxLib`, `FeePolicy`, `SigCheck`, `SaltedEIP712`, `SSTORE2`, curves and hashes) | built |
| Chain profiles | `chains/<key>/` (`chain-profile.json`, `README.md`) | one per EVM chain; each README states the chain's tier ([NET-EVM-0020](../../docs/networks/evm.md#NET-EVM-0020): **tier 1 bold**, tier 2 plain, *tier 3 italic*) |

`legacy/` keeps superseded lines for reference (`legacy/README.md`): not compiled, not tested, never deployed.

## Model: an open factory, no upgrades

Anyone can create a token, and anyone can wrap an asset; two wrappers of the same asset by two creators are both real,
and `IERC20(asset).balanceOf(wrapper)` shows what each holds. `getWrapper` keys on `(creator, underlying)`.

- **No upgrade path.** Tokens are EIP-1167 clones; no proxy, no admin over code. Versions live in the factory's
  append-only catalogue; a token stays on the version it was created with. A bug in a version stays in every token of
  it; the way out is a new token on a new version and a voluntary move.
- **Provenance instead of a gate.** `factory()`, `creator()`, `underlying()`, `verifier()` are immutable and public;
  `isToken()` checks the reverse.
- **Every curve the chain supports.** Verifiers are passed in; points are `bytes` (bn254 G1 64 B, BLS12-381 G1 128 B).
  On Gnosis, MSM at k = 277: bn254 1.70 M gas, BLS12-381 1.74 M (≈ 2 % more), k = 1: 6,000 vs 12,357; bn254 ≈ 100-bit
  and on every EVM chain, BLS12-381 ≈ 126-bit and only where EIP-2537 is live.

## Build and test

```bash
forge build
forge test                                # the whole suite
forge test --isolate --match-path 'test/ua/{UAGas,UARegistryGroups}.t.sol'   # gas bounds, cold
FOUNDRY_PROFILE=scaas-testnet forge build
```

On a shared machine run heavy jobs under `scripts/capped` (repo root). `lib/` is not committed; the libraries are
packages of the root `vendor/`, pinned by commit, sha256 and tree id in `scripts/vendor.sh` (CTR-GEN-0001, ARCH-POS-0024):
OpenZeppelin v5.7.0 (`cab19933`), forge-std v1.17.0 (`f3dae6e6`). `../../scripts/vendor.sh install`
fetches them and links `lib/openzeppelin-contracts` and `lib/forge-std` to them (CI does), `check` compares the packages
and the links with the pins; run it before a build that will be deployed (`scripts/evm_libs.sh install|check` still
works, a wrapper).

**Size gate** (CTR-TOK-0024), as CI runs it — `src/` only, never with the test helpers:

```bash
T=$(mktemp -d)
forge build src --sizes --json > "$T"/sizes.json
python3 ../../scripts/size_gate.py "$T"/sizes.json size-baseline
```

Limits: token implementations 20,480 B, other contracts 24,576 B (EIP-170), init code 49,152 B (EIP-3860).
`size-baseline/` (one file per source directory of `src/`, [ARCH-POS-0041](../../docs/decisions/ARCH-POS-0041.md)) lists the
contracts allowed over their limit at a recorded size that may only shrink (owner
2026-10-11: size work waits for Glamsterdam; test chains such as the SCaaS testnet allow 65,536 / 131,072 B). Logic in `public` /
`external` library functions (the four PQZ libraries, `ZetherLib`, `WrappedLib`, `GovernanceLib`, …) is a separately deployed contract
reached by DELEGATECALL and does not count towards a token's size; `internal` library functions are copied into it.

## Foundry profiles

| Foundry profile | EVM | Why |
|---|---|---|
| `default`, `scaas-testnet` | osaka | SCaaS testnet: private Nethermind (Clique, one signer), Fusaka + BPO2, EIP-2537 live, the `PQZ` and ML-DSA precompiles (`src/chains/scaas-testnet/`) |
| `gnosis`, `celo` | osaka | Pectra, then Fusaka; EIP-2537 measured live |
| `bsc`, `polygon`, `base` | osaka | drafts ([networks/evm.md](../../docs/networks/evm.md) §1) |
| `zether` | osaka | the Zether suite (`FOUNDRY_PROFILE=zether forge test --match-path 'test/zether/*'`) |

## Deploying

`script/Deploy.s.sol` (with `DeployBase.sol`) deploys the factory, the token catalogue, the UA registry generation 1
with the per-chain kinds (`UAPrecompileProbe`) and writes `deployments/<key>.json` (NET-EVM-0013: the chain's key from `chain-uids.json`, else `DEPLOY_NAME`), `ua_registry_core_lib` and `ua_registry_aux_lib` included: forge
links and deploys `UARegistryCoreLib` and `UARegistryAuxLib` by CREATE2 before the registry, each behind the same release gas gate. No script deploys a
registry generation 2. `script/ZetherE2E.s.sol` is the classical Zether e2e (`scripts/e2e-zether.sh`: an anvil, or the
SCaaS testnet with `RPC`), direct calls and relayed named entries. The SCaaS testnet's PQZ stack is deployed and exercised
end to end by `script/pqz/e2e.py` (logs in `runs/`, e.g. the live addresses of the latest run at the end of each log).

A signed call is a named entry: the `Envelope` or `UAEnvelope`, the op's explicit parameters, then the signature, over the
entry's own typed struct:

```solidity
token.mtxConfidentialTransferSingle(envelope, args, proof, pqzAuth, accHint, sig);   // bytes sig, an EOA's EIP-712
token.uaConfidentialTransferSingle(uaEnvelope, args, proof, pqzAuth, accHint, uaSig); // UASig{keyData, signature, members}
registry.registerMsig(structure, attrs, memberSigs, pqzPop);                          // MsigStructure, UAAttrs, MemberSig[]
```

The generic `mtxExecute` / `uaExecute` stay for a mixed batch or an op without a named entry. `pqzAuth` is the holder's
`UASig` over the typed `PqzAuth` of the statement. Type strings and calldata per op: `../vectors/typed/typed_ops.json`.

## Design notes

- **EIP-712, not `personal_sign`**: wallets show the struct. Signatures are low-s, `ecrecover` is never used raw.
- **The `mode` bitmask** (`common/MetaTxLib.sol`, `supportedModes() = 0xF3`) is signed; an unbound `relayer` /
  `feeRecipient` is hashed as `address(0)`, so a signature never validates under another mode
  ([metatx.md](../../docs/contracts/metatx.md#digest)).
- **No `isEOA`.** `extcodesize == 0` is true for undeployed wallets, contracts in their constructor and (EIP-7702)
  delegated EOAs; contracts accept both kinds of signer through ERC-1271 (`SigCheck`). Allowances are only between
  contracts (`ERC20MetaTx`: `approve` refuses a non-contract spender, `transferFrom` a non-contract caller).
- **Token fees in ppm** (1e6), hard cap 1 % = 10,000 ppm of an amount; an absolute `FIXED` token fee on a call that moves no
  amount is uncapped ([CTR-MTX-0020](../../docs/contracts/metatx.md#CTR-MTX-0020)). The gas fee is the submitter's, never in an intent.
