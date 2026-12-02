# `chain_uid` derived from the genesis hash and the chain id: design

**Status:** SPECIFIED; nothing built. Owner ruling 2026-12-02 (owner: yes), recorded as a Change of
[NET-ALL-22](../../decisions.md#NET-ALL-22) and [CTR-GEN-05](../../decisions.md#CTR-GEN-05) in `decisions.md`; the normative
text is [NET-ALL-22](../../networks/README.md#NET-ALL-22) and [CTR-GEN-05](../../contracts/README.md#CTR-GEN-05). Plan:
[`2026-12-02-chain-uid-derived.md`](../plans/2026-12-02-chain-uid-derived.md). Lands before the SCaaS mainnet (22777) launches;
every chain is test-only, so there is no migration and no compatibility path. UNAUDITED.

## 1. The ruling and what it replaces

Status: SPECIFIED.

Old: `chain_uid` is the chain's raw genesis block hash. Genesis hashes are not unique (Ethereum and ETC, Avalanche C-Chain and
Fuji share one; a private chain could copy one), so the docs made chain identity the pair `(chainId, chain_uid)` and recorded an
exception: a record that names its home by `chain_uid` alone (`PqChatSession`, `PqTopic`, PqVault's `homeChain`, the registry's
`UAMsigUpdate` and scoped PQZ keys under the portable domain) cannot tell two chains with one genesis apart, so a deploy gate
refuses those kinds on a shared genesis.

New:

```text
chain_uid = keccak256( "scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId) )
```

One 32-byte word identifies a chain. Two chains with one genesis and different chain ids get different words, so the pair rule,
the `homeChain` exception and the deploy gate's kind lists are no longer needed (§8). What stays: two branches of a fork share
genesis **and** chain id, so a fork of a chain we run still becomes a new chain with a new chain id
([NET-ALL-25](../../networks/README.md#NET-ALL-25)).

**Digest formulas do not change.** Every digest, domain, storage key and address formula that takes `chain_uid` takes the same
32-byte word in the same position; only the word's value changes. The inventory (§2) found no exception among signed digests.
What changes form is the place where the word is *produced or checked against a genesis hash*: the factory's `configureChain`,
the deploy scripts and `chain-uids.json`, the RPC identity check of `scaas-rpc` (node, SDK, verifier), two reference readers, the
node's profile checks, and the SDK's non-EVM chain profiles, which today read `chain_uid` back as the family's native identity
(§7). No non-EVM contract binds `chain_uid`; their signed payloads keep the family's native identity (§9).

## 2. Inventory

Status: SPECIFIED (a survey of the tree at `cf9fbfdf7`, `legacy/` excluded). "Pass-through" means the code takes a configured or
on-chain word and puts it into a digest or compares it with another word; such code needs no change.

### 2.1 Contracts (EVM, Hedera)

| Site | What it does today | Change |
|---|---|---|
| `src/factory/OpenFactory.sol` `configureChain` (lines 157–183), `_history` | `chainUid_` must equal `BLOCKHASH(0)` (≤ 256 blocks) else EIP-2935's answer for block 0, when there is one (`ChainUidNotGenesis`); a reference block ties the transaction to this chain | compares with the derived word (§4) |
| `OpenFactoryLib.checkRouter` | the router's `chainUid()` = `chainUid_` | pass-through |
| constructors taking `chainUid_`: `SaltedEIP712`, `MetaTxBase`, `MetaTxAddressBase`, `WalletExecute`, `SmartKeyAccount`, `SmartKeyAccountFactory`, `MandateWallet`, `HederaMandateWallet`, `ERC20MetaTx`, `GovernanceRouter`, `ComplianceRegistry`, `UARegistry` | immutable word, salt of every domain | pass-through (values move, addresses of these per-chain contracts move) |
| `ChainEnv` appended to every factory-made clone (`IFactoryToken.ChainEnv.chainUid`) | the factory's word | pass-through |
| every digest that binds `chain_uid` (the table of [avax spec §8.1](2026-11-21-avax-polkadot-arweave.md#t1-digest-audit): `SaltedEIP712` domains, `UAKinds` chain-bound and portable records, `LiquidityLib`, PQZ and Zether transcripts and tags, PqChat's `homeChain` and `EntryRef`, `OpenFactory` release keys) | word in a fixed position | pass-through |

One contract site changes. No other contract reads a genesis hash.

### 2.2 Deploy scripts and the chain table

| Site | Today | Change |
|---|---|---|
| `script/DeployBook.sol` `_chainUid` | `CHAIN_UID` env, default the RPC's block 0 (rolled to block 1), must equal it | derives from block 0 and `block.chainid`; `CHAIN_UID` must equal the derived word |
| `DeployBook.sol` `_bookKey`, `_bookRows` | row by `(chainid, chainUid)`; `CHAIN_PAIR_TAKEN`, `CHAIN_UID_PRIVATE` | row by `chainUid`; private check on `genesisHash` (§5) |
| `DeployBook.sol` `_requireKindHere`, `_kindLists`; callers in `DeployBase.sol` (5) and `script/onchain/PqChat.s.sol` (1) | `HOME_CHAIN_SHARED_GENESIS`, `KIND_UNKNOWN` | retired (§8) |
| `script/deploybook.py` `resolve`, `find`, `table`, `kind_check`, CLI `kind-check` | same rules in Python | as the Solidity; `kind_check` retired |
| `scripts/deploy.sh` (kind loop, lines 150–156; `CHAIN_UID` comment) | `kind-check` per kind | loop removed; comment |
| `smartcontracts/evm/chain-uids.json` | 30 rows (28 EVM, 2 Hedera), `chainUid` = raw genesis; `homeChainKinds`, `otherKinds` and their notes | each row gains `genesisHash` (the old value) and `chainUid` becomes the derived word; kind lists removed |
| `smartcontracts/evm/src/chains/*/README.md` (20) | quote the row's `chainUid` | quote both |
| `script/pqz/e2e.py` `run` | `uid` = block 0 | derived |
| `script/onchain/vcheck.py`, `script/onchain/OnchainBase.sol` (`bookUid`), `script/onchain/matrix.sh` | pass block 0 to the book resolver; comments | the resolver derives (§5); comments |
| `pqz-core/nethermind/chain/genesis-hash.py` | prints the genesis hash, called "= chainUid" | prints both, the derived word for the chainspec's chain id |
| tests: `test_deploybook.py`, `test_deploy_pqchatstore.py`, `test/governance/DeployBook.t.sol`, `test/v2/ChainNeutralFactory.t.sol`, `test/helpers/EnvKit.sol`, `test/helpers/DeployHarness.sol` | fixtures with block 0 = `chainUid` | §4, §5 |

### 2.3 Node (`scaas-node`) and `scaas-rpc`

| Site | Today | Change |
|---|---|---|
| `clients/scaas-rpc/src/evm.rs` `EvmPool::uid` (464–516) | block 0 vs the pin, else block 0 is the word | derived from block 0 and the pool's chain id |
| `scaas-rpc/src/evm.rs` `same_chain` (770–805), used by `pool.rs` `identity_ok` | endpoint's `eth_chainId` and block 0 vs pin or endpoint 0 | block 0 derived before the comparison |
| `scaas-node/src/config.rs` `check_chain_pairs`, `private_rows`, `check_private`, `check_resolved_pair`, `CHAIN_UIDS` | pair `(chain id, chain_uid)`; private genesis under another chain id | one word; private check by deriving each private row's `genesisHash` with the profile's chain id (§6) |
| `scaas-node/src/adapters/evm.rs` `start_check`; `chain.rs` `Chain::uid`; `guard.rs` `bound`; `config.rs` `order_ua_line`; `mesh/`, `typed.rs`, `dex.rs` | through `EvmPool::uid`, or word vs word | pass-through |
| `scaas-node/node.example.toml` (scaas-testnet line 103, about 16 commented public rows), `config.rs` and `adapters/evm.rs` test literals | raw genesis | derived |
| node fixtures (`submit.rs`, `gateway.rs`, tests with a fake block 0 equal to the pin) | block 0 = pin | block 0 = a genesis word, pin = its derived word |

Non-EVM adapters bind no `chain_uid`: they compare the family's native identity (`network`) with the RPC
([NET-ALL-22](../../networks/README.md#NET-ALL-22) per family). Unchanged.

### 2.4 Clients

| Crate | Sites that derive, check or decode | Pass-through |
|---|---|---|
| `scaas-rpc` | §2.3 (EVM, Hedera) | the non-EVM identity probes compare native identities, not `chain_uid` |
| `ua-rs` | `src/bin/pqz-read.rs` `configured` (489–499), CLI-UAL-32 R2: block 0 vs `--chain-uid` | `wallet/policy.rs`, `facade/pqz.rs` |
| `zether-prover` | `src/bin/zether-read-balance.rs` `configured` (366–376), same R2 check; `src/zether.rs:61` doc comment | the rest |
| `scaas-sdk` | `src/lib.rs` decodes `chain_uid` into the native identity: NEAR (500, base58), Algorand (513, base64), Solana (561, base58), Sui (603, base58); Soroban (579) checks `sha256(passphrase) == chain_uid`; doc comments `lib.rs` 274–293, `config.rs` 179–185 | EVM pins handed to `EvmPool` (`lib.rs` 644, `account/restore.rs` 110); `chainUid()`, `eip712Domain` salt, gateway announcements, `env.chain_uid` comparisons |
| `scaas-pqz-verifier` | through `EvmPool::same_chain` | registry `chainUid()` vs config |
| `pqchat-core`, `pqvault-core`, `scaas-cli` | none in `src` | tests read `cast block 0` as the word |
| `clientkeys`, `ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` | none | all |
| `pqz-core` (`ffi`, `stmt`, `pqzl`) | none | all |

Tests that set a fake block 0 equal to `chain_uid` or read `cast block 0` as the word: `scaas-rpc` (`evm_fakes.rs`, `pool.rs`,
`common/mod.rs`, `anvil.rs`, `evm_chain_profiles.rs`, which also asserts that ETH/ETC and Avalanche/Fuji share a word, the case
this ruling ends), `scaas-sdk` (about 25 fixtures, `e2e.rs`, `wallet.rs`, the three Soroban tests), `ua-rs` `tests/pqz_read.rs`,
`zether-prover` `tests/read_balance.rs`, `pqchat-core`, `pqvault-core`, `scaas-cli`, `scaas-pqz-verifier` (`service.rs`,
`anvil.rs`).

### 2.5 Vectors

No row of `smartcontracts/vectors/` holds a word derived from a live genesis. Every `chainUid`, `salt` and `homeChain` there is a
fixed test word: `label(...)` / `keccak256(label)` words of `ua-vectors.mjs`, `typed-ops-vectors.mjs`, `pq-vectors.mjs`,
`pqz3k-vectors.mjs`, `pqchat-vectors.mjs`, `pqvault-vectors.mjs`; `0xC1…C1` / `0xC2…C2` of `pqz-vectors.rs`; and
`0x24e43dcb…c464`, the first testnet genesis hash, frozen as a constant on 2026-10-22 (`ua/sign.json`, `ua/liquidity_kat.json`,
`metatx/servicepull.json`, `factory/create3_kat.json`, `pqz/*/state.json`, `pqz/n2304-kmax4096/verdict.json`,
`zether/state.json`). **No vector is regenerated** and no PQZ vector or gate-read file moves, so the PQZ full gate is not
triggered. The family vectors (`families/soroban.json` network ids, `near-vectors.json` and `algorand-vectors.json` test genesis
words, `ton-vectors.json` global id) carry native identities, which do not change (§9). New: one KAT file (§3).

### 2.6 Non-EVM families

No Soroban, Solana, NEAR, Algorand, Aptos, Sui, TON or Cosmos contract has a `chain_uid` or a `homeChain`; each binds its native
identity in its signed payload (§9). The only non-EVM `chain_uid` in code is the SDK's chain profile word (§2.4).

### 2.7 Docs that define `chain_uid` as the raw genesis hash

Changed with this spec (§10): `networks/README.md` (NET-ALL-22, NET-ALL-25), `contracts/README.md` (CTR-GEN-05),
`contracts/accounts.md` (§1.10, the `IUARegistry` comment), `contracts/token-wrappers.md` (CTR-TOK-29), `contracts/zether.md`,
`contracts/pq-zero-knowledge.md`, `networks/evm.md` (NET-EVM-05, NET-EVM-13), `networks/solana.md` (NET-SOL-01),
`networks/hedera.md`, `node/gateway.md` (NODE-GW-07), `node/store.md`, `node/submit-lanes.md`, `clients/app.md` (CLI-APP-22),
`clients/ua-libraries.md` (CLI-UAL-32), `clients/scaas-rpc.md`, `clients/scaas-sdk.md`, `architecture.md` (glossary),
`integration-odoo-example.md`. Older plans and specs keep their text as history; this spec and the decision entry supersede them.

## 3. The derivation

Status: SPECIFIED.

```text
preimage  = "scaas.chain-uid.v1"        18 bytes, ASCII, no length prefix, no terminator
          ‖ genesisHash                 32 bytes, raw
          ‖ chainId                     32 bytes, unsigned big-endian (uint256)
chain_uid = keccak256(preimage)         Keccak-256 (Ethereum's, padding 0x01), 82-byte input
```

Solidity: `keccak256(abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId))` with `bytes32 genesisHash`,
`uint256 chainId`. `chain_uid ≠ 0` (a zero word stays refused everywhere it is refused today).

**Known answer (SCaaS testnet).** `genesisHash` = `0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2`, the hash
`pqz-core/nethermind/chain/genesis-hash.py` computes for `pqz-core/nethermind/chain/scaas-testnet/genesis.json` (its `--check`
passes; the value pinned in `chain-uids.json`), `chainId` = 22779 (`0x58fb`):

```text
preimage  = 73636161732e636861696e2d7569642e7631
            4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2
            00000000000000000000000000000000000000000000000000000000000058fb
chain_uid = 0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19
```

Computed three ways with the same result: `cast keccak 0x7363…58fb` (Foundry 1.9.0), pycryptodome 3.19.1
`Crypto.Hash.keccak` (256), and `eth_hash`. A second pair shows the case the ruling closes: Ethereum's genesis
`0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3` gives
`0x30ef9194d58ca45f21ebd08da34a1da098dc84ed0c04848941baece35585c053` for chain id 1 and
`0x155ce1e58fff29a95f2e524ccc5d58e14005c5a5df827e55d68aab8041f90f13` for chain id 61 (ETC). These rows, one per form of §9's
table, and negative rows (chain id changed by one, genesis changed by one bit, the tag without `.v1`) go into a new vector file
`smartcontracts/vectors/chainuid/chain_uid.json`, written by its generator and read by every language that derives the word
(Solidity, Python, Rust; §7).

One helper per language, no copy elsewhere: Solidity `src/common/ChainUid.sol` (`ChainUid.derive`, an `internal pure` library
function), Python a `chain_uid(genesis, chain_id)` in `script/deploybook.py` on the stdlib Keccak of
`pqz-core/nethermind/chain/eth.py` (which `genesis-hash.py` already uses), Rust `scaas_ua::chain_uid` in `ua-rs` (under
`scaas-rpc`, the SDK and the node). `zether-prover`, which does not depend on `ua-rs`, computes it inline with its own Keccak
for its one reader and reads the same KAT.

## 4. The contract check: `configureChain`

Status: SPECIFIED.

`OpenFactory.configureChain(chainUid_, noticePeriod_, govRouter_, govRouterCodeHash, refBlock, refHash)` keeps its ABI, its
order of checks and its errors. The genesis comparison becomes:

```solidity
bytes32 g = block.number <= 256 ? blockhash(0) : _history(0);
if (g != bytes32(0)) {
    bytes32 want = ChainUid.derive(g, block.chainid);
    if (want != chainUid_) revert ChainUidNotGenesis(chainUid_, want);
}
```

- **Provable** (`BLOCKHASH(0)` within 256 blocks, else EIP-2935's answer for block 0): the word must be the derived word for this
  chain's genesis and its live `block.chainid`. `ChainUidNotGenesis`'s second argument is now the expected (derived) word, not the
  raw genesis hash; the error's signature is unchanged.
- **Not provable** (no answer: nothing to compare): unchanged. The reference block (`refBlock ≠ 0` must have `refHash`, no answer
  is a mismatch) ties the transaction to this chain, against a sibling with the same chain id.
- Every other contract keeps taking the word (constructor immutable or `ChainEnv`); the contract is the authority only where it can
  prove the genesis, as today.

Tests that only need a configured factory keep their fixed words and make the proof answer nothing (`vm.setBlockhash(0, 0)` in
`EnvKit` and `DeployHarness`), so no test or vector word moves; `ChainNeutralFactory.t.sol` covers the derivation (a genesis word,
the derived word accepted, the raw genesis refused, another chain id refused) and reads the KAT.

## 5. Deploy and `chain-uids.json`

Status: SPECIFIED.

- **Deploy.** `DeployBook._chainUid()` reads block 0 as today (rolled to block 1) and returns
  `ChainUid.derive(block0, block.chainid)`; `CHAIN_UID`, when set, must equal that word ("CHAIN_UID differs from the derived word
  of the RPC's block 0 and chain id"). Every contract that takes the word gets the derived word; `configureChain` gets it too.
- **The table.** Each row of `chain-uids.json` carries `genesisHash` (block 0 as the RPC reports it; Hedera: the relay's block-0
  hash, as today) and `chainUid` = `chain_uid(genesisHash, chainId)`. `deploybook.py` checks the derivation of every row on every
  read (`CHAIN_UID_DERIVATION`), as it already checks the whole table. The top-level description says what each field is.
- **Lookup.** A chain's row is the row whose `chainUid` is the derived word (its `chainId` then equals the chain's by
  construction). `CHAIN_PAIR_TAKEN` becomes "two rows with one `chainUid`" (name kept). `CHAIN_UID_PRIVATE` compares
  `genesisHash`: a chain with no row whose block 0 is a private row's `genesisHash` is refused, as today
  ([NET-ALL-25](../../networks/README.md#NET-ALL-25)). `deploybook.py`'s `resolve` and `find` take the RPC's block 0 and chain id,
  as their callers (`vcheck.py`, `e2e.py`) already pass them, and derive.
- **Books.** `deployments/<key>.json` keeps its header (`key`, `name`, `chainId`, `chainUid`, `network`); `chainUid` is the derived
  word.
- **Retired** (§8): `homeChainKinds`, `otherKinds` and their notes in the table; `_requireKindHere` and its six calls,
  `kind_check` and the `kind-check` CLI, the kind loop of `deploy.sh`, the errors `HOME_CHAIN_SHARED_GENESIS` and `KIND_UNKNOWN`.
  The retired code moves to `smartcontracts/evm/legacy/chain-uid-pair/` (backup, not delete).

## 6. The node

Status: SPECIFIED.

- **Profile.** `chain_uid` in a chain profile ([NET-ALL-24](../../networks/README.md#NET-ALL-24)) is the derived word. An unset
  `chain_uid` is derived from the RPC's block 0 and the profile's `evm_chain_number`, as an unset one is the RPC's block 0 today.
- **NODE-GW-07.** At chain activation, at every start and on every RPC (re)connect: `eth_chainId` = the profile's chain id (as
  today), and `chain_uid(block 0, chain id)` = `chain.chain_uid`, block 0 from ≥ `finality_quorum` endpoints; every registered
  contract's `chainUid()` = `chain.chain_uid` (unchanged). The derivation lives in `scaas-rpc`'s `EvmPool` (`uid`, `same_chain`),
  so the node, the SDK and the PQZ verifier share it. A pruned endpoint without block 0 is handled as today (a checkpoint, else
  `ChainIdentityUnreadable`).
- **Start checks** ([NET-ALL-25](../../networks/README.md#NET-ALL-25)): no two profiles share a `chain_uid`
  (`CHAIN_PAIR_TAKEN`); a profile whose `chain_uid` equals `chain_uid(g, its chain id)` for a private row's `genesisHash` `g` and
  whose key is not that row's is refused (`CHAIN_UID_PRIVATE`); the check at lane start runs over the word the RPC resolves.
- Non-EVM adapters: unchanged (§9).

## 7. Clients

Status: SPECIFIED.

- **`scaas-rpc`**: §6; every EVM and Hedera consumer (node, SDK, `scaas-pqz-verifier`, `scaas-cli`, app cores) gets the derived
  check by it. The docs line ([CLI-RPC-03](../../clients/scaas-rpc.md)) says "the block 0 hash, derived with the chain id
  ([NET-ALL-22](../../networks/README.md#NET-ALL-22))".
- **Reference readers** (`ua-rs` `pqz-read`, `zether-prover` `zether-read-balance`), [CLI-UAL-32](../../clients/ua-libraries.md#CLI-UAL-32)
  R2 "known chain": `eth_chainId` = `--chain-id` and `chain_uid(block 0, chain id)` = `--chain-uid`; the error text names the
  derived word.
- **`scaas-sdk`, EVM and Hedera**: unchanged code; its chain profiles carry the derived word (the EVM profile tests read
  `chain-uids.json`'s `genesisHash` for the fake block 0 and its `chainUid` as the pin; the test that asserted ETH/ETC and
  Avalanche/Fuji share a word now asserts they differ).
- **`scaas-sdk`, non-EVM**: the chain profile's `chain_uid` is the derived word of §9's table and can no longer be decoded into the
  native identity. Each family's `FamilyParams` names its native identity in the family's own form (NEAR and Solana `genesis`,
  base58; Algorand `genesis`, base64; Sui `genesis_checkpoint`, base58; Soroban `passphrase`, already present; Aptos `chain_id`,
  Cosmos chain id and TON global id, already present); `Sdk::open` derives the word from it and refuses a profile whose
  `chain_uid` differs (`Argument`, as the Soroban check does today). The family clients are named by the native identity, as now.
  `SignedOpBlob.chain_uid` carries the derived word; the import check "the blob's `chain_uid` and the family's network identity
  equal the chain profile's" is unchanged in form. Solana: `getGenesisHash` = `Config.network` = the profile's `genesis` (was:
  its `chain_uid`).
- **No change**: `clientkeys`, every `ua-*` binding, `pqz-core`, `pqchat-core` and `pqvault-core` sources (pass-through).
  Signing clients keep filling `domain.salt` from the chain profile or `eip712Domain()`.

## 8. What replaces the pair rule

Status: SPECIFIED.

- [NET-ALL-22](../../networks/README.md#NET-ALL-22): a chain is identified by its `chain_uid` alone; `(chain_key, chain_uid)` and
  `(chainId, chain_uid)` are no longer needed to identify it (the chain key still names a chain profile). The sentence "`chain_uid`
  alone is not unique … a chain is identified by `(chainId, chain_uid)` together" goes.
- [NET-ALL-25](../../networks/README.md#NET-ALL-25): "no two chain profiles share the pair `(chainId, chain_uid)`" becomes "no two
  chain profiles share a `chain_uid`" (equivalently, the pair `(chainId, genesisHash)`); public chains with one genesis are told
  apart by the word itself. The fork rule and the private-genesis rule (unique `extraData` nonce; a private chain's genesis hash in
  no other profile) stay.
- The `homeChain` exception goes: a record that names its home by `chain_uid` alone (`PqChatSession`, `PqTopic`, `EntryRef`,
  PqVault's records, the registry's `UAMsigUpdate`, `UAPqzScopedKey`, `UAPqzScopedKeyRecord`, `OpenFactory`'s release keys) names
  one chain. The deploy gate's kind lists and refusal (`homeChainKinds`, `HOME_CHAIN_SHARED_GENESIS`) are retired (§5), and the
  client refusal of such a home on a shared genesis (avax spec O3) is moot. The typed records with a chain id that the avax spec
  named as the condition for those kinds on a shared genesis are not needed.
- `chain-uids.json`'s description loses "chain_uid alone is NOT unique … a chain is (chainId, chain_uid)".

## 9. Non-EVM families

Status: SPECIFIED. No non-EVM contract changes: each family's signed payload binds the native identity its runtime or host checks
(Soroban network id in the host preimage, Algorand `global GenesisHash`, Aptos `chain_id::get()`, Cosmos `env.block.chain_id`,
TON config 19, NEAR's and Solana's stored genesis hash, Sui's `Root.network`), and that binding is unchanged. Where SCaaS names a
non-EVM chain by one word (a chain profile, a `SignedOpBlob`, any record naming a home chain), the word is `chain_uid` of the same
formula, with these inputs:

| Family | `genesisHash` input (32 bytes) | `chainId` input |
|---|---|---|
| EVM | block 0 hash | EIP-155 chain id |
| Hedera | block 0 hash as the JSON-RPC relay reports it ([hedera.md](../../networks/hedera.md#payload)) | 295–298 |
| Soroban | network id = `sha256(passphrase)` | 0 |
| Solana | genesis hash (`getGenesisHash`, base58-decoded) | 0 |
| NEAR | genesis hash (`status.genesis_hash`, base58-decoded) | 0 |
| Algorand | genesis hash (`genesis-hash`, base64-decoded) | 0 |
| Sui | genesis checkpoint digest (its first 4 bytes are the chain identifier the clients check) | 0 |
| Cosmos | `sha256(chain_id)` (UTF-8, the string the runtime binds; the Soroban form) | 0 |
| Aptos | 32 zero bytes (the runtime binds only the integer) | `chain_id` (u8) |
| TON | 32 zero bytes (the runtime binds only the integer) | global id (config 19, `int32`, as `int256` two's complement: `-239` → `0xff…ff11`) |

The rule behind the rows: the 32-byte identity the family binds or the SDK already pins, raw; a string identity hashed with
`sha256`, as Soroban's own network id is; an integer-only identity in the `chainId` slot with a zero `genesisHash`. The word
separates chains only as far as the family's identity does (Aptos localnets all use chain id 4, as their signatures already
cannot tell them apart); [NET-ALL-25](../../networks/README.md#NET-ALL-25)'s profile check refuses two profiles with one word,
across families too. The rows for Sui, Cosmos, Aptos and TON have no identifier fixed in the docs today (the SDK spec says "as
their family pages pin them"); they are a controller proposal (owner: no) put to the owner (§12).

## 10. Docs

Status: SPECIFIED. NET-ALL-22 and CTR-GEN-05 carry the formula, the KAT reference and the SPECIFIED status; the other docs of §2.7
replace "the genesis hash" by "`chain_uid` ([NET-ALL-22](../../networks/README.md#NET-ALL-22))" or "the RPC's block 0, derived with
the chain id", and keep no copy of the formula (one rule, one place). Each changed sentence carries SPECIFIED until its code lands.

## 11. The testnet reset

Status: PLANNED (owner's step). The SCaaS testnet (22779) is reset and redeployed at its next reset with the derived word: its
`chain-uids.json` row is rewritten from the reset genesis (`genesis-hash.py` prints both values), every per-chain contract
(`UARegistry`, `GovernanceRouter`, `SmartKeyAccountFactory`, mandate wallets, `ComplianceRegistry`) gets a new address, the
factory is configured with the derived word, and every book, node profile and client profile follows from the deploy. Signatures,
records and books made under the old word are not carried over. Nothing touches the live testnet before that reset.

## 12. Owner question

Status: open.

- **Q1.** The `genesisHash` / `chainId` inputs for Sui (genesis checkpoint digest, 0), Cosmos (`sha256(chain_id)`, 0), Aptos (zero,
  `chain_id`) and TON (zero, global id as `int256`) in §9. No code uses a word for these four families today, so nothing waits on
  the answer; the SDK task for them (plan T7) waits.
