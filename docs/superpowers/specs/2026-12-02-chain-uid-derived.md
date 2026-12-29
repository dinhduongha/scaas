# `chain_uid` derived from the genesis hash and the chain id: design

**Status:** BUILT on branch `chain-uid-derived` for EVM and Hedera (plan T1–T6), for Soroban, Solana, NEAR and Algorand
(T7a) and for Sui, Cosmos, Aptos and GRAM (T7b, on recorded answers; the GRAM localnet end-to-end run later, owner 2026-12-03);
the testnet reset (§11) PLANNED. The section tags below date from
the design; the component docs carry the status per sentence. Owner rulings of 2026-12-02 (owner: yes), recorded as Changes of
[NET-ALL-0022](../../decisions/NET-ALL-0022.md) and [CTR-GEN-0005](../../decisions/CTR-GEN-0005.md) in `decisions.md`; the normative
text is [NET-ALL-0022](../../networks/README.md#NET-ALL-0022) and [CTR-GEN-0005](../../contracts/README.md#CTR-GEN-0005). Plan:
[`2026-12-02-chain-uid-derived.md`](../plans/2026-12-02-chain-uid-derived.md). Lands before the SCaaS mainnet (22777) launches;
every chain is test-only, so there is no migration and no compatibility path. UNAUDITED. Revision 2 (2026-12-02, after the
Fable review of revision 1 in six areas, and the owner's ruling on Q1): the non-EVM word carries a family label and each
family's strongest identity (§9, §12); the inventory, the deploy and node checks, the KAT rows and the fork claim are corrected.

## 1. The ruling and what it replaces

Status: SPECIFIED.

Old: `chain_uid` is the chain's raw genesis block hash. Genesis hashes are not unique (Ethereum and ETC, Avalanche C-Chain and
Fuji share one; a private chain could copy one), so the docs made chain identity the pair `(chainId, chain_uid)` and recorded an
exception: a record that names its home by `chain_uid` alone (`PqChatSession`, `PqTopic`, PqVault's `homeChain`, the registry's
`UAMsigUpdate` and scoped PQZ keys under the portable domain) cannot tell two chains with one genesis apart, so a deploy gate
refuses those kinds on a shared genesis.

New (EVM; owner 2026-12-02):

```text
chain_uid = keccak256( "scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId) )
```

One 32-byte word identifies an EVM chain. Two chains with one genesis and different chain ids get different words, so the pair
rule, the `homeChain` exception and the deploy gate's kind lists are no longer needed (§8). What stays: two branches of a fork
share genesis **and** chain id, so a fork of a chain we run still becomes a new chain with a new chain id
([NET-ALL-0025](../../networks/README.md#NET-ALL-0025)); and a contract stores the word it was deployed with, so a fork that changes
its chain id and keeps its state is a stated residual (§8).

**Digest formulas do not change.** Every digest, domain, storage key and address formula that takes `chain_uid` takes the same
32-byte word in the same position; only the word's value changes. The inventory (§2) found no exception among signed digests.
What changes form is the place where the word is *produced or checked against a genesis hash*: the factory's `configureChain`,
the deploy scripts and `chain-uids.json`, the RPC identity check of `scaas-rpc` (node, SDK, verifier), two reference readers and
the node's profile checks. Hedera runs the same contracts and the same `scaas-rpc` path, so it follows the EVM rule with the
relay's block 0 and chain ids 295–298. No non-EVM contract binds `chain_uid`; where SCaaS names a non-EVM chain by one word
(the SDK's chain profile, a `SignedOpBlob`), the word is the same formula over a family-labelled input (§9; owner ruling on Q1,
§12), and the SDK's non-EVM chain profiles, which today read `chain_uid` back as the family's native identity, change form (§7).

## 2. Inventory

Status: SPECIFIED (a survey of the tree at `cf9fbfdf7`, `legacy/` excluded; line numbers are that tree's). "Pass-through" means
the code takes a configured or on-chain word and puts it into a digest or compares it with another word; such code needs no
change. A site below that the build finds missing is added to the task that owns its file, never left for the round's end.

### 2.1 Contracts (EVM, Hedera)

| Site | What it does today | Change |
|---|---|---|
| `src/factory/OpenFactory.sol` `configureChain` (lines 157–183), `_history` | `chainUid_` must equal `BLOCKHASH(0)` (≤ 256 blocks) else EIP-2935's answer for block 0, when there is one (`ChainUidNotGenesis`); a reference block ties the transaction to this chain | compares with the derived word (§4) |
| `src/factory/IOpenFactory.sol` `ChainUidNotGenesis(bytes32 given, bytes32 provable)` | second argument the provable genesis hash | NatSpec; the parameter renamed `expected` (the selector does not change) |
| `OpenFactoryLib.checkRouter` | the router's `chainUid()` = `chainUid_` | pass-through |
| constructors taking `chainUid_`: `SaltedEIP712`, `MetaTxBase`, `MetaTxAddressBase`, `WalletExecute`, `SmartKeyAccount`, `SmartKeyAccountFactory`, `MandateWallet`, `HederaMandateWallet`, `ERC20MetaTx`, `GovernanceRouter`, `ComplianceRegistry`, `UARegistry` | immutable word, salt of every domain | pass-through (values move, addresses of these per-chain contracts move) |
| `ChainEnv` appended to every factory-made clone (`IFactoryToken.ChainEnv.chainUid`) | the factory's word | pass-through |
| every digest that binds `chain_uid` (the table of [avax spec §8.1](2026-11-21-avax-polkadot-arweave.md#t1-digest-audit): `SaltedEIP712` domains, `UAKinds` chain-bound and portable records, `LiquidityLib`, PQZ and Zether transcripts and tags, PqChat's `homeChain` and `EntryRef`, `OpenFactory` release keys) | word in a fixed position | pass-through |

One contract site changes. No other contract reads a genesis hash. `OpenFactory` is 34,974 B at the size gate's `plain` form,
312 B under that form's error line (35,286 B); the plan measures the change, and above the ratchet or the line the allowed
lever is the owner's of 2026-12-02: code moved into the linked external library `OpenFactoryLib`, or that library split into a
further linked external library ([ARCH-POS-0029](../../decisions/ARCH-POS-0029.md); plan T2). No other lever without the owner.

### 2.2 Deploy scripts and the chain table

Paths are under `smartcontracts/evm/` unless they start with `smartcontracts/` or `pqz-core/`.

| Site | Today | Change |
|---|---|---|
| `script/DeployBook.sol` `_chainUid` | `CHAIN_UID` env, default the RPC's block 0 (rolled to block 1), must equal it; a zero block 0 refused | derives from block 0 and `block.chainid`; `CHAIN_UID` must equal the derived word; the zero guard stays on the raw block 0 (§5) |
| `DeployBook.sol` `BookRow`, `_bookRowsAt`, `_bookKey` | row by `(chainid, chainUid)`; `CHAIN_PAIR_TAKEN`, `CHAIN_UID_PRIVATE` compare `chainUid` | `BookRow` and its type string gain `bytes32 genesisHash`; row by `chainUid`; the derivation check; both private checks on `genesisHash` (§5) |
| `DeployBook.sol` `_requireKindHere`, `_kindLists`, `bookKinds`; callers in `DeployBase.sol` (557, 712, 744, 1313, 1481) and `script/onchain/PqChat.s.sol` (139) | `HOME_CHAIN_SHARED_GENESIS`, `KIND_UNKNOWN` | retired (§8) |
| `DeployBase.sol` `_draftFlag`, `_chainUidListed` (262–275), the `require` text at 492 | compare a row's `chainUid` with `uid` | pass-through once both are derived; the text names the derived word |
| `script/deploybook.py` `table`, `resolve`, `find`, `header`, `kind_check`, CLI `key` / `path` / `kind-check`, usage text | same rules in Python; the CLI's second argument is called `<chainUid>` and is block 0 | as the Solidity; a `chain_uid` helper and a kept CLI `chain-uid`; a row lookup `row()`; `kind_check` retired; the usage says `<genesisHash>` (§5) |
| `script/pqz/e2e.py` `run` (1650–1660) | `CTX[:] = [chain, block 0]` | one setter `set_ctx(chain, block0)` that derives; every tool below calls it |
| `script/onchain/pq.py` (1368), `script/onchain/mldsa_on.py` (771), `script/pq_verifiers.py` (111, 358) | each sets `E.CTX[:] = [chain, block 0]`; `CTX[1]` is the chain word of every constructor argument, call argument, digest and book field these tools write (`mldsa_on_pqz.py` 1220, 1325 included) | `e2e.set_ctx` |
| `script/pq_verifiers.py` (177–178, 362–363) | finds its `chain-uids.json` row by `(chainId, chainUid == block 0)`; no row answers `draft_allowed` False without an error | the row through `deploybook.row()`, the lookup `resolve` uses; with the old match the lookup would miss silently once rows are derived, while `DeployBase._draftFlag` finds the row |
| `script/deploy_pqchatstore.py` `chain_key` (169–174), header comment (23) | `deploybook.header(key, name, cid, uid, net)` with `uid` = block 0 | the header's `chainUid` is the derived word |
| callers that already pass the RPC's block 0 to `key` / `path` / `resolve` / `find`: `script/onchain/vcheck.py` (721–737), `script/onchain/mldsa_on.py` (62), `script/onchain/zether_reg.py` (122–124), `script/onchain/zether.sh` (26–27), `script/onchain/matrix.sh` (257–262), `smartcontracts/scripts/deploy.sh` (143–144) | block 0 in | no change of argument (the resolver derives, §5); comments |
| `smartcontracts/scripts/deploy.sh` kind loop (150–156), header comments (9, 13) | `kind-check` per kind; "`CHAIN_UID` (genesis hash …)" | loop removed; comments |
| script headers that call `CHAIN_UID` the genesis hash: `script/Deploy.s.sol` (13), `script/hedera/DeployHedera.s.sol` (12), `script/DeployUAGen.s.sol` (12), `script/onchain/OnchainBase.sol` (28, `bookUid`), `script/ZetherE2E.s.sol` (69), `script/onchain/README.md` (115), `script/onchain/README-mldsa-on.md` (108) | text | the derived word; existing Vietnamese comments keep their language, the fact in them is corrected |
| `smartcontracts/evm/chain-uids.json` | 30 rows (28 EVM, 2 Hedera), `chainUid` = raw genesis; `homeChainKinds`, `otherKinds` and their notes; `description`, `method`, `privateNote` | each row gains `genesisHash` (the old value) and `chainUid` becomes the derived word; kind lists removed; the top-level fields say what each field is (§5) |
| `smartcontracts/evm/src/chains/*/README.md` (23 of 24 name `chain_uid`) | quote the row's `chainUid`; the Avalanche pages say "a chain is (chainId, chain_uid)" | quote both values, written by the helper that rewrites the table |
| `pqz-core/nethermind/chain/genesis-hash.py`, `patch-chainspec.py` | print the genesis hash, called "= chainUid" | print both, the derived word for the chainspec's chain id; wording |
| `pqz-core/nethermind/chain/RUNBOOK.md` (474–488, 571, 771, 871–888) | reset steps with `CHAIN_UID=<genesis hash>` | `CHAIN_UID=<derived word>` (from `genesis-hash.py` or `deploybook.py chain-uid`); past run records stay as written |
| tests: `script/test_deploybook.py`, `script/test_deploy_pqchatstore.py`, `test/governance/DeployBook.t.sol`, `test/governance/GovDeploy.t.sol` (260–282, the kind-gate test), `test/ua/UADeploy.t.sol` (841, a table fixture), `test/v2/ChainNeutralFactory.t.sol`, `test/helpers/EnvKit.sol`, `test/helpers/DeployHarness.sol` (compiled into the tests of 19 forge directories) | fixtures with block 0 = `chainUid`; inline tables without `genesisHash` | §4, §5; every inline table fixture gains `genesisHash` |

### 2.3 Node (`scaas-node`) and `scaas-rpc`

| Site | Today | Change |
|---|---|---|
| `clients/scaas-rpc/src/evm.rs` `EvmPool::uid` (462–516) | block 0 vs the pin, else block 0 is the word | derived from block 0 and the pool's configured chain id |
| `scaas-rpc/src/evm.rs` `same_chain` (764–805), used by `pool.rs` `identity_ok` | endpoint's `eth_chainId` and block 0 vs pin or endpoint 0 | the endpoint's block 0 derived before the comparison with the pin or with the word `uid` kept; with neither (an unpinned pool before `uid` ran) the third source stays as built, the endpoint's raw block 0 against endpoint 0's raw block 0 (§6) |
| `scaas-node/src/config.rs` `check_chain_pairs`, `private_rows`, `check_private`, `check_resolved_pair`, `CHAIN_UIDS` (1326–1400) | pair `(chain id, chain_uid)`; private genesis under another chain id | one word; private check by deriving each private row's `genesisHash` with the profile's chain id (§6) |
| `scaas-node/src/adapters/evm.rs` `start_check`; `chain.rs` `Chain::uid`; `guard.rs` `bound`; `config.rs` `order_ua_line`; `mesh/`, `typed.rs`, `dex.rs` | through `EvmPool::uid`, or word vs word | pass-through |
| `scaas-node/node.example.toml` (scaas-testnet line 103, about 16 commented public rows 185–218, comments 103–104 and 234–235), `config.rs` and `adapters/evm.rs` test literals | raw genesis | derived; the comments say "derived word" (the "DERIVED" of the Hedera rows means the relay's hash) |
| node tests and fakes with block 0 = the pin: `chain.rs` (fakes 631–715, tests 868–900, 1416–1450 with its own `chain_uid_is_block_zero_and_a_wrong_pin_is_refused`, 1734–1748), `adapters/evm.rs` (366–400), `adapters/hedera.rs` (438–470, 606, 836–912), `adapters/mod.rs` (182–200, reads the table row's `chainUid` as block 0), `config.rs` (1551–1604), `dex/venue.rs` (3220), `submit.rs`, `guard.rs` (`block0_of` 2755–2772 and its callers), `gateway.rs` (1195–1244) | block 0 = pin | §6 "Fixtures" |
| rustdoc and log text that says "`chain_uid` (block 0's hash)": `config.rs` 319–321, `adapter.rs` 179, `chain.rs` 207, `scaas-rpc` `evm.rs` 167, 462, 766, `pool.rs` 318, `scaas-pqz-verifier/src/chain.rs` 92, `lib.rs` 437, `main.rs` 29 | text | the derived word |

Non-EVM adapters bind no `chain_uid`: they compare the family's native identity (`network`) with the RPC
([NET-ALL-0022](../../networks/README.md#NET-ALL-0022) per family). Unchanged.

### 2.4 Clients

| Crate | Sites that derive, check or decode | Pass-through |
|---|---|---|
| `scaas-rpc` | §2.3 (EVM, Hedera) | the non-EVM identity probes compare native identities, not `chain_uid` |
| `ua-rs` | `src/bin/pqz-read.rs` `configured` (489–499), CLI-UAL-0032 R2: block 0 vs `--chain-uid`; its usage text (5) | `wallet/policy.rs`, `facade/pqz.rs` |
| `zether-prover` | `src/bin/zether-read-balance.rs` `configured` (366–376), same R2 check; usage text (5, 30: `--chain-uid <genesis hash>`); `src/zether.rs:61` doc comment | the rest |
| `scaas-sdk` | `src/lib.rs` decodes `chain_uid` into the native identity: NEAR (500, base58), Algorand (513, base64), Solana (562, base58), Sui (603, base58); Soroban (579) checks `sha256(passphrase) == chain_uid`; `src/config.rs` `FamilyParams` (162–262) and `fits` (226); doc comments `lib.rs` 274–293, 551, 572, 595, `config.rs` 72, 163–165, 179–185, `wallet/families/solana.rs` 3, `sui.rs` 3; the test-only opener of §6 "Fixtures" (`src/lib.rs`, feature `test-fixtures`, its `compile_error!`) and the self dev-dependency in `Cargo.toml` | EVM pins handed to `EvmPool` (`lib.rs` 644, `account/restore.rs` 110); `chainUid()`, `eip712Domain` salt, `env.chain_uid` comparisons; `check_gateways` (`wallet/families/mod.rs` 288–307) compares a gateway's announced `chain_uid` with the profile's word, whatever the family |
| `scaas-pqz-verifier` (repository root) | through `EvmPool::same_chain` | registry `chainUid()` vs config |
| `pqchat-core`, `pqvault-core`, `scaas-cli` | none in `src` | tests read `cast block 0` as the word |
| `clientkeys`, `ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb` | none | all |
| `pqz-core` (`ffi`, `stmt`, `pqzl`) | none | all |

Tests that set a fake block 0 equal to `chain_uid` or read `cast block 0` as the word: `scaas-rpc` (`evm_fakes.rs`, `pool.rs`,
`common/mod.rs`, `anvil.rs`, `evm_chain_profiles.rs`, which also asserts that ETH/ETC and Avalanche/Fuji share a word, the case
this ruling ends), `scaas-sdk` (about 25 EVM fixtures, `e2e.rs`, `wallet.rs`, the family tests, and the binding test
`bindings/dart/test/e2e_test.dart` 59–64), `ua-rs` `tests/pqz_read.rs`, `zether-prover` `tests/read_balance.rs`, `pqchat-core`,
`pqvault-core`, `scaas-cli`, `scaas-pqz-verifier` (`tests/service.rs` 1343–1375, `tests/anvil.rs`). The list is a starting
point: the plan's fixture tasks begin with a grep for `eth_getBlockByNumber` with `0x0` and `cast block 0` over the crates and
their `bindings/`.

### 2.5 Vectors

No row of `smartcontracts/vectors/` holds a word derived from a live genesis. Every `chainUid`, `salt` and `homeChain` there is a
fixed test word: `label(...)` / `keccak256(label)` words of `ua-vectors.mjs`, `typed-ops-vectors.mjs`, `pq-vectors.mjs`,
`pqz3k-vectors.mjs`, `pqchat-vectors.mjs`, `pqvault-vectors.mjs`; `0xC1…C1` / `0xC2…C2` of `pqz-vectors.rs`; and
`0x24e43dcb…c464`, the first testnet genesis hash, frozen as a constant on 2026-10-22 (`ua/sign.json`, `ua/liquidity_kat.json`,
`metatx/servicepull.json`, `factory/create3_kat.json`, `pqz/*/state.json`, `pqz/n2304-kmax4096/verdict.json`,
`zether/state.json`). **No vector is regenerated** and no PQZ vector or gate-read file moves, so the PQZ full gate is not
triggered. A fixed test word has no known genesis preimage, so a test that must keep such a word as its chain's `chain_uid`
cannot serve a block 0 that derives it: §4 (contracts) and §6 "Fixtures" (Rust) say how those tests run. The family vectors
(under each family: `smartcontracts/vectors/families/`, `smartcontracts/{near,algorand,ton}/vectors/`) carry native identities,
which do not change (§9). New: one KAT file (§3).

### 2.6 Non-EVM families

No Soroban, Solana, NEAR, Algorand, Aptos, Sui, GRAM or Cosmos contract has a `chain_uid` or a `homeChain`; each binds its native
identity in its signed payload (§9). The only non-EVM `chain_uid` in code is the SDK's chain profile word (§2.4). The node's
non-EVM adapters key their chain by `network` and read no `chain_uid`; a non-EVM node profile may set one, which the node
neither derives nor checks (§6).

### 2.7 Docs that define `chain_uid` as the raw genesis hash

Changed with this spec (§10): `networks/README.md` (NET-ALL-0022, NET-ALL-0025), `contracts/README.md` (CTR-GEN-0005 and the
`CHAIN_UID` sentence of the deploy section), `contracts/accounts.md` (§1.10, the `IUARegistry` comment, threat S26),
`contracts/token-wrappers.md` (CTR-TOK-0029), `contracts/zether.md`, `contracts/pq-zero-knowledge.md`, `contracts/settlement.md`,
`networks/evm.md` (NET-EVM-0005, NET-EVM-0013, the transitional deploy paragraph), `networks/hedera.md`, `node/gateway.md`
(NODE-GW-0007 and its "Built" paragraph), `node/store.md`, `node/submit-lanes.md` (the adapter trait comment, the failover
paragraph), `node/ops.md` (the PQZ profile check, one operator note), `node/README.md` (the chain-binding test line),
`clients/app.md` (CLI-APP-0022), `clients/ua-libraries.md` (CLI-UAL-0032), `clients/scaas-rpc.md`, `clients/scaas-sdk.md`,
`clients/pqchat-core.md`, `architecture.md` (glossary), `integration-odoo-example.md`; in `decisions.md` the two entry titles and
a pointer line under each entry whose normative sentence moves. Older plans and specs keep their text as history; this spec and
the decision entry supersede them. Also `networks/solana.md` (NET-SOL-0001) and the SDK spec's chain-profile rule (§8.7 rule 2, and
its Solana cross-check sentence), for the non-EVM word.

## 3. The derivation

Status: SPECIFIED.

```text
preimage  = "scaas.chain-uid.v1"        18 bytes, ASCII, no length prefix, no terminator
          ‖ genesisHash                 32 bytes, raw
          ‖ chainId                     32 bytes, unsigned big-endian (uint256)
chain_uid = keccak256(preimage)         Keccak-256 (Ethereum's, padding 0x01), 82-byte input
```

Solidity: `keccak256(abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId))` with `bytes32 genesisHash`,
`uint256 chainId`. The encoding is injective (a constant tag, then two fixed 32-byte fields); no other `"scaas…"` tag in the tree
equals the tag or is a prefix of it, and 82 bytes is the length of no other packed preimage or struct hash here.

**The helpers are total.** A helper computes the word for every 32-byte `genesisHash` and every `chainId` in `[0, 2^256)`, zero
included, and refuses nothing. "The RPC gave no block 0" and "`chain_uid ≠ 0`" are checks of the callers, which keep them where
they are today (§4, §5, §6).

**Known answer (SCaaS testnet).** `genesisHash` = `0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2`, the hash
`pqz-core/nethermind/chain/genesis-hash.py` computes for `pqz-core/nethermind/chain/scaas-testnet/genesis.json` (its `--check`
passes; the value pinned in `chain-uids.json`), `chainId` = 22779 (`0x58fb`):

```text
preimage  = 73636161732e636861696e2d7569642e7631
            4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2
            00000000000000000000000000000000000000000000000000000000000058fb
chain_uid = 0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19
```

(2026-12-26: that genesis took the RescueVault of 2026-12-03, so the vector file's row and the generator's literal are now
`genesisHash` `0xa9962a6f3fa82855de575ef258272b5265b709d3c104100b930623a15986d87d` and `chain_uid`
`0x3bd22be9dbf3e28db2172bd3c14ead8428c066d503820c9c9f956cc2578cb7f5`, computed the same three ways; the values above and below stay as
the arithmetic of their day.)

Computed three ways with the same result: `cast keccak 0x7363…58fb` (Foundry 1.9.0), pycryptodome 3.19.1
`Crypto.Hash.keccak` (256), and `eth_hash`; the review recomputed it a fourth way with `eth.py`'s stdlib Keccak. A second pair
shows the case the ruling closes: Ethereum's genesis `0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3` gives
`0x30ef9194d58ca45f21ebd08da34a1da098dc84ed0c04848941baece35585c053` for chain id 1 and
`0x155ce1e58fff29a95f2e524ccc5d58e14005c5a5df827e55d68aab8041f90f13` for chain id 61 (ETC).

**The vector file** `smartcontracts/vectors/chainuid/chain_uid.json` is written by its generator and read by every language that
derives the word (Solidity, Python, Rust in `ua-rs` and in `zether-prover`). The EVM and Hedera rows land with the helpers; the
non-EVM rows of §9 land with the SDK tasks that use them (plan T7a, T7b), in the same file.

- Row form: `{name, genesisHash, chainId, chainUid}`, every value `0x` + 64 hex digits, `chainId` the 32-byte big-endian word.
  One reading in every language, no decimal string, no JSON number.
- Positive rows from the chain table: one row per chain of `smartcontracts/evm/chain-uids.json`, in the table's order, from
  its `genesisHash` and `chainId` (owner 2026-12-03; 32 rows today, opBNB 204 and 5611 among them; eight named rows before:
  the SCaaS testnet, Ethereum and ETC on one genesis, Avalanche and Fuji on one, Hedera, Celo Sepolia, Polkadot Hub). A new
  table row is a new KAT row: the generator is rerun and every reader's count literal moves with it.
- Positive synthetic rows over one fixed test genesis word, for the width of the chain id: 0, 2^32 + 1, 2^53 + 1, 2^64 − 1, 2^64,
  2^255, 2^256 − 1; and one row with a zero `genesisHash` (the helpers are total).
- Negative rows: `{name, mistake, genesisHash, chainId, wrongChainUid}`, each over the inputs of a positive row, `wrongChainUid`
  the word the generator computes for one named mistake: `raw-genesis` (the genesis hash itself), `sha3-256` (SHA3-256 of the
  right preimage), `no-tag`, `tag-without-v1`, `tag-nul-terminated`, `tag-length-prefixed`, `abi-encode`, `fields-swapped`,
  `chain-id-little-endian`, `chain-id-8-bytes`, `chain-id-low-32-bits` (on the 2^32 + 1 row), `chain-id-through-f64` (on the
  2^53 + 1 row), `chain-id-low-64-bits` (on the 2^64 row). A reader asserts that its own word for the row's inputs is not
  `wrongChainUid`; the same inputs are a positive row, so a reader that fails says which mistake it made.
- The file's top level carries `positive` and `negative` counts. Every reader checks every row and asserts the two counts it
  checked against the file's and against a literal in the test; no reader skips a row by its shape. The one stated
  exception is the `family` section of §9, which only the readers with the family helper read; the others assert its row count
  as not theirs.
- The generator uses the Python helper (no second Python copy of the formula) and, before it writes, asserts the three literals
  of this section (`0xe3faa0cd…2e19`, `0x30ef9194…c053`, `0x155ce1e5…0f13`), so the file is anchored to values computed outside
  the helper. A second run leaves `git diff` empty.

One helper per language, no copy elsewhere:

- Solidity `src/common/ChainUid.sol`: `ChainUid.derive(bytes32 genesisHash, uint256 chainId)`, an `internal pure` library function.
- Python `chain_uid(genesis_hex, chain_id)` in `script/deploybook.py` (`chain_id` an `int` in `[0, 2^256)`), on the stdlib
  Keccak of `pqz-core/nethermind/chain/eth.py`, which `genesis-hash.py` already uses. `deploybook.py`, stdlib-only today and
  imported by nine scripts, then needs that directory on `sys.path`, as `script/pqz/e2e.py` (58) already does.
- Rust in `ua-rs`, outside every feature (`scaas_ua::keccak256` already is): the core
  `chain_uid_raw(genesis: &[u8; 32], chain_id_be: &[u8; 32]) -> [u8; 32]` and the wrapper
  `chain_uid(genesis: &[u8; 32], chain_id: u64) -> [u8; 32]`, which zero-extends. A signed or wider id never goes through the
  `u64` wrapper. Used by `scaas-rpc`, the SDK and the node, which already depend on `ua-rs`; no new dependency.
- `zether-prover`, which does not depend on `ua-rs`, computes it inline with its own Keccak for its one reader and reads the
  same KAT.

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
  raw genesis hash; the error's signature is unchanged (its parameter is renamed `expected`). No off-chain code decodes it.
- **Not provable** (no answer: nothing to compare): unchanged. The reference block (`refBlock ≠ 0` must have `refHash`, no answer
  is a mismatch) ties the transaction to this chain, against a sibling with the same chain id.
- Every other contract keeps taking the word (constructor immutable or `ChainEnv`); the contract is the authority only where it can
  prove the genesis, as today.

Tests that only need a configured factory keep their fixed words and make the proof answer nothing. `EnvKit.genesis` and
`DeployHarness.deploy` seed **two** sources today, `vm.setBlockhash(0, uid)` and `vm.store(HISTORY, 0, uid)` when the EIP-2935
contract has code; both are cleared (block hash 0 and history slot 0 set to zero), so a test that rolls past block 256 before
`configureChain` gets no answer either, and no test or vector word moves. Whether `vm.setBlockhash(0, bytes32(0))` makes
`BLOCKHASH(0)` answer zero under `isolate = true` is settled by the "no answer" test, which the plan writes first. The provable
path is covered twice: `ChainNeutralFactory.t.sol` (a genesis word, the derived word accepted, the raw genesis refused, another
chain id refused, through `BLOCKHASH(0)` and through EIP-2935; it reads the KAT), and one full-deploy test through
`DeployHarness` with a genesis word `G` seeded and `uid = ChainUid.derive(G, block.chainid)`, so CI runs `DeployBase` →
`configureChain` on the derived comparison, not only the machine's anvil deploy.

## 5. Deploy and `chain-uids.json`

Status: SPECIFIED.

- **Deploy.** `DeployBook._chainUid()` reads block 0 as today (rolled to block 1), requires `block0 ≠ 0` ("RPC gave no block 0
  hash") **before** the derivation, and returns `ChainUid.derive(block0, block.chainid)`; `CHAIN_UID`, when set, must equal that
  word ("CHAIN_UID differs from the derived word of the RPC's block 0 and chain id"). The guard cannot stay on the word:
  `derive(0, id)` is never zero, and two rows of the table have an eth-rpc that answers block 0 null. Every contract that takes
  the word gets the derived word; `configureChain` gets it too.
- **The chain id the script derives with** is `block.chainid`, which until now only chose a book row. The plan's T3 settles with
  one run whether a forge script's `block.chainid` can differ from the RPC's `eth_chainId` (`--chain-id`, `FOUNDRY_CHAIN_ID`, a
  profile's `chain_id`); if it can, `_chainUid()` requires the two equal, one line and one test. `deploy.sh` resolves the key
  from the RPC's own `eth_chainId` and block 0 before the forge script runs, and the gate reads every `chainUid()` back against
  that word, so a disagreement cannot pass a deploy on a chain that proves its genesis; the requirement closes the chain that
  cannot.
- **The table.** Each row of `chain-uids.json` carries `genesisHash` and `chainUid` = `chain_uid(genesisHash, chainId)`.
  `genesisHash` is block 0's hash as the chain's EVM RPC reports it, with two kinds of row that keep their caveat in the row's
  `note`: the Polkadot Hub rows (the Substrate side's `chain_getBlockHash(0)`; their eth-rpc answers block 0 null; accepted by the
  owner 2026-11-22) and the Hedera rows (the first 32 bytes of the mirror node's block-0 hash, to be confirmed against the relay
  before use). A deploy and the node derive from the RPC's block 0, so a Hedera row's word is confirmed, or corrected, at the
  first deploy. The two Polkadot Hub rows are not: their eth-rpc answers block 0 null, so `_chainUid()` refuses a deploy there
  (the zero guard, as built) and the pool takes the pin on the checkpoint path; that word is never checked against an EVM RPC
  and rests on the Substrate-side read the owner accepted. The rewrite keeps `note` and `sources`; `description`, `method` and `privateNote` say what each field is.
- **The table's checks, in both readers** (`deploybook.py` `table()` and `DeployBook._bookRowsAt`; `BookRow` and its
  `parseJsonTypeArray` type string gain `bytes32 genesisHash`), on every read:
  - `CHAIN_UID_DERIVATION`: a row whose `chainUid` is not the derivation of its `genesisHash` and `chainId`, or whose
    `genesisHash` is zero;
  - `CHAIN_PAIR_TAKEN` (name kept): two rows with one `chainUid`;
  - `CHAIN_UID_PRIVATE`: a private row's `genesisHash` is also another row's `genesisHash`, whatever that row's chain id. The
    comparison is on `genesisHash`: on `chainUid` it would never match again, and a second row that repeats our private genesis
    under another chain id would pass ([NET-ALL-0025](../../networks/README.md#NET-ALL-0025)).
- **Lookup, in both readers** (`resolve` and `_bookKey`, which takes the block 0 hash beside the word). A chain's row is the row
  whose `chainUid` is the derived word (its `chainId` then equals the chain's by construction). A chain with no row whose block 0
  is a private row's `genesisHash` is `CHAIN_UID_PRIVATE`, as today. So the private-genesis rule has four sites, all on
  `genesisHash`: `table()`, `_bookRowsAt`, `resolve`, `_bookKey`. `resolve`, `find`, the new `row(chain_id, genesis)` and the CLI
  `key` / `path` take the RPC's block 0 and chain id, as their callers already pass them, refuse a zero or missing block 0, and
  derive.
- **Python producers.** One setter, `set_ctx(chain, block0)` in `script/pqz/e2e.py`, refuses a zero or missing block 0 and sets
  `CTX[:] = [chain, chain_uid(block0, chain)]`; `e2e.py`, `pq.py`, `mldsa_on.py` and `pq_verifiers.py` call it and no tool sets
  `CTX` itself. `pq_verifiers.py` takes its row from `deploybook.row()`. `deploy_pqchatstore.py` writes its book header with the
  derived word.
- **A kept command.** `python3 -I script/deploybook.py chain-uid <genesisHash> <chainId>` prints the word (`chain-uid-family` for a non-EVM
  chain, §9). It writes the table's
  rewrite, a later row, and the testnet reset's row (§11); no row's two words are edited by hand, and `CHAIN_UID_DERIVATION`
  catches one that was.
- **Books.** `deployments/<key>.json` keeps its header (`key`, `name`, `chainId`, `chainUid`, `network`); `chainUid` is the derived
  word. A set deploy (`DEPLOY_SET`) that finds this chain's book under the old word, the raw block 0 hash, is refused
  before anything is sent (`BOOK_SET_CHAIN`, `deploybook.py set-prev`): its sets are not this word's. A book of another
  chain under the same key (a reset chain has another block 0) is not refused: its sets are not merged, one line says so
  and the file stays in `<book>.prev` until the next deploy. A deploy without `DEPLOY_SET` writes a new book in the old
  one's place. So an old book that must be kept is set aside first (§11).
- **Retired** (§8): `homeChainKinds`, `otherKinds` and their notes in the table; `_requireKindHere`, `bookKinds` and the six
  calls, `kind_check` and the `kind-check` CLI, the kind loop of `deploy.sh`, the errors `HOME_CHAIN_SHARED_GENESIS` and
  `KIND_UNKNOWN`, and their tests (`test_deploybook.py`, `DeployBook.t.sol`, `GovDeploy.t.sol` 260–282). The retired code moves to
  `smartcontracts/evm/legacy/chain-uid-pair/` (backup, not delete).

## 6. The node

Status: SPECIFIED.

- **Profile.** `chain_uid` in a chain profile ([NET-ALL-0024](../../networks/README.md#NET-ALL-0024)) is the derived word. An unset
  `chain_uid` is derived from the RPC's block 0 and the profile's `evm_chain_number`, as an unset one is the RPC's block 0 today
  (the legacy pull path's TOML profile; the store-backed chain row refuses an unset one, SPECIFIED, `docs/node/store.md` §7).
- **Which chain id.** Everywhere in the node, `scaas-rpc` and the readers the word is derived with **the configured chain id,
  which the endpoint's `eth_chainId` must equal first**, on the same endpoint. `same_chain` already compares `eth_chainId` with
  the pool's number before it reads block 0; the derivation comes after that comparison, so a wrong-chain endpoint keeps the
  error it gets today. `same_chain` has three sources for the word it compares with: the pin and the word `uid` kept, against
  which the endpoint's block 0 is derived first; and, with neither, endpoint 0's raw block 0, against which the endpoint's raw
  block 0 is compared as today (deriving one side only would drop every failover endpoint of an unpinned pool before `uid`
  ran).
- **NODE-GW-0007.** At chain activation, at every start and on every RPC (re)connect: `eth_chainId` = the profile's chain id (as
  today), and `chain_uid(block 0, that chain id)` = `chain.chain_uid`, block 0 from ≥ `finality_quorum` endpoints; every
  registered contract's `chainUid()` = `chain.chain_uid` (unchanged). The derivation lives in `scaas-rpc`'s `EvmPool` (`uid`,
  `same_chain`), so the node, the SDK and the PQZ verifier share it. A pruned endpoint without block 0 is handled as today (a
  checkpoint, else `ChainIdentityUnreadable`).
- **A raw pin.** Every existing profile pins the raw hash. `EvmPool::uid`'s refusal names block 0, the chain id, the derived
  word and the pin, and when the pin equals the raw block 0 it adds "the pin is the raw block 0 hash; `chain_uid` is the derived
  word (NET-ALL-0022)". On the pruned path the pool cannot derive and returns the pin, so the node also refuses, at config
  validation, a `chain_uid` equal to any `chain-uids.json` row's `genesisHash` (`CHAIN_UID_RAW`, one comparison over the table
  the node embeds); a raw pin on a chain outside the table still fails at the first `chainUid()` comparison, as a wrong pin does
  today.
- **Start checks** ([NET-ALL-0025](../../networks/README.md#NET-ALL-0025)): no two profiles share a `chain_uid`
  (`CHAIN_PAIR_TAKEN`); a profile whose `chain_uid` equals `chain_uid(g, its chain id)` for a private row's `genesisHash` `g` and
  whose **chain id is not that row's `chainId`** is refused (`CHAIN_UID_PRIVATE`). The comparison is by chain id, as today's is:
  the node's chain key is `evm:22779` and the table's is `scaas-testnet`, so a comparison of keys would refuse the SCaaS
  testnet's own profile. The check at lane start runs over the word the RPC resolves, so an unpinned profile is checked too.
- **Fixtures.** A test whose chain serves a free word serves a genesis word as block 0 and pins its derived word. A test whose
  pin is a frozen vector word (the signatures of the vector verify only under that salt: `gateway.rs` 1195–1244, the callers of
  `guard.rs` `block0_of`, and every SDK test (`tests/app_core.rs` included) that feeds a vector's `chainUid` to its fake chain) cannot do that (§2.5).
  It takes **the existing checkpoint path** (`scaas-rpc` T13 S16), nothing new in the identity check: its fake serves no block 0
  (`null`) and a fixed block with a fixed hash, and its endpoint names that block as its checkpoint. Neither the node nor the SDK can name a checkpoint from its configuration
  today (the checkpoint is `scaas-rpc`'s own `Endpoint::with_checkpoint`; the node builds endpoints from `rpc_urls` strings, the
  SDK's `EndpointConfig` is `url, class, label, auth` and its `list()` builds `Endpoint::new`), and this round adds no public
  field for it: each gets a test-only route. The node's tests are in `src`, so it gets a `#[cfg(test)]` constructor that takes
  built endpoints (`Chain::with_signer` calls the same body). The SDK's own vector-pinned suites are integration tests that
  compare a vector's digest and signature under the vector's salt (`tests/wallet_ops.rs` 72–93 and 671–675, `tests/dex.rs` 526),
  so no genesis word can give them their pin, and the SDK gets a cargo feature `test-fixtures` with one `#[doc(hidden)]` opener
  (in `src/lib.rs`, under `all(feature = "test-fixtures", feature = "evm")`; the feature enables nothing else, so a build
  without `evm` stays without it) that takes a checkpoint per EVM endpoint and builds the same pool. It is a test feature of
  the class of `vectors` and `test-hooks` and is held by the same three things: a `compile_error!` without `debug_assertions`
  (`src/lib.rs` 39–42), an entry in `TEST` of `scripts/check_test_features.py` (so it is in no shipped feature list and no
  manifest may enable it outside `dev-dependencies`; that script is the "no release build has it" check), and the SDK's tests
  get it by a self dev-dependency (`scaas-sdk = { path = ".", default-features = false, features = ["test-fixtures"] }`; without
  `default-features = false` the entry would ask for `default` and put `evm` into CI's runs without it), so every
  `cargo test` CI already runs has it and no suite is skipped. It has no bit in `Sdk::features` (it adds no behaviour an app
  can reach), as `frb`, `uniffi` and `wasm` have none. No other crate enables it: the fixtures of `pqchat-core`, `pqvault-core` and
  `scaas-cli` are all free-word (their fakes and anvils serve a block 0 and compare no vector signature under a vector salt;
  `scaas-cli`'s tests run the built binary on a JSON profile and could not reach a Rust opener anyway). No config field, no
  change of a public record, no binding regenerated, no bypass in `EvmPool`: the opener gives only the checkpoint path
  `scaas-rpc` already ships. No vector is regenerated.
- **Gateway.** `GET /v1/gateway`'s `chain_uid` for an EVM or Hedera chain is the derived word (the field's value changes; one
  operator note, §10).
- **Non-EVM.** The adapters are unchanged: each keys its chain by `network` and compares the family's native identity with the
  RPC. The node derives and checks no non-EVM word in this round. `GET /v1/gateway` (SPECIFIED, the route is not built) promises
  `chain_uid` for EVM and Hedera chains only; for a non-EVM chain it announces the profile's `chain_uid` when the profile sets
  one, which must be §9's word, and the node task that derives that word from the adapter's identity and refuses a profile that
  differs is PLANNED with the route. Until then the SDK's `check_gateways` compares a gateway's word with its own checked
  profile (§7), so a gateway that announces none or another is not used. `check_chain_pairs` refuses one `chain_uid` in two
  EVM or Hedera profiles (`CHAIN_PAIR_TAKEN`, as `docs/node/store.md` §7 states it); the node reads no non-EVM word in this
  round, so a non-EVM profile's word is not part of that check.

## 7. Clients

Status: SPECIFIED.

- **`scaas-rpc`**: §6; every EVM and Hedera consumer (node, SDK, `scaas-pqz-verifier`, `scaas-cli`, app cores) gets the derived
  check by it. The docs line ([CLI-RPC-0003](../../clients/scaas-rpc.md)) says "the block 0 hash, derived with the chain id
  ([NET-ALL-0022](../../networks/README.md#NET-ALL-0022))".
- **Reference readers** (`ua-rs` `pqz-read`, `zether-prover` `zether-read-balance`), [CLI-UAL-0032](../../clients/ua-libraries.md#CLI-UAL-0032)
  R2 "known chain": `eth_chainId` = `--chain-id` and `chain_uid(block 0, chain id)` = `--chain-uid`; the error text names the
  derived word; a block 0 hash that is not 32 bytes is refused by R2; the usage text says `--chain-uid <chain_uid>`, not
  `<genesis hash>`.
- **`scaas-sdk`, EVM and Hedera**: unchanged code; its chain profiles carry the derived word (the EVM profile tests read
  `chain-uids.json`'s `genesisHash` for the fake block 0 and its `chainUid` as the pin; the test that asserted ETH/ETC and
  Avalanche/Fuji share a word now asserts they differ). Vector-pinned fixtures: §6 "Fixtures".
- **`scaas-sdk`, non-EVM**: the chain profile's `chain_uid` is the word of §9 and can no longer be decoded into the native
  identity. Each family's `FamilyParams` names its identity in the family's own text form, as named, typed fields:
  - existing variants gain a field: Solana `genesis` (base58), Sui `genesis_checkpoint` (base58), Cosmos `genesis` (hex, the
    first block's hash) and `initial_height` (`u64`, ≥ 1 in `fits`: the height of that block, which is not 1 on a chain
    restarted from an exported genesis); Soroban keeps `passphrase`, Aptos keeps `chain_id`;
  - **new variants** (the enum has Cosmos, Aptos, Solana, Soroban, Sui and Substrate today; NEAR and Algorand profiles carry
    `family_params: None`, and no GRAM identity is anywhere in the SDK): `Near { genesis }` (base58), `Algorand { genesis }`
    (base64), `Ton { zero_state_root, zero_state_file }` (base64, as GRAM's configuration spells them). `fits` gets their form
    checks (exactly 32 decoded bytes each). The shape of a public enum changes, so every generated binding (uniffi, the wasm
    serde form, `ffi/frb_generated.rs`, the Dart and other `bindings/`) regenerates by its generator.
  - `Sdk::open` derives the word from the identity and refuses a profile whose `chain_uid` differs (`Argument`, as the Soroban
    check does today). **A non-EVM profile with `family_params: None` is refused** (`Argument`): every NEAR and Algorand profile
    in use has that shape and the raw genesis as its word, and must not open unchecked. The check runs whatever family features
    are compiled in (the derivation needs only `scaas_ua` and a base58, base64 or hex decode).
  - `Sdk::open` refuses two profiles with one `chain_uid` (`Argument`); today only a repeated `key` is refused.
  - The family clients are named by the native identity, as now, and their RPC probes compare what they compare today. Two
    probes are new, for the two families whose identity the probe does not read yet: Cosmos (the block hash at the profile's
    `initial_height`, never at an assumed height 1, on **both** of its endpoint lists, since each list has its own identity
    probe and `build`'s reads fail over across the REST gateways: CometBFT `block?height=<initial_height>` → `block_id.hash`,
    hex, and REST `/cosmos/base/tendermint/v1beta1/blocks/<initial_height>` → `block_id.hash`, base64; each is decoded and
    compared as 32 bytes with the profile's `genesis`) and GRAM (the zero-state id, TON Center v2 `getMasterchainInfo` → `init`,
    beside the v2 reads the client already makes; the v3 `masterchainInfo` it reads its head from carries no `init`). The
    identity is optional on the family client: the node's adapters set none and behave as now. Each probe runs "where the RPC exposes it, else the chain
    profile constant", CLI-RPC-0003's existing rule. They change two built sentences ("TON Center names no network", "a TON chain
    profile has no family params"), so CLI-RPC-0003 and NET-TON-0011 carry a Change line and `scaas-rpc.md` and `ton.md` a
    SPECIFIED sentence.
  - `SignedOpBlob.chain_uid` carries the word; the import check "the blob's `chain_uid` and the family's network identity equal
    the chain profile's" is unchanged in form. `check_gateways` is unchanged: it compares with the profile's word, which is now
    §9's (§6 "Non-EVM"). The SDK spec's Solana cross-check (specified, not built: the SDK has no Solana import or self-relay)
    reads `getGenesisHash` = `Config.network` = the profile's `genesis`.
  - Tests open a profile built from the KAT row (the native identity in, the row's `chainUid` as the pin), so a test cannot
    agree with a wrong input choice it shares with the code; malformed identities are refused (31 or 33 bytes, hex in a base58
    field, base58 in a base64 field); an old-shape profile (the raw identity as the word, or `family_params: None`) is refused.
- **No change**: `clientkeys`, every `ua-*` binding, `pqz-core`, `pqchat-core` and `pqvault-core` sources (pass-through).
  Signing clients keep filling `domain.salt` from the chain profile or `eip712Domain()`.

## 8. What replaces the pair rule

Status: SPECIFIED.

- [NET-ALL-0022](../../networks/README.md#NET-ALL-0022): an EVM chain is identified by its `chain_uid` alone; `(chain_key, chain_uid)`
  and `(chainId, chain_uid)` are no longer needed to identify it (the chain key still names a chain profile, and a configuration
  still carries both fields). The sentence "`chain_uid` alone is not unique … a chain is identified by `(chainId, chain_uid)`
  together" goes.
- [NET-ALL-0025](../../networks/README.md#NET-ALL-0025): "no two chain profiles share the pair `(chainId, chain_uid)`" becomes "no two
  chain profiles share a `chain_uid`" (equivalently, the pair `(chainId, genesisHash)`); public chains with one genesis are told
  apart by the word itself. The fork rule and the private-genesis rule (unique `extraData` nonce; a private chain's genesis hash in
  no other profile and no other row) stay.
- The `homeChain` exception goes for chains that each have their own deployment: a record that names its home by `chain_uid`
  alone (`PqChatSession`, `PqTopic`, `EntryRef`, PqVault's records, the registry's `UAMsigUpdate`, `UAPqzScopedKey`,
  `UAPqzScopedKeyRecord`, `OpenFactory`'s release keys) names one chain among them: Ethereum and ETC, Avalanche C-Chain and Fuji
  get different words at deploy. The deploy gate's kind lists and refusal (`homeChainKinds`, `HOME_CHAIN_SHARED_GENESIS`) are
  retired (§5), and the client refusal of such a home on a shared genesis (avax spec O3) is moot.
- **Residual: a fork that changes its chain id and keeps its state.** The word is derived once, at deploy or at
  `configureChain`, and stored (a constructor immutable, `ChainEnv`, the factory's storage); no contract derives it again from
  `block.chainid`. On a public chain that forks into a new chain id with the parent's state, after SCaaS is deployed there, the
  inherited contracts of the new branch still hold the parent's word. A `SaltedEIP712` domain stays separated by the live
  `block.chainid`. A record that binds `chain_uid` without the chain id (the list above) is not: signed on one branch, it
  verifies at the inherited contract of the other, until that branch is redeployed. This is as it was with the raw genesis hash;
  the ruling neither opens nor closes it. Closing it takes a chain id in those records, which is a change of signed formats and
  is not part of this ruling; this spec adds none.
- **A chain id change makes a new chain.** After it (in place, or the fork above), `chain_uid(block 0, new id)` is not the word
  the inherited contracts hold, so `EvmPool` and NODE-GW-0007 refuse every one of them (fail closed), and the factory at the
  canonical address answers `ChainAlreadyConfigured` for good: that chain is served only by a fresh deployment under a new
  `DEPLOY_SALT`, with its factory at another address, a new `chain_key` and a new chain profile. This cost is new with the
  derived word.
- `chain-uids.json`'s description loses "chain_uid alone is NOT unique … a chain is (chainId, chain_uid)".

## 9. Non-EVM families

Status: SPECIFIED (owner ruling of 2026-12-02 on Q1, through the controller: a family label in the non-EVM preimage, the
strongest identity per family; owner: yes). No non-EVM contract changes.

**What the contracts bind does not change.** No non-EVM contract has a `chain_uid`. Each family's signed payload binds the native
identity its runtime or host checks: the Soroban network id in the host preimage, Algorand's `global GenesisHash`, Aptos's
`chain_id::get()`, Cosmos's `env.block.chain_id`, GRAM's global id (config 19), NEAR's and Solana's stored genesis hash, Sui's
`Root.network`. Hedera is not in this section: it runs the EVM contracts and the EVM rule (§1).

**The rule.** Where SCaaS names a non-EVM chain by one word (a chain profile, a `SignedOpBlob`, any record naming a home
chain), the word is the formula of §3 with a labelled input and chain id 0:

```text
label       = the family id, lower-case ASCII, no length prefix:
              "soroban" | "solana" | "near" | "algorand" | "sui" | "cosmos" | "aptos" | "ton"
genesisHash = sha256( label ‖ 0x00 ‖ identity )       SHA-256; one zero byte after the label; identity of the row's fixed width
chainId     = 0
chain_uid   = keccak256( "scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(0) )
```

The label is the chain profile's family id as the node's configuration and `GET /v1/gateway` spell it; GRAM's id is `ton`.
`identity` is the strongest identity of the chain that the family exposes, as raw bytes:

| Family (label) | `identity` | Width | The RPC call that yields it | What the signed payload binds |
|---|---|---|---|---|
| Soroban (`soroban`) | network id, `sha256(passphrase)`. Soroban RPC serves no genesis ledger (its history is a retention window), so there is no genesis-level hash to read; the network id is the identity the host itself binds | 32 | `getNetwork` → `passphrase` | the same network id |
| Solana (`solana`) | genesis hash, base58-decoded | 32 | `getGenesisHash` | the same hash (`Config.network`) |
| NEAR (`near`) | genesis hash, base58-decoded | 32 | `status` → `genesis_hash` | the same hash |
| Algorand (`algorand`) | genesis hash, base64-decoded | 32 | `GET /v2/transactions/params` → `genesis-hash` | the same hash (`global GenesisHash`) |
| Sui (`sui`) | genesis checkpoint digest, base58-decoded (not `Root.network`, a label an admin sets once) | 32 | checkpoint 0's `digest` (`sui_getCheckpoint("0")`); JSON-RPC's `sui_getChainIdentifier` is its first 4 bytes; the SDK's GraphQL probe already compares the whole digest | `Root.network` (weaker) |
| Cosmos (`cosmos`) | genesis hash: the block hash of the chain's first block (not `sha256(chain_id)`; a chain id repeats, [NET-COS-0007](../../networks/cosmos.md#NET-COS-0007)). CometBFT serves the genesis document but no hash of it; the first block's hash is the genesis-level hash a node serves, and it commits to the chain id, the genesis time, the initial validators and the genesis app hash | 32 | CometBFT `block?height=<initial_height>` → `block_id.hash` (hex) and REST `blocks/<initial_height>` → `block_id.hash` (base64), the same 32 bytes; `initial_height` from the chain profile. NET-COS-0007's `genesis_hash` (its `instantiate2` salt) is not defined by this rule: its source stays open | `env.block.chain_id` (weaker) |
| Aptos (`aptos`) | `chain_id`. Aptos exposes no genesis-level hash that every node keeps serving: ledger info carries none, and the genesis transaction (version 0) is gone from a pruned node. The one-byte `chain_id` is the strongest identity available | 1 | `GET /v1` (ledger info) → `chain_id` | the same `chain_id` |
| GRAM (`ton`) | zero-state hash of the masterchain: root hash, then file hash (not 32 zero bytes) | 64 | `getMasterchainInfo` → `init.root_hash`, `init.file_hash` (a liteserver, and TON Center v2 `/api/v2/getMasterchainInfo`, confirmed at the build, plan T7b; not the v3 call the SDK's probe uses today) | the global id (weaker) |

What the rule gives, and its limits:

- **No two families share a word.** The label is inside the hashed input and no label contains the zero byte, so equal
  identities under two labels give different `genesisHash` values; the KAT has that row (below). Within a family the width is
  fixed, so the input is unambiguous.
- **A non-EVM word is never an EVM word**: every non-EVM row's chain id is 0 and the node refuses chain id 0 for an EVM
  profile; elsewhere (`scaas-rpc`, the SDK, the readers, `ChainUid.derive`) chain id 0 is not refused and the separation
  rests on the hash: an EVM block hash, a Keccak-256 output, would have to equal `sha256(label ‖ 0x00 ‖ identity)`.
- No family uses a zero `genesisHash` or a signed chain id; the helper needs no `int256` form.
- Where the payload's own identity is weaker than the chain's (Sui, Cosmos, GRAM), the word follows the chain: two chains with
  one Cosmos chain id, one Sui label or one GRAM global id get different words. The payload's binding is unchanged, so a
  signature that replays between two such chains is stopped by the profile and blob checks off chain, not by the contract;
  that is as today.
- Aptos has only its `chain_id`: every Aptos localnet (4) has one word, as their signatures already cannot tell them apart.
  The same holds for Soroban: a test network reset under an unchanged passphrase keeps its network id and so its word.
- The node neither derives nor checks a non-EVM word in this round (§6); the checks named here are the SDK's.
- A pruned node that no longer serves the genesis-level read (Cosmos's first block) leaves the identity a chain profile
  constant, checked only for the profile's own consistency: CLI-RPC-0003's existing rule for a family identity the RPC does not
  expose.

**Helper and vectors.** Rust: `scaas_ua::chain_uid_family(label: &str, identity: &[u8]) -> Result<[u8; 32]>`, over
`chain_uid_raw` (§3), outside every feature, refusing what `deploybook.py` refuses (`UAKeyData` "chain_uid family" and
"chain_uid identity width"; ICP T1, review V-3); Python: `chain_uid_family(label, identity)` beside `chain_uid` in `deploybook.py`, for the
generator. No Solidity helper: no contract derives a non-EVM word. A kept command beside `chain-uid` prints a non-EVM word for a profile author:
`python3 -I script/deploybook.py chain-uid-family <label> <identity hex>`. It refuses, by name, a label outside the eight
(`CHAIN_UID_FAMILY_UNKNOWN`: `gram`, `stellar`, `SOLANA`) and an identity of another width than the family's (32; Aptos 1; GRAM
64: `CHAIN_UID_IDENTITY_WIDTH`). The identity is hex of the bytes in the table: a base58 (Solana, NEAR, Sui) or base64
(Algorand, GRAM's two fields, root then file) value is decoded first, and Soroban's is the SHA-256 of the passphrase, not the
passphrase.

**Known answer.** Identity `00 01 … 1f` (32 bytes): under `solana`, `genesisHash` =
`0x1153638ea07aa8f849d62a18a02d97a94ea6f0df5a9fd46035979b657cbd025c` and `chain_uid` =
`0x6e535a2187d121e2de7435660d0362247b9c298a748da5e113f3ead96029ca71`; under `near`, `genesisHash` =
`0x865d5fbc39872c301c27f2b0cff2714cba98dc3198d1a7b373ad09be16958f25` and `chain_uid` =
`0xadd4cb9389d411f7b216da5cdf409931b38ab9be282398100e5ff95a00c2c6ae`. Computed by the writer and, independently, by the
re-review, with `eth.py`'s Keccak and `hashlib`. The generator asserts both words before it writes a family row.

**Rows.** The non-EVM rows of `chain_uid.json` form a section of their own, `family`, with its own `positive` and `negative`
counts, and are checked **only through the family helper** (Rust, Python). The base readers (Solidity, `zether-prover`) do not
read that section and assert, with a literal, the number of rows that are not theirs.

- Positive: `{name, family, identity, chainUid}` (`identity` as `0x` hex of the row's width), one per family from a fixed test
  identity or the family's own vector file where it has one, and the two known-answer rows above. Then the public networks
  (owner 2026-12-03): mainnet and testnet of every family (Stellar and Pi for `soroban`; Solana also devnet), each identity
  stored in the generator in the form its network publishes, with its source and read date; the generator reads no network.
  Cosmos Hub's public testnet has no row (no public endpoint served its first block; nothing is guessed). The rows of Sui,
  Cosmos, Aptos and GRAM are checked by their built rules (plan T7b, BUILT 2026-12-03).
- Negative: `{name, mistake, family, identity, wrongChainUid}`: the reader is handed the label and the identity, never a
  `genesisHash`, so a wrong helper can produce `wrongChainUid` and the row can fail. `other-family` (the known-answer identity
  under `solana` with `wrongChainUid` the `near` word, and the reverse), `no-label` (the raw identity as `genesisHash`),
  `label-without-separator`, `sha256-of-identity-only`, `label-upper-case`.

## 10. Docs

Status: SPECIFIED. NET-ALL-0022 and CTR-GEN-0005 carry the formula, the KAT reference and the SPECIFIED status; the other docs of §2.7
replace "the genesis hash" by "`chain_uid` ([NET-ALL-0022](../../networks/README.md#NET-ALL-0022))" or "the RPC's block 0, derived with
the chain id", and keep no copy of the formula (one rule, one place). Each changed sentence carries SPECIFIED until its code
lands; a sentence that describes built code says "as built". `node/ops.md` carries one operator note: the value of
`[[chains]] chain_uid`, of the verifier's `chain_uid` and of the gateway's `chain_uid` field changes for every EVM and Hedera
chain, and a profile that keeps the raw hash is refused by name; a non-EVM profile's `chain_uid` changes too, for SDK profile
authors and for a node profile that sets one. NET-ALL-0022 carries the non-EVM rule and its table (§9), marked
SPECIFIED with the as-built word (the family's raw identity) named beside it.

## 11. The testnet reset

Status: PLANNED (owner's step). The SCaaS testnet (22779) is reset and redeployed at its next reset with the derived word: its
`chain-uids.json` row is rewritten from the reset genesis with `deploybook.py chain-uid` (`genesis-hash.py` prints both values
too), the old `deployments/scaas-testnet*.json` books are set aside first (the reset chain has another block 0, so the
deploy replaces them without a refusal, §5 "Books"; `BOOK_SET_CHAIN` stops only a set deploy on a chain that still has
the old book's block 0), every per-chain contract (`UARegistry`, `GovernanceRouter`, `SmartKeyAccountFactory`, mandate wallets,
`ComplianceRegistry`) gets a new address, the factory is configured with the derived word, and every book, node profile and
client profile follows from the deploy. Signatures, records and books made under the old word are not carried over. Nothing
touches the live testnet before that reset.

## 12. Owner question

Status: closed.

- **Q1** (the word of a non-EVM chain). **Ruled by the owner 2026-12-02, through the controller**: the EVM rule is unchanged
  and Hedera follows it (the relay's block 0, chain ids 295–298); every non-EVM family's preimage carries a family label, so no
  two families can collide, and each family uses the strongest identity it has (Cosmos the genesis hash, Sui the genesis
  checkpoint digest, GRAM the zero-state hash; Soroban, Solana, NEAR, Algorand and Aptos as §9's table states). §9 is the rule.
  The rows of revision 1 (the raw identity with chain id 0, `sha256(chain_id)` for Cosmos, 32 zero bytes with the integer for
  Aptos and GRAM) are withdrawn: the review found that Cosmos and Soroban were one function of a string, that Aptos and GRAM
  shared one input space, and that a Cosmos chain id and Sui's `Root.network` do not identify a chain.

No question is open.
