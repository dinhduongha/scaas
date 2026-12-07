# `chain_uid` derived from the genesis hash and the chain id — build plan

**Status:** BUILT on branch `chain-uid-derived`: T1–T6, T7a, T7b, T9 (UNAUDITED; T7b on branch `chain-uid-t7b` under the
owner's ruling of 2026-12-03, option (b): its first step's reads confirmed on public networks' answers recorded as test
fixtures, the GRAM localnet end-to-end run later); T10, T11 and T12 (the owner's reset) open. Spec: [`2026-12-02-chain-uid-derived.md`](../specs/2026-12-02-chain-uid-derived.md) (revision 2). Rule:
[NET-ALL-0022](../../networks/README.md#NET-ALL-0022), [CTR-GEN-0005](../../contracts/README.md#CTR-GEN-0005),
[NET-ALL-0025](../../networks/README.md#NET-ALL-0025); decision entries of 2026-12-02 (owner: yes). Branch `chain-uid-derived`, one
worktree. Lands before the SCaaS mainnet (22777); every chain is test-only, no migration. UNAUDITED.

```text
chain_uid = keccak256("scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId))
KAT: genesis 0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2, chain id 22779
  -> 0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19
non-EVM: genesisHash = sha256(label ‖ 0x00 ‖ identity), chainId = 0 (spec §9)
```

## Global constraints

- Digest formulas do not change; a task that finds one that must is stopped and reported (spec §1).
- No vector of `smartcontracts/vectors/` other than the new `chainuid/` is regenerated (spec §2.5). No path that triggers the PQZ
  full gate is touched (`pqz-core/pqzl`, `pqzh/ligero/src`, `stmt`, `ffi/src`, set parameters, the gate scripts and the files
  their steps read), so that gate is not run; a task that would touch one stops and reports. The runbook tools under
  `pqz-core/nethermind/chain/` are not such paths: T3 edits `genesis-hash.py`, `patch-chainspec.py` and `RUNBOOK.md`, and T1's
  `deploybook.py` imports `eth.py` from there.
- Every task: its red test first (shown failing on the tree before the task, for its named reason), the change, the test green,
  its mutants through `scripts/mutant_guard.py` (ARCH-POS-0023; each mutant must be killed; one change at a time; the positive
  control green first), every pin it moves with old → new figures in the commit, `scripts/format.sh --check` over every language
  touched.
- An inventory site the spec's §2 misses is added to the task that owns its file. The fixture tasks (T4, T6) begin with a grep
  for `eth_getBlockByNumber` with `0x0` and `cast block 0` over their crates, tests and `bindings/`, not with a closed list.
- Heavy commands through `scripts/capped`, foreground, never inside `timeout`. The node suite needs 6 GB and runs alone.
- Commit with `rtk proxy git commit --only -- <explicit paths>` after `git diff --cached --name-only`; no push, no merge.
- The live SCaaS testnet is not touched (T12 is the owner's step).
- Round rule (owner 2026-11-18): each task runs its own suites at the default set; the full matrix runs once at the end (T11).
- Size: the one lever a task may apply is the owner's of 2026-12-02 for `OpenFactory` (T2: code moved into the linked external
  library `OpenFactoryLib`, or that library split into a further linked external library). Any other lever, a body module or a
  moved size line is the owner's call, never a task's.

## Task order

| Task | Layer | Depends on |
|---|---|---|
| T1 | derivation helpers (Solidity, Python, Rust) + KAT vector file, EVM and Hedera rows | — |
| T2 | contract: `OpenFactory.configureChain` | T1 |
| T3 | deploy scripts, `chain-uids.json`, retired kind gate | T1, T2 |
| T4 | `scaas-rpc` `EvmPool` identity + node profile checks + the verifier's fixtures | T1, T3 (`chain-uids.json`) |
| T5 | reference readers (`pqz-read`, `zether-read-balance`) | T1 |
| T6 | client test fixtures (SDK EVM, `pqchat-core`, `pqvault-core`, `scaas-cli`) | T4 |
| T7a | SDK non-EVM profiles: Soroban, Solana, NEAR, Algorand; their KAT rows | T1 |
| T7b | SDK non-EVM profiles: Sui, Cosmos, Aptos, GRAM; their KAT rows | T7a |
| T8 | non-EVM families: confirm no contract or vector change | — |
| T9 | docs: SPECIFIED → BUILT per sentence, decision status, vectors README | each task |
| T10 | review (`scaas-review`) | T1–T9 |
| T11 | round-end matrix | T10 |
| T12 | SCaaS testnet reset (owner) | T11, merge |

**The tree between tasks.** The branch is not coherent after every task; these are the expected states, and a suite outside a
task's gates that is red for a reason named here is not a finding.

| After | Works | Does not, until |
|---|---|---|
| T1 | everything as before; the helpers have no caller | — |
| T2 | forge tests (the harness proves nothing, spec §4) | a real deploy: the scripts still pass the raw block 0 and `configureChain` refuses it on a chain that proves its genesis, until T3. No deploy runs between T2 and T3 |
| T3 | forge, the Python tools, a local deploy with every `chainUid()` derived; the node and `scaas-rpc` unit suites (T3's table commit moves their table readers to `genesisHash`, the identity check still raw) | the node e2e and any node against a T3 deploy (the node compares the raw block 0 with a derived `chainUid()`), until T4 |
| T4 | node, `scaas-rpc`, verifier, node e2e on anvil | SDK EVM, `pqchat-core`, `pqvault-core`, `scaas-cli` fixtures (the pool refuses their raw pin), until T6, which follows T4 directly |
| T6 | every EVM and Hedera path | non-EVM profiles keep the as-built word (the raw identity), until T7a and T7b |
| T7a | Soroban, Solana, NEAR, Algorand profiles on the ruled word | Sui still decodes `chain_uid` as the digest; Cosmos, Aptos and GRAM words are unchecked, until T7b |

## T1 — derivation helpers and the KAT

Files: new `smartcontracts/vectors/chainuid/gen_chain_uid.py` (SPDX header) and `chain_uid.json`; new
`smartcontracts/evm/src/common/ChainUid.sol` (`library ChainUid { function derive(bytes32 genesisHash, uint256 chainId) internal
pure returns (bytes32) }`, `keccak256(abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId))`); new
`smartcontracts/evm/test/common/ChainUidKat.t.sol`; `smartcontracts/evm/script/deploybook.py` gains `chain_uid(genesis_hex,
chain_id) -> hex` (`chain_id` an `int` in `[0, 2^256)`) on `pqz-core/nethermind/chain/eth.py`'s `keccak256`, and the CLI
`chain-uid <genesisHash> <chainId>` (kept: T3 and T12 use it). `deploybook.py` is stdlib-only today and imported by nine
scripts; it now puts `pqz-core/nethermind/chain` on `sys.path` as `script/pqz/e2e.py` (58) does, and `python3 -I` stays
stdlib-only. `clients/ua-rs` gains, outside every feature (as `scaas_ua::keccak256`; it is used by `scaas-rpc`, the SDK and the
node), `pub fn chain_uid_raw(genesis: &[u8; 32], chain_id_be: &[u8; 32]) -> [u8; 32]` and the wrapper
`pub fn chain_uid(genesis: &[u8; 32], chain_id: u64) -> [u8; 32]`, and `tests/chain_uid.rs`; `smartcontracts/vectors/README.md`
gains the directory's row. The helpers are total (spec §3): none refuses a zero genesis or any chain id.

`chain_uid.json` (spec §3): every value `0x` + 64 hex digits, `chainId` the 32-byte big-endian word; top-level `positive` and
`negative` counts.

- Positive, from `chain-uids.json`: `scaas-testnet` (the KAT above); `ethereum-mainnet` (1) and `etc-mainnet` (61), one genesis,
  two words (`0x30ef9194…c053`, `0x155ce1e5…0f13`); `avalanche-mainnet` (43114) and `avalanche-testnet` (43113);
  `hedera-testnet` (296, the row's relay hash); `celo-testnet` (11142220); `polkadot-hub-mainnet` (420420419).
- Positive, synthetic, over one fixed test genesis word: chain ids 0, 2^32 + 1, 2^53 + 1, 2^64 − 1, 2^64, 2^255, 2^256 − 1; one
  row with a zero `genesisHash`.
- Negative, `{name, mistake, genesisHash, chainId, wrongChainUid}`, each over the inputs of a positive row, `wrongChainUid` the
  word the generator computes for the named mistake: `raw-genesis`, `sha3-256`, `no-tag`, `tag-without-v1`,
  `tag-nul-terminated`, `tag-length-prefixed`, `abi-encode`, `fields-swapped`, `chain-id-little-endian`, `chain-id-8-bytes`,
  `chain-id-low-32-bits` (on 2^32 + 1), `chain-id-through-f64` (on 2^53 + 1), `chain-id-low-64-bits` (on 2^64).
- No non-EVM row here: they land in T7a and T7b.

The generator uses `deploybook.chain_uid` for the positive rows (no second Python copy of the formula), `eth.keccak256` and
`hashlib` for the wrong words, and before it writes asserts the three literals of spec §3 (`0xe3faa0cd…2e19`,
`0x30ef9194…c053`, `0x155ce1e5…0f13`), which were computed outside the helper.

Readers: every reader checks every row. For a positive row its word equals `chainUid`; for a negative row its word for the row's
inputs differs from `wrongChainUid`, and the failure message names `mistake`. Each reader asserts the counts it checked against
the file's counts and against a literal in the test. The Rust reader checks every row through `chain_uid_raw` and every row whose
chain id fits 64 bits through `chain_uid` as well, with a literal for that second count.

Red first: `ChainUidKat.t.sol` reads `chain_uid.json` with `vm.readFile` and fails before `ChainUid.sol` exists; `tests/chain_uid.rs`
likewise; `test_deploybook.py::test_chain_uid_kat` likewise. Then green.

Mutants (each must fail every reader's KAT it applies to): tag dropped; tag `scaas.chain-uid.v2`; genesis and chain id swapped;
chain id `uint64` big-endian (8 bytes); chain id narrowed to its low 32 bits before the 32-byte encoding (every reader); narrowed
to its low 64 bits (Solidity, Python, `chain_uid_raw`); `abi.encode` instead of `abi.encodePacked`; `sha3_256` instead of Keccak
in Python; `Sha3_256` instead of `Keccak256` in Rust; little-endian in Rust; the Rust wrapper sign-extending instead of
zero-extending; a reader's row filter added (the count literal kills it).

Gates: `forge test --match-path test/common/ChainUidKat.t.sol`; `python3 -I script/test_deploybook.py` (the KAT case);
`capped cargo test --test chain_uid` in `clients/ua-rs` with and without default features; the vector file regenerated by its
generator and `git diff` empty on a second run.

## T2 — the contract check (`OpenFactory.configureChain`)

Change (spec §4): `g = block.number <= 256 ? blockhash(0) : _history(0)`; when `g ≠ 0`, `want = ChainUid.derive(g, block.chainid)`
and `want ≠ chainUid_` reverts `ChainUidNotGenesis(chainUid_, want)`. ABI, error signature, order of checks and the reference-block
path unchanged. NatSpec of `configureChain` and `IOpenFactory.ChainUidNotGenesis` names the derived word; the error's second
parameter is renamed `expected` (the selector does not change).

Tests, the "no answer" test first: it settles whether `vm.setBlockhash(0, bytes32(0))` makes `BLOCKHASH(0)` answer zero under
`isolate = true` (if it does not, the task stops and reports before any helper changes). `test/helpers/EnvKit.sol` `genesis` and
`test/helpers/DeployHarness.sol` `deploy` keep their fixed words and clear **both** sources they seed today: block hash 0
(`vm.setBlockhash(0, bytes32(0))`) and the history contract's slot 0 (`vm.store(HISTORY, bytes32(0), bytes32(0))`), so a test that
rolls past block 256 before `configureChain` (`ChainNeutralFactory.t.sol` 156–158) gets no answer either and no other test or
vector word moves. `test/v2/ChainNeutralFactory.t.sol`, red first on the unchanged tree: with `vm.setBlockhash(0, G)`,
`configureChain(ChainUid.derive(G, block.chainid), …)` succeeds (fails today: the raw hash is required); `configureChain(G, …)` is
refused with `ChainUidNotGenesis(G, derived)`; the derived word for another chain id is refused; through EIP-2935 past block 256
(the history slot seeded) the same three; no answer accepts any non-zero word and the reference-block check still refuses a wrong
`refHash` (unchanged). One full-deploy test through `DeployHarness` with a genesis word `G` seeded and
`uid = ChainUid.derive(G, block.chainid)`: `DeployBase` → `configureChain` on the provable path, in CI.

Mutants: compare with raw `g` (old behaviour); `block.chainid` replaced by 0; the `g ≠ 0` guard dropped; `want` computed from
`_history(0)` only (the `BLOCKHASH(0)` branch skipped); the error's second argument back to `g` (an `expectRevert` with arguments
kills it).

Size, measured before any other gate (`forge build src --sizes`): `OpenFactory` is 34,974 B in `size-baseline.json` (a ratchet,
form `plain`), 312 B under that form's error line of 35,286 B (notice line 33,516 B). The task reports old → new. If the new
runtime is above the ratchet or the line, the task applies the one lever the owner allowed (owner 2026-12-02), as a named step
of its own commit with its size figures old → new for `OpenFactory` and for each library: the genesis comparison (or other
`configureChain` code) moves into the linked external library `OpenFactoryLib`, which exists, or `OpenFactoryLib` is split into
a further linked external library. [ARCH-POS-0029](../../decisions.md#ARCH-POS-0029) holds: every entry stays declared in the
ABI, no `fallback()` routing, no body module. The step checks what a library move can change: `DELEGATECALL` storage (the
library writes the factory's slots only through the factory's layout, the layout pins do not move), `msg.sender` and `this`
inside the moved code, `BLOCKHASH` and `block.chainid` read in the factory's context, return data and the revert's bubbling
(`ChainUidNotGenesis` with its two arguments reaches the caller unchanged, the `expectRevert` tests prove it), reentrancy
guards, and the `LinkClosure` release pins (moved with old → new). The ratchet then moves only by the remaining difference,
old → new with this reason. If the lever does not bring the size under the line, or another lever would be needed, the task
stops and reports the numbers to the owner; T5 does not depend on the factory and goes on meanwhile.

Gates (AGENTS.md, a non-PQZ contract change): every forge directory at the default set; `script/pqz/at-set.sh others sensitive`
and `script/pqz/at-set.sh others modules` (no outer `capped`); the size gate; every gas pin that moves (any `configureChain`
pin) with old → new. Layout and typehash pins must not move. `forge fmt --check`.

## T3 — deploy scripts and the chain table

First step, one run, no edit: `forge script` against a local anvil with an overriding chain id (`--chain-id`,
`FOUNDRY_CHAIN_ID`), printing `block.chainid`. If the script's `block.chainid` can differ from the RPC's `eth_chainId`,
`_chainUid()` requires the two equal (one line, one test, one mutant); the result is recorded in the commit either way
(spec §5).

- `script/DeployBook.sol`: `_chainUid()` reads block 0 as today, requires `block0 != bytes32(0)` ("RPC gave no block 0 hash")
  **before** the derivation, returns `ChainUid.derive(block0, block.chainid)`; `CHAIN_UID` must equal it ("CHAIN_UID differs from
  the derived word of the RPC's block 0 and chain id"). `BookRow` and the `parseJsonTypeArray` type string gain
  `bytes32 genesisHash`. `_bookRowsAt`: `CHAIN_UID_DERIVATION` (a row's `chainUid` is not `ChainUid.derive(genesisHash, chainId)`,
  or its `genesisHash` is zero); `CHAIN_PAIR_TAKEN` = two rows with one `chainUid`; `CHAIN_UID_PRIVATE` = a private row's
  `genesisHash` equals another row's `genesisHash`, whatever its chain id. `_bookKey` takes the block 0 hash beside the word,
  finds the row by `chainUid`, and with no row refuses a block 0 equal to a private row's `genesisHash` (`CHAIN_UID_PRIVATE`).
  `_requireKindHere`, `_kindLists`, `bookKinds` and the six calls (`DeployBase.sol` 557, 712, 744, 1313, 1481;
  `script/onchain/PqChat.s.sol` 139) removed. `DeployBase.sol` 492: the `require` text names the derived word.
- `script/deploybook.py`: `table()` has the same three checks on `genesisHash` and `chainUid` as `_bookRowsAt`; a new
  `row(chain_id, genesis)` returns the chain's row or `None` and is what `resolve` uses; `resolve(chain_id, genesis)`,
  `find(chain_id, genesis, …)` and the CLI `key` / `path` take the RPC's block 0, refuse a zero or missing one and derive (the
  callers of spec §2.2 already pass block 0; the usage text says `<genesisHash>`); with no row, a block 0 equal to a private
  row's `genesisHash` is `CHAIN_UID_PRIVATE`; `kind_check` and the `kind-check` CLI removed; `header()` is given the derived
  word by its callers.
- Python producers: `script/pqz/e2e.py` gains `set_ctx(chain, block0)` (refuses a zero or missing block 0; sets
  `CTX[:] = [chain, chain_uid(block0, chain)]`); `e2e.py` `run`, `script/onchain/pq.py` (1368), `script/onchain/mldsa_on.py`
  (771) and `script/pq_verifiers.py` (111, 358) call it and set `CTX` nowhere else. `pq_verifiers.py` (177–178, 362–363) takes
  its row from `deploybook.row()`. `script/deploy_pqchatstore.py` `chain_key` writes the header with the derived word.
- `smartcontracts/scripts/deploy.sh`: the kind loop (150–156) removed; the comments at 9 and 13 say "derived word". Script
  headers and READMEs of spec §2.2 (`Deploy.s.sol` 13, `hedera/DeployHedera.s.sol` 12, `DeployUAGen.s.sol` 12,
  `onchain/OnchainBase.sol` 28, `ZetherE2E.s.sol` 69, `onchain/README.md` 115, `onchain/README-mldsa-on.md` 108,
  `deploy_pqchatstore.py` 23, `onchain/matrix.sh`): the fact corrected; a Vietnamese comment stays Vietnamese.
- The retired code (`_requireKindHere`, the kind-list reader, `kind_check`, the `deploy.sh` loop, and their tests in
  `test_deploybook.py`, `test/governance/DeployBook.t.sol` and `test/governance/GovDeploy.t.sol` 260–282) is copied to
  `smartcontracts/evm/legacy/chain-uid-pair/` with a README naming this plan (backup, not delete).
- `chain-uids.json`, the task's **last commit**: every row gains `genesisHash` (the old `chainUid`) and `chainUid` becomes the
  derived word, written by a command over `deploybook.py chain-uid` that the commit records (not a hand edit); `note` and
  `sources` kept (the Polkadot Hub and Hedera caveats stay in the notes, spec §5); `homeChainKinds`, `otherKinds` and their notes
  removed; `description`, `method` and `privateNote` say what each field is and drop "chain_uid alone is NOT unique". The same
  command writes both values into the `smartcontracts/evm/src/chains/*/README.md` that name `chain_uid` (23 of 24; the Avalanche
  pages lose "a chain is (chainId, chain_uid)"). Every inline table fixture gains `genesisHash` (`DeployBook.t.sol`,
  `GovDeploy.t.sol`, `test/ua/UADeploy.t.sol` 841, `test_deploybook.py`, any `setTable` user). The same commit moves the
  table's Rust readers to the new field, behaviour as built: `scaas-node/src/config.rs` `private_rows` reads `genesisHash`, and
  the tests that read a row's block 0 from the table read `genesisHash` (`config.rs` 1578–1581, `adapters/evm.rs` 370–399,
  `adapters/mod.rs` 182–200, `clients/scaas-rpc/tests/evm_chain_profiles.rs` 71, 232), so the node's private-genesis check is
  never dead between T3 and T4.
- `pqz-core/nethermind/chain/genesis-hash.py`: prints the genesis hash and, for the chainspec's chain id, the derived word
  (`chainUid`); docstring "= chainUid" corrected. Its `--check` (the positive control) stays green; `patch-chainspec.py` wording;
  `RUNBOOK.md` (474–488, 571, 771, 871–888): the reset steps say `CHAIN_UID=<derived word>` and name `deploybook.py chain-uid`;
  records of past runs stay as written.

Tests, red first: `test_deploybook.py` — a row whose `chainUid` is its raw genesis is `CHAIN_UID_DERIVATION`; a row with a zero
`genesisHash` likewise; Ethereum (1) and ETC (61) resolve to their own keys from one genesis; Avalanche 43114 and 43113 likewise;
a second **row** with a private row's `genesisHash` under another chain id is `CHAIN_UID_PRIVATE` at `table()` (the two existing
table tests kept, on such a fixture); a chain with **no row** and a private genesis is `CHAIN_UID_PRIVATE` at `resolve`; a zero
block 0 refused; `kind-check` is gone (the CLI answers unknown command); `row()` finds a flagged row that the old
`(chainId, raw block 0)` match misses (the `pq_verifiers.py` case, with `probe_draft_precompiles` set in the fixture).
`test/governance/DeployBook.t.sol` the same four table and lookup cases through the Solidity reader; `_chainUid()` with
`CHAIN_UID` = the raw block 0 refused; `_chainUid()` with block 0 zero refused (`vm.setBlockhash(0, 0)`).
`test_deploy_pqchatstore.py`: the header's `chainUid` is the derived word (red on the unchanged source, not a fixture edit).
`script/pqz/test_e2e_linked.py` or its neighbour: `set_ctx` gives `CTX[1]` = the derived word and refuses a zero block 0.

Mutants: the derivation check removed, in `table()` and in `_bookRowsAt` (two mutants); `CHAIN_UID_PRIVATE` comparing `chainUid`
instead of `genesisHash`, one mutant per site (`table()`, `_bookRowsAt`, `resolve`, `_bookKey`); `resolve` matching the raw
genesis; `_chainUid` returning block 0; the zero guard moved from block 0 to the word; `set_ctx` storing block 0;
`pq_verifiers.py` back to its own row match; `deploy_pqchatstore.py` header given block 0.

Gates: `python3 -I script/test_deploybook.py`, `python3 -I script/test_deploy_pqchatstore.py`, the e2e tool tests
(`script/pqz/test_e2e_linked.py`, `script/onchain/test_mldsa_on.py`), `genesis-hash.py --check`; **every forge directory at the
default set** (`DeployHarness` and `EnvKit`, which extend `DeployBase` / `DeployBook`, are compiled into the tests of 19
directories: `account`, `as`, `fork`, `gas`, `gas8037`, `governance`, `hedera`, `liquidity`, `merge`, `metatx`, `modules`,
`pqchat`, `pqvault`, `pqz`, `ua`, `v2`, `wallet`, `wrap`, `zether`) and `script/pqz/at-set.sh others sensitive`, every gas pin
the harness moves with old → new; for the table commit, `capped cargo test --test evm_chain_profiles` in `clients/scaas-rpc`
and the node's `config` and `adapters` unit tests; a full local deploy on anvil (`smartcontracts/scripts/deploy.sh evm` against
a local anvil; memory rule: a deploy-script change runs the anvil deploy before merge), every `chainUid()` read back equal to
the derived word. The node e2e is not a T3 gate: the node still compares the raw block 0 (T4).

## T4 — `scaas-rpc` and the node

- `clients/scaas-rpc/src/evm.rs`: `EvmPool::uid` derives `scaas_ua::chain_uid(block0, chain_id)` with the pool's configured chain
  id and compares it with the pin; the refusal reads "RPC block 0 {g} with chain id {id} derives {w}, not chain_uid {p}" and, when
  `p == g`, adds "the pin is the raw block 0 hash; chain_uid is the derived word (NET-ALL-0022)"; no pin: the derived word is the
  chain's. `same_chain` derives the endpoint's block 0 before comparing it with the pin or with the word `uid` kept; with
  neither, its third source stays raw against raw (the endpoint's block 0 and endpoint 0's), all after its existing
  `eth_chainId` comparison: the chain id is the configured one, which the endpoint's `eth_chainId` must equal first (spec §6).
  The checkpoint path for a pruned endpoint unchanged.
- `scaas-node/src/config.rs`: `check_chain_pairs` refuses two profiles with one `chain_uid`, over every EVM or Hedera profile that sets one
  (`CHAIN_PAIR_TAKEN`); `check_private` refuses a profile whose `chain_uid` = `chain_uid(g, its chain id)` for a private row's
  `genesisHash` `g` **and whose chain id is not that row's `chainId`** (`CHAIN_UID_PRIVATE`; by chain id, never by key: the
  node's key is `evm:22779`, the table's `scaas-testnet`); `check_resolved_pair` the same over the word the RPC resolves;
  validation refuses a `chain_uid` equal to any table row's `genesisHash` (`CHAIN_UID_RAW`, naming the derived word); doc
  comments (`chain_uid`: derived). `node.example.toml`: the scaas-testnet value and every commented public row recomputed from
  `chain-uids.json`; the comments at 103–104 and 234–235 reworded.
- Rustdoc and log text of spec §2.3's last row (node, `scaas-rpc`, `scaas-pqz-verifier`).
- Fixtures, after the grep of the global constraints, each put in one of two classes (spec §6 "Fixtures"), the class named in
  the commit:
  - **free word**: the fake serves a genesis word as block 0 and the test pins its derived word (`scaas-rpc`
    `tests/evm_fakes.rs`, `pool.rs`, `tests/common/mod.rs`, `tests/anvil.rs`, `tests/evm_chain_profiles.rs`; node `chain.rs`
    631–715, 868–900, 1416–1450, 1734–1748, `submit.rs`, `adapters/evm.rs`, `adapters/hedera.rs`, `adapters/mod.rs`,
    `dex/venue.rs` 3220, `config.rs` tests; `scaas-pqz-verifier` `tests/service.rs` 1343–1375 and `tests/anvil.rs`, moved here
    from T6 because T4's gate runs that suite);
  - **vector-pinned** (the pin is a frozen vector word): the fake serves no block 0 and a fixed checkpoint block, and the
    endpoint names that checkpoint — the existing T13 S16 path, nothing new in `EvmPool` (node `gateway.rs` 1195–1244,
    `guard.rs` `block0_of` and every caller of it). The node gets a `#[cfg(test)]`
    constructor that takes built endpoints, with `Chain::with_signer` on the same body; no config field.

Tests, red first: `evm_fakes.rs` `chain_uid_is_derived_from_block_zero_and_a_raw_pin_is_refused` (replaces
`chain_uid_is_block_zero_and_a_wrong_pin_is_refused`; the node's own copy in `chain.rs` 1418 likewise), with the raw-pin text
asserted; "no pin: the derived word is the chain's"; a pruned endpoint with a checkpoint and a derived pin passes;
`evm_chain_profiles.rs` asserts Ethereum/ETC and Avalanche/Fuji words differ (it asserts they are equal today) and that each fake
node serving a row's `genesisHash` passes under its `chainUid`; `config.rs` `chain_pair_and_private_genesis_at_start` on derived
words, the two Avalanche profiles accepted, one word twice refused, the SCaaS testnet's own profile accepted, the private genesis
under another chain id refused, a raw table genesis as the pin `CHAIN_UID_RAW`; the two lane-start tests
(`an_unpinned_profile_is_checked_at_lane_start`, `resolved_pairs_at_lane_start`): the private genesis served under another chain
id refused, under its own accepted.

Mutants: `same_chain` comparing raw block 0, on the pinned branch and on the kept-word branch (two mutants); `uid` deriving with
chain id 0; `uid` returning the raw block 0 when unpinned; `check_private` comparing raw; `check_private` comparing keys;
`private_rows` reading `chainUid` instead of `genesisHash`; the private check dropped from `check_resolved_pair`;
`check_chain_pairs` keyed on the old pair; the `CHAIN_UID_RAW` check dropped; `same_chain`'s third source derived on one side only
(killed by a test: an unpinned pool, before `uid` ran, keeps a second endpoint that serves the same block 0).

Gates: `scaas-rpc` `capped cargo test` (all features as CI runs them) and `cargo clippy --all-targets -- -D warnings`;
`scaas-node` `capped cargo test` alone (6 GB) and clippy; `cargo test --test e2e -- --ignored` locally on anvil, against a T3
deploy; `scaas-pqz-verifier` `capped cargo test`.

## T5 — reference readers (CLI-UAL-0032 R2)

`clients/ua-rs/src/bin/pqz-read.rs` `configured()` and `clients/zether-prover/src/bin/zether-read-balance.rs` `configured()`:
`eth_chainId` = `--chain-id` and `chain_uid(block 0, chain id)` = `--chain-uid`, else "R2: the derived chain_uid of block 0 and
chain id … is not the configured …"; a block 0 hash that is not 32 bytes is refused by R2. The usage text of both (`pqz-read.rs`
5, `zether-read-balance.rs` 5, 30) says `--chain-uid <chain_uid>`. `zether-prover` derives inline with its own Keccak and gains a
KAT test over `chain_uid.json` (every row, counts as T1); `src/zether.rs:61` doc comment. Tests red first: `tests/pqz_read.rs` and
`tests/read_balance.rs` pass block 0 as `--chain-uid` today and must now be refused; the derived word passes. Mutants: the
comparison back to raw block 0; chain id omitted from the derivation; `Sha3_256` instead of `Keccak256` in `zether-prover`.
Gates: `capped cargo test` of both crates (features as CI), clippy.

## T6 — client test fixtures (EVM)

No change to shipped code (pass-through, spec §2.4). One test-only addition in the SDK (spec §6 "Fixtures"): the cargo feature
`test-fixtures`, with one `#[doc(hidden)]` opener in `src/lib.rs` under `all(feature = "test-fixtures", feature = "evm")` that
takes a checkpoint per EVM endpoint. It gets the guards of `vectors` and `test-hooks`: the `compile_error!` without
`debug_assertions`; in `scripts/check_test_features.py`, first a control block as `test-hooks` has (`"test-fixtures" not in
shipped("clients/scaas-sdk")`, and the feature forced is found): that is the red, since the script alone exits 0 with the
feature shipped; then `test-fixtures` added to `TEST`; a self dev-dependency in the SDK's manifest
(`scaas-sdk = { path = ".", default-features = false, features = ["test-fixtures"] }`), so CI's existing `cargo test`
lines have it, the runs without `evm` included, and no workflow line changes; no bit in `Sdk::features`. First step, after
the manifest edit: confirm cargo takes the self dev-dependency with the locked lockfile;
`cargo tree -e features -i scaas-sdk --no-default-features --features vault,file-store` shows no `scaas-sdk feature "default"`
and no `evm`; the job's other non-build lines pass (`cargo deny --locked check`, the aws-lc-rs `cargo tree`). If not, `test-fixtures` is added to every `scaas-sdk` `cargo test` and clippy line of `ci.yml` and its header
instead. No other crate enables the feature: every `pqchat-core`, `pqvault-core` and `scaas-cli` fixture is free-word (the
CLI's tests run the built binary on a JSON profile: a genesis word in the fake, its derived word in the profile and the
domain). No field on the public `EndpointConfig`, no binding regenerated. After the grep of the global constraints, each
fixture is put in T4's two classes: free word (a genesis word and its derived word through `scaas_ua::chain_uid`) or
vector-pinned (no block 0, a checkpoint through that opener; SDK suites only, those that compare a vector's digest or
signature). Known sites: `scaas-sdk` (`tests/common/fake_chain.rs` and its users, `dex.rs`,
`wallet_ops.rs`, `handoff.rs`, `admin_tests.rs`, `msig_tests.rs`, `account_ops.rs`, `app_core.rs`, `e2e.rs`, `wallet.rs`,
`evm_chain_profiles.rs`, and the binding test `bindings/dart/test/e2e_test.dart` 59–64, which reads block 0 as `chainUid`),
`pqchat-core` (`tests/common/chain.rs`, `common/sdk.rs`), `pqvault-core` (`tests/e2e.rs`), `scaas-cli` (`tests/e2e.rs`,
`tests/cli.rs`). Red first: each suite fails after T4 (the pool now refuses a raw pin), green after. Gates: `python3 scripts/check_test_features.py`; each crate's
`capped cargo test` with CI's features and clippy (the SDK's vector-pinned suites must run, not be skipped: their test
counts before → after in the commit; the test counts of the three no-`evm` steps, "vault and file store only", "without
evm" and "Arweave without evm", unchanged, before → after); the Dart binding test; the anvil-backed tests (opt-in, ARCH-POS-0032) locally.

## T7a — SDK non-EVM profiles: Soroban, Solana, NEAR, Algorand

- Helper (spec §9): `scaas_ua::chain_uid_family(label, identity)` over `chain_uid_raw`, outside every feature, and
  `chain_uid_family` in `deploybook.py` for the generator, with the kept CLI `chain-uid-family <label> <identity hex>`, which refuses an unknown label and a width other than the family's by name (spec §9; one test each).
  `chain_uid.json` gains its `family` section (spec §9 "Rows") with these four families' positive rows
  (`{name, family, identity, chainUid}`: the two known-answer rows of spec §9, identity `00 … 1f` under `solana` and `near`;
  Soroban from the standalone passphrase of `families/soroban.json`; NEAR and Algorand from the test genesis words of their
  family vector files) and the negative rows `{name, mistake, family, identity, wrongChainUid}`: `other-family` (both
  directions), `no-label`, `label-without-separator`, `sha256-of-identity-only`, `label-upper-case`. The generator asserts
  the two literals of spec §9 (`0x6e535a21…ca71`, `0xadd4cb93…c6ae`) before it writes a family row. The section is checked only
  through the family helper (Rust `tests/chain_uid.rs`, Python); the base readers (Solidity, `zether-prover`) assert with a
  literal the count of rows that are not theirs, and their own counts do not move.
- `clients/scaas-sdk/src/config.rs` `FamilyParams`: Solana gains `genesis` (base58); **new variants** `Near { genesis }`
  (base58) and `Algorand { genesis }` (base64); Soroban keeps `passphrase`. `fits` gets their form checks (exactly 32 decoded
  bytes). A public enum changes shape: the uniffi and wasm forms and every generated binding (`bindings/`,
  `ffi/frb_generated.rs`) are regenerated by their generators.
- `Sdk::open` (`src/lib.rs` 500, 513, 562, 579): each family client is named by the native identity (no decode of `chain_uid`);
  a profile whose `chain_uid` ≠ `chain_uid_family(label, identity)` is refused (`Argument`); a profile of these families with
  `family_params: None` is refused (`Argument`); the check is compiled whatever family features are on; two profiles with one
  `chain_uid` are refused (`Argument`).
- Doc comments (`lib.rs` 274–293, 551, 572, `config.rs` 72, 163–165, `wallet/families/solana.rs` 3);
  `docs/clients/scaas-sdk.md` (CLI-SDK-0015, with a Change entry in `decisions.md` for the `FamilyParams` shape) and the SDK
  spec's chain-profile rule and Solana cross-check sentence (specified, not built: the SDK has no Solana import or self-relay,
  so there is no such code to change).

Tests red first: per family, a profile built from the KAT row (the native identity in, the row's `chainUid` as the pin) opens;
the old shapes are refused (`chain_uid` = the raw identity or `sha256(passphrase)`; `family_params: None`); the helper that uses `solana` whatever its
argument fails `other-family` (a mutant; one that drops the label fails the positive rows instead); malformed identities
are refused (31 and 33 bytes, hex in a base58 field, base58 in Algorand's base64 field); one word in two profiles refused;
`tests/soroban_ops.rs`' fake gateway announces the ruled word and a gateway announcing the raw network id is left out
(`ChainProfileMismatch`). Mutants: the `chain_uid` check removed; the `None` refusal removed; another family's label; the label
without its separator; chain id 1 instead of 0; Soroban compared without the derivation; the exact-32 check loosened; the
duplicate-word check removed. Gates: `capped cargo test --test chain_uid` in `ua-rs`, the KAT readers of T1 and T5 again (the
file moved); SDK `capped cargo test` per family feature as CI, clippy, the binding builds CI runs, the family localnet e2e for
these four (machine only, ARCH-POS-0032).

## T7b — SDK non-EVM profiles: Sui, Cosmos, Aptos, GRAM

First step, no edit: on the family localnets, confirm the reads spec §9 names and the SDK does not make yet. Cosmos:
CometBFT `block?height=<initial_height>` → `block_id.hash` (hex) and REST
`/cosmos/base/tendermint/v1beta1/blocks/<initial_height>` → `block_id.hash` (base64): the same 32 bytes, the same on two reads
and after a node restart. GRAM:
TON Center v2 `/api/v2/getMasterchainInfo` → `init.root_hash`, `init.file_hash` (the v3 `masterchainInfo` the SDK's probe reads
today has no `init`). Each read has two outcomes: served as stated, the task goes on; not served, or in another shape, the
task stops and reports (the identity is ruled; how the SDK reads it is not assumed). A localnet starts at height 1, so the
`initial_height` ≠ 1 case is covered by a fake endpoint in the tests below, not by this step.

Owner ruling 2026-12-03 (option (b)), replacing that step: the reads are confirmed once on public networks and the answers,
trimmed, are the tests' fixtures (Cosmos Hub at its `initial_height` 5200791 on an archive node's CometBFT and REST lists; TON
Center v2 `getMasterchainInfo` of mainnet and testnet; Sui GraphQL `chainIdentifier` and checkpoint 0; Aptos ledger info);
the GRAM localnet end-to-end run (MyLocalTon or a v2 shim) comes later and is not part of T7b.

- `chain_uid.json` gains the four families' rows (Sui a fixed test digest; Cosmos a fixed test block hash; Aptos chain id 4,
  one byte; GRAM a fixed 64-byte zero-state id) and a negative row `aptos-as-32-bytes` (the id zero-padded to 32 bytes).
  The four positive rows are in the file since the code review's F-2 (`sui-kat`, `cosmos-kat`, `aptos-kat`, `ton-kat`),
  and the families' mainnet and testnet rows since 2026-12-03 (owner; no Cosmos Hub testnet row): this task adds the
  negative row and the readers that check those words.
- `FamilyParams`: Sui gains `genesis_checkpoint` (base58) and `lib.rs` 603 stops decoding `chain_uid`; Cosmos gains `genesis`
  (hex, 32 bytes) and `initial_height` (`u64`, ≥ 1 in `fits`); Aptos keeps `chain_id`; **new variant** `Ton { zero_state_root, zero_state_file }` (base64, 32 bytes each).
  `fits`, bindings, the `None` refusal and the `Sdk::open` check as T7a.
- `scaas-rpc` probes: Cosmos compares the block hash at the profile's `initial_height` (never an assumed 1) on both lists,
  `impl Probe for Cosmos` (CometBFT, hex) and `impl Probe for Rest` (REST, base64), as 32 decoded bytes, and GRAM the
  zero-state id (v2 `getMasterchainInfo` → `init`) with the configured identity, where the endpoint serves them (an endpoint that does not: the profile
  constant, CLI-RPC-0003's rule; the existing `node_info.network` and Sui `chainIdentifier` probes stay). The identity is an
  optional setter on the family client: the node's adapters (`adapters/cosmos.rs` 704, `adapters/ton.rs` 1600) set none and do
  not change. Doc comments (`lib.rs` 595, `config.rs` 179–185, `wallet/families/sui.rs` 3).

Tests, mutants and gates in the shape of T7a, plus `scaas-rpc`'s `capped cargo test --all-features` and clippy and the
node's clippy (it builds these clients). Plus: a CometBFT endpoint with the right chain id and another first-block hash is
dropped, and so is a REST gateway (one test and one mutant per list: each list's comparison removed); a Cosmos chain with `initial_height` ≠ 1 (a fake that serves no block 1) is identified by the block at its
`initial_height`, with the mutant "the probe reads height 1"; a GRAM endpoint with another zero state is dropped, with its
comparison's mutant; `initial_height` 0 refused by `fits`.

## T8 — non-EVM families

No change expected (spec §2.6, §9): confirm by
`grep -rn --exclude-dir=runs --exclude-dir=legacy "chain_uid\|chainUid\|home_chain" smartcontracts/{soroban,solana,near,algorand,move,ton,cosmos}`
(no hit; old run logs under `near/runs/` do name the word) and that the family vector files (`smartcontracts/vectors/families/*.json`,
`smartcontracts/near/vectors/near-vectors.json`, `smartcontracts/algorand/vectors/algorand-vectors.json`,
`smartcontracts/ton/vectors/ton-vectors.json`, `smartcontracts/soroban/vectors/ua-ops.json`) are unchanged. No family test suite
runs for a docs-only change.

## T9 — docs

As each task lands: its sentences marked SPECIFIED become BUILT with the commit — NET-ALL-0022 (the EVM rule with T1–T4; each
non-EVM row with T7a or T7b, a row not yet built stays SPECIFIED), NET-ALL-0025, CTR-GEN-0005, CTR-TOK-0029, NET-EVM-0005, NET-EVM-0013,
NODE-GW-0007, `store.md`, `submit-lanes.md`, `ops.md` (the PQZ profile check and the operator note), CLI-UAL-0032, CLI-APP-0022,
`scaas-rpc.md` (the EVM line, and the Cosmos and GRAM probes with T7b), `ton.md` (NET-TON-0011, with T7b), `scaas-sdk.md`
(CLI-SDK-0015 names which families are built), `accounts.md`, `settlement.md`,
`pq-zero-knowledge.md`, `zether.md`, `hedera.md`, `solana.md` (NET-SOL-0001), `pqchat-core.md`, `architecture.md`,
`integration-odoo-example.md`, the SDK spec's note; the decision entries' status (the three Changes of 2026-12-02 and the pointer
lines under the entries they name) becomes BUILT with the commits; `smartcontracts/vectors/README.md`; `COMPLETED.md`.
`python3 scripts/docs_check.py check` and `paths` 0 errors, `python3 scripts/test_docs_check.py`.

## T10 — review

The `scaas-review` skill, every dimension of `docs/review.md` §5 (ARCH-POS-0022): one area per layer touched (contracts, deploy
scripts, node and `scaas-rpc`, SDK, reference readers), a cross-layer area (every producer and checker agrees on the word, the
KAT read everywhere), a cryptography area (the encoding, domain separation of the tag, the family label's collision argument), an
adversarial area (a sibling chain with one genesis and another chain id, a pruned RPC, a forged `CHAIN_UID`, a configured factory
on a chain without a provable genesis, a raw pin). Reviewers per ARCH-POS-0036: a fresh Fable agent, never the writer; Codex only
when the owner asks. Re-review after every fix round until no P0, P1 or P2 is open.

## T11 — round-end matrix

On the final tree, once: `gh workflow run ci.yml --ref chain-uid-derived -f full=ci-full` (every forge directory, the
set-sensitive tests at the four sets, node and e2e, clients, vectors); on the machine only what CI does not run: the anvil deploy
(T3), node e2e on anvil (T4), the on-chain matrix tools against the local deploy (`pq.py`, `mldsa_on.py`: every constructor and
call carries the derived word), the family localnet e2e for T7a's and T7b's families. Record the table in
`runs/<date>-chain-uid-derived-summary.txt` (`step | commit | rc | counts`, no absolute paths). The PQZ full gate is not run (no
gate-trigger path changed).

## T12 — the SCaaS testnet reset (owner)

The owner's step, after the merge, at the next reset of the SCaaS testnet (22779), from `RUNBOOK.md` as T3 left it: the reset
genesis (new `extraData` nonce); `genesis-hash.py` or `deploybook.py chain-uid` for its hash and derived word; the
`chain-uids.json` row written by that command; the old `deployments/scaas-testnet*.json` books set aside first (the reset
chain has another block 0, so the deploy replaces them without a refusal: spec §5 "Books"; `BOOK_SET_CHAIN` stops only a
set deploy on a chain that still has the old book's block 0); the deploy with `CHAIN_UID` = the derived word; every contract verified on the explorer; the
node and client profiles from the new book; `eth_getBlockByNumber 0x0` confirmed after the reset. Agents do not touch the live
testnet.
