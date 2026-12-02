# `chain_uid` derived from the genesis hash and the chain id — build plan

**Status:** PLANNED. Spec: [`2026-12-02-chain-uid-derived.md`](../specs/2026-12-02-chain-uid-derived.md). Rule:
[NET-ALL-22](../../networks/README.md#NET-ALL-22), [CTR-GEN-05](../../contracts/README.md#CTR-GEN-05),
[NET-ALL-25](../../networks/README.md#NET-ALL-25); decision entries of 2026-12-02 (owner: yes). Branch `chain-uid-derived`, one
worktree. Lands before the SCaaS mainnet (22777); every chain is test-only, no migration. UNAUDITED.

```text
chain_uid = keccak256("scaas.chain-uid.v1" ‖ genesisHash ‖ uint256(chainId))
KAT: genesis 0x4fae525491c41b2c772f48d7fea006d095a53434d6a70cd22521361a9c601ab2, chain id 22779
  -> 0xe3faa0cd65abc095cd5b5908719593572b79c73ecfaf616b244157287a0d2e19
```

## Global constraints

- Digest formulas do not change; a task that finds one that must is stopped and reported (spec §1).
- No vector of `smartcontracts/vectors/` other than the new `chainuid/` is regenerated (spec §2.5); no `pqz-core` path, gate script
  or gate-read file is touched, so the PQZ full gate is not run. A task that would touch one stops and reports.
- Every task: its red test first (shown failing on the unchanged tree), the change, the test green, its mutants through
  `scripts/mutant_guard.py` (ARCH-POS-23; each mutant must be killed; one change at a time; the positive control green first),
  every pin it moves with old → new figures in the commit, `scripts/format.sh --check` over every language touched.
- Heavy commands through `scripts/capped`, foreground, never inside `timeout`. The node suite needs 6 GB and runs alone.
- Commit with `rtk proxy git commit --only -- <explicit paths>` after `git diff --cached --name-only`; no push, no merge.
- The live SCaaS testnet is not touched (T12 is the owner's step).
- Round rule (owner 2026-11-18): each task runs its own suites at the default set; the full matrix runs once at the end (T11).

## Task order

| Task | Layer | Depends on |
|---|---|---|
| T1 | derivation helpers (Solidity, Python, Rust) + KAT vector file | — |
| T2 | contract: `OpenFactory.configureChain` | T1 |
| T3 | deploy scripts, `chain-uids.json`, retired kind gate | T1, T2 |
| T4 | `scaas-rpc` `EvmPool` identity + node profile checks | T1, T3 (`chain-uids.json`) |
| T5 | reference readers (`pqz-read`, `zether-read-balance`) | T1 |
| T6 | client test fixtures (SDK EVM, `pqchat-core`, `pqvault-core`, `scaas-cli`, verifier) | T4 |
| T7a | SDK non-EVM profiles: Soroban, Solana, NEAR, Algorand | T1 |
| T7b | SDK non-EVM profiles: Sui, Cosmos, Aptos, GRAM | owner Q1 (spec §12) |
| T8 | non-EVM families: confirm no contract or vector change | — |
| T9 | docs: SPECIFIED → BUILT per sentence, decision status, vectors README | each task |
| T10 | review (`scaas-review`) | T1–T9 |
| T11 | round-end matrix | T10 |
| T12 | SCaaS testnet reset (owner) | T11, merge |

## T1 — derivation helpers and the KAT

Files: new `smartcontracts/vectors/chainuid/gen_chain_uid.py` (SPDX header) and `chain_uid.json`; new
`smartcontracts/evm/src/common/ChainUid.sol` (`library ChainUid { function derive(bytes32 genesisHash, uint256 chainId) internal
pure returns (bytes32) }`, `keccak256(abi.encodePacked("scaas.chain-uid.v1", genesisHash, chainId))`); new
`smartcontracts/evm/test/common/ChainUidKat.t.sol`; `smartcontracts/evm/script/deploybook.py` gains `chain_uid(genesis_hex,
chain_id) -> hex` on `pqz-core/nethermind/chain/eth.py`'s `keccak256` (`sys.path` as `genesis-hash.py` does; `python3 -I` stays
stdlib-only); `clients/ua-rs` gains `pub fn chain_uid(genesis: &[u8; 32], chain_id: u64) -> [u8; 32]` in a module compiled under
`default-features = false` (it is used by `scaas-rpc`, the SDK and the node), and `tests/chain_uid.rs`; `smartcontracts/vectors/README.md`
gains the directory's row.

Rows of `chain_uid.json` (each `{name, genesisHash, chainId, chainUid}`; `chainId` as a decimal string, two's complement for the
GRAM row): `scaas-testnet` (the KAT above); `ethereum-mainnet` (1) and `etc-mainnet` (61), one genesis, two words
(`0x30ef9194…c053`, `0x155ce1e5…0f13`); `avalanche-mainnet` (43114) and `avalanche-testnet` (43113); `hedera-testnet` (296, the
row's relay hash); one row per spec §9 form: Soroban (the standalone passphrase's network id, as in `families/soroban.json`),
Solana, NEAR and Algorand (the fixed test genesis words of their vector files), Sui (a fixed test digest), Cosmos
(`sha256("scaas-1")`), Aptos (zero, 4), GRAM (zero, −239). Negative rows (`expect: "differs"`): chain id ± 1, one genesis bit
flipped, tag without `.v1`, chain id encoded little-endian, `abi.encode` with the tag's length word.

Red first: `ChainUidKat.t.sol` reads `chain_uid.json` with `vm.readFile` and fails before `ChainUid.sol` exists; `tests/chain_uid.rs`
likewise; `test_deploybook.py::test_chain_uid_kat` likewise. Then green.

Mutants (each must fail every reader's KAT): tag dropped; tag `scaas.chain-uid.v2`; genesis and chain id swapped; chain id
`uint64` big-endian (8 bytes); `abi.encode` instead of `abi.encodePacked`; `sha3_256` instead of Keccak in Python; little-endian in
Rust.

Gates: `forge test --match-path test/common/ChainUidKat.t.sol`; `python3 -I script/test_deploybook.py` (the KAT case);
`capped cargo test --test chain_uid` in `clients/ua-rs` with and without default features; the vector file regenerated by its
generator and `git diff` empty on a second run.

## T2 — the contract check (`OpenFactory.configureChain`)

Change (spec §4): `g = block.number <= 256 ? blockhash(0) : _history(0)`; when `g ≠ 0`, `want = ChainUid.derive(g, block.chainid)`
and `want ≠ chainUid_` reverts `ChainUidNotGenesis(chainUid_, want)`. ABI, error signature, order of checks and the reference-block
path unchanged. NatSpec of `configureChain` and `IOpenFactory.ChainUidNotGenesis` names the derived word.

Tests (`test/v2/ChainNeutralFactory.t.sol`), red first on the unchanged tree: with `vm.setBlockhash(0, G)`,
`configureChain(ChainUid.derive(G, block.chainid), …)` succeeds (fails today: the raw hash is required); `configureChain(G, …)` is
refused with `ChainUidNotGenesis(G, derived)`; the derived word for another chain id is refused; through EIP-2935 past block 256
(a mock history contract at `HISTORY`) the same three; no answer (`blockhash(0)` = 0, no history code) accepts any non-zero word
and the reference-block check still refuses a wrong `refHash` (unchanged). `test/helpers/EnvKit.sol` and
`test/helpers/DeployHarness.sol` keep their fixed words and set `vm.setBlockhash(0, bytes32(0))` instead of the word, so the
proof answers nothing and no other test or vector word moves.

Mutants: compare with raw `g` (old behaviour); `block.chainid` replaced by 0; the `g ≠ 0` guard dropped; `want` computed from
`_history(0)` only (the `BLOCKHASH(0)` branch skipped); the error's second argument back to `g` (an `expectRevert` with arguments
kills it).

Gates (AGENTS.md, a non-PQZ contract change): every forge directory at the default set; `script/pqz/at-set.sh others sensitive`
and `script/pqz/at-set.sh others modules` (no outer `capped`); the size gate (`OpenFactory` runtime grows by the hash; the
baseline moves only with old → new bytes and this reason); every gas pin that moves (any `configureChain` pin) with old → new.
Layout and typehash pins must not move. `forge fmt --check`.

## T3 — deploy scripts and the chain table

- `script/DeployBook.sol`: `_chainUid()` returns `ChainUid.derive(block0, block.chainid)` (block 0 read as today); `CHAIN_UID`
  must equal it ("CHAIN_UID differs from the derived word of the RPC's block 0 and chain id"); `_bookKey` finds the row by
  `chainUid` (its `chainId` must equal `block.chainid`, a table error otherwise); `CHAIN_PAIR_TAKEN` = two rows with one `chainUid`;
  `CHAIN_UID_PRIVATE` compares the RPC's block 0 with each private row's `genesisHash` (`_bookKey` takes the block 0 hash beside the
  word). `_requireKindHere`, the kind lists and their six calls (`DeployBase.sol` 557, 712, 744, 1313, 1481;
  `script/onchain/PqChat.s.sol` 139) removed.
- `script/deploybook.py`: `table()` checks every row's `chainUid == chain_uid(genesisHash, chainId)` (`CHAIN_UID_DERIVATION`) and
  refuses two rows with one `chainUid` (`CHAIN_PAIR_TAKEN`); `resolve(chain_id, genesis)` and `find(chain_id, genesis, …)` take the
  RPC's block 0 and derive (their callers `script/onchain/vcheck.py` and `script/pqz/e2e.py` already pass block 0); `kind_check` and
  the `kind-check` CLI removed; `header()` writes the derived word.
- `scripts/deploy.sh`: the kind loop (150–156) removed; the `CHAIN_UID` comment says "derived word".
- The retired code (`_requireKindHere`, the kind-list reader, `kind_check`, the deploy.sh loop, their tests) is copied to
  `smartcontracts/evm/legacy/chain-uid-pair/` with a README naming this plan (backup, not delete).
- `chain-uids.json`: every row gains `genesisHash` (the old `chainUid`) and `chainUid` becomes the derived word, written by
  `deploybook.py`'s helper over the table (a one-off command recorded in the commit, not a hand edit); `homeChainKinds`,
  `otherKinds` and their notes removed; `description` and `privateNote` say what each field is and drop "chain_uid alone is NOT
  unique". `smartcontracts/evm/src/chains/*/README.md` (20) quote both values.
- `script/pqz/e2e.py` `run`: `uid` = the derived word; the log line names both. `script/onchain/OnchainBase.sol` `bookUid` comment,
  `script/onchain/matrix.sh` comment.
- `pqz-core/nethermind/chain/genesis-hash.py`: prints the genesis hash and, for the chainspec's chain id, the derived word
  (`chainUid`); docstring "= chainUid" corrected. Its `--check` (the positive control) stays green; `patch-chainspec.py` wording.
  (These are runbook tools, not gate-read files.)

Tests, red first: `test_deploybook.py` — a row whose `chainUid` is its raw genesis is `CHAIN_UID_DERIVATION`; Ethereum (1) and
ETC (61) resolve to their own keys from one genesis; Avalanche 43114 and 43113 likewise; a private row's genesis under another chain
id is still `CHAIN_UID_PRIVATE`; `kind-check` is gone (the CLI answers unknown command). `test/governance/DeployBook.t.sol` the same
through the Solidity reader, and `_chainUid()` with `CHAIN_UID` = the raw block 0 refused. `test_deploy_pqchatstore.py` fixtures.

Mutants: `table()` derivation check removed; `resolve` matching the raw genesis; `CHAIN_UID_PRIVATE` comparing `chainUid` instead
of `genesisHash`; `_chainUid` returning block 0.

Gates: `python3 -I script/test_deploybook.py`, `python3 -I script/test_deploy_pqchatstore.py`, `genesis-hash.py --check`; forge
`test/governance` at the default set; a full local deploy on anvil (`scripts/deploy.sh evm` against a local anvil, then the node
e2e deploy path; memory rule: a deploy-script change runs the anvil deploy before merge), every `chainUid()` read back equal to
the derived word.

## T4 — `scaas-rpc` and the node

- `clients/scaas-rpc/src/evm.rs`: `EvmPool::uid` derives `scaas_ua::chain_uid(block0, chain_id)` with the pool's configured chain
  id and compares it with the pin (error text "RPC block 0 {g} with chain id {id} derives {w}, not chain_uid {p}"); no pin: the
  derived word is the chain's. `same_chain` derives before comparing with the pin or endpoint 0's word. The checkpoint path for a
  pruned endpoint unchanged.
- `scaas-node/src/config.rs`: `check_chain_pairs` refuses two profiles with one `chain_uid` (`CHAIN_PAIR_TAKEN`); `private_rows`
  reads `genesisHash`; `check_private` refuses a profile whose `chain_uid` = `chain_uid(g, its chain id)` for a private row's `g`
  under another key (`CHAIN_UID_PRIVATE`); `check_resolved_pair` over the word the RPC resolves; doc comments (`chain_uid`:
  derived). `node.example.toml`: the scaas-testnet value and every commented public row recomputed from `chain-uids.json`.
- Fixtures that serve a fake block 0 equal to the pin (`scaas-rpc` `tests/evm_fakes.rs`, `pool.rs`, `tests/common/mod.rs`,
  `tests/anvil.rs`, `tests/evm_chain_profiles.rs`; node `submit.rs`, `gateway.rs`, `adapters/evm.rs`, `config.rs` tests) serve a
  genesis word and pin its derived word.

Tests, red first: `evm_fakes.rs` `chain_uid_is_derived_from_block_zero_and_a_raw_pin_is_refused` (replaces
`chain_uid_is_block_zero_and_a_wrong_pin_is_refused`); `evm_chain_profiles.rs` asserts Ethereum/ETC and Avalanche/Fuji words
differ (it asserts they are equal today) and that each fake node serving a row's `genesisHash` passes under its `chainUid`;
`config.rs` `chain_pair_and_private_genesis_at_start` on derived words, the two Avalanche profiles accepted, one word twice refused.

Mutants: `same_chain` comparing raw block 0; `uid` deriving with chain id 0; `check_private` comparing raw; `check_chain_pairs`
keyed on the old pair.

Gates: `scaas-rpc` `capped cargo test` (all features as CI runs them) and `cargo clippy --all-targets -- -D warnings`;
`scaas-node` `capped cargo test` alone (6 GB) and clippy; `cargo test --test e2e -- --ignored` locally on anvil;
`scaas-pqz-verifier` `capped cargo test` (it uses `same_chain`).

## T5 — reference readers (CLI-UAL-32 R2)

`clients/ua-rs/src/bin/pqz-read.rs` `configured()` and `clients/zether-prover/src/bin/zether-read-balance.rs` `configured()`:
`eth_chainId` = `--chain-id` and `chain_uid(block 0, chain id)` = `--chain-uid`, else "R2: the derived chain_uid of block 0 and
chain id … is not the configured …". `zether-prover` derives inline with its own Keccak and gains a KAT test over
`chain_uid.json`; `src/zether.rs:61` doc comment. Tests red first: `tests/pqz_read.rs` and `tests/read_balance.rs` pass block 0 as
`--chain-uid` today and must now be refused; the derived word passes. Mutants: the comparison back to raw block 0; chain id
omitted from the derivation. Gates: `capped cargo test` of both crates (features as CI), clippy.

## T6 — client test fixtures (EVM)

No source change (pass-through, spec §2.4). Fixtures that set a fake chain's block 0 equal to `chain_uid` or read `cast block 0`
as the word move to a genesis word and its derived word through `scaas_ua::chain_uid`: `scaas-sdk` (`tests/common/fake_chain.rs`
and its users, `dex.rs`, `wallet_ops.rs`, `handoff.rs`, `admin_tests.rs`, `msig_tests.rs`, `account_ops.rs`, `app_core.rs`,
`e2e.rs`, `wallet.rs`, `evm_chain_profiles.rs`), `pqchat-core` (`tests/common/chain.rs`, `common/sdk.rs`), `pqvault-core`
(`tests/e2e.rs`), `scaas-cli` (`tests/e2e.rs`, `tests/cli.rs`), `scaas-pqz-verifier` (`tests/service.rs`, `tests/anvil.rs`). Red
first: each suite fails after T4 (the pool now refuses a raw pin), green after. Gates: each crate's `capped cargo test` with CI's
features and clippy; the anvil-backed tests (opt-in, ARCH-POS-32) locally.

## T7a — SDK non-EVM profiles: Soroban, Solana, NEAR, Algorand

`clients/scaas-sdk/src/config.rs` `FamilyParams`: NEAR and Solana gain `genesis` (base58), Algorand `genesis` (base64); Soroban
keeps `passphrase`. `Sdk::open` (`src/lib.rs` 500, 513, 561, 579) names each family client by that native identity (no decode of
`chain_uid`) and refuses a profile whose `chain_uid` ≠ `chain_uid(native 32 bytes, 0)` (`Argument`; Soroban:
`chain_uid(sha256(passphrase), 0)`). Solana's import and self-relay check: `getGenesisHash` = `Config.network` = `params.genesis`.
Doc comments `lib.rs` 274–293, `config.rs` 179–185; `docs/clients/scaas-sdk.md` (CLI-SDK-15) and the SDK spec's §(chain
profile) pointer. Bindings (`bindings/`, `ffi/frb_generated.rs`) regenerated by their generators. Tests red first:
`tests/{near,algorand,solana,soroban}.rs`, `soroban_ops.rs`, `soroban_e2e.rs` with `uid = sha256(passphrase)` or the raw genesis
refused, the derived word accepted. Mutants: the `chain_uid` check removed; chain id 1 instead of 0; Soroban compared without
the derivation. Gates: SDK `capped cargo test` per family feature as CI, clippy, the family localnet e2e for these four (machine
only, ARCH-POS-32).

## T7b — SDK non-EVM profiles: Sui, Cosmos, Aptos, GRAM

Waits for the owner's answer to the spec's Q1. With the proposed rows: Sui `FamilyParams` gains `genesis_checkpoint` (base58) and
`lib.rs` 603 stops decoding `chain_uid`; Cosmos, Aptos and GRAM already name their identity in `FamilyParams` and gain the
`chain_uid` check at `Sdk::open`; GRAM's negative global id needs the helper's 32-byte chain id form
(`int256` two's complement), added to `scaas_ua` here with its KAT row. Same tests, mutants and gates shape as T7a.

## T8 — non-EVM families

No change expected (spec §2.6, §9): confirm by `grep -rn "chain_uid\|chainUid\|home_chain" smartcontracts/{soroban,solana,near,algorand,move,ton,cosmos}`
(no hit) and that `families/*.json`, `near-vectors.json`, `algorand-vectors.json`, `ton-vectors.json`, `soroban/vectors/ua-ops.json`
are unchanged. Docs: `networks/solana.md` NET-SOL-01 (done with the spec), and each `networks/<family>.md` sentence that calls the
family identity `chain_uid` points to NET-ALL-22's table. No family test suite runs for a docs-only change.

## T9 — docs

As each task lands: its sentences marked SPECIFIED (NET-ALL-22, NET-ALL-25, CTR-GEN-05, CTR-TOK-29, NET-EVM-05, NET-EVM-13,
NODE-GW-07, `store.md`, CLI-UAL-32, CLI-APP-22, `scaas-rpc.md`, `accounts.md`, `pq-zero-knowledge.md`, `zether.md`,
`hedera.md`, `architecture.md`, `integration-odoo-example.md`) become BUILT with the commit; the three decision entries' status
becomes BUILT with the commits; `smartcontracts/vectors/README.md`; `COMPLETED.md`. `python3 scripts/docs_check.py check` and
`paths` 0 errors, `python3 scripts/test_docs_check.py`.

## T10 — review

The `scaas-review` skill, every dimension of `docs/review.md` §5 (ARCH-POS-22): one area per layer touched (contracts, deploy
scripts, node and `scaas-rpc`, SDK, reference readers), a cross-layer area (every producer and checker agrees on the word, the
KAT read everywhere), a cryptography area (the encoding, domain separation of the tag, the family table's collision argument), an
adversarial area (a sibling chain with one genesis and another chain id, a pruned RPC, a forged `CHAIN_UID`, a configured factory
on a chain without a provable genesis). Fable and Codex. Re-review after every fix round until no P0, P1 or P2 is open.

## T11 — round-end matrix

On the final tree, once: `gh workflow run ci.yml --ref chain-uid-derived -f full=ci-full` (every forge directory, the
set-sensitive tests at the four sets, node and e2e, clients, vectors); on the machine only what CI does not run: the anvil deploy
(T3), node e2e on anvil, the family localnet e2e for T7a's families. Record the table in `runs/<date>-chain-uid-derived-summary.txt`
(`step | commit | rc | counts`, no absolute paths). The PQZ full gate is not run (no `pqz-core` or gate-read change).

## T12 — the SCaaS testnet reset (owner)

The owner's step, after the merge, at the next reset of the SCaaS testnet (22779): the reset genesis (new `extraData` nonce),
`genesis-hash.py` for its hash and derived word, the `chain-uids.json` row, the deploy with `CHAIN_UID` = the derived word, every
contract verified on the explorer, the node and client profiles from the new book, `eth_getBlockByNumber 0x0` confirmed after the
reset. Agents do not touch the live testnet.
