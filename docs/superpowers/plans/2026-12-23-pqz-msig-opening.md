# `msig` holders of PQZ tokens with sealed openings: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the [msig opening keys spec](../specs/2026-12-23-pqz-msig-opening-keys.md) (MOK-0001 to MOK-0017,
thirteenth revision): an `msig` on an opening `offchain-token` receives, checks, marks, rolls, sends, migrates,
burns and rotates, with the group's seed in the operator's wallet and the cosigners' checks of R8.

**Spec:** the authority for every rule, test name and mutant. A task below names the rules it builds; its tests and
mutants are **all** those the rule lists under *Tests* / *Mutant*, by the spec's names. This plan adds no rule, option
or test of its own, and writes no signature: the implementer picks names and types that satisfy the stated
properties, following the neighbouring code.

**Status:** PLAN (2026-12-23). UNAUDITED. Written by Fable under the controller's convergence call of that day; not
yet reviewed. The plan's review rereads the spec parts each task builds.

**One round with the debits** (owner 2026-12-23): this plan continues the task of the single-key debits and rollover
on opening tokens in `ua-rs`, on its branch `pqz-opening-debits`, as tasks M1 to M10 after that task's commit 6; one
branch, one three-way review for both. Where that task refuses an `msig` and the spec allows one, the task here
replaces the refusal and its test becomes a control (MOK-0011): the `msig` recipient of op 1 (its commit 1), the
`msig` signer of a `PqzAuth` and of a rollover (its commits 3 and 4), and the held key on an opening token, which
serves the held handle while the registry-class facade and `reconstruct_pqz_seed`'s built entry still refuse it
(MOK-0003, MOK-0005). The checked member call of [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) must exist first: a
task that finds it missing stops and builds no stand-in.

**Scope.** `clients/ua-rs` and `clients/scaas-sdk`, with what the spec's tests of those two require beside them:
`clients/clientkeys` (MOK-0002's derivation and the containers' digests, §11), `smartcontracts/vectors/pqz/`
(generated, then checked) and forge measurement rows (MOK-0016). No file under `smartcontracts/evm/src/` changes
(MOK-0016), nothing in the node, no binding (their own round, §11). `offchain-shared` stays refused (MOK-0015): only
its known answers are built. M9 needs the SDK's own part of the opening tokens (its reads, `prepare` / `submit`),
which the debits task leaves to the SDK's round: M9 runs where that part exists and is otherwise carried to it,
said so in the round's summary.

**Reuse, no second builder.** From the debits task: its one `Sealer`, the sender's step and the proving calls of op 1,
burn and refresh (the migration is its op 1), its signing call's terms and digest, its rollover call fed by the handle's
own outcomes (a skip no caller can make), the verified record of each reader, the matrix wallet and the on-chain run. A
task here calls them on the held handle and adds only the container, the cosigner's side and the rules below. Already
built: the held key (`facade/pqz.rs` `install` / `held`, `KeyId::PqzHeld`, the manifest's `pqzHeld`, the `pqz-held:`
vault), the store's arena and lease, `PqzKeyHandle` (`pqz3k/handle.rs`) with every gate it has, the backup
(`facade/pqz_backup.rs`, `Wallet::reconstruct_pqz_seed`, share format `v: 1` byte for byte), the sealed container
(`wallet/seal.rs`), the stored KEM record check, the debits round's proving calls, CLI-SGN-0088's checked call, the
SDK's agreed read (ARCH-POS-0015's majority option).

**Rules that do not bend here.** No decryption oracle (ARCH-POS-0013; spec §9): no entry takes a credit's bytes and
an outcome from a second party. No entry returns `seed32` or the opening secret; they leave only as shares. Every
refusal is fail closed: a named error, nothing sealed or signed, key counters at 0. A cosigner's call uses no secret of
the group. Explicit parameters: a container names its fields; no packed bytes.

**Gates.** Per task: the task's tests, then `scripts/capped cargo test` and `scripts/capped cargo clippy --all-targets
-- -D warnings` in the crate touched, foreground; its mutants through `scripts/mutant_guard.py` (each mutant turns a
named test red, the positive control stays green); `clientkeys` `npm test` when it is touched; the vectors' generator
then its `--check` when a row is added. No timing or gas calibration. Round end, once, on the final tree: the full CI
run (`gh workflow run ci.yml --ref <branch> -f full=ci-full`), and on the machine only what CI does not run: the
on-chain run (matrix.sh), once for both parts of the round. If a task must change `pqz-core/ffi/src` to reach the
keyless verification, the affected `pqz-core` steps run with it and the `pqz-gate.yml` post-check is asked once, on the
final core tree. Format check over every language before a push. Agents commit locally and do not merge or push.

---

## M1 — The opening secret's derivation and its known answers (MOK-0002)

- **Files:** `clients/ua-rs/src/pqz3k.rs`; `clients/clientkeys/src/pqzopen.js`; `smartcontracts/vectors/pqz/` (its
  generator and the single-key opening KEM rows' file); the readers of those rows in both.
- **Properties:** the two held labels and the `info` of MOK-0002, 96 bytes, `ikm = seed32`; each label is used by one
  derivation; the single-key derivation is unchanged; the key pair and `kemPk` follow K3-0006b.
- [ ] Tests: the known answers (both labels, two chains, two tokens, versions 0 and 1, pairwise distinct and distinct
  from the single-key rows), reproduced by `clientkeys` and `ua-rs`; `held_labels_used_once`.
- [ ] Mutant: the token dropped from the `info`.
- [ ] Gate: `ua-rs` tests and clippy, `clientkeys` `npm test`, the vectors' `--check`.

## M2 — The draw, the registration state, the payloads (MOK-0001)

- **Files:** `clients/ua-rs/src/facade/pqz.rs`, `src/pqz3k/handle.rs`, `src/wallet/{mod,manifest,store}.rs`.
- **Properties:** one entry draws `seed32` from the OS generator inside the store, installs it as a held key and lists
  it in the manifest with its record before it returns the public keys; no entry returns the seed; the backup and link
  payloads carry the record and MOK-0005's backup records; a drawn key is in the registration state (two public keys,
  its `R_REG` proof, the backup, nothing else) until MOK-0003 admits it.
- [ ] Tests and mutants: all of MOK-0001's.
- [ ] Gate: `ua-rs` tests and clippy.

## M3 — The held handle and its one use (MOK-0003 proposer side, MOK-0014)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/mod.rs`, `src/pqz/` (the proof
  path's lookup).
- **Properties:** the held handle is `PqzKeyHandle` with another origin of its two secrets; it leaves the registration
  state only on an agreed read of the group's record whose kind, `pqzKeyHash`, `openKemHash` and scope match, the class
  taken from the record; the registry-class facade and the proof path's lookup refuse a seed listed for an opening
  record, and a seed not so listed makes no opening handle; no wallet proposes a write that puts the group's own value
  under a version unless it holds an admitted handle of it and its proof is stored, and for a shield only unless that
  version is also `latest`; the derived handle refuses a UA of kind `msig`.
- [ ] Tests: `held_handle_needs_its_record`, `held_opening_seed_refused_by_facade`,
  `held_registry_seed_makes_no_opening_handle`, the proposer rows of `no_value_under_unadmitted_version` (the
  `latest` above `current` row and the migration control among them), `msig_record_from_derived_handle_refused`.
- [ ] Mutants: MOK-0003's that name the proposer, the comparison, the manifest's mark and the read; MOK-0014's.
- [ ] Gate: `ua-rs` tests and clippy.

## M4 — The backup around the unchanged format (MOK-0005, MOK-0004)

- **Files:** `clients/ua-rs/src/facade/pqz_backup.rs`, `src/pqz3k/handle.rs`, `src/wallet/{mod,manifest}.rs`.
- **Properties:** item 1, the held handle's entry inside its lease, recipients from an agreed read of the structure in
  force, each KEM record checked, `k` the person's with the stated default and the `k` = 1 notice, each container
  handed on with its chain and registry; item 2, a bounded record of every backup, named by `pqzKeyHash`, signer and
  `created`, with `PQZ_BACKUP_RECORDS_FULL`; item 3, receipt on the registry the share came with, that registry kept,
  the two bounds and `PQZ_SHARES_FULL`, the reseal's four conditions (listed rebuilder, KEM record, `pqzKeyUsed` on
  the kept registry, the person's confirmation), a resealed container signed by its reseller with the backup's name
  beside it; item 4, the rebuild's record from an agreed read, both hash checks, the built entry's refusal of an
  opening record. MOK-0004: the secrets leave only as shares, and a cosigner's wallet holds none.
- [ ] Tests and mutants: all of MOK-0005's; of MOK-0004's, `group_secret_leaves_only_as_shares`,
  `rebuilder_is_warned_to_rotate` and the mutant "an entry that seals the opening secret to a member".
- [ ] Gate: `ua-rs` tests and clippy; the `v: 1` known answers unchanged, byte for byte.

## M5 — Credits, the rollover and its marks (MOK-0006, MOK-0007)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/{seal,sign}.rs`, the checked member
  call's file (CLI-SGN-0088's round).
- **Properties:** the held handle runs CLI-SGN-0051's check on its own reads with the auditor of the entry, at a final
  block; anything not established is `NOT_CHECKED`, an error; `PqzRollOver`'s fields are built only from the handle's
  own outcomes; the proposal is one signed container of its own purpose; the cosigner's call uses no secret, requires a
  listed signer by its own agreed read, recomputes `entriesHash` from its own read, and shows what MOK-0007 lists.
- [ ] Tests and mutants: all of MOK-0006's and MOK-0007's, and §9's `no_entry_takes_foreign_credit_bytes`.
- [ ] Gate: `ua-rs` tests and clippy.

## M6 — Debits: the proposal and the cosigner's checks (MOK-0009, MOK-0010, MOK-0011; MOK-0003 cosigner side)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/pqz/`, `src/wallet/{seal,kem}.rs`, the checked member call's
  file; `clients/ua-rs/Cargo.toml` only if the keyless verification of `pqz-ffi` is not yet linked.
- **Properties:** each proposal (op 1, burn, refresh, migration) is one signed container that carries what goes on
  chain and, sealed to each authenticated cosigner (inner accepted leaves too), the leg seed of each hidden leg; a
  member that fails the read or the KEM record check gets nothing. The cosigner's call does MOK-0010's steps 1 to 5 in
  order before any use of a signing key: the signer listed, the statement and every typed word rebuilt from its own
  read (`bodyHash`, `proofHash` among them), the proof verified keyless with the group's registered key, each leg
  compared byte for byte from the leg seed, the terms shown; a proof that fails or any difference is one named refusal,
  a verification that could not run is `NOT_CHECKED`. A cosigner of a shield to the group's own record reads that the
  current version has its proof stored and is `latest`, and is shown the word. The debits round's two refusals end;
  `PqzTaxAuth` for an `msig` on an opening token stays refused at the call and in the SDK's assembly.
- [ ] Tests and mutants: all of MOK-0009's, MOK-0010's and MOK-0011's `ua-rs` rows (the debits task's `msig` refusal
  tests and their mutants turn into controls; its single-key and `msig` auditor controls stay); the cosigner rows and
  mutants of `no_value_under_unadmitted_version`; `cosigner_wallet_holds_no_group_secret` (MOK-0004).
- [ ] Gate: `ua-rs` tests and clippy; the affected `pqz-core` steps if `pqz-core/ffi/src` changes.

## M7 — An own part whose tag fails (MOK-0017)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/mod.rs` (the kept containers, outside
  the backup payload).
- **Properties:** the tag is checked as a single key's; when it fails, the own part is accepted only after the keyless
  verification of the proof of the last debit of that account, its statement's words and own part equal to the read's;
  a cosigner keeps each verified container until a later debit of that account lands, never in the backup; without a
  proof the account is `PQZ_OWN_PART_UNPROVEN`, nothing decrypted, no debit built, credits still checked.
- [ ] Tests and mutants: all of MOK-0017's.
- [ ] Gate: `ua-rs` tests and clippy.

## M8 — Changes of the group, the record and the rotation (MOK-0012, MOK-0013)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/{mod,manifest}.rs`, the checked
  member call's file.
- **Properties:** the call for a change of the group reads no backup and no key; the operator's wallet gives the five
  warnings of MOK-0012 from the backups' records on each agreed read of the structure, by name, never refusing. The
  next version is `latest + 1`, or 0 for an empty scope; step 1's three causes stop a proposal and, for the first two,
  a cosigner's signature, each open to its person's confirmation; the record's proposal is one signed container whose
  hashes come from the proposer's own held key; the cosigner's call requires a listed signer, verifies `R_REG` keyless
  under `PQZL_ID` against `pqzPopHash`, shows the proposer and the word, and keeps the proof outside the backup until
  state stores it; the migration starts only on a `current` new version with an admitted handle.
- [ ] Tests and mutants: all of MOK-0012's and MOK-0013's `ua-rs` rows (the forge row is M10's).
- [ ] Gate: `ua-rs` tests and clippy.

## M9 — The SDK (§11 L4)

- **Files:** `clients/scaas-sdk/src/confidential/`, `src/account/`, `src/error.rs`, `src/text.rs`.
- **Properties:** every read the rules call agreed is the majority option with at least three nodes, a named refusal
  without it (at unlock: no warning, nothing stopped); the transport of proposals, of shares (with chain, registry and,
  resealed, the backup's name) and of kept debits between members; the assembly of a quorum's `PqzAuth`, rollover,
  record and relay envelope only through the checked call; the resume of MOK-0013 from state and what the wallet
  holds; an operator's restore from the wallet's backup; the warnings and the confirmations passed to the person; one
  named error for each refusal of the spec; a `PqzAuth` or `PqzTaxAuth` assembled with too few signatures or for a
  refused struct sends nothing.
- [ ] Tests: the SDK rows the rules name: `operator_alone_lands_nothing` (the assembly with the operator's signature
  alone sends nothing), `msig_taxed_payment_refused` at the SDK's seat, `rotation_resumes`, the rebuild asked by a
  backup's name, an unlock with no agreed read.
- [ ] Mutants: the operator's signature counted above its weight in the assembly; the taxed payment's refusal dropped.
- [ ] Gate: `scaas-sdk` tests and clippy.

## M10 — Vectors, forge rows, the on-chain run, the texts

- **Files:** `smartcontracts/vectors/pqz/` (generator and rows: the three proposal containers, the backup and link
  payloads of a held opening seed), every signer's reader of those rows; `smartcontracts/evm/test/pqz/` (rows only); the
  matrix wallet and the on-chain run's script of the debits task's commit 6; `docs/clients/signers-clientkeys.md`,
  `docs/contracts/pq-zero-knowledge.md`, `docs/decisions/{CTR-PQZ-0037,CLI-SGN-0047,CLI-SGN-0089}.md`, `TODO.md` with a
  carrying commit.
- **Properties:** the rows are generated, then read by `ua-rs` and `clientkeys`; the forge rows measure and change
  nothing: a signed rollover with marks on stale version 1, current 2, is accepted; an op 1 with the auditor on an
  opening token and a signed rollover of `ROLL_MAX` entries with marks, signed by the largest `msig` the registry's
  bound admits. A row that does not fit goes to the owner with its figure; nothing is disabled.
- [ ] Tests: the vectors' `--check` in each reader; the forge rows (MOK-0013, MOK-0016) with MOK-0016's mutant; on
  chain, in the on-chain run (matrix.sh): `operator_alone_lands_nothing`'s refusals and controls, a 2-of-3 group marks
  a planted bad credit and rolls (MOK-0007), an `msig` receives, checks, marks, rolls, sends, migrates and burns
  (MOK-0011).
- [ ] The texts say BUILT only for what has code and tests, with the commit; cryptographic code stays UNAUDITED.
- [ ] Gate: forge at the default set for the touched directory; the four-set figures of MOK-0016 come from the full
  CI run; `python3 scripts/docs_check.py check` and `paths`; then the round-end gate above.

## Order

After the debits task's commit 6. M1, then M2, M3, M4 in order (each needs the one before). M5, M6 and M8 need M3 and
M4; M7 needs M6. M9 follows the `ua-rs` entries it calls and may start on M5. M10 last. One writer per file at a time:
M5 to M8 share `pqz3k/handle.rs` and the checked call's file, so they run one after another unless their edits are split
by entry.
