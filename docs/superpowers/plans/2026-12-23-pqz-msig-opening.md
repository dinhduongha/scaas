# `msig` holders of PQZ tokens with sealed openings: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the [msig opening keys spec](../specs/2026-12-23-pqz-msig-opening-keys.md) (MOK-0001 to MOK-0017,
thirteenth revision): an `msig` on an opening `offchain-token` receives, checks, marks, rolls, sends, migrates,
burns and rotates, with the group's seed in the operator's wallet and the cosigners' checks of R8.

**Spec:** the authority for every rule, test name and mutant. A task below names the rules it builds; its tests are
**all** those the rule lists under *Tests*, by the spec's names, and its mutants the few named here, taken from the
rule's list. A row that needs a later task's code runs in that task, these among them:
`drawn_seed_survives_restore_and_link` (the handle in M3, the warnings in M8), M3's migration rows (M6),
`rebuild_restores_checks_and_debits` (M6), the last row of `backup_for_members_in_force` (M8),
`cosigner_wallet_holds_no_group_secret`'s record (M8). This plan adds no rule or option of its own, and writes no
signature: the implementer picks names and types that satisfy the stated properties, following the neighbouring code.

**Status:** PLAN (2026-12-23). UNAUDITED. Written by Fable under the controller's convergence call of that day;
the findings of its review (Fable, Opus, Codex) are folded in, the fixes not yet reviewed.

**One round with the debits** (owner 2026-12-23): this plan continues the task of the single-key debits and rollover
on opening tokens in `ua-rs`, on its branch `pqz-opening-debits`, as tasks M1 to M10 after that task's commit 6; one
branch, one three-way review for both. Where that task refuses an `msig` and the spec allows one, the task here
replaces the refusal and its test becomes a control (MOK-0011): the `msig` recipient of op 1 (its commit 1), the
`msig` signer of a `PqzAuth` and of a rollover (its commits 3 and 4), and the held key on an opening token, which
serves the held handle while the registry-class facade and `reconstruct_pqz_seed`'s built entry still refuse it
(MOK-0003, MOK-0005). The checked member call of [CLI-SGN-0088](../../decisions/CLI-SGN-0088.md) must exist first, and
the CLI-SGN-0089 task of the debits round before M6: a task that finds either missing stops and builds no stand-in.

**Scope.** `clients/ua-rs` and `clients/scaas-sdk`, with what the spec's tests of those two require beside them:
`clients/clientkeys` (MOK-0002's derivation and the containers' digests, §11), `smartcontracts/vectors/{pqz,ua}/`
(generated, then checked; M1's rows by `pqz-core`'s generator) and forge measurement rows (MOK-0016). No file under
`smartcontracts/evm/src/` changes (MOK-0016), nothing in the node, no binding (their own round, §11), but `clients/ua-c`
where M4 changes a call it wraps. `offchain-shared` stays refused (MOK-0015): only its known answers are built. M9 needs
the SDK's own part of the opening tokens (its reads, `prepare` / `submit`), which the debits task leaves to the SDK's
round: M9 runs where that part exists and is otherwise carried to it, said so in the round's summary; if it is carried,
this round still makes `prepare_pqz_shield` refuse, by name, a group's shield to its own record on an opening token.

**Reuse, no second builder.** From the debits task: its one `Sealer`, the sender's step and the proving calls of op 1,
burn and refresh (the migration is its op 1), its signing call's terms and digest, its rollover call fed by the handle's
own outcomes (a skip no caller can make), the verified record of each reader, the leg function of its CLI-SGN-0089 task
(M6's comparison of a leg), the matrix wallet and the on-chain run. A task here calls them on the held handle and adds
only the container, the cosigner's side and the rules below. Already built: the held key (`facade/pqz.rs` `install` /
`held`, `KeyId::PqzHeld`, the manifest's `pqzHeld`, the `pqz-held:` vault), the store's arena and lease, `PqzKeyHandle`
(`pqz3k/handle.rs`) with every gate it has, the backup (`facade/pqz_backup.rs`, `Wallet::reconstruct_pqz_seed`, share
format `v: 1` byte for byte), the sealed container (`wallet/seal.rs`), the stored KEM record check, the SDK's agreed
read (ARCH-POS-0015's majority option).

**Rules that do not bend here.** No decryption oracle (ARCH-POS-0013; spec §9): no entry takes a credit's bytes and an
outcome from a second party. No entry returns `seed32` or the opening secret; they leave only as shares. Every refusal
is fail closed: a named error, nothing sealed or signed, key counters at 0. A cosigner's call uses no secret of the
group. From M2 on the checked call refuses an `msig`'s `PqzAuth`, `PqzRollOver` and scoped key record of an opening
token given without its container; M5, M6 and M8 add the container's path. Explicit parameters: a container names its
fields; no packed bytes.

**Gates** (ARCH-POS-0043; owner 2026-12-23). Per task: its own tests, seen red first, by test file and through
`scripts/capped`, foreground, in these cells: `ua-rs` `cargo test --locked` by default and with `--features vectors`;
`scaas-sdk` with `--features vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,admin`; `clientkeys` by its test
files; a vector generator, then its `--check`, when a row is added. Mutants: only the new security checks, at most about
5 a task, not run in the task.
**Group ends:** after M4, after M8, after M10. Each runs once the full suites of the crates its tasks touched in the
cells above, `cargo clippy --all-targets -- -D warnings` in the same cells, and all mutants of its tasks through
`scripts/mutant_guard.py` (each turns a named test red, the positive control stays green); the last one's is the
round's sweep on CI (`mutants.yml`, `tasks=all`, ARCH-POS-0032). No timing or gas calibration.
**Round end,** once, on the final tree: the full CI run (`gh workflow run ci.yml --ref <branch> -f full=ci-full`), and
on the machine only what CI does not run: the on-chain run (matrix.sh), once for both parts of the round. M1 changes
`pqz-core/ffi/src`: the affected `pqz-core` steps run with it, and with any later task that must change it, and the
`pqz-gate.yml` post-check is asked once, on the final core tree. Format check over every language before a push. Agents
commit locally and do not merge or push.

---

## M1 — The opening secret's derivation and its known answers (MOK-0002)

- **Files:** `clients/ua-rs/src/pqz3k.rs`; `clients/clientkeys/src/pqzopen.js`; the rows, beside the single-key ones in
  `opening.json` of `smartcontracts/vectors/pqz/` and its per-set directories; their generator
  `pqz-core/ffi/src/bin/pqz-vectors.rs` with the derivation in `pqz-core/ffi/src/opening.rs`; their readers:
  `smartcontracts/vectors/pqz/pqz_kat.py`, `ua-rs` (`tests/pqz3k.rs`, feature `vectors`), `clientkeys`.
- **Properties:** the two held labels and the `info` of MOK-0002, 96 bytes, `ikm = seed32`; each label is used by one
  derivation; the single-key derivation is unchanged; the key pair and `kemPk` follow K3-0006b.
- [ ] Tests: the known answers (both labels, two chains, two tokens, versions 0 and 1, pairwise distinct and distinct
  from the single-key rows), reproduced by `clientkeys` and `ua-rs`; `held_labels_used_once`.
- [ ] Mutant: the token dropped from the `info`.
- [ ] Gate: the task's tests; at each of the four sets the rows regenerated, then `pqz-vectors --check` and
  `pqz_kat.py --check` (`pqz-core/ffi/vectors/run.sh`); the affected `pqz-core` steps.

## M2 — The draw, the registration state, the payloads (MOK-0001; MOK-0003's refusal by the facade)

- **Files:** `clients/ua-rs/src/facade/pqz.rs`, `src/facade/pqz/proven.rs` (the proof path's lookup),
  `src/pqz3k/handle.rs`, `src/wallet/{mod,manifest,store}.rs`, the checked member call's file (CLI-SGN-0088's round).
- **Properties:** one entry draws `seed32` from the OS generator inside the store, installs it as a held key and lists
  it in the manifest with its record before it returns the public keys; no entry returns the seed; the `pqz-held:`
  vault, the backup and link payloads carry the record and MOK-0005's backup records; the registry-class facade and the
  proof path's lookup refuse a seed listed for an opening record, in a reopened wallet too; a drawn key is in the
  registration state (two public keys, its `R_REG` proof, the backup, nothing else) until MOK-0003 admits it.
- [ ] Tests: all of MOK-0001's; `held_opening_seed_refused_by_facade`; the checked call's refusal of the three structs
  without a container, a row that stays green through M5, M6 and M8.
- [ ] Mutants: the state's gate dropped from the check entry; the record left out of the backup payload; the manifest's
  mark ignored by the facade.
- [ ] Gate: the task's `ua-rs` tests.

## M3 — The held handle and its one use (MOK-0003 proposer side, MOK-0014)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/mod.rs`.
- **Properties:** the held handle is `PqzKeyHandle` with another origin of its two secrets; it leaves the registration
  state only on an agreed read of the group's record whose kind, `pqzKeyHash`, `openKemHash` and scope match, the class
  taken from the record; a held seed not listed for an opening record makes no opening handle; no wallet proposes a
  write that puts the group's own value under a version unless it holds an admitted handle of it and its proof is
  stored, and for a shield only unless that version is also `latest` (`ua-rs` builds the test, the SDK's shield calls it
  in M9); the derived handle refuses a UA of kind `msig`.
- [ ] Tests: `held_handle_needs_its_record`, `held_registry_seed_makes_no_opening_handle`, the proposer rows of
  `no_value_under_unadmitted_version` (the `latest` above `current` row and the migration control among them),
  `msig_record_from_derived_handle_refused`.
- [ ] Mutants: the `openKemHash` comparison dropped; a read of one node taken; the stored proof not required of the
  proposer; `latest` not required at a shield of the proposer; MOK-0014's.
- [ ] Gate: the task's `ua-rs` tests.

## M4 — The backup around the unchanged format (MOK-0005, MOK-0004)

- **Files:** `clients/ua-rs/src/facade/pqz_backup.rs`, `src/pqz3k/handle.rs`, `src/wallet/{mod,manifest}.rs`;
  `clients/ua-c/src/lib.rs` (its rebuild and reseal take the same reads and confirmation from the caller, or refuse by
  name).
- **Properties:** item 1, the held handle's entry inside its lease, recipients from an agreed read of the structure in
  force, each KEM record checked, `k` the person's with the stated default and the `k` = 1 notice, each container
  handed on with its chain and registry; item 2, a bounded record of every backup, named by `pqzKeyHash`, signer and
  `created`, with `PQZ_BACKUP_RECORDS_FULL`; item 3, receipt on the registry the share came with, that registry kept,
  the two bounds and `PQZ_SHARES_FULL`, the reseal's four conditions (listed rebuilder, KEM record, `pqzKeyUsed` on
  the kept registry, the person's confirmation), a resealed container signed by its reseller with the backup's name
  beside it; item 4, the rebuild's record from an agreed read, both hash checks, the built entry's refusal of an
  opening record. MOK-0004: the secrets leave only as shares, and a cosigner's wallet holds none.
- [ ] Tests: all of MOK-0005's; of MOK-0004's, `group_secret_leaves_only_as_shares`, `rebuilder_is_warned_to_rotate`.
- [ ] Mutants: an entry that seals the opening secret to a member; the KEM record's check dropped at the backup or at
  the reseal; the signer's test dropped at receipt; the `pqzKeyUsed` read dropped at the reseal; the `openKemHash`
  comparison dropped at the rebuild.
- [ ] Gate: the task's `ua-rs` tests; `ua-c`'s clippy and `cargo test --locked` (the header check); the `v: 1` known
  answers unchanged, byte for byte.

## M5 — Credits, the rollover and its marks (MOK-0006, MOK-0007)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/{seal,sign}.rs`, the checked member
  call's file.
- **Properties:** the held handle runs CLI-SGN-0051's check on its own reads with the auditor of the entry, at a final
  block; anything not established is `NOT_CHECKED`, an error; `PqzRollOver`'s fields are built only from the handle's
  own outcomes; the proposal is one signed container of its own purpose; the cosigner's call uses no secret, requires a
  listed signer by its own agreed read, recomputes `entriesHash` from its own read, and shows what MOK-0007 lists.
- [ ] Tests: all of MOK-0006's and MOK-0007's, and §9's `no_entry_takes_foreign_credit_bytes`.
- [ ] Mutants: the handle's own check skipped; a fault counted as a skip; the current auditor used for every entry; the
  signer's test dropped; `entriesHash` taken from the proposal.
- [ ] Gate: the task's `ua-rs` tests.

## M6 — Debits: the proposal and the cosigner's checks (MOK-0009, MOK-0010, MOK-0011; MOK-0003 cosigner side)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz/`, `src/wallet/{seal,kem}.rs`, the checked member
  call's file; `clients/ua-rs/Cargo.toml` only if the keyless verification of `pqz-ffi` is not yet linked.
- **Properties:** each proposal (op 1, burn, refresh, migration) is one signed container that carries what goes on
  chain and, sealed to each authenticated cosigner (inner accepted leaves too), the leg seed of each hidden leg; a
  member that fails the read or the KEM record check gets nothing. The cosigner's call does MOK-0010's steps 1 to 5 in
  order before any use of a signing key: the signer listed, the statement and every typed word rebuilt from its own
  read (`bodyHash`, `proofHash` among them), the proof verified keyless with the group's registered key, each leg
  compared byte for byte from the leg seed, the terms shown; a proof that fails or any difference is one named refusal,
  a verification that could not run is `NOT_CHECKED`. A cosigner of a shield to the group's own record reads that the
  current version has its proof stored and is `latest`, and is shown the word. The debits round's two refusals end;
  `PqzTaxAuth` for an `msig` on an opening token stays refused at the call and in the SDK's assembly.
- [ ] Tests: all of MOK-0009's, MOK-0010's and MOK-0011's `ua-rs` rows (the debits task's `msig` refusal tests turn into
  controls; its single-key and `msig` auditor controls stay); the cosigner rows of `no_value_under_unadmitted_version`;
  `cosigner_wallet_holds_no_group_secret` (MOK-0004). Carried: the leg to the pool's sink, to the pool's round;
  `msig_taxed_payment_refused` and its mutant land with the taxed struct where this tree lacks it.
- [ ] Mutants: the KEM record's check dropped before a leg seed is sealed; the proof's verification dropped; the
  statement taken from the proposal; the `v_t` comparison dropped; the opening comparison dropped.
- [ ] Gate: the task's `ua-rs` tests; the affected `pqz-core` steps if `pqz-core/ffi/src` changes.

## M7 — An own part whose tag fails (MOK-0017)

- **Files:** `clients/ua-rs/src/pqz3k/handle.rs`, `src/facade/pqz.rs`, `src/wallet/mod.rs` (the kept containers, outside
  the backup payload).
- **Properties:** the tag is checked as a single key's; when it fails, the own part is accepted only after the keyless
  verification of the proof of the last debit of that account, its statement's words and own part equal to the read's;
  a cosigner keeps each verified container until a later debit of that account lands, never in the backup; without a
  proof the account is `PQZ_OWN_PART_UNPROVEN`, nothing decrypted, no debit built, credits still checked.
- [ ] Tests: all of MOK-0017's.
- [ ] Mutants: the proof not verified; the own part's bytes not compared with state; the counter not compared; the
  container dropped at signing.
- [ ] Gate: the task's `ua-rs` tests.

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
- [ ] Tests: all of MOK-0012's and MOK-0013's `ua-rs` rows (the forge row is M10's).
- [ ] Mutants: the proof not verified; the proof's hash not compared; the signer's test dropped; step 1's test dropped
  at the cosigner; the migration started on `latest` in place of `current` or without an admitted handle.
- [ ] Gate: the task's `ua-rs` tests.

## M9 — The SDK (§11 L4)

- **Files:** `clients/scaas-sdk/src/confidential/`, `src/account/`, `src/error.rs`, `src/text.rs`.
- **Properties:** every read the rules call agreed is the majority option with at least three nodes, a named refusal
  without it (at unlock: no warning, nothing stopped); the transport of proposals, of shares (with chain, registry and,
  resealed, the backup's name) and of kept debits between members; the assembly of a quorum's `PqzAuth`, rollover,
  record and relay envelope only through the checked call; the resume of MOK-0013 from state and what the wallet holds;
  an operator's restore from the wallet's backup; the warnings and the confirmations passed to the person; one named
  error for each refusal of the spec; a `PqzAuth` or `PqzTaxAuth` assembled with too few signatures or for a refused
  struct sends nothing; `prepare_pqz_shield` by a group to its own record on an opening token passes MOK-0003's proposer
  test (an admitted handle, the proof stored, the version `latest`), else nothing is proposed; an op that does not fit a
  transaction is refused by the node's name for it (MOK-0016), nothing sent.
- [ ] Tests: the SDK rows the rules name: `operator_alone_lands_nothing` (the assembly with the operator's signature
  alone sends nothing), `msig_taxed_payment_refused` at the SDK's seat (as in M6, with the taxed struct),
  `rotation_resumes`, the rebuild asked by a backup's name, an unlock with no agreed read; the proposer's shield rows of
  `no_value_under_unadmitted_version` through `prepare_pqz_shield`; an op that does not fit refused, beside one that
  fits.
- [ ] Mutants: the operator's signature counted above its weight in the assembly; MOK-0003's test dropped at the shield;
  the taxed payment's refusal dropped.
- [ ] Gate: the task's `scaas-sdk` tests, in the PQZ cell.

## M10 — Vectors, forge rows, the on-chain run, the texts

- **Files:** `smartcontracts/vectors/ua/`, beside `seal.json` (generator and rows: the three proposal containers, the
  backup and link payloads of a held opening seed); `clients/clientkeys/src` (the containers' digests, §11); the readers
  of those rows in `ua-rs` and `clientkeys`; `smartcontracts/evm/test/pqz/` (rows only); the matrix wallet and the
  on-chain run's script of the debits task's commit 6; `docs/clients/signers-clientkeys.md`,
  `docs/contracts/pq-zero-knowledge.md`, `docs/decisions/{CTR-PQZ-0037,CLI-SGN-0047,CLI-SGN-0089}.md`, `TODO.md` with a
  carrying commit.
- **Properties:** the rows are generated, then read by `ua-rs` and `clientkeys`; the forge rows measure and change
  nothing: a signed rollover with marks on stale version 1, current 2, is accepted; an op 1 with the auditor on an
  opening token and a signed rollover of `ROLL_MAX` entries with marks, signed by the largest `msig` the registry's
  bound admits. A row that does not fit goes to the owner with its figure; nothing is disabled.
- [ ] Tests: the generator's `--check` and each reader; the forge rows (MOK-0013, MOK-0016); on
  chain, in the on-chain run (matrix.sh): `operator_alone_lands_nothing`'s refusals and controls, a 2-of-3 group marks
  a planted bad credit and rolls (MOK-0007), an `msig` receives, checks, marks, rolls, sends, migrates and burns
  (MOK-0011).
- [ ] Mutant: MOK-0016's.
- [ ] The texts say BUILT only for what has code and tests, with the commit; cryptographic code stays UNAUDITED.
- [ ] Gate: forge at the default set for the touched directory; the four-set figures of MOK-0016 come from the full
  CI run; `python3 scripts/docs_check.py check` and `paths`; then the round end above.

## Order

After the debits task's commit 6 and its CLI-SGN-0089 task. M1 to M8 in that order, one after another (a
rotation, M8, needs the credits, debits and own parts of M5 to M7), and they share `pqz3k/handle.rs` and the checked
call's file. M9 follows the `ua-rs` entries it calls and may start on M5. M10 last. The branch is offered whole, after
M10: no commit before it is released (R2, MOK-0011).
