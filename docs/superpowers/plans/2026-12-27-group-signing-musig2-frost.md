# Signing with MuSig2 and FROST group UAs: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a UA of kind `0x0110` to `0x0113` signs its operations through `ua-rs` and the SDK, each member on its own
device. **Spec (the authority):** [the group-signing spec](../specs/2026-12-27-group-signing-musig2-frost.md), rules
GSG-0001 to GSG-0019, with its test table (§8); a task names its rules and does not repeat them. Nothing here is
built; everything is **UNAUDITED**. **Nothing starts before Zether L6 and PQZ L4 PR 2 are in `dev`** (controller call
2026-12-27; owner: no, the owner may override). No contract changes, no new library
([GSG-0017](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0017)).

**Order** ([GSG-0001](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0001)): **A** MuSig2 on both curves, **B**
FROST key generation with the share's custody, **C** FROST signing. One branch a step, each from `dev` and back to it
by a PR before the next starts; no agent pushes or merges. **B holds one session of its own:** a registration's PoP is
a FROST session of all `n`, so the member's FROST session is built in B for that one operation, and C opens it to
envelopes and the pools.

| Task | Layer | Waits for |
|---|---|---|
| A1 the session on the checked path | `ua-rs` | the two pool rounds in `dev` |
| A2 the signing records, their bounds, the member's and the coordinator's checks | `ua-rs` | A1 |
| A3 the group's item, the manifest list, the backup; the MuSig2 key list | `ua-rs`, clientkeys | A2 |
| A4 the vectors' MuSig2 rows | vectors, `ua-rs`, clientkeys | A3 |
| A5 the SDK's path, the registration, the gas rows | SDK, EVM gas table | A4; the owner's word for the gas run |
| A6 the pools | SDK | A5; Zether L6 Tasks 24 and 24b and PQZ L6 Task 20 in `dev` |
| A7 clientkeys' sessions and the bindings | clientkeys, `ua-*` | A5 |
| B0 the advisory's accept | owner | before B1 |
| B1 the DKG in the store | `ua-rs` | A in `dev`, B0 |
| B2 the key-generation records, the signed round 1, the sealed share | `ua-rs` | B1 |
| B3 the share's custody | `ua-rs`, clientkeys | B2 |
| B4 the key data, the PoP session, the registration | `ua-rs`, SDK, EVM gas table | B3 |
| C1 the FROST session for operations | `ua-rs` | B in `dev` |
| C2 the SDK's path and the pools | SDK | C1 |
| C3 the vectors' FROST rows, clientkeys and the bindings | vectors, clientkeys, `ua-*` | C2 |

## Rules for every task

- Each negative has its positive control and one change, and is seen red first. **Interfaces are properties and tests;
  no signature is fixed here.** An item that cannot be built as stated stops the task and goes to the controller as a
  row.
- **Who writes what** ([ARCH-POS-0036](../../decisions/ARCH-POS-0036.md)): the code from this plan; a rule's text in a
  component doc (`docs/clients/{ua-libraries,signers-clientkeys,scaas-sdk}.md`) by the spec's writer, the status tags
  there by the code's writer, BUILT only with code and tests. A step's code is read by a fresh reviewer and by a
  cryptography reviewer before its PR; a finding is verified before it is fixed
  ([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)).
- **Local runs:** the task's own test files, through `scripts/capped`, foreground, by the
  [gate recipes](2026-12-22-pqz-taxed-payment.md#gate-recipes) (R-ua, R-ck, R-sdk, R-fmt, R-docs). Nothing CI runs is
  run locally. `pqz-core` is not touched: no PQZ gate. **A step's end:** its mutants once, then the full CI run
  dispatched by hand on the branch.
- **Secrets:** a nonce, a share, a DKG package or a seed never on a command line, in a log or in a test's output; a
  test that needs fixed randomness takes it under the feature `vectors` alone.
- **Bytes change everywhere at once:** a record, a label or a payload row lands in `ua-rs` and clientkeys in one task,
  read from the same vector rows; one reproducer alone is a defect.
- **No gas or timing run without the owner's word.** A row not measured is `GasUnquoted` by name; no figure is written
  by hand.

# Step A: MuSig2 on both curves (`0x0110`, `0x0112`)

## Task A1: The session on the checked operation path (`ua-rs`)

**Files:** `clients/ua-rs/src/wallet/{signer,sign,pairing,mod}.rs`; tests
`clients/ua-rs/tests/{wallet_pairing,wallet_custody,wallet_nonce_wipe}.rs` and the doc tests of `wallet/mod.rs`.

**Waits for:** Zether L6 and PQZ L4 PR 2 in `dev`.

**Rules:** [GSG-0002](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0002),
[GSG-0003](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0003), not repeated here. **Required properties**

- A group session opens from a request variant of its own, which holds the group's key data and the operation this
  device parsed and checked; no route from a told digest opens one.
- The two sessions over caller bytes are no part of a release build; their built tests still run, under `vectors`. The
  built nonce properties (arena alone, wiped before the partial, one use, dead on lock, drop and restart) hold
  unchanged for the new route.

- [ ] **Step 1: tests**, each seen red first: `no_group_session_over_caller_bytes`,
  `no_group_session_from_a_told_digest`, `a_session_signs_the_reviewed_operation_only`,
  `a_session_does_not_survive_a_restart`, `a_backup_holds_no_nonce`.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `session-over-caller-bytes`, `session-from-ua-msg`,
  `session-digest-from-the-request`, `nonce-written-to-state`, `nonce-in-the-backup`.
- [ ] **Step 4: commit** `group signing A1: the session on the checked path`.

## Task A2: The signing records, their bounds, and both sides' checks (`ua-rs`)

**Files:** new code beside `clients/ua-rs/src/wallet/pairing.rs`; `src/musig2.rs` (the hints, as library code);
`clients/ua-rs/tests/fuzz_caps.rs`, a fuzz target per record under `clients/ua-rs/fuzz/`.

**Waits for:** A1.

**Rules:** [GSG-0004](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0004),
[GSG-0005](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0005),
[GSG-0006](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0006),
[GSG-0007](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0007) (1), (3),
[GSG-0008](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0008),
[GSG-0018](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0018), not repeated here. **Required properties**

- The four signing records are built from and read into named fields; every read is bounded as GSG-0018's table says
  before anything is allocated, hashed or decompressed.
- A member's device gives a nonce only after its confirmation and after the key data's check, and a partial only for a
  `GroupNonces` of its session that names every member and no other, with its own nonce unchanged, before the
  deadline. A wrong signer set has one answer and wipes the nonce; a record that does not parse or is of another
  session changes nothing.
- The coordinator's side takes one nonce a member, checks each partial on receipt, names a bad record without
  excluding anyone, and builds a `0x0110` PoP with its hints.

- [ ] **Step 1: tests**, each seen red first: `no_nonce_before_the_confirmation`,
  `a_group_key_that_is_not_the_uas_is_refused`, `round_two_over_another_operation_is_refused` (the MuSig2 rows),
  `a_second_nonces_record_is_refused`, `a_second_nonce_of_a_member_is_refused`,
  `a_bad_partial_names_a_record_and_excludes_nobody`, `a_musig2_pop_carries_its_hints`,
  `a_session_ends_at_its_deadline` (the device's half), `a_record_is_bounded_before_it_is_used` (the signing records,
  with its control).
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `nonce-before-confirmation`, `group-key-not-compared`,
  `round2-digest-not-compared`, `own-nonce-not-compared`, `nonce-kept-after-a-refusal`, `second-package-signed`,
  `second-nonce-taken`, `bad-partial-not-named`, `member-excluded-on-a-partial`, `pop-without-hints`,
  `record-count-unbounded`, `record-point-not-checked`, `request-held-to-64-kib`.
- [ ] **Step 4: commit** `group signing A2: the signing records and the checks of both sides`.

## Task A3: The group's item, the manifest list and the backup; the MuSig2 key list (`ua-rs`, clientkeys)

**Files:** `clients/ua-rs/src/wallet/{manifest,vault,store}.rs`, `src/lib.rs` (the new off-chain purpose);
`clients/clientkeys/src/{backup,vault,seal,ua-group}.js`; tests
`clients/ua-rs/tests/{wallet_vault,wallet_import_ua}.rs` (the rows that pin an unknown label as refused stay, for a
label still unknown).

**Waits for:** A2.

**Rules:** [GSG-0019](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0019),
[GSG-0013](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0013) (the MuSig2 half),
[GSG-0014](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0014) (1), (2), (7), not repeated here. **Required
properties**

- A wallet lists a group by UA and kind, and keeps the group's key data and which key of its seed it uses there in an
  item of that group's own; both travel in the backup and the link payload, and `ua-rs` and clientkeys each read the
  other's.
- Before a key list is gathered the device checks that one more group fits the count and the backup's budget as it
  stands; a group that does not fit is refused before the key leaves. No backup leaves a group out.
- A participant key leaves only after the member confirmed the participants' UAs, under its UA's signature over
  session, invite hash and key; a device joins a PoP only for the key data it built from `n` verified records, and
  holds the PoP's request to it byte for byte and to all `n`.
- An unregistered group leaves the list only by an explicit, confirmed call; a registered one, or one whose state was
  not read, stays.

- [ ] **Step 1: tests**, each seen red first: `a_swapped_musig2_key_is_refused`, `no_key_before_the_confirmation`,
  `the_device_holds_the_pop_to_its_own_key_data` (the MuSig2 rows),
  `a_group_that_does_not_fit_is_refused_before_it_starts`, `a_restored_wallet_knows_its_musig2_key`,
  `only_an_unregistered_group_is_removed`; `a_record_is_bounded_before_it_is_used` for `Musig2Invite` and `Musig2Key`.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `musig2-key-signature-not-checked`,
  `musig2-invite-hash-not-signed`, `transcript-not-compared`, `pop-by-t`, `group-fit-not-checked`,
  `group-item-outside-the-backup`, `registered-group-removed`.
- [ ] **Step 4: commit** `group signing A3: the group's item, the backup and the MuSig2 key list`.

## Task A4: The vectors' MuSig2 rows (`ua-rs` generates, clientkeys reads)

**Files:** `smartcontracts/vectors/ua/group-sessions.json` (new, generated), its generator beside
`clients/ua-rs/tests/groups.rs`, the reader in `clients/clientkeys/test/`.

**Waits for:** A3.

**Rules:** [GSG-0016](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0016), not repeated here. **Required
properties**

- The file is generated, never edited, with the randomness fixed under `vectors` alone; a `--check` run is red when
  the file and the generator differ.
- It holds each MuSig2 record as bytes from its named fields, `Musig2Invite`'s hash and `Musig2Key`'s signed digest, a
  group's item and manifest row with a backup payload that holds them, one full run per curve with a `0x0110` PoP and
  its hints, and the negative rows of the spec's table that A1 to A3 test.
- The bn254 rows are named as ours: single implementation until clientkeys signs them (A7).

- [ ] **Step 1: tests**, each seen red first: the generator's `--check`; each reader fails on one changed byte of a
  row it reads.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: none of its own: the rows are the other tasks' controls.
- [ ] **Step 4: commit** `group signing A4: the vectors' MuSig2 rows`.

## Task A5: The SDK's path, the registration and the gas rows (SDK, EVM gas table)

**Files:** new code under `clients/scaas-sdk/src/op/` beside `bls_multi.rs`;
`clients/scaas-sdk/src/account/{register,register_tests}.rs`; `clients/scaas-sdk/gas/reference/`,
`smartcontracts/evm/test/vectors/sdk_gas/`.

**Waits for:** A4; the owner's word before the gas run.

**Rules:** [GSG-0001](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0001),
[GSG-0006](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0006),
[GSG-0007](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0007) (2), (4), (5),
[GSG-0008](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0008),
[GSG-0009](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0009), not repeated here. **Required properties**

- A coordinator prepares the operation as any signer does, builds the request from the prepared fields and the group's
  item, collects the records and submits; the SDK sends no record. A member's SDK rebuilds the operation from the
  request and shows the review a single signer gets.
- The operation's row is written by the coordinator's `submit` alone; below the full set at the deadline the answer is
  `GroupBelowThreshold`, nothing written, nothing sent.
- A call that signs with one key refuses a group at prepare. A quote without its measured row is `GasUnquoted` with
  the row's name; the verify rows of `0x0110` and `0x0112` and `registerMuSig2` by `n` are measured by the table's own
  generator and committed old to new.
- `registerMuSig2` is prepared with a PoP of all `n` and is no operation row, as `bls12381-multi`'s is not.

- [ ] **Step 1: tests**, each seen red first: `a_single_key_call_refuses_a_group`,
  `a_quote_without_its_row_is_unquoted`, `a_forged_record_ends_a_session_and_no_more`, `the_sdk_sends_no_record`,
  `two_sessions_of_one_operation_land_once` (local chain), `a_session_ends_at_its_deadline` (the coordinator's half),
  `a_groups_row_is_the_coordinators_alone`.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `group-signs-a-single-key-call`,
  `group-quote-from-another-row`, `record-sent-by-the-sdk`, `nonce-shared-by-sessions`, `deadline-not-checked`,
  `member-writes-a-row`.
- [ ] **Step 4: commit** `group signing A5: the SDK's path, the registration and the gas rows`.

## Task A6: The pools: a MuSig2 group deposits and leaves (SDK)

**Files:** the group arms of the pools' deposit and ragequit under `clients/scaas-sdk/src/confidential/` and
`clients/ua-rs/src/wallet/pool/`, where `msig` and `bls12381-multi` sign today.

**Waits for:** A5; Zether L6 Tasks 24 and 24b and PQZ L6 Task 20 in `dev`.

**Rules:** [GSG-0015](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0015), not repeated here. **Required
properties**

- The calls, the records, the checks and what each signer is shown are the pool tasks'; the one change is that the
  depositor's signature is made by a session of step A over the same `ua_msg`.
- `KindUnavailable` ends for `0x0110` and `0x0112` and stays for `0x0111` and `0x0113`.

- [ ] **Step 1: tests**, each seen red first: `a_group_of_each_kind_deposits_and_leaves`, its two MuSig2 rows, with a
  FROST group still refused as the control.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `group-kind-still-unavailable`.
- [ ] **Step 4: commit** `group signing A6: a MuSig2 group in the pools`.

## Task A7: clientkeys' MuSig2 sessions and the bindings (clientkeys, `ua-*`)

**Files:** `clients/clientkeys/src/ua-group.js` and its tests; the C ABI and the bindings that carry the SDK's own
calls (`clients/ua-{c,cxx,qt,cs,py,go,dart,dart-frb}`).

**Waits for:** A5.

**Rules:** [GSG-0001](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0001) (the order of languages),
[GSG-0016](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0016), not repeated here. **Required properties**

- clientkeys signs the rows `ua-rs` generated, MuSig2 on both curves, under the same nonce rules: none kept past a
  session, none before a confirmation. With that the bn254 MuSig2 kind has two signers.
- A binding exports what the SDK exports for a group and nothing over caller bytes.

- [ ] **Step 1: tests**, each seen red first: clientkeys' runs of A1 to A3's tests over the shared rows; each
  binding's own round trip of one MuSig2 session.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: the MuSig2 mutants of A1 and A2, in clientkeys.
- [ ] **Step 4: commit** `group signing A7: clientkeys' MuSig2 sessions and the bindings`.

# Step B: FROST key generation and the share's custody

**B0, the owner's:** before B1 starts the owner renews or ends the accept of RUSTSEC-2026-0387 for `frost-secp256k1`
([GSG-0001](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0001);
[CLI-UAL-0051](../../decisions/CLI-UAL-0051.md)): steps B and C end one of its reasons and widen the other. Without
the owner's word step B does not start; nothing here edits a `deny.toml`.

## Task B1: The DKG in the wallet's store (`ua-rs`)

**Files:** `clients/ua-rs/src/wallet/{store,pairing}.rs`, `src/frost.rs`; `clients/ua-rs/tests/wallet_custody.rs`.

**Waits for:** step A in `dev`; B0.

**Rules:** [GSG-0010](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0010),
[GSG-0017](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0017), not repeated here. **Required properties**

- The store owns the DKG's packages in a place of its own, wiped by `lock()` under the write lock; what a caller holds
  has no secret. Each part runs under a lease, and a part after a lock, a drop or a failed part is refused.
- Nothing of a DKG is written anywhere: after a restart it starts from part 1 with fresh randomness.
- The residual of GSG-0017 (b), the crate's own copies in `part2`, is stated beside the code and tested for nothing
  more than it claims.

- [ ] **Step 1: tests**, each seen red first: `a_dkg_does_not_survive_a_restart_or_a_lock`; `the_locks_gain_no_crate`
  (job `ua-deps`).
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `dkg-state-kept`, `dkg-survives-a-lock`,
  `dkg-packages-outside-the-store`.
- [ ] **Step 4: commit** `group signing B1: the DKG in the store`.

## Task B2: The key-generation records, the signed round 1 and the sealed share (`ua-rs`)

**Files:** `clients/ua-rs/src/wallet/{seal,kem,pairing}.rs`, `src/lib.rs` (the off-chain purpose, the container's
purpose); `clients/ua-rs/tests/fuzz_caps.rs` and the fuzz targets.

**Waits for:** B1.

**Rules:** [GSG-0011](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0011),
[GSG-0012](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0012),
[GSG-0018](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0018), not repeated here. **Required properties**

- No part 1 before the member confirmed the participants' UAs with `t` of `n`. A round 1 is accepted only under the
  signature of the UA its invite names, over this member's own invite hash, the session and the record with its KEM
  key; no chain is read for a participant or for a key.
- A share is sealed to the KEM key of the receiver's signed round 1 and to no other, bound to session, invite hash,
  sender and receiver; a stranger's container is refused before any decapsulation.
- A wrong share and a false proof of knowledge each have their refusal, which names a record and ends the DKG.

- [ ] **Step 1: tests**, each seen red first: `no_part_one_before_the_confirmation`,
  `a_substituted_invite_is_refused`, `a_stranger_among_the_participants_is_refused`,
  `a_false_proof_of_knowledge_is_named`, `a_share_is_sealed_to_the_signed_kem_key_alone`,
  `round_two_is_bound_to_its_session`, `a_strangers_container_is_not_decapsulated`,
  `a_wrong_share_is_refused_and_its_record_named`, `a_record_is_bounded_before_it_is_used` (the three DKG records,
  with the `mldsa87` control).
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `part1-before-confirmation`,
  `round1-signature-not-checked`, `invite-hash-not-signed`, `kem-key-not-signed`, `pok-failure-unnamed`,
  `kem-key-from-a-node`, `round2-aad-without-session`, `decapsulated-before-the-sender`, `share-not-checked`.
- [ ] **Step 4: commit** `group signing B2: the key-generation records`.

## Task B3: The share's custody (`ua-rs`, clientkeys)

**Files:** `clients/ua-rs/src/wallet/{manifest,vault,store}.rs`; `clients/clientkeys/src/{backup,vault}.js`; the
vector rows of A4's file.

**Waits for:** B2.

**Rules:** [GSG-0014](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0014), not repeated here. **Required
properties**

- The share is a held secret under its own label with its named fields, listed with its group, carried by the backup
  and the link payload in both languages at once.
- On open and on restore a share is checked against its group's key data; one that fails never signs. A session
  without a share is refused by name.
- A FROST group is counted in A3's fit check with its share at its largest, before part 1. The device says that no
  earlier backup holds the share when it stores it.

- [ ] **Step 1: tests**, each seen red first: `a_restored_backup_signs_with_its_share`, `a_missing_share_is_named`,
  `a_share_that_fails_its_commitment_never_signs`, `a_group_that_does_not_fit_is_refused_before_it_starts` (the FROST
  row), `only_an_unregistered_group_is_removed` (with its share).
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `share-outside-the-backup`,
  `share-not-checked-on-restore`, `group-fit-not-checked`.
- [ ] **Step 4: commit** `group signing B3: the share's custody`.

## Task B4: The key data, the PoP session and the registration (`ua-rs`, SDK, EVM gas table)

**Files:** `clients/ua-rs/src/wallet/pairing.rs`, `src/frost.rs`;
`clients/scaas-sdk/src/account/{register,register_tests}.rs`, the SDK's group path of A5;
`clients/scaas-sdk/gas/reference/`.

**Waits for:** B3; the owner's word before the gas run.

**Rules:** [GSG-0013](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0013),
[GSG-0002](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0002) to
[GSG-0005](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0005) for the one operation of a PoP,
[GSG-0007](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0007) (2), not repeated here. **Required properties**

- A device builds the key data from the round-1 records it verified and stores its item and share before any PoP
  nonce. Its PoP session takes only that key data, byte for byte, with its share stored under the UA it gives and all
  `n` named.
- The member's FROST session exists for this one operation: a request for anything else is refused until step C.
- `registerFrost` is prepared with the PoP of all `n`; its gas row by `n` and `t` is measured by the table's
  generator, else `GasUnquoted`.

- [ ] **Step 1: tests**, each seen red first: `the_device_holds_the_pop_to_its_own_key_data` (every row),
  `a_quote_without_its_row_is_unquoted` for `registerFrost`; a full key generation and registration of each
  ciphersuite on a local chain.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `transcript-not-compared`, `pop-before-store`,
  `pop-by-t`.
- [ ] **Step 4: commit** `group signing B4: the key data, the PoP session and the registration`.

# Step C: FROST signing (`0x0111`, `0x0113`)

## Task C1: The FROST session for operations (`ua-rs`)

**Files:** `clients/ua-rs/src/wallet/pairing.rs`, `src/frost.rs`.

**Waits for:** step B in `dev`.

**Rules:** [GSG-0002](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0002) to
[GSG-0005](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0005),
[GSG-0007](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0007) (2), (3), not repeated here. **Required
properties**

- B4's session opens for every operation of A5's path. A device holds an ordinary package to exactly `t` of the
  group's identifiers with its own among them, by a check of ours: the crate accepts more.
- The coordinator's side names exactly `t`, once a session, checks each share on receipt and names every bad record.

- [ ] **Step 1: tests**, each seen red first: `round_two_over_another_operation_is_refused` (the FROST rows),
  `more_than_t_answers_take_t`, `a_bad_partial_names_a_record_and_excludes_nobody` (FROST),
  `a_second_nonces_record_is_refused` (FROST).
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: `unnamed-session-kept`, `second-package-signed`,
  `nonce-kept-after-a-refusal`, `bad-partial-not-named`.
- [ ] **Step 4: commit** `group signing C1: the FROST session for operations`.

## Task C2: The SDK's path and the pools for a FROST group (SDK)

**Files:** the SDK's group path of A5 and the pool arms of A6.

**Waits for:** C1; the owner's word before the gas run.

**Rules:** [GSG-0006](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0006) to
[GSG-0009](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0009),
[GSG-0014](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0014) (4),
[GSG-0015](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0015), not repeated here. **Required properties**

- Everything A5 and A6 state holds for a FROST group, with `t` signers in the place of all members.
- The custody terms a FROST group is shown carry the backup's line, and that below `t` shares the UA is dead.
- The verify rows of `0x0111` and `0x0113` are measured, else `GasUnquoted`. `KindUnavailable` ends for both kinds.

- [ ] **Step 1: tests**, each seen red first: A5's tests for a FROST group; `a_group_of_each_kind_deposits_and_leaves`
  (all four kinds); `the_terms_name_the_backup`.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: A5's mutants for the FROST arm;
  `group-kind-still-unavailable`, `terms-without-the-backup-line`.
- [ ] **Step 4: commit** `group signing C2: the SDK's path and the pools for a FROST group`.

## Task C3: The vectors' FROST rows, clientkeys and the bindings

**Files:** `smartcontracts/vectors/ua/group-sessions.json` and its generator; `clients/clientkeys/src/ua-group.js`;
the `ua-*` bindings.

**Waits for:** C2.

**Rules:** [GSG-0016](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0016),
[GSG-0001](../specs/2026-12-27-group-signing-musig2-frost.md#GSG-0001), not repeated here. **Required properties**

- The file gains the DKG's records, both invite hashes' FROST half, the signed digest, the container's `aad`, the
  share's record, one DKG run and one full FROST run per curve, with the negative rows of B and C.
- clientkeys runs the DKG and signs the same rows; with that the bn254 FROST kind has two signers, which shows
  agreement and no soundness: the kinds stay UNAUDITED.

- [ ] **Step 1: tests**, each seen red first: the generator's `--check`; clientkeys' runs of B's and C's tests over
  the shared rows; each binding's round trip.
- [ ] **Step 2: build** until they pass; the task's own files through `scripts/capped`, foreground.
- [ ] **Step 3: mutants** through `scripts/mutant_guard.py`: the FROST mutants of B2, B4 and C1, in clientkeys.
- [ ] **Step 4: commit** `group signing C3: the vectors' FROST rows, clientkeys and the bindings`.

## The end of each step

- [ ] The step's mutants, once, on the final tree; a survivor is a finding.
- [ ] The format check over every language; `python3 scripts/docs_check.py check` and `paths`.
- [ ] The component docs' rules written and their status tags set; the spec's sections of the step from SPECIFIED to
  BUILT, UNAUDITED, where code and tests exist.
- [ ] The code review by the skill `scaas-review`, one area a layer touched, a cross-layer, a cryptography and an
  adversarial area; findings verified, then fixed.
- [ ] The full CI run dispatched by hand on the branch; then the PR into `dev`, on the owner's word.
