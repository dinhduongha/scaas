# Spec: refusal parity of the signers (the "must refuse" rows of the vectors)

2026-12-08. Status of every rule: **SPECIFIED** unless its line says BUILT. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Proposal S6 of the [specs README](README.md#specs-still-to-write-l1-to-l4);
not reviewed.

**Layer.** Across every layer: the vectors (`smartcontracts/vectors/`) and L3, the signers (`clients/ua-rs`,
`clients/clientkeys`, the other `clients/ua-*`, `clients/zether-prover`). Readers above L3 (the SDK, the app cores,
forge, the node) follow the same rules where they read a refusal row.

**Depends on.**

| Below | State |
|---|---|
| [core L0 index](2026-12-02-core-l0.md) | reviewed by Fable and Codex (2026-12-02); the L0 units audited, fixed and the fixes audited (2026-12-05) |
| [core L1 index](2026-12-05-core-l1.md), [core L2 index](2026-12-05-core-l2.md) | written; **review pending** |
| [ua-rs-sign](2026-11-05-ua-rs-sign.md), [no-decryption-oracle](2026-11-06-no-decryption-oracle.md) (L3) | reviewed by Fable and Codex |
| [vectors README](../../../smartcontracts/vectors/README.md), [ua-libraries](../../clients/ua-libraries.md), [signers-clientkeys](../../clients/signers-clientkeys.md) | rules only; no spec of their own |

This spec adds no byte format and changes no accepted input. It may be written and reviewed now; it closes only after
the L1 and L2 indexes are reviewed clean ([ARCH-POS-0022](../../review.md#ARCH-POS-0022)).

**Rule ids.** `RFP-n`, local to this spec, as the pool specs' `PQP-n` and the verifier service's `VS-n`. When a rule
is built it moves to [ua-libraries](../../clients/ua-libraries.md) under a `CLI-UAL` id with its
`docs/decisions/<ID>.md` entry; the cross-layer index (proposal S7) then takes this page as a section.

**Contents.** [1 Why](#1-why) · [2 Terms](#2-terms) · [3 What exists today](#3-what-exists-today) ·
[4 Rules](#4-rules) · [5 The rows without an outcome today](#5-the-rows-without-an-outcome-today) ·
[6 Tests that can fail](#6-tests-that-can-fail) · [7 Out of scope](#7-out-of-scope) ·
[8 Open, for the owner](#8-open-for-the-owner)

## 1. Why

The core L0 audit of 2026-12-05 found the JavaScript signer and the Rust signer disagreeing on what they refuse, three
times in one round:

| Finding | What differed | Why the shared vectors did not catch it |
|---|---|---|
| F-1 (P1; the same as Codex A-1, D-2, E-1, F-1) | An audited leg whose auditor PQZ key is empty or of the wrong length: `clientkeys` marked the leg as a skip, `ua-rs` refused it (`Input`) | The rows of `pqz/opening.json` `rejects` recorded `recipient: "skip"` and did not say which entry point must refuse, or with what |
| Codex F-2 (P2) | `clientkeys`' handle returned its live key buffer from `openKem`; a caller that cleared its copy turned the next valid credit into a markable skip. `ua-rs` returns a clone | No row ran a second open after the caller's copy was cleared |
| Codex F-7 (P3) | `clientkeys`' Zether balance cache took a JavaScript number above 2^53 − 1 as a sequence number, already rounded; the Rust side has no such form | No shared row at the boundary; each side had its own test |

All three are fixed in code (`runs/2026-12-05-core-l0-afix-mutants.txt`, `runs/2026-12-05-core-l0-afix2-mutants.txt`).
The class stays open: a refusal that one signer makes and another does not is visible only when both read one row
that states the expected outcome, and both assert it. Where a row only says "this is a bad input", a signer that
accepts it and a test that does not look pass together.

A refusal difference between two signers is not cosmetic. A signer that accepts what another refuses signs or marks
something the holder's other device would not; on a decrypting path the difference is observable by whoever chose the
input ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)).

## 2. Terms

- **Refusal row.** A vector row whose input an entry point must not accept: it must return an error, or, for a
  verification, answer false.
- **Refusal list.** A JSON array of refusal rows. Today's lists are named `refusals`, `refused`, `negatives`,
  `rejects`, `invalid`, or `<name>Refused` / `<name>Refusals`.
- **Outcome.** What the entry point must answer for the row: a **code** (the signer's stable error name, for example
  `Argument`, `Input`, `VaultOpen`, `UAPoP`) or the literal `false` (a verification that answers false and raises
  nothing).
- **Reader.** A test in one language that runs every row of a list through that language's entry point.
- **Signer.** `ua-rs`, `clientkeys`, `ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`
  and `zether-prover`.
- **Wrong-answer row.** A row that records a plausible mistake and its wrong result (for example
  `chainuid/chain_uid.json` `negatives`: `mistake`, `wrongChainUid`). The reader asserts its own result differs. It
  is not a refusal row: nothing is refused.

## 3. What exists today

**BUILT.** These hold on `dev` at `ff4fe85ce`; this spec restates none of them.

- The vectors are the authority for bytes; each directory is written by its generator and read in place by every
  language ([vectors README](../../../smartcontracts/vectors/README.md); AGENTS.md "Clients and vectors").
- Errors carry one code in every library ([ua-libraries](../../clients/ua-libraries.md), the UA-8 paragraph: "Errors
  carry one code everywhere"). `ua-rs`' wallet error says so in code: "`Error::code` is the name the vector files use"
  (`clients/ua-rs/src/wallet/mod.rs`). The C ABI maps each code to a status number; the wrappers follow it.
- An error carries no input ([CLI-UAL-0004](../../clients/ua-libraries.md#CLI-UAL-0004)); on a decrypting facade every
  refusal before the key is `Argument` with no detail ([CLI-UAL-0023](../../clients/ua-libraries.md#CLI-UAL-0023)).
- Most refusal lists already carry the outcome in the row, and their readers assert it. Examples:
  `ua/vault.json` `refusals` (`error`: `VaultOpen`, `VaultParams`, `VaultVersion`, `Argument`; read by
  `clients/clientkeys/test/vault.test.js` and `ua-rs`), `ua/keys.json` `refusals` (`error: "Argument"`; read by
  `clients/ua-rs/tests/wallet_keys.rs`, which also asserts the list's length), `ua/portable.json` `negatives`
  (`error`: `UAPoP`, `UAPqzPopHash`, …; read by every `ua-*` and by forge), `ua/kinds.json` `invalid`,
  `native/native.json` `refusals`, `keystore/keystore.json` `refused`, the `profile/` and `pqvault/` lists.
- After F-1's fix, the six rows of `pqz/opening.json` `rejects` that the handle must refuse carry `handle: "Input"`;
  `clients/ua-rs/tests/pqz3k.rs` and `clients/clientkeys/test/pqz-three-keys.test.js` both assert it.

**Not built.** No rule says a refusal row must carry its outcome, and no check finds a list without one. §5 lists
the lists without an outcome on this tree.

## 4. Rules

<a id="RFP-0001"></a>**RFP-0001 — Every refusal row records its expected outcome.** A refusal row carries, for each
entry point a reader runs it through, a named field whose value is the outcome (§2): a code, or `false`. The field is
`error` for a row with one entry point. A row run through several entry points with different outcomes names one field
per entry point (as `pqz/opening.json` `rejects` does: `recipient`, `auditor`, `handle`). A list's name is never the
outcome: "the row is in `refusals`" says that something refuses, not what answers. SPECIFIED.

<a id="RFP-0002"></a>**RFP-0002 — The outcome is the signer's own code, one spelling in every language.** A code in
a row is the name the signers already share for that refusal: the contract's custom error where the contract has one
for the same check (`UAPoP`, `UAKeyData`, `UAPqzPopHash`), else the signer's name (`Argument`, `Input`, `Aead`,
`VaultOpen`). A language whose native error is a number, an exception class or a status maps it to the code in one
table of its own, and its reader compares the code. A row never holds a message text, and a reader never matches one.
Where two signers must refuse the same input with different codes because the refusal sits at different entry points
(for example a facade's `PqzSetMismatch` and a pure function's `Input`), the row names both entry points under
RFP-0001; it never records "either". SPECIFIED.

<a id="RFP-0003"></a>**RFP-0003 — The generator writes the outcome; nobody edits it.** The outcome field is written
by the list's generator from the generating implementation's own answer, in the same run that writes the input. A
generator that cannot run the refusal (it holds no implementation of that entry point) takes the outcome from a table
in its source, one line per row with the rule id that makes the row a refusal. Regenerating and reading `git diff` is
the only way an outcome changes (AGENTS.md "Clients and vectors"). SPECIFIED.

<a id="RFP-0004"></a>**RFP-0004 — Every signer that has the entry point reads the list and asserts every row's
outcome.** For each refusal list, each signer that offers the entry point has a reader that:

1. runs every row of the list, and asserts the number of rows it ran equals the list's length, so a row of a shape
   the reader does not know cannot be skipped in silence;
2. asserts the row's outcome exactly: the code equal, or the verification's answer `false` with no error;
3. asserts nothing was produced: no signature, no key, no plaintext, no partial output.

A signer that does not offer the entry point has no reader for the list, and the list's row in the vectors README
names it as not offering it. "Not read yet" is not a state: a signer either reads the list or does not have the entry
point. SPECIFIED.

<a id="RFP-0005"></a>**RFP-0005 — A reader never infers the outcome.** A reader takes the expected outcome from the
row. It holds no table of its own that maps a row's name or case to an outcome, and it has no branch "refused in
this language only". A language limit that changes an input's reach (ua-qt's numbers are exact only up to 2^53; a
Dart `int` on the web) is handled before the entry point and has its own row with its own outcome (`UAArgument`), as
[ua-libraries](../../clients/ua-libraries.md)' language notes already do. SPECIFIED.

<a id="RFP-0006"></a>**RFP-0006 — An accept twin where the boundary is the point.** A refusal row whose input is one
step past a bound (a byte short, a byte long, a value equal to a modulus, 2^53) has a twin in the same file that is
one step inside the bound and must be accepted, and every reader of the list runs the twin. The fields `twin` and
`control` that several files already carry (`pqchat/messages.json`, `ua/pqz_leaf.json`, `profile/items.json`) are
this rule. Without the twin, a reader that refuses everything passes. SPECIFIED.

<a id="RFP-0007"></a>**RFP-0007 — A divergence becomes a shared row before it is fixed.** When two signers are found
to answer one input differently, the first change is a row for that input, with its outcome, in the shared list (or a
new list in the file of that operation). The row's reader is red in the signer that diverges. The fix follows. A fix
that adds a test in one language only leaves the class open and is a defect (AGENTS.md: "Editing one reproducer alone
is a defect"). A divergence that needs state between two calls (Codex F-2: a second open after the caller cleared its
copy) is a row with ordered steps, each step with its outcome. SPECIFIED.

<a id="RFP-0008"></a>**RFP-0008 — One check finds a list without an outcome.** A stdlib script,
`scripts/vector_refusals.py --check`, walks every JSON file under `smartcontracts/vectors/` outside `legacy/` and
fails when a refusal list (by the names of §2) has a row without an outcome field, or with an outcome that is neither
a code (`[A-Za-z][A-Za-z0-9_]*`, optionally with a parenthesised argument as `ServicePullShape(2)`) nor `false`. It
reads a short table in its own source for the lists whose outcome field has another name than `error` (§5.1) and for
the wrong-answer lists it skips. CI runs it in the docs job. Its own test feeds it one list with a row stripped of its
outcome and requires the failure. It checks the files, not the readers; §6 covers the readers. SPECIFIED.

<a id="RFP-0009"></a>**RFP-0009 — Decrypting paths: the row pins the outcome and that nothing else differs.** On an
entry point that uses a PQZ or a Zether key, a refusal row's outcome is the one code
[CLI-UAL-0023](../../clients/ua-libraries.md#CLI-UAL-0023) allows at that point, and the reader also asserts what
`clients/ua-rs/tests/no_oracle.rs` asserts for its own rows: the key unused where the refusal is before the key, and
no second code that would tell two refusals apart. A signer that splits one such refusal into two codes fails the
row even if both codes are refusals. SPECIFIED.

## 5. The rows without an outcome today

A survey of this tree (`ff4fe85ce`), by list name, with a short script; it is the starting inventory for the plan,
not a proof that the list is complete. No test was run to write it. Per-set copies of `pqz/` have the same shape as
the default set's files.

### 5.1 Lists that carry an outcome under another field name

These meet RFP-0001 in substance. They keep their field; RFP-0008's table names it.

| File, list | Outcome field |
|---|---|
| `pqz/opening.json` `rejects` | `recipient`, `auditor`, `handle` (per entry point); the three `auditor pk …` rows carry `handle` only |
| `pqz/negative.json` rows | `expect` (`0`: the precompile's verdict; `revert`) |
| `metatx/paytax.json` rows | `refused` (empty: accepted; else the contract's error) |
| `metatx/servicepull.json` | `serviceRefusal` |
| `arweave/items.json` `refusals`; `profile/export.json` `refusals`; `pqchat/messages.json` `fileOpenRefused` | `code` |
| `pqchat/tree-secrets/lies/*.json` | `expect` |
| `zether-pool/sigma.json` `negatives` | `error`, with `refusedAt` |

### 5.2 Lists with no outcome field

| File, list | Rows | What the row has instead |
|---|---|---|
| `zether/auditor_pop.json` `refused` | 8 | `name` only |
| `ua/signatures.json` `derived[].negatives`, `native.negatives` | 104 | `name`; the list's name is the outcome |
| `ua/pq_signatures.json` `kinds[].negatives` | 50 | the same |
| `ua/groups.json` `msigMembers.negatives` | 5 | `valid` |
| `ua/sign.json` `refusals` | 6 | `valid`, `note` |
| `ua/sign.json` `typed.refusals`, `tx.refusals`, `chainSeparation.refusals` | 5, 15, 6 | `id` or `what` only |
| `ua/zether.json` `cacheRefusals` | 4 | `id` only |
| `native/soroban-tx.json` `refused` | 9 | `why` (prose) |
| `families/soroban.json` `refusedEntries`, `refusedStrkeys`, `refusedOps` | 7, 4, 18 | `why` (prose) |
| `families/solana.json` `refused`; `families/sui.json` `refused` | 3; 2 | `why` (prose) |
| `pqchat/cards.json` `matrixIdRefused` | 8 | `name`, `twin` |
| `pqchat/messages.json` `canonicalRefused`, `unpadRefused`, `fileContentRefused`, `fileSealRefused` | 2, 3, 16, 2 | `name`, `twin` |
| `zether-pool/pok.json` `negatives` | 4 | `name`, `role` |

For each list of §5.2 the plan adds the outcome through the list's generator (RFP-0003), then tightens every reader
(RFP-0004). The rows' inputs do not change, so no signed digest, no proof and no `proofSystemId` moves. Where a list
of §5.2 is under `pqz-core`'s gate inputs, the change follows AGENTS.md "Cryptography" for a gate-read file.

### 5.3 Wrong-answer lists (no change)

`chainuid/chain_uid.json` `negatives` and `family.negatives`: each row has `mistake` and `wrongChainUid`; readers
assert inequality. RFP-0008 skips them by name.

## 6. Tests that can fail

A reader that asserts nothing passes every row. Each of these must be shown red once, through
`scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), in the round that builds the rule:

| What is changed, one at a time | Must go red |
|---|---|
| In a scratch copy of one list, one row's outcome is replaced by another valid code | that list's reader in **every** signer that reads it (RFP-0004 item 2) |
| In a scratch copy, one row loses its outcome field | `scripts/vector_refusals.py --check` (RFP-0008) and each reader (it has nothing to compare) |
| In a scratch copy, one row is appended with a shape the reader does not know | each reader's count assertion (RFP-0004 item 1) |
| In one signer, the refusal of one row is removed (the input is accepted) | that signer's reader, by the row's name |
| In one signer, a boundary check is made one step stricter | that signer's reader on the accept twin (RFP-0006) |

The positive control for the whole class is F-1 itself: with `clientkeys`' auditor-key length check removed, the
reader of `pqz/opening.json` `rejects` must fail on the three `auditor pk …` rows by name.

## 7. Out of scope

- The wire format of the verifier service and its refusal codes: the verdict wire fixture (proposal S5 of the
  [specs README](README.md#specs-still-to-write-l1-to-l4)) and the
  [verifier-service spec](2026-11-30-pqz-verifier-service.md).
- The contract's reverts as such: forge's readers already assert the custom error where a list names one; this spec
  binds a forge reader only through RFP-0004 when it reads a refusal list.
- Which inputs must be refused. Each refusal is defined by its own rule in its component doc; this spec is about
  recording and asserting it.
- New signers. A new `ua-*` library reads every list of the entry points it offers, by RFP-0004, from its first
  commit.

## 8. Open, for the owner

1. **One field name.** §5.1 keeps today's other field names (`code`, `expect`, `refused`, `handle`,
   `serviceRefusal`) and RFP-0008 reads a table. The alternative is to rename them all to `error` in one round, which
   regenerates those files and touches every reader. This spec proposes to keep them. The owner may ask for the rename.
2. **The other `ua-*` on the PQZ and Zether facade lists.** The wrappers (`ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb`)
   reach the facades through `ua-rs`' JSON commands; `ua-py`, `ua-go`, `ua-cs` and `ua-dart` hold no PQZ or Zether
   key code. RFP-0004 then gives them no reader for `pqz/opening.json`. PQP-0125 and ZAP-0086 (kept by the owner on
   2026-12-05) say every signer wrapper adds the pool builders and reads the pool vectors. Whether the same holds for
   the core tokens' refusal lists in the wrappers is not stated anywhere; this spec assumes "only where the wrapper
   offers the entry point".
