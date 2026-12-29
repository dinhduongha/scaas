# Spec: refusal parity of the signers (the "must refuse" rows of the vectors)

2026-12-08. Status of every rule: **SPECIFIED** unless its line says BUILT. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). Proposal S6 of the [specs README](README.md#specs-still-to-write-l1-to-l4);
reviewed three times by Fable (2026-12-08); revision 4 is not
reviewed again.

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

**Revision 2 (2026-12-08).** After the Fable review of S3 to S6 and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: A-1 (the lists are found by the table of RFP-0008,
the names of §2 are a tripwire only; §5 redone), A-2 (RFP-0001 names the outcome vocabularies; the table carries the
field and its vocabulary), A-3 (RFP-0003: a changed outcome is named old → new in the commit; a generator's `--check`
runs in CI), A-4 (RFP-0004, RFP-0008: the vectors README names each signer's reader test, and the check reads it),
A-6 (§3: the two readers of `opening.json` hold their own expectation today), A-7 (RFP-0009 names the entry points
it binds), A-8 (RFP-0002: the two code namespaces), D-3 (RFP-0008: a file not written yet joins the table with its
generator). Not taken: A-5 and A-9, which would add a mechanism.

**Revision 3 (2026-12-08).** After the second Fable review. Rows fixed: R2-A-1 (the reader names are columns of
RFP-0008's one table; the vectors README links the script and holds no table of the lists, so revision 2's "the
vectors README names each signer's reader test" no longer holds), R2-A-2 (RFP-0001: the vocabularies "an error
object" and "a status number"; `ua/groups.json`'s string `"false"` is regenerated as the literal;
`governance/regulated_kat.json` `freeze` joins §5.2), R2-A-3 (the class "not a refusal list" for a name the tripwire
catches, so the check is not red on today's `ua/uatrade_kat.json`), R2-A-4 (RFP-0004 covers mixed lists; item 2
asserts the outcome in the list's vocabulary; item 3 binds refusal outcomes only).

**Revision 4 (2026-12-08).** After the third Fable review. Rows fixed: R3-A-1 (wording after the error-object
vocabulary: the keys a reader compares, RFP-0004 item 2, the four BIP-327 paths, 11 arrays of 3 members), R3-A-2
(RFP-0008: a list whose readers are not signers names them on its line).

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
- **Refusal list.** A JSON array of refusal rows. A list is a refusal list because the table of
  [RFP-0008](#RFP-0008) declares it, not because of its name: many of today's refusal rows sit in lists named
  `rows`, `cases`, `policy` or `acceptance` (§5).
- **Mixed list.** A JSON array that holds accepted rows and refusal rows together; a field of each row says which
  (`valid: false`, or an `error` that is absent or `null` on an accepted row).
- **Refusal names (the tripwire).** A list whose key contains `refus`, `reject`, `negativ`, `invalid`, `fail` or
  `error` (any case; today's `refusals`, `refused`, `negatives`, `rejects`, `invalid`, `<name>Refused`,
  `<name>Refusals`, `nativeInvalid`, `pqzKeyVersionNegatives`, `wrap_refusals`, `error_test_cases`, …). The names
  only catch a new list that nobody declared (RFP-0008); a caught list that is no refusal list is declared as that
  (today `ua/uatrade_kat.json` `rows[].invalidate.types.UAInvalidateNonces`, the members of a typed-data type).
- **Outcome.** What the entry point must answer for the row: a **code** (the signer's stable error name, for example
  `Argument`, `Input`, `VaultOpen`, `UAPoP`) or the literal `false` (a verification that answers false and raises
  nothing). RFP-0001 lists the other values a list's outcome field may hold.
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
- After F-1's fix, the six rows of `pqz/opening.json` `rejects` that the handle must refuse carry `handle: "Input"`.
  `clients/ua-rs/tests/pqz3k.rs` and `clients/clientkeys/test/pqz-three-keys.test.js` both read the field, but each
  compares it with an expectation of its own (`ua-rs` with the literal `"Input"`, `clientkeys` with a value it derives
  from the row's `field`), which RFP-0005 forbids; the plan lists both readers.

**Not built.** No rule says a refusal row must carry its outcome, and no check finds a list without one. §5 is the
inventory of this tree.

## 4. Rules

<a id="RFP-0001"></a>**RFP-0001 — Every refusal row records its expected outcome.** A refusal row carries, for each
entry point a reader runs it through, a named field whose value is the outcome (§2): a code, or `false`. The field is
`error` for a row with one entry point. A row run through several entry points with different outcomes names one field
per entry point (as `pqz/opening.json` `rejects` does: `recipient`, `auditor`, `handle`). A list's name is never the
outcome: "the row is in `refusals`" says that something refuses, not what answers; a value `"refused"` says no more.

The value of an outcome field is one of these, and RFP-0008's table says for each list which field holds it and which
of these it uses:

| Vocabulary | Values | Example today |
|---|---|---|
| a code | the error's stable name, optionally with one parenthesised argument | `VaultOpen`, `ServicePullShape(2)` |
| false | the literal `false`: a verification answers false and raises nothing | `ua/pq_kat.json` `kinds.*.mutations` (`valid`) |
| accepted, in a mixed list | one marker the table names for the list: `true`, `null`, the empty string or the field absent | `metatx/paytax.json` (`refused: ""`), `ua/seal.json` `acceptance` (`error: null`) |
| a result that is not a refusal | a closed set of words the table names for the list | `pqz/opening.json` `rejects`: `recipient: "skip"`, `auditor: "unreadable"` / `"recipient-unreadable"` (what the marking answers); `pqz/negative.json`: `expect: "0"` (the precompile's verdict), `"revert"` |
| an object of the above | one member per entry point or step | `pqchat/tree-secrets/lies/*.json` (`expect: {replay, prepare}`, `null` for accepted) |
| an error object | the object its source writes, with the keys the table names for the list | `governance/regulated_kat.json` `freeze` (`error: {sig, args, data}`, the contract's revert); `ua/groups.json` `bip327.official.key_agg_vectors.error_test_cases`, `.nonce_agg_vectors.error_test_cases`, `.sign_verify_vectors.sign_error_test_cases` and `.sign_verify_vectors.verify_error_test_cases` (upstream's `error` object: the keys compared are `type`, `signer`, `contrib`; `message` is upstream's text and never compared) |
| a status number | an HTTP status, beside the answering service's code | the request refusals of the [verdict wire fixture](2026-12-08-verdict-wire-fixture.md) (not written yet) |

SPECIFIED.

<a id="RFP-0002"></a>**RFP-0002 — The outcome is the signer's own code, one spelling in every language.** A code in
a row is the name the signers already share for that refusal: the contract's custom error where the contract has one
for the same check (`UAPoP`, `UAKeyData`, `UAPqzPopHash`), else the signer's name (`Argument`, `Input`, `Aead`,
`VaultOpen`). A language whose native error is a number, an exception class or a status maps it to the code in one
table of its own, and its reader compares the code. A row never holds a message text of ours, and a
reader never matches one. Where two signers must refuse the same input with different codes because the refusal
sits at different entry points (for example a facade's `PqzSetMismatch` and a pure function's `Input`), the row
names both entry points under
RFP-0001; it never records "either". Two namespaces of codes exist today and a list uses one of them: the wallet
surface's own names (`Argument`, `VaultOpen`; `ua-rs`' `Error::code`) and the UA library's names, which follow the
contract's errors and carry the `UA` prefix (`UAArgument`, `UAPoP`;
[ua-libraries](../../clients/ua-libraries.md)). `Argument` and `UAArgument` are two codes of two surfaces, not two
spellings of one. SPECIFIED.

<a id="RFP-0003"></a>**RFP-0003 — The generator writes the outcome; nobody edits it.** The outcome field is written
by the list's generator from the generating implementation's own answer, in the same run that writes the input. A
generator that cannot run the refusal (it holds no implementation of that entry point) takes the outcome from a table
in its source, one line per row with the rule id that makes the row a refusal. Regenerating and reading `git diff` is
the only way an outcome changes (AGENTS.md "Clients and vectors"). The outcome is copied from the implementation
only by a regenerating commit, so that commit is the control: a changed outcome in a regenerated file is named
old → new in the commit message, as a moved gas pin is, and a generator that has a `--check` runs it in CI, so a
generator that regressed is red against the committed file before anything is regenerated. SPECIFIED.

<a id="RFP-0004"></a>**RFP-0004 — Every signer that has the entry point reads the list and asserts every row's
outcome.** For each refusal list and each mixed list, each signer that offers the entry point has a reader that:

1. runs every row of the list, and asserts the number of rows it ran equals the list's length, so a row of a shape
   the reader does not know cannot be skipped in silence;
2. asserts the row's outcome exactly, in its list's vocabulary (RFP-0001): the code equal; the verification's answer
   `false` with no error; an accepted row accepted; a result that is not a refusal (`skip`) answered as that word;
   an error object equal in the keys the table names; a status number equal;
3. for a refusal outcome, asserts nothing was produced: no signature, no key, no plaintext, no partial output.

A signer that does not offer the entry point has no reader for the list. The list's line in RFP-0008's table
carries, for each signer, the name of its reader test or the words "no entry point". "Not read yet" is not a state:
a signer either reads the list or does not have the entry point. SPECIFIED.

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
`scripts/vector_refusals.py --check`, holds one table in its own source: one line for every refusal list, mixed list
and wrong-answer list under `smartcontracts/vectors/` outside `legacy/`, with the file, the JSON path of the list,
its class (refusal, mixed, wrong-answer, or "not a refusal list" for a name the tripwire catches), its outcome
field or fields, the vocabulary of RFP-0001 each field uses (with the closed set of words, the keys or the accepted
marker where the vocabulary has one) and, for a refusal list or a mixed list, one column per signer: its reader
test or "no entry point" (RFP-0004). A list whose readers are not signers names them on its line in the same form,
and point 4 checks those names. It is the one table of the lists: the
[vectors README](../../../smartcontracts/vectors/README.md) links the script and repeats none of it. The check
fails when:

1. a row of a refusal list or a mixed list in the table lacks an outcome field the table names for it, or holds a
   value outside that field's vocabulary (a code is `[A-Za-z][A-Za-z0-9_]*`, optionally with a parenthesised argument
   as `ServicePullShape(2)`);
2. a list in the table is not in the file;
3. a list with a refusal name (§2) is not in the table: the tripwire for a new list nobody declared. A caught list
   that is no refusal list gets a line of the class "not a refusal list", and the check looks for nothing in it. A
   list that is not a refusal list and has no such name needs no line, so the tree's other arrays (`rows` of known
   answers) are not classified;
4. the line of a refusal list or a mixed list names, for a signer, neither a reader test nor "no entry point", or a
   reader test it names does not occur in that signer's tree.

A refusal list in a file that is not written yet (the lists of the
[verdict wire fixture](2026-12-08-verdict-wire-fixture.md), whose outcome is the service's code with its HTTP status)
gets its line in the commit that adds its generator. CI runs the check in the docs job. Its own test feeds it one
list with a row stripped of its outcome and requires the failure. Point 4 finds a signer with no reader; whether a
reader asserts anything is §6's. SPECIFIED; the script, its self-test, the docs job's step and the lines of the zether-pool
and pqz-pool L3 lists BUILT (`scripts/vector_refusals.py`, zether-pool L3 Task 26, `c1ceb4455`; pqz-pool L3 Task 25; point 3
reaches the files of the table);
the other files' lines and the whole tree's tripwire are this spec's own round.

<a id="RFP-0009"></a>**RFP-0009 — Decrypting paths: the row pins the outcome and that nothing else differs.** This
rule binds the facades' decrypting commands, the entry points of
[CLI-UAL-0020](../../clients/ua-libraries.md#CLI-UAL-0020) to
[CLI-UAL-0023](../../clients/ua-libraries.md#CLI-UAL-0023). There a refusal row's outcome is the one code
CLI-UAL-0023 allows at that point, and the reader also asserts what `clients/ua-rs/tests/no_oracle.rs` asserts for
its own rows: the key unused where the refusal is before the key, and no second code that would tell two refusals
apart. A signer that splits one such refusal into two codes fails the row even if both codes are refusals. The PQZ
key handle (`clients/ua-rs/src/pqz3k/handle.rs`) is not one of those commands: it has its own documented refusal
codes (`Input`, `NotThisHandle`, `Window`, `OwnTag`, …;
[signers-clientkeys](../../clients/signers-clientkeys.md)), and a row run through the handle (the `handle` field of
`pqz/opening.json` `rejects`) pins the handle's own code. SPECIFIED.

## 5. The rows without an outcome today

A survey of this tree, with a short script that walks every array of objects under `smartcontracts/vectors/` outside
`legacy/` and reports the lists with a refusal name (§2) and the lists whose rows hold a field that reads as an
outcome (`error`, `code`, `expect`, `refused`, `valid`, `ok`, `verify`, …). It is the starting inventory for the
table of RFP-0008, not a proof that it is complete: a refusal list with another name and no such field is found only
by reading (`zether-pool/proofs.json` `wrongLength` was). No test was run to write it. Per-set copies of `pqz/` have
the same shape as the default set's files.

### 5.1 Refusal lists that carry a code

Under `error` (no change but their line in the table): `ua/vault.json` `refusals`; `ua/keys.json` `refusals`,
`imported.refusals`; `ua/kem.json` `refusals`, `encapsRefusals`; `ua/kinds.json` `invalid`, `nativeInvalid`;
`ua/portable.json` `negatives`, `pqzKeyVersionNegatives`; `ua/nested.json` `negatives`; `ua/pqz_leaf.json`
`refusals`; `ua/seal.json` `refusals.rows`, `argumentRefusals`; `ua/sign.json` `webauthn.refusals`,
`portableApp.refusals`; `native/native.json` `refusals`; `keystore/keystore.json` `refused`; `keys/bip85.json`
`refusals`; `keys/roots.json` `eoaSig.refusals`, `rawKey.refusals`; `profile/envelope.json` `wrap_refusals`,
`platform_refusals`; `profile/export.json` `export_refusals`; `profile/items.json` `item_refusals`,
`manifest_refusals`; `pqvault/items.json` `refusals.rows`; `pqvault/keys.json` `refusals`, `usages`;
`pqvault/pass.json` `refusals`, `normalization.refusals`; `pqvault/records.json` `modes.refusals`, `modes.flipped`,
`modes.otherInstance`, `nativeMember.refusals`; `pqchat/tree.json` `treeHash.refused`. `ua/groups.json`
`groups[].negatives` holds a code or the string `"false"` under `error` (41 of 98 rows). The code pattern would
read that string as a code named `false`: the plan regenerates it as the literal (RFP-0003).

Under another field, kept (§8 point 1); the table names the field and its vocabulary:

| File, list | Outcome field | Vocabulary (RFP-0001) |
|---|---|---|
| `pqz/opening.json` `rejects` | `recipient`, `auditor`, `handle` (per entry point); the three `auditor pk …` rows carry `handle` only | `handle`: a code. `recipient`, `auditor`: a result that is not a refusal (`skip`; `unreadable`, `recipient-unreadable`). Its `seal` and `open` fields: §5.3 |
| `pqz/negative.json` `rows`, `split_rows` | `expect` | a result that is not a refusal: `0` (the precompile's verdict), `revert` |
| `metatx/servicepull.json` `rows` | `serviceRefusal` | a code with an argument; absent on an accepted row |
| `arweave/items.json` `refusals`; `profile/export.json` `refusals` | `code` | a code |
| `zether-pool/sigma.json` `negatives`, `valueMismatch` | `error`, with `refusedAt` | a code |
| `pqchat/tree-secrets/lies/*.json` | `expect` | an object `{replay, prepare}` of codes, `null` for accepted |

### 5.2 Mixed lists

Accepted and refused rows in one list. Each gets its line in the table with its accepted marker; a row whose marker
says "refused" by a boolean needs nothing more where the entry point is a verification (the outcome is `false`).

| Outcome field | Lists |
|---|---|
| `valid` (`true` / `false`) | `ua/ed25519_fuzz.json` `cases` (1,853 of 2,144 false); `ua/pq_kat.json` `kinds.*.mutations`; `ua/pq_external.json` `acvp_mldsa.cases`, `acvp_slhdsa.cases`, `eip8355.cases`, `acvp_mlkem_encapdecap.dkCheck`, `ekCheck`; `ua/signatures.json` `msig.sets`, `bip340Official`, `ed25519Rfc8032`; `ua/pq_signatures.json` `msig.*.sets`; `ua/groups.json` `tFrost`, `blsMulti.pop`; `ua/nested.json` `authorizations`; `ua/portable.json` `msigUpdated.rows`. Every row `false`: `ua/sign.json` `refusals`, `ua/groups.json` `msigMembers.negatives`; the plan reads whether their entry points answer false or raise, and a list whose entry point raises gets a code |
| `ok` | `governance/regulated_kat.json` `receiver`, `lists`; `pqchat/ar-urls.json` `urls` |
| `verify` | `ua/groups.json` `blsMulti.signatures` |
| `error` or `code`: a code, absent or `null` on an accepted row | `ua/id_display.json` `rows`; `ua/kinds.json` `canonicalIds`; `ua/kem.json` `decaps`; `ua/nested.json` `structures`; `ua/portable.json` `msigUpdates`, `msigScopedKeyRecords.rows`; `ua/seal.json` `acceptance`, `replay`, `imported`; `keystore/keystore.json` `keyLocked`, `backupPayloads`; `profile/ids.json` `check_name`; `profile/envelope.json` `kdf_bounds`; `arweave/objects.json` `frames`, `checks.rows`; `pqchat/messages.json` `fileOpenRefused`; `zether-pool/forged.json` `rows` |
| `error`: an error object `{sig, args, data}` (the contract's revert), absent on an accepted row | `governance/regulated_kat.json` `freeze` (17 of 34 rows carry it) |
| `refused`: a code, empty or absent on an accepted row | `metatx/paytax.json` (the file's top-level list; one row has no `refused` field); `ua/sign.json` `msig` |

### 5.3 Lists with no outcome, or with one that is not a code

| File, list | Rows | What the row has instead |
|---|---|---|
| `zether/auditor_pop.json` `refused` | 8 | `name` only |
| `zether-pool/proofs.json` `wrongLength` | 38 | `edit`, `length`, `of`; no outcome |
| `zether-pool/pok.json` `negatives` | 4 | `name`, `role` |
| `ua/signatures.json` `derived[].negatives`, `native.negatives` | 104 | `name`; the list's name is the outcome |
| `ua/pq_signatures.json` `kinds[].negatives` | 50 | the same |
| `ua/groups.json` `bip327.official.sign_verify_vectors.verify_fail_test_cases` | 3 | upstream's rows, no outcome; the other four lists, `bip327.official.key_agg_vectors.error_test_cases`, `.nonce_agg_vectors.error_test_cases`, `.sign_verify_vectors.sign_error_test_cases` and `.sign_verify_vectors.verify_error_test_cases` (16 rows), carry upstream's `error` object, which the table declares under the error-object vocabulary (RFP-0001) |
| `ua/sign.json` `typed.refusals`, `tx.refusals`, `chainSeparation.refusals` | 5, 15, 6 | `id` or `what` only |
| `ua/sign.json` `policy` | 14 of 24 | `refused` holds the message shown to the user, not a code (RFP-0002) |
| `ua/zether.json` `cacheRefusals` | 4 | `id` only |
| `pqz/opening.json` `rejects`, the fields `seal` and `open` | 7; 16 | `seal: "refused"` and `open: "none"`: that something refuses, not what answers |
| `pqz/negative.json` `openings` | 9 | `name`, `edits`, `reason`; no `expect`. The plan classes it: a refusal list with an outcome, or not a refusal list |
| `native/soroban-tx.json` `refused` | 9 | `why` (prose) |
| `families/soroban.json` `refusedEntries`, `refusedStrkeys`, `refusedOps` | 7, 4, 18 | `why` (prose) |
| `families/solana.json` `refused`; `families/sui.json` `refused` | 3; 2 | `why` (prose) |
| `pqchat/cards.json` `matrixIdRefused` | 8 | `name`, `twin` |
| `pqchat/cards.json` `refused`; `pqchat/keys.json` `p14.rows`; `pqchat/tree.json` `admission.refused` | 3; 8 of 10; 13 | `error` holds a lower-case word or a phrase (`signature`, `wrong scheme byte`), not a signer's code |
| `pqchat/messages.json` `canonicalRefused`, `unpadRefused`, `fileContentRefused`, `fileSealRefused` | 2, 3, 16, 2 | `name`, `twin` |

For each list of §5.3 the plan adds the outcome through the list's generator (RFP-0003), then tightens every reader
(RFP-0004). The rows' inputs do not change, so no signed digest, no proof and no `proofSystemId` moves. Where a list
of §5.3 is under `pqz-core`'s gate inputs, the change follows AGENTS.md "Cryptography" for a gate-read file.

### 5.4 Wrong-answer lists (no change)

`chainuid/chain_uid.json` `negatives` and `family.negatives`: each row has `mistake` and `wrongChainUid`; readers
assert inequality. The table of RFP-0008 declares them as wrong-answer lists and the check does not look for an
outcome in them.

Not a refusal list, and caught by the tripwire today (its key contains `invalid`): `ua/uatrade_kat.json`
`rows[].invalidate.types.UAInvalidateNonces`, 11 arrays of 3 typed-data type members. The table declares it as such
(RFP-0008 point 3).

## 6. Tests that can fail

A reader that asserts nothing passes every row. Each of these must be shown red once, through
`scripts/mutant_guard.py` ([ARCH-POS-0023](../../decisions/ARCH-POS-0023.md)), in the round that builds the rule:

| What is changed, one at a time | Must go red |
|---|---|
| In a scratch copy of one list, one row's outcome is replaced by another valid code | that list's reader in **every** signer that reads it (RFP-0004 item 2) |
| In a scratch copy, one row loses its outcome field | `scripts/vector_refusals.py --check` (RFP-0008) and each reader (it has nothing to compare) |
| In a scratch copy, a list named `mustRefuse` is added without a line in the table | `scripts/vector_refusals.py --check` (RFP-0008 point 3) |
| In the table, one signer's reader test is renamed to a name that does not exist | `scripts/vector_refusals.py --check` (RFP-0008 point 4) |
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

1. **One field name.** §5.1 and §5.2 keep today's other field names (`code`, `expect`, `refused`, `handle`,
   `serviceRefusal`, `valid`, `ok`, `verify`) and RFP-0008 reads a table. The alternative is to rename them all to `error` in one round, which
   regenerates those files and touches every reader. This spec proposes to keep them. The owner may ask for the rename.
2. **The other `ua-*` on the PQZ and Zether facade lists.** The wrappers (`ua-c`, `ua-cxx`, `ua-qt`, `ua-dart-frb`)
   reach the facades through `ua-rs`' JSON commands; `ua-py`, `ua-go`, `ua-cs` and `ua-dart` hold no PQZ or Zether
   key code. RFP-0004 then gives them no reader for `pqz/opening.json`. PQP-0125 and ZAP-0086 (kept by the owner on
   2026-12-05) say every signer wrapper adds the pool builders and reads the pool vectors. Whether the same holds for
   the core tokens' refusal lists in the wrappers is not stated anywhere; this spec assumes "only where the wrapper
   offers the entry point". **Ruled for the pool lists (owner 2026-12-09):** every signer wrapper offers every pool
   entry point (PQP-0115's and ZAP-0076's Changes of that day), so each has a reader for every pool refusal list.
   The core tokens' lists stay as assumed here.
