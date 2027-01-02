# Second auditor on a confidential payment: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** build the [second auditor spec](../specs/2026-12-27-second-auditor.md) (SAU-0001 to SAU-0080,
[CTR-GOV-0039](../../decisions/CTR-GOV-0039.md)): a payer may add to one confidential payment a second auditor C with
its own copy in contract state, in five forms (one payee, taxed, several payees, pool payout, taxed pool payout), on
Zether and on PQZ, each scheme apart, with every built payment unchanged.

**Spec:** the authority for every rule, byte, name of an error and test. A task below names the rules it builds;
its tests are the rows of SAU-0080 it names, by number, and its mutants the ones that row names plus the few named
here. This plan adds no rule and no option, and writes no signature: the implementer picks names and types that
satisfy the stated properties, following the neighbouring code and the spec's field names.

**Status:** PLAN (2026-12-27). Not reviewed. UNAUDITED. **The start condition is met** (owner 2026-12-27: code starts
after the PQZ pool's L6 is in `dev`): the pool's L6 and the SDK's gas table are in `dev` (pull requests 226 and 225,
`79bb4c000`) and `dev` is in `main` (pull request 228). Task 0 has started on the streams' branches; nothing of this
plan is in `dev`. The spec's open questions are answered (its §14): the answers are in the tasks below,
and every measured figure goes to the owner before the freeze. Ask before any gas or timing run.

**Scope.** `pqz-core`, `clients/zether-prover`, `smartcontracts/evm`, `smartcontracts/vectors`, `clients/ua-rs`,
`clients/clientkeys`, the other `clients/ua-*` where they read an entry, `clients/scaas-sdk`, `scaas-node`, the PQZ
verifier service, the deploy scripts and gas rows. EVM only; the other families take the spec with their confidential
kinds (spec §10). L5 to L7 are tasks R1, C1 and C2 (SAU-0071).

**Rules of the round.** Zether and PQZ are two streams with their own tasks, reviews and reports. The common tasks
(N1, X1, X2, X3) are each done in two parts, one per scheme, with their own commits and report lines; the Zether part
of a common task does not wait for the PQZ part or the reverse. Heavy commands through `scripts/capped`, foreground.
Each task runs its own suites at the default set, its mutants through `scripts/mutant_guard.py` and every pin it moves
(old → new in the commit); the full CI run (`ci-full`) once at the round's end on the final tree. A negative test
stands beside its positive control and changes one thing. A finding is verified before it is fixed. Cryptographic code
stays `UNAUDITED` in every report.

## Order and what waits

```mermaid
flowchart TD
  T0[0 size probe, measurements] --> OW{size probe: bodies to libraries}
  ZC[Z1-Z3t Zether core] --> ZR[ZR core review] --> ZV[Z4 verifiers] --> ZL[Z5-Z9 contracts]
  T0 --> PQC[P1-P5 PQZ core] --> PR[PR core review] --> PG[P6 full gate, once]
  PR --> PV[P7 L1 support] --> CAL[PC calibration] --> PP[P7p price pins] --> PL[P8-P12 contracts]
  ZL -. largest M from Z6 .-> ZC
  OW --> ZL
  OW --> PL
  ZS[Z10 ua-rs] --> ZK[Z11 SDK]
  PS[P13 ua-rs] --> PK[P14 SDK]
  ZL --> X1[X1 contract and client vectors] --> ZS
  PL --> X1 --> PS
  ZS --> N[N1 node, per scheme]
  PS --> N
  ZL --> X[X2 deploy, X3 docs]
  PL --> X
    PK --> V[V1 verifier service]
  ZK --> L[R1 request, C1 CLI and bindings, C2 L5 and L7]
  PK --> L

```

- **Parallel:** the Zether core (Z1 to Z3t) and task 0 start together; P1 starts after task 0's proof sizes; the two
  contract streams run side by side after task 0's size probe, and wait for no gas figure; within PQZ, P2, P3 and P4 are independent after
  P1.
- **Before the contract freeze:** tasks 0, Z1 to Z9 (Z6's largest `M` back in Z1's table), ZR, P1 to P12, P7p, PR, PC,
  X1 and the pins of X2 that a deployment fixes (link closure, environment pins) (entries, typehashes, storage, ids,
  vectors). Signers, SDK, node and verifier service may land after it; they change no contract.
- **Waits** (SAU-0075):

| Task | Waits for |
|---|---|
| every task | the PQZ pool's L6 in `dev` (owner 2026-12-27): met, pull request 226 (`79bb4c000`) |
| Z5 to Z9, P8 to P12 | task 0's size probe: which bodies move to linked libraries (the owner's word only for a body module of its own). No gas figure: every form is built ([SAU-0061](../specs/2026-12-27-second-auditor.md#SAU-0061), owner 2026-12-29) |
| Z3t, Z8t, P4t, P11t (the taxed pool payout) | nothing of their own: both twins are built. Z3t before ZR, P4t before PR, so the reviews, the full gate and the calibration still run once |
| Z10's reader for C | the Zether auditor reader: the Zether pool's CLI layer in `dev` |
| Z10, P13 readers; N1; the SDK option (Z11, P14) | the auditor-by-sender plan's tasks 3 to 7 (node verdicts and routes, readers, SDK) |
| P14, V1 | the PQZ pool's second SDK part in `dev` (same verifier files): met, pull request 197 |
| P1 | task 0's proof sizes; the owner's word on `S_AUD2` (spec §14, question 5) |
| P6 | P1 to P5 and the core review PR with its fixes; every later core edit and gate-script count pulled forward |
| P7 | PR and its fixes: the core's ops, ids and statement lengths are final |
| PC | P7 (the calibrator checks the complete schedule, decoder and corpus of the new ops); the owner's word |
| P7p, then P8 to P12's gas pins | PC |
| Z1's largest `M`, final | Z6's measurement through the whole path, direct and relayed; before the freeze |
| X1's typed vectors | the `clientkeys` digest builders of the new structs, part of X1 itself |
| Z10, P13 | X1 |
| the on-chain run, deploy rows (X2) | every contract task, the round's `ci-full` |
| R1, C1, C2 | the SDK option of the scheme (Z11, P14); C2 after C1 |

- **Branches it cuts across:** the Zether pool layers (pool credit records, `ZetherDisclosure`), the PQZ pool
  stream (pool structs, verifier service), the auditor-by-sender build (readers, node rows, SDK), any open size or
  body-module work on the confidential kinds. Each contract task rebases on `dev` after those merge and reruns its
  layout and size pins.

## Task 0 — The size probe before any entry is written; measurements beside it (SAU-0037, SAU-0060, SAU-0061)

Throw-away probes; nothing of them is merged. Results go to the owner with numbers, in a `runs/` summary. Every form
is built at every layer, L0 to L7 (owner 2026-12-29, SAU-0061): the gas figures below are the data the SDK and the
node refuse by on a chain that cannot carry a form, and a report; none decides whether a form exists and no task
waits for one. Only the size probe (the contract tasks) and the proof sizes (P1) are waited for.

**Each row over a limit is reported with its ways to fit** (owner 2026-12-29, SAU-0061): for every probed row whose
regular gas is over 2^24 or whose regular + state gas is over the block, the summary names the ways that could make
it fit at L2 (the call split over several transactions, a proof checked ahead of the payment, data written ahead of
it, the storage form, linked libraries), and for each its saving in regular and state gas, from the probe's figures,
and its cost (entries, stored bytes, steps for the payer, what a refusal between the steps leaves). No way is chosen
in this task: the owner takes one on those figures, and the spec then states it. The named refusal at run time is
the last resort, for a chain where none of them serves.

- [ ] **Size probe.** For each of the eight kinds: the face and its modules with the entries of SAU-0030 declared as
  forwarders and the library bodies as placeholders. Owed: bytes left per face and module before and after, against
  the size gate's baseline; which lever fits (bodies and checks into linked libraries; a body module of its own).
  A new body module is the owner's call ([CTR-TOK-0030](../../decisions/CTR-TOK-0030.md)); no `fallback()` routing.
- [ ] **The merged PQZ pool payout against 2^24.** The built merged payout with the calldata and stored bytes C adds
  (a copy, a key version, on an opening token an opening; the proof's growth taken from the circuit's row count)
  padded in a harness. Owed: regular gas with the calldata floor, at the default set, and the room left.
- [ ] **The taxed payment on an opening token with both auditors** (estimate 60.9 M), **step A and step B with C** (on
  an opening token the step B with C is estimated at 64.5 M) and **the taxed payment in two groups at
  `n2048-kmax1024`** (SAU-0024): the same method; regular + state against a 60 M block. Every probe carries the
  record's cost as SAU-0034 states it: three slots and the reference's word with a `payId` that is not 0. The credit
  index's word of a Zether leg and the origin in a PQZ blob are the token's own once the payment-from-state round is
  in `dev`; a probe on a tree without it adds them, named.
- [ ] **The taxed pool payout with C** (SAU-0060's table, every row): PQZ by the same padded harness on the built
  taxed step B, per shape, at the default set and, for the rows of those sets, at `n2048-kmax1024` and
  `n2560-kmax16384`, the opening-only tags among them; Zether on the built `mtxPoolPayWithTax` with one point and one
  MSM term more. Owed: regular gas with the calldata floor and regular + state, each against its own limit, beside the
  table's estimate. A row over a limit is reported with its figure; no form is dropped (SAU-0061).
- [ ] **Proof and input sizes, before P1 fixes the forms.** From the generator's row counts, without a build of the
  relations: the proof and statement bytes of every form `(M, A)`, of the taxed forms and of the pool forms with C, op
  22's shapes among them against the pool's own limits, at the four sets, against `MAX_PROOF` and `MAX_INPUT` (eight
  payees with both auditors is the tight one: 80,289 B today, about 15,266 B more for a fourth group, before C's rows,
  of 98,304). A form past a hard limit goes to the owner with numbers; it is not dropped and no limit is raised here.
  **Result and ruling (owner 2026-12-29):** `R_TXM2` with `M = 8`, `A = 1` is computed over 98,304 B at three sets (up
  to 140,460 B by the codegen at `n2048-kmax1024`, about 134,300 B expected; about 104,500 B at `n2560-kmax16384`;
  about 113,600 B at `n2816-kmax65536`) and about 96,200 B at `n2304-kmax4096`; computed, not measured
  (`runs/2026-12-29-second-auditor-sizes-summary.txt`, on the PQZ stream's branch). The PQZL forms with C take a
  proof limit of their own under their new ids, 147,456 B at every set; the built ids keep 98,304 B; the largest
  input at that limit is 511,909 B, inside `MAX_INPUT` 524,288 B (SAU-0025). P1 builds it. The core builds that form
at every set; a token admits it only where its release was deployed with the payee cap 8 (SAU-0022, P9). The probes
show, per set, whether eight payees with both auditors need a per-transaction cap above 2^24 regular gas: at
`n2048-kmax1024` the calldata is derived at about 274,000 B against about 261,909 B.
- [ ] **Rows and blocks of every form, with them.** From the same counts, per form and set: randomness groups,
  `R_q`-linear rows, evaluation equations, binary polynomials, exact ℓ2 norm blocks and the witness dimension,
  against what the two implementations hold today (`shape_ok` in the Rust relation; `MAXG`, `NTXQ`, `NTXE`, `NBIN`
  and `NZ` in the C oracle). Those stop below the new forms: at the default set the built limits are three groups,
  304 evaluation equations and 25 norm blocks, and eight payees with both auditors need four, 432 and 35 [derived:
  `⌈8 / S_AUD2⌉`, `16·(3 + 3M)`, `3 + 2G + 3M`]; `n2048-kmax1024` needs eight groups there. Owed: the table, and
  which capacity each form passes first. It is what P1 generates the capacities from.
- [ ] **A read, no build:** no built contract path reaches a stored entry through the pointer mapping after its
  landing (debit, rollover, forced transfer, burn, the regulated layer's hooks), so that an entry with C in a
  mapping of its own breaks none (SAU-0038); a path that does is named for test 1's list. In the PQZ pool, the
  three built consumers of the nullifier record are read against SAU-0033: the built step B and taxed step B
  (kind test), the built link (the recipient field), the spend-log view; and the two built clients that refuse an
  unknown kind or event.
- Gate: Z5 and P8 start when the size probe says which bodies move to linked libraries; where the library moves do
  not fit, the lever (a body module of its own) goes to the owner first. P1 starts on the proof and input sizes; a
  form past a proof or input limit goes to the owner with numbers before P1. No gas figure is a gate: the merged
  payout against 2^24, every row of the taxed pool payout's table over a limit and the step B with C on an opening
  token against 60 M are reported with their figures and their ways to fit, and each of those forms is built at every layer whatever
  the figure (SAU-0061). Ask before the gas runs: other heavy work skews them.

## Every contract task (Z5 to Z9, P8 to P12)

Beside its own rows, each one runs and reports: SAU-0080 row 22 for what it adds (typehashes, selectors, storage
layout rows, link closure, the size gate against `size-baseline/`, old → new); row 1 (no built pin moves; the list
of exceptions is empty); row 23 where it adds an entry, on the regulated kinds too, with one mutant per hook
dropped from the new body. For every body in a linked library, the checks of a library split: storage under
DELEGATECALL, `this`, `msg.sender`, return data, reentrancy guards, the `LinkClosure` release pins. No `fallback()`
routing; every entry declared in the ABI.

**The form the size probe chose** (Task 0; `runs/2026-12-29-second-auditor-probes-summary.txt` on branch
`second-auditor-probes`, `5495bc670`, and in `dev` with the probes' results; both schemes): the writes stand in the twins' modules; the new plain
views, the new statement views and the disclosure check are declared forwarders from the face to a linked
library; no new body module; every face and module stays under its line. With it:

- **Built views move** from their module to a linked library behind a declared forwarder on the face. Each moved
  view gets an equality test: the same selector, the same answer and the same revert through the face, before
  and after. By module:

  | Module | Views |
  |---|---|
  | Q of kinds 4, 5, 12, 13 | `burnStatement`, `transferSingleStatement`, `transferStatement`, `verifyTransferAmount` (both overloads) |
  | Q of kinds 5, 13 | `unshieldUnwrapStatement` |
  | Q or S of kinds 4, 5, 12, 13 (the faces' generator decides) | `disclosureStatement` |
  | O of kinds 4, 5, 12, 13 | `poolDepositHiddenStatement`, `poolLinkStatement`, `poolStepAStatement`, `poolStepBStatement`, `poolWithdrawHiddenStatement`, `poolWithdrawStatement` |
  | O of kinds 12, 13 | `poolPayWithTaxStatement` |
  | R of kinds 12, 13 | `taxStatement`, `confTaxClasses`, `confTaxClass`, `confTaxClassAt`, `confMinAmt`, `confMinAmtAt`, `confFeeFloors`, `confFeeFloorsAt`, `confTaxAccount`, `taxedBlob`, `taxedEntry` |
  | Z of kinds 10, 11 | `taxStatement` |

  `poolNoteInStatement` and `poolRagequitStatement` stay in module O (call T11-1): they need the address of the
  pool's hash library, which no source a face imports may name.

- **The faces of kinds 11 (Zether) and 12 (PQZ) are compiled through via-IR.** The gas pins run on the default
  build and do not move by it; `size-baseline/` moves, old → new, in the commit.
- **The Zether pool libraries leave kind 11's face**: on via-IR they would enter the face's compile unit and do
  not compile there. The pool's bodies move to a layer that module O alone inherits, with hooks to the token; no
  transcript byte changes; a test holds the literal of the Poseidon modulus equal to the library's.
- **Module A reaches the pool library by a direct linked call.** The init's pool part is the hook `_initPool`,
  whose default reverts; module A alone overrides it with the ordinary linked call of the pool library's init, at
  the point where the token library's init ended before. No address or selector is passed as an argument (the
  earlier form that did is not taken), and the token library keeps no DELEGATECALL. Required: every storage write
  of a creation with a pool equal to today's in slot, value and order on kinds 2, 3, 10 and 11; a wrong token
  configuration, a wrong pool configuration and both together revert as today (the probe tried these three pairs
  and no other: the task tries the rest); a test of its own that the hook is reached from module A's `initialize`
  alone and that the default reverts on every other module (the probe held this by reading).
- **The pins it moves**, old → new in the task's commit, each listed in the probe's record: the pool entries' gas
  (44 to 579 more an entry), a creation with a pool (8,305 more), and the public-wrap reserve, 7,866,000 →
  7,877,000 (the wrap's creation measured at 6,301,175, × 1.25, rounded up to 1,000).
- **The link-closure scan learns the stack.** Today it takes the last 20-byte constant before a DELEGATECALL in
  code order, which the new layout makes a constant that never reaches the call, so it flags one site in each of
  the four O modules whose targets are all linked libraries. The scan must follow the stack to each DELEGATECALL
  through the whole control flow and require **every possible target** to be in the closure; an unresolved jump or
  a target that is a run-time value is a refusal. The probe's script does this for the four O modules
  (`runs/second-auditor-probes/delegate_targets.py` on that branch: no unresolved jump, 26, 26, 32 and 32 sites);
  the task brings it into the test for every module and reads the scan to its end again. Positive control: the
  earlier form, whose target was an argument, is refused. Mutant: a target outside the closure on one branch of a
  shared call site.
- **Not measured by the probe:** the size of the library that holds the real bodies (the probe's were
  placeholders); the contract task measures it against its line first.

## Zether stream

### Z1 — `zether-prover`: `Z_TX2` (SAU-0010, SAU-0011)

- [ ] Prover and reference verifier of the transfer with C for `M` from 1 to the built largest, `A` 0 and 1, both
      record modes. The largest `M` the prover admits per record mode is a table: it starts at the built one, takes
      Z4's first figure and is final only with Z6's. Properties: the statement, proof layout and absorb order are the
      spec's; `C_aud2_j` under the leg's `t_j`; `D_aud_j` non-zero in every form; with `A = 0` the state's fields and
      commitments are `O`; the key refusals of SAU-0011; the salt context holds the op tag, `Y_c` and `payId`; the id
      and both op tags are new and the built verifier refuses them, and the reverse.
- [ ] The opening of C's copy (disclosure kind 4): prover and reference verifier, the challenge with its own
  kind byte, so an opening of one kind verifies for no other.
- [ ] The known answers and negatives of the form and of the opening, generated here into
  `smartcontracts/vectors/` by the generator (they are what Z4 and Z10 read).
- Tests: SAU-0080 rows 2 (Zether half), 3, 4, 11 (Zether half, prover side), 17, 18 (salt: one payment in the two
  record modes under one repeated RNG gets two salts; mutant: the op tag left out). Opening mutants: `A1`, `A2` not
  absorbed. Mutants: commitment not absorbed; `t_j` reused across legs; the line E6″ dropped; `Y_c = Y_a` admitted;
  mode tag swapped; E6′_j skipped with `A = 0` (row 17's fixture: `D_aud_j` of another `t`). **Every fixture of a
  wrong randomness point, here and in Z2, Z3 and Z3t, is made by the test-hook prover with the wrong point absorbed
  before the challenge, never by a swap after proving** (a swap fails every line and the mutant survives); "alone" is
  read in the reference verifier, the chain answers one named error.
- Pins: none built moves (row 1).

### Z2 — `zether-prover`: `Z_TX_TAX2` (SAU-0012)

- [ ] The taxed form with one copy on leg 0. Properties: the statement order and lengths of SAU-0012; the rule
  block and the range statements are the built form's for the same inputs (the same predicates, widths, order and
  encoded lengths); the range proofs' bytes are new, since they run on the transcript after the new statement and
  commitments, so they are held against this form's own known answers and never against the built form's; the
  per-leg rule with `A = 0`; legs 1 and 2 carry nothing for C.
- Tests: rows 2, 3, 4 (leg 0's two copies under `t_0` to two keys, nothing for C on legs 1 and 2, `D_aud_0` non-zero
  with `A = 0`), 17 on the taxed form. Mutants: copy placed on leg 1; `A_aud2_0` not absorbed; E6′_0 skipped with `A =
  0`. Vectors and negatives of the form generated here.

### Z3 — `zether-prover`: the pool credit link with C (SAU-0013)

- [ ] The link with `cWa2`, `a6` and the new transcript. Properties: the circuit, its public inputs and proving key
  are untouched (digest pins equal); a link for one C or none verifies for no other; `a4 = O` and its line skipped
  without the state's copy while `a3`, `dWa` stay; the transcript absorbs the entry's statement digest whole and the
  circuit takes it reduced (SAU-0033), a digest `≥ r` among the vectors.
- [ ] C's opening of a pool credit, off chain: the equality proof over `Y_c`, `dWa`, `cWa2 − [v]G` and its check
  against the credit's record (SAU-0050).
- Tests: rows 2, 3 (the pool credit: `cWa2` of another amount fails its line alone, the control accepted), 4 (the two
  copies under the credit's own `t_w`, `dWa` non-zero without the state's copy), 7 (Zether pool half), 11 (pool
  credit), 17. Mutants: `a6` not absorbed; `secondAuditorUA` left out of the transcript; the line `zT·G == a3 + e·dWa`
  skipped when `cWa = O` (row 17's fixture). Vectors and negatives generated here.

### Z3t — `zether-prover`: the pool's taxed credit link with C (SAU-0014)

- [ ] `Z_POOL_OUT_TAX2`: the built taxed link with `cA2_0`, `a7`, L7 and its own transcript. Properties: the circuit,
  its public inputs and keys untouched (digest pins equal); `a7` uses leg 0's nonces and L7 leg 0's responses, so no
  response is added; without the state's copies `cA_0 = O`, `a4_0 = O` and L4_0 skipped while `dA_0`, `a3_0` and L3_0
  stay (the twin's skip of L3 is not kept: L3_0 is checked in both forms), and legs 1 and 2 hold no auditor point;
  `a4_0` absorbed also as `O`, and L7 at L4_0's place plus one with that place's fold weight; the identity refused in
  every point the link needs, `Y_c`, `cA2_0`, `dA_0` and `a7` among them; `Y_c` equal to a leg's key or to `Y_a`
  refused; the statement digest of the context struct with `secondAuditorUA`, whole in the transcript and reduced for
  the circuit; the range proofs as the twin's on this transcript; the builder's key checks before anything is
  encrypted, C's among them.
- [ ] C's opening of a taxed pool credit, off chain (SAU-0050): over `Y_c`, `dA_0`, `cA2_0 − [N]G`.
- Tests: rows 26 and 27 (Zether halves), 4, 17. Mutants: row 26's for Zether, "L3_0 skipped when `cA_0 = O`" among
  them; L7 checked with another leg's response. Vectors and negatives generated here, the transcript rows among them,
  one of the form without the state's copies with its fold weights.

### ZR — Review of the Zether core (before Z4 and the contracts)

- [ ] A fresh Fable agent (not the writer) on Z1 to Z3t following `scaas-review`, then Codex for the cryptography;
  each P0 to P2 verified by a fresh agent before it is fixed; fixes land before Z4 reads the vectors.

### Z4 — L1: Solidity verifiers (SAU-0010 to SAU-0014)

- [ ] One verifier path per form on EIP-2537, each accepting only its id. Property: agrees with Z1 to Z3's reference
  verifier on every vector and negative (row 17). Gas rows measured, old → none (new rows).
- [ ] **The pool's taxed form with C has types of its own** (the core's review, B-9; SAU-0039): the contract's
  structs of that form's credit and of its sigma part are separate from the twin's. The core tells the form from
  its twin by optional fields only; the contract does not copy that, and no struct of the twin gains a member.
- [ ] **Held to the vectors of the core round:** the fold weights of `Z_TX2` and of `Z_TX_TAX2` for both forms,
  and the cancelling-pair negatives. Property: for each form the Solidity fold gives the vector's weights, and
  every cancelling pair is refused; a port that folds with other weights and still accepts the positives is red
  on those rows.
- [ ] **No proof byte is free, by form** (the core's review, notes for Z4). (1) `Z_TX2` has one such check, `A_aud_j = O`,
  where the core's verifier makes it, and no other. (2) `Z_TX_TAX2` requires `A_aud_0 = O`
  on leg 0, and `A_aud`, `A_Daud` and `z_t` all zero on legs 1 and 2. (3) The pool verifiers take the copies'
  presence from the statement's flag and then require the points to agree with it; a port that reads the
  presence from `cWa` or `cA_0` still refuses `dWa = O` or `dA_0 = O` first. Tests: one negative per byte range
  named here, each a valid proof with that range alone changed, refused; the control is the unchanged proof
  accepted. Mutants: each of the three checks dropped, one at a time.
- [ ] **A first figure of the largest `M` per record mode with C**, from the verifier alone. It is not the limit:
  it leaves out the entry's storage and the call path, which Z6 measures.
- Suites: every forge directory at the default set; the size gate.

### Z5 — L2: record, list, stored forms, views (SAU-0034, SAU-0035, SAU-0038)

- [ ] The three Zether records as SAU-0038 gives them, byte for byte, with their lengths: the transfer's `R2`, the
  taxed `R2` with its memo, tax record and envelope data, the pool credit's `R_w2`; the views per scheme (the
  record whole in both record modes, the memo by a view of its own, the paged view of the pool's credits with C).
- [ ] Properties: every stored form of the spec is in a mapping of its own, and the one built record beside them is
  the token's own: a transfer and a taxed payment with C write the origin record (class and flags 0) and the credit
  index as every transfer entry does (SAU-0034, SAU-0038; the payment-from-state round's code in `dev` first), and no
  record of this spec repeats the sender or the counter (the taxed record is two words, without them); the two record
  words and the list entry are written exactly once per landing; the meta word holds the landing's block; the
  reference's word is written for a `payId` that is not 0 and never for 0, and `secondAuditorOf` returns `payId` on
  every form (the taxed ones from their records); no credit index of its own: every credited leg writes the token's
  one index, a payment from a balance its `ref` and a pool payout the nullifier; each built view answers an entry with
  C as SAU-0038 lists it (`entryOrigin` and `taxedEntry` the sender and the counter with `taxClass = 0`, `creditAt`
  the `ref` or the nullifier, the others empty) and reads no new word; the new views return what SAU-0035 and SAU-0038
  list; the layout is appended, no row moves.
- Tests: rows 1, 9 (the block, the origin, the reference: zero and not zero on each form; the storage diff), 15
  (Zether half, `M = 5` named; the built views' answers one by one; the payee's walk of the token's credit index with
  no event, to `ref` or to the nullifier and its kind). The landing tests of rows 9 and 15 run again in Z6 to Z8, once
  each entry exists. Mutants: record word not written; list index off by one; form byte dropped from `R2`; the sender
  or the counter written into a record of this spec; a reader believing `taxClass = 0` without the second-auditor
  words; the reference's word written for 0; an index word missing for one leg; an index of this spec's own written.
- Pins: storage layout gains rows; every built gas pin equal (the list in row 1: none).

### Z6 — L2: the transfer entry and its UA twin (SAU-0001 to SAU-0006, SAU-0030 to SAU-0032)

- [ ] Properties: the checks of SAU-0004 in order before the proof and any state change; the table of SAU-0003 on a
  token of each mode; `A = 0` is an opt-out marked as built, `auditorCheck` 0; the three key sources of step 2; no
  list check on C; `recordMode` bound by the op tag, refused above 1 and full on `COMPACT`; `decoyFee` 0 at
  `M = 1`; relayable with fee 0; direct binding under its own tag; on `mtxSelectors()` and `_uaAllowed`; a named
  auditor or flag with `A = 0` answers the twin's `AuditorForbidden`.
- [ ] **The largest `M` per record mode with C, through the whole path**, by the built limit test's method
  (`test/zether/ZetherGasLimit.t.sol`): direct and through `mtxExecute`, the entry's storage included (the record,
  the reference's word, the credit index), regular gas inside the cap less its margin and regular + state inside
  the block. The result is written back into Z1's table, so the prover admits no payment the chain cannot include,
  and the vectors at the edge are generated again there; before the freeze. A largest `M` below the built one is
  reported to the owner with numbers; the contract's entry accepts every `M` to its built bound and no form is
  removed for it (SAU-0061).
- [ ] **One cap on both sides** (the core's review, A-4). As built in the core the verifier takes up to 16
  recipients in every form, while the prover stops at 14 for the bundle form with both auditors (13 where it is
  relayed with a decoy fee). This task sets the prover's and the reference verifier's cap per form from the
  token's measurement above, the same figure on both; the contract's bound stays the built one. Test: per form,
  the prover makes a proof at the cap and refuses one above it, the reference verifier accepts at it and refuses
  above it. Mutant: the two caps set apart.
- Tests: rows 2, 5, 6, 7 (a relayer and a copier of a pending direct call changing or stripping
  `secondAuditorUA`, `payId` or `recordMode`), 8, 16, 21, 23. Mutants: step 4 skipped for the state's auditor; each
  envelope word (`secondAuditorUA`, `payId`, `recordMode`) unbound, one at a time; `FULL` admitting `A = 0`.
- Suites for a non-PQZ contract change: every forge directory at the default set (the other sets run on CI).

### Z7 — L2: the taxed entry (SAU-0012, SAU-0030)

- [ ] As Z6 on kinds 10 and 11, under the taxed feature; its envelope holds the twin's words and
  `secondAuditorUA`, no `recordMode` (SAU-0031). Tests: rows 2, 5, 6, 7, 8, 23 on the taxed entry; row 15's
  typed record. Mutant: the built taxed view answering a record with C.

### Z8 — L2: the pool's hidden withdraw with C (SAU-0005, SAU-0013, SAU-0033)

- [ ] Properties: `ctx` as SAU-0033 builds the Zether pool's (the EIP-712 digest of the context struct naming C,
  `payId` and `cWa2`, reduced for the circuit, whole in the credit transcript); the state's copy by `auditorMode`,
  read from `cWa` (SAU-0003: `FULL` requires it, `NONE` refuses it, `OPTIONAL` takes both), `dWa` and `cWa2` never
  `O`; the credit record with `cWa2` in its own mapping; the party set of a pool payout (the payee and, with the copy,
  the shared auditor; no payer to compare); the reference's word under the nullifier; the nullifier word's kind 5 (4
  is the taxed withdraw's); no payer and no auditor link for C. Tests: rows 5 (the pool's cases), 7, 8 (the pool's
  three modes, with and without the copy), 9, 19 (the Zether line: kind 5, under which the built recovery reads no
  credit and no taxed record), 23 (the recipient unchecked, as the twin). Mutants: kind 4 written for a payout with C;
  `ctx` without `secondAuditorUA`; the bare `hashStruct` as the public input; the presence read from `dWa`; `OPTIONAL`
  held to `FULL`'s rule.

### Z8t — L2: the pool's taxed payment with C (SAU-0014, SAU-0039)

- [ ] Properties: one declared entry, direct and unsigned, on no allow list, as its twin; the twin's checks in their
  order with SAU-0004 steps 1, 2 and 4 over the payee, the tax account, the fee payee and, with the copies, the shared
  auditor; the copies all or none by `auditorMode`, read from `cA_0`; `cA2_0` and `dA_0` never `O`; nullifier kind 6;
  the credit record and the tax record in store entries of their own, the built taxed views empty for them and the new
  view and page returning them, the page at `poolSpends`'s positions with an empty element for every other kind; each
  credited leg's index word the nullifier; the two record words, the list entry and the event once, under the
  nullifier, `form` 5; the taxed record's flags without the fee bit; the twin's credit seats for the tax account and
  the fee payee, none for C; no gas, block or width condition.
- Tests: rows 5, 7, 8, 9, 23, 26 to 30 (Zether halves). Mutants: row 28's for Zether; `ctx` without `secondAuditorUA`;
  the presence read from `dA_0`.

### Z9 — L2: the new `ZetherDisclosure` (SAU-0050)

- [ ] A new stateless deployment named by the release's `disclosure()`. Properties: the four built kinds byte for
  byte as today on built entries; every kind reads the record words to pick the layout and the record through
  `secondAuditorEntry`; kind 4 on C's copy, `Y_c` taken from the opening and held to the record word, no key
  source read; C's kind on a taxed leg without a copy refused by name; a pool credit has no path, and C's
  off-chain opening of one has the challenge SAU-0050 fixes.
- Tests: rows 11 (the Zether lines: another key refused; the shared key replaced and the old entry still opened),
  15, 17 (the opening kind). Mutants: a key source read in place of the opening's `Y_c`; the leg left out of the
  challenge.

### Z10 — L3: `ua-rs`, `clientkeys` (spec §9 L3, SAU-0040, SAU-0042)

- [ ] Build and sign the three payments; reproduce every digest with a non-zero unbound `relayer` and `feeRecipient`;
  every reader of a Zether entry takes the two second-auditor words as a required input; C's reader with the
  conditions of SAU-0040 and the outcomes of SAU-0042 (the landing's block, the payer from the entry's origin, which
  the reading layer hands as a word of its own and `ua-rs` holds to `ref`, refusing before the key when it is absent
  or gives another `ref`; the reference from state); the payee's read from the token's credit index (a pool payout by
  the nullifier it holds); C's disclosure, whose prover runs the reader's refusals first; the two layers of SAU-0040
  (the reading layer gives raw words and a named location, `ua-rs` reads no chain; C's role check in place of the
  state's auditor's); an `msig` as C: each member checks before it gives its share; the pool recovery takes kinds 5
  and 6, the paged view of the credits with C and the page of the taxed records with C; the taxed pool payment with C
  built and read back (the payer's split memo as the twin's); `clientkeys` equal on every vector.
- Tests: rows 9 (reader side), 10, 12 (signer part), 15 (readers), 20 does not apply (PQZ). Mutants: reader deriving
  the form from a length; reader using its secret before the record check.

- [ ] **Added 2026-12-30 (SAU-0077, SAU-0040's `msig` text, SAU-0080 row 1's one file).** Z10: the raw-words
  reader takes and returns the chain and the token, "as given" for a pool payout; the member's check returns no
  amount; `smartcontracts/vectors/zether/state.json` checked field by field against the file before. Z11: one read
  set per entry, the chain's id asked first, the review's sentence for an `msig` as C. Tests and mutants: SAU-0077's
  and row 10's, each beside its control. P13 and P14 the same for PQZ where the form has the case.

### Z11 — L4: SDK (SAU-0070)

- [ ] **A hidden fee that does not fit** (SAU-0070, owner 2026-12-30): the three cases, fits hidden, fits only
  with a public fee (`HiddenFeeUnfit` with the proposal, the review's visible-fee sentence, built only on a second
  request), fits neither (the named refusal), each with its control, nothing drawn or signed before a refusal; on
  Zether against a test chain whose limit is below the form. The same in P14 for PQZ.
- [ ] One named option on the payments, never filled by the SDK; every row of SAU-0070's refusal table before the
  payer signs and before anything is proved (the fit among them, SAU-0061); the payee's read from state alone; C's
  `list`, `read`, `disclose`; the pool warning text of SAU-0005 returned to the caller before proving, with every
  other statement owed to the payer (C reads every leg; `payId` optional, 0 lands); the option on the pool's taxed
  payment (SAU-0070). Tests: rows 13, 24, 25, 30, 10 through the SDK. Gas rows per chain as data, none in code.

## PQZ stream

### P1 — `pqz-core`: the set constant, ids, ops, statements (SAU-0021, SAU-0025)

- [ ] `S_AUD2` in each `set.toml` (1 / 2 / 2 / 2, accepted by the owner), the ids (the four pool ids only at a set
  that has a pool: the zero constant, no digest row and no form at `n2816-kmax65536`, as its built pool ids), ops 18
  to 22, the ABDLOP codes and the op tags, all generated, the pool's tags one per variant (two for op 20, four for op
  21, op 22's below) with one layout each in the digest rows; `pqz-stmt` encoders and decoders of every form,
  `R_TXS2`'s statement as SAU-0023 writes it, and of C's disclosure (`kind` 3 under the new id only), each codec
  keeping its own refusal names. Properties: no existing constant, id, digest row or vector moves; `(M, A)` read from
  the words before the length; every taxed form generated at every set, at `n2048-kmax1024` with both auditors the two
  `S = 0` forms in two groups (SAU-0024) and the two `S = 1` forms on the opening-only list (SAU-0021), accepted under
  the split id alone; the two tests that take 18 as the unknown op (`stmt`'s pool test, `ffi`'s common test) move to a
  number that stays unknown; every pair of the ids a set generates differs (a test over all pairs). **The contracts'
  `PqzSet.sol` is installed here**, generated with `S_AUD2` (never edited): the gate's `gen_set.py --all --check`
  compares the installed copy, so it is in place before P6 and P7 only checks it; the per-set forge run with it (on
  CI) shows no built pin moved.
- [ ] **Every form, at every set** (SAU-0022, owner 2026-12-29): `R_TXM2` for `M ∈ {1, 2, 4, 8}` with `A` 0 and 1,
  the eight-payee form with both auditors among them. No payee cap in `set.toml`, in the generator or in the core:
  the cap is the contracts' constant (P9). Test: the generator's list of forms holds all eight `(M, A)` at every
  set.
- [ ] **The proof limit of the two new PQZL ids** (SAU-0025, owner 2026-12-29): 147,456 B at every set under
  `PQZL_AUD2_ID` and `PQZL_AUD2_SPLIT_ID`, from the generator, wherever the built per-id limit is read (the codec, the
  two verifiers, the FFI, the precompile plugin's input check, `PqzSet.sol`). Properties: the built PQZL ids keep
  98,304 B and the pool ids their own limit; `MAX_INPUT` does not move; no built vector, digest row or refusal moves.
  Tests: SAU-0025's four (147,456 B inside and 147,457 B refused under each new id; a proof over 98,304 B refused
  under every built PQZL id, with the same bytes passing the bound under the new id as control; the largest input of
  every generated form at the limit inside `MAX_INPUT`, per set). Mutants: the new limit read for a built id; the
  built limit read for a new id.
- [ ] **Op 22's tags, per set** (SAU-0028): the closed list, seven tags at `n2048-kmax1024`, five at `n2304-kmax4096`
  and six at `n2560-kmax16384`, none at a set without a pool; one layout per tag in the digest rows; the statement
  codec of op 22 with its length read from the words; op 22's tags in the built bound test of a pool statement. **The
  opening-only list** is a named list in the generator (SAU-0021): two tags of op 22 and the two `S = 1`, `A = 1`
  forms of `R_TX_TAX2`, all at `n2048-kmax1024`. Tests: the built hint budget test over the new forms and tags,
  holding each to its set's count (a PQZL form `32·S_AUD` with or without the state's copy; a pool tag `32·S_AUD`
  with the state's copy and 64 without, SAU-0021) but the list's entries, which it
  names one by one; a tag or form over the count that is not on the list fails the generator, and so does an entry
  added to the list; the set of generated tags per set equal to SAU-0028's list (a fitting tag added fails it); no tag
  left out for a gas figure.
- [ ] **Capacities, generated.** Every capacity the relations size themselves by (groups, `R_q`-linear rows,
  evaluation equations, binary polynomials, exact norm blocks) is derived from the set's generated forms, the
  largest of them, in the Rust relation and in the C oracle from the one generated source; none is a number
  raised by hand. Test: every generated form at every set is inside every capacity on both sides (a test over the
  generator's list, which fails when a form is added past one), and a shape one past the largest is refused by
  both.
- [ ] **Parameter records, per form and set, before any proof is trusted.** Each new ABDLOP spec gets its two
  records in the set's directory, written by `make.sh` and its scripts as the taxed forms' are (the rule
  "Parameter records" in [§6.1 of the taxed spec](../specs/2026-12-22-pqz-taxed-payment.md)): `e-s1.txt` and
  `e-s0.txt`, for every form of `R_TXM2`, `R_TXS2` and `R_TX_TAX2` at every set that generates it.
  `e_s0_set.py`'s expected relation count becomes the generator's count for the set (it differs at
  `n2048-kmax1024`). Test: a case of `test_gen_set.py` as `tax_records_present`, which fails on a missing line and
  on a failing one (one mutant each). **A form that misses a target at a set goes to the owner with the record's
  numbers**: no generated file is edited and no parameter moves here.
- Tests: rows 1, 2 (codec), 17 (PQZ line), and the two above. The statement vectors of every form are generated
  here. **Pull forward here** every gate-script count the new relations change (relation count, vector lists,
  `negative.json` rows), so the gate reads its final inputs.

### P2 — `pqzl`: `R_TXM2`, `R_TXS2` (SAU-0020, SAU-0022, SAU-0023)

- [ ] Rust production prover, generic and specialised verifiers, wasm32, and the C oracle. Properties: C's row is the
  state's row on `pk_c` at the leg's window; groups of `S_AUD` or `S_AUD2` legs by `A`; hints per group as SAU-0021's
  table; `e2_c` drawn last in the group and, in `R_TXS2`, last from `seed_leg`; the equal-key guard before any
  ciphertext leaves; ciphertexts equal to the built form's only under the same group membership and accepted sampling
  counter (SAU-0022; at `M = 4`, `A = 0` they differ at `n2048-kmax1024` and `n2304-kmax4096`); every form inside P1's
  capacities in Rust and in the C oracle, its two records present and met; **all eight forms `(M, A)` are built,
  proved and verified at every set**, `M = 8` with `A = 1` included, on every backend that proves `M = 8` today.
- Tests: rows 2, 3, 4 (PQZ). Mutants: C's copy at window 0 for every leg; group size `S_AUD` with `A = 1`; the
  equal-key guard off; digits of C's row untied from the payee's. Reports the measured proof and statement bytes of
  every form against task 0's figures and the two limits; a form past a limit returns to the owner. Proof vectors and
  negatives of both relations at the four sets generated here, into the directories the gate's `vectors` and `ffi`
  steps read. **Same class everywhere:** each mutant in Rust, C, wasm32, generic and specialised verifiers.

### P3 — `pqzl`: `R_TX_TAX2` (SAU-0024)

- [ ] The eight built forms each with C on the payee's leg; `S = 1` through the payment group's seed, `e2_c` drawn
  last in that group; every form inside P1's capacities on both sides, its two records present and met. At
  `n2048-kmax1024` with both auditors: `S = 0` in two groups (the payee's leg alone with `v_f`; the tax leg and the
  fee leg under `u_tax`, windows 0 and 1), `S = 1` in its one group. Tests: rows 2, 3, 4 on the taxed forms, the
  two-group forms among them. Mutants: C made a reader of the fee group; the tax leg's copy left at window 1 in the
  two-group form. Its vectors and negatives generated here.

### P4 — `pqzh`: the pool payout's circuit form (SAU-0026)

- [ ] The note-out form with `pk_c`, `v_c`, in both pool hashes; ops 20 and 21; step A's op unchanged. Properties:
  every built pool id refuses it; 48 hints with both auditors, 32 with C alone. Tests: rows 2, 3 (the pool form:
  `v_c` of another amount has no accepting proof, the control accepted), 7 (core half).
  Mutant: the row tying `v_c` to the digits dropped. The pool vectors with C generated here; the measured proof and
  input bytes reported as in P2.

### P4t — `pqzh`: the taxed note-out with C (SAU-0028)

- [ ] The taxed note-out's circuit with `pk_c`, `v_cN` and the row tying it to `d_N`, in every generated shape and
  both pool hashes, under op 22. Properties: every built pool id, the tax pool ids and the ids of ops 20 and 21 refuse
  it and the reverse; groups, windows and hint counts as SAU-0028's tables for every set and `(key class, A, F)`, the
  two opening-only tags of `n2048-kmax1024` among them; in a split shape two `u` and the legs in their order; the rule
  block, the rows L, U, M and F and the sum untouched (the twin's tests pass on the new shapes).
- Tests: rows 26 and 27 (PQZ core halves). Mutants: row 26's for PQZ. The vectors per shape and set generated here;
  the measured proof and input bytes reported as in P2.

### P5 — `pqz-ffi`: encryption, openings, guards, verify (SAU-0023, SAU-0024, SAU-0026, SAU-0050)

- [ ] Properties: every opening of a payment with C under the new labels with the role in the `kek`; C's values as the
  spec's preimages; the two seal guards' fingerprints with C under their own labels, the two-group form's with
  `P(u_tax)`; the builder's refusal of C's opening KEM key equal to the fee payee's; C's check on an opening token as
  SAU-0023 states it (its own part, then the payee's whole holder check, one outcome), with its known answers; the
  taxed sealed reference's `ctx`; the payout's parent seed in full; `SeedReused` on one seed with another C, version
  or KEM key, and at `n2048-kmax1024` on a two-group build with C under a seed a built taxed build with a fee leg
  recorded, and the reverse (SAU-0024); no release build takes caller-supplied coins; verify paths for ops 18 to 22
  and the disclosure kind; for the taxed pool payout `seed_pay` under its own label with C's UA, key and version (and
  KEM key on an opening token), C's opening and check on the payee's group, the guard and the sealed reference of
  SAU-0028. **The precompile path refuses the opening-only tags of op 22** (SAU-0028): it answers the zero word for a
  statement under either, by the tag and not by a length, as it does for the taxed payment's split id; the `OFFCHAIN`
  path verifies them. Written here, before P6: nothing under `ffi` is edited after the gate.
- Tests: rows 2 (an opening, a guard and a sealed reference of one kind refused as the other), 4 (the draw order), 10
  (the opening-token cases, one failure at a time), 18; `opening.json`-style known answers for role 2. The
  precompile's refusal: an honest op 22 input under each opening-only tag is zero on the precompile path and accepted
  on the `OFFCHAIN` path, and the split tag of equal statement length is accepted on the precompile path. Mutants:
  built label kept for role 2; C left out of the fingerprint; the state's copy left out of C's check; an opening-only
  tag served by the precompile path; the refusal made by statement length.

### PR — Review of the PQZ core (before P6 and the contracts)

- [ ] A fresh Fable agent (not the writer) on P1 to P5 following `scaas-review`, then Codex for the cryptography;
  each P0 to P2 verified by a fresh agent before it is fixed. Its fixes are core edits: they land before P6, so the
  gate reads the final tree.

### P6 — The full gate, once (ARCH-POS-0026)

- [ ] On the final core tree after P1 to P5 and PR's fixes: scan the outgoing diff for secrets and read the hits,
  then, on the owner's word, push the commit by explicit SHA to `pqz-gate/<name>` (or run the workflow by hand;
  the fallback is `PQZ_SET=<set> scripts/capped pqz-core/gate.sh`, resuming per step); record the table and URL in
  a `runs/` summary. A post-check: it blocks no merge; a red run is a finding. A run on an older tree is a
  scout. `pqz-vectors --check` and `pqz_kat.py --check` equal on every built file.

### P7 — L1 support, before the calibration (spec §9 L1)

- [ ] What the calibrator needs complete before it can run: ops 18 to 22 in the Nethermind plugin's decoder and its op
  classification (ops 20 to 22 pool ops, as `pqz-stmt` has them from P1), op 5 under `PQZL_AUD2_ID` as a row of its
  own (a price row is keyed by op, id and length), the calibration corpus of the new ops (honest and refused inputs,
  the dearest marked), the ceilings' keys of the new pool rows, and a schedule holding the complete row set with no
  price pinned. Also here: the software path with the same checks and caps (maximal support); the `OFFCHAIN` verdict
  carrying the entry's id, the disclosure's by its kind; `PqzSet.sol` equal to the generated text (P1 installed it).
- Properties: the calibrator's own completeness check passes with the new ops in the schedule; nothing under `pqzl`,
  `pqzh`, `stmt`, `ffi` or the set parameters is edited here (such an edit belongs to P1 to P5, before P6). Tests: row
  2 at the verifier and through the software path; in the plugin, the two opening-only tags of op 22 answer zero as
  the built op 16 forms under the split id do, their corpus rows marked refused.

### PC — Calibration of ops 18 to 22 and of op 5 under the new id (CTR-PQZ-0011)

- [ ] After P7, on the owner's word and with no other load on the machine: the verify cost of each new row (ops 18 to
  22, op 5 under `PQZL_AUD2_ID`) at the four sets by the built calibration method, the pool rows only where the set
  has a pool, giving the price rows P7p pins. No price is pinned from an estimate.

### P7p — L1: the price pins, after the calibration

- [ ] The measured prices of ops 18 to 22 and of op 5 under `PQZL_AUD2_ID` in the price table and in the plugin's
  schedule rows, old → none (new rows). Suites: every forge directory at all four sets (`script/pqz/at-set.sh`), on CI
  where it runs them.

### PH — The proof's hash on `OFFCHAIN` tokens (CTR-PQZ-0082, SAU-0076), before P8

Ruled 2026-12-30. The PQZ entries with C are not written yet, so P8 to P12 write them once with this rule; PH itself
is the built entries and the token's setting. Properties and tests only; the task's writer fixes the faces.
**What PH waits for:** nothing of this plan. Its contract items change no core, no proof and no price, so they need
neither the Zether stream nor P1 to P7p nor the calibration, and may start at once; the pool landing plan's items wait
for them. Only the lines for P8 to P14 below wait for their own tasks.

- [ ] **L2, the setting** (CTR-PQZ-0082 point 1): a named field of the token's creation config, default the whole
  proof, written by `init` only, read by a view, no writer after. Tests: the four `init` refusals with a control
  each; `setProofStore` to `LOG` refused on a `HASH` token and accepted on a `PROOF` token, direct and relayed; the
  layout and config-encoding pins old → new.
- [ ] **L2, a `PROOF` token of the `OFFCHAIN` mode** refuses an empty proof by its own name, the signatures made over
  the empty hash so that nothing else refuses.
- [ ] **L2, the built entries** (point 2): every proof-carrying entry of kinds 4, 5, 12 and 13, the pool's and the
  taxed ones included, on a `HASH` token lands with an empty `proof` and with the proof, refuses a carried proof of another hash, a zero hash
  and a hash the holder did not sign, each by its name beside a landing control; unchanged on a `PROOF` token (an empty proof
  still refused); no entry added, no typehash moved (the pins), every entry relayable at fee 0.
- [ ] **L2, the hash in state** (CTR-PQZ-0083): every proof landing of kinds 4, 5, 12 and 13 leaves the hash where a
  view returns it from a key the party holds, on a `PRECOMPILE` token, an `OFFCHAIN` `PROOF` token and a `HASH` token
  with and without the bytes, by one code path with no branch on the mode or the setting; the link's `proofHash` on
  every token, its verifier epoch `OFFCHAIN` only; the debit record's field stays 0 or 1; every gas pin that moves,
  the verifier's `REST` figures among them, old → new per set; a form that comes near 2^24 or the block limit reported with its numbers, no ceiling raised. P8 to P12 write the
  word in the entries with C too. A reader of a pool payout takes the nullifier from the end of the payout's blob
  (PFS-0003, kind 2) and reads the word by the keyed views, never by a walk of the spend pages: tested from the blob's
  bytes alone, main and fee blob; P13 and P14 read it so.
- [ ] **Size:** the faces before and after through the size gate, old → new in the commit; a move to the linked
  library first if a face grows over its line.
- [ ] **Mutants** through `scripts/mutant_guard.py`: the comparison of a carried proof's hash removed; `PqzProofMissing` removed; the hash word skipped when
  the bytes are carried, and on a `PRECOMPILE` token; a hash written into another operation's record (step B's or op 17's
  into `Spend`, step 1's into `Deposit`), each beside its one-writer assertion; the `LOG` refusal removed at `init` and at the setter; the state write dropped.
- [ ] **P8 to P12** carry the same four tests per entry with C (SAU-0076), and P11, P11t the byte count of each pool
  payout's transaction on a `HASH` token, logged in the run's summary beside 131,072 B: a figure, no assertion on a
  chain's limit (the spec's wording).
- [ ] **The creation path** (CTR-PQZ-0082 point 6): every encoder of a creation, old → new with its pin, and the
  operators' note.
- [ ] **P13** (L3): the setting as a named input from the token's first storage word; the review's sentence on a `HASH` token, the holder's kept proof of its last debit per account;
  no signed byte changes (the vectors show it).
- [ ] **P14** (L4): PQP-0171's eight points with its tests (the repair proposed and signed once, its two named
  states, the read-back at a final block; `kept` shown; the second hand-over), the sentence of the three accepted exposures in the creation's review and
  in the signing review where they apply; **C2:** the console's review of a creation shows them.
- [ ] **N1:** the job's required `proof_hash`, its optional `proof` and the refusals (job-api, "A `HASH` token's job"); a note for operators.
- [ ] **V1:** VS-0081's three points with its tests: the full store still signs, the flood between verdict and
  landing, the shares, the second hand-over; the metric and the sizing rule in the node's ops page.
- [ ] **X1:** the vectors' `HASH` rows, generated, read by every client; **X2:** the wizard's field and sentence, the
  catalogue's column, a `HASH` gas row beside every `OFFCHAIN` row (measured only on the owner's word).
- [ ] **C1, C2:** the setting shown and the review's sentence passed through; no rule of their own.

### P8 — L2: record, list, stored forms, views (SAU-0034, SAU-0035, SAU-0038)

- [ ] As Z5 for PQZ (the meta word's block, the reference's word; the payer and its counter in the blob's origin
  alone; no credit index: a payee has its pending slot): the blob layouts per form with the count byte's top bit and
  the origin before it (the token's own, from the payment-from-state round), in the op blob and in a taxed payment's
  second blob; the entry pointer in a mapping of its own; a tail reader of its own; `rOf` untouched and never called
  on such a blob; the views of SAU-0038, the taxed one naming the fee blob; form 3's two blobs byte for byte with
  their lengths, its two-group layout at `n2048-kmax1024` (`other`, the `split` flag) among them, the taxed record of
  one word under `ref` whose flags every reader of a taxed entry takes; the page `poolSecondAuditorSpends` at
  `poolSpends`'s positions; the op blob's address and C's key version returned by `secondAuditorOf`.
- Tests: rows 1, 9, 15 (PQZ half: one payee with C alone named; from a pending slot alone the payee, the tax account's
  holder, the fee payee and a pool payout's payee reach `ref` through the origin and then the words, and the state's
  auditor of a pool payout from the nullifier record's `outBlob`; a stored length one byte short and one long, and a
  taxed flag flipped, refused; no built form's blob has the top bit). The landing tests run again in P9 to P11, once
  each entry exists. Mutants: top bit not set; key version of C not last; built view reaching the new mapping; the
  origin left out of the fee blob; the sender or the counter written into a word of this spec; `split` flipped; the
  reference's word written for 0.

### P9 — L2: the transfer entry (SAU-0030 to SAU-0032, SAU-0027)

- [ ] One entry for tokens with and without the opening. Properties: as Z6 where it applies, and: the auth struct
  of its own, `PqzAuth` and its pins unmoved; key class, scope and version of C (`SecondAuditorKeyMissing`,
  `SecondAuditorKeyMoved`); `KeyReused` over every key and C; the split fields required on an opening token
  (`M = 1`) and refused elsewhere; three openings bound by what the payer signs; `OpUnsupported` for several payees
  on an opening token, before any field is looked at; a named auditor or flag with `A = 0` answers the twin's
  `AuditorForbidden`.
- [ ] **The payee cap with both auditors** (SAU-0022). Properties: an immutable of the implementation, given at the
  release's deployment and checked there to be 1, 2, 4 or 8 (a named revert otherwise); no source constant, nothing
  in `PqzSet.sol`; a declared view gives it; the entry refuses a larger `M` with `A = 1` by its own named error with
  `(m, cap)` before a key is loaded or a proof verified; `A = 0` is not capped; the value reaches the entry's body
  as an argument, so no linked library's or body module's code hash depends on it. Tests and mutants: SAU-0022's.
  **If the immutable does not fit** the release pins or the link closure as built (the read of them says it does:
  the verifier's precompile and proof system are implementation immutables already), stop and report it: the
  fallback is a compile-time constant, which is Fable's to write into the spec first.
- Tests: rows 2, 5, 6, 7, 8, 16, 21, 23. Mutants: version check dropped; split fields accepted on a `PRECOMPILE`
  token; each new word of the auth struct (`secondAuditorUA`, `secondAuditorKeyVersion`, `payId`, `recordMode`) left
  out of the signed struct or the binding, one at a time.

- [ ] **Added 2026-12-30 ([SAU-0078](../specs/2026-12-27-second-auditor.md#SAU-0078)).** P9: the bound as one
  contract constant; a transfer with C longer than it stored in two blobs at a group boundary, the second pointer
  and the `split` bit written only then; the offset guard in `_credit`, `_debit` and the pool's equals (a blob over the bound is the built `SSTORE2.write`'s refusal, no new code);
  the views for a split entry; the layout pin's new rows; the gas rows of the split form and any built pin the guard
  moves, old → new per set. P13 and P14: the readers, the recovery and the restore of a split payment. Tests and
  mutants: SAU-0078's, each negative beside its control.

### P10 — L2: the taxed entry (SAU-0024, SAU-0030, SAU-0031)

- [ ] As P9 on kinds 12 and 13 with `PqzTaxSecondAuditorAuth`; the taxed records in their own mapping; the second
  group's `u` of the two-group form in a named field of its own, empty in every other form and the fee group's field
  empty in that one (`BadPayload`); an `S = 1` form refused on a token without the opening by its id. Tests: rows 2,
  5, 6, 7, 8, 13 (the form over the block refused by name), 23; P9's one-word mutants on the taxed struct's two new
  words (`secondAuditorUA`, `secondAuditorKeyVersion`: it has no `recordMode`, and `payId` is the block's).

### P11 — L2: the pool entries (SAU-0005, SAU-0026, SAU-0033)

- [ ] Merged payout, step A, step B with C. Properties: `ctx` names C and `payId` on the merged payout and step A, and
  C's version where the payee's is named; step B names neither C nor `payId` and takes both from what step A fixed;
  step A with C verifies under op 9 and the built pool id, the merged payout and step B under the new one; a `payId`
  that is not 0 written once, at step A, under the payout's `ref`, and returned after step B; the state's copy carried
  on `FULL` and `OPTIONAL` and absent on `NONE` alone; the party set of a pool payout (SAU-0004); `openingsHash` over
  three openings; step A's record in its own mapping, no record word, list entry or `SecondAuditorNamed` until step B,
  while the record, its view and event 7 name C; step B's versions current, `KeyReused` at step B, nothing consumed on
  a refusal; the nullifier record's kinds 4 and 5 and the spend events 7 to 9 of SAU-0033; the built step B and taxed
  step B answer `PoolStepAUnknown` on kind 4 with their code and gas pins equal; step A with C writes the payout's
  recipient into the nullifier record so the built link pays it unchanged, and step B with C waits for the link; the
  nullifier record's other fields as the built step A's, `feeRecipient` included; a declared page of the step-A
  records with C at the spend log's positions, and the keyed view by nullifier; with a reference the record's word
  `entryRef`, written only then, through which the page returns `payId` (SAU-0033: row 9's storage diff is five there,
  four elsewhere; the layout pin gains its row; step A's gas pin with a reference old → new); `outBlob` and its epoch written as
  built; the merged form is built with them, whatever its figure against 2^24 (SAU-0061).
- Tests: rows 5 (the pool's cases), 7, 8 (the PQZ pool's modes), 9, 19, 23 (step B open under pause, as the twin).
  Mutants: the reference dropped between the steps; `entryRef` written for a reference of 0; step B taking C from calldata; `openingsHash` over two openings;
  step A writing C's list; step A with C writing kind 3; the recipient, and the fee recipient, not written to the
  nullifier record, one at a time; step B with C not waiting for the link.

### P11t — L2: the pool's taxed step B with C (SAU-0028, SAU-0039)

- [ ] Properties: one declared entry, direct and unsigned, open under pause as its twin; it consumes a step-A record
  made with C (kind 4) and nothing else, once, after the link where the token has it; C and `payId` come from that
  record and from no calldata; both versions current, the keys pairwise distinct over the payee, the tax account, the
  fee payee, the epoch's auditor and C, a refusal consuming nothing; the shape taken from the token's key class, set,
  `A` and `F`, an opening-only tag taken only with the token's opening flag on (`OpUnsupported()` otherwise); a field
  of its own for a split shape's second `u`, the fee group's field used by its own shape alone, an unused field
  `BadPayload`; the stored form per shape byte for byte, the split shapes' second blob among them; the taxed record
  with its flags; the two record words, the list entry and the event at this step, `form` 5; spend event 10; the built
  step B and taxed step B unchanged in code and gas; no gas, block or width condition.
- Tests: rows 5, 7, 8, 9, 19, 23, 26 to 30 (PQZ contract halves). Mutants: row 28's for PQZ; `openingsHash` without
  C's opening; the unsplit shape taken by a registry-key token at `n2048-kmax1024`.

### P12 — L2: the disclosure of an entry with C (SAU-0050)

- [ ] The token's twin disclosure entries, declared in the ABI, the built views answering an entry with C as
  unknown. Properties: kinds 0 to 2 on an entry with C under the built relations, ids, tags and prices, read by
  the entry's layout; kind 2 only with `stateCopy = 1`; kind 3 on `R_DR` with its own op tag and the new id; group
  and window of every kind from the entry's group size (`S_AUD2` when `stateCopy = 1`); `pk_c` at the recorded
  version from the registry; C's kind on a taxed leg without a copy refused `NoSecondAuditorCopy`; on an opening
  token `SENDER_S` alone, as built; on an `OFFCHAIN` token the verdict's id by the kind (the token's own for kinds
  0 to 2, `secondAuditorPsid()` for kind 3); kind 3 priced by its own row.
- Tests: row 11 (the PQZ lines), 14 (the verdict's id, each refused under the other). Mutants: window taken with
  `S_AUD` when `stateCopy = 1`; the built leg finder used on an entry with C; the token's own id passed for
  kind 3.

### P13 — L3: `ua-rs`, `clientkeys`, the other readers (spec §9 L3, SAU-0040, SAU-0042)

- [ ] As Z10 for PQZ, and: a reader that starts from a blob (a pending slot, the nullifier record's `outBlob`) takes
  its origin and from it `ref`, then the words and the entry, and refuses a blob its `ref`'s entry does not name
  (SAU-0038); on an opening token C's reader uses no PQZ secret, runs its own part and then the payee's whole holder
  check (the state's copy and opening with `A = 1`; the payment group on a taxed payment) and returns one
  `unreadable`, every role under the labels of an entry with C; on the excepted class it returns `ProofUnavailable`
  without a proof that verifies against the statement rebuilt from state, only the validity bound and the binding word
  (on ops 20 to 22 the pool's `ctx`) coming with the proof, taking the proof from the source SAU-0040's table names
  and waiting for no event where there is none; an unparsable credit stays unrolled and unmarked; every `ua-*` that
  reads a tail refuses the new count byte until it knows the form; the taxed pool payout with C built in both steps
  and read back in every shape; the pool recovery and the SDK's scan take kinds 4 and 5 and events 7 to 10 and read
  the step-A record with C through the page, by the read set SAU-0038 states for those events, never by the keyed view
  with a nullifier of the wallet's own (a wallet restored from its seed between the steps proves step B, the taxed one with the `payId` the page gives; a payer and a
  non-payer make the same reads, row 29), and a build that does not know them refuses the page (row 19); the state's
  auditor's reader of a pool payout reaches the words from the nullifier record's `outBlob`; on PQZ an `msig` as C
  reads through the operator's wallet.
- Tests: rows 9 (reader side), 10, 15, 20 (every cell of the source table). Mutants: the state's copy left out of C's
  check; a statement word of the state's taken from the source; the reader trusting a blob's `ref` without the entry's
  own blob; the built label used for role 1 on an entry with C; secret used before the record check; the excepted
  class acting without the proof; skip-marking an unparsable credit.

### P14 — L4: SDK (SAU-0070)

- [ ] As Z11 for PQZ, with the key-registration hint of SAU-0027 and the excepted-class warning. Also row 24's PQZ
  statements: the tax leg on an opening token, the excepted class, the proof needed from the payer or spender wherever
  nothing is logged; the payee's read reports on an opening token whether C's copy and opening are the seed's; the
  option on the pool's taxed payout, both steps planned before the first; before any step A with C the fit of both
  ways out of the record, the refusal when none fits, the confirmation's sentence when one does, and the review's line
  on a step A without a reference (SAU-0070); an opening-only form refused for a token without the opening; **the
  payee cap with both auditors read from the token's view** (SAU-0022), never from a chain list or a chain profile,
  a larger `M` refused by the entry's name before a proof with the cap and the sentence that a larger payment is
  several payments, nothing split by the SDK itself. Tests: rows 13, 24, 25, 30, 10, and SAU-0022's SDK cases (a
  token whose view says 4 and one whose view says 8).

## Common tasks

### N1 — Node (SAU-0072)

- [ ] One `typed.rs` row per relayable entry and kind with the equal rows in `guard.rs`, `mtxSelectors`, `_uaAllowed`
  and `selector_audit/`, both directions; job JSON in named fields, unknown fields and hex forms refused; the final
  refusals of SAU-0004 end a job at once, no other job reported `dead` while valid; the pool rows as the pool's, the
  taxed pool payout's as its twin's, admission included; the index aid, which takes the two second-auditor words
  before it reads an entry and refuses without them; a job the chain cannot include refused `TX_EXCEEDS_CHAIN_LIMIT`;
  a PQZ transfer job with both auditors over the token's payee cap refused by the entry's name, the cap read from
  the token's view at the job's intake and never from the node's configuration (SAU-0022; test: views 4 and 8).
  The node never chooses C and never decrypts. Tests: rows 12, 13 (the node's fit refusal, per chain profile), 15 (the
  index as a reader: words not supplied, refused), and each JSON refusal by its name (an unknown field, a hex form,
  `recordMode` on the taxed job). Suites: `cargo test`, clippy, the e2e. Note for operators on the job shape.
- [ ] **Open (D-3 of the node's review, 2027-01-01): two e2e on a chain.** A pool payout with C and a taxed payment with C, each from
  the job to the entry's row in the index, when their fixtures exist. Today the e2e runs the transfer with C alone.

### V1 — Verifier service (SAU-0073)

- [ ] One request-map row per entry in the classes SAU-0073 names, step A with C among them (op 9, the built pool id,
  its own `ctx` struct) and the taxed step B with C (op 22, its statement rebuilt from the step-A record made with C,
  every key of it checked); the new statement lengths accepted and every other refused; an opening-only form or tag
  refused for a token whose opening flag is off; C's key at its version checked; subject role 4 for C's disclosure
  with its kinds; the disclosure of an entry with C through the twin entries, kinds 0 to 2 under the token's id and
  kind 3 under `secondAuditorPsid()`; every read of an entry takes the two second-auditor words first; the contract's
  refusal names. Tests: rows 14, 15 (the service as a reader); a verdict of a built id refused at the new entry and
  the reverse. Mutants: role 4 accepted on a built entry; kind 3 accepted for role 3.

### X1 — Vectors and reproducers (SAU-0074)

- [ ] The core vectors are generated in the core tasks (Z1 to Z3t; P1 to P5, before P6), never here: a file the gate
  reads that is written after P6 restarts it. X1 holds what the contracts fix, in two parts (Zether, PQZ), after the
  contract tasks and before Z10 and P13: typed structs with a non-zero unbound `relayer` and `feeRecipient`, in a file
  of their own beside `typed_ops.json` (which stays byte-identical), with the `clientkeys` digest builders of these
  structs the generator imports (built here, not in Z10 or P13), stored layouts with the built readers' refusal,
  disclosure rows as stored, the pool's kinds and events (PQZ 4, 5 and 7 to 10; Zether's nullifier kinds 5 and 6), the
  taxed pool payout's stored layouts per shape, C's Zether opening with its `Y_c`. Read by every language; editing one
  reproducer alone is a defect. Test: every generator's `--check` on old and new files (row 1); no file under the
  gate's vector directories changes.

### X2 — Deploy, catalogue, gas rows, on-chain run (SAU-0074, SAU-0061)

- [ ] The factory's catalogue versions, the new `ZetherDisclosure`, explorer verification of every contract and child,
  one measured gas row per entry and form, the deploy gas of every new module and library against the block and the
  2^24 cap, the fit refusals per chain profile (row 13). Link closure and environment pins before the freeze. A
  deploy-script change runs the node e2e deploy before the merge. The on-chain run (`matrix.sh`) with entries of every
  form. **Which deployment has which payee cap** (SAU-0022): the deploy script takes the value as a named
  variable, default 4, and refuses any but 1, 2, 4 and 8 before it sends; the deploy record of each release names
  the value, checked against the view of a token of that release after the deploy; a release with another value is
  a new catalogue version, verified on the explorer with its constructor arguments.

### X3 — Documents

- [ ] Component docs (`docs/contracts/`, `docs/node/`, `docs/clients/`) gain the built rules with BUILT only where
  code and tests exist; the feature table; the decision entry's status; operators' note. `docs_check check`,
  `paths`, `test_docs_check`.

### R1 — The payment request's field (L3, L4; SAU-0071)

- [ ] The optional field `second_auditor` under a type of its own. Properties: a request without it signs and verifies
  as today, byte for byte; a request with it is refused by a reader of the built type and read by the new one; the SDK
  pre-selects that C and returns it with the statements owed to the payer; a payer that declines pays without C or not
  at all. Tests: row 31 (the request). Mutants: the field folded into the built type; C taken from a request the payer
  was not shown.

### C1 — L6: CLI and bindings, per scheme (SAU-0071)

- [ ] One command per SDK call that takes or returns C; the binding rows; the signer wrappers. Properties as SAU-0071
  states them. How each command takes its inputs: `--second-auditor` a public UA on the command line; C's key from the
  profile; a `salt` from the invoice file or standard input, never a flag; a proof for the excepted class from a file,
  bounded; no secret, seed, opening or view key on a command line or in a log; the PQZ transfer's command shows the
  token's payee cap with both auditors, as the SDK read it, and prints the SDK's refusal of a larger `M` with its
  sentence (SAU-0022); the binding rows carry the cap as a field of what the SDK returns. Tests: row 31 (CLI and
  bindings).
  Mutants: a secret accepted as a flag's value; C filled from the profile; C's `read` making a request after its
  outcome. After `capped dotnet`, `dotnet build-server shutdown`.
- [ ] **Open from X1: two readers the bindings of `ua-rs` lack** (C, C++, C#, Go, Python, Dart): C's own read of an entry
  (`read_second_auditor` in `ua-rs`) and the payee's pool credit (`pool_recover`). Their `call` reads the token's
  auditor's rows of `zether/state_second_auditor.json` only. Test: each binding reads the file's other rows too.

### C2 — L5 and L7 (SAU-0071)

- [ ] `pqchat-core` hands on a request with the field unchanged; `scaas-tui` and `scaas-app` show C, its key version,
  whether a request named it and the statements of SAU-0040 before the confirm, and the payee's view shows the C a
  payment named. Tests: row 31 (the clients). Mutant: C pre-filled without a request shown.

### F — Not built in this round

- The other families: with their confidential kinds, bottom-up (spec §10).

## The round's end

- [ ] First the review: fresh agents per stream following `scaas-review` (one area per layer touched, cross-layer,
  cryptography, adversarial), then Codex for the cryptography; findings verified before they are fixed. A fix in
  the cores restarts P6; ZR and PR exist so that none is expected here.
- [ ] Then, on the tree with those fixes, `ci-full` dispatched by hand on the branch; locally only what CI does
  not run (Docker and Synapse e2e, opt-in anvil tests, the PQZ gate of P6 if it was not run on CI).
- [ ] Format check over every language; secret scan of the outgoing diff; push only on the owner's word.

## What goes to the owner

The spec's open questions are answered (owner 2026-12-27 and 2026-12-29, spec §14). What remains is numbers, each
before the freeze. Items 3 to 6 are reports: every form is built at every layer whatever its figure; a row over a limit
comes with its ways to fit, their saving and their cost, for the owner to take one; the SDK's and the node's refusal
by name, before proving, is the last resort on a chain where none serves (SAU-0061). No task waits
for them.

1. The push for P6 and the calibration PC (ask first: no other load on the machine).
2. Size: the lever after the probe, where library moves do not fit.
3. The merged pool payout with C against 2^24: its measured figure. It is built beside the two-step payout either
   way.
4. The taxed payment on an opening token with both auditors against 60 M: its measured figure. It is built, and
   refused by name at run time where the chain's block is too small.
5. The taxed pool payout with C: every row of SAU-0060's table over a limit, with its measured figure; the step B with
   C on an opening token against 60 M; the opening-only list at `n2048-kmax1024` (80 hints in one group, a controller
   call outside the accepted count).
6. Zether's largest `M` with C, after Z6.
7. Any form past a proof limit (98,304 B under a built id, 147,456 B under the two new PQZL ids,
   `MAX_PROOF_PQZH` in the pool) or `MAX_INPUT`: none by task 0's computed sizes; P2's and P3's measured proofs
   confirm it.
