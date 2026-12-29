### CTR-UA-0058 — A later generation may carry a predecessor's single-key kind verify-only, declared in the kind word
- old: — · status: current · owner: yes · date: 2026-11-19 · normative: contracts/accounts.md#CTR-UA-0058 · superseded-by: —

**Rule.** (Summary; the normative text is [accounts.md](../contracts/accounts.md#CTR-UA-0058).) A later `UARegistry` may carry verify-only a single-key kind a predecessor enables (eligible with its edge-class list and vectors; ML-DSA in this build; never `msig`, `0x0142`, `0x0121`), declared by bits 224 (`verifyOnly`) and 225 (`keyForm`) of the kind word, every reader masking; the constructor requires `verifyOnly ⇔ predecessor.kindHome(kind) != 0`, `KEY_FORM()` equal to bit 225, form 1 only where the home's verifier has no precompile, `PRECOMPILE() ≠ 0`, the PQZ debit check where `0x0142` is on the line; `txGasCap` an immutable constructor argument, `verifyBudget ≤ txGasCap < 2^64`.
**Status.** BUILT on EVM (branch `multi-gen-verify`): `d2f6b6c32` (`txGasCap`), `9ebf6931c` (flags, constructor rules), `de05b0789` (`MldsaVerifyOnly44` / `65` / `87`), `0812a0467` (the PQZ debit check). UNAUDITED.
**Why.** Ethereum has no PQ precompile today; without this a gen-1 UA of a PQ kind could never use one accepted later, only a new kind version (new id, re-registration, assets moved). No admin key and no mutable table: a later generation is a new immutable deployment and each token release chooses its registry.
**Cost if wrong.** A verify-only verifier that accepts a forgery authorizes as any holder of that kind in every consumer bound to its generation (no registry state changes: CTR-UA-0059); a laxer precompile after a client upgrade is the same row (CTR-UA-0064's re-run probe).
**Source.** spec `superpowers/specs/2026-11-19-registry-verify-only-kinds.md` revision 4; the owner's rulings under [CTR-UA-0058](../contracts/accounts.md#CTR-UA-0058).

**Owner rulings of the round (spec §0).**

**0.1 Option (b) (2026-11-19, revision 1)**

The question: Ethereum has no PQ precompile today (EIP-8051, 8052 and 8355 are drafts). If one is accepted later, how does
SCaaS use it? Today a verifier's path is fixed at deploy by a probe, the verifier is immutable, and a generation 2 may enable
only kinds whose kind **and** keyHash group gen 1 does not enable ([accounts.md §1.8](../contracts/accounts.md#registry)
"Generations", T-REG-4). So a gen-1 UA of a PQ kind could never use a later precompile; only a new kind version (a new UA
id, re-registration, assets moved) would.

The owner chose option **(b)**, with the spec written next and a Fable review after it. Option (b): **a gen-2 registry may
re-enable a kind that gen 1 enables, for verification only**, with its own (new) verifier, e.g. one that calls a precompile
that did not exist when gen 1 was deployed. Registration, the record, the key pointer, the keyHash group and every key write
stay with gen 1 (no second record, no second owner of the group, no re-registration: the UA id is unchanged). Token
implementations released later (factory catalogue) that point to gen 2 verify gen-1 UAs of that kind through gen 2's
verifier; existing tokens keep gen 1. No admin key, no mutable verifier table: gen 2 is a new immutable deployment, and each
token release chooses its registry.

**0.2 Rulings on the review of revision 1 (owner 2026-11-19)**

The owner approved the review's positions and the spec's proposals as proposed; on the probe of Draft addresses: **the
middle way**, as proposed; on "only two generations" against "N generations": **option (b)**, N generations, in revision 2;
on the depth cap: **16 generations**.

| # | Topic | Ruling | Where |
|---|---|---|---|
| V1 | Verify-only kinds | a later generation may carry a kind a predecessor enables as verify-only, with its own verifier | **owner** (b); §2 |
| V2 | Writes | registration, record, key pointer, keyHash group, every key write stay with the generation that holds them | **owner** (b); §3 |
| V3 | Who uses it | releases that bind the later generation; existing tokens keep theirs | **owner** (b); §10 |
| V4 | Mutability | none: a new immutable deployment, no admin, no table | **owner** (b); [CTR-UA-0015](../contracts/accounts.md#CTR-UA-0015) |
| R1 (Q11, F1) | How a release binds gen 2 | relax "one registry per factory": the factory's env checks accept the router's registry **or** a registry whose `predecessor()` is the router's registry, same `chainUid`, `generation() == 2`, checked in code, no admin key; the statement of [admin-not-owner §13.4](../superpowers/specs/2026-11-10-admin-not-owner.md) changes on landing (§15). Generalised by R10 to a bounded walk of the predecessor chain | **owner**; §10 |
| R2 (F2) | Who authenticates writes | one rule: **every write is authenticated by the generation that holds the record**: a gen-1 record's `setPqzKey` / `setPqzScopedKey` and any other write go to gen 1; a gen-1 `msig` holder's derived members `via(_pred())`; §13 corrected. Revision 3: the target is `holderOf` (W1, W2 below), and the rule reads "every signature-authenticated write" (N14) | **owner**; §3, §4 |
| R3 (F5) | Key form | an explicit key-form bit per verify-only kind, checked in the constructor; only key forms the verifier can **derive per call** within its gas cap are allowed; no cache in gen 2 ("gen 2 writes nothing"); a form that cannot be derived per call makes the kind ineligible; the deploy refuses the impossible combination by name. Revision 3: reading the holder's existing ML-DSA cache (key form `1`) is allowed too (P1, §0.3) | **owner**; §2, §6 |
| R4 (Q10, F6) | Fallback | when gen 2's verifier gives **no answer** (no code at the precompile, revert, out of gas), gen 2 falls back to gen 1's verdict; **never** when it answers 0 (invalid). A relayer forcing out-of-gas only gains gen 1's (sound) path at more gas: stated and bounded | **owner**; §5 |
| R5 (Q7, F15) | Strictness | gen 2 is **never laxer** than gen 1; a difference found by the equivalence tests or the deploy probe goes to the owner with its rows (no automatic refusal, no automatic acceptance); equivalence is defined modulo gas (F3) | **owner**; §7 |
| R6 (Q1, F7) | Gen-1 `msig` | gen-1 `msig` records stay on gen 1's verifiers; the reason is that a registered gen-1 `msig` cannot register in gen 2 (`UAAlreadyRegistered` via `_kindOf`) | **owner**; §4 |
| R7 (Q2, F10) | Sibling verify-only generation | none. A gen 2 deployed after a qualifying precompile exists enables the verify-only kinds in the same deploy. The case "a gen 2 deployed for new kinds before the precompile" was left to a later gen-3 design; R10 now covers it (§11) | **owner**; §9, §11 |
| R8 (Q3 – Q6, Q8, Q9) | As proposed, with the review's additions | Q3 `KindConfig.verifyOnly` + the key-form bit; Q4 `UAVerifyOnly`, `verifyOnly(kind)`, and `expandedKeyOf` forwarded (F12); Q5 every single-key kind, each eligible only with its own edge-class list and vectors, ML-DSA first; Q6 a Final EIP address or the chain profile's own precompile; Q8 `ua_registries` validated on chain, order carries no meaning, plus F9's node rules; Q9 SDK verify rows keyed by chain, registry address and kind, the verify path a column | **owner**; §2, §3, §6, §12 |
| R9 | Probe of Draft addresses (the middle way) | `script/pq_verifiers.py` (gen 1's ML-DSA verifiers today, and gen 2's) probes by default only Final EIP addresses and the precompiles the chain profile declares as the chain's own (`0x…5caa…` on the SCaaS chains). A Draft address (EIP-8355's `0x12` / `0x13` / `0x14`) is probed only when the chain profile sets an explicit flag, confirmed by the owner per chain and recorded in the deploy book, and then with a fuller probe: the valid row, a flipped row and the edge-class vectors | **owner**; §9 |
| R10 | N generations | a registry takes as predecessor the chain's **latest** generation (any n ≥ 1) and is generation n + 1; one registry code serves every generation; lookups walk back to the generation that holds the record, under a fixed depth cap; R2 generalises to N; a generation may re-enable as verify-only a kind any predecessor enables; keyHash groups stay with the generation that first enabled them, checked across the whole chain; a sibling generation (Q2) is unnecessary; the factory binding becomes a bounded walk to the router's registry; node `ua_registries` the ordered chain, validated on chain | **owner**; §11 |
| R11 | Depth cap | the line of generations is capped at **16**: a deploy of generation 17 is refused by name | **owner**; §11 |

**0.3 Rulings on the fix-check of revision 2 (owner 2026-11-19)**

The owner approved the fix-check's two decisions and its positions, all as proposed.

| # | Topic | Ruling | Where |
|---|---|---|---|
| W1 (N1, severity P1) | Member signatures on writes | option (b): member signatures on **write** paths (the registration PoP, `acceptMembership`, `updateMsig`, `setPqzKey` / `setPqzScopedKey` of an `msig`, any signature-authenticated write) are verified by `holderOf(member)`, the generation holding that member's record, never by a verify-only verifier; verify-only runs only on consumer entries. The gas cost is stated (writes pay the holder's path; the treasury example ≈ 2 × 5.95 M), and `msigBound` counts that path against 2^24 (refuse or flag an `msig` whose write path cannot fit, numbers to the owner per [ARCH-POS-0018](ARCH-POS-0018.md)). Test: an accept-all stand-in verifier against each write | **owner**; §3, §4, §14 |
| W2 (N6) | PQZ host over N generations | do **not** accept that later-generation UAs can never hold a PQZ key. Redesign the PQZ host for N generations: a later generation may host the PQZ attachment of its **own** records (enable `0x0142` for them); the `pqz-mlwe` keyHash group uniqueness is checked across the whole line (walk); the spec states the rule per position (`_pqzHost`, `_host`, `_away`, `_scopedFrom`, `_pqzRecord`, `pqzKeyLatest`, `_kemHash`, the per-kind lists and decoys), with three-generation tests, and marks what changes in today's A5-I1 rule | **owner**; §11.2 (`CTR-UA-0071`) |
| W3 (N7 i) | Views on every generation | gen 1 carries the new views (`holderOf` returning the kind too, `kindHome`, `verifierOf`, a forwarding `expandedKeyOf`) from now (pre-freeze; the SCaaS testnet redeploys at its next reset); every generation's constructor probes them on its predecessors | **owner**; §11.3 (`CTR-UA-0072`) |
| W4 (N7 ii) | Frozen interface | the walked selectors are listed and pinned as a frozen interface | **owner**; §11.3 |
| W5 (N7 iii) | Trust in predecessors | every generation trusts its predecessors fully; the deploy compares every address and code hash on the walk with the deploy book; `GEN_NOT_LATEST` can be overridden only with the owner's confirmation recorded in the book | **owner**; §9, §11.3 |
| P1 | Key form `1` | accepted: reading the holder's existing ML-DSA expanded-key cache, with the fix-check's conditions: byte-level layout equality or a counted transform, as an equivalence class of §7; N8 (the home's verifier decides the impossible combination); the F13 wording | **owner**; §2, §4, §6, §7 |
| P2 | Three-state answer | accepted: fallback on any revert of the verifier call, never on word 0, with N5: the verifier owns the mapping of its precompile to {1, 0, `PqNoAnswer`} | **owner**; §5 |
| P3 | `_slotCap` and the fallback | accepted: `verifyBudget` counts the normal path, **plus a hard bound** per N1: the fallback and the write path must fit one 2^24 transaction | **owner**; §4, §5 |
| P4 | Factory clone-hash check | accepted: `smartKeyCloneHash()` of the env's registry equals the router's; cost stated: the `SmartKeyAccount` implementation is frozen for the factory's line | **owner**; §10 |
| P5 | Views and the native-space shortcut | accepted, with `holderOf` returning the kind, the views in the frozen list, the shortcut on `kindOf`, `holderOf` and `isRegistered`, and a test that no registration stores a native-space id | **owner**; §11 |
| P6 | Names | accepted, with `GEN2_KEY_FORM_IMPOSSIBLE` renamed generation-neutral: **`GEN_KEY_FORM_IMPOSSIBLE`** | **owner**; §2, §16 |

Every other finding (N2 – N5, N8 – N16) is applied as the fix-check states it (**follows**); a detail it leaves open is a
**proposal** in §16. The rules `CTR-UA-0058` … `-72` below write these rulings out.

**0.4 Rulings on the fix-check of revision 3 (owner 2026-11-19)**

The owner on revision 3's proposals P7 – P14, through the controller's proposal to take them with the fix-check's
positions: all 8 approved as proposed. On P9: such `msig`s are refused at registration. On the per-transaction cap: agreed,
as proposed. On M2 and M9: both approved as proposed.

| # | Topic | Ruling | Where |
|---|---|---|---|
| P7 | The PQZ home | the home rule of §11.2 (a record's PQZ home is the oldest generation from its holder to the reader that enables `0x0142`; every PQZ view by §11.2's one rule) and A5-I1's changes (1) – (4), with the fix-check's M1 (the write flag reaches `_single`), M4 (one walk returns `(holder, kind, pqzHome)`), M5 (one `0x0142` list per enabling generation, the SDK concatenates) and M9 (below) | **owner**; §3, §11.1, §11.2 |
| P8 | The `pqz-mlwe` residual | accepted with the corrected text of M3: not A1-I1's class; a duplicate needs the secret key; the reader-side rule exists on chain. **If a `PqzCore` property relies on one key per UA, the reader-side rule is taken instead** | **owner**; §11.2 Residual |
| P9 | The hard bound | an `msig` whose write path cannot fit the per-transaction cap is **refused at registration and at `updateMsig`** (not at the write), with the existing named errors `UAKeyData(0x0120)` and `UAMsigSlots(n)`. It is a structure bound, not a disabled kind under [ARCH-POS-0018](ARCH-POS-0018.md) | **owner**; §4 |
| P10 | Hold on the group kinds' verify-only path | as proposed: hold, ≈ 0.2 M more on that path | **owner**; §5 |
| P11 | Verify-only verifiers without a working precompile | as proposed: refused by the registry constructor and the deploy; no Solidity-only verify-only verifier | **owner**; §2 |
| P12 | Single-key registrations | as proposed: no line walk for `UAAlreadyRegistered` and the group's `UAKeyInUse`; this rests on the constructor's "kind and group only here", so on the predecessors' `kindHome` answers (W5's trust) | **owner**; §11.1 |
| P13 | The frozen interface's pin | as proposed: `RegistryWalkInterfaceIsPinned` pins the full signatures with return types, their selectors and the list's hash; with M8's additions (error selectors, `UASig` / `MemberSig` encodings, verifier getters, the hold formula, `expandedKeyOf`'s pointer form) | **owner**; §11.3 |
| P14 | Names | as proposed: view `pqzHomeOf` (a view over the one walk, M4), test `RegistryWalkInterfaceIsPinned`, deploy refusals `GEN_VERIFY_ONLY_NO_PRECOMPILE` and `GEN_WALK_MISMATCH`, helpers `_capOf` and `_registrable` | **owner**; §2, §9, §11 |
| X1 | Per-transaction cap | the registry takes the chain's per-transaction gas cap as an **immutable constructor parameter** (`txGasCap`) from the deploy book, not a hard-coded 2^24; the deploy script probes it off chain (e.g. `eth_estimateGas` / `eth_call` above 2^24; no opcode exposes EIP-7825's cap); every bound (P9, M2, M10, the fallback and write bounds) uses it; a raised cap later is a new generation | **owner**; §4, §9 |
| M2 | The consumer's reserve and the PQZ debit | accepted as a stated limit: on a chain without an ML-DSA precompile, an `msig` with two ML-DSA members cannot hold a PQZ key (fallback worst + `PQZ_DEBIT_MIN_GAS` > the cap); such a registration (`msig` + PQZ key) is refused like P9; the bound uses the fallback worst for consumer paths: `w` of `_msigDebit` is the fallback worst, a reserve is stated for the consumer's operation, and "never for good" is narrowed to the registry's check | **owner**; §3, §4, §5, §13 |
| M9 | `0x0142` in later generations | the deploy enables `0x0142` in every later generation whenever a predecessor enables it; omitting it is refused by name and can be overridden only with the owner's confirmation recorded in the book | **owner**; §9, §11.2 |

The fix-check's M1, M3 – M8 and M10 are applied as it states them (**follows**; M1, M3, M4, M5 and M8 also through P7, P8,
P13 and P14 above).

The owner on revision 4's own proposals P15 – P20 and on the controller's proposal for the walk's library (Y1): all
approved as proposed (2026-11-19).

| # | Topic | Ruling | Where |
|---|---|---|---|
| P15 | Names | constants `UA_CONSUMER_RESERVE_GAS`, `MSIG_REGISTER_GAS`, `PQZ_KEY_WRITE_GAS` (values measured by the round, pinned old → new); deploy refusals `GEN_PQZ_OMITTED` (M9), `GEN_PQZ_DEBIT_BOUND <kind>` (M10 d), `GEN_TX_CAP_UNKNOWN`, `GEN_TX_CAP_MISMATCH` (X1); view `txGasCap()` | **owner**; §2, §4, §9 |
| P16 | Where M10 (d)'s check runs | in the constructor (`UAConfig(kind)`) and first in the deploy by name, only where `0x0142` is on the line; the kind stays served by its home | **owner**; §2, §9 |
| P17 | `txGasCap`'s constructor bounds | `verifyBudget ≤ txGasCap < 2^64`, else `UAConfig(0)`; no relation to a predecessor's value is required (each generation's bounds use its own) | **owner**; §2 |
| P18 | The cap probe | `eth_call` at `2^24` and `2^24 + 1` through the node list under strict majority, then a binary search up to the block gas limit where `2^24 + 1` is accepted; the rows in the book; no cap found ⇒ `GEN_TX_CAP_UNKNOWN` until the owner sets the value in the book | **owner**; §9 |
| P19 | Decoys over concatenated lists | the SDK draws decoys by distinct key hash, so a key held by two UAs (§11.2 residual) counts once | **owner**; §11.2, §12 |
| P20 | The explicit gas limit of a verify-only verifier's precompile call (M7) | the precompile's worst cost for the kind's largest input, measured on the chain's client, a constant of the verifier (part of its init code, so of its CREATE2 address) and covered by its cap | **owner**; §5 |
| Y1 | Where the walk lives | the generation walk's **logic** (`holderOf`'s recursion and `pqzHome` fill, `kindHome`, the forwarding readers' target choice, the constructor-time line checks that can run in a library) lives in `UARegistryCoreLib` (≈ 20 KB of room after `bls-multi`'s split), not in `UARegistry` (≈ 2 KB of room). `UARegistry` keeps thin views (`holderOf`, `kindHome`, `verifierOf`, `pqzHomeOf`, the forwarding readers) that DELEGATECALL into the library walk through `_libView` / `_lib`, as today's library readers and writers do. The frozen interface is unchanged: its selectors stay on the registry | **owner**; §9 Size, §11.1, §14 |

**Owner rulings on the plan (2026-11-19, all approved as proposed).** C1 `txGasCap` is the constructor's argument right after `verifyBudget_`; C2 the runs folder `smartcontracts/evm/runs/<round-start-date>-multi-gen-verify/`; C3 the round gate runs every forge directory at all four sets (`PqzStateLib` changes); C4 the three ML-DSA verify-only verifiers in one file `src/ua/MlDsaVerifyOnly.sol` with a shared base; C5 the Draft probe flag a field of the chain's row in `chain-uids.json`, the owner's confirmation a book field; C6 the client libraries check the registration target from a `kindHome` value the caller passes, only scaas-sdk reads it from the chain; C7 writes (Task 4) before the consumer path (Task 5). Open: the plan's C8 (the consumer path reads the walk by a static self-call; the spec's P21, the owner's open question; see CTR-UA-0070).

Controller calls (owner auto-run 2026-11-19, not owner rulings): `verifierOf` reads the local word in `UARegistry` (smaller than a library stub); the constructor takes any single-key kind verify-only and the ML-DSA-only eligibility of this build is the deploy's (`53d4ad79d`); every dispatch-only gas pin the contract tasks moved is re-pinned once in the gas task, old → new.

**Review (Fable, 2026-11-20, at `0d9a64022`; controller calls, owner auto-run 2026-11-19).** P0 0, P1 0, P2 5 (all fixed:
`6546768be` an inner `msig` held elsewhere bounded on its holder's path; `4984efa8c` the verify-only verifier bound to its rows
(`GEN_VERIFY_ONLY_UNBOUND`), the differential's ok required (`GEN_DIFFERENTIAL_MISSING`), its cap over 2 x `CALL_GAS`
(`GEN_VERIFY_ONLY_CAP`), no sibling over an older book (`GEN_NOT_LATEST`); `ed2537302` the node's `registerMsig` without a line
target). P3 fixed: P3-5 `lineReaches` in the frozen list (`001f11c08`; owner 2026-11-20: approved, see CTR-UA-0072), P3-6 the tx-cap probe's error classes (`869ee608c`), P3-7,
P3-8, P3-9, P3-10 docs. P3 deferred, each with its reason:
- P3-1 (the fallback's nested 63/64 holds not counted in the hard and debit bounds, ≈ 3–5 % of the holder's cap): the fix moves
  every hard-bound and debit boundary row and pin, and it is only justified by an at-the-bound fallback run through a consumer
  with exactly `txGasCap`, a harness that does not exist yet; worked by hand, no admitted structure fails; that measured test
  comes first, before the freeze.
- P3-2 (M1's mutant equivalent): no entry reaches `_single` with a verify-only word for a record held elsewhere (every entry
  appends `_cfg(0)` = 0 for it), so `uint160(cfg) == 0` and `!_registrable(cfg)` agree on every reachable input; the guard
  stays as defence in depth, and a harness feeding `_single` an unreachable word would test the harness, not the registry.
- P3-3 (three walks per verify-only member): gas only and already inside the measured `LINE_HOP_GAS`; removing two walks
  changes the registry-to-library call shape and every pin this round measured, and `UARegistry` has 120 B of room.
- P3-4 (scoped PQZ views without the holder fallback): no line this build can deploy reaches the case (a later generation
  carries `0x0142` only where a predecessor enables it, and ordinary new kinds are not built in the later-generation mode),
  and nothing is lost (the holder sets a new scoped key); the holder fallback and its §11.2 (d) test go with the next
  registry round.

<a id="tx-cap-raise"></a>
Change (owner 2026-12-19; owner: yes; nothing to build): **a chain that raises its per-transaction gas cap takes a new registry generation, when it is needed**: X1 above stands. `txGasCap` stays an immutable of `UARegistry`. A registry already deployed keeps the cap it was deployed with, and so do the tokens bound to it: they go on refusing an `msig`, a PQZ key holder or an `OFFCHAIN` verifier over the old cap, while calls the contracts do not bound by `txGasCap` (a ragequit, for example) follow the chain's own limit. A later generation declares the new cap and new token releases bind to it; registered ids stay valid through the line. A deploy never declares a cap the chain does not have yet: the registry would admit keys that cannot be used, and could lock what they receive.
**Deferred, to be considered before the contract freeze; not decided, not specified:** a registry that raises its own `txGasCap` by a permissionless call, upward only, when the gas left in that same transaction is above the stored cap. It would serve tokens already deployed and would change X1.
