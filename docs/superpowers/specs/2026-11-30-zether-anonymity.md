# Zether anonymity: a design modelled on Privacy Pools for classical Zether tokens — overview

**Status:** SPECIFIED. L0 is built and merged; L2 on EVM is built on branch `zether-pool-l2` (its plan's Tasks 1–27 and 35;
[zether.md §23](../../contracts/zether.md#23-anonymity-pool-zetherpool)); nothing else here is built; the spike it rests on is research code, **UNAUDITED**, with an insecure test
SRS. Written 2026-11-30 on branch `zether-anonymity` from the owner's rulings in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md) and its Change of 2026-11-30 (on branch `pqz-anonymity`), ARCH-POS-0033 (gas
under EIP-8037, on branch `gas-8037`), the NET-EVM-0006 Change of 2026-11-30 (EIP-2537 on every EVM target), the research
note [2026-11-28-zether-anonymity.md](../../research/2026-11-28-zether-anonymity.md) with its §11 spike, the spike's code
(`clients/zether-prover/research/anonymity/`, `smartcontracts/evm/test/research/zether-anonymity/`), its runs
(`runs/2026-11-30-zether-anonymity-*`) and its review (areas F, A, E; every row resolved, owner answers on E-2).
Revised the same day by the fix round of this spec's own review (areas F, A, E; cited as "spec review X-n", the spike's
review as "review X-n"), and again by a second fix round after its focused re-review (cited as "spec review R-n") and the
owner's answers of 2026-11-30, then by the fix round of a Codex review of the whole spec (cited as "Codex ALL-n") and
the fix round of its re-review (cited as "Codex RR-n"). Revised 2026-12-02 for the owner's watch-only ruling (§1
ruling 14: three key tiers, option O4 of the watch-only research note).
Zether ≠ PQZ: this is classical Zether anonymity only; PQZ anonymity is a separate design with
its own spec, which takes the shared payment KEM record from ZAP-0054 here.

Rule ids `ZAP-<n>` are this spec's; each normative point carries one. Figures: **[measured]** forge 1.9.0
`isolate = true` at `be015aada` (`runs/2026-11-30-zether-anonymity-summary.txt`) or the file named; **[cited]** from the
source named; **[estimate]** arithmetic over those. A point the rulings do not settle is a **controller call** (§16).

**Split by layer** (owner 2026-12-01): this file is the overview; each layer has a file of its own, built and reviewed
on its own, bottom-up (ZAP-0071). Rule ids and section numbers are unchanged across the files; a section split between
files keeps its number in each, and `§n` names the section in the file §0's table gives. "Pool" below names the on-chain
objects of the token property (`zetherPool`, its entries, state and views), not the feature. Every `ZAP-n` rule now
has its anchor.

## 0. Layer coverage and build order (SPECIFIED)

<a id="ZAP-0071"></a>**ZAP-0071 — Layers, their files and the build order** (owner 2026-12-01,
[ARCH-POS-0022](../../review.md#ARCH-POS-0022)'s layer coverage, its layer order corrected the same day: the mathematics is
below the contract). Every layer the design reaches has its file, or its PLANNED or N/A reason in the table below; each
layer file opens with its interface to the layer below and what it offers the layer above. **Layers, bottom-up:** L0
core mathematics (`zether-prover`: the circuits, the Σ links, the transcripts, Poseidon, the setup and the key
generator, prove, the vectors); L1 verification: EIP-2537 on the chain, no new precompile and no verifier service (no
file; the Solidity verifiers and key libraries are the contract's); L2 the contract; L3 `ua-rs` and the other signers;
L4 the SDK; L5 the app cores; L6 the CLI and the bindings; L7 the clients; the node a side service. **Build order (b)**
(owner 2026-12-01, replacing (a)): each layer built once the layer below is merged and reviewed clean, and none while
its file is missing: L0, then the contract with its verifying-key libraries and proof-carrying tests from the start,
then `ua-rs`, the SDK, the app cores, the CLI and bindings, the clients. The GovernanceRouter's exclusion op ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md))
lands before or with the contract layer. The node is built in its own round ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md));
the vectors (ZAP-0079) and operations (ZAP-0080) cross every layer.

**The layers** (one picture, one table; colours by spec status, the second line the review status):

```mermaid
flowchart BT
    X["`Cross-layer: vectors + clientkeys (ZAP-0079); operations: deploy, catalogue, gas rows (ZAP-0080)
    not reviewed`"]
    L0["`L0 core mathematics: -core.md
    round 1 fixed, re-review pending`"]
    L1["`L1 verification: EIP-2537 and 0x0f, no file
    nothing to review`"]
    L2["`L2 contract: -contract.md
    round 1 fixed, re-review pending`"]
    L3["`L3 ua-rs: -ua-rs.md
    not reviewed`"]
    L4["`L4 SDK: -sdk.md
    not reviewed`"]
    L5["`L5 app cores: -app.md
    not reviewed`"]
    L6["`L6 CLI and bindings: -cli-bindings.md
    not reviewed`"]
    L7["`L7 clients: -clients.md
    not reviewed`"]
    N["`node, side service: ZAP-0057, ZAP-0058
    not reviewed`"]
    L2 -->|built on| L1
    L2 -->|built on| L0
    L3 -->|built on| L2
    L4 -->|built on| L3
    L5 -->|built on| L4
    L6 -->|built on| L4
    L7 -->|built on| L6
    N -.->|relays to| L2
    X -.- L0 & L2 & L3 & L4 & L5 & L6 & L7
    subgraph Legend
        S1[SPECIFIED]
        S2[FRAME]
        S3[PLANNED]
    end
    classDef specified fill:#d8f0dc,stroke:#2e7d32,color:#000
    classDef frame fill:#fff3c4,stroke:#b58900,color:#000
    classDef planned fill:#f6d5d5,stroke:#b71c1c,color:#000
    class L0,L1,L2,L3,L4,X,S1 specified
    class L5,L6,L7,S2 frame
    class N,S3 planned
```

| Layer | File | Sections, rule ids | Spec status | Depends on | Build when | Review status |
|---|---|---|---|---|---|---|
| L0 core mathematics (`zether-prover`) | [core](2026-11-30-zether-anonymity-core.md) | §6, §7, §8, §20: ZAP-0027 … ZAP-0043, ZAP-0064, ZAP-0065, ZAP-0067, ZAP-0068, ZAP-0070, ZAP-0073 | SPECIFIED | — | first | round 1 fixed, re-review pending |
| L1 verification | — | ruling 12, ZAP-0037 | no file: EIP-2537 on the chain, no precompile of ours and no verifier service; the design adds `0x0f` to the precompiles Zether uses, checked at creation | — | — | nothing to review |
| L2 contract: EVM | [contract](2026-11-30-zether-anonymity-contract.md) | §3, §4, §5, §9, §10, §13 part, §19: ZAP-0001 … ZAP-0026, ZAP-0044 … ZAP-0048, ZAP-0054, ZAP-0055, ZAP-0061 … ZAP-0063, ZAP-0066, ZAP-0069, ZAP-0072, ZAP-0084, ZAP-0085 | SPECIFIED | L0 (keys, circuits), EIP-2537; the router op of [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md) | L0 merged, the router op with it | round 1 fixed (`e03758e49`), re-review pending |
| L2 contract: other families | [ZAP-0072](2026-11-30-zether-anonymity-contract.md#ZAP-0072) | ZAP-0072 | PLANNED: Soroban with `zether-soroban`; the other families not surveyed yet, each aims at classical Zether and this pool ([ARCH-POS-0040](../../decisions/ARCH-POS-0040.md)) | — | that round | — |
| L3 `ua-rs` and the other signers | [ua-rs](2026-11-30-zether-anonymity-ua-rs.md) | §13 part, §21: ZAP-0053, ZAP-0074 … ZAP-0076, ZAP-0087 | BUILT on branch `zether-pool-l3-build` (L3 plan Tasks 1-26), UNAUDITED | L2 (structs), L0 (prove) | L2 merged | the build's review (L3 plan Task 28) pending |
| L4 SDK | [sdk](2026-11-30-zether-anonymity-sdk.md) | §12 part, §13 part, §22: ZAP-0052, ZAP-0056, ZAP-0059, ZAP-0060, ZAP-0077, ZAP-0078 | SPECIFIED | L3, L2 (views), node | L3 merged | not reviewed |
| L5 app cores | [app](2026-11-30-zether-anonymity-app.md) | §23 part: ZAP-0081, ZAP-0096, ZAP-0097, ZAP-0099 | §23.3's test BUILT (2026-12-27, branch `pools-l5`), the rest SPECIFIED (2026-12-08); [request transport](2026-11-30-zether-anonymity-app.md#ZAP-0081) SPECIFIED (2026-12-16) | L4 | L4 merged | not reviewed |
| L6 CLI and bindings | [cli-bindings](2026-11-30-zether-anonymity-cli-bindings.md) | §23 part: ZAP-0082, ZAP-0086 | BUILT on branch `zether-pool-l6-c`, UNAUDITED (the web build with the pool PLANNED; open points listed) | L4 | L4 merged | not reviewed |
| L7 clients (scaas-app, TUI) | [clients](2026-11-30-zether-anonymity-clients.md) | §23 part: ZAP-0083 | SPECIFIED (2026-12-08; the frame's rules, open points listed) | L6, L3 (display) | L6 merged | not reviewed |
| node (side service) | [node](2026-12-08-zether-anonymity-node.md) (ZAP-0088 … ZAP-0095, 2026-12-08; ZAP-0120, owner 2026-12-13); §13 here | ZAP-0057, ZAP-0058 | SPECIFIED as a requirement and in the node's rules ([NODE-JOB-0030](../../node/job-api.md#NODE-JOB-0030)); ZAP-0058 PLANNED | L2 | its own round | not reviewed |
| cross-layer: vectors + `clientkeys` | §14 here | ZAP-0079 | SPECIFIED | every layer | with each layer | not reviewed |
| cross-layer: operations (deploy, catalogue, gas rows) | §18 here | ZAP-0080 | SPECIFIED | every layer | with each layer | not reviewed |

## 1. Rulings this spec follows (owner; not reopened)

From ARCH-POS-0031 (2026-11-29) and its Change (2026-11-30), as they bind Zether anonymity:

1. A pool is a **token property fixed at creation**, on the classical Zether kinds; Zether and PQZ anonymity designs are separate.
2. **Hidden amounts from the start:** the first spec carries the hidden-amount deposit Z-a (a Zether transfer to a NUMS
   sink, a commit-carrying proof, a Σ link). **Public deposits are an option, off by default**, fixed denominations only.
3. Z-a's proof system is chosen at creation: **commit-and-prove PLONK / KZG on the withdraw's reference string, the
   default**, or **LegoGroth16** with its own phase-2 ceremony over a large enough phase 1; the Σ link is the same.
   CP-PLONK is the one built now; LegoGroth16 is PLANNED, not built in the L0 round, and a creation naming it fails
   closed until its build round (owner 2026-12-06, ARCH-POS-0031's Change; ZAP-0002, ZAP-0043).
4. The withdraw proof is **PLONK / KZG over BLS12-381**; its reference string is the **EIP-4844 KZG transcript of 2^15 G1
   powers as published, with no contribution of ours** (owner 2026-12-06, ARCH-POS-0031's Change; ZAP-0041; a contribution
   stays an option for a later release); a circuit over 2^15 needs a new ceremony.
5. **Withdraw authority is the zero-knowledge proof of the spend secret alone** (owner 2026-12-02, ruling 14's Q2, was
   "of `nk`"), no UA signature; deposit and ragequit are signed by
   the depositor UA; the context word binds recipient, amount, relayer and fee.
6. **Pool sink:** a NUMS point, no known secret, never rolled or spent, its credits kept in state; it is not a UA.
7. **Auditor link** (deposit ↔ withdraw, `label` encrypted to the auditor key and proven): a creation option, off by
   default.
8. **Delivery records stay in contract state**, wrapped to a **separate payment KEM key version** of the recipient UA.
9. **Regulated kinds may enable the property, in any association mode** (owner 2026-12-01, changing the earlier
   "`CHAIN_DERIVED` mandatory"; `CHAIN_DERIVED` requires `ragequitMode = CREATOR`, ZAP-0002). `FORCE` does not reach value in the pool
   (accepted). The issuer excludes a label by a governance call with a non-zero `ref`; ragequit stays open; a frozen
   depositor ragequits to its own account, where the value stays frozen.
10. **Tree depth 32, the last 30 roots accepted.** Association-set provider optional, off by default. Ragequit always
    available.
11. **Ragequit, two values at creation:** default, a withdraw's change note keeps the spender as owner (`owner2 = a`) and
    a deposit made for another owner has no ragequit (a stated limit; on a ragequit by the depositor alone: the note's
    owner and the depositor can ragequit together, ZAP-0022, ZAP-0046); option, the depositor may also ragequit a note it
    created for another owner with its signature and the opening, without the owner's `nk`, the nullifier from the
    creator's per-note secret, the leaf index and a per-pool constant, so a ragequit and a withdraw of one note publish
    the same nullifier; **a note may be passed on once only** (a note made by an in-pool transfer keeps its owner), so
    every note stays ragequittable by its depositor.
12. **EIP-2537 is required on every EVM target**; there is no software Zether verify on EVM. Z-1ofN and a software
    BLS12-381 verify are out of scope.
13. **This spec's answers** (owner 2026-11-30, ARCH-POS-0031's Change, "Zether pool spec answers"): state in the token,
    the pool bodies and Poseidon in linked external libraries (§17 Q1); the hidden-amount withdraw in the same release
    (Q2); the payment KEM record defined once, here (ZAP-0054, Q3); a forged withdraw proof's blast radius `totalShielded`
    accepted, no on-chain bound or rate limit (Q4); under `PAUSE` the ragequit stays open and its payout skips the
    receiver check, a CTR-GOV-0017 addition (ZAP-0022); neither `PAUSE` nor bit 5 `FREEZE` is required on a pool token of
    kinds 10 / 11 (revised; without `FREEZE` no exclusion, without `PAUSE` an exclusion can be delayed), exclusion runs
    after a pause, no batch exclusion (ZAP-0002, ZAP-0025); the hidden-amount entries carry an explicit Σ proof of knowledge of the
    commitment's opening from the start (ZAP-0067).
14. **Watch-only: three key tiers** (owner 2026-12-02, ARCH-POS-0031 Change; option O4 of
    [2026-12-02-pool-watch-only.md](../../research/2026-12-02-pool-watch-only.md)): an **incoming view key** (sees the
    notes delivered to the UA's addresses, issues payment requests; under `LINEAGE` it sees no withdraw), a **full view
    key** (also every withdraw, change and hidden amount; cannot withdraw) and the **spend key** (withdraw authority)
    (read with controller call 118 of the PQZ anonymity spec's §17 and the owner's option a of 2026-12-02: each tier's
    material is ZAP-0028's; any inference from it plus public chain data and the deliveries and openings it can decrypt
    is possible, and the spec claims nothing further). The key chain `ask →
    ak → o → a_k` (ZAP-0028) adds two `hash2` to every withdraw circuit and the `LINEAGE` ragequit (≈ 390 gates
    [estimate]; all 16 withdraw circuits stay under 2^14, ZAP-0034); the tiers, their derivations and the export are
    ZAP-0053 and ZAP-0087; the SDK's scans by tier ZAP-0078. The owner's answers to the note's questions, as proposed: (Q2)
    ruling 5 reads "the proof of the spend secret"; (Q3) a Zether view key is per token (as `nk` is); (Q4) a view key
    proves nothing, only the spend key proves (read with call 118: the view API refuses proving; a `CREATOR` ragequit
    proof needs only a note's opening and lands only with the depositor's authorization); (Q5) no change to CTR-ZTH-0030's derivation: a view key does not see an own
    hidden deposit's amount beyond what the chain gives; (Q6) no key version in the view branch; (Q7) no proof-based
    per-note disclosure. **Under `CREATOR` the incoming key sees the received lines** (owner 2026-12-02, a stated
    limit, no mechanism; review F-1): it carries the payment KEM seeds, so it opens each delivery and holds each
    received note's `ρ`, which under `CREATOR` gives the note's nullifier, its change secret `ρ′ = hash2(RHO, ρ, 0)`
    and `wMemo`'s mask (ZAP-0033, ZAP-0064); the key so sees the withdraws, change values and hidden amounts of every line
    the UA received, to the line's end (the creator's view); only the UA's own deposits stay hidden from it (read with
    call 118 and option a, as above). A note delivered with `passed = 0` has its withdraw's change under `ρ′_free`
    (ZAP-0033), and the SDK's scan reports such a delivery as unpassed (ZAP-0078; controller call 110, Codex L0 C-2); read
    with controller call 141 of the PQZ anonymity spec's §17, §11's known-disclosures list states each case as an
    unconditional upper bound (Codex T-4, U-7; Fable F11-2, controller call 154). The key's capabilities are its handle's (ZAP-0087): `o` and the address seed
    issue addresses, the KEM seeds open deliveries, and the spend key's `ask` is the spend secret no withdraw is proved
    without (controller call 112, Codex L0 C-4; read with call 118: the view API's refusal to prove is a handle
    restriction).
    **Per-version incoming keys** (owner 2026-12-02, option 1 of review Z-1; owner: yes): the payment KEM keys are per
    UA and version, not per token, so a view key's KEM seeds open deliveries on every token under the same versions;
    `d_k` (`k ≥ 1`) now derives from `ivkSeed_v`, the incoming branch of the payment KEM version the address is issued
    under, and the KEM keys from one root per UA (ZAP-0054's path). Two incoming keys: the shared one (the root
    `ivkSeed` and the KEM root: every version of the exporting seed, later ones included (controller call 70; review
    R3-X-4), so it, and the full key with it, opens the UA's
    deliveries on every Zether pool token, a stated limit) and a per-version one (`ivkSeed_v` and that version's KEM
    seed: only the tokens that use it). A per-token incoming key is the user's choice: the wallet dedicates a payment
    KEM version to the token (one `setPaymentKemKey`) and issues the token's requests under it (ZAP-0087); otherwise
    every token shares a version. The registry shows how many versions a UA has, never which token uses which, except
    through a published request, which names its token and version (review R3-X-4). No
    circuit, contract or delivery-record change. On another Zether pool token the shared and the full key see value,
    label, `k` and `ρ`, and on a `CREATOR` token, through that `ρ` and the record's leaf position, those lines'
    withdraws, changes and hidden amounts (review R2-Z-5). **Late dedication** (owner 2026-12-02; owner: yes; a stated
    limit): when the wallet dedicates a payment KEM version to a token that has already received under the shared
    version, the per-version key sees the token's deliveries only from the dedication onward (the earlier ones stay
    under the shared version; to show them the user also hands over that version's key, which opens every other token
    on it); payment requests already issued for the token under the shared version stay usable (a request has no
    expiry or fixed amount under ZAP-0055 and the payer reads no registry state for it) and are delivered under it, so the user
    re-issues a request under the dedicated version to each payer; from the dedication the wallet issues no new request
    for the token under the shared version. No funds risk: the spend key and the root view keys see every version. The
    export display shows the dedication point (block) and names the earlier version that still covers the token's
    history. The wallet's default: dedicate at the token's first payment request when the user wants a per-token key
    (ZAP-0087, ZAP-0075).
    **Published payment requests; controller call 64 restated** (owner 2026-12-02; owner: yes; both designs): a lookup
    by the payer is not a privacy defect (a wallet may read many UAs' receiving data, cache it and spread its reads
    over its ARCH-POS-0015 node list; a read proves no payment), so the payer reads nothing secret keyed by the payee (no
    secret key material; nothing of the payee is secret on chain) and may read public data keyed by the payee (the
    public `kemPk`, a published request, registry records). Optionally a UA publishes in the registry, beside the
    payment KEM record, the full `kemPk` once per version (the record already stores it) and per token a request
    `(token, kemVersion, k, a_k)`, one transaction each, so a payer pays with the payee's UA alone (ZAP-0054's
    `setPaymentRequest`, the PQZ design's PQP-0080); an off-chain request can be shared publicly and
    reused without expiry. See [QR §3](2026-11-28-qr-payloads.md#payment-requests) for suggested amounts.
    With per-version keys, a payment through a published request falls under its version. A separate receiving
    channel uses its own dedicated version. No
    circuit or delivery-record change. **The published request may name its key** (owner 2026-12-13; owner: yes;
    both designs; Codex L3L4 review): `UAPaymentRequestRecord` gains an optional `kemPkHash`; non-zero, the payer by
    UA accepts only the key record whose key hashes to it; zero keeps the earlier behaviour with a stated limit for
    group UAs only; nothing obliges a UA to fill it. One definition:
    [ZAP-0054](2026-11-30-zether-anonymity-contract.md#request-kem-hash).
    **Payment KEM at UA registration** (owner 2026-12-02; owner: yes; both designs; with the owner's correction of
    the same day): the shared payment KEM version (version 1 of family 1, the Zether pool, and of family 2, the PQZ
    pool) is registered with the UA, as the confidential-balance key is: an optional attribute of `register`'s `attrs`
    (`paymentKems`), checked as `setPaymentKemKey` (the same typed record and signature, write-once, the version
    list), outside the PoP; the SDK's auto-split moves it into a following `setPaymentKemKey` when the registration
    would pass ARCH-POS-0033's share of the block gas limit (cited here without a figure: the figure follows
    ARCH-POS-0033 once branch `register-split-66` merges; review R5-X-4). Only for anonymity: the record serves pool tokens only, and it is per UA and
    family, never per token. Private receiving is on by default: the wallet registers both families at registration,
    whatever tokens the chain has; the user may switch it off. A UA registered without it (a UA registered from a registration blob among them, controller call 108), or an older UA, registers at its first receive (first request or publication). Dedicated versions stay `*_publish_kem` on the user's
    choice; per-token published requests stay `setPaymentRequest` (ZAP-0054, ZAP-0074, ZAP-0075, ZAP-0077).

## 2. Scope (SPECIFIED)

In: the token property and its options (§3), state (§4), every entry with named parameters, checks and errors (§5), the
circuits (§6), the Σ links and the commit-and-prove commitment (§7), the setup (§8), regulated kinds (§9), gas (§10),
security and privacy (§11–§12), SDK / node / wallet duties (§13), vectors (§14), the hidden-amount **withdraw** (a Σ
link to a fresh ElGamal credit, §5.7, ZAP-0064, ZAP-0065; owner: in the same release, §17 Q2), the shared payment KEM record
(ZAP-0054). Out: a build plan, PQZ anonymity, Z-1ofN, any software BLS12-381 path, non-EVM families (PLANNED per family,
[ZAP-0072](2026-11-30-zether-anonymity-contract.md#ZAP-0072): classical Zether runs where the curve's precompiles or host functions exist,
[CTR-ZTH-0052](../../contracts/zether.md#CTR-ZTH-0052); Soroban's is PLANNED).

Changes this spec makes to existing rules when built (each needs its component-doc text then):
[CTR-ZTH-0026](../../contracts/zether.md#CTR-ZTH-0026) (the sink is not a balance under `totalShielded`, ZAP-0014),
CTR-TOK-0025 (`ConfidentialConfig` gains `zetherPool`, ZAP-0001), [CTR-ZTH-0045](../../contracts/zether.md#CTR-ZTH-0045) and
CTR-ZTH-0034 (no pool entry on the relay allow-lists, ZAP-0084), [CTR-ZTH-0020](../../contracts/zether.md#CTR-ZTH-0020) (the release's
verifier set gains the pool verifiers), [CTR-ZTH-0047](../../contracts/zether.md#CTR-ZTH-0047) / CTR-GOV-0017 (the property on
kinds 10 / 11, which requires neither `PAUSE` nor `FREEZE`, ZAP-0002, ZAP-0025; a ragequit open under `PAUSE` and paid without the receiver check `R`,
ZAP-0022: a CTR-GOV-0017 addition, owner 2026-11-30), [CTR-UA-0032](../../contracts/accounts.md#CTR-UA-0032)'s neighbour in
`contracts/accounts.md`, the payment KEM record (ZAP-0054, the one definition both designs use), and
[CLI-SGN-0043](../../clients/signers-clientkeys.md#CLI-SGN-0043) with [CLI-UAL-0014](../../clients/ua-libraries.md#CLI-UAL-0014):
today only the PQ signing kinds hold a KEM key, any other kind `KemHolder`; ZAP-0054 lifts that restriction for the
payment KEM key (any kind that signs `uaMessage`, a Zether UA included) and adds its own seed path (spec review R-8);
[CTR-GOV-0028](../../decisions/CTR-GOV-0028.md)'s router op list gains `mtxZetherPoolExclude` (ZAP-0025, Codex ALL-3; the op
itself is the router's rule, [CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)).

**Shared Zether code this spec changes** (spec review R-2), each its own audit unit, **UNAUDITED** until an ARCH-POS-0014
round covers it at its commit (the verifier's earlier review does not carry over to changed code):

- `ZetherVerifier` (the release's transfer verifier, [CTR-ZTH-0020](../../contracts/zether.md#CTR-ZTH-0020)): it accepts two
  more multi-transfer `opTag`s, `keccak256("SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/HASH")` and `…/BUNDLE`, beside
  `SCAAS-ZETHER-OP-TRANSFER-MULTI-V1/{HASH,BUNDLE}`; relation and transcript are unchanged (the `opTag` word is in the
  statement the transcript absorbs), so `proofSystemIdMulti` does not move: CTR-ZTH-0038's precedent, where the mode in
  `opTag` moved no `proofSystemId`. A new verifier release for every Zether token of that release (the factory catalogue).
- `ZetherLib`: the multi-transfer statement builder takes the pool `opTag`, the sink key `H_pool` as the one receiver key
  (no UA, no registry lookup) and `envelopeBinding = statementDigest` with `bindingTag = ZTX_V1_DIRECT`; the decoy-floor
  check takes the pool leg's exemption as a parameter of the library's check (`minDecoyFee` not applied when the caller is
  the pool deposit), never a token-side skip.
- The statement header table of `contracts/zether.md` §7 (word 0 `opTag`, word 6 `envelopeBinding`) and
  [CTR-ZTH-0006](../../contracts/zether.md#CTR-ZTH-0006) ("direct calls use `ZTX_V1_DIRECT` with binding 0") gain the pool
  deposit's row; `ZetherStatements` ([CTR-ZTH-0046](../../contracts/zether.md#CTR-ZTH-0046)) serves that statement.
- The Rust prover's statement builder (`clients/zether-prover`) and every client reproducer: the same rows of the vectors
  (§14), the pool `opTag` and binding included.

## 11. Security (SPECIFIED)

<a id="ZAP-0049"></a>**ZAP-0049 — Threats and their guards.**

| # | Threat | Guard |
|---|---|---|
| T1 | Double spend by nullifier aliasing (`nf + r`) | ZAP-0036: public inputs `< r` in the verifier, `nf < r` at entry; fixture `aliasNullifier` |
| T2 | One sink credit replayed into two leaves (`2v` out of `v`) | ZAP-0016: the credit and its leaf in one transaction; the Σ transcript and the deposit proof bind the entry |
| T3 | Relayer redirects or re-prices a withdraw | ZAP-0019: `ctx` binds every field; a front-runner can only submit the same effect (under assumption A6 of ZAP-0028: the proof systems' non-malleability, UNAUDITED) |
| T4 | Replay across chains, tokens, pools | EIP-712 domain + `chainUid`; `poolId` in every nullifier |
| T5 | A forged proof from a known setup trapdoor | ZAP-0041: one honest contributor, ours included; the LegoGroth16 option (PLANNED, ZAP-0043) adds its phase 2 |
| T6 | Missing precompile read as zeros | ZAP-0037 `PrecompileMissing` |
| T7 | Non-subgroup or off-curve points | ZAP-0036's per-element table: every G1 point by G1MSM or the pairing check, LegoGroth16's G2 `B` by the pairing check (EIP-2537 checks both), the identity refused where not named |
| T8 | Two leaves with one opening share a nullifier (one unspendable) | ZAP-0028: the index in the nullifier |
| T9 | Non-boolean path bit reaching a node with a fake leaf | ZAP-0030: booleanity on its own gate |
| T10 | Change note to another owner breaking ragequit (`LINEAGE`) | ZAP-0030: `owner2 = a` |
| T11 | Mis-generated Poseidon constants | ZAP-0027: Grain regeneration, equality and KAT |
| T12 | A 32-bit prover hashing another header | ZAP-0035: pinned widths, tested on every target |
| T13 | Fixed prover randomness (no zero knowledge) | ZAP-0035: fresh randomness |
| T14 | One-blinder CP commitment reveals `v` | ZAP-0038: two blinders |
| T15 | Over-payment beyond the pool's value (a forged withdraw proof: setup, circuit, verifier or library failure) | the proofs alone; `_poolMove`'s balance check stops only a payout above `SHIELD_POOL`'s balance, so the blast radius is the token's whole `totalShielded`, not the pool (ZAP-0014, ZAP-0051): accepted by the owner 2026-11-30, no on-chain bound or rate limit (§17 Q4) |
| T16 | Exclusion front-run by the excluded holder | ZAP-0058 private submission |
| T17 | Root-window griefing (30 inserts expire proofs in flight) | ZAP-0060: wallets retry; accepted |
| T18 | A relayer `SHIELD_POOL` or an unregistered id lowering `totalShielded` for nothing | ZAP-0020 (2): the relayer passes the payee check `PoolPayee` |
| T19 | A deposit's `(t, transferProof)` replayed as a plain transfer into the sink | ZAP-0005's invariant: `H_pool` is no UA, and the pool's own `opTag` and binding (ZAP-0015 (7)) |
| T20 | A release linked to keys from the insecure test SRS, another circuit or another phase-2 output | ZAP-0009: per-circuit key digests checked at deploy and `initialize` (`PoolKeyDigest`); ZAP-0042 (3) and ZAP-0043: CI rebuilds every key from its proof system's pinned artefacts |
| T21 | A hidden credit worth more than what left the note | ZAP-0064 / ZAP-0065: `w` range-checked in the circuit, the shared `zW` across the commitment, the credit and its copy |
| T22 | A CP commitment whose opening the prover does not know (an unsound column) | ZAP-0067: the explicit opening PoK on every CP commitment; ZAP-0038's conditions |
| T23 | A failed hidden withdraw and its retry leaking `w₁ − w₂` | ZAP-0064: `wMemo`'s mask from `changeLeaf`; ZAP-0065: `s`, `t_w` and Σ nonces fresh per proof (spec review R-1) |
| T24 | A recovering wallet or auditor linking its notes for its RPC node (a deposit with its nullifier) | ZAP-0056: ordered whole pages and local matching, no read keyed by a note's value (Codex ALL-1) |
| T25 | A full tree stopping every withdraw | ZAP-0069: a stated limit, 2^32 leaves unreachable in practice (owner 2026-12-01) |
| T26 | An exclusion replayed from a sibling chain | ZAP-0025: the trailing chain word, direct and relayed (CTR-GOV-0028; Codex ALL-3) |
| T27 | An exclusion by a stranger or an exhausted limited holder | ZAP-0025: `_holderOnChain` then `GovernanceUse.use`, as `freeze` (Codex RR-2) |

<a id="ZAP-0050"></a>**ZAP-0050 — No decryption oracle** ([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md)). The sink has no known secret, so nobody
decrypts deposits. Delivery records are hybrid KEM ciphertexts (IND-CCA) that the payee decrypts off chain and drops
silently when malformed; no contract reacts to their content. The auditor decrypts only a proven ciphertext in state
(ZAP-0040). Nothing decrypts a ciphertext an outsider chose and lets the outsider learn the result.

<a id="ZAP-0051"></a>**ZAP-0051 — Accepted risks.** `FORCE` does not reach pool value (ruling 9). Under `CREATOR` a note's creator computes its
nullifier and sees every spend of the notes it can open, the payee's later change notes included (ZAP-0033's derived `ρ′`,
the consequence of ruling 11), the amount of a hidden-amount withdraw among them (`wMemo` under `nsec = ρ`, ZAP-0064;
spec review R-1), and **a note made for another owner is revocable by the label's depositor until its value
leaves the pool** while the depositor holds its live opening (always on the `passed = 1` path the wallet sets; not a
kept successor of a `passed = 0` delivery, whose `ρ′_free` is its holder's; Codex R8 lead, controller call 208), the
payee's withdraw front-runnable by that depositor's ragequit, and for as long as the token is paused not even raceable
(ZAP-0033; spec review E-1: an
accepted property of the owner-ruled option, shown by the wallet, ZAP-0059). **View keys** (ruling 14): a view key discloses what follows
from its tier's material (ZAP-0028) with public chain data and the deliveries and openings it can decrypt; the spec
claims nothing further (controller call 118 of the PQZ anonymity spec's §17; owner 2026-12-02, option a); a full view
key discloses the UA's pool history on its token, past and future, and **cannot be revoked** (nothing on chain knows
it; leaving it means a withdraw out of the pool and a new deposit); an incoming view key discloses the notes delivered
to the UA's addresses under its scope (the shared one and the full key also the UA's deliveries on every other Zether
pool token under every version of the exporting seed, review R2-Z-5; on an `msig` UA not the versions of another
member's seed, controller call 70; a per-version key only those under its version, and a token dedicated late only
from the dedication point; ruling 14) and lets its holder issue requests in the UA's name, so direct a payment made on
such a request away from the UA (a payer cannot check a request's address; review F-4); under `CREATOR` the `ρ` a
delivery carries gives that note's nullifier and `wMemo`'s mask (`nsec` is the input `ρ`), so the holder of the
payment KEM key, an incoming view key's included, sees the received lines (the creator's view above; owner 2026-12-02,
a stated limit, ruling 14); a `CREATOR` ragequit proof needs only a note's opening and lands only with the depositor's
authorization. `ua-rs` returns no nullifier and no `ρ` on an incoming handle
and proves on no view handle (ZAP-0087): the API refuses, the exported bytes hold the KEM seeds; a lost view key costs privacy, never funds. Under `LINEAGE` a deposit for another owner
has no ragequit by its depositor alone (the cooperative one needs the payee's proof, ZAP-0022), so under an exclusion it
is locked unless payer and payee cooperate (ZAP-0046). The window liveness
(ZAP-0060). The setup's one-honest-participant assumption. Jellyfish's Rust library is unaudited [cited]; the BLS12-381
Solidity verifier, the CP construction and the Σ links are new code: UNAUDITED until an audit round covers them
(ARCH-POS-0014). **Blast radius (spec review E-2; accepted by the owner 2026-11-30, no on-chain bound or rate limit, §17 Q4):** hidden deposits make the pool's inflow
unknown to the contract, so no "out ≤ in" bound exists; one forged withdraw proof pays out of `SHIELD_POOL`, which backs
every Zether holder of the token, pool user or not, and a forged hidden or `ZETHER`-leg credit leaves later by
`mtxUnshield`. A token with the pool stakes its whole shielded supply on the pool's proofs. Zether itself is classical:
a quantum adversary forges its proofs and reads its amounts. **Against a quantum adversary, and against the auditor
under `FULL`, a hidden deposit is as linkable as a public one of that amount** (spec review F-9): `s` from `D_out` gives
`v`, every withdraw amount is public (or, for a hidden withdraw, read from its credit the same way), and the anonymity
set of a withdraw shrinks to the deposits whose amounts fit, in the worst case one. The hop's unlinkability rests on
PLONK's zero knowledge and Poseidon's hiding only where amounts do not link. The delivery records use the hybrid KEM
against harvest-now-decrypt-later.

**View keys: known disclosures** (owner 2026-12-02, option a; recorded with controller call 118's withdrawn tables;
unconditional upper bounds, controller call 141 of the PQZ anonymity spec's §17, which replaces call 130's path
conditions): what a holder may compute, each item a broad "may" with no condition (examples, not exhaustive; an item
may overstate a given case, never understate it). Positive statements only; no item is a guarantee or a test, and
any inference from a tier's material plus public chain data and the deliveries and openings it can decrypt is
possible (ZAP-0028):

1. An incoming key may see every note delivered to, or opened for, the UA's addresses on every Zether pool token its
   payment KEM scope covers (value, label, so the depositor, `passed`, `k`; the KEM seeds are per UA and version, the
   address seed per token, ZAP-0087), and may issue the addresses and payment requests of its scope on its token.
2. Under `CREATOR` (ruling 14, review F-1) an incoming key may identify a received note's withdraws and learn the
   amounts and changes of those withdraws and of later steps of its line, on every token its KEM scope covers.
3. A full key may compute everything an incoming key may, for every note its seed built or received, on every token
   its payment KEM scope covers; may see the withdraws, changes and hidden amounts on its token of those notes and of
   the lines they start; and may confirm a guessed amount of an own hidden deposit against the public leaf (Fable
   F8-3; Q5's value is not hidden from the key's material). The API shows that original value as `unknown`, an amount
   read on its line from `wMemo` as `unverified`, a public withdraw's amount as its record states, and a received
   hidden credit's amount only with the account's read key or a spend it reads (ZAP-0078; Codex T-5, U-12, U-13).
4. A public ragequit may link earlier steps of its note's line (its `leafIndex`, in the entry's calldata, ZAP-0022,
   equals the public `changeIndex` of the withdraw that made its note), and it shows its note's value to everyone.

## 12. Privacy: what each step reveals (SPECIFIED)

| Step | Reveals | Hidden |
|---|---|---|
| Hidden deposit | depositor Zether UA, time, label, that its balance dropped; the auditor reads the amount from the copy whenever the deposit carries one (`FULL` always, `OPTIONAL` when included); whether a delivery record is carried: one shows a deposit for someone else or a self-deposit with a dummy record, which nothing an observer sees tells apart (ZAP-0052's Change of 2026-12-09 (c)); none shows a self-deposit | amount, the leaf's owner |
| Public deposit | depositor UA, denomination, time, label; whether a delivery record is carried, as the hidden deposit's (a payee's or a dummy) | the leaf's owner |
| Withdraw | recipient, leg, amount, relayer, fee, time, `validUntilBlock`, the root (its age bounds the spent leaf's index), `CREATOR`'s delivery record shows an in-pool transfer | which deposit (among the association set) |
| Hidden-amount withdraw | recipient Zether UA, relayer, fee, time, `validUntilBlock`, the root, `CREATOR`'s delivery record shows an in-pool transfer of the change; the auditor reads `w` from the copy whenever the withdraw carries one (`FULL` always, `OPTIONAL` when included; controller call 128); from `wMemo`, a holder of the spent note's `nsec` reads `w`, and the change value when it also holds `v` (ZAP-0064, call 118): under `LINEAGE` the owner and a full view key, under `CREATOR` whoever holds that note's `ρ` (the owner, a full key, anyone whose material or deliveries give it); the recipient opens `w` from its credit | the amount, which deposit |
| Taxed payment from a note | the table "Who learns what" (§6.1) of the [pool's taxed payment](2026-12-22-zether-pool-taxed-payment.md) | as there |
| Ragequit | the deposit, the note, its value; it can link the withdraw that created its change (public data: its `leafIndex` equals that withdraw's `changeIndex`); earlier hops may be inferable | — |
| Exclusion | the label excluded and its `ref` | — |
| Auditor link (on) | to the auditor: each withdraw's label, so deposit ↔ withdraw | to everyone else as without it |
| View key (ruling 14, off chain) | to its holder only, what follows from its tier's material (ZAP-0028) with public chain data and the deliveries it can decrypt (call 118; owner 2026-12-02, option a), on its token (the shared incoming and the full key also the UA's deliveries on every other Zether pool token; a per-version key only its version's, a token dedicated late from the dedication point): as §11's list states (calls 141, 154): incoming, every note delivered to or opened for the UA's addresses of its scope (value, label, so the depositor) and, under `CREATOR`, the received notes' withdraws and later steps (ruling 14); full, all an incoming key may and the withdraws, changes and hidden amounts of every note its seed built or received and of their lines, past and future; the spec claims nothing further | to everyone else as without it |

A published payment request (ZAP-0054) shows everyone that its UA receives that token through the pool, under which
version, with its `k` and `a_k` (review R3-X-4). A payment by UA alone is built only from records the payer verified
itself: the request's and the KEM record's signatures, both kept in the registry, checked under key data whose hash is
the UA it was given (the registration's whole key data; an `msig` payee, at any structure version, only under
ARCH-POS-0015's majority option with at least three nodes; a quorum needing an ERC-1271 member refused), else
`AnonRequestUnverified` with zero sends (controller calls 79, 93, 94, reviews R4-X-1, R5-F-1, R5-U-1). A node that lies can only
withhold the request or serve an earlier genuine one of that UA and token (or a genuine record that never landed),
which pays the payee's own address under an earlier version, opened by its root key (the stated residue).

The anonymity set is every admitted deposit not yet ragequit, for hidden deposits (no amount filter at the deposit side);
for public ones the deposits of that denomination. A small pool or a quick withdraw links by timing. The wallet's privacy rules (ZAP-0052) are in the [SDK file](2026-11-30-zether-anonymity-sdk.md).

## 13. The node (part of §13; SPECIFIED as a requirement, the node spec PLANNED)

The node is a side service specified separately ([ARCH-POS-0035](../../decisions/ARCH-POS-0035.md)): ZAP-0057 and ZAP-0058
state what this design requires of it; the node spec (`docs/node/`) carries no rule of this design yet, and writes them
in its own round as it wrote the PQZ design's (NODE-JOB-0030). The rest of §13 is in the
[contract](2026-11-30-zether-anonymity-contract.md) (ZAP-0054, ZAP-0055), [ua-rs](2026-11-30-zether-anonymity-ua-rs.md)
(ZAP-0053) and [SDK](2026-11-30-zether-anonymity-sdk.md) (ZAP-0056, ZAP-0059, ZAP-0060) files. There is no verifier service
here: every proof is verified on chain.

<a id="ZAP-0057"></a>**ZAP-0057 — Node.** The new entries get their `typed.rs` rows and `guard.rs` per-kind rules equal to
ZAP-0084's table both ways, every entry a direct `call` row (R2-X-7) (the withdraws are jobs with no signer: the node builds their bytes from named fields, refuses
hex forms with `HEX_ARGS_REFUSED`, bounds every decode by length and depth); it simulates every pool job before sending
and refuses a reverting one by name (`POOL_ROOT_STALE` for `UnknownRoot` / `UnknownAspRoot`, the client re-proves when its own root read confirms it, ZAP-0060); it
never reports `dead` while the transaction may land; lane caps and quotes apply regular and total limits (ARCH-POS-0033);
the indexer serves the pool's views from state (ZAP-0066: leaves, deposits, spends and deliveries in pages of ≤ 100, the
root rings, the keyed records), never from logs alone, and serves every list by page, so a client need not name its
leaf, label or nullifier (ZAP-0056); `mtxZetherPoolExclude` gets its named router dispatch row, outside the router's empty `mtxSelectors()` (ZAP-0025). A relayer publishes a fee schedule (gateway quote). **A node as relayer of an unsigned job** (spec review E-9):
it sends a pool withdraw only when the job pays this node at or above its quote (`relayer` is its UA and `fee ≥ quote`;
a hidden deposit's `t.beneficiaryUA` likewise; there is no outer fee, B-3-reopen), and drops a queued withdraw whose nullifier is already
spent or pending in its own lanes; it orders a queued withdraw before newer inserts of its own lane (ZAP-0060).

<a id="ZAP-0058"></a>**ZAP-0058 — Private submission for exclusions** (PLANNED): a node submit option that does not gossip a governance action
before inclusion, covering the whole sequence of ZAP-0046 (`PAUSE` → exclusions → `FREEZE` → resume), not only the
exclusion (spec review E-6). Until it exists, an issuer accepts that a watched holder can withdraw first.

## 14. Vectors planned (SPECIFIED)

`smartcontracts/vectors/zether-pool/`, generated once and read by the Rust prover, `ua-rs`, `clientkeys` and the forge
tests (every language reads the same rows; one reproducer alone is a defect): Poseidon parameters from the Grain LFSR with
the reference-file equality and a KAT; `hash2` per tag (`AK`, `IVK` included); owner, leaf (both right-pair tags), nullifier (both modes, with
`poolId`; under `LINEAGE` only `nk` varied and under `CREATOR` only `ρ` varied, pool and index fixed, each varied row
beside the row recomputed with the original secret as the equality control: ZAP-0028's G4, G5, Codex U-9), `ρ′`
derivations; the key chain `ask → ak → o → a_k` (ZAP-0028; two addresses of one UA); the empty-tree zeros and root, and the roots of an insert sequence (with a frontier
crossing); `poolId`, `H_pool` and `label` derivations; every typed struct's typehash and digest and `ctx` (with a
non-zero relayer and recipient); the transcript header at the 32- and 64-bit widths; the Σ transcripts and proofs (both
proof systems, the auditor link, the hidden credit) with one negative per equation; the delivery record (fixed KEM test
keys, AEAD, the creator memo) and its malformed forms; the seed derivations (the 64-byte expansion and a re-draw at each,
spec review F-7; the spend key, both view branches, `nk`, `ivkSeed_v`, `d_k`) and the view-key wire form of ZAP-0087 by
tier and scope (with its dedication entries) with its malformed forms; per withdraw circuit and the `LINEAGE` ragequit, a cheat witness per key-chain constraint against its
drop-the-constraint mutant (ZAP-0073's list, owner 2026-12-02); the gate counts of all 16 withdraw circuits with the key
chain, each under 2^14 (ZAP-0034); the view keys of ZAP-0087: from one wallet's history (a public and a hidden self-deposit, a
received note, a public and a hidden-amount withdraw, a `CREATOR` pass), an incoming handle finding the received notes
with no nullifier and refusing every proving and signing call, a full handle following every line and hidden amount
as the spend wallet's `poolRecover` does, the two traces equal except the values Q5 withholds from the full handle (the
hidden self-deposit's value shown `unknown`, as every value of its line that depends on it, a `wMemo` amount on
that line shown `unverified`, and beside it a public withdraw on that line shown with its record's amount, the spend
trace showing all as recovered and checked; ZAP-0078; review X-4, Codex T-5, U-12), and refusing a withdraw and a
ragequit proof; a hidden credit paid to the UA from an unrelated note: its amount recovered by the spend handle and
shown `unknown` on the full pool handle alone (ZAP-0053 (3); Codex U-13); one spent received note through the scan and
a replacement import on an incoming handle: receipt-only both ways, merged to one note, the spend handle following it
as the control (Codex U-4); by scope (review Z-1): a per-version key opens nothing delivered under another version, the shared key opens both, and a request under a version dedicated to another token, or for a dedicated token under another version, is refused by the SDK (`KemVersionDedicated`); a wallet restored from the seed issues no request before the dedications are confirmed by the SDK's confirm call, an empty list valid, and any handle, the spend handle included, refuses a version first seen outside those its sealed store knows until it is confirmed there (a shared or a full view handle: every request, until a new export), the versions listed at import that `knownVersions` alone names being shared (`KemDedicationsUnconfirmed`, controller calls 71, 76, 81, 297; the current rule and its test matrix are ZAP-0087's and ZAP-0077's: with `knownVersions` = {1} and the registry listing 1 and 2, a shared or a full handle refuses every request, under version 1 too, the version-1-only registry being the positive control; Codex full read of 2026-12-14, C-7); ZAP-0053's two-seed `msig`: member A's shared key covers A's versions and shows B's as outside it (controller call 70), and member B's deposit on a request A issued is B's outgoing deposit and A's received note, A's full key opening and following it, each member's own self-deposit outside the other's export (Codex U-5); the late dedication (owner 2026-12-02): the token moves from version 1 to 2, the version-2 key misses the deliveries before the point, the root key sees all, and an old version-1 request still lands and is recovered by the root key, and the token's published request is republished under version 2 (controller call 77); under `CREATOR` a delivery with
`passed = 0` reported by the scan as unpassed (controller call 110); the cooperative ragequit of ZAP-0022 with its two
refusals (the owner's `zether_anon_ragequit_prove` refusing a shown depositor or value other than the record's,
`Argument`, no proof; the token refusing the proof without the depositor's authorization and accepting it with it),
run between two wallets that share no private state, the depositor's `…_sign` taking only the handoff's public fields
and proof (ZAP-0077; Codex T-7), the honest ragequit signed and each of ZAP-0036's rejection fixtures that applies to a
ragequit proof (`aliasNullifier`, `aliasPermNext`, the per-element point fixtures of its commitments and opening
proofs, a wrong length) refused by `…_sign`
before it signs (`HandoffMismatch`; Codex U-2), and the same note, excluded, shown by the owner's wallet with the
cooperative exit and by the depositor's as outgoing (ZAP-0046, ZAP-0069, ZAP-0078; Codex T-6, Fable F10-3); a `CREATOR`
hidden-amount withdraw paying its credit to one UA and passing its change to another's request, under `OPTIONAL` with
and without `auditorCopy`: both land, the credit opened by its recipient, the change note by its payee, the auditor
reading `w` only with the copy (ZAP-0077; Codex U-16);
a `CREATOR` ragequit proof computed by the core's prover from the opening an incoming key recovered, refused without
the depositor's authorization and accepted with it, and the mutant dropping ZAP-0022's authorization check killed by
these two (ZAP-0028's G6); `view_key_fields_by_tier` (ZAP-0028's G2): the exact serialized fields of the shared incoming, the
per-version incoming (`ivkSeed_v` and that version's KEM seed, never `ivkSeed` or the KEM root) and the full export,
each equal to its value computed independently from the derivation rows, none a value of a higher tier or scope or a
signing key, the spend handle issuing each as the positive control (Codex T-11, Fable F9-3); each refusal with its positive control on the spend handle; proofs per circuit variant (all 19 built circuits: the 16 withdraw keys, the two ragequits and the deposit, ZAP-0009) under the product transcript and under a test
SRS marked insecure; the forged `+ r` proofs; the transcript update check (a contribution's, the tool kept for a later release) and the generator's output
(keys, CP bases). Added by the spec review (A-16 and the rows it names): the association tree (inserts, an exclusion,
inserts after it, equal to a tree rebuilt from scratch with the leaf at 0); the nullifier record, `withdrawMemos` and
deposit record packings; `deliveryHash`, `sigmaHash`, `auditorLinkHash`, `creditHash`; both digests of every entry (the
statement and the signed, F-1), each with a non-zero unbound field where one exists (AGENTS.md's canonicalisation trap);
the `PURPOSE_ZETHER_POOL` and payment-KEM `uaMessage` digests, `UAPaymentKemRecord`'s and `UAPaymentRequestRecord`'s typehashes (each `setPaymentRequest` check refused one at a time, a stale `seq` among them, controller call 73; a published request for token A refused when paying token B; a stored `kemPk` that does not match its `kemPkHash` refused; a payment by UA to a token with none published refused, `AnonRequestNone`; owner 2026-12-02; the payer's verification, controller call 79: a substituted `aK`, a substituted `kemPk` with its matching hash and a record signed by a key not hashing to the UA refused, `AnonRequestUnverified`, an older genuine request served as the latest paid to the payee's own address, the residue, a version-0-tagged record of an `msig` at current version 1 from one node refused and an `msig` never updated refused without three agreeing nodes, controller call 93, a MuSig2 payee read with only `Q` refused, controller call 94; a pending request dedicated late, republished, controller call 80; the dedication list's bounds and form, controller calls 81, 82), the role-3 custody attestation (review R3-X-2; one handed with its member's own role-2 attestation for another's version refused, controller call 83), the payment KEM root, a
per-version seed and `deliveryKey` for both families (ZAP-0054); the deposit's transfer statement under the pool `opTag` with
`envelopeBinding = statementDigest`, and the copied pair refused by both transfer entries (E-11); a `CREATOR` line (a
deposit with `passed = 1`, a spend, the creator's ragequit of the change; and the creator's ragequit after the payee's
partial withdraw, E-1); the cooperative ragequit of ZAP-0046; the recovery rows of ZAP-0053 (A-6, A-7); a `relayer =
SHIELD_POOL` and an unregistered-relayer negative (A-3); a deposit on a token with `minDecoyFee > 0` (A-4); the
`PoolKeyDigest` refusal of a test-SRS key library in a release-digest set (A-10, ZAP-0009, R2-B-4); the CP conditions of ZAP-0038 by tests that can fail (R-9):
forged proofs for a `cCp` not in the gate identity and a committed value on a public-input row, a transcript KAT with a
verifier mutant that absorbs `cCp` after `β`, a mutant that drops the Σ call killed by a value-mismatch fixture per
link (R2-3; the out-of-span `cCp` against the PoK-skip and Σ-drop mutants together), a
prover test of the fresh non-zero `B_3` coefficient (condition 6 is an audit-unit statement, no test); non-boolean
`passed`, `x`, `passed2` (F-4); a malformed point refused by the node's simulation, zero sends (E-8; a direct call has no outer call, B-3-reopen). Added by the second
fix round: the opening PoK of ZAP-0067 per role and its negatives (another `cCp`, role, proof, digest; a scalar `≥ r`;
a garbage PoK against the skip mutant); two hidden withdraws of one note with different `w` whose masks differ, and two
with equal `change` whose masks differ by nothing but the public fee difference (R-1); the auditor copy of a
hidden-amount withdraw under `FULL`, under `OPTIONAL` with the copy and under `OPTIONAL` without it: the auditor reads
`w` from `cWa − x_a·dWa` exactly when the copy is present, and a half copy is refused (`PoolAuditorCopy`) (Codex
S-10, controller call 128); at the reader's surface (`zetherPoolLinkRead`, ZAP-0074), a nonzero payout without the copy
returned as absent, never as `w = 0`, beside a genuine zero payout with the copy returned as 0 (Codex T-9); the SDK's
`auditorCopy` input under `OPTIONAL`, both values landing as chosen and the auditor's read following them (Fable F9-7); the pool deposit's statement
under both pool `opTag`s accepted by the release's transfer verifier and refused under a plain transfer's entry, with
`minDecoyFee > 0` (R-2); `poolCredit(nf)` with its `keyEpoch` across an auditor key replacement (R-4); the
`poolDeposits` reader rebuilding the contract's association root after an exclusion (R-5); `d_k` per KEM version and a note
for `a_k` delivered under another version dropped (R-6); the deposit's recovery on a BUNDLE and a COMPACT token by
`Y_t1 = H_pool` (R-10). Added by the third fix round (R2): two proofs of one statement, and each Σ link with its
opening PoK, sharing no nonce (`pok.a` differs from the link's point, no response repeats) and a prover API that takes
no nonce from its caller (ZAP-0068, R2-1); two `CREATOR` attempts of one note to two owners giving different `ρ′_free`
(ZAP-0053, R2-2); per link a value-mismatch fixture against the Σ-drop mutant (ZAP-0038 condition 4, R2-3); a kind 10 / 11
pool token created without `PAUSE` and without `FREEZE` accepted, its `poolExclude` refused as `freeze` is, and on a
token with `FREEZE` but no `PAUSE` an exclusion whose path a deposit made stale reverting `AssociationPathStale`
(ZAP-0002, ZAP-0025; the owner's revised ruling). Added by the Codex review's fix round (ALL-n): the paged
`poolSpends` / `poolDeposits` rows and the recovery and auditor test against a log-less node with its request check
(ALL-1); per-circuit key digests, a key from another valid phase-2 output and one from another circuit refused (ALL-2);
`poolExclude` and `mtxZetherPoolExclude` with a sibling word, a stranger and `ref = 0`, and `UAZetherPoolExclude`'s typehash
(ALL-3); a public deposit at exactly the cap's room and one over (ALL-4); a disabled pool on kinds 2, 3, 10, 11 and a
disabled config with one non-zero field (ALL-5); the last slot taken, then a withdraw refused `TreeFull` and a ragequit landing (ALL-6;
the terminal spend dropped, owner 2026-12-01); `NAMED_ASP` spendability against an older window root and a list
that does not rebuild its root (ALL-7); a payment request refused for another token and chain word (ALL-8); three
sparse KEM versions published out of order, a payment to the middle one found after a restore (ALL-9); a non-Zether
public depositor paying another owner under `CREATOR`, its opening recovered (ALL-11); a public deposit rebuilt for
another payee at the same nonce and salt giving another `ρ` (ALL-12); the per-element point fixtures, G2 `B` included,
through both verifiers (ALL-13); the empty and a populated `deliveryHash` per entry (ALL-14); the transcript states
after every absorb, Rust and Solidity (ALL-15); the nested `ZetherMulti` typehash and its display (ALL-16); the nonce
log test and its amount-nonce mutant (ALL-18); the quotient-masking check and its mutant (ALL-19). Added by the Codex
re-review's fix round (RR-n): exclusion with bit 5 disabled, a stranger, an expired grant, a one-use grant on two
labels, and grant and trees unchanged after a wrong word or a stale path (RR-2); the request trace through a prepared
and cancelled ragequit (RR-3); an exclusion behind the cursor and a reorganised checkpoint (RR-4); the
`mtxZetherPoolExclude` digest with 32 distinct siblings through the router (RR-6); the two mixed ASP availability cases and
the bounded list parser (RR-7); the two-member, two-seed `msig` request (RR-8); the key-digest preimage per proof system
against the release libraries' key bytes (RR-9); the off-subgroup fixture against the dropped one-point G1MSM (RR-12).
Added by the Codex second re-review's fix round (R2-n): a change-note
ragequit from the live note's index and opening, paid its remaining value (R2-2); the substituted member name and the
custody attestation's negatives (R2-3); a valid, a wrong, a spent and a duplicate replacement opening imported (R2-4);
the LegoGroth16 preimage reproduced by a second tool before circuit 19's digest is accepted (R2-6; with that option's
build round, ZAP-0043).
Added by the owner's ruling of 2026-12-06 (LegoGroth16 kept, PLANNED): every LegoGroth16 row of this section (the G2 `B`
fixtures, the key from another phase-2 output, `circuitId` 19's proof length, the `LEGO-V1` preimage) runs with that
option's build round; until then its row is a `CUSTOM` creation with `depositProofSystem = 1` refused
`DepositProofSystemNotBuilt`, nothing deployed, beside the same config at 0 accepted (ZAP-0002), and a mutant that drops
the check is killed by it.
Added by the contract-layer review's fix round (2026-12-01): a public-source ragequit with the invariant
`balanceOf(SHIELD_POOL) == totalShielded·shieldScale` held after it (B-1); a ragequit sent directly at fee 0 under
`PAUSE` and for a frozen depositor (B-2); each entry refused through `mtxExecute` / `uaExecute` (not on the lists,
ZAP-0084; B-3, B-4); `recipient` and `relayer` equal to the token refused before the verify (B-7); the ragequit's
`BadProof`, `mtxPoolSetAspRoot` on a pool not `NAMED_ASP`, a zero ASP root, `poolExclude` on a disabled and on a
non-`CHAIN_DERIVED` pool (B-8, B-9); a stale ASP or association slot never known (B-9); the views' named fields (B-10);
the withdraws' type strings and digests of ZAP-0085 and the canonical empty auditor link (B-11); the frontier rewrite
swept for every `n ≤ 17` and every `i < n` (exclude `i`, insert two more, compare with the rebuilt tree), killing the
mutants `assocNext` for `assocNext − 1` and the dropped `& ~1` (B-12); `setPaymentKemKey`'s check order, one negative
each (B-6); an enabled pool refused with no pool verifier set, and a key library whose served words do not hash to its
digest refused at `initialize` (B-5); the create-token encoding with both pool fields (X-4). Added by the
contract-layer review's second round (2026-12-02): per deposit entry (hidden and public) on kinds 10 / 11 a `DENIED`
(`Denied`), a not-`ALLOWED` (`NotAllowed`) and, under `KYC`, a not-eligible depositor (`NotEligible`) refused before
the signature check, nothing moved, each with its positive control (the same depositor accepted once listed or
eligible); the not-eligible row kills a mutant that drops `_regReceiver(depositor)` (the lists are `_regSender`'s
too) (R2-B-1 / R2-X-5); a frozen relayer at `fee = 0`
accepted and at `fee > 0` refused `FeeRecipientFrozen` on both withdraws (B-8-reopen); each proof's length (withdraws, ragequits, deposits; ids 16–19 included, review R3-B-2) per
`circuitId` (§10's table) accepted and one 32 B longer or shorter refused `BadProof` (R2-X-3); `poolExclude.selector`
pinned against the router release's constant and CTR-GOV-0034's relayed vectors run against the real token (R2-X-2).
Added by the owner's ruling of 2026-12-02 (payment KEM at UA registration, ZAP-0054): the registration calldata (an ABI row, no typehash: `UAAttrs` with zero, one and two `UAPaymentKemAttr` entries; review R5-U-2) under the six registration selectors and `UARegistered`'s new topic 0, the node's `PLAIN` (`REG`) rows, `guard.rs`'s registry rule and `selector_audit/` equal to them both ways (reviews R5-X-1, R6-N-1); a registration with version 1 of both families landed and read back by `paymentKemAt`, `registrationOf` returning `paymentKems` empty (controller call 88); the same registration split (`register`, then one `setPaymentKemKey` per family with the entries' signatures) giving the same state, word for word, and equal `UARegistered` data (`attrs.paymentKems` empty in both; review R6-C-2); a classical-dominant `msig`'s entry refused and a PQ-eligible `msig`'s signed by its `pop` slots accepted (controller call 87); a `bls12381-multi` registration with an entry accepted; refused for an entry's bad signature (`UAUnauthorized`, nothing stored), for a second entry of one family and on a registry that lists no family (`PaymentKemFamily`); a registration front-run without its entries, repaired by `setPaymentKemKey`; a UA registered without it registering version 1 at its first payment request. Each positive row has its negative; mutants per ARCH-POS-0023.

<a id="ZAP-0079"></a>**ZAP-0079 — Vectors and `clientkeys`: rows, generators, readers.** The rows above are generated once and
every layer reads the same rows (AGENTS.md: a reproducer alone is a defect):

| Rows (under `smartcontracts/vectors/zether-pool/`) | Generator | Readers |
|---|---|---|
| Poseidon (Grain regeneration, the reference-file equality, the KAT), `hash2` per tag, the key chain (`ak`, `o`, `a_k` from fixed test `ask`, `nk`, `d`, which the derivations row's seed → chain rows reuse; review X-5), owner, leaf, nullifier, `ρ′`, trees and roots, `poolId`, `H_pool`, labels | `gen_poseidon.py` (the Grain regeneration, `--reference`) and `zether-pool-vectors` (the KAT and every other row; `clients/zether-prover/pool`) | `zether-prover`, the Solidity Poseidon library and pool bodies (forge), `clientkeys`, `ua-rs` (its public tree calls, controller call 68; the SDK computes no root) |
| derivations: ZAP-0053's field elements and keys (the spend key, both view branches, `nk`, `d_k`) and the chain they give, through the `hash2` rows, `ivkSeed_v`, the view-key wire form of ZAP-0087 by tier and scope (with its dedication entries) and its malformed forms, ZAP-0054's payment KEM root, per-version seed and `deliveryKey` for both families | `clientkeys` | `ua-rs`, every `ua-*`, the SDK |
| typed data: both digests of every entry (statement and signed), the nested `ZetherMulti` and its display, `ZetherPoolCustody` and role 1's record `ZetherPoolCustodyDeposit` (controller call 298: a payee row, a self row, every role-1 row's `recordDigest` its hash), `UAPaymentKemRecord`, `UAPaymentRequestRecord` (ZAP-0054; owner 2026-12-02; with its optional `kemPkHash`, owner 2026-12-13: a row with the word zero and one with it set, per family) (the router op's rows are CTR-GOV-0034's, in `smartcontracts/vectors/typed/typed_ops.json`, no copy here; review X-7), the `uaMessage` digests, `deliveryHash`, `sigmaHash`, `auditorLinkHash`, `creditHash` | `clientkeys` | `ua-rs`, every `ua-*`, the SDK, the node, forge |
| ABI calldata, no typehash (ZAP-0054, owner 2026-12-02; reviews R5-X-1, R5-U-2): the registration calldata with zero, one and two `UAPaymentKemAttr` entries under the six registration selectors and `UARegistered`'s topic 0; every row of `smartcontracts/vectors/ua/portable.json` and `ua/nested.json` that carries `args.attrs`, regenerated with `attrs.paymentKems`, empty in the existing rows (their `registrationDigest` and `popMessage` unchanged; the SDK's registration blob `v: 1` omits `paymentKems`, so `registration_blobs.json` is unchanged; review R6-X-2) | `clientkeys` (`scripts/ua-portable-vectors.mjs` for both files) | `ua-rs`, every `ua-*`, the SDK, the node (its call-table, `PLAIN` (`REG`) rows and `guard.rs`'s registry rule; review R6-N-1), forge |
| the transfer statement under both pool `opTag`s with `envelopeBinding = statementDigest` (§2; review X-15) | `zether-cli pool-vectors` (`zether-prover`'s `src/vectors.rs`: `derive.json`, with `(Y, UA)` rows of Zether keys the pool crate's UA must equal (CTR-UA-0022; review R2-4), `transfer_pool.json`) | the transfer verifier's forge tests, `ua-rs`, `clientkeys` |
| transcripts (ZAP-0070: `st` after every absorb and each challenge), Σ links and opening PoKs | `zether-pool-vectors` | `zether-prover`, the Solidity verifiers (forge), `ua-rs` |
| proofs per circuit variant (under the product transcript, and under a test SRS marked insecure), each circuit's proof a byte short and a byte long (reviews Z-23, CX2 X-2), the forged `+ r` proofs, the per-element point fixtures | `zether-pool-vectors` | the Solidity verifiers (forge), `zether-prover` |
| verifying keys, CP bases and the key-digest preimages per proof system | the key generator of ZAP-0042 (3) (`keys::keys`; rows by `zether-pool-vectors`, release rows by `zether-pool-setup keys`) | the deploy scripts, forge, CI |
| the release: its final transcript `srs/eip4844-2p15.json` (ZAP-0041, the file `POOL_TRANSCRIPT_SHA256` names), its key rows `keys-release.json` (each digest `POOL_KEY_DIGESTS[circuitId]`) and one proof per circuit under them, `proofs-release.json` | `zether-pool-setup extract` and `keys`; `zether-pool-vectors release` | the deploy scripts, the SDK and `ua-rs` key libraries, the verifier tests (forge), CI |
| delivery records and creator memos (fixed KEM test keys, AEAD) and their malformed forms; payment requests and the off-chain resend in ZAP-0076's wire forms, each with its malformed forms (review U-10) | `clientkeys` | `ua-rs`, every `ua-*`, the SDK |

Every signer wrapper (`ua-c`, `ua-cxx`, `ua-qt`, `ua-cs`, `ua-py`, `ua-go`, `ua-dart`, `ua-dart-frb`) reads the typed,
derivation and delivery rows in its own test. A changed row moves every reader in one commit.

**Change (owner 2026-12-14).** For `ua-dart` alone, "every `ua-*`" in the table's Readers column and the sentence
before this Change read with [ZAP-0076](2026-11-30-zether-anonymity-ua-rs.md#ZAP-0076)'s Change of 2026-12-14 (no
secret in Dart): `ua-dart` reads the typed rows through its own builders, digests and display check, the two payment
records' rows among them; for a derivation or a delivery row, and for a signing, proving or reading call, it answers
"no entry point" and names `ua-dart-frb`'s reader, which reads that row through `ua-rs` (Codex full read of
2026-12-14, A-6, C-8; the PQZ design's overview has the same Change).

## 15. Flows

Hidden deposit (ZAP-0015, ZAP-0016):

```mermaid
sequenceDiagram
    participant W as Depositor wallet (Zether UA)
    participant R as Relayer (any node)
    participant T as Token (pool)
    W->>W: ρ from seed + t.salt, p = hash2(PAIR, a, ρ), label from sendCounter, cm, statement digest
    W->>W: Zether transfer proof to H_pool (pool opTag, binding = statement digest), CP proof of cm with cCp, Σ link, opening PoK of cCp
    W->>W: Schnorr over the signed digest (statement + proof and Σ hashes)
    W->>R: named fields
    R->>T: mtxPoolDepositHidden(t, transferProof, cm, sigma, depositProof, delivery, validUntil, auth)
    T->>T: legs = [H_pool], label, signature, transfer verify, deposit proof, Σ, opening PoK
    T->>T: acc debited, record R (the sink credit), deposit record, insert cm (and the association leaf)
```

Withdraw (ZAP-0020, ZAP-0021):

```mermaid
sequenceDiagram
    participant O as Note owner (spend key)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: read newest root and every leaf page from state (ARCH-POS-0015), build the path locally
    O->>O: ctx = statement digest mod r, PLONK proof (root, nf, changeLeaf, w, fee, ctx, poolId)
    O->>R: named fields + proof (no signature)
    R->>T: mtxPoolWithdraw(w, delivery, link, proof)
    T->>T: root window, nullifier unspent, ctx, verify
    T->>T: nf spent, insert changeLeaf, pay w (PUBLIC or ZETHER leg) and fee to the relayer
```

Hidden-amount withdraw (ZAP-0061 – ZAP-0065):

```mermaid
sequenceDiagram
    participant O as Note owner (spend key)
    participant R as Relayer
    participant T as Token (pool)
    O->>T: read newest root, leaf pages and Y_a (ARCH-POS-0015), Y_rcpt taken from the recipient (an input)
    O->>O: credit (cW, dW), auditor copy (cWa, dWa), cCpW, wMemo, ctx = statement digest mod r
    O->>O: PLONK proof (root, nf, changeLeaf, wMemo, fee, ctx, poolId; w committed), credit Σ link, opening PoK of cCpW
    O->>R: named fields + proof + Σ (no signature)
    R->>T: mtxPoolWithdrawHidden(w, credit, sigma, delivery, link, proof)
    T->>T: root window, nullifier unspent, ctx, verify, credit Σ, opening PoK
    T->>T: nf spent, wMemo stored, insert changeLeaf, R_w stored, pending[recipient] += (cW, dW), fee to the relayer
```

Ragequit (ZAP-0022, ZAP-0023):

```mermaid
sequenceDiagram
    participant D as Depositor UA
    participant T as Token (pool)
    D->>D: depositor and source from the deposit record, the live note's index, opening and stored leaf from its scanned pages (ZAP-0056; no keyed read)
    D->>D: proof of the opening (LINEAGE: with the spend key, CREATOR: with ρ), the note's nullifier, signature
    D->>T: mtxPoolRagequit(label, leafIndex, amount, nf, validUntil, proof, auth)
    T->>T: depositor of label signed, nf unspent, verify
    T->>D: amount to its own account (Zether credit or public units, frozen stays frozen)
```

## 16. Controller calls (owner: no)

1. `ZetherPoolConfig` as a field of `ConfidentialConfig`, the creation checks and the 8-denomination bound (ZAP-0001, ZAP-0002).
2. `CHAIN_DERIVED` only on kinds 10 / 11, and only it there (confirmed by the owner 2026-11-30). **Replaced by the
   owner 2026-12-01:** kinds 10 / 11 take any association mode, `CHAIN_DERIVED` requires `CREATOR` (ZAP-0002, ZAP-0044).
3. Pool signatures under a new purpose `zether-pool`; the public depositor any SIGNING UA or `msig` (§5, ZAP-0017).
4. The label from the depositor's own counter, so concurrent hidden deposits do not race (ZAP-0024).
5. `poolId` in the `LINEAGE` nullifier too (ZAP-0028).
6. `CREATOR`'s `passed` flag and derived `ρ′` as the construction of "one hop, every note ragequittable" (ZAP-0033).
7. Ragequit reads the stored leaf (no path); ragequit and exclusion open under `PAUSE` (ZAP-0022, ZAP-0045; the ragequit
   part approved by the owner 2026-11-30, call 21).
8. Exclusion by the bit-5 `FREEZE` holder; the association window restarted by an exclusion (ZAP-0025).
9. The pool verifier forwards `gas()` (CTR-ZTH-0015) instead of the spike's fixed bounds (ZAP-0037).
10. The auditor link on every withdraw once on (ZAP-0040); zero-value withdraws allowed (ZAP-0021).
11. The payment KEM key as its own registry record space (ZAP-0054); the delivery record's layout (ZAP-0055).
12. LegoGroth16's phase 1 from the Zcash Powers of Tau (ZAP-0043; the option is PLANNED, owner 2026-12-06).
13. No `decisions.md` entry of its own: `ZAP-` ids are not register ids and `docs_check` does not require one. The
    owner's answers (Q1–Q4, calls 21 and 23, the opening PoK) are recorded in ARCH-POS-0031's Change, "Zether anonymity spec
    answers" (branch `pqz-anonymity`); the controller calls are listed there once the build starts (spec review A-17,
    R-7).

Added by the spec review's fix round (2026-11-30):

14. Two digests per entry with a proof or Σ link: a statement digest (gives `ctx`, absorbed by the Σ transcripts) and a
    signed digest nesting it with the proof hashes (§5; spec review F-1).
15. The hidden-amount withdraw as its own entry `mtxPoolWithdrawHidden`; one commitment per committed value; `wMemo`
    proven in the circuit from the nullifier's secret, so the `CREATOR` line stays recoverable (§5.7, ZAP-0064, ZAP-0065); its
    mask keyed by `changeLeaf`, not `nf` (spec review R-1).
16. The deposit's transfer under its own `opTag` (`SCAAS-ZETHER-OP-POOL-DEPOSIT-V1/<mode>`) with `envelopeBinding =
    statementDigest` on every path; the sender memo's `toUA_1 = 0` on commit-reveal, `Y_t1 = H_pool` the marker on both
    paths (ZAP-0015 (7); spec review A-4, E-11, R-10).
17. `minDecoyFee`'s floor exempted for the pool leg rather than a creation refusal (ZAP-0015 (7); spec review A-4).
18. The shared payment KEM record: `family` a `uint8` enum (1 `zether-pool`, 2 `pqz-pool`), the portable domain, any
    `uaMessage`-signing kind may publish, the seed path keyed by `ua` and `version` as CLI-SGN-0043, the
    `SCAAS-POOL-DELIVERY-V1` KDF (ZAP-0054; spec review A-9). No view tag in the Zether record (ZAP-0055; spec review F-8).
19. `poolSeed` per UA from the BIP-39 seed (per Zether UA until Codex ALL-11, call 32); field elements by a 64-byte HKDF and a counter re-draw (ZAP-0053).
20. `CREATOR`'s creator memo in the delivery record (ZAP-0055; spec review A-7); `assocLabels` and `assocIndex` in state
    (ZAP-0010, ZAP-0012; spec review A-5; now `depositLabels` and `depositIndex` in every mode, call 29); the sealed `k`
    and the quarantine of unrequested pairs (ZAP-0056; spec review E-4; the quarantine replaced by call 27).
21. The ragequit's payout skips the receiver check `R` and `PAUSE` (ZAP-0022; spec review A-15). **Approved by the owner
    2026-11-30** as a CTR-GOV-0017 addition (ARCH-POS-0031's Change).
22. Test-SRS keys refused by a pinned transcript hash at deploy and `initialize` (ZAP-0009; spec review A-10); now by
    per-circuit key digests (call 35).
23. No batch exclusion; `PAUSE` first instead (ZAP-0025, ZAP-0046; spec review E-6). No second output leaf for the `CREATOR`
    in-pool transfer (ZAP-0033; spec review A-11). **Approved by the owner 2026-11-30**, with exclusion after a pause.
    **Revised by the owner 2026-11-30:** neither `PAUSE` nor bit 5 `FREEZE` is required on a pool token of kinds 10 / 11
    (it was: `PAUSE` required); without `FREEZE` no exclusion, without `PAUSE` an exclusion can be delayed by deposits
    (ZAP-0002, ZAP-0025).

Added by the second fix round (2026-11-30, spec review R-1 … R-10 and the owner's answers):

24. The opening PoK (ZAP-0067) also on the auditor link's `link.cCp`, on both withdraws, beside the hidden-amount
    entries the owner named: the link's commitment rests on the same CP column, so no CP commitment's soundness waits
    on the written argument. **Approved by the owner 2026-11-30.**
25. A pool credit's `keyEpoch` stored with `R_w`; on-chain `ZetherDisclosure` does not cover a pool credit in this spec
    (off-chain opening from state only; ZAP-0013, spec review R-4).
26. `poolAssocLabels` returns `(label, excluded)` per position and `assocLabels[i]` keeps the excluded label, rather
    than zeroing it (ZAP-0012, ZAP-0025; spec review R-5); now `poolDeposits` and `depositLabels[i]` (call 29).
27. A receiving address bound to its payment KEM version in `nk_k` (in `d_k` since ruling 14); the request's recipient UA is the UA (any kind,
    call 32) whose `poolSeed` derives `a_k`, from the same seed as that version's KEM key (Codex RR-8); the request-log quarantine dropped (ZAP-0053, ZAP-0056; spec review R-6).
28. `poolExclude` does not itself check `PAUSE` (the owner's "exclusion after a pause" read as the issuer's order,
    ZAP-0025). **Approved by the owner 2026-11-30.**

Added by the Codex review's fix round (2026-11-30, Codex ALL-1 … ALL-19):

29. Recovery and auditing by ordered whole pages only: a spend log `spends[i]` (one slot per withdraw and ragequit) and
    the deposit list `depositLabels[i]` in every mode (one slot per deposit; was `assocLabels` under `CHAIN_DERIVED`),
    with `poolSpends` and `poolDeposits`; no read keyed by a note's value (ZAP-0008, ZAP-0012, ZAP-0056, ZAP-0066; ALL-1).
30. Dropped by the owner 2026-12-01 (B-14): the terminal spend at a full tree; a full tree is a stated limit (ZAP-0069).
31. `NAMED_ASP`: the ASP's whole leaf list per root published off chain, authenticated by the root in state;
    spendability against the ASP window, with an *at risk* state (ZAP-0026; ALL-7).
32. `poolSeed` per UA of any kind; an `msig` depositor's note secrets held by the building member's seed (ZAP-0053;
    ALL-11).
33. A deposit's `ρ` binds the label's source and nonce, the leaf's owner and a fresh salt per build (ZAP-0053; ALL-12).
34. `poolExclude` with the trailing chain word and `RefRequired()`; the router op `mtxZetherPoolExclude` signing the siblings
    (ZAP-0025; ALL-3; CTR-GOV-0028 sets the word, the op shape is the controller's).
35. Per-circuit key digests `POOL_KEY_DIGESTS` and LegoGroth16's two transcript hashes pinned; `PoolKeyDigest` at
    deploy and `initialize`; CI rebuilds every key from its proof system's artefacts (ZAP-0009, ZAP-0042, ZAP-0043; ALL-2).
36. The shared payment KEM record keeps per `(ua, family)` its versions in publication order with count and page views;
    `paymentKemLatest` is the last published (ZAP-0054; ALL-9). The PQZ anonymity spec takes them (PQP-0080 at `2eefe1327`).

Added by the Codex re-review's fix round (2026-11-30, Codex RR-1 … RR-12):

37. Dropped with the terminal spend (owner 2026-12-01).
38. A reader's checkpoint bound to a block and `assocEpoch`, a full reread of the deposit pages on an epoch change
    (ZAP-0056; RR-4).
39. The `NAMED_ASP` wallet states, with *excluded* only when every window root's list is verified (ZAP-0026; RR-7).
40. The `circuitId` map and the versioned key-digest preimages, points in EVM form (ZAP-0009; RR-9).

Added by the Codex second re-review's fix round (2026-11-30, Codex R2-1 … R2-6):

41. Dropped with the terminal spend (owner 2026-12-01).
42. The `msig` custody attestation `ZetherPoolCustody`, signed off chain by the building member as itself and checked
    by every cosigner's wallet before approving; the display separates spending from recovery and ragequit (ZAP-0053;
    R2-3).
43. The local import rule for an off-chain replacement opening: rebuilt against the scanned pages, pool and position
    matched, spend status followed, merged by `(pool, leafIndex)`; failures local (ZAP-0054; R2-4; Q5 = (c) kept).

Added by the layer split (2026-12-01):

44. The SDK's own refusal names (ZAP-0077) and the split of the vector rows by generator (ZAP-0079).

Added by the contract-layer review's fix round (2026-12-01; 45 and 46 confirmed by the owner the same day, owner rulings):

45. Every pool entry a direct call, none on `mtxSelectors()` / `_uaAllowed` (ZAP-0084): no envelope to strip (B-4), a
    ragequit reachable under `PAUSE` and for a frozen depositor at fee 0 (B-2), the hidden deposit's relayer paid by
    `t.beneficiaryUA` only, rather than an `envelopeBinding` field in every signed statement.
46. No aggregate sink account: `sinkC`, `sinkD`, `sinkCount` dropped; ruling 6's credits in state are each deposit's
    `R` (ZAP-0005; B-13).
47. The commit-and-prove column in the evaluation form the research note sized (one `π_k(ζ)` per committed value,
    added to `PI(ζ)`, batched into the opening), over the spike's PLONK verifier as built (ZAP-0038, ZAP-0070; L0/L1
    review Z-2; the owner may override).
48. The `β` preimage absorbs each point as `SolidityTranscript` does, `x ‖ y` (48 bytes each, 96 per point): the
    upstream form and the spike verifier's, not ZAP-0036's 128-byte calldata encoding (build Task 6, 2026-12-02; corrects the
    wording of the Codex C-6 fix).

Controller calls 64–69 (2026-12-02, the L4 SDK review; one call for both designs each, 67 Zether only) are listed once
in the PQZ anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's
side: 64 the payee's key in the request, nothing secret of a destination read (as restated by the owner 2026-12-02,
ruling 14: public data keyed by the payee may be read; ZAP-0054, ZAP-0056, ZAP-0076); 65 the gateway
door for the pool entries (ZAP-0057, ZAP-0077); 66 the proof's root at the head, the rest at a final block (ZAP-0056,
ZAP-0060); 67 the final transcript, no second pin (ZAP-0048, ZAP-0078); 68 the tree calls in `ua-rs` (ZAP-0076, ZAP-0079).

Controller calls 70–72 (2026-12-02, the O4 review's second round; one call for both designs each) and the owner's late
dedication ruling (2026-12-02; owner: yes; ruling 14) are listed once in the PQZ anonymity spec's §17 and recorded in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 70 the shared and full keys cover the
versions of the exporting seed, an `msig`'s other members' versions outside them, the import checking the versions the
root rebuilds (ZAP-0087, ZAP-0075); 71 no request before the dedications are confirmed, the export carrying them (ZAP-0077,
ZAP-0078, ZAP-0087); 72 the rest of the round as proposed (ZAP-0054's chain-free version, ZAP-0087's re-read and `CREATOR`
reach, ZAP-0077's rows and tests).

Controller calls 73–78 (2026-12-02, the O4 review's third round, `fable-R3.md`; one call for both designs each) are
listed once in the PQZ anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change;
this design's side: 73 `seq` in `UAPaymentRequestRecord`, equal to the token's count, the used-key slot and
`UAPaymentRequestUsed` dropped (ZAP-0054, its §10 row); 74 no `channel` byte, a dedication is token → version for every
request of the token, off-chain or published (ZAP-0054, ZAP-0087, ZAP-0077); 75 the `u16` count with the SDK's cap of
1,024, `point` and `prior` out of the wire form, kept in the sealed store as display data, `point` the block of the
version's `setPaymentKemKey`, `prior` a list, custody role 3 kept (ZAP-0087, ZAP-0078, ZAP-0075); 76 one confirm call,
`zether_anon_dedications_confirm`, and versions listed at import that no entry names are shared (ZAP-0087, ZAP-0077); 77
a late dedication republishes the token's published request, shown pending until it lands (ZAP-0087, ZAP-0077); 78
reviews R3-N-1, R3-C-2, R3-X-2 and R3-X-4 as proposed (the node rows, ZAP-0054's views and reads, ZAP-0053's role 3,
§12 and the overview's ruling 14).

Controller calls 79–85 (2026-12-02, the O4 review's fourth round, `fable-R4.md`; one call for both designs each) are
listed once in the PQZ anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change;
this design's side: 79 a payment by UA alone built only from verified records: `setPaymentRequest` keeps the record's
signature by SSTORE2 (no new slot, ≈ 1,530 per byte), the payer rebuilds both digests and checks both signatures under
key data whose hash is the UA, an `msig` at a structure version ≥ 1 only under the majority option with at least three
nodes (amended by call 93: every `msig` payee), `AnonRequestUnverified`, the residual risks of
[ZAP-0054](2026-11-30-zether-anonymity-contract.md#ZAP-0054) including a genuine signed request that never landed (ZAP-0054, its §10 row, ZAP-0056, ZAP-0076, ZAP-0077, §12); 80 a signed request kept pending until it
lands or is dead, and a pending one republished at a late dedication (ZAP-0077, ZAP-0078, ZAP-0087); 81 the confirm call
adds entries, contradictions and ill-formed lists `Argument`, the carried list complete for the versions at the
export, the import's status display, any handle refusing a version first seen (ZAP-0087, ZAP-0077), amended by call 297 (no
version is shared for being unnamed; a shared or a full view handle waits for a new export); 82 the 1,024 cap
enforced by `ua-rs` (ZAP-0087, ZAP-0076, ZAP-0077); 83 role 3 checked against the cosigner's kept role-2 attestation
(ZAP-0053, ZAP-0077, ZAP-0078); 84 the republication sent after the version's record lands, the dedication point from the
`UAPaymentKemSet` event (ZAP-0077, ZAP-0078, ZAP-0087); 85 the public deposit by UA alone and the publication's
`KemVersionDedicated` tests (ZAP-0077).

Controller calls 86–96 (2026-12-02, the O4 review's fifth round, `fable-R5.md`; 86–92 number the controller choices
beside the owner's ruling "payment KEM at UA registration", 93–96 the round's other rows; one call for both designs
each) are listed once in the PQZ anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s
Change; this design's side: 86 the entry outside the PoP (ZAP-0054); 87 an `msig` and the group-key kinds
(`0x0110`–`0x0113`, `0x0121`) carry no entry by default, registering at first receive on the group's choice after
ZAP-0053's custody terms are shown, and the contract's `msig` fact corrected (a PQ-eligible `msig`'s `pop` slots may sign
an entry) (ZAP-0054, ZAP-0053, ZAP-0074, ZAP-0075, ZAP-0077); 88 `registrationOf` returns `paymentKems` empty, the blob does not
move, the "same state" vectors true (ZAP-0054); 89 six registration selectors (`registerBlsMulti` `0x5f0c0ad6` →
`0x8af5d800` added), `UARegistered`'s topic 0, the node rows, `portable.json`'s registration rows regenerated, an ABI
vector row (ZAP-0054, ZAP-0079); 90 `paymentKemFamilies()` as the family list, the SDK's fallbacks (ZAP-0054, ZAP-0077); 91
one entry per family through `setPaymentKemKey`'s path (ZAP-0054); 92 the split's figures from the measured rows (the
cached path splits by 2^24), `setPaymentKemKey`'s row with its signature, ARCH-POS-0033 cited without a figure until
branch `register-split-66` merges, the send order (ZAP-0054, its §10 rows, ZAP-0077); 93 every `msig` payee only under
the majority read with at least three nodes (ZAP-0054, ZAP-0076, ZAP-0077, §12); 94 the payer's key-data read, the forms,
an ERC-1271 member refused, `UAPaymentSigLength` (withdrawn by call 97) (ZAP-0054, ZAP-0076); 95 the operator note (NODE-GW-0003,
`sponsorship.md`, `job-api.md`); 96 the small rows (ZAP-0087, ZAP-0075, ZAP-0076, ZAP-0079).

Controller calls 97–104 (2026-12-02, the O4 review's sixth round, `fable-R6.md`; one call for both designs each) are
listed once in the PQZ anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change;
this design's side: 97 `setPaymentKemKey` and the registration's entries store `kemPk ‖ sig` by `writeChunks`, as
`setKemKey`, `UAPaymentSigLength` withdrawn, a request signature `SSTORE2.write` cannot store refused
`SSTORE2WriteFailed` (ZAP-0054, its §10 row); 98 a registry without `paymentKemFamilies()` is no target of this release,
refused by the SDK by name (`RegistryReleaseUnsupported`), no earlier selectors or topic 0 kept (amends call 90;
ZAP-0054, ZAP-0077); 99 the vector rows that move named by rule, `ua/nested.json` included, the registration blob `v: 1`
without `paymentKems` (ZAP-0054, ZAP-0079); 100 the node's `PLAIN` (`REG`) rows, not `TYPED` (ZAP-0054, NODE-GW-0003); 101
`UARegistered` emits `paymentKems` empty (ZAP-0054); 102 the payer's key data as `registrationOf` returns it, the
`bls12381-multi` form included (ZAP-0054, ZAP-0076); 103 the quota's follow-up jobs are the node's own split's
(NODE-GW-0003, `sponsorship.md`); 104 the `msig` tests that pin the version tag (ZAP-0054, ZAP-0076, ZAP-0077).

Controller calls 105–108 (2026-12-02, the O4 review's seventh round, `fable-R7.md`; one call for both designs each)
are listed once in the PQZ anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s
Change; this design's side: 105 the payer's key data keyed on the kind (an updated `msig`'s `keyPtr` is no key data;
ZAP-0054, ZAP-0076); 106 the payment KEM record's pointer list read with its length word bounded, and pinned (ZAP-0054,
ZAP-0077); 107 the request-signature bound's vector built from a valid `msig` (ZAP-0054); 108 a UA registered from a
registration blob registers at first receive (ZAP-0054, ZAP-0077).

Controller calls 109–117 (2026-12-02, Codex's pass on the L0 changed by O4, `codex-L0.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 110
full-line tracking by an incoming key only for a note delivered with `passed = 1`, an unpassed delivery reported by
the scan, both flags tested (ZAP-0028, ruling 14, §11, §12, ZAP-0087, ZAP-0078); 111 who reads a hidden payout (ZAP-0064,
§12); 112 the tiers by their handles, `ask` the indispensable spend-secret input (ZAP-0028, ruling 14); 113 a `LINEAGE`
ragequit shows an incoming key's holder its delivered note's `nf` by the public index (ZAP-0028, ZAP-0087, ruling 14,
§11, §12); 115 the `ak` negative a complete witness with a wrong `ask`, the `wMemo` `nk` case on hidden `LINEAGE`
withdraws only (ZAP-0073, the L0 plan); 116 circuit 7's baseline 14,927 (ZAP-0034). Calls 109, 114 and 117 are PQZ's
only.

Controller calls 118–125 (2026-12-02, Codex's re-check of the L0 pass, `codex-L0-R2.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 118
each tier's power one material-based rule with its consequence table and tests (ZAP-0028), the readers of a hidden
payout by the current `nsec` and the credit (ZAP-0064), the tier table and the API's refusals apart (ZAP-0087), the export
confirmation, §11's view-key text and §12's table, ruling 14 annotated; 119 the view-key vectors (both change notes
spent against a full-view control, a withdraw then a ragequit of its change, a `CREATOR` ragequit proof from an
incoming opening); 124 the key-chain negatives over every variant they apply to (ZAP-0073, the L0 plan's Tasks 10, 11).
Calls 120–123 and 125 are PQZ's only. By the owner 2026-12-02, option a: call 118's consequence table (ZAP-0028's rows)
and ZAP-0087's "Computes" column are withdrawn, its material rule kept; call 119 is withdrawn with them.

Controller calls 126–129 (2026-12-02, Codex's third L0 check and Fable's eighth round, `codex-L0-R3.md`,
`fable-R8.md`) are listed once in the PQZ anonymity spec's §17 and recorded in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 126 the spend tier's material and the
witness's sources by branch (ZAP-0028, ZAP-0087); 127 PQZ's cooperative ragequit made Zether's (ZAP-0022, ZAP-0046 unchanged);
128 the auditor reads `w` whenever the copy is present (ZAP-0063, ZAP-0064, §12, §14); 129 Task 10's cheats and mutants
grouped by circuit (the L0 plan).

Controller calls 130–140 (2026-12-02, Codex's fourth L0 check and Fable's ninth round, `codex-L0-R4.md`,
`fable-R9.md`) are listed once in the PQZ anonymity spec's §17 and recorded in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 130 the known-disclosures list as upper
bounds (§11, §12, ruling 14 annotated, ZAP-0075); 131 the display states (§11, ZAP-0078, §14); 132 the guarantees' wording
and tests (ZAP-0028, §14, ZAP-0076's tests); 133 the witness's sources and the seed scope (ZAP-0028); 134 recovery and import
(ZAP-0053, ZAP-0054); 135 the cooperative exit at a full tree (ZAP-0069) and the owner's approval row (ZAP-0075); 136 the
handoff (ZAP-0077, §14); 137 ZAP-0023; 138 the auditor reader and `auditorCopy` (ZAP-0074, ZAP-0075, ZAP-0077, §14); 139 Task
10's range pair (the L0 plan). Call 140 is PQZ's only.

Controller calls 141–153 (2026-12-02, Codex's fifth L0 check and Fable's tenth round, `codex-L0-R5.md`,
`fable-R10.md`) are listed once in the PQZ anonymity spec's §17 and recorded in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 141 the known-disclosures list as
unconditional upper bounds (§11, §12, ruling 14's annotation, ZAP-0075); 142 the assumptions paragraph and the secret per
guarantee (ZAP-0028, §14, the L0 plan's Task 15); 145 the handoff's local verify with ZAP-0036's checks (ZAP-0073, ZAP-0077,
§14); 146 the outgoing deposit restored by its public identity (ZAP-0053, ZAP-0078, §14); 147 traversal only on handles
that return the nullifier (ZAP-0056); 148 scope by the seed's role and `nk` per seed (ZAP-0028, ZAP-0053, §14); 149 the change
owner's sources (ZAP-0028); 150 hidden credits' amounts (ZAP-0053, ZAP-0078, §11, §14); 152 the change payee on the
hidden-amount withdraw (ZAP-0077, §14). Calls 143, 144, 151 and 153 are PQZ's only. Call 131's reading is the owner's
(owner: yes, 2026-12-02, Q5 ok).

Controller call 154 (2026-12-02, Fable's eleventh round, `fable-R11.md`) is listed once in the PQZ anonymity spec's
§17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: the ruling 14
annotation and §12's view-key row (F11-2); G5's delivery clause and builder, G2's sibling (F11-4, ZAP-0028); the strict
verify's home (F11-6: ZAP-0073's strict entry, `poolVerifyRagequit` in ZAP-0074 and ZAP-0076, ZAP-0077's `…_sign`, the L0
plan's Task 13); the outgoing deposit's opening in the vault (F11-7, ZAP-0078); the traversal's seed by mode (F11-8,
ZAP-0028, ZAP-0053). F11-1, F11-3 and F11-5 are PQZ's only.

Controller calls 155–172 (2026-12-02, Codex's sixth L0 check, `codex-L0-R6.md`) are listed once in the PQZ anonymity
spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 155 A5 as
knowledge soundness of fresh proofs and the stored leaf's binding, G1 against the honestly generated note it targets
(ZAP-0028; Codex V-1); 156 G6's secret as the depositor UA's authorization policy, quorum included (ZAP-0028; V-2); 157
`CREATOR` traversal by the current note's `ρ`, a successor followed when its `ρ′ = hash2(RHO, ρ, 0)` or its opening is
held (ZAP-0028; V-3); 158 `verify_strict` for the ragequit circuits 16 and 17 only, the `cCp` and Σ / PoK fixtures
through the verifiers that consume them (ZAP-0073, the L0 plan's Task 13; V-4); 159 the named byte-check failure
`BadProof(Subgroup)` asserted at the boundary (Task 13; V-5); 160 the typed `DepositSource` and the pinned hidden and
public labels (Task 4, ZAP-0024; V-6); 164 the flag constraints' implications and paired mutants (Task 9; V-10); 167
the PLONK copy compared with masking on (Task 5, ZAP-0035; V-13); 170 the key digest varied by `role` alone (Task 14,
ZAP-0009; V-16); each owner: no, SPECIFIED. Calls 161–163, 165, 166, 168, 169, 171 and 172 are PQZ's only.

Controller calls 173–192 (2026-12-02, Codex's seventh L0 check, `codex-L0-R7.md`) are listed once in the PQZ anonymity
spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 173 the rework
list's Tasks 4, 5 and 9 (the L0 plan; W-1); 174 ZAP-0073's flag constraints as one group with Task 9's paired kills
(W-2); 175 G6's threshold wording (ZAP-0028, CTR-UA-0036; W-3); 178 ZAP-0033's depositor, revocability and `PAUSE` claims
narrowed to notes whose live opening the depositor holds (W-6); 179 the hidden withdraw's points prepared once before
`ctx` (Tasks 5, 12; W-7); 180 `verify` with the external `cCp` points (Task 5; W-8); 183 Task 14's reproducibility
check (W-11); 185 the detached tag-flag mutant (Task 9; W-13); 186 the test-only zero challenge (Task 12; W-14); 189
A5's zero knowledge (ZAP-0028; W-17); each owner: no, SPECIFIED. Calls 176, 177, 181, 182, 184, 187, 188 and 190–192 are
PQZ's only.

Controller calls 193–208 (2026-12-02, Codex's eighth L0 check, `codex-L0-R8.md`) are listed once in the PQZ anonymity
spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 193 one
consuming proving entry per committing proof, no public CP opening (ZAP-0038 condition 5; the L0 plan's Tasks 5, 6, 12;
X-1, W-7); 194 the digest's two forms (ZAP-0070, Task 12; X-2); 195 finality and `wMemo` qualified (ZAP-0033, ZAP-0064;
W-6); 200 decision 8's reproducibility check (W-11); 201 the ragequit's one flag (ZAP-0033; X-8); 204 the CP binding
test in Task 7 and Task 12 after 10 and 11 (X-3); 205 the 1,984-byte example (ZAP-0070; X-9); 208 ZAP-0051's
qualification (R8 lead); each owner: no, SPECIFIED. Calls 196–199, 202, 203, 206 and 207 are PQZ's only.

Controller calls 209–217 (2026-12-02, Codex's ninth L0 check, `codex-L0-R9.md`) are listed once in the PQZ anonymity
spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 209 the L0
plan's proving and verifying properties P1–P6 in place of signatures and struct layouts (Y-1, Y-3, Y-4); 210 the
digest per statement (ZAP-0070; Y-2); 211 what `nsec` reveals (ZAP-0064; Y-5); 216 the committed-circuit refusal on the
deposit (Task 7; X-3); 217 freshness per role and one seed per call (Task 12; Y-9, Y-4); each owner: no, SPECIFIED.
Calls 212–215 are PQZ's only.

Controller calls 218–222 (2026-12-02, Codex's tenth L0 check, `codex-L0-R10.md`) are listed once in the PQZ anonymity
spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 218 the
deposit's digest `D`, absorbed unreduced by its Σ link and PoK and taken `mod r` by PLONK (plan P1, P2, ZAP-0070; Z-1);
219 the digest an L0 row carries, by the prover that made it (plan decision 6; Z-2); 221 P1's rule names the CP
opening (Z-4); each owner: no, SPECIFIED. Calls 220 and 222 are PQZ's only.

Controller calls 223–225 (2026-12-02, the Fable check of the R10 fix, `fable-L0-R10fix.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 223
the P1 call computes a committing withdraw's digest and the plain prover takes `ctx` from its caller (plan P2; F10-1);
225 a test's recompute of a `"call"` digest is encoded in the test itself (plan decision 6; F10-3); each owner: no,
SPECIFIED. Call 224 is PQZ's only.

Controller calls 226–230 (2026-12-02, Codex's eleventh L0 check, `codex-L0-R11.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 226
the condition-4 value-mismatch fixtures are entry-bound, under the digest of their own fields and points (plan
decision 6, Task 12; AA-1); 229 a task's implementation is committed before its mutants run (AA-4); 230
`nonce_log_no_repeat` over two fresh calls (Task 12; AA-5); each owner: no, SPECIFIED. Calls 227 and 228 are PQZ's
only.

Controller calls 231–234 (2026-12-02, the Fable check of the R11 fix, `fable-L0-R11fix.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 232
the condition-4 fixtures are stored, seeded rows that Task 15 regenerates (F11-2); 233 a survivor's fix is committed
before the mutants run again and the last commit holds the record only (F11-3); 234 `nonce_log_no_repeat` names the
deposit's two calls beside the withdraw's (F11-4); each owner: no, SPECIFIED. Call 231 is PQZ's only, and so are calls 235–237 (2026-12-02, the Fable check of that fix,
`fable-L0-F11fix.md`), listed and recorded in the same two places.

Controller calls 238–244 (2026-12-02, Codex's twelfth L0 check, `codex-L0-R12.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 238
the credit's and the auditor link's condition-4 fixtures recompute their digest in the test (AB-1); 239 the mutant
list is committed with the implementation (AB-2); 240 ZAP-0028's A5 states the `NODE` hash's collision resistance and
the path binding it gives (AB-3); 241 Task 17 makes ZAP-0079's product-transcript proof rows, one per circuit (AB-4);
each owner: no, SPECIFIED. Calls 242–244 are PQZ's only.

Controller calls 245–266 (2026-12-02, two Fable full passes over L0, `fable-L0-full-zether.md` and
`fable-L0-full-pqz.md`) are listed once in the PQZ anonymity spec's §17 and recorded in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side, 245–256: 245 collision resistance under
`OWNER` and `IVK` in A5 (FZ-1); 246 the observer case of G1 withdrawn and stated as a residual (FZ-2); 247 the
out-of-span forged proof (FZ-3); 248 cheats and mutants for the constraints ZAP-0073's list lacked (FZ-4); 249 one
negative and one mutant per Σ equation (FZ-5); 250 Task 8's and Task 9's cheats at every circuit (FZ-6); 251 the PoK's
digest form at the withdraw (FZ-7); 252 the strict entry's mutants (FZ-8); 253 the selector test named and run over
every key (FZ-9); 254 `a2` for `o2` (FZ-10); 255 the `β` preimage rows (FZ-11); 256 §14's 19 circuits; each owner:
no, SPECIFIED. Calls 257–266 are PQZ's only.

Controller calls 267–274 (2026-12-02, the Fable check of that fix, `fable-L0-FZFPfix.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 267
call 246's residual becomes assumption A6 of ZAP-0028 (simulation extractability of the PLONK copy, the Σ links and the
PoKs; UNAUDITED, for the next audit round), under which G1 holds for an observer of honest proofs and T3 stands, with
`retarget_refused` per spend kind (F13-1 … F13-3); 269 the Σ equations' list of negatives and mutants (F13-5); 270
the strict entry's `Encoding` and `Length` checks (F13-6); 273 fixture parameters named (F13-9); each owner: no,
SPECIFIED. Calls 268, 271, 272 and 274 are PQZ's only.

Controller calls 275–285 (2026-12-02, Codex's thirteenth L0 check, `codex-L0-R13.md`) are listed once in the PQZ
anonymity spec's §17 and recorded in [ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 275
A6 scoped to a party without a witness for the new statement (AC-1); 278 what the cited theorem gives (AC-4); 280
`retarget_refused`'s digest-equality assertion (AC-6); 281 `cp_out_of_span` entry-bound (AC-7); 284 the `passed`
boolean fixture at circuit 17 (AC-10); each owner: no, SPECIFIED. Calls 276, 277, 279, 282, 283 and 285 are PQZ's
only.

Controller calls 286–291 (2026-12-02, the Fable check of that fix, `fable-L0-ACfix.md`; the owner closed the L0 review
loop after this round) are listed once in the PQZ anonymity spec's §17 and recorded in
[ARCH-POS-0031](../../decisions/ARCH-POS-0031.md)'s Change; this design's side: 287 the citation claims nothing specific
of the cited theorem's conditions (F14-2); 288 `ctx` as each entry's own digest, the deposit and the ragequit included
(F14-3); 289 call 267 notes call 275's scope (F14-4); 290 `retarget_refused`'s digest assertion on the two `"call"`
withdraws (F14-5); each owner: no, SPECIFIED. Calls 286 and 291 are PQZ's only.

Controller calls 292–310 (2026-12-14, the Codex re-reads of the L3 and L4 specs) are listed once in the PQZ anonymity
spec's §17; this design's side: 296 the SDK's own records sealed by `ua-rs` in a second form (ZAP-0074, ZAP-0078);
297 `knownVersions` in a shared or a full view-key export, the `check` domain `-V2` (ZAP-0087, ZAP-0077, ZAP-0078);
298 role 1 of the custody attestation binds the payee: `recordDigest` the hash of `ZetherPoolCustodyDeposit`, the
cosigner's check rebuilding it with the payee it shows (ZAP-0053, ZAP-0074, ZAP-0075, ZAP-0077; Codex full read C-1);
299 `poolScan`, `poolImport` and `poolRecover` return the payment KEM version that opened a note's delivery (ZAP-0074,
ZAP-0077; B-26); 300 every public-amount withdraw is landed with `payout: unproven`, an in-pool transfer reported
apart as `change: proven`, the stated limit of 2026-12-13 read over both forms (ZAP-0077; C-2); 301 attempts the
landed record cannot tell apart are all named, the relayer paid not stated, no event read required (ZAP-0077; B-24);
302 the announce's `fee_min` names one minimum per priced entry, `withdraw_hidden` beside `withdraw` (the node spec's
ZAP-0089, ZAP-0077; B-21); 303 withdrawn by 304: no gateway route for a registered UA's standalone registry writes, which are a self-relay
or the job API's plain `registry` row (NODE-GW-0003, ZAP-0077; B-22); 305 withdrawn by 306: no
attempt is proved ahead and held unsent, an attempt is built only for a relayer holding no live job of the operation
and sent when built (ZAP-0060; fix re-read 2, Z-R11, Z-R12; 306's reading of a `dead` job superseded by 307, then
by 308); 307 withdrawn by 308; 308, replacing 307, 306's reading of a `dead` job and the B-23 rule: a job read
`dead`, whatever its error, ends the SDK's work on that attempt, nothing is built or posted because of it and no
further attempt of that operation is built by the SDK, the status ends no row and no operation, the SDK reports
the operation's state with the job's error, and a new attempt starts only with the caller's new call, a first
submission (ZAP-0060; fix re-read 4, Z-R20 to Z-R22); 309 the SDK specs restate no node rule: the identity of a
post and its answer are the node spec's alone (ZAP-0090, which extends NODE-JOB-0022's next generation to the pool
entries), and two withdraw calls of one device whose kind-1 records coincide are each `payout: unproven`, neither
recipient stated as paid (ZAP-0060, ZAP-0077, ZAP-0090; fix re-read 5, Z-R23 to Z-R27); 310 NODE-JOB-0022 is the
one rule of when a door-A post takes the next generation, ZAP-0090 and the node plans' SH-D name every clause of
`docs/node/` the staged amendment changes (NODE-JOB-0004's generation sentence and the durable EVM door's sentence
in `gateway.md` beside call 309's two), and ZAP-0060's last restatement of a node answer is removed (ZAP-0060,
ZAP-0090; fix re-read 6, Z-R28 to Z-R31);
each owner: no, the owner may override, SPECIFIED. Calls 292 to 295 are PQZ's only.

## 17. Open questions for the owner

- **Q1 — Where the code lives.** The spike's pool is 45,313 B, of which Poseidon ≈ 33 KB [measured]; the Zether kinds are
  17.8–31.2 KB today, under the 60 M form line of ≈ 35 KB. Proposed: state in the token (ZAP-0004), the bodies in a linked
  external library and Poseidon in a second one with one call per tree update (ARCH-POS-0029's preferred split); the other
  option is a separate pool contract beside the token. A split is the owner's to approve. **Answered (owner 2026-11-30):
  as proposed: state in the token, the bodies and Poseidon in linked external libraries.**
- **Q2 — The hidden-amount withdraw** (a Σ link from a commitment to `w` to a fresh ElGamal credit and its auditor copy,
  ≈ 3.6 M [estimate], ZAP-0048): ruling 2 names hidden deposits; build the hidden withdraw in the same release, or after?
  **Answered (owner 2026-11-30): in the same release.**
- **Q3 — The payment KEM key's form.** "A separate payment KEM key version": its own registry record space (proposed,
  ZAP-0054, a registry release), or a dedicated version in the CTR-UA-0032 record space named in the payment request (no
  registry change, but the chat client must never pick that version)? **Answered (owner 2026-11-30): its own registry
  record space (ZAP-0054, a registry release); shared by PQZ anonymity.**
- **Q4 — A forged withdraw proof reaches the whole token** (spec review E-2; answered, below). A setup trapdoor, a circuit,
  verifier or library bug (the unaudited `jf-plonk`, the new CP column) lets one forged withdraw pay out of
  `SHIELD_POOL`, which backs every Zether holder of the token; because hidden deposits make the pool's inflow unknown to
  the contract, nothing bounds the pool's outflow by its inflow. Options and their costs:
  - **(a) Accept**, with the blast radius `totalShielded` stated (ZAP-0051, T15) and shown at token creation. Cost: none
    on chain; a token with the pool stakes its whole shielded supply on the pool's proofs until an ARCH-POS-0014 round
    covers them.
  - **(b) A per-pool bound**: a counter of value in (public deposits, plus a proven hidden-deposit total) against value
    out (public `w + fee`, plus a proven hidden total), a withdraw refused past it. The public half is one slot and
    ≈ 5 k gas per entry. The hidden half has no cheap form: the sink's sum `sinkC` is a Pedersen commitment of the
    hidden total under `(G, H_pool)` whose blinding is the sum of every depositor's `s`, which nobody holds, so no party
    can prove "out ≤ in" over it; a proven total needs a party that reads every amount (the auditor under `FULL`, a
    trusted role the design avoids) or public deposit amounts (against ruling 2). A bound on the public half alone does
    not hold, since hidden-sourced value leaves by any leg. A variant that does fit: a **rate limit**, a per-window cap
    on the pool's outflow (a fraction of `totalShielded` per `N` blocks; two slots, ≈ 10 k gas), which bounds the speed
    of a drain, not its total, and delays large honest withdraws; it helps only where someone can then stop the pool
    (`PAUSE` exists on kinds 10 / 11 only).
  - **(c) A pool-ledger separation**: the pool's value kept apart from the token's other shielded supply, so a forged
    proof drains the pool only. Public deposits and `PUBLIC`-leg payouts could use a separate public-unit account; but a
    hidden deposit moves an unknown amount out of an account backed by `SHIELD_POOL`, and a hidden or `ZETHER`-leg
    credit lands in an ordinary account, so separating them needs either public amounts at the pool boundary or a
    second balance class per Zether account (pool-origin value that cannot be unshielded beyond a pool-held backing):
    a change to every Zether entry and to fungibility, the largest cost of the three.
  **Answered (owner 2026-11-30): (a), no rate limit.** The blast radius of a forged withdraw proof (a setup or soundness
  failure) is the token's `totalShielded`, an accepted risk stated in ZAP-0051 and T15; no on-chain bound.
- **Q5 — Repairing a delivery record** (Codex ALL-10; **answered 2026-11-30: (c)**, no on-chain repair). ARCH-POS-0031's Change rules that an unreadable delivery
  record is the payer's to resend and the note stays in the pool, but names no path for the resent record into state:
  deliveries attach only to new leaves, so a fresh install rescans the original unreadable record, and repeating the
  deposit makes a second note. Options (a) and (b) each add an entry point the rulings do not cover; (c) adds none
(Codex RR-11). Options and their costs (the state figures are the payload's estimate, ZAP-0048):
  - **(a) A depositor-signed repair entry**, `mtxPoolRedeliver(bytes32 label, ZetherPoolDelivery delivery, uint64
    validUntilBlock, UASig auth)`: only for a deposit's own leaf (the record's `leafIndex`), signed by the record's
    depositor under `PURPOSE_ZETHER_POOL`, appended to `deliveries` for that leaf; the reader takes, per leaf, the first
    record that opens and passes the leaf check. Bounded: one signature per repair, ≈ 2.6 M state gas each. Does not
    reach a `CREATOR` in-pool transfer's leaf (the contract cannot tie a change leaf to a label).
  - **(b) An open append**, the same entry with no signature: anyone may append a record for any existing leaf; the
    leaf check authenticates it, the reader keeps the first record per leaf that passes and ignores later ones.
    Reaches every leaf (the `CREATOR` in-pool payer too, whose spend is anonymous); duplicates bounded only by their
    gas (≈ 2.6 M state each) and the reader's one decapsulation per record and version.
  - **(c) No on-chain repair**: the stated limit of ZAP-0054 stays (the resent opening off chain, kept in the payee's
    vault, outside seed-only recovery); under `CREATOR` the payer may instead ragequit and deposit again. Cost: none
    on chain; a note whose record was unreadable is lost to the payee on a seed-only restore.
  **With (c):** the original delivery record, its ciphertext included, stays in state as every delivery record does
  (ruling 8); only the replacement opening lives off chain, in the payee's vault. No repair entry exists, so Codex
  RR-11's on-chain requirements for (a) and (b) (replay protection, an unambiguous leaf per record) do not arise; the
  wallet's own validation and deduplication of the off-chain opening still apply, as ZAP-0054's import rule (Codex
  R2-4).

- **Q6 — Where the prover stands in the build order** (ZAP-0071; layer split of 2026-12-01). **Answered (owner
  2026-12-01): (b)**, replacing the earlier answer (a): the core mathematics (L0) first, then the contract with its
  verifying-key libraries and proof-carrying tests from the start; ARCH-POS-0022's layer list corrected (the mathematics
  below the contract). The question as asked: ARCH-POS-0022 lists the
  contract below the prover, but the contract's verifying-key libraries are generated from the prover's circuits and
  the setup (ZAP-0009, ZAP-0042 (3)), and every proof-carrying contract test needs the prover's proofs. Options: **(a)** the
  order as listed: the contract merges with its tests that need no proof (state, records, labels, capacity, the ledger
  invariant, layout and size pins, with keys and proofs only from a forge-only harness under `test/`, never `src/`), and
  the key libraries and proof-carrying tests land with the prover's merge; cost: the contract layer is merged before a
  release key exists. **(b)** the prover's circuits, key generator and vectors first, then the contract, then the rest;
  cost: the order differs from ARCH-POS-0022's list for this design, and the prover review comes first. **(c)** the
  contract and the prover as one build step, reviewed as two areas; cost: a larger first merge.
- **Q7 — The terminal spend at a full tree** (ZAP-0069, controller call 30; review B-14). **Answered (owner 2026-12-01):
  (b)**, in both designs: the terminal spend is dropped, a full tree is a stated limit (ZAP-0069, the PQZ design's PQP-0007).
  The question as asked: It serves a tree with 2^32
  inserts: at ≈ 2.69 M regular gas per insert, ≈ 1.2 × 10^16 gas, ≈ 74 years of full 60 M blocks at 12 s [estimate].
  It costs an is-zero gadget in three circuits (≈ 3–5 gates each), a flag bit in the nullifier record, a `wMemo` case,
  an SDK approval rule and about twelve vectors, in 18 keys. Options: **(a)** keep it (the review's fix round keeps it:
  without it a delivered `LINEAGE` note has no exit at a full tree, and PQZ's PQP-0007 holds the same rule); **(b)** drop
  it in both designs: deposits and withdraws revert `TreeFull` and the limit is stated (ragequit, which inserts nothing,
  stays; a `LINEAGE` note made for another owner is then locked at a full tree).
- **Q8 — Ruling 9 on the Zether design's kinds 10 / 11** (the owner's change of 2026-12-01 names the PQZ kinds 12 / 13).
  **Answered (owner 2026-12-01): (a)**, one rule on every chain (ZAP-0002, ZAP-0044, ZAP-0045). The question as asked:
  Today ZAP-0002 and ZAP-0044 keep `CHAIN_DERIVED` mandatory on 10 / 11 (controller call 2, owner-confirmed 2026-11-30).
  Options: **(a)** the same change for Zether (any association mode on 10 / 11, admission by the token's own sender
  and receiver rules, as PQZ's PQP-0070), with the PQZ design's companion rule `CHAIN_DERIVED` ⇒ `CREATOR`; **(b)** keep
  10 / 11 `CHAIN_DERIVED`-only (a difference between the designs on one ruling). One rule on every chain favours (a).

## 18. Operations: deploy, catalogue release, gas rows (SPECIFIED)

<a id="ZAP-0080"></a>**ZAP-0080 — What a release ships, deploys and measures.**

- **Factory catalogue release** (nothing deployed is upgraded): the token implementations of kinds 2, 3, 10 and 11 with
  `zetherPool` in `ConfidentialConfig` (ZAP-0001); the pool body library and the Poseidon library, linked, with their
  `LinkClosure` pins (§17 Q1); the verifying-key libraries with `POOL_KEY_DIGESTS` and the transcript pins (ZAP-0009); a
  release of the transfer verifier and `ZetherLib` carrying §2's changes; the layout pin of `scaas.zether.pool`; the
  size-gate rows; `typed_ops.json` and `selector_audit/`; `mtxSelectors()` and `_uaAllowed` unchanged (ZAP-0084),
tested so (R2-X-7).
- **Setup:** the pinned sha256 of the EIP-4844 2^15 sub-transcript as published, beside the release (ZAP-0041; no
  contribution of ours, owner 2026-12-06), the
  LegoGroth16 phase files where that option ships (PLANNED, ZAP-0043), and CI's generator check (ZAP-0042).
- **Registry release:** the payment KEM record space (ZAP-0054, one release for both designs). **GovernanceRouter
  release:** `mtxZetherPoolExclude` ([CTR-GOV-0034](../../decisions/CTR-GOV-0034.md)), in the contract release before
  the pre-freeze tag with the next testnet reset (a new router address; owner 2026-12-01), with its size-gate row.
- **Chains:** EIP-2537 on every EVM target (ruling 12); a chain without it is not a deployment target
  ([NET-EVM-0006](../../networks/evm.md#NET-EVM-0006), Changes of 2026-11-30 and 2026-12-05), so no per-chain
  confirmation under ARCH-POS-0018 is asked for the pool. Where the pool verifier set's probe answers `false`, `CUSTOM`
  reverts `VerifierUnsupportedOnThisChain` and `DEFAULT` resolves to off with no revert (ZAP-0002 as changed by
  [ARCH-POS-0038](../../decisions/ARCH-POS-0038.md)), whatever path the plain Zether token takes there (chain-support §3's
  ARCH-POS-0018 entries concern the plain token; review B-16). (Corrected 2026-12-06, from the L2 plan: the sentence
  said "refused at creation" and predated ARCH-POS-0038.)
- **Node:** the rows of ZAP-0057, in the node's own round.
- **Deploy scripts** deploy and link the libraries, refuse a key library whose digest is not the release's (ZAP-0009),
  check that the token's creation and the largest entry fit the chain's block (ZAP-0048), and Blockscout-verify every
  deployed contract, the libraries included.
- **Gas rows** (ARCH-POS-0033: regular and state apart, per chain profile and signer key class, in `reference/` and
  `sdk_gas/`, ZAP-0048), one row per entry and per variant that changes its cost:

  | Entry | Variants with a row of their own |
  |---|---|
  | `mtxPoolDepositHidden` | `depositProofSystem`, association, delivery (`CREATOR` memo), disclosure mode (BUNDLE or commit-reveal), the first insert of each tree |
  | `mtxPoolDepositPublic` | association, delivery, depositor key class, the first insert of each tree (round-2 review Z-9) |
  | `mtxPoolWithdraw` | leg (`PUBLIC`, `ZETHER` with a first credit), association, `CREATOR` in-pool transfer with delivery, auditor link |
  | `mtxPoolWithdrawHidden` | association, `CREATOR`, auditor link, delivery, disclosure mode, a first credit and a `pendC`-only `pending` |
  | `mtxPoolRagequit` | source (hidden: a first credit), depositor key class |
  | `poolExclude` and the router's `mtxZetherPoolExclude`, `mtxPoolSetAspRoot` | signer key class |
  | the token's creation with the property; the family-1 payment KEM record | — |
  | `setPaymentRequest` (Codex L3L4 C-16) | family, signer key class |
  | registration with payment KEM entries (Codex L3L4 C-16) | entry count, signer key class |

  Until a row is measured the SDK quotes by its estimate rule (ZAP-0078); a pin moves only with old → new figures in the
  commit.
