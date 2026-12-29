# PQZ anonymity: L5, app cores

**Status:** §28.3's test BUILT (2026-12-27, branch `pools-l5`); §28.1 and §28.2 SPECIFIED, held by review
(`runs/2026-12-27-pools-l5-review.txt`); the payment request's transport SPECIFIED. Written 2026-12-08 from the frame of
2026-12-01 (owner 2026-12-01: one file per layer). Reviewed once by Fable (2026-12-08); revision 2 is not reviewed again. Everything cryptographic is **UNAUDITED**
([ARCH-POS-0014](../../decisions/ARCH-POS-0014.md)). The overview, [2026-11-30-pqz-anonymity.md](2026-11-30-pqz-anonymity.md),
holds the rulings and §0's table of every layer. Rule ids and section numbers are the design's. PQZ ≠ Zether: the
Zether pool's L5 is [2026-11-30-zether-anonymity-app.md](2026-11-30-zether-anonymity-app.md).
**Layer order** (owner 2026-12-01): L0 core → L1 verification → L2 contract → L3 `ua-rs` → L4 SDK → L5 app cores →
L6 CLI and bindings → L7 clients; the node a side service.

**Depends on** (bottom-up, [ARCH-POS-0022](../../review.md#ARCH-POS-0022)):

| Spec | What this one takes from it | Review state |
|---|---|---|
| [pqz-anonymity-sdk](2026-11-30-pqz-anonymity-sdk.md) (L4) | the calls (PQP-0116), the records and note states (PQP-0117), the payment request and its checks (PQP-0092) | Fable clean 2026-12-02; **not reviewed by Codex** |
| [pqz-anonymity-ua-rs](2026-11-30-pqz-anonymity-ua-rs.md) (L3) | where the secrets stay (PQP-0112), the view keys (PQP-0126) | Fable clean 2026-12-02; **not reviewed by Codex** |
| The app-core rule, [CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019); [pqchat-core](../../clients/pqchat-core.md), [pqvault-core](../../clients/pqvault-core.md) | the place of an app core and what the two built ones hold | BUILT; see those docs |

- **Takes from below:** the [SDK](2026-11-30-pqz-anonymity-sdk.md)'s calls, records and note states (PQP-0116, PQP-0117)
  through its app-core surface.
- **Offers above:** nothing new to the layers above: no app core holds this design's state. A client reaches the pool
  through the SDK's bindings (L6), not through an app core.
- **Build when:** L4, the SDK layer, is merged (PQP-0107). What L5 builds is tests (§28.3); it adds no crate.

**Revision 2 (2026-12-08).** After the Fable review of the pool's node, L5, L6 and L7 specs and its verification
([ARCH-POS-0037](../../decisions/ARCH-POS-0037.md)). Rows fixed: U-4 (§28.3: the store test is dropped until an app core makes a pool call; what has no test is
said), D-3 (the section the header names). No rule id is added.

## 28. App cores (part of §28)

### 28.1 The place of the pool at L5 (SPECIFIED)

<a id="PQP-0121"></a>**PQP-0121 — App cores.** No app core holds the design's state or keys: notes, deposits and
obligations are the SDK's records (PQP-0117), and an app core reaches them only through the SDK
([CLI-SDK-0019](../../clients/scaas-sdk.md#CLI-SDK-0019)). Neither app core gains pool logic.
The [QR request](2026-11-28-qr-payloads.md#payment-requests) carries PQP-0092's anonymous payment fields.
The [PqChat message](../../clients/pqchat-core.md#payment-request) carries the same bytes subject to its
sender and store limits (SPECIFIED, owner 2026-12-16). A PQZ payout bundle exceeds the sender limit.

<a id="PQP-0138"></a>**PQP-0138 — The pool is a token operation, so its code is the SDK's.** A pool deposit or withdraw
moves a token's value, as a confidential transfer does; it is not an application above tokens. Its calls are the SDK's
`confidential` module (PQP-0116), its secrets `ua-rs`'s (PQP-0112), its records the SDK's sealed store (PQP-0117). L5
adds no crate and no feature of an app core for the pool, and the SDK gains no app module for it (CLI-SDK-0019: the SDK
names no app core). An app that offers the pool links the SDK with the pool built in; an app core that wants a pool
call makes it as any consumer of the SDK does, under the rules below. A third party's app core is under the same rules:
the SDK gives it the calls of its handle's tier and refuses the rest (`AnonTierRefused`, PQP-0116).

### 28.2 Rules for an app core that uses the pool (SPECIFIED)

<a id="PQP-0139"></a>**PQP-0139 — No second copy.** An app core keeps no copy of the SDK's pool records outside the
SDK's sealed store: no note, deposit number, salt, obligation, opening, dedication entry or view key in a vault item, a
chat message or its stores, a cache, a log or a notification. It reads them from the SDK each time it shows them
(`pqz_anon_notes`). A view key leaves the SDK only by the export the user asked for, to the file the user named
(PQP-0126); no app core calls the export on its own, and none stores its bytes. Why: a second copy has other
protection and another backup path than the sealed store, and a restored wallet must hold exactly what PQP-0117 says
it holds.

<a id="PQP-0141"></a>**PQP-0141 — No reads and no scan of its own.** An app core makes no chain read and no node call
for the pool and runs no scan: every read is the SDK's, through `scaas-rpc` and its node list
([ARCH-POS-0015](../../decisions/ARCH-POS-0015.md); PQP-0092's whole ordered pages). A read keyed by a note, a deposit or
a nullifier of the user would tell a node which one is the user's; the SDK makes none, and an app core must not add
one.

### 28.3 Tests (BUILT)

The Zether pool's names are in the same tests. `pqchat-core`: `b5d943761`; `pqvault-core`: `4635b5427` (`tests/core.rs`,
`depends_on_the_sdk_only`); the SDK: `5be1fc9db`. The mutants (`runs/2026-12-27-pools-l5-mutants.py`) have not run yet.

L5's build is this test, in the crates that exist:

| Test | Where | Fails when |
|---|---|---|
| No app core below the SDK, none named by it | `clients/scaas-sdk/tests/app_core.rs` (`no_app_core_below_the_sdk`), `clients/pqchat-core/tests/deps.rs`; the same dependency check added to `pqvault-core` | an app core depends on `ua-rs`'s pool module, `pqz-core` or `scaas-rpc` directly, or the SDK names an app core (PQP-0138, PQP-0141) |

It has its positive control and is run once with its guard removed (a mutant) to show it can fail (AGENTS.md
"Security"). PQP-0139 and PQP-0141's "no keyed read" have no test and are held by review: no app core makes a pool call
today, and the SDK's app-core reads take any contract and any view, so the dependency test cannot see a keyed pool
read. A store test for PQP-0139 comes with the first app core that makes a pool call.

### 28.4 Owner rulings (2026-12-08 and 2026-12-16, SPECIFIED)

The owner cut the rules a first draft of 2026-12-08 added beyond the frame of 2026-12-01, because no owner ruling or
existing rule asked for them: rules on content arriving through a chat, on automatic notes about a pool operation, on
paying a chat peer from a chat, and on carrying a payment request. The 2026-12-16 ruling covers
request transport ([PQP-0121](#PQP-0121)). The decryption-oracle rule applies here as everywhere
([ARCH-POS-0013](../../decisions/ARCH-POS-0013.md), [CLI-SDK-0010](../../clients/scaas-sdk.md#CLI-SDK-0010)).
