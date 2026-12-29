# User profiles: many protected local profiles in the SDK layer: build plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status (2026-11-28):** wave 1 DONE (UP0 to UP12 and KH, branch `user-profiles`; closing gates green at `f9a599996`, UP11;
every task's mutants killed, 61/61 across 11 runners); Fable's code review of wave 1 at `74d7eab01` and its fix round R1 to R6
DONE (2026-11-28, "Code review 2026-11-28" below); wave 2 PLANNED ("Wave 2 tasks" below, W1 to W8). Spec:
[`2026-11-27-user-profiles.md`](../specs/2026-11-27-user-profiles.md) (SPECIFIED, a frame; Fable reviewed it in three rounds, every
finding applied, spec §19). Rules: [clients/scaas-sdk.md](../../clients/scaas-sdk.md) §12, CLI-UPR-0001 to CLI-UPR-0032, recorded in
[decisions.md](../../decisions.md) §41. Owner rulings O1 to O15 and Q-UP1 to Q-UP11 (spec §1, §16) are fixed and not reopened here.
UNAUDITED: every line this plan builds stays UNAUDITED.

**Owner rulings 2026-11-27 after UP5:** (O13, CLI-UPR-0002's Change) the store is its own crate `clients/scaas-profile` over `ua-rs`
only, used by the SDK and by scaas-app's default build; UP5's core moved there (`74b860488`), and UP6 to UP10 build their store
parts there, the SDK keeping what needs an `Sdk` (each task's **Files** below). (O14, CLI-UPR-0029) each profile has its own Matrix
logins, session, store, crypto keys and device id, sealed in it; wave 1 builds only the Matrix store key as a sealed item. (O15,
CLI-UPR-0032) `scaas-profile` links `ua-rs` with `user-profile` (= the new feature `key-handles`) and `json` only, no signing code;
`app-core` = `key-handles` + `wallet`; task KH, checked by `clients/ua-rs/runs/2026-11-27-key-handles-nm.py`.

**Branch:** `user-profiles` from `dev` at `a739cee1f` (it holds `fix-lock-all-hidden`, review A-8, which the lock of spec §10
relies on), worktree `.claude/worktrees/user-profiles`. Commits local, staged by explicit path; **no push, no merge**.

**Goal of wave 1:** every new byte format of the spec has a generator in clientkeys and rows that clientkeys and `ua-rs` (and the
SDK, for the UUIDv7 and `name_key` rows) read; `ua-rs` holds the profile arena and every KDF, AEAD and MAC of the spec; the crate
`scaas-profile` builds the profile root, the index cache, the instance lock, the sealed store with its manifests, tombstones and
anchor, the re-seal, hidden profiles, delete, migration, export and import and the storage of settings; the SDK module
`user_profile` (feature `user-profile`) builds the `SecureStore` face, the code mapping, `UserProfile::sdk` and `Sdk::close()` (the
settings' chain-profile meaning was a wave-1 goal and is not built: SPECIFIED, wave 2, review E-7); each under its §17 tests with a positive control and a named mutant.

**Wave 2** (after the path-less TreeKEM and TUI branches land on `dev`): the chain-profile rename (spec §15), the CLI's
`--profile` and `scaas profile …` commands, the pqchat-core and pqvault-core store adapters (the synchronous `PqChatStore` face
over the wave-1 core, `Items` made `async`), platform unlock (`enable_platform_unlock`, `disable_platform_unlock`, the SDK's use of
`K_plat`), the SDK's key-lock calls (`ImportKey.key_passphrase`, `unlock_key`, `lock_key`, `lock_key_separately`, `KeyLocked`, the
skips in `vault/prf.rs` and `vault/seeds.rs`, the backup and device-link counts), TUI T15, scaas-app's pickers, the bindings of
the `user_profile` surface, the two-instance PqChat e2e (§17 "end-to-end"), and the per-profile Matrix e2e (CLI-UPR-0029, §17
"Matrix per profile": two profiles, two Matrix sessions, no shared state, a switch closing the first client).
Also in wave 2 (controller call 2026-11-27): the bindings get `UserProfile::lock` (which closes the SDK), so a Dart, Qt or C#
front-end can lock a profile without a Rust host; if that needs `Sdk::close` bound, it leaves `tests/binding.rs`'s explicit Rust-only
list (where UP6b registered it) at that time.

**Open points of wave 1, settled 2026-11-28** (owner rulings, "Code review 2026-11-28" below): migration's step (3) at
`set_passphrase`'s commit (confirmed, O22); concurrent hidden twins (accepted, listed at open, O20); `ProfileBusy` and
`ProfilePartFull` as `StoreError` codes (built, O21); the root's owner against the process's uid (built, O23). The one left, a
call to follow an imported operation, is in the wave-2 list there.

## Global constraints (read before every task)

- AGENTS.md in full. Heavy commands (`cargo`, `npm`, `node` generators at 64 MiB Argon2id) through `scripts/capped`,
  **foreground**, never inside `timeout`, never in the background; `CARGO_INCREMENTAL=0`, `-j2`; MemAvailable at least 4 GB before
  a heavy step (`grep MemAvailable /proc/meminfo`); a `[capped] waiting for a free slot` line means wait, never raise
  `CAPPED_SLOTS` or `CAPPED_MEM`. No docker. No `sleep` / `until` / `pgrep -f` loops; no background shell left. Stop at a
  controller "pause".
- Durable notes in the main checkout's `scratchpad/user-profiles/`, never this worktree's `scratchpad/`. Never print
  `scratchpad/testnet-wallet.txt`.
- **TDD.** The test first; run it; see it fail for the stated reason; paste that red line into the commit body (`red: …`); then
  the code; green. Every negative test has its positive control in the same test. Each task's mutants (listed) go through one
  runner per task, `clients/scaas-sdk/runs/2026-11-27-user-profiles-<task>-mutants.py` (the pattern of
  `clients/scaas-sdk/runs/2026-11-17-scaas-sdk-lockall-mutants.py`: `mutants_lib.main`, which goes through
  `scripts/mutant_guard.py`), `check` then `run`; its record `…-<task>-mutants.txt` committed (last line `N mutants, N killed, 0
  survived, 0 not loaded, 0 other failure`). A JavaScript mutant uses the same runner with an `npm test` command.
- **Byte formats change everywhere at once.** A format exists first as a generator row in clientkeys
  (`clients/clientkeys/scripts/profile-vectors.mjs` → `smartcontracts/vectors/profile/*.json`); `ua-rs` and the SDK read the same
  rows; no reproducer edited alone; vectors never edited by hand (regenerate, then `git diff` reads the change).
- **Not touched in wave 1:** the chain-profile names (spec §15: `SdkConfig.profiles`, `ProfileMismatch`, `dev-profiles`, …),
  `clients/scaas-sdk/src/pqchat_tree.rs`, `clients/ua-rs/src/wallet/tree.rs`, the TUI crate (other branches edit them).
- Secrets: every KDF, AEAD and MAC runs in `ua-rs` (CLI-SDK-0001, CLI-SDK-0002); the SDK holds handles and public bytes only. Key
  material in the profile arena or `Zeroizing`; no id, name, passphrase or path in a `Debug`, error, event, log line or panic.
  `clippy::{unwrap_used, expect_used, panic, indexing_slicing}` stay denied in `src/` as the crates have them.
- New files carry `SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0`. English. No machine or temp path in a committed file
  (tests use `tempfile` / `std::env::temp_dir()` plus a random suffix at run time).
- A red pin, bound or test is reported with its output, never edited to green. Generated bindings change only by
  `clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh` (UP4).
- Docs: status tags BUILT only where code and tests exist (UP12); the spec's and rules' text otherwise stays.

Abbreviations: `W` = the worktree root; `cap` = `"$W/scripts/capped"`; `C` = `--locked --offline -j2`; `UPF` =
`--features user-profile,test-hooks`; `T` = a `mktemp -d` directory.

**Gate commands** (each task names the ones it runs; results as rows `task | step | commit | rc | counts` in
`clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt`, full output in git-ignored `.log` files beside it):

| Step | Command (from `W`) |
|---|---|
| `ck` | `cd clients/clientkeys && $cap npm test` |
| `ck-gen` | `cd clients/clientkeys && $cap node scripts/profile-vectors.mjs "$T" && diff -r "$T" ../../smartcontracts/vectors/profile` |
| `ua-profile` | `cd clients/ua-rs && $cap cargo test C --features app-core,user-profile,test-hooks,vectors --test profile --test app_core` (`app_core` needs `app-core` since KH) |
| `ua-clippy` | `cd clients/ua-rs && $cap cargo clippy C --all-targets -- -D warnings && $cap cargo clippy C --all-targets --features user-profile,test-hooks,vectors -- -D warnings` |
| `ua-vault` | `cd clients/ua-rs && $cap cargo test C --test wallet_vault --test wallet_custody --test retained_key --test wallet_import_ua` |
| `prof` | `cd clients/scaas-profile && $cap cargo test C && $cap cargo test C --features test-hooks && $cap cargo clippy C --all-targets -- -D warnings && $cap cargo clippy C --all-targets --features test-hooks -- -D warnings` |
| `kh-nm` | `python3 clients/ua-rs/runs/2026-11-27-key-handles-nm.py` (CLI-UPR-0032: the `user-profile` rlib defines no `scaas_ua::wallet::` symbol outside an allow-list of its modules (`aead`, `appkey`, `profile`, `store`, `Error`) and no signing symbol, the `wallet` build failing both as control; `scaas-profile`'s graph; `--offline` only without env `CI`; review B-2, B-5) |
| `sdk-up` | `cd clients/scaas-sdk && $cap cargo test C UPF --test user_profile && $cap cargo test C UPF --lib user_profile` |
| `sdk-reg` | `cd clients/scaas-sdk && $cap cargo test C --test vault --test keystore_vectors && $cap cargo test C --lib vault` |
| `sdk-clippy` | `cd clients/scaas-sdk && $cap cargo clippy C --all-targets UPF -- -D warnings && $cap cargo clippy C --all-targets -- -D warnings` |
| `features` | `python3 scripts/check_test_features.py && cd clients/scaas-sdk && $cap cargo test C --test feature_tree` |
| `bind-gen` | `bash clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gen.sh --check` (UP4 only) |
| `fmt` | `scripts/format.sh --check rust js toml` with the main checkout's `scratchpad/tools/bin` on `PATH` |
| `docs` | `python3 scripts/docs_check.py check && python3 scripts/test_docs_check.py` |

## Pinned formats (controller calls, 2026-11-27, where the spec leaves the encoding open)

These fill only what spec §7 and §10.1 leave open; everything the spec pins stays as pinned. Each is a row of the generator.

1. **base64** everywhere in the profile formats (salts, wraps, `sealed`, `label`, `nonce_prefix`): RFC 4648 §4, standard
   alphabet, padded.
2. **Canonical JSON**: no whitespace, fields in the order the spec lists them (else as below), integers in decimal, strings as
   `JSON.stringify` / `serde_json` write them (the same escapes for the ASCII and NFC text these formats hold).
3. **`DEK_p`** is a `Derive` handle (usage byte 1 in the `seal_key` prefix); `KEK_pass`, `K_plat` are `KeyWrap` handles;
   `K_label`, `K_item`, `K_x` are `Data` handles; `K_name` is a `Derive` handle whose HMAC output is public (the file name).
   HKDF salt is empty for every key of spec §7.1.
4. **Wraps** (`pass`, `platform.wrap`): `seal_key` output, `nonce ‖ ct ‖ tag` (60 bytes), AD = `"scaas/ua/v1/keywrap" ‖ 0x01 ‖
   lp("scaas.profile.wrap") ‖ public JSON` for `pass`, `"scaas/ua/v1/keywrap" ‖ 0x01 ‖ lp("scaas.profile.platform") ‖ wrap_id ‖
   public JSON` for `platform.wrap`, `wrap_id` the 16 bytes of `platform.id` (controller 2026-11-28, review H-8); the envelope's
   `platform` = `{"id":"<b64 16>","salt":"<b64 32>","wrap":"<b64 60>"}`; public JSON =
   `{"format":"scaas.profile","v":1,"id":"<id>","state":"protected","gen":N,"kdf":{"alg":"argon2id","v":1,"m":M,"t":T,"p":4,"salt":"<b64>"}}`.
5. **Label** plaintext: `{"name":"<NFC>","hidden":false|true}`, then `,"platform":"<platform.id>"` while the envelope holds a
   platform wrap (controller 2026-11-28, review H-8; an export's label never has it); sealed `nonce ‖ ct ‖ tag`, AD spec §7.1:
   `lp("scaas.profile.label") ‖ be16(1) ‖ lp(id) ‖ be64(rev)`, `rev` the holding envelope's, its 8 bytes last (owner
   2026-11-28, review F-2; task R6); re-sealed at every envelope write.
6. **Item on disk**: `{"rev":N,"sealed":"<b64 of nonce ‖ ct ‖ tag>"}`; AD and file name spec §7.2; `N` = the item's stored rev.
7. **Manifest** (the item `manifest:<part>` of part `profile`, plaintext):
   `{"format":"scaas.profile-manifest","v":1,"part":"<part>","rev":M,"items":[["<name>",rev],…],"tombstones":[["<name>",rev],…]}`,
   each list sorted by the name's UTF-8 bytes, a name in at most one list; `M` equals the manifest item's stored rev.
8. **Anchor** (`profile.head` and the keychain item `scaas.profile.<id>.head`):
   `{"gen":N,"envelope":{"rev":R,"sha256":"<32 hex>"},"parts":{"<part>":{"rev":M,"sha256":"<32 hex>"},…}}`, parts sorted by
   name; `sha256` is the first 16 bytes of SHA-256 of the file's bytes (the envelope file; the manifest item's file), lower-case
   hex. **Compare** (CLI-UPR-0028), per component (gen, envelope, each part the anchor names): stored above the anchor → `follow`;
   below, or the same rev with another hash, or a part the anchor names whose manifest is missing → `rollback`; a part on disk the
   anchor does not name → `follow`. The verdict: `rollback` if any component says so, else `follow` if any does, else `same`.
9. **Export payload** spec §10.1; its label JSON is item 5's; its settings JSON is the SDK's `ProfileSettings` serialisation
   (opaque bytes to the format rows).
10. **UUIDv7** as `uuid` 1.23.0's `Builder::from_unix_timestamp_millis(ms, &r)` builds it: bytes 0–5 `be48(ms)`, byte 6 `0x70 |
    (r[0] & 0x0f)`, byte 7 `r[1]`, byte 8 `0x80 | (r[2] & 0x3f)`, bytes 9–15 `r[3..10]`; canonical lower-case 36-character form.
11. **The test KDF set** (spec §7.5): `m = 8192` KiB, `t = 1`, `p = 4`, accepted only under feature `test-hooks`.

## Tasks and order (wave 1)

| Task | What | Depends on |
|---|---|---|
| UP0 | baseline: the summary file, the touched crates green before any change | — |
| UP1 | clientkeys `src/profile.js` + generator + vectors for every new format; clientkeys reads them | UP0 |
| UP2 | `ua-rs` `ProfileKeys` (profile arena), the Argon2id envelope with bounds, item seal, HMAC names, label seal, export chunk seal, the dummy run, `test-hooks`; reads UP1's rows | UP1 |
| UP3 | the key-lock vault label `native-import-locked:` in `ua-rs` and clientkeys: accepted, skipped by seed-wide loops, refused with a `prf` envelope, out of the backup payload; vector row | UP0 |
| UP4 | SDK foundations: `StoreError` and `SdkError` codes, `Event` variants, `vault::io` mapping, `rev_of`'s sealed bound, features `user-profile` / `test-hooks`, `check_test_features.py`, the bindings regenerated | UP2 |
| UP5 | sealed store core (in `scaas-profile` since O13): generations, manifests, tombstones, anchor, store write lock with `ProfileBusy`, the `SecureStore` face, the unprotected `g0` | UP4 |
| UP6 | profile root, index cache and rebuild, UUIDv7, `name_key`, envelope, instance lock, start, create, open, list, lock, `UserProfile::sdk()`, `Sdk::close()` | UP5 |
| UP7 | re-seal: `set_passphrase`, `change_passphrase`, KDF raise; journal and generation rules; `ProfilePassphraseRequired` on an unprotected profile | UP6 |
| UP8 | hidden profiles: `create_hidden`, `open_hidden` (counted search), `hide`, `show`, `rename`, duplicates, limits | UP7 |
| UP9 | delete by tombstone, `delete_locked`, `rebuild_index`, migration of the CLI's legacy store into "default" | UP7 |
| UP10 | `ProfileSettings`, `set_settings` with the §7.7 rule, export, `import_preview`, `import` | UP8, UP9 |
| UP11 | wave-1 closing gates on the final tree (every step above once), the summary | UP1–UP10 |
| UP12 | docs: status tags of what is built, decisions §41 statuses, the spec's status line | UP11 |

## Spec §17 → tasks

| §17 group | Wave 1 task | Left for wave 2 |
|---|---|---|
| lock (§9) | UP6 (second open, SIGKILLed holder, two profiles side by side, start takes no live lock); UP8 (search locks only the match) | the CLI command beside an app's open (CLI) |
| G1 names | UP5 | — |
| G2 AEAD | UP1 + UP2 (AD bytes, two seals differ, moved item fails), UP5 (in the store) | — |
| G3 state | UP6 (state flip, plain / sealed refusals, keychain marker), UP7 (settings shown before `set_passphrase`: the call's `keep` input) | the client's announcement |
| store files (R2-A-1) | UP5 | — |
| G4 crash | UP7 (re-seal), UP6 (create journal), UP9 (migration, delete), UP10 (import) | — |
| re-seal writes (R2-A-2, R2-C-4) | UP5 (the lock, `ProfileBusy`), UP7 (a writer through `change_passphrase`) | the pqchat-core writer |
| generations (R2-C-5, R3-C-1) | UP7 | the platform wrap drop (with platform unlock) |
| G5 rollback | UP5 | — |
| anchor (R3-A-1) | UP1 (compare rows), UP5 | the CLI / desktop turns on macOS |
| name hint (R3-B-1) | UP8 | platform open after `rename` |
| re-created items, tombstones (N-2, N-3) | UP5, UP7 | — |
| G6 platform | UP2 (the `K_plat` wrap's AD row, another profile's wrap fails) | the SDK's enable / disable, policy checks |
| G7 hidden | UP8 | — |
| G8 KDF | UP2 (bounds in `ua-rs`, OOM code), UP6 (bounds before any KDF, per-device maximum, no KDF under the root lock), UP4 (`test-hooks` refused in a release build) | — |
| G9 export, import | UP1 (format rows), UP2 (chunk seal), UP10 | — |
| settings (R2-C-3) | UP10 | platform-unlock-only case |
| G10 index, delete | UP6 (rebuild), UP9 | — |
| G11 SDK fit | UP4 (`rev_of` bound, codes), UP5 (`VaultFormat`), UP6 (`ProfileLocked`, `Sdk::close`, A-8 lock, `sdk()` twice) | pqchat-core's `StoreFault` code |
| G12 CLI, paths | UP6 (root modes, symlinked root, foreign directory), UP9 (migration source paths) | the CLI's flags and descriptors; the Windows row |
| key lock (§7.4) | UP3 (the label, the refusals, loops, backup payload) | the SDK calls and their tests |
| G15 zeroisation | UP2 | — |
| vectors | UP1, UP2, UP6 (UUIDv7 and `name_key` read by `scaas-profile`) | — |
| end-to-end | — | two instances, PqChat 1:1 |
| Matrix per profile (CLI-UPR-0029) | UP6 (the Matrix store key, a sealed item of the profile; two profiles, two keys) | two profiles, two Matrix sessions, no shared state; a switch closes the client |

## UP0 — Baseline

**Done:** with UP1's commit `d0b16db55` (the summary file; baseline rows `UP0`).

**Files:** `clients/scaas-sdk/runs/2026-11-27-user-profiles-summary.txt` (new).

- [x] Fresh-worktree inputs: `scripts/vendor.sh link <dev worktree> core kat research`, then `check`; `clients/clientkeys/node_modules`
      copied (`cp -a`) from the dev worktree.
- [x] Run `ck`, `ua-vault`, `sdk-reg`, `features`, `docs` on the untouched tree: the baseline rows.
- [x] Commit the summary with this plan's first execution commit (not alone).

## UP1 — clientkeys reference and vectors

**Done:** `d0b16db55`, mutants `d4cd3631d` (5/5).

**Files:** `clients/clientkeys/src/profile.js` (new), `clients/clientkeys/scripts/profile-vectors.mjs` (new),
`clients/clientkeys/test/profile.test.js` (new), `smartcontracts/vectors/profile/{ids,envelope,items,export}.json` (new,
generated), `smartcontracts/vectors/README.md` (a row).

`profile.js` (noble / scure only, as `pqvault.js`): `uuid7(ms, r10)`; `nameKey(s)` (NFKC, `toLowerCase`) and `checkName(s)` (NFC,
1–64 bytes, no Cc / Cf: `ProfileNameInvalid`); `lp`; `publicJson(env)`; `wrapAd(domain, publicJson)` (with the `seal_key` prefix);
`kekPass(pass, salt, kdf)` (OpaqueString as `ua-rs` `passphrase_bytes`, Argon2id, HKDF); `kPlat(secret, salt)`; `subKeys(dek)`
(`K_label`, `K_item`, `K_name`); `sealWrap` / `openWrap`; `labelAd(id)`, `sealLabel` / `openLabel`; `itemAd(part, name, rev)`,
`itemFile(kName, part, name)`, `sealItem` / `openItem`, `itemJson`; `manifestJson(part, rev, items, tombstones)`;
`anchorJson(...)`, `anchorCompare(stored, anchor)`; export: `exportHeader(kdf, salt, prefix)`, `exportKey`, `payload(label,
settings, items)`, `exportFile(...)`, `importFile(...)` with its refusals; every seal takes its nonce as an input (the generator
fixes them; the SDK draws them).

Rows (`rnd(name, n)` as `pqvault-vectors.mjs`, prefix `scaas/profile/vectors/`):

- `ids.json`: UUIDv7 rows (`ms` 0, a 2026 time, `2^48 − 1`; random bytes all zero, all `ff`, `rnd`); `nameKey` rows (NFC vs NFD
  "é", a no-break space, "ǅ"/"Ǆ" case, "ß", "İ", full-width "Ａ"), `checkName` refusals (empty, 65 bytes, a Cc, a Cf (U+200B),
  64 bytes accepted).
- `envelope.json`: at the default set (one row: 64 MiB / 3 / 4) and the test set (rows): passphrase, OpaqueString bytes, salt,
  Argon2id output, `KEK_pass`, `DEK_p`, nonce, public JSON, wrap AD, `pass`; the platform wrap (secret, 32-byte salt, `K_plat`,
  AD, wrap); `K_label`, `K_item`, `K_name`; label rows (visible, hidden) with AD and sealed bytes; the whole envelope file of a
  protected profile and of an unprotected one; refusals: `state` flipped, `gen` changed, a salt changed, a wrap moved to another
  id, all failing the wrap (`Aead`); a `name` hint changed: the wrap still opens (name outside the AD).
- `items.json`: item rows (part, name, rev, plaintext, nonce, AD, sealed, file JSON, file name) for `sdk`/`keystore`, a pqchat key
  holding a UA and a room id, `manifest:sdk` of part `profile`; refusals: another name, part, rev (`Aead`); two seals of one item
  with two nonces differ; manifest rows (with tombstones; a re-created item above its tombstone); anchor rows and every
  `anchorCompare` case of pinned format 8.
- `export.json`: header bytes; small payload: the whole file in hex; payloads of exactly 1 MiB and 1 MiB + 1 by a pinned filler
  (`rnd` stream): the file's SHA-256, its length, chunk count, its first and last 64 bytes; refusals (truncated, a chunk dropped,
  two chunks swapped, a chunk appended, the last flag cleared, a header byte changed, `chunk` ≠ 1,048,576, `header_len` > 4,096, an
  item name other than `keystore` / `sdk.state`, `keystore` twice, `sdk.state` before `keystore`, payload > 64 MiB by length
  only): each `ProfileImportOpen` with its local reason.

- [x] Tests first (`profile.test.js`): every row recomputed from its inputs and equal; every refusal refused with its code; red
      before `profile.js` exists (`ERR_MODULE_NOT_FOUND`), then each function red until written.
- [x] Write `profile.js`, the generator; generate; read the diff.
- [x] Mutants (`up1`, `npm test` command): the HMAC name over the item name only (no part); the last-chunk flag ignored at import;
      `rev` left out of the item AD; `name` inside the wrap's public JSON; `anchorCompare` "differs" as rollback (ahead not
      followed).
- [x] Gates: `ck`, `ck-gen`, `fmt` (js), `docs`. Commit `user-profiles UP1: clientkeys profile formats and vectors`.

## UP2 — `ua-rs` profile primitives

**Done:** `e926da791`, `9ccb58acc` (format), mutants `ff0062bbe` (5/5); task KH (O15) `bb00216d6`, mutants `5ae04096c` (2/2).

**Files:** `clients/ua-rs/src/wallet/profile.rs` (new), `clients/ua-rs/src/wallet/mod.rs` (module, error codes),
`clients/ua-rs/src/wallet/appkey.rs` (only what `ProfileKeys` reuses: visibility, an explicit-nonce seal), `clients/ua-rs/Cargo.toml`
(features `user-profile = ["app-core"]`, since task KH `["key-handles"]` (O15), `test-hooks = ["user-profile"]`), `clients/ua-rs/tests/profile.rs` (new).

`ProfileKeys`: an `AppKeys` scope over a `SecretStore` of its own (an empty arena, no seed: the arena's locked pages and wipe),
holding `DEK_p` and its sub-keys after `create` or an open; `lock()` wipes it (every later call `WalletLocked`), drop wipes it.
Calls (names may follow the code's style; the bytes are UP1's):

- `ProfileKeys::new()`, `create_dek()`; `kdf_check(kdf)` (general bounds: `m` 65,536–1,048,576 KiB, `t` 3–10, `p` = 4; under
  `test-hooks` also exactly the test set; else `Argument`); `wrap_pass(passphrase, salt, kdf, public)`, `open_pass(passphrase,
  salt, kdf, public, wrap)` (`Aead` for a wrong passphrase or an altered wrap), `check_pass(...)` (the typed passphrase opens the
  wrap to the held `DEK_p`, constant time; for export and §7.7); `wrap_platform(secret, salt, public)`, `open_platform(...)`
  (refuses an all-zero secret: `Argument`); `seal_label(id, json)`, `open_label(id, sealed)`; `item_file(part, name)` (64 hex);
  `seal_item(part, name, rev, pt)`, `open_item(part, name, rev, sealed)` (random nonce; `Aead`); `dummy_kdf(kdf)`.
- `ExportKey::derive(passphrase, salt, kdf)`; `seal_chunk(prefix, i, last, header, pt)`, `open_chunk(...)`.
- Argon2id's `OutOfMemory` is the new error `KdfOutOfMemory` (code `KdfOutOfMemory`), never `Argument`; under `test-hooks` a hook
  forces it, and a counter counts every Argon2id run (`kdf_runs()`), dummy runs included.
- Fixed-nonce twins under `vectors` only (as `vectors_seal`).

- [x] Tests first (`tests/profile.rs`, reading `smartcontracts/vectors/profile/*.json`): every envelope, label, item, file-name and
      export row reproduced byte for byte; the refusals; two `seal_item` of one input differ (G2); a moved item fails (G2); the
      bounds, each field alone below and above, refused before any KDF (`kdf_runs()` unchanged, G8); the test set refused without
      `test-hooks` (a compile-time branch: the test asserts it under `cfg(not(feature = "test-hooks"))` in a second run of the
      lib tests without the feature); OOM forced → `KdfOutOfMemory`; G15: the arena holds keys while open and none after `lock()`
      (the arena's wipe test pattern, `store::vectors`), every call after `lock()` `WalletLocked`.
- [x] Mutants (`up2`): a fixed nonce in `seal_item`; the part left out of the item AD; `KdfOutOfMemory` mapped to `Argument`; the
      `m` lower bound not checked; `lock()` not wiping the arena.
- [x] Gates: `ua-profile`, `ua-clippy`, `ua-vault` (regression), `fmt` (rust), `docs`. Commit `user-profiles UP2: ua-rs profile
      arena and seals`.

## UP3 — The key-lock vault label

**Done:** `8c5eea841`, mutants `4505606cf` (3/3), rows `1e8637dcc`.

**Files:** `clients/ua-rs/src/wallet/{manifest.rs,vault.rs}`, `clients/ua-rs/tests/wallet_vault.rs` (rows), clientkeys
`src/vault.js` / `src/keystore.js` (whichever reads label vaults), the keystore vector generator and its rows in
`smartcontracts/vectors/keystore/keystore.json`.

- [x] Tests first: a `native-import-locked:<network>:<n>` label is a canonical label form (sealed with a pin envelope only; the
      same parse rules as `native-import:`); sealing it with a `prf` envelope is refused, and **reading** a vault of that label that
      carries a `prf` envelope is `VaultFormat` in `ua-rs` and clientkeys (a vector row both read); `reseal_label_vault` and
      `open_label_vault_retained` refuse or skip it (never open it with the seed's key); the backup payload (`scaas/backup/v1`)
      and the device link leave it out and return how many were left out; the positive twin: the same key as `native-import:`
      opens with the seed and travels in the backup.
- [x] Mutants (`up3`): the reader not refusing a `prf` envelope on a locked label; `reseal_label_vault` not skipping the locked
      label; the backup payload keeping the locked key.
- [x] Gates: `ua-vault`, `ua-clippy`, `ck`, the keystore generator's check, `fmt`, `docs`. Commit `user-profiles UP3: key-lock
      vault label`.

## UP4 — SDK foundations

**Done:** `40d09358e`, bindings `3b55304f8`, mutants `ea96202b7` (3/3).

**Files:** `clients/scaas-sdk/src/vault/{store.rs,mod.rs}`, `src/error.rs`, `src/events.rs`, `src/lib.rs` (feature bits),
`src/wasm/js.rs` (the store error names), `clients/scaas-sdk/Cargo.toml` (features `user-profile = ["vault", "file-store",
"scaas-ua/user-profile"]`, `test-hooks = ["user-profile", "scaas-ua/test-hooks"]`, each with its feature bit appended),
`scripts/check_test_features.py` (`test-hooks` a test feature), the generated bindings (by the generator only).

- [x] Tests first: `StoreError` gains `VaultFormat`, `ProfileLocked`, `ProfilePassphraseRequired`, `ProfileRollback`,
      `ProfileDamaged`, each mapped by `vault::io` to the `SdkError` of the same name (a table test; `Io` still `VaultIo`);
      `SdkError` gains the codes of spec §11 (`ProfileInUse` … `KeyLocked`, appended; `OWN_CODES` test); `Event` gains
      `ProfileIndexMismatch`, `ProfileRollback`, `ProfileDamaged` (no field carries an id, name or path); `rev_of` reads a sealed
      item's outer `rev` up to the base64 of 16 MiB plus 1 KiB (a sealed item at the plain bound reads its rev; one byte above
      reads `u64::MAX`), the plain bound unchanged for plain items; `check_test_features.py` refuses `test-hooks` in a production
      graph (its positive control as the script's others).
- [x] Regenerate the bindings (`…-gen.sh`), read the diff (only the new variants).
- [x] Mutants (`up4`): `vault::io` collapsing every new code to `VaultIo`; `rev_of` keeping the 16 MiB cap for sealed items;
      `test-hooks` missing from the script's test features.
- [x] Gates: `sdk-reg`, `sdk-clippy`, `features`, `bind-gen`, `fmt`, `docs`. Commit `user-profiles UP4: SDK store codes, features`.

## UP5 — The sealed store core

**Done:** `22a427755`, mutants `c13846093` (8/8); moved to `scaas-profile` `74b860488`, mutants `31fbe10fa` (8/8); runner `dbd418746`, re-run `2602c20fb` (8/8).

**Files:** `clients/scaas-profile/src/{lib.rs,store.rs,anchor.rs,file.rs}`, `clients/scaas-profile/tests/store.rs` (the core's
tests; moved from the SDK by O13, `74b860488`); in the SDK `src/user_profile/mod.rs` (the `SecureStore` face, the code mapping) and
`tests/user_profile.rs` (`required-features = ["user-profile", "test-hooks"]`: the face, the codes).

One synchronous core per open profile (file I/O and AEAD blocking): the generation directory `g<N>/`, the parts' manifests, the
store write lock (`std::sync::Mutex` or a fair lock; a writer waits at most 120 s, then `ProfileBusy`; `test-hooks` shortens the
wait and can stall a re-seal), the anchor (`profile.head`, and the optional `ProfileKeychain` of spec §11). The `SecureStore`
face for part `sdk` (`spawn_blocking`), `keystore.head` passed through to the profile directory unsealed. Writes as spec §7.2
(item `put_if`, manifest `put_if` at its read rev, three tries, `StoreConflict`; then the anchor); delete writes the tombstone
first; a re-created item continues above its tombstone and the face shows the caller's revision. Reads: §7.2's rollback and
damage rules. Open-time clean-up of `*.tmp.<pid>.<n>`; any other name in `g<N>/` `VaultFormat`. The unprotected `g0` face: plain
names, part `sdk`, `settings` only (and `keystore`, `keystore.prev`, `sdk.state` only under `migration: pending`), a sealed item
refused (`ProfileFormat`). Bounds: 65,536 entries per part (`ProfilePartFull`), the 16 MiB plain bound.

- [x] Tests first (G1, store files, G5, anchor, re-created items): no item or part name in any file name or plain byte of a
      generation (control: the opened manifest lists them); a kill between a FileStore write and its rename leaves `*.tmp.*`,
      the next open removes it; `.lock` accepted, any other file `VaultFormat`; an old item put back `ProfileRollback`; a deleted
      item put back `ProfileRollback`; a listed item removed `ProfileDamaged`; an old manifest under the anchor `ProfileRollback`;
      two writers of two items of one part both land in the manifest; a kill between a manifest write and its anchor opens with no
      event and the anchor follows; a manifest below the anchor or another hash at its rev `ProfileRollback`; an item deleted then
      created again opens with no event; a writer blocked past the (shortened) wait is `ProfileBusy` and writes nothing; a sealed
      item that does not open is `VaultFormat` (not `VaultIo`); the anchor compare also checked against UP1's rows.
- [x] Mutants (`up5`): the HMAC name replaced by the item name; the manifest's rev not compared; no tombstone at delete; the
      manifest written without `put_if`; "differs from the anchor" as the rule; the `.lock` / `.tmp.*` pattern refused; no clean-up
      at open; a waiting writer answered `StoreConflict`.
- [x] Gates: `prof`, `sdk-up`, `sdk-reg`, `sdk-clippy`, `fmt`, `docs`. Commit `user-profiles UP5: sealed store core`.

## UP6 — Root, index, envelope, open and lock

**Done:** UP6a `aa921c1f7`, mutants `7f42556dd` (9/9); UP6b `8fb61b159`, `7fea4c179`, mutants `217bf2396` (11/11 in the `up6` record).

**Files:** `clients/scaas-profile/src/{root.rs,index.rs,envelope.rs,names.rs,profile.rs}` (new: root, index, envelope, instance
lock, start, create, open, list, lock, the keychain marker, the KDF bounds and the per-device maximum, the Matrix store key item),
`clients/scaas-profile/tests/`; in the SDK `src/user_profile/mod.rs` (`UserProfiles` over the crate, `UserProfile::sdk`, the heavy
limiter around the crate's KDF calls, `ProfileKdfOutOfMemory` from `scaas-ua`'s `KdfOutOfMemory`), `src/lib.rs` (`Sdk::close()`,
the closed flag), `tests/user_profile.rs`.

`ProfilesConfig`, `ProfileKeychain`, `UserProfiles::{new, list, create, open}`, `UserProfile::{sdk, lock}`, `UserProfileInfo` (its
`Debug` redacts the id), `ProfileUnlock::Passphrase` (platform in wave 2), `KdfParams` with the per-device maximum (desktop 1 GiB;
a config field lowers it), the heavy limiter of the profiles (`Limits.max_concurrent_heavy`), Argon2id never under the root lock.
Root: `Dir` only; a symlinked root refused; mode tightened to `0700` only when it holds `profiles.json` or `p/` or was made by the
SDK, else a wider mode `ProfileRootUnsafe`. Index: bounded (64 KiB, depth 4, 32 rows), canonical, unknown fields refused,
`put_if` at its rev under the root lock (`profiles.json.lock`), rebuilt from envelopes' public names whenever missing or
unparsable while `p/` holds a profile (never a first run). Start: the journal finished or undone, `.tmp-*` removed when its
`build.lock` is free, tombstones removed when their instance lock is free, damaged directories reported (`Event::ProfileDamaged`,
never removed), no live profile's lock taken. First run: "default" created unprotected and listed. Open: `instance.lock` by
`File::try_lock` before the envelope is read (`ProfileInUse`), the envelope bounded and refused by state (§7.1), the row and the
hint checked against the sealed label (`ProfileIndexMismatch`, rewrite), `last` written when it changes. Lock: `vault.lock_all()`,
`Sdk::close()` (watchers, followers, trackers stopped; pools dropped; every later call `ProfileLocked`), the stores refusing
(`ProfileLocked`), the arena destroyed, the lock released. `sdk()` twice returns the same `Sdk`. UUIDv7 and `name_key` read UP1's
rows.

- [x] Tests first: lock group (a second `open` in another process `ProfileInUse`, by a child process of the test binary; a
      SIGKILLed holder's lock taken at once; two profiles open side by side; start takes no live profile's lock); G3 (state flipped,
      plain item in a protected profile, sealed item in an unprotected one, the keychain marker rules with a test keychain); G8 (an
      out-of-bounds envelope `ProfileFormat` and an above-device one `ProfileKdfTooLarge`, before any KDF: `kdf_runs()`; a second
      instance's start completes during a held KDF); G10 rebuild (deleted and corrupt index list every visible profile, protected
      ones included; two envelopes with one visible name both listed with the event); G11 (`ProfileLocked` after lock from the
      `Sdk` and the store face; after lock no request leaves on the old `Sdk`; `lock` with a hidden set open on a locked seed
      revokes it; `sdk()` twice the same); G12 paths (a `0755` root holding `p/` tightened; a wider foreign directory
      `ProfileRootUnsafe`; a symlinked root refused); the UUIDv7 and `name_key` rows.
- [x] Mutants (`up6`): the instance lock dropped; start taking every profile's lock; the state check removed; a missing index treated
      as a first run; a rebuild listing only unprotected profiles; `close` not called at lock; the root's mode not tightened; a
      symlinked root accepted; the per-device maximum not checked; a KDF under the root lock.
- [x] Gates: `prof`, `sdk-up`, `sdk-reg`, `sdk-clippy`, `fmt`, `docs`. Commit `user-profiles UP6: profile root, index, open and lock`.

## UP7 — Re-seal

**Done:** `86e1192a8`, mutants `e29dca812` (7/7).

**Files:** `clients/scaas-profile/src/{reseal.rs,profile.rs}`, `clients/scaas-profile/tests/`; in the SDK `src/user_profile/mod.rs`,
`tests/user_profile.rs`, and the vault's secret-creating calls
(`generate`, `import_words`, `derive_child`, `derive_from_signature`, `derive_from_key`, `import_key`, `create_passkey_key`,
`create_se_key`, the app core's first key) refused `ProfilePassphraseRequired` before any work on an unprotected profile's `Sdk`.

`set_passphrase(p, kdf, keep)` (the passphrase rule `ProfilePassphraseWeak` on the OpaqueString form; `keep` = the settings items
the user keeps, the rest dropped before sealing), `change_passphrase(old, new, kdf)` (a new `DEK_p`), a raise of the parameters:
one procedure under the instance lock and the store write lock for the whole run, spec §7.3 steps 1–5; the open-time rules
(journal → roll back, `g<N+1>/` removed first; a lower generation removed only when `g<gen>/` exists and the wrap opened; a
higher one with no journal `ProfileDamaged`, never removed); tombstones dropped at the re-seal; the plain `g0` of a migrated
"default" removed only after the commit; crash points injected under `test-hooks` after each step.

- [x] Tests first: G4 (a crash at each step of `set_passphrase` and `change_passphrase` leaves the old or the new profile whole, the
      next open finishes or rolls back); re-seal writes (a writer of part `sdk` through a `change_passphrase` waits, is present after
      the commit, never `StoreConflict`; held past the wait `ProfileBusy`); generations (an older envelope beside the live `g<N>/`:
      `ProfileDamaged` / `ProfileRollback`, `g<N>/` kept; an edited-upward `gen` beside the only generation: `ProfileDamaged`,
      nothing removed; a journaled `g<N+1>/` removed before its journal); G5 (after a passphrase change the old envelope with the
      old passphrase opens no item written after); tombstones gone after a re-seal; `ProfilePassphraseRequired` before any work (a
      call counter) and the positive twin after `set_passphrase`; the settings kept or dropped by `keep`.
- [x] Mutants (`up7`): the journal ignored at open; the envelope renamed before the generation is complete; removing every
      generation other than `gen`; removing a lower generation before the wrap opens; `DEK_p` kept at a passphrase change;
      tombstones carried into the new generation; the store write lock not held during the re-seal.
- [x] Gates: `prof`, `sdk-up`, `sdk-reg`, `sdk-clippy`, `fmt`, `docs`. Commit `user-profiles UP7: re-seal`.

## UP8 — Hidden profiles

**Done:** `d5da2f025`, mutants `4860f0caf` (7/7).

**Files:** `clients/scaas-profile/src/{hidden.rs,profile.rs,index.rs}`, `clients/scaas-profile/tests/`; the SDK's
`src/user_profile/mod.rs` and `tests/user_profile.rs` for the async calls over them.

`create_hidden`, `open_hidden` (spec §8 steps 1–3: candidates from `p/` only, ≤ 32 else `ProfileSearchTooLarge`, `max(candidates,
4)` runs, each at its own parameters, damaged candidates one default run, dummy runs to four, no early stop, the match's lock taken
after the search, re-read under it), `hide`, `show`, `rename` (no passphrase; wraps byte-identical), the duplicate search on every
hidden path, at most 16 hidden (`ProfileHiddenLimit`), `last` never written by a hidden open, `create_hidden` writes no index byte.

- [x] Tests first: G7 (runs counted for 0, 1, 4, 5 candidates, a corrupt one costs one run; the 17th `create_hidden` and `hide()`
      `ProfileHiddenLimit`; 16 hidden plus damaged directories up to 32 candidates still open; 33 `ProfileSearchTooLarge`; duplicates
      at `create_hidden`, `hide()`, a hidden rename, a hidden passphrase change `ProfileNameTaken`; a planted row on a hidden
      profile refused, dropped, the prompt still finds it; no index byte at `create_hidden`); name hint (R3-B-1: `rename`, `hide`,
      `show` leave `pass` byte-identical; a hint changed on disk raises `ProfileIndexMismatch` and is rewritten; a planted hint on a
      hidden envelope: the open through the list refused, the hint removed, the hidden prompt finds it); the lock group's "the
      search locks only the match".
- [x] Mutants (`up8`): an early stop at the match; a corrupt candidate ending the search; candidates read from the index; `hide()`
      without the duplicate check; `last` written on a hidden open; `name` in the wraps' AD (the hint trusted over the label); the
      lock taken before the search reads.
- [x] Gates: `prof`, `sdk-up`, `sdk-clippy`, `fmt`, `docs`. Commit `user-profiles UP8: hidden profiles`.

## UP9 — Delete, rebuild, migration

**Done:** `db2c124cd`, mutants `f31e52bb6` (4/4).

**Files:** `clients/scaas-profile/src/{lifecycle.rs,migrate.rs,root.rs}`, `clients/scaas-profile/tests/`; the SDK's
`src/user_profile/mod.rs` (the vault calls refused on a migrated "default", the `backup: pending` check of `delete`) and
`tests/user_profile.rs`.

`delete_preview`, `delete` (the name typed again as `ConfirmDeleteProfile`; `ConfirmDeleteUnbacked` with a `backup: pending` seed;
tombstone rename under the root lock, the row dropped, the keychain items removed, the tombstone removed), `delete_locked` (the
instance lock, the name, `ConfirmDeleteUnreadable`), `rebuild_index(ConfirmRebuildIndex)`. Migration (spec §12): a `legacy`
config input (the CLI's data directory path and its overlay path; the SDK reads no environment), under the root lock and the
legacy `keystore.lock`, only when legacy items exist and `p/` holds no profile; steps 1–3 idempotent; legacy items beside existing
profiles reported (`Event::ProfileDamaged`), never migrated.

- [x] Tests first: G10 (a crash at each delete step leaves a tombstone that start finishes; a directory without an envelope
      reported, never removed; a locked visible profile deletes with `ConfirmDeleteUnreadable`; legacy items beside profiles
      reported); G4 (a crash at each migration step resumes into the same "default"; two processes migrating at once make one
      "default"); a migrated "default" refuses vault calls `ProfilePassphraseRequired` until `set_passphrase`, which removes the plain
      `g0` only after the commit; the migrated keystore opens with its seed afterwards (the positive control).
- [x] Mutants (`up9`): the clean-up removing a directory without an envelope; no root lock at migration; migration ignoring
      `migration: pending` on resume.
- [x] Gates: `prof`, `sdk-up`, `sdk-clippy`, `fmt`, `docs`. Commit `user-profiles UP9: delete and migration`.

## UP10 — Settings, export, import

**Done:** `f17fb2947`, mutants `d2606a1ff` (6/6).

**Files:** `clients/scaas-profile/src/{settings.rs,export.rs}` (the `settings` item's storage, export, `import_preview`, `import`),
`clients/scaas-profile/tests/`; the SDK's `src/user_profile/mod.rs` (the crate's `ProfileSettings` re-exported, `settings` /
`set_settings` wrapped; there is no SDK `settings.rs`) and `tests/user_profile.rs`. The settings' chain-profile meaning (applying
them to the chain profiles an `Sdk` opens with) is not built: SPECIFIED, wave 2 (review E-7).

`ProfileSettings` (per chain-profile key: named endpoints with `first` marks, the RPC policy, lowered caps; the default chain
profile; the idle lock; the clipboard opt-in; credential references): the item `settings` of part `sdk`. `set_settings(s,
passphrase)`: a weakening change (spec §7.7) needs the typed profile passphrase (`check_pass`), else refused. `export(confirm,
profile_passphrase, export_passphrase, kdf, ExportTarget::Path)`: the file of spec §10.1 (`O_CREAT | O_EXCL`, `0600`, no symlink),
`ProfileExportTooLarge` above 64 MiB; never an id, a lock, a keychain item, `keystore.prev`, a PqChat item, a credential reference or
a cache. `import_preview` (verify and open the whole file in memory, nothing written; `ImportReview` lists every setting by item
id); `import(review, choices, passphrase, name)` (a new UUIDv7, protected from the first write, the temporary directory sealed from
its first byte under its `build.lock`, committed under the root lock by one rename and the row, `sdk.state`'s operations marked
`imported`).

- [x] Tests first: settings (R2-C-3: each weakening change without the passphrase refused; a lowered cap and a stronger policy
      pass); G9 (export without the profile passphrase refused; the payload holds none of the left-out items; every refusal row of
      UP1's `export.json` read by the SDK as `ProfileImportOpen` with nothing written; 1 MiB and 1 MiB + 1 round-trip; a crafted
      file's credential reference dropped even when every endpoint is confirmed; endpoints, `first`, idle lock and clipboard
      dropped without a confirm; `import_preview` writes nothing to disk; the temporary directory holds only sealed items;
      operations in flight not followed; above 64 MiB `ProfileExportTooLarge`; an existing file or a symlink at the export path
      refused; another instance's start during a preview leaves its temporary directory); the positive control: an unchanged file
      imports with a new id and the same seed fingerprints.
- [x] Mutants (`up10`): the passphrase check of `set_settings` removed; parse before verify; settings imported whole; a filter that
      forgets credential references; start removing a temporary directory whose `build.lock` is held; a preview written to disk in
      plain form.
- [x] Gates: `prof`, `sdk-up`, `sdk-clippy`, `fmt`, `docs`. Commit `user-profiles UP10: settings, export, import`.

## UP11 — Wave-1 closing gates

**Done:** `f9a599996` on `a37a0f188`: every step green, stale mutant rows re-run, 61/61 killed.

- [x] On the final tree, once: `ck`, `ck-gen`, `ua-profile`, `ua-clippy`, `ua-vault`, `prof`, `sdk-up`, `sdk-reg`, `sdk-clippy`, `features`,
      `bind-gen`, `fmt` (rust js toml), `docs`, and every task's mutants `check`. Rows into the summary; commit it.

## UP12 — Docs

**Done:** this commit, `user-profiles UP12: docs`.

- [x] `docs/clients/scaas-sdk.md` §12: a status line per rule built in wave 1 (BUILT where code and tests exist, with the test
      names; SPECIFIED where wave 2 remains); `docs/decisions.md` §41's entries' statuses; the spec's status line (wave 1 built at
      `<commit>`, UNAUDITED); `smartcontracts/vectors/README.md` row for `profile/`. `docs` gate. Commit `user-profiles UP12: docs`.

## Code review 2026-11-28

**Review.** Fable reviewed wave 1 at `74d7eab01` (the branch after its merge of `dev` `f9560b7ed`) in seven areas: A
`scaas-profile`'s store and lifecycle, B `ua-rs`'s profile primitives, the key lock and the no-signing build, C the SDK seam, D
clientkeys and the vectors, E conformance with the spec and the rules, F cryptography, G adversarial. Each area: approve with
fixes; no P0, one P1 (G-1), no decryption-oracle path. The controller's verdict per finding, its fix commit, red line and mutant
are in the review's status table (main checkout `scratchpad/`, not committed); every fix commit's body carries its finding ids.

**Fix tasks** (branch `user-profiles`, each with its own suites at the default set and its mutants):

| Task | Area | Commits | Findings |
|---|---|---|---|
| R1 | `scaas-profile` | `6482a9457` (start and journal), `12649d692` (the hidden flag from the label), `48ed0c00e` + `be9ffe1fb` (bounds), `e0143f037` (success after the commit rename), `a2b3cb242` (item rollback readable, `accept_rollback`, the index reconciled), `08f4511f0` (delete confirm, `write_last`, `Zeroizing`, `mlock`, the root's owner), `049e85573` (rustfmt), `687d936c5` (mutants 44/44) | G-1, A-1 = G-8, A-2, A-3, A-5, A-6, A-7, A-9, A-11 = F-3, A-12, A-16 = G-12, A-17 (at import), G-2, A-8, G-4 = A-10, G-6, A-4 = G-7, G-9, G-10, G-11, E-4 = A-14, E-3 and C-3 (the crate's part), E-5 (the crate's part), B-3 = F-4, F-1, F-5, Q5 |
| R2 | `ua-rs` | `4137d4589` (key-locked import refuses its plain vault at every open path; the mark kept against an older manifest), `297b8182d` (nm allow-list, `--offline` only without `CI`), `b1b4f8408` (`random_bytes` in `Zeroizing`), `0100966f4` (tests), `7bf024af2` (mutants r2 13/13) | B-1, B-4, B-2, B-5, B-6, B-7 |
| R3 | SDK and CI | `bdc8dd8a7` (close, the profile held by its `Sdk`, the preview's `sdk.state` parse, `part_store`, `write_last`, re-exports), `5f7a833c1` (CI: the SDK's profile step, the `ua-rs` profile cell, `cargo audit` for `scaas-profile`), `85b0f852e` (mutants r3 13/13) | C-1, C-2 = E-2, C-4, C-5 = E-10, C-6, C-7, C-8, E-3 and C-3 (the SDK's part), E-5 (the SDK's part), E-6, E-12 (audit) |
| R4 | clientkeys and vectors | `630867f6f` (reference strictness, export rows, A-17 at the preview), `86d7de151` (rows, readers, `\u` escapes), `0a2a9f86e` (key-locked manifest rows, `decodeBackup`), `1b313c7f4` (the SDK's row reader), `66807352b` (mutants r4 10/10) | D-1, D-2, D-4, D-5, D-6 = E-11, D-7, D-8, D-9, D-10, D-11, A-17 |
| R5 | docs | this commit | E-7, the recorded items below, the rules' texts and statuses |
| R6 | the owner's rulings | `d5525d363`, `f19d1a958`, `0181e009a`, `6c9daa7a2`, `6f603fbbb`, `b98790206`, `f733d8cbf`, `bdbc06bff`, `6491f5f0c`, `425c0bc13`, `f44ae1201`, `7bb86f433` (mutants r6 28/28; 96 stale rows of earlier runners re-run, killed) | F-2, G-1 (two-step), G-3, G-5 = A-15, the hidden twins, the store codes, spec §12's step order, the `/proc/self` shortcut; and two controller calls (`sdk.state`'s key order at the preview; the SDK's seed-wide loops skip a key-locked vault, R4's finding) |

**Owner rulings 2026-11-28** (owner: yes; spec §1 O16 to O23; decisions §41):
- `migration: pending` is cleared at `set_passphrase`'s commit; spec §12's step order says so (O22; built `db2c124cd`, docs
  `bdbc06bff`).
- Two instances' concurrent `create_hidden` of one (name, passphrase) may both pass the duplicate check: accepted. A hidden open
  with two or more matches is `ProfileHiddenAmbiguous`, never a silent pick; `hidden_matches` lists them as opaque choices and
  `open_hidden_match` opens the chosen one (O20; `b98790206`).
- `ProfileBusy` and `ProfilePartFull` are `StoreError` codes an SDK caller sees by name (O21; `f733d8cbf`).
- A call to follow an operation an import marked `imported`, on the user's word: wave 2 (below).
- The root's owner is compared with the process's uid without `unsafe`: `/proc/self`'s owner on Linux, else a probe file's;
  tested with injected uids and a mutant (O23; `08f4511f0`, `6491f5f0c`).
- The label's associated data binds the envelope's revision, `lp("scaas.profile.label") ‖ be16(1) ‖ lp(id) ‖ be64(rev)`, vectors
  regenerated everywhere; an older envelope written back with a raised revision is `ProfileRollback` (O16; `d5525d363`).
- A deleted id keeps a permanent marker `p/.tombstones/<id>` until the user purges it (`purge_tombstones`); start and open refuse
  any directory under a marked id (O17; `f19d1a958`).
- `set_passphrase` on a migrated "default" holding a keystore shows the seeds moved (`migrated_seeds()`) and needs the user's
  confirm of their count (O18; `0181e009a`).
- The reverse of a strengthening is a weakening: `strict_majority` turned off, a lowered cap raised or removed, per chain profile
  and global; spec §7.7's list fixed (O19; `6c9daa7a2`).
- An explicit-revision `put_if` for the store adapters: wave 2 (below).

**Wave-2 list gains** (beside the list at the top):
- (4) A call that follows an operation marked `imported`, on the user's word (`Op::resend` takes signed or sent operations only;
  CLI-UPR-0018).
- (e) E-1: the store core's `put_if` with an explicit revision, so pqchat-core's values (which carry no `rev`) need no wrapping,
  built with the pqchat-core and pqvault-core adapters, and a concurrent-writer test: two writers of one item, one refused, no
  chain key reused (CLI-UPR-0022, CLI-UPR-0025).
- E-9: `keystore.head` as a keychain item where the app has a keychain (spec §5's table); today it is always a file and the
  keychain name is only deleted. The app's, with platform unlock.
- E-12: compile cells for `scaas-profile` on the mobile targets (Android, iOS) beside `ua-rs-targets`' `user-profile` build.
- B-1's reverse order: a plain `native-import:` vault opened before any manifest marks it installs the key; a later manifest
  marking that import `key_locked` is accepted and the key stays held for the rest of that session (the next open refuses the
  plain vault, R2). Wave 2, with the SDK's key-lock calls: `lock_key_separately` is the one call that marks a held import, and it
  must drop the held key at the mark, under its own test.
- E-7: the settings' chain-profile meaning (applying a profile's `ProfileSettings` to the chain profiles its `Sdk` opens with,
  CLI-UPR-0002's Change, CLI-UPR-0003); wave 1 stores, filters and checks them only.

**Recorded, not changed** (P3):
- A-13: the manifest is read and opened per call (twice per `put_if`) and the anchor re-hashes the manifest files per write:
  correctness first; measured before any cache (the hidden search's runs before the store write lock since R1, F-5).
- B-8: one `Mutex` per profile's `ProfileKeys` serialises every seal and open (a 16 MiB item blocks the profile's other reads for
  its length): correct, only serial; revisit on a measured need.
- C-8: built in R3, nothing left: `close` waits for its aborted tasks (a read guard per task); that wait has no mutant (the window
  of a task polled at the abort cannot be driven).
- D-3: a header wrong in two ways gives a different local reason in clientkeys and `scaas-profile`; both refuse with
  `ProfileImportOpen`, the reason is a local log line, unpinned, and every `export.json` row breaks one thing.
- E-8: profile events reach a client only through `UserProfiles::events()`; the `Sdk`'s event stream does not carry them (an
  `Sdk` belongs to one profile, the events to the root). The bindings' surface (wave 2) decides whether to forward them.
- B-2: `--offline` dropped under `CI`; a cold cache is confirmed only by the cell's first CI run.

**Left for the round's end:** the full matrix on the final tree; stale mutant rows on files R6 did not touch (up5 8, up6 2, up7 1,
up8 1, up9 1) and five rows that no longer load since R1 (up6 2, up9 1, up10 2), each re-run or its text updated; at the next
merge of `dev`, the new `UserProfiles` / `UserProfile` calls in `scaas-cli`'s `EXCLUDED` (`one_command_per_sdk_call_both_ways`).

## Wave 2 tasks

**Order** (the controller's, 2026-11-28): W1 → W2 → **report** → W3 → W4 → W5 → W6 → W7 → W8 → the wave-2 review → closing
gates. Branch `user-profiles` from `a37d9ace5` (= `dev`). The global constraints above hold, with the brief's wave-2 changes:
at most two capped jobs from this stream only where a task says so, else one; Docker only for W8, always `--memory 1g`. Each
task: its suites at the default set, its mutants (runner `…-<task>-mutants.py`, e.g. `…-w1-mutants.py`), every pin it moves
(old → new), its rows in the summary. Every task keeps `scaas-cli`'s `one_command_per_sdk_call_both_ways` and `bind-gen --check`
green: a new SDK call gets a command or an `EXCLUDED` row with its reason, a changed exported type regenerated bindings.

**Gate additions** (beside the table above):

| Step | Command (from `W`) |
|---|---|
| `pqc` | `cd clients/pqchat-core && $cap cargo test C && $cap cargo test C --features user-profile --test profile_store && $cap cargo clippy C --all-targets --features user-profile -- -D warnings && $cap cargo check C --target wasm32-unknown-unknown && $cap cargo test C --test deps` |
| `pqc-bind` | `bash clients/pqchat-core/runs/2026-11-17-pqchat-core-bind.sh` |
| `mtx` | `cd clients/scaas-matrix && $cap cargo test C --features testing && $cap cargo clippy C --all-targets --features testing -- -D warnings` |
| `cli` | `cd clients/scaas-cli && $cap cargo test C && $cap cargo test C --features dev-chain-profiles && $cap cargo clippy C --all-targets --features dev-chain-profiles -- -D warnings` (scaas-cli has no feature `test-hooks`: its tests reach the SDK's test KDF set through the SDK's own; review F-11, E-13) |
| `binding` | `cd clients/scaas-sdk && $cap cargo test C --test binding` |
| `bind-<lang>` | the SDK gate runner's steps (`clients/scaas-sdk/runs/2026-11-17-scaas-sdk-gates.sh`: `bind-cpp`, `bind-cs` (then `dotnet build-server shutdown`), `bind-python`, `bind-kotlin`, `bind-swift`, `bind-java`, `bind-go`, `bind-dart`) |
| `rename` | `python3 scripts/chain_profile_rename_check.py` (W5: spec §15's gate, the exemption list read as paths and patterns) |
| `sol-same` | AGENTS.md's format-only check: `forge build src` before and after, every runtime and init bytecode byte-identical, the size gate |
| `pqc-e2e-p`, `mtx-e2e` | W8's ignored tests (Docker `--memory 1g`, anvil): commands in W8 |

### W1 — pqchat-core and pqvault-core store adapters; the explicit-revision `put_if`; F5 drafts

**Files:** `clients/scaas-profile/src/store.rs` (`Core::get_raw(part, name) -> Option<(bytes, rev)>`, `put_raw(part, name,
expected, bytes)`: the revision a parameter, never read from the bytes; the JSON-`rev` form stays the `SecureStore` face's rule,
review E-1) and a part-bound handle `RawPart { core, part }` (`lib.rs` export); `tests/store.rs`. SDK `src/user_profile/mod.rs`:
`UserProfile::pqchat_part() -> RawPart` (part `pqchat` only), `part_store(PqChat)` = `Argument` (as C-6 for `sdk`: the raw face
is the part's only writer, so the part holds no tombstone and its stored rev is pqchat-core's revision); `tests/user_profile.rs`;
`scaas-cli` `EXCLUDED` (`UserProfile::pqchat_part`, Rust-only). `clients/pqchat-core`: `Cargo.toml` (feature `user-profile =
["scaas-sdk/user-profile"]`, off on wasm32; `scripts/check_test_features.py` row if needed), `src/store.rs` (`StoreFault` carries a
code: `ProfileLocked`, `VaultFormat`, `ProfileRollback`, `ProfileDamaged`, `Io`; `Items::get` / `update` `async`, the store call on
`spawn_blocking`; `PqChatStore::sealed()` default `false`), `src/profile_store.rs` (new: `ProfileStore` over `RawPart`,
`sealed() = true`), `src/error.rs` (the four codes), the 47 `Items(…)` sites in 10 files gaining `.await` (spec §7.2 counted 33 in
9 at `9f2ee89b7`; `tree.rs` came since; sync callers such as `chain_state::take_counter` become `async`), `src/topics.rs` (drafts:
`PqChat::{draft, set_draft}` per (topic, parent), item `draft:<topic>:<parent>`, cleared by writing `null`; refused `Argument` on a
store that is not sealed: CLI-PQC-0018 (F5)), `tests/profile_store.rs` (new, `required-features = ["user-profile"]`), the frb binding
(`pqc-bind`). pqvault-core: no code (it has no store or cache, spec §7.2: its cache is the app's, through `part_store(PqVault)`,
built).

**Closes:** §17 "re-seal writes" (the pqchat-core writer), G11 (pqchat-core's `StoreFault` code); review E-1; CLI-UPR-0022,
CLI-UPR-0025, CLI-PQC-0009's Change, CLI-PQC-0018 (F5).

- [x] Tests first: `scaas-profile` `raw_round_trip_keeps_the_callers_revision` (positive control), `raw_two_writers_one_refused`
      (two threads `put_raw(n, 0, …)`: one `Ok`, one `StoreConflict`, the manifest lists one rev), `raw_part_bound_to_its_part`;
      SDK `w1_part_store_refuses_pqchat`, `w1_pqchat_part_after_lock_profile_locked`; pqchat-core `profile_store_round_trip`,
      `concurrent_take_counter_never_reuses_a_position` (16 tasks take the own chain's counter through the profile face: 16
      distinct counters, so no chain key position is used twice; refusals counted), `writer_through_change_passphrase_waits`
      (present after the commit, the counter never backwards), `store_fault_carries_profile_locked` (after `UserProfile::lock`
      a PqChat call is `ProfileLocked`, not `StoreIo`), `draft_sealed_round_trip_and_refused_on_memory_store`,
      `g1_draft_and_session_keys_not_on_disk` (topic id, UA and room id in no file name or plain byte).
- [x] Mutants (`w1`): `put_raw` not comparing `expected`; `put_raw` reading the rev from the bytes; `StoreFault`'s code collapsed
      to `StoreIo`; a draft accepted on an unsealed store; `part_store(PqChat)` allowed.
- [x] Gates: `prof`, `sdk-up`, `sdk-clippy`, `pqc`, `pqc-bind`, `cli`, `features`, `fmt`, `docs`. Depends on: nothing.
      Commits `user-profiles W1: explicit-revision put and the pqchat-core store adapter`, `… W1: mutants`.

**Built (W1):** `81f80d238` (the raw face, `pqchat_part`), `5934d8267` (pqchat-core's adapter, async `Items`, codes, drafts), mutants w1 6/6 (summary rows `W1`). Controller calls: (1) `Core::{get_raw, put_raw}` keep the caller's revision as
the stored rev (`put_raw(part, name, expected, bytes)` stores at `expected + 1`); no raw delete: pqchat-core's store interface has
none and it prunes only by writing a shorter value, so open question 2's default holds (the part holds no tombstone, the re-seal
keeps stored revs); an unprotected profile holds no raw item (`ProfilePassphraseRequired`). *Changed by the W1–W6 review
(controller 2026-11-28 call 3, C-1):* the raw face has a delete with no tombstone and a per-session pruned-epoch watermark
(`Core::{delete_raw, prune_raw, pruned_raw}`, spec §7.2, CLI-UPR-0019); the part still holds no per-item tombstone. (2) `StoreFault` is an enum (`Io`,
`ProfileLocked`, `VaultFormat`, `ProfileRollback`, `ProfileDamaged`) that reaches the app as the SDK's code of the same name
(`PqChatError::Sdk(..)`), not four new own codes: one code, one name, spec §8's pass-through rule; the error table is unchanged.
(3) `Items` runs a store call on `spawn_blocking` through a new `PqChatStore::blocking()` handle (default `None`: in place), since
`spawn_blocking` needs a `'static` store and `Items` holds a borrow; feature `user-profile` adds `tokio/rt`; with no Tokio runtime the
call runs in place. (4) Pqchat-core's feature `test-hooks` (`user-profile` + the SDK's `test-hooks`) for `tests/profile_store.rs`
(the test KDF set; the re-seal hook through a test-only `UserProfile::reseal_hook`); the `pqc` gate runs `--features test-hooks` for
that test and its clippy. (5) `PqChat::take_counter` is public (Rust-only, for the concurrent-writer test); the sync methods that
read the store (`device`, `next_counter`, `start_device`, `known`, `consent`, `accept`, `decline`, `pending`, `room_session`,
`matrix_ids_of`, `kept`, `consent_chain_spend`, `set_receipts`, `confirm_stores`, `pathless_form`) became `async`. (6) Drafts:
`PqChat::{draft, set_draft}(topic_id, parent: Option<String>, body: Option<String>)`, item `draft:<topic>:<parent or 0x0…0>`, the
text a JSON string. pqvault-core: nothing to adapt (open question 4).

### W2 — The per-profile Matrix store key; one client per open profile; `UserProfile::lock` in the bindings

`scaas-matrix` already takes `(dir, StoreKey)` (CLI-MTX-0002, CLI-MTX-0003) and cannot depend on the SDK or `scaas-profile`
(CLI-MTX-0001): what changes is the caller's side. **Files:** `clients/scaas-profile/src/profile.rs` (`MatrixStore.key` as
`Zeroizing<[u8; 32]>`, so `StoreKey::from_bytes(&mut key)` takes it with no length check), SDK `src/user_profile/mod.rs`
(`UserProfile::on_lock(closer)`: async closers run first in `lock`, before `Sdk::close`, and at drop; `matrix_store` after lock
`ProfileLocked`), `tests/user_profile.rs`; `clients/scaas-matrix/tests/profile.rs` (two profiles' keys and directories);
the bindings: `UserProfiles::{new, list, open}` and `UserProfile::{sdk, lock}` bound (`src/binding.rs`, `tests/binding.rs`
`MODULES`, regenerated), `Sdk::close` staying Rust-only; scaas-cli `EXCLUDED` (`on_lock`).

**Closes:** CLI-UPR-0029's "one client per open profile, closed at lock and switch" (the profile layer's part); CLI-UPR-0007's
"the Matrix client closed at lock"; the controller call of 2026-11-27 (the bindings get `UserProfile::lock`).

- [x] Tests first: SDK `w2_on_lock_closers_run_before_the_stores_close` (the closer sees `matrix_store()` still open; after lock
      `ProfileLocked`; positive: no closer, lock as before), `w2_switch_closes_before_the_next_open` (profile A's closer done
      before B's `open` returns), `w2_matrix_key_stable_per_profile_and_apart` (two profiles: two keys, two directories, each key
      stable across lock and reopen); scaas-matrix `two_profiles_two_stores_no_shared_file` (B's key opens nothing of A's,
      `MatrixStore`); `binding` (the five calls with blocking twins).
- [x] Mutants (`w2`): the closers not run at lock; the closers run after `Sdk::close` and the store close; one `matrix/`
      directory for every profile.
- [x] Gates: `prof`, `sdk-up`, `sdk-clippy`, `mtx`, `binding`, `bind-gen`, `bind-python` (one smoke row: open, lock, open again),
      `cli`, `fmt`, `docs`. Depends on: W1 (same files).

**Built (W2):** `fd3808b3d` (the key as `Zeroizing<[u8; 32]>`, `UserProfile::on_lock`, the tests), mutants w2 6/6 (summary rows
`W2`). Controller calls: (1) a closer is a future (`impl Future<Output = ()> + Send + 'static`), run once: first in `lock` and
in `delete`, awaited in order before the `Sdk` mutex, `Sdk::close` and the store close; at a drop without `lock` spawned on the
caller's Tokio runtime (none without one); `ProfileLocked` after lock; a closer must not wait on that profile's `sdk()` or
`lock()`. (2) scaas-matrix takes no dev-dependency on scaas-profile (CLI-MTX-0001): its `two_profiles_two_stores_no_shared_file`
takes two keys; the profile side is the SDK's `w2_matrix_key_stable_per_profile_and_apart`. (3) The bindings (`UserProfiles::{new,
list, open}`, `UserProfile::{sdk, lock}`, the `binding` test, `bind-python`'s smoke row) moved to W7: one regeneration.

**Report after W2** (to the controller, for TUI T15): `UserProfile::matrix_store() -> MatrixStore { dir, key }` replaces
`scaas-tui`'s `matrix_store_key_temporary` (`StoreKey::from_bytes(&mut ms.key)`; the TUI's per-UA directories under `ms.dir`,
one client at a time, all under the profile's one key: the TUI stream's call); `UserProfile::on_lock` registers the client's
`close`; `PqChat::new(sdk, Arc::new(ProfileStore::new(up.pqchat_part()?)), conf)` replaces the TUI's `MemoryStore`; drafts by
`PqChat::{draft, set_draft}`. The commits and the API diff in the report.

### W3 — The SDK's key-lock calls; platform unlock on the SDK side

R6 (`f44ae1201`) built the skips: the eager unlock (`vault/unlock.rs`) and `rewrite_vaults` (`vault/prf.rs`: the passphrase
re-wrap, PRF enable and disable) leave a `native-import-locked:` vault as stored; the same-DEK re-seal callers in `seeds.rs`
re-seal `manifest` only. Left: **Files:** `clients/scaas-sdk/src/vault/{seeds.rs,unlock.rs,keystore.rs}` (`ImportKey.key_passphrase:
Option<Arc<SecretBytes>>` sealing `native-import-locked:<network>:<n>` by `seal_label_vault` with a pin envelope only;
`Vault::{unlock_key, lock_key, lock_key_separately}`; `unlock_key` with `Unlock::Passkey` / `Platform` `Argument`), `src/op/mod.rs`
(a key-locked import not held `KeyLocked`), `clients/ua-rs/src/wallet/manifest.rs` (`Wallet::forget_import(network, n)`: one held
import dropped from the arena; `lock_key` and B-1's reverse order use it), `clients/ua-rs/tests/wallet_vault.rs`;
`clients/scaas-profile/src/{envelope.rs,profile.rs}` (`OpenProfile::{enable_platform, disable_platform}`, `Profiles::open_platform(id,
secret)`: the `platform` wrap of pinned format 4 under `K_plat`; the keychain key `scaas.profile.<id>.unlock` deleted at disable),
SDK `src/user_profile/mod.rs` (`UserProfile::{enable_platform_unlock(passphrase, policy), disable_platform_unlock}`,
`ProfileUnlock::Platform` through `ProfilesConfig.authenticator`'s `platform_secret`; policy without `biometry_current_set` or
`invalidated_by_enrollment` `Argument`; hidden `Argument`; an all-zero secret `AuthenticatorRefused`), the bindings (`ImportKey`
changed, three `Vault` calls; regenerated), scaas-cli `EXCLUDED` (the three calls, until W6). The backup and device-link counts: the
SDK has no backup or link call today, so nothing is wired; `Wallet::backup_left_out` stays the source and CLI-UPR-0024 says so.

**Closes:** §17 "key lock" (the SDK calls), G6 (enable, disable, policy), "generations" (a passphrase change drops the platform
wrap), "name hint" (platform open after `rename`), "settings" (the platform-unlock-only case); review B-1's reverse order; CLI-UPR-0023,
CLI-UPR-0024, CLI-UPR-0005's platform part.

- [x] Tests first (SDK `tests/user_profile.rs` and `src/vault/tests.rs`): `kl_import_with_key_passphrase_is_pin_only`,
      `kl_not_opened_by_seed_unlock` (passphrase, passkey, platform, and the profile's platform unlock), `kl_sign_locked_is_key_locked`,
      `kl_unlock_key_opens_and_lock_key_drops`, `kl_unlock_key_refuses_passkey_and_platform`, `kl_seed_change_leaves_locked_vault_identical`
      (R6's test extended), `kl_lock_key_separately_no_plain_vault_in_keystore_or_prev`, `kl_lock_key_separately_drops_the_held_key`
      (B-1: the plain vault opened before the mark), `kl_container_locked_with_prf_is_vault_format` (the keystore vector row);
      `g6_platform_open_after_enable`, `g6_other_profile_wrap_wrong_and_zero_secret_refused`, `g6_policy_checks`,
      `g6_enable_on_hidden_argument`, `g6_hide_change_passphrase_and_raise_drop_the_wrap_and_key`, `g6_disable_drops_wrap_and_key`,
      `name_hint_platform_open_after_rename`, `settings_platform_unlock_cannot_weaken`; positive controls: the same key without a
      lock opens with the seed; the enabled wrap opens its own profile.
- [x] Mutants (`w3`): the key vault sealed with the seed's PRF envelope; `keystore.prev` not rewritten by `lock_key_separately`;
      the held key kept at the mark; `unlock_key` accepting `Unlock::Platform`; the policy check removed; the platform wrap kept at
      a passphrase change.
- [x] Gates: `ua-vault`, `ua-clippy`, `ua-profile`, `kh-nm`, `prof`, `sdk-up`, `sdk-reg`, `sdk-clippy`, `binding`, `bind-gen`, `cli`,
      `fmt`, `docs`. Depends on: W2 (same files).

**Built (W3):** `e7f464f05` (W3a: the key lock's calls, `ua-rs` `Wallet::forget_import`, B-1's reverse order), W3b (platform
unlock of a profile), mutants w3 (summary rows `W3`). The planned `kl_sign_locked_is_key_locked` and
`kl_seed_change_leaves_locked_vault_identical` were not written under those names: their checks sit in `kl_not_opened_by_seed_unlock`
(a locked key not held, so a signature with it is `KeyLocked`) and in R6's `key_locked_vault_skipped_by_seed_wide_loops` (a seed
change leaves the locked vault as stored), both in `src/vault/tests.rs` (review F-11). Controller calls: (1) `ImportKey` is a binding record, and the bindings
are regenerated once in W7: the key passphrase is `Vault::import_key_locked(req, key_passphrase)`'s argument until W7 folds it
into `ImportKey.key_passphrase`; `import_key_locked`, `unlock_key`, `lock_key`, `lock_key_separately`,
`UserProfile::{enable_platform_unlock, disable_platform_unlock}` and `ProfileUnlock::Platform` are Rust-only (W7 binds them;
the binding cells were not run here). (2) `unlock_key(seed, key, Unlock)`: `Unlock::Passphrase` only; `lock_key` on an import
that is not key-locked is `Argument`. (3) `lock_key_separately` drops the held key at the mark (review B-1), and `ua-rs`
`set_manifest` drops a held import that a newly opened manifest newly marks key-locked (B-1's reverse order). (4) The platform
open reads the envelope's public `platform.salt` first (`Profiles::platform_salt`), asks the authenticator for the secret of
`scaas.profile.<id>.unlock` with it (policy `None`), then opens (`Profiles::open_platform`); no wrap, a hidden or an
unprotected profile `ProfileOpen`. (5) The key `scaas.profile.<id>.unlock` is dropped from the profile's keychain at `hide()`
(built), disable and every re-seal that dropped a wrap; the SDK has no call that deletes the authenticator's own key. (6) The
backup and device-link counts: the SDK has no backup or link call; `Wallet::backup_left_out` is the count an app shows.

### W4 — Following an operation marked `imported`

**Files:** `clients/scaas-sdk/src/op/{follow.rs,submit.rs,state.rs}`, `src/events.rs` (`InFlight::Imported`), `op/tests.rs`,
`tests/user_profile.rs`, the bindings (regenerated), scaas-cli `src/calls.rs` (`op follow-imported`). `Op::follow_imported(op)`, on
the user's word: an `imported` row becomes `sent` (`imported` overwrote its old state at the import, `export.rs` `mark_imported`),
so `Op::state` reads its chain facts and `resend` stays the user's own call; `resume` never sends it. Until then `Op::state` of an
`imported` row returns `InFlight { Imported }` with no read, and `earlier_on_lane` counts it as earlier without reading it (today
it calls `state`, a read without the user's word, and `state` treats the row as in flight). Another state: `Argument`.

**Closes:** owner ruling 2026-11-28 (4); CLI-UPR-0018's "followed only on the user's word".

- [x] Tests first: `w4_imported_not_read_without_the_word` (a fake chain's read counter unchanged), `w4_follow_then_state_reads`,
      `w4_resume_skips_imported`, `w4_earlier_on_lane_counts_imported_unread`, `w4_follow_refuses_other_states`,
      `w4_resend_after_follow` (positive control).
- [x] Mutants (`w4`): `Op::state` reading an `imported` row; `earlier_on_lane` reading it; `follow_imported` accepting a
      terminal row.
- [x] Gates: `sdk-up`, `sdk-reg`, `sdk-clippy`, `binding`, `bind-gen`, `cli`, `fmt`, `docs`. Depends on: nothing (`op/` only):
      the one task that may run beside W1–W3 when the controller frees a second slot.

**Built (W4):** `Op::follow_imported(op)` (`src/op/follow.rs`), `InFlight::Imported`, `Op::state`'s stored answer for an
`imported` row; `earlier_on_lane` unchanged (it calls `state`, which no longer reads such a row, and a non-`Expired` answer is
the earlier operation); the same class in the Soroban calls: `Wallet::soroban_follow` answers `imported` with no read,
`Wallet::soroban_resend` is `Argument`. Tests: the six above in `src/op/tests.rs`, `w4_imported_soroban_op_not_followed_without_the_word`
(`tests/soroban_ops.rs`, the fake Soroban RPC now counts its requests), `w4_attacker_export_ops_never_sent_or_read`
(`tests/user_profile.rs`: an export holding four signed operations, export → import → open → `resume`, `state`, `resend`; then
`follow_imported` and a read as the control). Mutants w4 (summary rows `W4`). Controller calls: (1) `follow_imported` only
marks the row (no read, no send, no event; the next `state` reads and reports); (2) the bindings are regenerated once in W7:
`Op::follow_imported` is Rust-only (`tests/binding.rs` `rust_only`) and in scaas-cli's `EXCLUDED` until W6's `op follow-imported`,
and `InFlight::Imported` leaves the generated bindings and `ffi/src/frb_generated.rs` stale until W7 (`binding`, `bind-gen` not
run here); (3) the Soroban guards, outside `op/`, are the same class (AGENTS.md: a fix checks its class everywhere).

### W5 — The chain-profile rename (spec §15)

**Files:** exactly spec §15's table and list, one commit (no on-chain byte, EIP-712 domain or node API change): `SdkConfig.profiles`
/ `BindingConfig.profiles` / the JS config → `chain_profiles`; `ProfileMismatch` → `ChainProfileMismatch`; `Chain.profile` and
locals → `chain_profile(s)`; `dev-profiles` → `dev-chain-profiles` (both Cargo manifests, CI lines, `check_test_features.py`); the
`evm_profiles` tests → `evm_chain_profiles`; `--profiles` → `--chain-profiles`; `ProfilesPinned` / `ProfilesRefused` →
`ChainProfiles…`; the CLI's names and `chain-profiles/release.json`; `scaas-rpc` prose and its probe's `--chain-profile`; the 18
`src/chains/<key>/profile.json` → `chain-profile.json` and their scripts; the run scripts; Solidity comments (`sol-same`); root
docs and the `architecture.md` anchor; clientkeys `evm.js`, `ua-rs` `policy.rs`; `vectors/ua/sign.json` regenerated by its
generator; the t22 mutant runner's patterns; the TUI's names; docs prose. New `scripts/chain_profile_rename_check.py` (the gate,
with a test `scripts/test_chain_profile_rename_check.py`). Every binding regenerated.

**Blocker:** spec §15 counts the TUI as "docs only; no code yet", but the `scaas-tui` crate now has code that names them
(`Cargo.toml`'s `dev-profiles` feature, `src/lib.rs`, `src/profiles.rs`, its gate and mutant scripts). The plan's wave-2 start
condition holds here: W5 runs only after the TUI branch lands on `dev` and `dev` is merged into `user-profiles`, so the one commit
covers the TUI too; else a later merge breaks the TUI's build on an unknown feature.

**Closes:** CLI-UPR-0001, Q-UP8; spec §15.

- [x] Tests first: the gate's test (a planted `dev-profiles` in a covered path fails; an exempt path, Cargo's `[profile.*]` and
      the node's `chain_profile` field pass), red on today's tree with its count.
- [x] Mutants (`w5`): the exemption list ignored; one covered path left out of the scan.
- [x] Gates: `rename` (zero at the commit), `sol-same`, `ck`, `ua-vault`, `sdk-reg`, `sdk-clippy`, the SDK's `--test evm_chain_profiles`,
      `scaas-rpc` tests, `cli` (and its `dev-chain-profiles` cell), `binding`, `bind-gen`, `features`, `forkcheck` script tests,
      the TUI's tests, `fmt`, `docs`, `ci_changes`. Depends on: the TUI branch on `dev`; before W6 (spec §13: `--chain-profiles` and
      `--profile` never sit one letter apart).

**Built (W5):** the rename of spec §15 in one commit (summary rows `W5`), owner 2026-11-28: every crate on `dev`, not the
`scaas-tui` crate (not on `dev`, paused), which follows at its next merge, so its docs (`scaas-tui.md`, its spec and plan, its audit
prompt, decisions §42) stay as they are and the gate exempts them. The gate `scripts/chain_profile_rename_check.py` (3,338 hits on
`b91951a29`, 0 after) with its test `scripts/test_chain_profile_rename_check.py`, both in the CI job `docs`. Every binding
regenerated, which also brings W3's and W4's pending drift (`InFlight::Imported` in every binding; in the Dart surface, which
exports every public call, `Op::follow_imported` and `Vault::{import_key_locked, unlock_key, lock_key, lock_key_separately}`).
The mutant runners whose texts named the old code follow it; their moved rows are re-run. Controller calls in decisions
CLI-UPR-0001's Change of 2026-11-28.

### W6 — The CLI's profile commands

**Files:** `clients/scaas-cli/{Cargo.toml (scaas-sdk `user-profile`; no feature `test-hooks` was needed, review E-13), src/main.rs (globals `--profile`,
`--profile-name-fd`, `--profile-hidden`, `--profile-passphrase-fd`, `--new-profile-passphrase-fd`, `--key-passphrase-fd`,
`--export-passphrase-fd`; `--overlay` withdrawn), src/config.rs (the root per spec §5, `--data-dir` overriding it; `legacy` and
`legacy_overlay` from today's paths; `write_last: false`), src/calls.rs (the group `profile`: one command per `UserProfiles` /
`UserProfile` call; the `vault` key-lock commands of W3; `EXCLUDED` reduced to `new`, `open`, `sdk`, `events`, `part_store`,
`matrix_store`, `pqchat_part`, `on_lock`, `lock`, test hooks, each with its reason), tests/cli.rs}`; docs/clients/scaas-cli.md
(§2, §4, §5), the spec §13. Every command but `list`, `create`, `create-hidden`, `import-preview`, `import`, `rebuild-index`,
`purge-tombstones` opens one profile: `--profile <name>`, else `--profile-name-fd`, else "default", never `last`; a name with no
visible profile `ProfileUnknown` before any prompt; `profile: <name>` or `profile: hidden` on stderr; an unprotected profile said
so. **Settings' chain-profile meaning** (review E-7): the CLI's overlay function (credentials, lowered caps) moves into the
profile's `settings`, so `UserProfile::sdk` applies them to the chain profiles it opens; built here as W6's first step (SDK
`src/user_profile/mod.rs`, `sdk-up` tests), unless the controller gives it its own task.

**Closes:** §17 G12 (the CLI's flags and descriptors), "lock" (the CLI command beside an app's open), G3 (the client's
announcement), "anchor" (the CLI and a keychain client taking turns: a test keychain here; macOS itself needs a runner, recorded);
CLI-UPR-0016 (the CLI), CLI-SDK-0017 (one command per call), CLI-CMD-0001 (`ProfileUnknown` in its code list); review E-7. The Windows row
of G12 stays recorded (no runner).

- [x] Tests first (`tests/cli.rs`): `cli_never_follows_last`, `profile_unknown_without_a_prompt`, `one_descriptor_per_secret`
      (`change-passphrase` reads two descriptors; one descriptor named for two secrets refused), `list_create_import_rebuild_open_no_profile`
      (while another process holds "default"), `command_beside_an_open_of_another_profile`, `profile_line_on_stderr`,
      `hidden_by_descriptors`, `set_settings_weakening_asks_the_passphrase`, `migration_from_the_data_dir`, `write_last_never`,
      `unprotected_announced`, `anchor_turns_with_a_keychain_client`, `one_command_per_sdk_call_both_ways` (unchanged rule, new rows);
      SDK `e7_settings_apply_to_chain_profiles`.
- [x] Mutants (`w6`): the CLI following `last`; one descriptor read for two secrets; `write_last` true; `ProfileUnknown` answered
      by a passphrase prompt; the settings not applied at `sdk()`.
- [x] Gates: `cli`, `sdk-up`, `sdk-clippy`, `features`, `fmt`, `docs`. Depends on: W3, W4, W5.

**Built (W6):** the settings applied at `UserProfile::sdk` (`clients/scaas-sdk/src/user_profile/apply.rs`, review E-7) and the
CLI's profile commands (one command per `UserProfiles` / `UserProfile` call, the group `profile`; 379 commands with dev
`c301e18fb` merged), summary rows `W6`. The planned `profile_line_on_stderr` is covered by `unprotected_announced` and the
`profile_line` checks of the other tests; the SDK test is `e7_settings_applied_at_sdk` (with the unit tests
`user_profile::apply::tests::e7_settings_apply_to_chain_profiles` and `e7_credential_refusals`); added beside the plan:
`root_modes_and_symlink`, `two_profiles_one_name_refused`, `delete_locked_needs_the_word`. Mutants `w6`: 16, all killed (the
plan's five and eleven more). The rename gate exempts the CLI's profile forms (`636606db5`).

### W7 — The bindings of the profile API

**Files:** `clients/scaas-sdk/src/{binding.rs,user_profile/mod.rs}` (uniffi derives, the frb surface), `ffi/Cargo.toml` (feature
`user-profile`), `tests/binding.rs` (`MODULES` gains `UserProfiles`, `UserProfile`; the Rust-only list), the generated bindings
(`…-gen.sh`), every smoke test (`bindings/cpp/smoke.cpp`, `cs/SmokeTests.cs`, `python/test_smoke.py`, `kotlin/Smoke.kt`,
`swift/main.swift`, `java/Smoke.java`, `go/smoke`, `dart/test/`). Bound: `UserProfiles` and `UserProfile` (objects, every call with
its blocking twin), `ProfilesConfig` with `ProfileKeychain` as a foreign trait (synchronous), `UserProfileInfo`, `ProfileUnlock`,
`KdfParams`, `ProfileSettings` and its records, `ImportSource`, `ImportReview` (object), `ImportChoices`, `DeletePreview`,
`MigratedSeeds`, `HiddenMatch`, the confirm markers, `ExportTarget`, `ProfileEvent` (E-8: `UserProfiles::events()` as a list call).
Rust-only (listed): `part_store`, `pqchat_part` (app cores in Rust), `matrix_store` (the store key never crosses a language
boundary: matrix-sdk runs in Rust), `on_lock`, `Sdk::close`, the test hooks. No JS binding: the browser store is PLANNED (§7.2).

**Closes:** the plan's wave-2 item "the bindings of the `user_profile` surface"; review E-8 (the binding's decision recorded).

- [x] Tests first: `binding` (every call bound with its twin; the Rust-only list exact); each smoke test: a temporary root, `new`,
      `list` shows "default", `create`, `open`, `sdk`, `lock`, `open` again, `ProfileUnknown`/`ProfileInUse` by code; Python also one
      `set_passphrase` at the default KDF (no `test-hooks` in a binding).
- [x] Mutants (`w7`, Python smoke command): `ProfileUnlock::Platform` mapped to `Passphrase` in the adapter; the bound `lock` not
      closing the `Sdk`.
- [x] Gates: `binding`, `bind-gen`, every `bind-<lang>`, `features`, `sdk-clippy`, `fmt`, `docs`. Depends on: W2, W3, W4, W6 (the
      surface final). Two capped jobs here only on the controller's word (two languages side by side).

**Built (W7):** `ca79b533a` (review rows in W7: `SdkError::{CredentialMissing, CredentialFileReadable}`, `ProfileKeychainStale`,
the KDF-count race), `59df3cc12` (`src/profile_binding.rs`, `tests/binding.rs`, the key-lock and imported-op calls bound,
`ImportKey.key_passphrase`), `ed3f58a7c` (the FRB surface, every smoke test), `0de00ee62` (deps-bump merged: the bumped binding
tools, Rust 1.100.1), `df551cd88` (the one regeneration; fallout: Java's shadowed `t`, freezed 4's one-variant union, the C#
length); mutants w7 2/2 (summary rows `W7`). Controller calls accepted (2026-11-29, owner: no): no detail on the credential
codes (CLI-SDK-0013); the w7 mutants at the calls bound (no adapter of `ProfileUnlock` exists); the Dart settings as JSON text;
C-7 needs no change (`pqchat_part` stays Rust-only).

### W8 — The two-instance PqChat e2e and the per-profile Matrix e2e

**Files:** `clients/pqchat-core/tests/e2e.rs` (`e2e_two_instances_two_profiles`: the test binary runs instance B as a child
process, each instance opening its own profile of one root through `UserProfiles` and `ProfileStore`, a PqChat 1:1 session over
the harness's Synapse and anvil), `tests/e2e/harness.rs`; `clients/scaas-matrix/tests/e2e.rs` (`matrix_per_profile_against_synapse`),
`Cargo.toml` (dev-dependency `scaas-sdk` with `user-profile`: dev graph only, CLI-MTX-0001's `tests/deps.rs` checks the normal
graph); the runners' e2e mutants. Synapse in Docker as the harness starts it (`--memory 1g --cpus 1`).

**Closes:** §17 "end-to-end" and "Matrix per profile"; CLI-UPR-0006's two-instance test, CLI-UPR-0029.

- [x] Tests first: two instances: a message each way, B's open of A's profile `ProfileInUse`, A's counter never reused after a
      lock and reopen; Matrix: two profiles, two logins, two device ids, two stores under two keys, no file or key of one read by
      the other, a switch closes the first client (its directory lock free) before the second opens; positive control: one
      profile's session survives its lock and reopen.
- [x] Mutants (`w8`): one `matrix/` store shared by two profiles; the store key outside the profile's sealed store (made anew per
      open); the client left open at a switch (the `on_lock` closer dropped).
- [ ] Gates: `pqc-e2e-p` (`cd clients/pqchat-core && $cap cargo test C --features vectors,user-profile --test e2e -- --ignored
      --test-threads 1 e2e_two_instances`), `mtx-e2e` (`cd clients/scaas-matrix && $cap cargo test C --test e2e -- --ignored
      --test-threads 1`), the existing `pqc-e2e`, `pqc`, `mtx`, `fmt`, `docs`. Depends on: W1, W2, W6 (none of its code: the root
      paths). No container left after a run.

**Built (W8):** `4707b9aed` (deps-bump fallout in the local e2e: reqwest 0.13's `rustls-no-provider`, ring installed by the
Synapse helper's one `http()`; `query` replaced by `Url::set_query`), `0f2a3f2f8` (W8's tests built: `Extra` `Sync`, the
parent's read of B's lines, B's own Matrix login through `login_at`, A's login again after its reopen, the counter assertion
on `Counter` drops); mutants w8 3/3 (summary rows `W8`). `mtx-e2e`, `mtx`, `pqc`, `fmt`, `docs` green. **Open:** `pqc-e2e-p` and
`pqc-e2e`'s `e2e_run` are red on the pinned anvil 1.9.0 before any W8 step: `GasAboveTxCap` at the fixture's UA registration
(`tests/common/chain.rs` `register_kind`). anvil 1.9.0's `eth_estimateGas` counts EIP-8037's state gas; the fixture's chain
profile opts into no gas table, so the SDK holds the whole estimate to 2^24 (spec §13.3 "Registry writes"); the
reference table's `register` `ua-0x0131` + `kem` rows are 15,230,000 + 2,888,000 whole, 5,998,000 + 58,000 regular [cited
`clients/scaas-sdk/gas/reference.json`]; with the table opted in, `Limits::max_gas` (2^24 by default) refuses the same
write (`FeeAboveCap`). Both pass on anvil 1.8.5 (forge and cast 1.9.0): `pqc-e2e-p` 2 passed, `e2e_run` 1 passed (311 s).
pqchat-core's e2e mutant rows 6 and 7 wait for it (their runner puts `~/.foundry/bin`, anvil 1.9.0, first; its baseline is
red, nothing written). The fixture's gas configuration is the opt-in anvil tests' fallout, out of W8's scope. **Closed** by
`676116204` (the fixture's chain carries its ML-DSA-65 cached-path verify row, review X-1; `pqc-e2e` and `pqc-e2e-p` green on
anvil 1.9.0; wave-2 review B-8, re-review X-4).

**Built (GAS, the SDK part of the owner's EIP-8037 gas ruling of 2026-11-30; its decisions entry on branch `gas-8037`):**
`Limits` holds a regular cap (`max_regular_gas`, default the chain profile's `tx_gas_cap`) and a total cap (`max_gas`,
default the block gas limit; half of it for a registry write's step), each a value only lowers; `GasAboveTxCap` for either,
`FeeAboveCap` for the cost of the whole gas limit; `ProfileSdkConfig::limits` (the profile's settings still only lower);
the pqchat-core fixture's chain profile opts in to the reference table; bindings regenerated once. Summary rows `GAS` and
`W8E`; mutants gas (runs/2026-11-30-user-profiles-gas-mutants.py).

### Wave 2 review

- [ ] Fable, skill `scaas-review` (docs/review.md §5: the 13 dimensions), on the tree after W8; report dir
      `scratchpad/user-profiles-wave2-review-<YYYYMMDD-HHMM>/` in the main checkout. Areas per layer touched: `scaas-profile` (raw
      writes, platform envelope), `ua-rs` (`forget_import`), the SDK (key lock, platform unlock, imported operations, `on_lock`,
      settings applied, the rename), pqchat-core (adapter, async `Items`, drafts, `StoreFault` codes), `scaas-matrix` and the e2e,
      `scaas-cli`, the bindings; cross-layer (the store's writers across a re-seal, lock and switch order, the Matrix key's path);
      cryptography (`K_plat` wrap, the key-locked vault's pin-only seal, no PRF envelope on it); adversarial (a planted platform
      wrap, a crafted import's operations, a second instance, a key-locked key reached by any unlock). Verdicts and a fix round
      (tasks `R2-<n>`) as the wave-1 review's; nothing lands before it closes.

### Closing gates (wave 2)

- [ ] On the final tree, once (owner 2026-11-18): every step of both gate tables, `pqc-e2e`, `pqc-e2e-p`, `mtx-e2e`, every
      `bind-<lang>`, `rename`, `sol-same` (W5 touches Solidity comments only: the format-only rule, no forge suite), every task's
      mutants `check` with stale rows re-run; rows into the summary. Then docs: status tags (BUILT where code and tests exist), the
      decisions §41 statuses and Changes (spec §11 `pqchat_part` for the sketch's `pqchat_store`, spec §13's command names, scaas-cli
      §4's descriptor rule), the spec's status line.

**Parallel:** sequential by default (the TUI stream holds up to two capped slots). On the controller's word only: W4 beside one
of W1–W3; W8's harness code written (not built) beside W7; W7's languages two at a time.

**Open points found while planning** (each task's default above; the controller rules):
1. Spec §11's `UserProfile::pqchat_store() -> Arc<dyn PqChatStore>` would make the SDK depend on pqchat-core, which depends on
   the SDK: a cycle. Default: the SDK gives `pqchat_part()` (`scaas_profile::RawPart`) and pqchat-core builds `ProfileStore` over it.
2. The caller's revision of a raw item cannot be told from its stored rev once a tombstone is gone. Default: the raw face is part
   `pqchat`'s only writer (`part_store(PqChat)` refused) and has no delete, so that part holds no tombstone.
3. F5 drafts do not exist in pqchat-core (no draft code anywhere; the TUI drops drafts at lock, CLI-TUI-0016). Default: W1's
   `draft` / `set_draft`, refused on an unsealed store.
4. pqvault-core has no store: nothing to adapt; its part is the built `part_store(PqVault)`.
5. `scaas-matrix` cannot close itself at a profile lock (CLI-MTX-0001): default `UserProfile::on_lock`; scaas-app's default build
   (the crate alone) closes its client before `OpenProfile::lock`.
6. `ua-rs` has no call that drops one held import: W3 adds `Wallet::forget_import`.
7. W2's binding of `lock` binds part of the surface early and regenerates twice; it can move into W7 (one regeneration).
8. W5 waits for the TUI branch on `dev` (above).
9. W6: the test rule (a command ends with its call's name) gives `profile set-passphrase`, `change-passphrase`,
   `enable-platform-unlock`, `disable-platform-unlock`, `settings`, `set-settings` (`--file` for an import), not spec §13's
   `passphrase`, `platform-unlock`, `settings (show | set | import)`; scaas-cli.md §4 (BUILT) reads "two secrets on one descriptor
   in turn", spec §13 "never one descriptor for two secrets". Default: the test's names and §13's descriptor rule, both docs changed.
10. W6 withdraws `--overlay`, which needs E-7 (else the CLI loses its credentials and lowered caps): folded into W6 by default.
11. Not in W1–W8, still wave 2: E-9 (`keystore.head` in a keychain), E-12 (mobile compile cells), TUI T15 (the TUI stream),
    scaas-app's pickers (its repository).
