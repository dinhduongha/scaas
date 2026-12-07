<a id="CLI-UAL-0053"></a>
### CLI-UAL-0053 — Plan decisions MD-1 to MD-14 of the signer work
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: decisions/CLI-UAL-0053.md#CLI-UAL-0053 · superseded-by: —

**Rule.** The controller's, accepted by the owner as proposed (2026-11-05), the owner may override any.
- **MD-1 Task split:** clientkeys first in three parts, `ua-rs` signing in four kind groups, KEM apart from seal, the C ABI once the Rust API is final. Applied, plus the tasks added later (T13a to T13f, T15b to T15n, T16a, T16b).
- **MD-2 Toolchain:** `rust-version = "1.97.1"` set by the merge of `rust-sync`. BUILT (ARCH-POS-0012).
- **MD-3 Bindings in this work:** `ua-c` (ABI 6), `ua-cxx`, `ua-qt`, `ua-dart-frb`, `ua-py`, `ua-go`, `ua-cs` move; `ua-dart` stays identity-only; the wasm-bindgen binding is next. BUILT but for that one (T12, T13a to T13f).
- **MD-4 Legacy:** nothing removed; the v5 header at `clients/ua-c/legacy/ua-rs-sign/scaas_ua.v5.h`. BUILT (`a19922a7`).
- **MD-5 Features:** `default = wallet, zether, pqz, pqz-set-n2304-kmax4096`; `mlock` added to it by the owner 2026-11-06 (`af4d1f57`), `vectors` never in a release build. BUILT.
- **MD-6 Module layout:** `src/wallet/`, `src/facade/`; existing modules called, not copied. BUILT; beyond the list: `store.rs`, `facade/{decoys, pqz_backup, pqz_pack}.rs`, and `secret_mul` in `clients/scaas-ct`.
- **MD-7 Where vectors live:** `smartcontracts/vectors/ua/{keys, sign, kem, seal, vault}.json` from `clients/clientkeys/scripts/ua-wallet-vectors.mjs`; externals in `pq_external.json` and `sign.json`; `rs_signatures.json` written by `ua-rs`. BUILT (T1a to T1c, T3b); `zether.json` and `rs_vault.json` added by T14 and T9.
- **MD-8 Falcon keys:** the equal branch. BUILT (CLI-UAL-0052, Q1).
- **MD-9 Signing policy port:** `Expect` has one variant per clientkeys check, plus `Any(AllowAnyTypedData)`. BUILT (T4 `d423f3ca`, CLI-UAL-0013).
- **MD-10 Off-chain purpose:** BUILT (CLI-SGN-0044), outside `PURPOSES` as built.
- **MD-11 `msig` has no KEM key, client side:** option (c), then T66b. CLI-SGN-0045.
- **MD-12 Size ratchet:** CLI-UAL-0043.
- **MD-13 External keys in this work:** interface only. BUILT (CLI-UAL-0007).
- **MD-14 Review:** Claude lenses, then Fable; Codex only on the owner's word; named as AI review; everything stays UNAUDITED. The no-oracle rework had its reviews (Fable and Codex 2026-11-06 / 07, the Claude self-review T15i, Fable 2026-11-07); the closing review of the whole is plan task T21, open.
**Source.** [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) "Plan decisions".
