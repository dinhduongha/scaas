### CLI-SDK-0006 — Seeds unlock and lock one by one; changes are re-sealed under the same data key; biometrics only gate
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0006 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0006).) Passphrase, passkey PRF or a platform secret (Keychain / Keystore HMAC) through vault v1's `prf` envelope; what enforces user verification at unlock stated; signing-key assertions checked in full by `ua-rs`; RP ID per deployment; `ua-rs` re-seals changes under the same data key, both envelopes kept; new vaults take the passphrase (+ PRF); biometrics a gate; the passphrase-change residual stated; heavy work bounded; `lock` revokes every handle, refuses new calls, waits for calls in flight; export only as the sealed backup or the device link.
**Status.** BUILT (plan T4, T7, T13's owner T4; commits 1e705925e, 9a53e7a42, fdd34262d). UNAUDITED.
**Why.** Vault v1 already has the PRF envelope (CLI-SGN-0002), and `ua-rs`'s envelope accepts a Keychain or Keystore HMAC, so biometric unlock needs no new envelope (Fable F15). A passkey session could seal nothing and dropped the PRF envelope on a re-seal (F3), hence the same-DEK re-seal in `ua-rs`. Unlock cost and the lock's wait are stated (F25). Export as sealed forms only keeps CLI-SGN-0020.
**Cost if wrong.** An imported key lost at lock in a passkey session; a seed no longer opening by passkey; a plain export file guessable offline.
**Source.** CLI-SGN-0002, CLI-SGN-0020, CLI-UAL-0009, CLI-UAL-0016, CLI-UAL-0019, CLI-APP-0014; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §6.7, §6.10, §6.11.

**Change (owner 2026-11-18, option (b) as proposed; status: SPECIFIED; the passphrase path by the next Change).** Old: §6.10 said
import and `pqz-held` vaults open on first use when a passkey or platform unlock is set, without saying with what key. New: at unlock
the key-encryption key is derived once and kept in locked memory (`ua-rs`'s arena: `mlock` where available, zeroized on lock, on
drop and on `disable_prf_unlock`), never written to disk and never across the FFI; each import and labelled vault opens on its first
use with that key, and its secret stays in the same memory until lock; no API change, the unlock secret is not asked again. Stated
exposure: the retained key opens every vault of the seed, so a memory read during the session exposes as much as opening everything
would; fewer plaintext secrets stay resident. Found in building it: vault v1's pin KEK is scrypt over a salt of each vault, so only
the PRF KEK (HKDF of the PRF output or platform secret, one for every vault of the seed) can be derived once. Source: owner via the
coordinator, 2026-11-18; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §6.10.

**Change (owner 2026-11-18, option (i) as proposed; status: SPECIFIED).** The passphrase path is the exception to the Change above: a
passphrase unlock opens every vault of the seed at unlock (eager), and the passphrase itself is never retained; a passkey or platform
unlock keeps the PRF key and opens on first use. Vault v1 does not change. Reason: vault v1 derives a key per vault salt (scrypt), so
the passphrase path has no single key to retain, and retaining the passphrase would be worse (a user-chosen secret, often reused
elsewhere, that opens every vault). Tests: a passphrase unlock opens every vault; the SDK keeps no reference to the passphrase after
unlock, so it is zeroed and freed when the caller drops it. Source: owner via the coordinator, 2026-11-18.
