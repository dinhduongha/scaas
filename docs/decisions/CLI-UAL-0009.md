### CLI-UAL-0009 — One secret store per wallet; `lock()` revokes every handle for good
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0009 · superseded-by: —

**Why.** Handles that kept their own key bytes survived `lock()` (Codex C-02).
**Cost if wrong.** `lock()` waits for a long operation such as a PQZ proof.
**Status.** BUILT: T2 `b3e051a5`, T10 `b2c56d53`, `5b7eef3a` (`WalletMismatch`), T12 `b62cb2b4` (C, ASan).
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §8.2; [Codex review](../research/ua-rs-sign-codex-review.md).

**Change (owner 2026-11-16, T21 ledger O1 / L18: options (a) and (b); BUILT, UNAUDITED).** Fable part 2 finding 1:
`FrostSession` held frost-core's `SigningNonces` on the plain heap, had no generation and still signed after `lock()`, against this
rule and spec §8.2. (a) Built: `Wallet::frost_session(&KeyPackage)` replaces `FrostSession::new`; the session's two nonces are put
into the wallet's arena (`SecretStore::put`), `sign` takes them out (wiped as read), `lock()` revokes the session (`KeyRevoked`), a
locked wallet opens none (`WalletLocked`), a dropped unsigned session wipes its slot; tests `frost_session_after_lock_signs_nothing`
and `dropped_frost_session_wipes_its_nonces` (`tests/wallet_pairing.rs`), each red on its mutant (nonces kept in the object; no
`Drop`). (b) The remaining deviation is stated in spec §8.2 and [ua-libraries.md](../clients/ua-libraries.md#CLI-UAL-0009): the FROST share
is still the caller's `KeyPackage`, not in store custody; share custody comes with the real DKG work.

**Change (owner 2026-11-16, owner: yes, T21 L82: option (b), the read lease; status: BUILT on
branch `t21-fix3`, UNAUDITED).** L73 left a class open: `seal_vault` and `KemKeyPair::open` copied a secret out of the store,
released the guard and kept using the copy (scrypt for seconds; the KDF and AEAD after decapsulation), so `lock()` could return while
a secret was in use; holding the store lock over scrypt (option (a)) would block every signer for its time. Now every operation that
uses a copy after its guard holds a read lease of the store for the copy's whole use (the list is in spec §8.2: both vault seals, the
KEM open and so `open_container`, the backup and link seals, the k-of-n PQZ backup, a PQZ migration credit, MuSig2 `sign`, the FROST
share, which moves from the write lock onto the lease); leases never wait for each other; `lock()` waits until none is in flight and holds
the count until the wipe. Lock order: a lease before any store guard, never while one is held. Exports hold none. Tests
(`tests/wallet_custody.rs`): `lock_waits_for_a_leased_seal_vault`, `…_label_vault`, `…_kem_open`, `…_musig2_sign`,
`leased_opens_run_at_once`; `lock_waits_for_frost_round_two` unchanged and green. Mutants: `lock()` not waiting (the pre-fix
behaviour; four custody tests and the FROST test red), the lease dropped after the copy (vault, KEM open: red), a lease waiting for
another (`leased_opens_run_at_once` red). Normative: [ua-libraries.md](../clients/ua-libraries.md#CLI-UAL-0009), spec §8.2.
