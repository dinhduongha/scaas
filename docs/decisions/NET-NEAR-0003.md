### NET-NEAR-0003 — NEAR subject accounts: SCaaS key records per holder in the token, key ops by key nonce
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0003 · superseded-by: —

**Rule.** Each NEAR token keeps one subject record per `Holder` (prefix `a`): `keys` (≤ 8 `KeyRecord { kind u16,
key_data }` = the key's UA kind and canonical key data: ed25519 `0x0102` 32 B, secp256k1 `0x0108` 64 B,
webauthn-p256 `0x0100` `x ‖ y ‖ rpIdHash` 96 B, msig `0x0120`), `origins` (≤ 8, ≤ 128 B each), `guardian`
(`Option<Holder>`), `recovery` (`key`, `origin`, `ready_at`), `key_nonce` and `policy` (u8). Signatures are checked against these
records only (spec §3.3, R7): ed25519 by `env::ed25519_verify` over the NEP-413 hash, secp256k1 by `env::ecrecover`
over the op digest (malleability flag set, `v` = the recovery id 0 / 1: clients subtract 27 from a wallet's 27 /
28), P-256 by `webauthn::verify` per NET-ALL-0004 (UP and UV, the bounded clientDataJSON grammar — `crossOrigin: true`
and `topOrigin` refused — exact origin; challenge = the op digest; a lazy open takes the grammar's origin) — never a NEAR access key, and not the `ua_msg` tagging of accounts.md CTR-UA-0012 (spec §3.5 and the Task 3
vectors fix the family form). A `Ua` id opens lazily on its first signed op when the signing key derives it
(`UA(kind, keyData)`, kinds.json; top 96 bits non-zero), a passkey record starting with the assertion's own origin; a
`Near` holder adds keys by `add_key_native(key, origin)` (predecessor) or a signed op of a current key. Key ops
(codes 6–12) carry `amount` 0, `pay_ref` / `lane` zero, `nonce` = the signer's `key_nonce` (consumed: no replay),
`to` = `from` (start_recovery: the subject), `extra = sha256(Borsh(entry parameters))`. Recovery: the guardian (a
`Holder` signing with its own records) signs `mtx_start_recovery` and, after `RECOVERY_DELAY_S` = 172,800 s,
`mtx_finish_recovery` (the `finish_recovery` action under op code 11, signed params `[KEYOP_FINISH_RECOVERY = 7]`),
which **adds** the recovery key and removes none (CTR-ACC-0003, finish by the guardian as Aptos) and bumps the key
nonce; any current key cancels during the delay, and `mtx_set_guardian` cancels a pending recovery (fix 2: was a
permissionless finish replacing every key). Storage: the
record's growth × `env::storage_byte_cost()` from the attached deposit, the excess refunded; a record = 41 B +
Borsh(holder) + Borsh(subject), measured in `new` (one ed25519 UA key: 131 B with the `policy` byte, NET-NEAR-0005). `*_check(caller, op, auth, params…)`
takes the predecessor explicitly (a view has none). Status: BUILT (near-algorand Task 5, commits `fa81e0a2`, `6c9e1453`, `6da4e0bb`). Controller call 2026-10-28,
owner may override.
**Why.** Reading keys from another contract is asynchronous (spec §3.1), and access keys are unreadable and rotatable
(spec §3.3); a key nonce in the record gives key ops replay protection without a lane record of their own.
**Cost if wrong.** A record layout change is a token redeploy (all chains are test-only); clients re-derive the
op fields.
**Source.** near-algorand Task 5 report (`.superpowers/sdd/2026-10-28-near-algorand/task-5-report.md`); spec
[2026-10-28-near-algorand-design.md](../superpowers/specs/2026-10-28-near-algorand-design.md) §3.3, §3.5, R7.
