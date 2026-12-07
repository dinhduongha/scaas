### NET-NEAR-0006 — NEAR key records: lengths checked, no on-curve or small-order check (accepted)
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0006 · superseded-by: —

**Rule.** A `KeyRecord` added by `mtx_add_key`, `add_key_native` or recovery is checked for its kind's length (msig:
the full key-data grammar) and a non-native-space UA id, not for ed25519 small order / canonical `y` nor for P-256 /
secp256k1 points on the curve (the EVM registry's key-validation rule). Accepted: a bad key never verifies, and only
the subject's own already-authorised key op (or its guardian's recovery) can add one, so only that subject is
affected; a lazily opened UA needs a valid signature by its key. Status: BUILT (near-algorand Task 5, commit `fa81e0a2`). Controller
call 2026-10-28, owner may override.
**Why.** The curve checks cost wasm gas on every add and protect nobody but the adder.
**Cost if wrong.** Add the checks in `KeyRecord::validate` (P-256 through the `p256` crate already linked).
**Source.** near-algorand Task 5 report, concern 3.
