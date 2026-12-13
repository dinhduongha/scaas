### NET-NEAR-0028 — NEAR: encodings fixed by the vector generator
- old: — · status: current · owner: no · date: 2026-10-28 · normative: networks/near.md#NET-NEAR-0028 · superseded-by: —

**Rule.** Signed op = `MetaOp` v1 in Borsh, names `mtx_*`, digest `sha256` (controller call, spec §2 row 1); salt =
the payment op's payer-signed `extra`, always (controller call, spec §2 row 8); generator choices (Task 3, controller
2026-10-28, recorded in spec §11): the router's `ref` target is `u8 len ‖ account id`; op codes 0–3 as Solana; keccak
checked against `cast keccak`; the passkey vector is RFC 6979 A.2.5 with `s ≤ n/2` asserted after low-s
normalisation; pre-flight ruling 5: Task 4 defines `Holder` (in `common/src/holder.rs`, Borsh `Near` 0 / `Ua` 1), Task
3 pins op codes 0–15 and the pay-op vectors, each later task adds its own `extra` vectors. Status: BUILT (`ed837c6b`,
`302a33d7`).
**Why.** One vector file is the contract between the contracts, the adapter and every client.
**Cost if wrong.** A vector regeneration and every reader's test.
**Source.** spec §2, §11; near-algorand Task 3 report.
