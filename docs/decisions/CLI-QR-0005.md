<a id="CLI-QR-0005"></a>
### CLI-QR-0005 — Proofs and ciphertexts travel as bulk pinned by `keccak256` in the info part: animated with a fountain code up to 72 fragments, by another channel above
- old: — · status: current · owner: no · date: 2026-11-28 · normative: decisions/CLI-QR-0005.md#CLI-QR-0005 · superseded-by: —

**Rule.** For a `signed-op` with a proof or ciphertexts (PQZ, Zether), the funds' owner's client makes the proof and signs; the
partner who scans it relays and pays the gas only. The large `bytes` fields leave the info part, which pins each by path, length
and `keccak256`; the pinnable paths are a table per signed struct generated from `typed_ops.json` (any other pin
`QrPinRefused`). EIP-712 hashes dynamic bytes, so `ua-rs` rebuilds each digest from the pins, through a digest-only input that
`sign_typed` refuses. The bulk is one map of exactly the pinned fields, each checked against its pin (`QrBulkMismatch`,
`QrBulkMissing`). Classes by measured size: none; up to 72 fragments of at most 1,140 bytes, animated with the UR fountain
algorithm (systematic frames first, then repair frames; a PNG set holds the systematic ones); above, or by choice, the bulk goes
as the `.scaasbulk` file or a PqChat or Matrix attachment, integrity by the pins alone (the Arweave store PLANNED). A family that
signs such a field in full has no pinned form. Nothing in a bulk is ever decrypted by the scanner. Plain numbered chunks for
signatures, the fountain code for bulk only. One rule on every chain and set: the class follows the operation's size.
**Status.** SPECIFIED, nothing built, the confidential kinds included (owner Q7, the Change below; until built the SDK refuses
them, SDK spec §27.5 (g) 9, CLI-SDK-0033 (49) (c)); the bound of 72 ruled (owner Q1, the Change below). UNAUDITED.
**Why.** A PQZL transfer is about 77 KB and a PQZH transfer about 264 KB: tens to hundreds of frames, where a fountain code saves
whole loops and a pin keeps the review and the digest check independent of how the bulk arrives.
**Cost if wrong.** A scan that never completes; a bulk swapped in transit and submitted; a reviewable field hidden behind a hash;
a relayer asked to hold or open what is the owner's.
**Source.** Controller design in the [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §5.4, §6, on the owner's question of
2026-11-28 about QR for proofs, after the Fable review of 2026-11-28 (B-1, E-3, E-4, F-3, F-7, A-5, B-12), owner may override;
sizes from pq-zero-knowledge.md and the Zether prover's vectors.

Change (owner 2026-11-28, owner: yes): the QR spec's open questions Q1 and Q4 ruled as recommended: Q1 the animated class bound k ≤ 72 (≈ 82 KB, ≈ 15–20 s at 5 frames a second), fixed after the §11 simulation and measurement; Q4 no bulk-by-hash node endpoint in this frame (the bulk file, a PqChat / Matrix attachment, later the Arweave store).

Change (owner 2026-11-28, owner: yes; status: SPECIFIED): confidential operations are importable for scan and submit only (`relayer` not bound to the scanner: the signer's choice, unbound by default or bound to a named relayer; `Limits::max_native_cost`; the fixed review line "amount hidden: you pay <quote>, and this client cannot tell whether you receive anything"); a confidential `signed-op` never states its hidden amount (a claimed amount invites fraud: the amount paid on chain can differ), and nothing in a payload is decrypted (ARCH-POS-0013); the SDK's JSON cap rises to 1 MiB when built.

Change (controller 2026-11-28; owner: no, owner may override; status: SPECIFIED; after the Fable post-review of 2026-11-28,
A-6, A-7, D-6 to D-8, E-5, E-6, F-4, F-5): the means of the Q7 ruling. (a) The confidential import runs the built checks of
`Op::import_signed` (`clients/scaas-sdk/src/op/handoff.rs`): relayer unbound or bound to the scanner's payer address, else
`ImportRelayerBound` (another relayer's operation is that relayer's to import); fee 0 only (`ImportFeeRefused`); the payee check
reads `to` / `payment.to`, which no confidential struct has, so none runs. (b) The cost cap the ruling names is the chain profile's
self-relay cap: `Limits::max_cost` with `max_gas` on the EVM, `Limits::max_native_cost` on another family, where a chain without
its row spends nothing (`FeeAboveCap`). (c) "No amount" forbids a field that states, claims or declares the hidden amount
in a confidential `signed-op` (an added envelope field is `QrFieldUnknown`). For the owner's 2026-12-16 clarification
of Q7 and off-chain requests see [CLI-QR-0002](CLI-QR-0002.md). The public fields
a signed struct carries itself (an unshield's `amount` and `recipient`, an unwrap's `amount` and `minOut`, `shieldIn`,
`decoyFee`, `fee`, `beneficiaryUA`) stay signed and are shown as that operation's public fields, the fixed line naming which.
(d) The default is unbound in every class, class (c) included, its review warning that a public bulk plus the info part lets
anyone land it. (e) Residual: an unbound operation landed first by the partner or anyone holding it costs the scanner a reverted
relay under its cap; the scanner avoids it by asking for a binding to its payer address or by declining (spec §11).

Request pins (owner: no, status: SPECIFIED). [QR §4.4](../superpowers/specs/2026-11-28-qr-payloads.md#request-parts)
defines the separate list of pinnable PQZ payout keys. Check both the transport pins and the key record's
hashes under PQP-0092. The signed-operation path table does not apply to requests.
