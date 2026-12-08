<a id="CLI-SDK-0038"></a>
### CLI-SDK-0038 — Proposal, not ruled: before the holder confirms a confidential operation, no request in any layer depends on the preview
- old: — · status: open · owner: no · date: 2026-12-08 · normative: decisions/CLI-SDK-0038.md#CLI-SDK-0038 · superseded-by: —

**Draft for the owner to rule. Not a ruling, but for the two sentences marked "(owner 2026-12-08)": those are owner
rulings, recorded in the spec's §9, and bind now; nothing else here binds until the owner accepts it.** What else
binds today is
[ARCH-POS-0013](ARCH-POS-0013.md), [CLI-UAL-0037](../clients/ua-libraries.md#CLI-UAL-0037) and
[CLI-SDK-0010](CLI-SDK-0010.md) with its Changes of 2026-12-03 and 2026-12-05; the part of this draft those already
rule is built in the SDK, the rest is built nowhere.

**Rule (proposed).** For every operation whose `prepare` decrypts with a PQZ or a Zether key, in every layer (the
SDK, the app cores, the CLI, each binding and the application that links it, the clients), from the start of
`prepare` until the holder confirms, and for good if the holder never confirms:

1. No request to any party depends on the preview: on its success or refusal, its code, the balance, the statement,
   the proof, the ciphertexts or calldata built, their sizes or hashes, or the time the preview took. A refused
   preview, a successful preview that is cancelled and a successful preview never answered give the same requests.
2. Only this leaves: the reads that feed the decryption and the public reads chosen from the holder's request and
   the configuration alone, all made before the facade is called; and reads on a schedule that the preview's
   outcome does not change. Natively the proof does not hold a scheduled read back. On wasm32, where the proof runs
   on the thread that drives the watch, the watch is paused for the whole preview, whatever its outcome, until the
   holder confirms or cancels (owner 2026-12-08).
3. Never: a signature; anything built from the preview; the plaintext amount, the balance or the memo, in any form,
   to anyone.
4. A layer above the SDK adds no request of its own between the preview and the confirmation that the preview's
   return starts, stops, delays or changes. A preview that is not confirmed is dropped and written to no store that
   leaves the device.

After the confirmation, what `submit` sends keeps the standing CLI-SDK-0010 gives it. A standing word (the CLI's
`--yes`; a program that calls `submit` after each successful preview) is the holder's confirmation given ahead, and
is accepted for decrypting operations (owner 2026-12-08).
**Status.** OPEN: a proposal of 2026-12-08, written and reviewed with its spec. BUILT today, under CLI-SDK-0010, for
the SDK's `prepare` and review quote (the paired request-trace tests of `clients/scaas-sdk/tests/confidential_pqz.rs`
and `tests/confidential.rs`); the layers above the SDK and points 3 and 4: nothing built. UNAUDITED.
**Why.** The core L0 audit (2026-12-05, Codex G-1 and D-1) found the review quote of a successful preview making
requests a refused preview did not, before the holder confirmed and also when the holder cancelled: one bit per query
to whoever chose the ciphertext, the oracle ARCH-POS-0013 forbids. That was fixed in the SDK as a Change of
CLI-SDK-0010. The same fault can be made by any code that runs between a preview and the confirmation, one layer up;
no rule names those layers.
**Cost if wrong.** Too narrow: a client's price lookup, draft sync or crash report tells an outside party the outcome
of a decryption, and a party that also chose the ciphertext recovers a PQZ key. Too wide: a client may not fetch
anything after a preview and before the confirmation, and must fetch what it shows at the review beforehand.
**Source.** A proposal by the spec's writer, for the owner:
[spec](../superpowers/specs/2026-12-08-before-confirmation.md), whose §8 lists the five points where this draft goes
beyond the words of ARCH-POS-0013 and CLI-UAL-0037 (every party and not only the source; every layer; for good when
not confirmed; the plaintext amount; one new entry or a Change of CLI-SDK-0010). The owner ruled two further
points on 2026-12-08, recorded in the spec's §9 and carried above: the standing word, and the watch paused on wasm32
for the whole preview. The entry as a whole is not ruled. Core L0 audit, findings Codex G-1
and D-1 with Fable G-1, adjudicated 2026-12-05.

**Change (owner 2026-12-09): which pool operations are in scope, ruled.** Every pool `prepare` that proves over a note
the wallet received (a withdraw, a ragequit, the hidden deposit) is an operation "whose `prepare` decrypts"
([OPL-0007](../superpowers/specs/2026-12-08-confidential-op-lifecycle.md#OPL-0007)'s Change of the same day). This
sentence binds now; the entry as a whole stays open.
