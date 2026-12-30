<a id="CLI-QR-0003"></a>
### CLI-QR-0003 — Every QR decode is bounded by length and depth before it allocates, and refuses by name
- old: — · status: current · owner: no · date: 2026-11-28 · normative: decisions/CLI-QR-0003.md#CLI-QR-0003 · superseded-by: —

**Rule.** One part at most 2,953 bytes (one QR, version 40, level L) or one URI line of 3,944 characters in either URI form,
checked before parsing (a readable text at most 10 parameters, each value within its field's bound before it is decoded); CBOR depth 9, 64
entries a map, 256 elements an array; `text` 64 bytes, `address` 128 bytes, `PayMeta.body` 1,024 bytes; at most 16 signature
parts a slot and 32 in all; a bulk of at most 82,080 bytes and 72 fragments in QR form, checked on its first frame, and a bulk
file of at most 512 KiB whose blob stays within the hand-off import's JSON cap; at most 2 · k + 16 fountain frames held; one payload held at a time, a foreign part
dropped; a `.scaasqr` file 512 KiB and 128 lines; images 8,192 pixels a side and 64 MiB decoded in their colour type, one frame
at a time, at most 256 frames and 128 files per import. Unknown or missing fields, a wrong type, a non-canonical encoding and
trailing bytes are refused. A payload above a QR bound has no QR or `.scaasqr` form. Only a `signed-op` can
fall back to the hand-off blob's JSON file within the import bounds.
One fuzz target covers every decode path.
**Status.** BUILT, UNAUDITED, for one kind: the format core's `pay-request` (`clients/scaas-qr`, its vectors `smartcontracts/vectors/qr/`,
CI job `scaas-qr`) and its fuzz target; the
image bounds SPECIFIED.
**Why.** A QR or an image file is attacker-chosen input; a stack overflow or an unbounded allocation in a scanner aborts the app.
**Cost if wrong.** A crafted QR or image that crashes or exhausts the scanning device; a writer and a reader that disagree on
what a file may hold.
**Source.** Controller design in the [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §7, after the Fable review of
2026-11-28 (A-1, A-5, A-10, A-12, B-3, B-11, E-15), owner may override; the owner's ruling of 2026-11-28 asks for size and depth
bounds on decode.
