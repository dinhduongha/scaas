<a id="CLI-QR-0006"></a>
### CLI-QR-0006 — Export as PNG or SVG for one QR, as a numbered PNG set or an animated APNG for several, as a text file; import from text, image files and the camera
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: decisions/CLI-QR-0006.md#CLI-QR-0006 · superseded-by: —

**Rule.** One QR exports as PNG or SVG; several as an animated APNG (preferred over GIF) and a numbered PNG set; the raw payload
as a text file. The animated form shows the info QR first, then the signature parts. Import is from text, from an image file
(PNG / JPEG) and from a camera in scaas-app. The TUI draws a QR in the terminal (Unicode half blocks, with a mono fallback),
exports it to a file and imports by paste or file path. The CLI has `qr show`, `qr export` and `qr import`.
**Status.** SPECIFIED, nothing built; the camera PLANNED with scaas-app, the TUI's screens with its next round. UNAUDITED.
**Why.** Files as well as screens: a payload can be mailed, printed or kept; APNG is lossless.
**Cost if wrong.** An exported set that cannot be scanned back.
**Source.** Owner ruling 2026-11-28 as above. [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §8.

Change (controller 2026-11-28; owner: no, owner may override; status: SPECIFIED; after the Fable review of 2026-11-28, A-11,
B-7, B-8, E-8, E-13): the means. (a) Symbols dark on light in every theme, a quiet zone of 4 modules; the PNG set named
`<stem>-00-info.png`, `<stem>-<slot>-NN-of-NN.png`, `<stem>-bulk-NNN-of-NNN.png`; the `.scaasqr` file one `scaas:` URI a line,
info first; a class (c) bulk as `.scaasbulk`; exported files readable by their owner only, a `signed-op`'s export saying who
holds it can submit it until when. (b) APNG timing: the info frame 1,000 ms, every other frame 200 ms (500 ms above version 30)
until measured, ⌈k/2⌉ repair frames after the k systematic ones, looping; a viewer that cannot animate shows the info part.
(c) The TUI draws in colour mode only and offers the export in monochrome and ASCII modes or when the symbol does not fit
(`QrTerminalTooSmall`). (d) The CLI's `qr` commands never sign on a scanned payload: `qr import` (class none) assembles, checks,
prints the review and writes the object for `op import-signed` or the payment command, which keep their own confirm; the payee
signature is `qr sign-request` (class `sign`); `--format`, not `--as`.

Change (owner 2026-11-28, owner: yes): the QR spec's open questions Q5 and Q6 ruled as recommended: Q5 `scaas:` the canonical form, plus (revised the same day) an optional EIP-681 export for a `receive` to an EVM address in the native coin or a plain ERC-20 only, labelled for other wallets; import reads `scaas:` only; Q6 error correction L by default, M as a print export option.

Change (controller 2026-11-28; owner: no, owner may override; status: SPECIFIED; after the Fable post-review of 2026-11-28,
A-8, A-10, A-11, A-14, D-10, D-14, E-4, E-9, E-10): the means of the export forms. (a) `qr export --format uri` (`Qr::readable_uri`,
`<stem>-uri.txt`) and `--format eip681` (`Qr::eip681`, `<stem>-eip681.txt` and one symbol `<stem>-eip681.png` / `.svg` holding the
`ethereum:` text as one ASCII byte segment, the one symbol that is not canonical bytes); a `.scaasqr` file holds base64url lines
only; a readable URI is imported by paste and from a link. (b) The EIP-681 export takes a `receive` to an EVM `to_address` whose
pair is the active chain profile's, with no `to_ua`, `pay_no` or `relayer`, in the native coin (without an `amount`, no `value`) or a
token the chain profile lists with the kind plain ERC-20 (with an `amount` only); `chainId` from the pair; addresses in EIP-55 case;
the label names the chain and its id; anything else `QrEip681Refused`. (c) A foreign URI scheme is `QrNotScaas`, shown inert,
escaped and cut to 128 characters; other non-`SQ` content `QrMalformed`. (d) Both text forms and the EIP-681 text are public
clear text. Export warns when `amount`, `pay_no`, `payer` or `body` is present, even for a suggestion alone.
