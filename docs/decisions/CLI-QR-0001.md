<a id="CLI-QR-0001"></a>
### CLI-QR-0001 — One QR format in the crate `scaas-qr`: a format core with no image library and no SDK, and an image layer for symbols and image files
- old: — · status: current · owner: yes · date: 2026-11-28 · normative: decisions/CLI-QR-0001.md#CLI-QR-0001 · superseded-by: —

**Rule.** QR codes in SCaaS clients go through one crate, `clients/scaas-qr`, in two layers. The format core holds the payload
types, the canonical bytes and the `scaas:` URI, the split into info, signature and bulk parts and their assembly, the fountain
coder, the digest-recompute inputs and every bounded decode; it has no image library and no dependency on `scaas-sdk`, and
builds for `wasm32`; the SDK depends on it, never the reverse. The image layer holds QR symbol encoding, PNG / SVG / APNG
writing and PNG / JPEG decoding.
**Status.** BUILT, UNAUDITED, for one kind: the format core's `pay-request` (`clients/scaas-qr`, its vectors `smartcontracts/vectors/qr/`,
CI job `scaas-qr`); the image layer, the fountain coder and the
other kinds SPECIFIED, built after the pre-freeze tag, before the freeze.
**Why.** One format in one place keeps the front-ends byte-equal; the dependency pointing one way keeps image crates out of the
SDK.
**Cost if wrong.** Front-ends that drift apart in bytes; image crates in the SDK's tree.
**Source.** Owner ruling 2026-11-28: QR codes in SCaaS clients, specified now as a frame and built after the pre-freeze tag,
before the freeze; the crate layout `clients/scaas-qr` in two layers as above, the image layer behind a feature or as a sibling
crate, the spec to pick. [QR spec](../superpowers/specs/2026-11-28-qr-payloads.md) §2; [stack.md](../clients/stack.md) rule 10.

Change (controller 2026-11-28; owner: no, owner may override; status: SPECIFIED): the means. (a) The image layer is the
feature `image` of the one crate, not a sibling crate: one version, one vector reader, one dependency gate for two layers that
change together; unification costs size only and `cargo tree -e features` checks the SDK's tree. (b) Every image crate is pure
Rust, so the image layer also builds for `wasm32`; `scaas-tui`, the CLI and scaas-app (native, web and extension) link it where
they draw or scan, so every front-end draws and reads symbols with the same code. (c) The crate signs, verifies, encrypts and
decrypts nothing; its `keccak256`, SHA-256 and CRC-32 are integrity checks of the transport, an exception to the letter of
CLI-SDK-0001 recorded here; the guard is `ua-rs`'s rebuild of every signed digest and check of every signature through the SDK,
which always runs. (d) New dependencies pinned exactly at their newest release at least 14 days old, under the crate's own
`cargo deny` (dev-dependencies included) and `cargo audit` gate; `image` without default features, `png` and `jpeg` only.
