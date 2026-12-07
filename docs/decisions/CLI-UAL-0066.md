### CLI-UAL-0066 — Falcon on wasm32 through falcon-rs's round-3 module, after every FN-DSA vector row passes
- old: — · status: current · owner: yes · date: 2026-11-26 · normative: clients/ua-libraries.md#CLI-UAL-0066 · superseded-by: —

**Rule.** (Summary; normative [ua-libraries.md](../clients/ua-libraries.md#CLI-UAL-0066).) On `wasm32-unknown-unknown` the Falcon kinds
(`0x0132`, `0x0135`) key, sign and verify in `ua-rs` through falcon-rs 0.3.1 (MIT), vendored as published in `vendor/falcon-rs-0.3.1/` at the repository root (owner), with `fpemu` (integer floating point; controller call), in the
PQClean / EIP-8052 round-3 format; native builds keep the vendored PQClean. The dependency stays only while every FN-DSA vector row
gives PQClean's verdict through it and its keys and fixed-randomness signatures equal PQClean's byte for byte, natively and in wasm32.
**Status.** BUILT on branch `ua-rs-wasm-fndsa`, UNAUDITED: 220 rows (48 accept, 172 refuse) equal to PQClean, natively and in wasm32;
48 wallet cases byte-equal; 12 mutants of the glue, every one killed.
**Why.** PQClean's C needs a libc that wasm32 lacks, so the Falcon kinds were `KindUnavailable` there, and a missing primitive never
disables a kind ([ARCH-POS-0018](ARCH-POS-0018.md)); the web wallet must sign, not only verify.
**Cost if wrong.** A browser wallet whose Falcon key or signature differs from the native one: another UA for the same seed, or
signatures the contracts refuse.
**Source.** Owner 2026-11-26: first agreed to the proposal "fn-dsa-vrfy 0.4.0 by Thomas Pornin, wasm32 only, after every FN-DSA vector row passes"; fn-dsa-vrfy failed the rows (FIPS 206 `mu` hashing; no SCaaS key decodes), so: (a) try another crate, falcon-rs first; if it still differs, port Falcon round 3 to Rust ourselves; and, relayed: the web wallet must sign on wasm32 too, so the check covers signing. falcon-rs passed, so no port was written. Then, relayed: the audited code lives in the repository under a vendor directory; the vendor directory at the repository root, and PQClean moved there too; the name `vendor/` is the controller's recommendation, which the owner asked for. Controller call: `fpemu` for signing. Evidence: `clients/runs/2026-11-26-ua-rs-wasm-fndsa-summary.txt`.

Change (2026-11-26, the fixes of the Fable audit of falcon-rs, [record](../audit/audited/vendor-falcon-rs.md); controller call; owner:
no): stated beside "byte-equal to PQClean": a signature may differ from PQClean's with probability about 2^-39 per signature
(`fpr_expm_p63`), both valid, and signed zero differs in four functions, unreachable with hashed targets (FR-1, FR-2); the rule
"never a secret message through the padded signer" (variable-time hash-to-point, FR-7); the glue on `falcon::falcon::*` only,
with a test guard (FR-8); every Falcon signature verified under its own key before it is returned (`FalconSelfCheck`, FR-12);
falcon-rs's keygen cap named `FalconKeygenCap` (FR-9). The gate gains the encoding edges of each accept row (844 rows: 48 accept,
796 refuse) and the key pairs of 1,000 seeds per degree (FR-5, FR-11), and runs in CI (job `ua-rs-fndsa-wasm`, FR-4). Evidence:
`clients/runs/2026-11-26-falcon-rs-fixes-summary.txt`.
