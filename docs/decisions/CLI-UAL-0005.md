### CLI-UAL-0005 — Header rules of ABI 6: handles, and whose memory holds a secret
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0005 · superseded-by: —

**Why.** The old rules ("no allocation crosses the ABI", "pure computation over immutable static tables") became false with handles. Rust cannot wipe caller memory, so the header says who does (F-31, F-32). **T13c follow-up (owner 2026-11-06, who asked for safe secrets):** flutter_rust_bridge's transfer buffers are freed unzeroed, so `ua-dart-frb` moved every secret to `SecretBytes`, which also supersedes T13c's decision that AEAD, HKDF and HMAC keys stay plain. No separate id.
**Cost if wrong.** `SecretBytes` needs `dart:ffi`, so the package has no web build (it had none anywhere); a view kept past dispose reads freed memory.
**Status.** BUILT: T12 `b62cb2b4` (v5 header kept, `a19922a7`); bindings T13a `208805e9`, T13b `02a1d7fb`, T13c `7dca925b`, follow-up `037d5a29`, T13d `877094b3`, T13e `a5bcd806`, T13f `24406793`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §9.2.
