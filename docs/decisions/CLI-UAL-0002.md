### CLI-UAL-0002 — No release signature takes randomness
- old: — · status: current · owner: yes · date: 2026-11-05 · normative: clients/ua-libraries.md#CLI-UAL-0002 · superseded-by: —

**Why.** A caller-supplied RNG or nonce is how a fixed nonce reaches production (Fable F-01, P0).
**Cost if wrong.** Deterministic entry points stay behind `vectors`, so CLI-UAL-0025 must hold.
**Status.** BUILT: T2 `b3e051a5` to T10 `b2c56d53` (compile-fail doc tests), T12 `b62cb2b4`.
**Source.** [signer spec](../superpowers/specs/2026-11-05-ua-rs-sign.md) §5.1, §9.1; [Fable review](../research/ua-rs-sign-fable-review.md).
