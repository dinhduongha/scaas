### CLI-UAL-0044 — Raw native signing: the marker, native keys only, the scheme's form, a bound
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/ua-libraries.md#CLI-UAL-0044 · superseded-by: —

**Why.** The controller's reading of TODO 8c (4), (5) (CLI-UAL-0063): the app's encoders hand `ua-rs` preimages longer than 32 bytes (Solana message, Aptos prefix and BCS, Hedera body bytes, a Substrate payload); the same opt-in as `sign_digest` keeps one rule, the key class and scheme checks keep a UA key and a digest-only scheme out of it, and refusing the Solana and Aptos off-chain envelopes keeps the only two SCaaS family payloads longer than 32 bytes off the raw path. Bound 131,072 bytes: Aptos's 64 KiB transaction limit with room.
**Cost if wrong.** A bound too low refuses a real transaction (`Argument`); a missing class check would let a UA key sign arbitrary bytes (CLI-SGN-0029); a family envelope added later with a new prefix must join the refusal list.
**Status.** BUILT: T5 `dc359c317`, T6b `f93f7f762` (spec §8.1), T10 `4624ff61d`, T11a–f. UNAUDITED.
**Source.** [native spec](../superpowers/specs/2026-11-17-ua-rs-native.md) §8, §9; [plan](../superpowers/plans/2026-11-17-ua-rs-native.md) T5; Fable review `20261117-11-fable-fable-high-spec.md` (F1–F24, kept outside the repository; spec §18) F13, F17, F18.
