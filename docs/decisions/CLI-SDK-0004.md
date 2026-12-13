### CLI-SDK-0004 — Seeds are made with 24 words; shorter imports carry a warning; passphrases are the user's
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/scaas-sdk.md#CLI-SDK-0004 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-SDK-0004).) 24 words for every seed made, `backup: pending` until checked; BIP-85 children `24'` only from the parent's main set at the sealed high-water mark `bip85Next`, never reused; imports of 12 to 24 words, 12 to 21 with `short_seed`, inherited by children; no generated passphrase; vault passphrase by vault v1's rule; BIP-39 passphrase never stored, passed as entered; hidden sets session-only, nothing written or emitted; removing an unbacked seed needs a second confirmation.
**Status.** BUILT (plan T4, T5, T23; commits 1e705925e, 35925da14, 4a4f4aaac). UNAUDITED.
**Why.** Owner 2026-11-11: generated seeds always 24 words or more (24 within BIP-39), BIP-85 children included; a 12–21-word import accepted with a warning; no SDK-generated passphrases. The high-water mark (Fable F11: a removed child's words would return), the backup state (F13) and the hidden-set rules (research decision 11's default, F24) are controller calls.
**Cost if wrong.** A short seed made by the SDK; exposed child words handed out again; a hidden set proven by a file or a log.
**Source.** Owner 2026-11-11: generated seeds always use 24 words or more; shorter imports accepted with a warning; agreed, change it accordingly; TODO 8b; research [sdk-keys-and-derivation.md](../research/sdk-keys-and-derivation.md) §1, §3.4, §6.2; [spec](../superpowers/specs/2026-11-17-scaas-sdk.md) §6.4, §6.5.

Change (owner 2026-11-17, on the `scaas-tui` review's D9 (c); owner: yes; status: SPECIFIED): `vault.word_in_list(word)`, one BIP-39 English word as `SecretBytes`, checked inside `ua-rs`, a boolean out; no word list leaves the SDK.
