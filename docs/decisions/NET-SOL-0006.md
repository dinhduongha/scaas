### NET-SOL-0006 — Keys, origins, guardian; open needs assertion
- old: RS12-4 · status: current · owner: yes · date: 2026-10-04 · normative: networks/solana.md#NET-SOL-0006 · superseded-by: —

**Rule.** A SmartKeyAccount holds ≤ 8 keys (ed25519 / P-256 WebAuthn), ≤ 8 origins and a guardian with a 2-day delay; a new origin under the same rpId is added by that passkey; `open_passkey` requires an assertion.
**Why.** Browsers let only origins under an rpId create assertions for it, so a passkey adding a new origin under its own rpId keeps a domain change from bricking the Account while a phishing site on another rpId stays blocked; taking the origin from the assertion itself stops anyone pre-opening an Account with a wrong origin (NET-SUI-0004).
**Source.** [history/specs/2026-10-04-net-solana.md](../history/specs/2026-10-04-net-solana.md) line 701.
