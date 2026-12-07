### NET-SOR-0013 — Reject crossOrigin true and topOrigin
- old: R8-13 · status: current · owner: no · date: 2026-10-07 · normative: networks/soroban.md#NET-SOR-0013 · superseded-by: —

**Rule.** The Soroban passkey verifier refuses `"crossOrigin":true` and any `topOrigin`
**Why.** The verifier checked only `type`, `challenge` and `origin`, so a relying-party page embedded in a cross-origin iframe (Permissions-Policy `publickey-credentials-get`) yields a valid assertion under an attacker's page.
**Source.** [history/specs/2026-10-03-net-soroban.md](../history/specs/2026-10-03-net-soroban.md) line 238.
Change (2026-12-03, owner, the `soroban-ua-gaps` round; status: BUILT on branch `soroban-ua-gaps`, UNAUDITED): `SmartKeyAccount.verify_webauthn` parses `clientDataJSON` with the registry's NET-ALL-0004 grammar, moved to `ua-common` (`webauthn_client_data_origin`, one grammar for both contracts), then compares the origin with the registered one exactly; `"crossOrigin":true`, any `topOrigin`, a member before `crossOrigin` and whitespace are `BadClientData`. An account deployed before this round has no upgrade and keeps the old check.
