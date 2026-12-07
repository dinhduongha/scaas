### CLI-UPR-0005 — A first run with no profile creates "default"; its passphrase is asked at its first secret
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0005 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0005).) The client creates a profile named "default" on first run; the profile asks for a passphrase when its first seed or key is created.
**Status.** BUILT: "default" at the first run, every secret-creating call refused `ProfilePassphraseRequired` until `set_passphrase` (plan UP6, UP7; commits aa921c1f7, 7fea4c179, 86e1192a8); SPECIFIED: the clients' prompt (wave 2). UNAUDITED.
**Why.** A first run needs no setup step, and no secret is ever stored unprotected.
**Cost if wrong.** A first screen that blocks on a passphrase, or a seed in an unprotected profile.
**Source.** Owner ruling 2026-11-27, point 3; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §1 O5, §7.
