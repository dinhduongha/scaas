### NET-APT-0004 — aptos:signMessage envelope parsed strictly
- old: RS11-1 · status: current · owner: no · date: 2026-10-03 · normative: networks/aptos.md#NET-APT-0004 · superseded-by: —

**Rule.** The main path is a contract-level meta-tx signed with `aptos:signMessage`, whose `fullMessage` envelope is parsed strictly
**Why.** Aptos sequence numbers queue every transaction of a subject across all modules, and orderless transactions expire within 60 seconds, so neither lets a subject pre-sign queued jobs, mandates or hour-long DEX orders. Wallets self-report every `fullMessage` field and line order is not standardised, so only a strict parse stops a phishing page from injecting a second `message:` line.
**Source.** [history/specs/2026-10-04-net-aptos.md](../history/specs/2026-10-04-net-aptos.md) line 648.
