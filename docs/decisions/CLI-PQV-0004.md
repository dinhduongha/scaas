### CLI-PQV-0004 — PqVault client hardening: screen, clipboard, autofill on the exact host, auto-lock, no secret in logs
- old: — · status: current · owner: no · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0004 · superseded-by: —

**Rule.** Controller call VC13 (point 4 of the 2026-11-17 comparison, relayed by the coordinator, not an owner ruling): reveal only on an explicit action, hidden again after 30 s; no screenshot of a revealed secret where the platform allows; copy only on an explicit action, clipboard marked sensitive and cleared after 30 s; autofill on the exact host and scheme from accepted vaults only unless the user widens one URL; auto-lock after 5 min idle (at most 1 h) and on screen lock, keys and plaintexts zeroized; never a secret in a log, crash report, notification, URL or error.
**Why.** What mature managers do; autofill is the usual phishing path.
**Cost if wrong.** Some convenience (sub-domain logins need a per-URL choice).
**Source.** controller, 2026-11-17; spec `superpowers/specs/2026-11-17-pqvault.md` §9. Status: SPECIFIED.
