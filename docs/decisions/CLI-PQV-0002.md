### CLI-PQV-0002 — A personal PqVault uses the same random-`K_e` wrap as a shared one; no seed-derived vault key
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: clients/pqvault-core.md#CLI-PQV-0002 · superseded-by: —

**Rule.** Owner 2026-11-17, option (a): a personal vault is a one-member vault whose random epoch key is wrapped once to its own UA KEM key, the same cryptographic path as a shared vault; there is no seed-derived personal-key mode; sharing later is a rekey with wraps to the new members. Open: O1 (whether the client prefers a copy into a new shared vault) in the spec §14.
**Why.** One path to build, test and audit.
**Cost if wrong.** One wrap's gas per personal vault.
**Source.** owner 2026-11-17 (option (a), relayed by the coordinator); spec `superpowers/specs/2026-11-17-pqvault.md` §3, §6.1. Status: SPECIFIED.

Change (owner 2026-11-17, on the pqvault spec §14; status: SPECIFIED): **O1 (c)**: a personal vault is never rekeyed to add a member; sharing from it is a new shared vault and a copy of the chosen live items (as CTR-PQV-0006's Change). Spec §6.7, §8.
