### CTR-PQV-0012 — The group code shared by PqChat and PqVault moves into one base, PqChat proven unchanged, else a copy
- old: — · status: current · owner: yes · date: 2026-11-17 · normative: contracts/pqvault.md#CTR-PQV-0012 · superseded-by: —

**Rule.** Owner 2026-11-17, V3 and V12 (before the freeze): extract the code shared with PqChat into a shared base, PqChat's storage-layout and gas pins proving PqChat unchanged; if that cannot be proven, copy it. What counts as the proof is a controller call (CTR-PQV-0015).
**Why.** One copy of reviewed group logic; the pins make "unchanged" a test rather than a claim.
**Cost if wrong.** A subtle behaviour change in PqChat behind a refactor; the acceptance list and mutants are the guard.
**Source.** owner 2026-11-17 (V3, V12); spec `superpowers/specs/2026-11-17-pqvault.md` §4.2. Status: BUILT `fcdd83a7e` (the shared
base; the copy path was not needed). UNAUDITED.
