### CLI-UAL-0034 — Requirement 4: real storage, not views
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0034 · superseded-by: —

**Why.** A view is whatever the node answers; storage and code can be proven against a root.
**Status.** SPECIFIED; the reference layers read storage and code only and do **not** make the `codeHash` check (stated residual, CLI-UAL-0040).
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.2.
