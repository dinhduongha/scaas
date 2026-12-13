### CLI-UAL-0030 — The layer that reads the chain owns the words' authenticity
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: clients/ua-libraries.md#CLI-UAL-0030 · superseded-by: —

**Why.** Owner ruling 2026-11-06: the reading layer's duty. Reading the words from an untrusted RPC or indexer and passing them on is the oracle, and the fault is that layer's.
**Cost if wrong.** Any app that breaks these requirements exposes the full key-recovery oracle: 8·K fabricated PQZ queries recover `s` (Fable verdict 1, 2026-11-07).
**Status.** SPECIFIED for layers outside this repository; reference layers in CLI-UAL-0040. Requirements 1 to 7 are CLI-UAL-0031 to CLI-UAL-0037, in the spec's order.
**Source.** [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.1, §4.2, §4.12.
