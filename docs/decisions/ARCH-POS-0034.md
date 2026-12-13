<a id="ARCH-POS-0034"></a>
### ARCH-POS-0034 — Language bindings support a floor version per language, chosen once
- old: — · status: current · owner: yes · date: 2026-11-30 · normative: decisions/ARCH-POS-0034.md#ARCH-POS-0034 · superseded-by: —

**Rule.** The bindings are built with the newest tools (ARCH-POS-0030) but support, per language, a floor version: the
most widely used version still in use, decided once per language and kept; a developer is not forced onto the newest
compiler or runtime. .NET: 10.0.15. The other floors come from a survey (usage share, upstream support, what each binding
generator itself requires); the floors are recorded here once surveyed; CI tests the floor and the newest. A Rust crate
others compile (`ua-rs`, `scaas-sdk`) states its MSRV the same way.
**Status.** SPECIFIED; the survey is PLANNED.
**Why.** Third-party developers integrate on the toolchains they already run.
**Cost if wrong.** A binding that builds only on the newest toolchain loses integrators; a floor set too low holds the
generators back.
**Source.** Owner 2026-11-30: the floor per language is the most-used version still in use, chosen once; .NET 10.0.15.
