### CLI-UPR-0021 — KDF bounds per field and per device; `p` is fixed; a cost the device cannot pay is named
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-sdk.md#CLI-UPR-0021 · superseded-by: —

**Rule.** (Summary; normative [scaas-sdk.md](../clients/scaas-sdk.md#CLI-UPR-0021).) `m` 64 MiB to 1 GiB on desktop and to 256 MiB on mobile and in a browser, `t` 3 to 10, `p` 4; outside the general bounds `ProfileFormat`, above this device's maximum `ProfileKdfTooLarge`, both before any KDF; out of memory `ProfileKdfOutOfMemory`, never "wrong passphrase"; a test-only set (8 MiB, 1) behind `test-hooks`, refused in a release build.
**Status.** BUILT (plan UP2, UP4, UP6; commits e926da791, 40d09358e, aa921c1f7, 7fea4c179). UNAUDITED.
**Why.** "Below the default" was no order for three numbers, `p` is no strength knob, 1 GiB does not fit a phone, and a failed allocation must not read as a wrong passphrase. Q-UP2's default stands (owner).
**Cost if wrong.** A desktop export that a phone reports as a wrong passphrase; test suites paying 64 MiB per CLI command.
**Source.** Controller call 2026-11-27 on the Fable review of the user-profiles spec at `06d9843d5`, group G8 (A-11, B-9, C-12); owner Q-UP2; [spec](../superpowers/specs/2026-11-27-user-profiles.md) §7.5, §19.
