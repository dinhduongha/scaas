<a id="CLI-UAL-0054"></a>
### CLI-UAL-0054 — Later owner decisions on the wallet and the facades, 2026-11-06
- old: — · status: current · owner: yes · date: 2026-11-06 · normative: decisions/CLI-UAL-0054.md#CLI-UAL-0054 · superseded-by: —

**Rule.** (1) `mlock` on by default for native builds: BUILT `af4d1f57`. (2) T12 follow-ups: `Wallet::link_seal`, so an existing device can make a link container; `members_json` 16 KiB to 512 KiB, depth 4; `scaas_ua_wallet_imported_key` and the label-vault calls, because an imported key was unreachable through the ABI after `unlock`; the ASan smoke's `RUSTC_BOOTSTRAP=1` accepted, test build only: BUILT `69a6ad74`. (3) The PQZ memo mode (`HASH` or `BUNDLE`) is an explicit named request field with no default, and the facade computes `memoHash` exactly as the contract does per mode: op 7 BUILT T15b `997fb015`; op 1, burn and refresh after `ua-mtx-merge` T36a, BUILT T15k `2163b9f8`. (4) `SecretBytes`: CLI-UAL-0005. (5) The PQZ seed backup: CLI-SGN-0047.
**Source.** [plan](../superpowers/plans/2026-11-05-ua-rs-sign.md) T12 follow-ups, T13c follow-up, T15b, T15k; [no-oracle spec](../superpowers/specs/2026-11-06-no-decryption-oracle.md) §4.10.
