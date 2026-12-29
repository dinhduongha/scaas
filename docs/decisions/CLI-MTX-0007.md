### CLI-MTX-0007 — `scaas-matrix` encryption: encrypted direct rooms, SAS, cross-signing, backup off
- old: — · status: current · owner: no · date: 2026-11-27 · normative: clients/scaas-matrix.md#CLI-MTX-0007 · superseded-by: —

**Rule.** (Summary; normative [scaas-matrix.md](../clients/scaas-matrix.md#CLI-MTX-0007).) Direct rooms encrypted from the first event, never turned off; room keys only to cross-signed devices; undecryptable shown; cross-signing at first login; SAS with verified, unverified, changed; backup off until turned on; the recovery key returned once.
**Status.** BUILT on branch `scaas-matrix` (unit, profile and Synapse e2e tests; mutants in `clients/scaas-matrix/runs/`). UNAUDITED.
**Why.** scaas-app contract §11.5.
**Cost if wrong.** Messages to unverified devices, or keys on the server the user never chose.
**Source.** Controller call 2026-11-27 (`scaas-matrix` round; owner may override); [spec](../superpowers/specs/2026-11-27-scaas-matrix.md) §7.

Change (controller 2026-11-27, Fable's review of `c414f6eaa` applied; owner: no, owner may override; status: BUILT on branch `scaas-matrix`, UNAUDITED): a send refused by the share strategy is `MatrixDeviceUnverified`, with `device_verified()` and `reset_identity(password)`; backup download `AfterDecryptionFailure` (keys come from the backup once its key is known, after `recover`); `setup_recovery` refused when secret storage exists or this device lacks the cross-signing keys, `set_key_backup(true)` refused over an existing backup and storing its key in the secret storage; a cleartext event in an encrypted room is `Trust::Unencrypted`; `Step::Confirmed`, finished flows keep their outcome, a mismatched commitment is a `Mismatch`, SAS with emoji only; in-room requests PLANNED (F-2, F-4, F-5, F-6, F-8, F-9, A-9, D-9, E-7).
