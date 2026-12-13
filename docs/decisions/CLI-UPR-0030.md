<a id="CLI-UPR-0030"></a>
### CLI-UPR-0030 — On mobile the profile root is excluded from cloud backup and device transfer; the export is the only move
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-UPR-0030.md#CLI-UPR-0030 · superseded-by: —

**Rule.** A mobile client keeps the profile root out of every cloud backup and device-to-device transfer. Android: the root under
`getNoBackupFilesDir()`, with an explicit exclusion in the `<cross-platform-transfer>` section of the backup rules. iOS: the root
under Application Support, `isExcludedFromBackup` set on the root directory at every start, created with Complete protection
(Class A); keychain items `ThisDeviceOnly`, never synchronizable. A profile moves to a new device only by its export
([CLI-UPR-0017](../clients/scaas-sdk.md#CLI-UPR-0017)); seeds restore from their sealed backup or their words. With Class A a
write while the device is locked is impossible, which a later push-driven chat sync takes into account.
**Status.** SPECIFIED, nothing built (app code, wave 2).
**Why.** A backup copy is the stolen-disk case plus rollback material; the `platform` wrap cannot survive the move anyway, and
PqChat's store is a device-bound cache recovered from chain state.
**Cost if wrong.** A new phone starts without profiles until the user imports them; the other way, sealed profiles and their
older revisions sit in a cloud account open to offline guessing.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, C1: exclude; [mobile key storage note](../research/2026-11-27-mobile-key-storage.md) §4, §7 item 6.
