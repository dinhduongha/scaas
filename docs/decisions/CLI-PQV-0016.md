<a id="CLI-PQV-0016"></a>
### CLI-PQV-0016 — Owner rulings 2026-11-27 on the PqVault UI: the redacting item layer in `pqvault-core`, the secret table, TOTP, breach checks, autofill, offline reads
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-PQV-0016.md#CLI-PQV-0016 · superseded-by: —

**Rule.** For every PqVault front-end (scaas-app's four, the web build and the extension, `scaas-tui`):
- **(H1) The redacting item layer lives in `pqvault-core`.** Items come out as summaries and handles (`ItemSummary`,
  `ItemHandle`, `reveal(field)`, `copy(field)`, the spec's §8) whose fields are typed `Plain(text)` or `Secret(SecretBytes)`;
  an unknown field is an opaque part kept byte for byte; the canonical JSON is built and parsed inside zeroizing buffers; a
  secret field's earlier values (an item's `history`) are secret too. No front-end decides which field is secret.
- **(H2) The `card` and `identity` fields and the secret table per type** are pinned in one place, the spec and the core, read by
  every front-end through H1: a card's number, security code and PIN secret; an identity's document numbers secret; names and
  addresses plain; beside the existing secrets (a login's `password` and `totp`, a `totp`'s `secret`, an `sshKey`'s
  `privateKey` and `passphrase`).
- **(H3) A note's body is plain by default,** with a per-item "hide body" choice stored in the item.
- **(H4) A TOTP code** (RFC 6238, computed in the core from the secret field and returned as a secret) is reveal-gated like a
  password, and copyable with the 30-s clear of [CLI-PQV-0004](../clients/pqvault-core.md#CLI-PQV-0004), except in `scaas-tui`,
  which copies no secret ([CLI-TUI-0014](../clients/scaas-tui.md#CLI-TUI-0014)).
- **(H5) Breach checks** run only on the user's action, only over items whose latest version the user wrote, as a padded
  k-anonymity range request; nothing is sent about a version another member wrote ([ARCH-POS-0013](ARCH-POS-0013.md)). Weak and
  reused passwords are found on the device only.
- **(H6) "Decide later"** on an invitation writes nothing; a decline stays the written choice that follows the user to other
  devices.
- **(H7) Autofill after v1,** in this order: an Android autofill service in the app's own process; then the browser extension,
  filling on the user's action from its own instance; iOS after the app-extension question of the user profiles (an app
  extension is refused while the app holds the profile open, [CLI-UPR-0014](../clients/scaas-sdk.md#CLI-UPR-0014)).
  [CLI-PQV-0004](../clients/pqvault-core.md#CLI-PQV-0004)'s exact-host rule applies when it is built.
- **(H8) Passkeys stay out of vaults.**
- **(H9) Offline reads** come from a cache of verified records and ciphertexts inside the profile's sealed store
  ([CLI-UPR-0012](../clients/scaas-sdk.md#CLI-UPR-0012)); there are no offline writes.
- **(H10) The web build and the extension** come after `pqvault-core` builds and is tested on wasm32, and after the Flutter, Qt
  and Dioxus front-ends.

Every write signs only after the user's confirm ([CLI-SDK-0036](CLI-SDK-0036.md)).
**Status.** H1 BUILT in `pqvault-core` except its calls `ItemSummary`, `ItemHandle`, `reveal` and `copy` (SPECIFIED; a
front-end reads a `Secret` field's bytes itself on the reveal); H2, H3 BUILT (`item.rs`: `Item`, `Field::{Plain, Secret, Custom, Opaque}`, the table
`TABLE`, the canonical JSON in zeroizing buffers that never reallocate, a field of the wrong kind refused `Shape`, the merge's
losing value typed as its field; [spec §6.8](../superpowers/specs/2026-11-17-pqvault.md#68-the-item-plaintext) pins the `card` and
`identity` fields, the secret table, `hideBody` and the custom fields `fields`); the stored item bytes unchanged (the
vectors read and written back byte for byte). H4 to H10 SPECIFIED, not built (the TOTP code, `ItemSummary` and `reveal` /
`copy` as calls among them). UNAUDITED.
**Why.** One secret table and one zeroizing path in the core, rather than five front-ends each re-deriving which fields are
secret in memory they cannot wipe; a breach check over another member's version would tell a server whether it opened.
**Cost if wrong.** A card number drawn in the clear by one front-end; a breach request that acts as a decryption oracle.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, H1 to H10 as proposed; [PqVault UI note](../research/2026-11-27-pqvault-ui.md) §1, §8 rows 23 to 25, §9, §11 Q1 to Q10.
