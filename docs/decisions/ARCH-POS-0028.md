<a id="ARCH-POS-0028"></a>
### ARCH-POS-0028 — Releases of scaas-app, `scaas-tui` and the CLI: own channels for a non-FLOSS licence, store updates only, a signed release manifest
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/ARCH-POS-0028.md#ARCH-POS-0028 · superseded-by: —

**Rule.** Within [ARCH-POS-0027](ARCH-POS-0027.md):
- **Licence and FLOSS channels (A2).** `LicenseRef-Vegan-Community-1.0` restricts a field of endeavour, so the channels that
  require FLOSS under the OSD or DFSG reading (F-Droid's main repository, `homebrew/core`, Debian main) are closed; this is
  accepted and the licence stays. Android builds go to our own F-Droid-format repository, formulae to our own Homebrew tap.
- **Publisher and keys (A3): open.** The legal entity that holds the store accounts and the signing identities, and the custody
  of every release key, are the owner's to decide; nothing that needs them starts before.
- **Android developer verification (A4).** Package names and signing-certificate fingerprints are registered, once A3 is ruled.
- **No hosted web wallet (A5)** for now: the web build and the extension run from a local build (`--serve`, load unpacked);
  revisited after the pre-freeze tag.
- **No self-updater (A6)** in any front-end, `scaas-tui` or the CLI: updates come only from the store or package manager that
  installed the build, or by a rebuild.
- **Play App Signing (A7)** with our own app signing key uploaded, not one Google generates, so our F-Droid-format repository
  and other Android channels ship under the same certificate.
- **Extension stores (A9)** in this order: Firefox AMO, then the Chrome Web Store (verified uploads), then Safari.
- **The release manifest (A10).** Each release has one text manifest committed to the repository, with named fields `app`,
  `version`, `sequence` (strictly increasing), `source_commit`, `toolchains`, `artifacts` (per target, the sha256 of the unsigned
  payload), `sbom_sha256`, `profiles_sha256` (the release chain profiles, [CLI-TUI-0011](../clients/scaas-tui.md#CLI-TUI-0011)),
  `min_supported` and `expires`. It carries two signatures: an Ed25519 signature by an offline key and, beside it, a UA PQ
  signature made through `ua-rs`. A verifier keeps the highest `sequence` seen and refuses a lower one and an expired manifest.

**Status.** PLANNED: no release tooling exists in either repository. A3 open. The Qt fork's upstream `fdroid/` and `fastlane/`
(A8) are scaas-app's item.
**Why.** The licence is the owner's choice and the FLOSS channels follow from it; a self-updater turns one key into a push
channel to every install; the manifest lets anyone check a binary from any channel without our hosting one, and the PQ
signature beside the Ed25519 one keeps a verifier without `ua-rs` able to check.
**Cost if wrong.** A store listing refused for the licence; an update channel whose key compromise reaches every install; a
release whose binaries no one can tie to a commit.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, A3 (publishing entity, key custody) left open; A2 accept, A4 register once A3, A5 not now, A6 none, A7 upload our own key, A9 AMO then Chrome then Safari, A10 Ed25519 offline plus a UA PQ signature beside it; [app-distribution note](../research/2026-11-27-app-distribution.md) §1.2, §3, §5, §7, §8.
