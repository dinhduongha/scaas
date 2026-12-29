<a id="ARCH-POS-0027"></a>
### ARCH-POS-0027 — No built binaries on GitHub; stores and build-from-source channels are allowed
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/ARCH-POS-0027.md#ARCH-POS-0027 · superseded-by: —

**Rule.** Nothing built is published on GitHub, from this repository or scaas-app's: no binary committed, attached to a
GitHub Release, served by GitHub Pages or pushed as a container image. GitHub carries source, build scripts and verify scripts;
CI publishes text and JSON results only (a provenance attestation or a digest is text; the binary it names is not uploaded).
The scope is **GitHub only**: a channel where a third party builds from our source (Flathub, AUR, a Homebrew tap formula, the
user) and a store or repository outside GitHub to which we upload a binary we built (Google Play, the App Store, Firefox AMO,
the Chrome Web Store, our own F-Droid-format repository) are allowed, under [ARCH-POS-0028](ARCH-POS-0028.md). A browser demo runs
from a local `--serve`.
**Status.** SPECIFIED as a register entry; the rule itself has been followed since the owner's wording of 2026-10-13 (AGENTS.md,
"Security"), and this entry anchors it and fixes its scope.
**Why.** The repository is public and holds no artifact whose bytes a reader cannot rebuild from it; a store that signs and
ships our build is a distribution channel, not a publication on GitHub, and the apps need one.
**Cost if wrong.** Read too wide, no mobile or extension release is possible; read too narrow, an unreproducible binary sits in
the public history beside the source.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, A3 left open; A1: the rule's scope is GitHub only, stores and build-from-source channels allowed, anchored in the register; owner wording 2026-10-13 (source-only publication packages, CI text and JSON results only); [app-distribution note](../research/2026-11-27-app-distribution.md) §1.1, §8 Q1.
