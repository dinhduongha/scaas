<a id="CLI-TUI-0019"></a>
### CLI-TUI-0019 — The view-model link: the TUI pins a scaas-app commit and replays its fixtures; Qt keeps the C ABI and JSON
- old: — · status: current · owner: yes · date: 2026-11-27 · normative: decisions/CLI-TUI-0019.md#CLI-TUI-0019 · superseded-by: —

**Rule.** (B1) `scaas-tui` follows scaas-app's view-model contract (`app-common/viewmodel/`) by a pinned scaas-app commit whose
flow fixtures it replays in its own tests; it takes no git or crate dependency on scaas-app (this repository never depends on
scaas-app). A contract change reaches the TUI by moving the pin, and the replay is the check. (B2) scaas-app's Qt front-end keeps
its C ABI with named-field JSON values and does not use cxx-qt (scaas-app's own item; recorded here because the view-model link
is shared).
**Status.** SPECIFIED, nothing built.
**Why.** The fixtures hold the TUI to the same flows as the other front-ends without inverting the dependency direction.
**Cost if wrong.** A TUI that drifts from the contract unnoticed, or a build of this repository that needs scaas-app.
**Source.** Owner ruling 2026-11-27: the recommendations of the owner questions of 2026-11-27 accepted as recommended, B1 pinned commit and fixtures, B2 no cxx-qt, keep the C ABI and JSON; [view-model note](../research/2026-11-27-viewmodel-codegen.md) §5, §7.
