<a id="ARCH-POS-0048"></a>
### ARCH-POS-0048 — At a set other than the default, a high gas or size figure is not a finding
- old: — · status: current · owner: yes · date: 2026-12-24 · normative: decisions/ARCH-POS-0048.md#ARCH-POS-0048 · superseded-by: —

**Rule.** Measuring gas is unchanged: figures are measured, pinned and tabled at every parameter set as before, a moved
pin is updated old → new, and a set's measured parameters are regenerated from new measurements. What this rule removes
is the finding. Reviews judge gas and size against floors, bounds, limits and estimates at the default set
`n2304-kmax4096` only. At the other sets (`n2048-kmax1024`, `n2560-kmax16384`, `n2816-kmax65536`), a figure above a
floor, a bound, a limit or an estimate is not a finding at any severity, and is not raised to the owner as a defect.
Correctness at every set stays a rule: a proof, a statement, a refusal or a ciphertext that differs by set is still a
finding.
