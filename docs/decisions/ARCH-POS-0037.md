<a id="ARCH-POS-0037"></a>
### ARCH-POS-0037 — A review finding is verified by a fresh agent before it is fixed
- old: — · status: current · owner: yes · date: 2026-12-03 · normative: decisions/ARCH-POS-0037.md#ARCH-POS-0037 · superseded-by: —

**Rule.** No review or audit finding is fixed on the reporter's word. Before the fix, a fresh Fable agent that neither
wrote the work nor reported the finding challenges every P0–P2, and every P3 whose fix would add a mechanism, a test
or a byte, against the tree: it reproduces the failure scenario from the text and rules **confirmed** (a real defect;
the verifier sets the severity), **wording** (the design is right and only the text claims more or less than it; fixed
in the words alone, with no new mechanism, test or byte) or **rejected** (with the evidence). Only confirmed and wording
rows go to the writer; the verdicts and their evidence are recorded in the review's `STATUS.md`. This applies to every
reviewer (Codex, Fable, agy, Claude) and to the audit rounds, whose adjudication step is this check.
**Status.** BUILT as a procedure: `docs/review.md` §3, the `scaas-review` skill's step 8.
**Why.** In the anonymity O4 L0 loop a finding whose substance was the spec's wording (Codex R13 AC-1, a claim of A6
stated too broadly) was taken as a defect to fix, and each fix round added text that the next round reported again;
findings went to the writer without anyone checking whether they stood.
**Cost if wrong.** One more agent per round; a real defect rejected by a wrong verdict stays until the next review.
**Source.** Owner 2026-12-03 (through the controller): after AC-1, a wording error reported by Codex, findings are
challenged and confirmed before they are fixed.
