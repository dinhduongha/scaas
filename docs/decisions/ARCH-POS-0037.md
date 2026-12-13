<a id="ARCH-POS-0037"></a>
### ARCH-POS-0037 — A review finding is verified by a fresh agent before it is fixed
- old: — · status: current · owner: yes · date: 2026-12-03 · normative: decisions/ARCH-POS-0037.md#ARCH-POS-0037 · superseded-by: —

**Rule.** No P0–P2 review or audit finding is fixed on the reporter's word. One fresh agent, of any model, that
neither wrote the work nor reported the findings, verifies and then fixes. Before any fix it writes one table row per
P0–P2 finding in the review's `STATUS.md`: the ruling, the evidence as `file:line`, the fix; no prose beyond the row.
The ruling is **confirmed** (a real defect; the verifier sets the severity), **wording** (the design is right and only
the text claims more or less than it; fixed in the words alone, with no new mechanism, test or byte) or **rejected**
(the row's evidence says why). It then fixes the confirmed and wording rows. P3 rows, findings that name only the
text (wording) and test-tooling findings go straight to the fixer with no separate verification. A test-tooling
finding (harness files, fixtures, mutant scripts) is at most P3. A re-review reads only the fix diff, in one report
covering every area; the loop stops when no P0–P2 remains, and the P3 rows are fixed with no further round. Every
agent report is at most about one page. This applies to every reviewer (Codex, Fable, agy, Claude) and to the audit
rounds, whose adjudication step is this check; a cryptography review still has Codex as a reviewer (ARCH-POS-0036).
**Status.** BUILT as a procedure: `docs/review.md` §3, the `scaas-review` skill's steps 8 and 9, the `scaas-audit`
skill's "Close a round".
**Why.** In the anonymity O4 L0 loop a finding whose substance was the spec's wording (Codex R13 AC-1, a claim of A6
stated too broadly) was taken as a defect to fix, and each fix round added text that the next round reported again;
findings went to the writer without anyone checking whether they stood.
**Cost if wrong.** A real defect rejected by a wrong verdict, or a P3 that was in truth higher, stays until the next
review; a re-review of the fix diff alone can miss what the fix breaks outside it.
**Source.** Owner 2026-12-03 (through the controller): after AC-1, a wording error reported by Codex, findings are
challenged and confirmed before they are fixed.

Change (owner: yes, 2026-12-12; status: BUILT as a procedure, `docs/review.md` §3 and the two skills): the rule above
replaces the 2026-12-03 procedure, whose verification and fixing cost too many tokens. Before: a fresh Fable agent
verified every P0–P2 and every P3 whose fix would add a mechanism, a test or a byte, and the rows went to a separate
writer. Now: P0–P2 only; P3, wording and test-tooling findings unverified, test-tooling capped at P3 (owner
2026-12-10); one fresh agent of any model (Opus verified the 2026-12-10 round) verifies and then fixes, one row per
finding; a re-review reads only the fix diff in one report; reports at most about one page.
