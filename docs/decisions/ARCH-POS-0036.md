<a id="ARCH-POS-0036"></a>
### ARCH-POS-0036 — Which model writes what: Fable writes every spec, Opus does mechanical work; the reviewer is never the writer
- old: — · status: current · owner: yes · date: 2026-12-02 · normative: decisions/ARCH-POS-0036.md#ARCH-POS-0036 · superseded-by: —

**Rule.** The agent that writes a piece of work is chosen by what an error in it costs:

| Work | Writer |
|---|---|
| Every spec, and every fix or rewrite of a spec (a review's findings included) | Fable |
| Every plan, and every fix or rewrite of a plan | Fable |
| Code inventories, research notes that collect facts, fixes of well-defined findings, doc edits that follow the code (by the agent that writes the code, in the same commit) | Opus |
| Code written from a plan, red test first | Opus (audited by Fable afterwards) |
| Review, audit, adjudication | Fable, a fresh agent that did not write the work; Codex as well where the review rules call for it |

The reviewer is never the writer. A cryptography spec is reviewed in two tiers: a fresh Fable agent, then Codex. A plan
states the **required properties** of an interface and the tests that check them, never hand-written function signatures
or struct layouts; signatures are fixed in code, test first.
**Measure.** Each review's `STATUS.md` records the writer's model, the rounds to clean and the P0–P2 count per round.
**Why.** The anonymity O4 L0 spec, written and fixed by Opus, did not converge under Codex (P2 5, 7, 6, 8 over rounds R6–R9),
and most new P2 came from interface detail the fixes themselves added; Fable as reviewer and auditor found real defects
(the zether-prover early audit, the O4 rows).
**Cost if wrong.** A slower, costlier writer on mechanical work; or, the other way, review rounds that do not converge on
work whose errors lose value or leak secrets.
**Source.** Owner 2026-12-02 (through the controller): if a spec still fails review and must be rewritten, Fable writes it
and another Fable agent reviews it; the owner approved the table above, asked that it always apply, and then widened the
first row: every spec is written by Fable. Owner 2026-12-08: the plans for layers L3 to L7, the node and the verifier service are written by Fable
too; the other plans stay with Opus, and a plan is reviewed by a fresh Fable agent (then Codex for cryptography).
Owner 2026-12-25: Fable writes specs and plans only, and every plan, not those layers alone; this replaces "the other plans
stay with Opus".
