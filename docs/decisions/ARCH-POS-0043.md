<a id="ARCH-POS-0043"></a>
### ARCH-POS-0043 — A round's gates per task are minimal; sweeps, pins and other sets run once per group of tasks
- old: — · status: current · owner: yes · date: 2026-12-09 · normative: decisions/ARCH-POS-0043.md#ARCH-POS-0043 · superseded-by: —

**Rule.** In a round of several tasks on one branch:
- **Each task** runs: its test written first and seen red (the red line in the commit), its own tests green, its
  mutants (each killed, while the task is fresh), the build, and the size gate (a crossed size line still stops the
  task). Nothing else.
- **Each group of tasks** runs once, at its end: every suite the change reaches at the default set, every pin the group
  moved (old → new, in their own commit), and the other parameter sets the rules ask for (AGENTS.md "Smart contracts
  (EVM)"). A group ends at the last task that edits source before work that depends on settled bytecode or a settled
  core tree; the plan names its group ends. A red found there is fixed in its own commit and traced to its task by
  commit.
- **The round's end** keeps the full matrix on CI ([ARCH-POS-0032](ARCH-POS-0032.md)).

**Supersedes** the per-task part of the round rule of 2026-11-18 (each task ran its suites at the default set, its
mutants and every pin it moved): per-task sweeps and per-task per-set runs cost hours per task and repeated work the
group end does once. Mutants stay per task: batching them saves no work (each mutant is its own build) and loses the
task's fresh context (owner 2026-12-09, same day).
**Status.** Current: AGENTS.md "Verify". First applied to the Zether pool's L2 (group end after Task 27) and the PQZ
Merkle and Falcon round (group ends before Task 10 and after Task 12).
