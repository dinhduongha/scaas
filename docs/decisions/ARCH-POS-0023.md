<a id="ARCH-POS-0023"></a>
### ARCH-POS-0023 — Every mutant runner goes through `scripts/mutant_guard.py`
- old: — · status: current · owner: yes · date: 2026-11-24 · normative: decisions/ARCH-POS-0023.md#ARCH-POS-0023 · superseded-by: —

**Rule.** Every mutant runner runs its test commands through `scripts/mutant_guard.py` (a shell runner through its `time` and
`exec` command line). Each mutant has a deadline of 3 x its command's unmutated baseline, at least 600 s, or an explicit
`--timeout N`, counted from when the `scripts/capped` slot is held (capped's `[capped] slot acquired` line; a command without
capped at once; the wait for a slot never counts, and each later capped step starts its own clock). At the deadline the
command's whole process group is killed, and the outcome is `killed (timeout N s)`: it counts as killed and is recorded apart
from a normal kill. Every mutated file is restored, and checked byte for byte, on every exit: success, failure, timeout, an
exception, SIGINT, SIGTERM and SIGHUP; a restore that fails stops the whole run. A target file that differs from HEAD (a leftover
mutation of a run that died) refuses the run and is named. The runners of rounds closed before 2026-11-14 are not migrated;
each moves to the guard when it is next rerun.
Change (2026-12-27, controller call; owner: no, the owner may override): three duties beside the deadline and the
restore.
(1) A runner refuses a mode or an argument it does not know before it touches a file, by the guard's one check
`takes`. The runners that do not call it yet (those of the contract rounds closed before 2026-11-14, four research
runners of 2026-11-15) still end on such a word with nothing touched, and take `takes` when next rerun.
(2) A run in which no test ran proves nothing. On the shared runner a baseline of none fails the rows of its own
command (`not run (its baseline ran no test)`) and the other rows run; a mutant's green run of none refuses the run,
nothing written.
(3) A change that moves a mutated line repairs that line's row in the same commit. Only a row of a finished round's
list, or one whose check is gone for good, is named in `runs/mutants-not-loading.txt` instead, with its reason; a
named row that loads again is taken out. Checked for the lists on the shared runner; an older list with a runner of
its own is not loaded and is repaired when next rerun.
**Status.** BUILT on branch `mutant-timeout`, UNAUDITED tooling: the shared runners and the standalone ones from 2026-11-14 on;
the guard's `--self-test` covers a hung mutant, a SIGTERM mid-run, a slot wait and a dirty target.
The Change's three points: BUILT on branch `mutant-runner-items`, UNAUDITED tooling; `runs/test_mutants_lib.py`
(`UnknownArgument`, `NoTestRan`, `EveryListLoads`) runs in the docs job on every pull request.
**Why.** T26's C-6 mutant hung `node --test` on a 100000-level value: three runs ran for up to 4 h 35 min with no deadline,
the runner restored `js.rs` only after the test returned, so a killed run left it mutated, and a capped slot stayed held.
**Cost if wrong.** A deadline that counted the slot wait would record a surviving mutant as killed; hence the clock starts at
the held slot. A baseline is one more run per command.
**Source.** Owner 2026-11-24: fix the mutant runners.
