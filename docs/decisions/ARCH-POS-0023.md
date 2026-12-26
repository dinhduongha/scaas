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
**Status.** BUILT on branch `mutant-timeout`, UNAUDITED tooling: the shared runners and the standalone ones from 2026-11-14 on;
the guard's `--self-test` covers a hung mutant, a SIGTERM mid-run, a slot wait and a dirty target. The guard's `takes`
refuses a mode or an argument a runner does not know before it touches a file, in every runner of the tree, the closed rounds'
included (`runs/test_mutants_lib.py` `UnknownArgument` starts each one). A baseline that ran no test fails the rows of its own
command, `not run (its baseline ran no test)`, and the other rows run.
On every pull request `EveryListLoads` loads each row of every list on the shared runner; the rows of finished rounds that no
longer load are named in `runs/mutants-not-loading.txt`, a list that only gets shorter.
**Why.** T26's C-6 mutant hung `node --test` on a 100000-level value: three runs ran for up to 4 h 35 min with no deadline,
the runner restored `js.rs` only after the test returned, so a killed run left it mutated, and a capped slot stayed held.
**Cost if wrong.** A deadline that counted the slot wait would record a surviving mutant as killed; hence the clock starts at
the held slot. A baseline is one more run per command.
**Source.** Owner 2026-11-24: fix the mutant runners.
