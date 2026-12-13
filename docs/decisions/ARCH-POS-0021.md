<a id="ARCH-POS-0021"></a>
### ARCH-POS-0021 — The PQZ per-set runs go in parallel, one fixed lane per set
- old: — · status: current · owner: yes · date: 2026-11-22 · normative: decisions/ARCH-POS-0021.md#ARCH-POS-0021 · superseded-by: —

**Rule.** A run at a PQZ parameter set (`smartcontracts/evm/script/pqz/at-set.sh`, which calls `script/pqz/lanes.sh`)
builds and tests in that set's fixed lane, `scratchpad/lanes/<set>/` (git-ignored): `smartcontracts/evm` (its `lib/` as
real files), `smartcontracts/vectors` and `pqz-core/params/sets`, copied from the work tree by `rsync --delete
--copy-links` (no hardlink, no symlink back into the work tree), with the lane's own `out/` and `cache/` kept, so builds
are incremental. The set's `PqzSet.sol` is installed in the lane only; the work tree's `src/pqz/PqzSet.sol` is never
written, so several sets run at once from one work tree. One writer per lane: a flock per lane, and a second run on a
busy lane is refused by name. `others` runs the three other sets **in parallel**, one lane each, each forge through
`scripts/capped`; a lane starts only while `free -g` shows about 4 GB per lane above a 6 GB reserve (owner 2026-11-23: lower the default to 6 GB; was 10 GB, under which no lane started while other agents held about 12 GB of the 23 GB machine), the rest wait
(never dropped), with start, ok or FAIL per set and a heartbeat every 30 s, the full output in a git-ignored `.log`
per set, and a non-zero exit naming each failed set. A fifth lane, `mutants`, runs a mutant runner at the work tree's
own set. `--clean` wipes the lane's `out/` and `cache/` first: **the round's final matrix and every pre-merge gate use
`--clean`**; the incremental path is for task-level runs. The incremental path was proven before use: an incremental
lane build after a source change and a clean build give byte-identical runtime and init bytecode for every contract
(`smartcontracts/evm/runs/2026-11-23-set-lanes.txt`). The CLI and scopes of `at-set.sh` are unchanged (`<set>` or
`others`; `sensitive`, `list`, `modules` or forge arguments); a scope runs one forge per test directory, each with its
own compile set, `out/t-<dir>` and `cache/t-<dir>`, as the round matrices do (src, test and script in one solc run
exceed the 4 GB cap); inside an outer `scripts/capped` `others` runs the sets one after another.
**Status.** BUILT on branch `set-lanes`, UNAUDITED tooling. TODO 8g (2) (suites selected by changed bytecode), (3) (an
explicit list of set-sensitive suites with a check) and (5) (generated code-hash pins) are still open.
**Why.** `at-set.sh` rewrote `src/pqz/PqzSet.sol` in place, so a work tree ran one set at a time and `others` ran the
sets one after another: a round's matrix took hours longer than it needs.
**Cost if wrong.** A stale incremental cache would test old bytecode: hence the proof, and `--clean` wherever a gate
decides a merge. Disk: one `out/` per lane.
**Source.** Owner 2026-11-18 (TODO 8g (4)): agreed, build it now. Owner 2026-11-22: when the four sets run, they must be allowed to run in parallel; earlier, 2026-10-23, the four per-set gates may run at once with `CAPPED_SLOTS=4`. Owner 2026-11-23: build 8g now, beside the T26 review.
