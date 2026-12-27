<a id="ARCH-POS-0032"></a>
### ARCH-POS-0032 — A round's end-of-round full matrix runs on CI by manual dispatch; the machine runs only what CI lacks
- old: — · status: current · owner: yes · date: 2026-11-29 · normative: decisions/ARCH-POS-0032.md#ARCH-POS-0032 · superseded-by: —

**Rule.** The full matrix that closes a round of several tasks (AGENTS.md "Verify", owner 2026-11-18: every forge
directory, the set-sensitive tests at the four sets, node and e2e, clients, vectors) runs on CI: a manual
`workflow_dispatch` of `ci.yml` with `full = ci-full` on the round's branch at its final commit, after that commit is
pushed (`gh workflow run ci.yml --ref <branch> -f full=ci-full`). The round merges when that run is green. The machine
runs only the parts CI does not hold: the Docker + Synapse e2e (pqchat-core's `pqc-e2e`), the family localnet e2e, the
opt-in anvil tests that stay local, and the pqz-core full gate where ARCH-POS-0026 asks for it. Per-task gates (suites,
mutants, moved pins) stay local as before. A red caused by the runner (a rate limit, a download) is rerun, not fixed.
**Status.** current; first used at the end of the user-profiles round (after W8).
**Why.** A push to `dev` runs no CI (`ci.yml` runs on pull requests, pushes to `main` and manual dispatch), and the local
full matrix holds the machine for hours beside other heavy work.
**Cost if wrong.** A job that exists only locally is forgotten; the rule names those parts, and the round's report lists
what ran where.
**Source.** Owner ruling 2026-11-29.

Change (2026-12-06, owner: yes, relayed by the coordinator; status: BUILT on branch `ci-auto-select`): **a manual run
may select by the branch's diff.** Besides the forced groups (`ci-full-<group>`, and `ci-full`, which stays the
end-of-round matrix above), `ci.yml`'s dispatch takes `full = auto` with an input `base` (default `origin/dev`):
`.github/ci_changes.py` diffs `merge-base(base, HEAD)..HEAD` and selects the jobs a pull request with that diff would
run (per family: a Soroban change runs `contract-soroban`, not every family), so a task-level CI run on a work branch
runs only what it touches (`gh workflow run ci.yml --ref <branch> -f full=auto`). A base that does not resolve, or a
change under `.github/`, runs every job. With it: a vector subdirectory whose readers are known (`VECTORS_READ`:
`pqz-pool/` and `zether-pool/`) starts exactly those jobs; every other one keeps the wide rule; a moved file counts at
both its paths (`--no-renames`).

Change (2026-12-13, owner: yes; status: BUILT on branch `ci-mutants`, `.github/workflows/mutants.yml`): **a
round's whole-list mutant sweep runs on CI.** The sweep that closes a round, the round's mutant runner over its whole
task list (e.g. `ZPL2_TASK=all`), runs on CI by a manual `workflow_dispatch` of `.github/workflows/mutants.yml` on the
round's branch, sharded by task so the tasks run in parallel. The mutants of one task, run while that task is written,
stay local: "Per-task gates (suites, mutants, moved pins) stay local as before" keeps holding for them. On CI the
runners still go through `scripts/mutant_guard.py` (ARCH-POS-0023) and the run publishes text and JSON only
(ARCH-POS-0027). The dispatch names the runner, its task selector variable and the tasks (`all` is the runner's
list, `runs/mutants_lib.py --list-tasks`); a last job writes one table `step | task | killed | survived | rc` and fails
on a failed task or any survivor. Everything else in this rule stands.

Change (2026-12-27, owner: yes; status: in force): **the label `ci-full` (every job) belongs to the pull request that closes
a round of several tasks, never to one with a single subject.** A pull request of the node alone carries no label and merges
on the jobs its diff selects. With it (BUILT, `.github/ci_changes.py`): a change of that script alone starts no component
job, for its self-check runs before every selection; every other change under `.github/` still runs every job.

Change (2026-12-27, owner: yes; status: BUILT, `.github/ci_changes.py`, `ci.yml`): **a change of `clients/ua-rs/`,
`clients/clientkeys/` or `clients/zether-prover/` starts `contract-evm-pins`, no longer every forge cell.** That job alone
of the forge jobs reads them (`gen_poseidon_sol.py --check` moved into it); every path that starts `contract-evm` still
starts it. The two script tests of
`contract-evm-build` that read the whole tree (`test_publishers.py`, `test_pq_verifiers.py step_callers_pinned`) run in
the job `docs` too, so on every pull request, as `test_send_sites.py` does.
