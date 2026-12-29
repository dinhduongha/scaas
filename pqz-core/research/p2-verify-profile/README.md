# p2-verify-profile: the PQZH verify of pool op 9, Poseidon2 matrix against Cauchy (research, 2026-12-09)

Research code, UNAUDITED, never linked by a product crate. The note is
[docs/research/2026-12-09-pqzh-p2-verify-profile.md](../../../docs/research/2026-12-09-pqzh-p2-verify-profile.md);
`RESULTS.txt` is the run's own summary.

## What is here

| File | What |
|---|---|
| `instrumentation-stage-clocks.patch` | finer stage clocks in `verify_circuit` and around the constants pass's permutation (feature `stage-clock`) |
| `prototype-P1-P1b-P2.patch` | the three prototypes behind runtime switches (on top of the instrumentation): P1, P1b, P2, and `rel::consts_pass_dump` |
| `setup.sh` | makes `tree/` (git-ignored): `LICENSE`, `pqz-core/{pqzh/ligero,params,stmt}` at `REV` (default `b95488424`), its own git, one commit per patch |
| `bench/` | the harness `p2-bench` (`time`, `verdicts`, `diff`), built against `tree/` with pqz-ffi's release profile |
| `inputs.sh`, `vec2jsonl.py` | regenerate the inputs (git-ignored, up to 50 MB): honest pool rows and the two op 9 rows from the n2304 calibration corpus, the PQZH honest rows, the n2304 pool vectors as JSONL |
| `ab.sh`, `allops.sh`, `verdicts.sh` | the A/B of op 9, every honest pool row, the verdict of every row per configuration |
| `mutants.sh`, `mutants2.sh` | the prototypes' positive controls |
| `*.txt`, `*.tsv`, `*.diff`, `*.err` | the results the note quotes (`verdicts-*.txt`, 0.5 MB each, are not kept: `verdicts.sh` rewrites them) |

The bench's switches (environment): `BASE=1` the branch's paths (generic permutation in the constants pass, single
chains); `NOILP=1` P1 alone; none: P1 + P2; `P1B=1` P1b + P2.

## Reproduce

From the repository root, the host quiet (no other build, no Codex run), every heavy step under `scripts/capped`:

```sh
R=pqz-core/research/p2-verify-profile
$R/setup.sh                                  # tree/ at b95488424 with both patches
$R/inputs.sh                                 # CORPUS=<dir> if the calibration corpus is elsewhere
(cd $R/bench && ../../../../scripts/capped cargo build --release)
scripts/capped $R/ab.sh                      # N=200 ROUNDS=3 by default
scripts/capped $R/allops.sh                  # N=100
scripts/capped $R/verdicts.sh                # CORPUS=<dir>; prints whether each configuration's verdicts equal BASE's
scripts/capped $R/bench/target/release/p2-bench diff 20 $R/vectors-n2304.jsonl <corpus-pool.jsonl>
scripts/capped $R/mutants.sh; scripts/capped $R/mutants2.sh   # after verdicts.sh; tree/ restored from its git each time
```

`mutants.sh` and `mutants2.sh` are the research record: they mutate the throw-away copy `tree/` and restore it from
its own git (never the work tree). The owner ported P1b + P2 (2026-12-09, final); P1 stays
here as research. The product port has its own tests and its mutants run through `scripts/mutant_guard.py`.

The stage table of the branch (`baseline-stages-run1.txt`) and `consts-affine.txt` come from
`pqz-core/research/pool-gap` (`--dearest`, `--consts`).
