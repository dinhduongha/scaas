# The second auditor's calibration, ready to run (plan 2026-12-27-second-auditor, step PC)

UNAUDITED. Nothing timed here: the run needs an idle machine. Images `scaas/nethermind-pqz:2.2.0-aud2cal-<set>-calib`, local
only, built at cc2cd1ed7 by `FNDSA_MULTI=0 CALIB=1 PQZ_SET=<set> build-image.sh aud2cal-<set>`; each library is the set's pin.

| set | calib image | library | build time | rows to price | dry: rows, inputs, wrong |
|---|---|---|---|---|---|
| n2304-kmax4096 | c6d5235c8f79 | 6d9a7ebb | 36 min | 35 | ordinary 15, 1,244, 0; pool 24, 1,672, 0 |
| n2048-kmax1024 | df820924499d | 4cc0351b | 41 min | 35 | ordinary 15, 1,244, 0; pool 24, 1,004, 0 |
| n2560-kmax16384 | 6f90f986aa0f | cfac7191 | 45 min | 37 | ordinary 15, 1,244, 0; pool 26, 970, 0 |
| n2816-kmax65536 | 467a4b6613aa | 7eb794b1 | 37 min | 13 | ordinary 14, 1,138, 0; no pool |

The dry rows hold the controls too (op 5 of the built ids, op 11's longest row of each matrix). Every row to price has a proof
of its own. The build times are of a loaded machine, the library stage from the build cache.

Commands, from the repository root, outside `scripts/capped` (the runner takes the slot itself):

    PQZ_SET=n2304-kmax4096 python3 -I pqz-core/nethermind/runs/2026-12-30-aud2-calib.py run
    PQZ_SET=n2048-kmax1024 python3 -I pqz-core/nethermind/runs/2026-12-30-aud2-calib.py run
    PQZ_SET=n2560-kmax16384 python3 -I pqz-core/nethermind/runs/2026-12-30-aud2-calib.py run
    PQZ_SET=n2816-kmax65536 python3 -I pqz-core/nethermind/runs/2026-12-30-aud2-calib.py run

Each set stands alone. `run` makes two passes and prices them; the same command resumes at the first unfinished step. Exit
3: the host was not quiet (a capped slot held, or a 1-minute load of 3.0 or more for 300 s). Exit 1 after `price`: a row over
60 ms or a control more than 12 % off, the prices held for the owner. After the figures are accepted, `install` for each set.

Expected length of two passes, without waits for a quiet host: about 50, 40, 45 and 30 min in the order above, 3 h in all. It is
an estimate: verify time fitted to statement length on the passes of 2026-12-13 and 2026-12-26, no measurement of these rows.

Outputs, in `pqz-core/nethermind/runs/`: `<date>-calib-aud2cal-<set>-pass<1|2>-<aud2|mds|p2>.txt` and `-engine-pqz.json`,
`<date>-aud2-<set>-prices.json` (`-prices-held.json` when held).
