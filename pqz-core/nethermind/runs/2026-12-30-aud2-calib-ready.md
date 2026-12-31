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

Each set stands alone. `run` makes two passes and prices them; the same command resumes at the first step that is not done. A
step counts only if its text names the library `SelfTest.cs` pins for the set and the image the tag names now; `price` refuses,
by file name, a pass of another library or a second image. Exit 3: the host was not quiet (a capped slot held, or a 1-minute load
of 3.0 or more for 300 s). Exit 1: a refusal (named), or prices held for the owner: a row over 60 ms, `t_ecMul` more than 12 %
apart between two steps, or a control more than 12 % off its saved p50 or above its installed price (CTR-PQZ-0011
#calibration-raise; the raise is a change of its own, `install` writes no control). A control with no saved figure is a refusal.
At the sets other than n2304-kmax4096 op 11 has no installed price to compare.

**Installing.** Not held: `... 2026-12-30-aud2-calib.py install` for each set, after the figures are accepted. Held: **the owner's
word on the held file's figures comes first**, then, with that file's own path, `... install --accept-held <file>`. `install`
refuses while the newest price file is held, takes no older held file, and refuses a file of another library. At n2304-kmax4096 it
checks `engine-pqz.json` and `scaas-testnet/genesis.json` before it writes either; the genesis hash must not move
(`pqz-core/nethermind/chain/genesis-hash.py`).

**Ceilings the runner does not check.** It checks the 60 ms of a row alone, and ops 18 to 22 have no ceiling in
`pool-ceilings.json`. Whoever accepts the figures reads these two before `install` (SAU-0060, SAU-0061); neither stops a row, for
every form is built whatever its figure:

- op 18 with eight payees and both auditors, the longest op 18 row, at n2560-kmax16384 (331,680) and n2816-kmax65536 (364,448):
  above about 10 M the form is over 2^24 there. The SDK and the node then refuse it on such a chain, and SAU-0060's rows follow.
- the merged pool payout with both (op 21) at n2304-kmax4096: 423,016 of regular gas under 2^24. It stands on its calldata floor,
  so the price moves it only if its execution passes the floor. The gas tests of plan tasks P7p and P11 measure it at the price.

**Before the reset, D-1:** the libraries were built once without the build cache. Run `NC=1 pqz-core/nethermind/ffi-hashes.sh
b73960332` once more and require the four hashes of `pqz-core/nethermind/runs/2026-12-30-pins-second-auditor.txt` again, byte-identical.

Expected length of two passes, without waits for a quiet host: about 50, 40, 45 and 30 min in the order above, 3 h in all. It is
an estimate: verify time fitted to statement length on the passes of 2026-12-13 and 2026-12-26, no measurement of these rows.

Outputs, in `pqz-core/nethermind/runs/`: `<date>-calib-aud2cal-<set>-pass<1|2>-<aud2|mds|p2>.txt` and `-engine-pqz.json`,
`<date>-aud2-<set>-prices.json` (`-prices-held.json` when held), with the library's sha256 and the image id.
