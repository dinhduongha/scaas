# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""fndsa-precompile revision 10's mutants (docs/superpowers/specs/2026-12-08-fndsa-precompile.md §4, §5; the Merkle hash
plan's Tasks 7a, 7c, 9a, 11a; POOL_TASK=merkle-fndsa-rev10): Falcon's 64 per message word in the plugin, FP-10's price
rule and checks in pq_price.py (with the code review's B-1 to B-3), check.py's timed word (C-2), add-schedule.py's
refusal of a withheld kind, the 65,536-byte timed rows and the fuzz target's -max_len; the Codex rows of 2026-12-10
(the fractional word count, a non-string kind, the exclusive create, calibrate.sh's three outputs, the fuzz length
refusal over every input directory, the ML-DSA input length, the generator's ten lengths). Run after the commits, with the design set's artifacts exported (PQZ_SET, PQZ_FFI_DIR, PQZ_CORPUS,
PQZ_HOOKS_DIR) and the fuzz targets built under PQZ_BUILD_TAG=rev10 (pqz-core/fuzz/build.sh).
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import run_tests

FN = "pqz-core/nethermind/Nethermind.Pqz/FnDsaPrecompile.cs"
PP = "pqz-core/nethermind/pq_price.py"
AS = "pqz-core/nethermind/chain/add-schedule.py"
GEN = "pqz-core/ffi/src/bin/fndsa-vectors.rs"
RUN = "pqz-core/fuzz/run.sh"
CAL = "pqz-core/nethermind/calibrate.sh"
MR = "pqz-core/nethermind/mldsa-rows.json"
CV = "smartcontracts/vectors/fndsa/check.py"
# -B: two mutants of the same size written in the same second would otherwise import the first one's stale .pyc
T = "python3 -I -B pqz-core/nethermind/test_pq_price.py"
PRICE = "FnDsa_price_at_0_32_33"
# R-ffi --test fndsa_vectors at the design set (the generator run into a temp directory: a generator mutant reaches it)
TV = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/Cargo.toml"
    " --release --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks"
    " --test fndsa_vectors fndsa_timed_rows_cover_fit"
)
# the fndsa fuzz target, one second, on the private build tag (its seed check runs before the campaign)
TF = (
    "PQZ_BUILD_TAG=rev10 PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G ${CAPPED:-scripts/capped} pqz-core/fuzz/run.sh fndsa 1"
    " rev10-mutant"
)
# the fndsa target with a fixture in regress/fndsa, green when run.sh refuses it by name (rc 1 and the refusal). The
# fixture is this run's own (Codex D-4, rounds 2 and 3): the ownership variables start empty; a directory made
# exclusively under a unique name (mktemp -d); a failed setup runs no campaign; the cleanup removes only what this
# run allocated, and regress/fndsa only if this run made it. capped's stderr stays live for mutant_guard's deadline
# (round 3 D-5); every path is quoted (D-6).
def fixture(setup, refusal):
    return (
        'MADE=; X=; O=; R=pqz-core/fuzz/regress/fndsa; if { [ -d "$R" ] || { mkdir "$R" && MADE=1; }; }'
        ' && X=$(mktemp -d "$R/mutant.XXXXXX") && ' + setup + "; then"
        " out=$(PQZ_BUILD_TAG=rev10 PQZ_SET=n2304-kmax4096 CAPPED_MEM=3G ${CAPPED:-scripts/capped} pqz-core/fuzz/run.sh"
        ' fndsa 1 rev10-mutant-fixture); rc=$?; echo "$out"; else rc=setup; echo "fixture setup failed"; fi;'
        ' [ -z "$O" ] || rm -f "$O"; [ -z "$X" ] || rm -rf "$X"; [ -z "$MADE" ] || rmdir "$R";'
        ' [ "$rc" = 1 ] && echo "$out" | grep -q ' + refusal
    )


# a link to a 68,611 B file (a run-time temp file outside the tree), made before the campaign starts
TFO = fixture(
    'O=$(mktemp) && head -c 68611 /dev/zero > "$O" && ln -s "$O" "$X/oversize"',
    "'is 68611 B, longer than -max_len=68610'",
)
# a self-referential link: find -L fails on it whatever the caller's privileges (round 3 D-7)
TFE = fixture('ln -s loop "$X/loop"', "'could not read'")
MLV = "PqVerify_mldsa_rows_empty_context"
# mldsa44's valid 4,096 B and 65,536 B rows, the msgLen line of each
ML4 = '"id": "mldsa44-timed-valid-4096",\n   "kind": "mldsa44",\n   "class": "timed-valid",\n   "msgLen": 4096,'
ML64 = '"id": "mldsa44-timed-valid-65536",\n   "kind": "mldsa44",\n   "class": "timed-valid",\n   "msgLen": 65536,'
TIMED = "const TIMED: [usize; 10] = [0, 32, 95, 96, 231, 232, 1024, 2048, 4096, 65536];"
MISSING = "            withheld[k] = (f\"no {LONG:,} B row in {', '.join(missing)}\", rows)\n"

MUTANTS = [
    # Falcon's charge per word replaced by ML-DSA's 6
    ("fp-word-6", [(FN, "public const long WordGas = 64;", "public const long WordGas = 6;")], run_tests(PRICE), PRICE),
    # the per-word term dropped (FNDSA1024; merkle-9a's fp-per-word-dropped takes FNDSA512)
    (
        "fp-per-word-dropped-1024",
        [(FN, "(ulong)FnDsa.Gas(inputData.Length, FnDsa.Pk1024, FnDsa.Sig1024, g)", "(ulong)g")],
        run_tests(PRICE),
        PRICE,
    ),
    # the base over the first two passes only
    (
        "pc-base-two-passes",
        [
            (
                PP,
                'rows = [(p["pass"], r) for p in passes for r in p["rows"] if r["kind"] == k]',
                'rows = [(p["pass"], r) for p in passes[:2] for r in p["rows"] if r["kind"] == k]',
            )
        ],
        T,
        "FAIL: test_base_over_every_pass",
    ),
    # the long rows left out of the maximum
    (
        "pc-long-left-out",
        [
            (
                PP,
                'w * words(r["msgLen"]) for r in rows)',
                'w * words(r["msgLen"]) for r in rows if r["msgLen"] < LONG)',
            )
        ],
        T,
        "FAIL: test_long_row_sets_base",
    ),
    # 6 per word for a Falcon kind
    (
        "pc-falcon-6",
        [(PP, 'WORD = {"fndsa512": 64, "fndsa1024": 64,', 'WORD = {"fndsa512": 6, "fndsa1024": 6,')],
        T,
        "FAIL: test_falcon_64_mldsa_6",
    ),
    # the pass count check skipped
    ("pc-pass-count-skipped", [(PP, "    if len(passes) < 2:", "    if False:")], T, "FAIL: test_one_pass_refused"),
    # the kind-set check skipped
    (
        "pc-kind-set-skipped",
        [(PP, "    if any(k != kinds[0] for k in kinds):", "    if False:")],
        T,
        "FAIL: test_different_kinds_refused",
    ),
    # the pass-id check skipped: a pass without an id
    (
        "pc-pass-id-missing-skipped",
        [(PP, '    if any(i in (None, "") for i in ids):', "    if False:")],
        T,
        "test_pass_id_refused",
    ),
    # the pass-id check skipped: the same pass under two file names
    (
        "pc-pass-id-twice-skipped",
        [(PP, "        if ids.count(i) > 1:", "        if False:")],
        T,
        "FAIL: test_pass_id_refused",
    ),
    # the long-row check skipped
    (
        "pc-long-row-skipped",
        [(PP, "        if missing:\n", "        if False:\n")],
        T,
        "test_long_row_missing_withheld",
    ),
    # a non-finite figure priced
    ("pc-non-finite-priced", [(PP, "        elif bad:\n", "        elif False:\n")], T, "test_non_finite_withheld"),
    # one kind's failure refuses the whole table
    (
        "pc-one-kind-refuses-all",
        [(PP, MISSING, '            raise Refused(f"{k}: no {LONG:,} B row")\n')],
        T,
        "test_long_row_missing_withheld",
    ),
    # add-schedule.py: a kind the table lacks no longer refused by name
    (
        "as-withheld-kind-taken",
        [(AS, "    if kind not in t:\n", "    if False:\n")],
        T,
        "test_add_schedule_refuses_withheld_kind",
    ),
    # review B-1: a parseable pass of the wrong shape taken (a traceback, not "cannot be read")
    (
        "pc-shape-skipped",
        [(PP, "            if why:\n", "            if False:\n")],
        T,
        "test_malformed_pass_cannot_be_read",
    ),
    # review B-1: a kind outside WORD no longer a wrong shape
    (
        "pc-kind-outside-word-taken",
        [(PP, 'r["kind"] not in WORD:', 'r["kind"] is None:')],
        T,
        "test_malformed_pass_cannot_be_read",
    ),
    # review B-1: a non-number gas (null, a string) reaches math.isfinite
    (
        "pc-gas-type-unchecked",
        [(PP, "return type(g) in (int, float) and math.isfinite(g)", "return math.isfinite(g)")],
        T,
        "test_non_number_gas_withheld",
    ),
    # review B-1: an integer too large for a float escapes as OverflowError
    (
        "pc-gas-overflow-uncaught",
        [(PP, "    except OverflowError:\n", "    except ZeroDivisionError:\n")],
        T,
        "test_non_number_gas_withheld",
    ),
    # round 2 R2-2: a msgLen that is not a number taken (a traceback, not "cannot be read")
    (
        "pc-msglen-type-unchecked",
        [(PP, 'if not finite(r.get("msgLen")):', "if False:")],
        T,
        "test_malformed_pass_cannot_be_read",
    ),
    # owner 2026-12-10: a NaN or Infinity msgLen taken as a number (only the type checked)
    (
        "pc-msglen-finite-unchecked",
        [(PP, 'if not finite(r.get("msgLen")):', 'if type(r.get("msgLen")) not in (int, float):')],
        T,
        "test_malformed_pass_cannot_be_read",
    ),
    # owner 2026-12-10: an existing output path taken (three passes, output forgotten: the last pass overwritten)
    (
        "pc-existing-output-taken",
        [(PP, 'out = open(argv[-1], "x")', 'out = open(argv[-1], "w")')],
        T,
        "test_existing_output_refused",
    ),
    # round 2 R2-3: a row without class taken (KeyError in price, not "cannot be read")
    (
        "pc-class-unchecked",
        [(PP, '        if "class" not in r:\n', "        if False:\n")],
        T,
        "test_malformed_pass_cannot_be_read",
    ),
    # round 2 R2-3: the WITHHELD rows printed with r["id"] (a row without id traces back)
    (
        "pc-withheld-print-id",
        [(PP, "{i} {r.get('id')} {r['msgLen']} B", "{i} {r['id']} {r['msgLen']} B")],
        T,
        "test_non_number_gas_withheld",
    ),
    # review B-3: an empty table prints nothing after the path
    (
        "pc-no-kind-priced-silent",
        [(PP, 'or "no kind priced"', 'or ""')],
        T,
        "test_all_withheld_no_kind_priced",
    ),
    # Codex B-5: the word count floor((n + 31) / 32), one word for 32.5 B
    (
        "pc-words-floor",
        [(PP, "    return (math.ceil(n) + 31) // 32\n", "    return (n + 31) // 32\n")],
        T,
        "FAIL: test_fractional_msglen_words",
    ),
    # Codex B-8: a non-string kind reaches the dictionary membership test (a traceback, not "cannot be read")
    (
        "pc-kind-type-unchecked",
        [(PP, 'not isinstance(r.get("kind"), str) or r["kind"]', 'r["kind"]')],
        T,
        "test_malformed_pass_cannot_be_read",
    ),
    # Codex B-7: the exclusive create's FileExistsError escapes (a dangling symlink: a traceback)
    (
        "pc-exclusive-create-uncaught",
        [(PP, "        except FileExistsError:\n", "        except ZeroDivisionError:\n")],
        T,
        "test_existing_output_refused",
    ),
    # Codex round 2 B-7 / round 3 B-11: a path ending in / (an existing directory or a new name) escapes as
    # IsADirectoryError
    (
        "pc-directory-uncaught",
        [(PP, "        except IsADirectoryError:", "        except ZeroDivisionError:")],
        T,
        "test_existing_output_refused",
    ),
    # Codex round 2 B-10: the gas subtracted as a float from the integer word charge (OverflowError at msgLen 1e308)
    (
        "pc-gas-float-overflow",
        [(PP, 'max(math.ceil(r["gas"]) - w *', 'math.ceil(max(r["gas"] - w *'), (PP, "for r in rows)\n", "for r in rows))\n")],
        T,
        "test_fractional_msglen_words",
    ),
    # Codex B-4: calibrate.sh reads only the pass's log (a retry overwrites a -pq.json)
    (
        "cs-log-only",
        [(CAL, 'for f in "runs/$D.txt" "runs/$D-pq.json" "runs/$D-engine-pqz.json"; do', 'for f in "runs/$D.txt"; do')],
        T,
        "FAIL: test_pass_never_overwritten",
    ),
    # Codex E-5: an ML-DSA row whose msgLen disagrees with its input (two rows' msgLen swapped)
    (
        "md-msglen-swapped",
        [(MR, ML4, ML4.replace("4096,", "65536,")), (MR, ML64, ML64.replace("65536,", "4096,"))],
        run_tests(MLV),
        MLV,
    ),
    # Codex round 2 A-2: a row of another class whose msgLen disagrees with its input (mldsa44's valid 4,096 B row
    # relabelled timed-other, msgLen 65,536)
    (
        "md-class-relabelled",
        [(MR, ML4, ML4.replace('"timed-valid",\n   "msgLen": 4096', '"timed-other",\n   "msgLen": 65536'))],
        run_tests(MLV),
        MLV,
    ),
    # review C-2: check.py no longer checks a timed row's word
    (
        "cv-timed-word-unchecked",
        [(CV, 'if want != (cls == "timed-valid"):', "if False:")],
        "python3 -I smartcontracts/vectors/fndsa/test_check.py",
        "test_timed_word_of_its_class",
    ),
    # the generator's long row left out
    (
        "fv-no-long-row",
        [(GEN, TIMED, TIMED.replace("10]", "9]").replace(", 65536]", "]"))],
        TV,
        "no row of 65536 bytes",
    ),
    # Codex E-4: the 1 KiB and 2 KiB rows lost (the successor of merkle-7a's fv-timed-one-length)
    (
        "fv-timed-short-lengths",
        [(GEN, TIMED, TIMED.replace("1024, 2048, 4096", "4096, 4096, 4096"))],
        TV,
        "no row of 1024 bytes",
    ),
    # a timed row longer than 65,536 B
    (
        "fv-longer-row",
        [(GEN, TIMED, TIMED.replace("10]", "11]").replace("65536]", "65536, 65537]"))],
        TV,
        "above 64 KiB",
    ),
    # the fndsa target's -max_len back to 8,192: the seed check refuses the long rows' seeds
    ("fz-max-len-8192", [(RUN, "fndsa) ML=68610 ;;", "fndsa) ML=8192 ;;")], TF, "longer than -max_len=8192"),
    # Codex D-2: the length refusal over the seeds only (a 68,611 B regression input reaches the campaign)
    (
        "fz-scan-seeds-only",
        [(RUN, 'find -L "$W" "corpus/$T" "regress/$T" "$SEEDS" -type f', 'find -L "$SEEDS" -type f')],
        TFO,
        "[fuzz rc=",
    ),
    # Codex round 2 D-2: links not followed (a linked 68,611 B input reaches the campaign)
    (
        "fz-links-unfollowed",
        [(RUN, 'big=$(find -L "$W"', 'big=$(find "$W"')],
        TFO,
        "[fuzz rc=",
    ),
    # Codex round 2 D-2: a find error masked by a pipeline (an unreadable directory passes the check)
    (
        "fz-find-error-masked",
        [(RUN, "-print -quit) || {", "-print -quit | head -1) || {")],
        TFE,
        "[fuzz rc=",
    ),
]
