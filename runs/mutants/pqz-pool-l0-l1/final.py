# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the final L0 + L1 code review's fixes (Codex areas A-F, 2026-12-12), one group per finding; run with
POOL_TASK=final runs/2026-12-02-pqz-pool-l0-l1-mutants.py run [name...]."""

from _common import LIG, T5, T18, run_tests

REL = "pqz-core/pqzh/ligero/src/pool/rel.rs"
# F-1 at the set whose q is smallest
F1 = LIG.replace("set-n2304-kmax4096", "set-n2048-kmax1024") + " --test pool_fixture"

BT = "pqz-core/nethermind/pool-evm-bounds/test/Bounds.t.sol"
HC = "pqz-core/nethermind/pool-evm-bounds/src/HashCost.sol"
POOL = "pqz-core/nethermind/Calibrate/Pool.cs"
CAL = "pqz-core/nethermind/Calibrate/Program.cs"
ADD = "pqz-core/nethermind/chain/add-schedule.py"
CACHE = "pqz-core/pqzh/ligero/src/pool/circuit_cache.rs"
CS = "pqz-core/pqzh/ligero/src/pool/cs.rs"
FFT = "pqz-core/pqzh/ligero/src/fft.rs"
FPOOL = "pqz-core/ffi/src/pool.rs"
STMT = "pqz-core/stmt/src/lib.rs"
FFI = T18.replace(" --test pool_vectors", "")
# the on-demand and the file provider, a target of their own
COLD = FFI.replace("prove,", "prove,pool-circuit-cache-on-demand,") + " --test pool_oom_cold"
FILE = FFI.replace("prove,", "prove,pool-circuit-cache-file,") + " --test pool_circuit_cache"
OFF = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G ${CAPPED:-scripts/capped} cargo test --manifest-path pqz-core/ffi/offchain/Cargo.toml"
    " --release --offline -j2 --features test-hooks --test pool_fault"
)
CIRCUIT_FILE = LIG + " --test pool_circuit_file"
MISMATCH = "    if !same_shape(&b, k) {\n        return Err(Fault::Cache);\n    }"
ROW, GROUP = "Pool_row_price_is_the_dearest_groups_own_p99", "MerkleHash_group_is_the_wires"
SHAPES, SELF = "PoolCeilings_shapes_complete_and_unique", "Calibrate_selftest_price_and_default_group"
PC = "pqz-core/nethermind/pool_ceilings.py"
SEEDS = "pqz-core/fuzz/seeds.py"
CC = "pqz-core/ffi/tests/pool_circuit_cache.rs"
CPI = "pqz-core/nethermind/chain/check-provisional-ids.py"
# B-4: seeds.py over a copy of the design set's pool vectors without merkle-op.json must fail, never write the fallback
NO_MERKLE = (
    'R=$PWD; T=$(mktemp -d); trap \'rm -rf "$T"\' EXIT; mkdir -p "$T/out" "$T/pqz-core/fuzz" "$T/pqz-core/params/sets"'
    ' "$T/smartcontracts/vectors/pqz-pool/n2304-kmax4096"; ln -s "$R"/pqz-core/fuzz/* "$T/pqz-core/fuzz/";'
    ' ln -s "$R"/pqz-core/params/sets/* "$T/pqz-core/params/sets/";'
    ' for d in pqz fndsa fndsa-multi ua; do ln -s "$R/smartcontracts/vectors/$d" "$T/smartcontracts/vectors/"; done;'
    ' for f in "$R"/smartcontracts/vectors/pqz-pool/n2304-kmax4096/*; do [ "${f##*/}" = merkle-op.json ]'
    ' || ln -s "$f" "$T/smartcontracts/vectors/pqz-pool/n2304-kmax4096/"; done;'
    ' if PQZ_SET=n2304-kmax4096 python3 -I "$T/pqz-core/fuzz/seeds.py" "$T/out"; then'
    ' echo "B-4: seeds written without merkle-op.json at a pool set"; exit 1; fi'
)


def forge(test):
    """the bounds harness at the design set, on the inputs `bounds.py rows n2304-kmax4096` wrote into its target/"""
    return (
        "cd pqz-core/nethermind/pool-evm-bounds && PATH=$HOME/.foundry/bin:$PATH BOUNDS_SET=n2304-kmax4096"
        f" CAPPED_MEM=3G ${{CAPPED:-../../../scripts/capped}} forge test --match-test {test}"
    )


def ceilings(test):
    return f"python3 -I pqz-core/nethermind/test_pool_ceilings.py PoolCeilings.{test}"


MUTANTS = [
    # F-1: the spent value compared whole with q again
    (
        "fr-f1-spent-v-below-q",
        [
            (
                REL,
                "                v: _,\n                beta,\n                label,",
                "                v,\n                beta,\n                label,",
            ),
            (
                REL,
                "                | ge(*beta)\n                | d8(label)",
                "                | us(&[*v, *beta])\n                | d8(label)",
            ),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: the change
    (
        "fr-f1-change-below-q",
        [
            (REL, "                change_v: _,", "                change_v,"),
            (
                REL,
                "                | ge(*beta)\n                | d8(label)",
                "                | us(&[*change_v, *beta])\n                | d8(label)",
            ),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: step A's w
    (
        "fr-f1-step-a-w-below-q",
        [
            (
                REL,
                "map_or(0, |(_, d)| d8(d))\n                | out(o)",
                "map_or(0, |(c, d)| ge(*c) | d8(d))\n                | out(o)",
            )
        ],
        F1,
        "the prover says witness",
    ),
    # F-1: the ragequit's v (read by the public form only)
    (
        "fr-f1-ragequit-v-below-q",
        [
            (
                REL,
                "            v: _,\n            beta,\n            rho,",
                "            v,\n            beta,\n            rho,",
            ),
            (REL, "            ge(*beta) | d8(rho)", "            us(&[*v, *beta]) | d8(rho)"),
        ],
        F1,
        "the prover says witness",
    ),
    # F-1's negative side: beta no longer checked (near 2^64 it overflows Fq)
    (
        "fr-f1-beta-unchecked",
        [(REL, "            ge(*beta) | d8(rho)", "            d8(rho) | (*beta & 0)")],
        F1,
        "witness_word_not_below_q_refused",
    ),
    # C-3: the be8 handling deducted again
    (
        "fr-c3-codec-net-again",
        [
            (
                BT,
                "            Fig memory f = Fig(\n                gp,",
                "            Fig memory f = Fig(\n                gp - gb,",
            )
        ],
        forge("test_codec_bound_is_gross"),
        "one v leg: the whole codec",
    ),
    # C-2: the capacity left out (another hash, the same gas)
    (
        "fr-c2-hash-no-capacity",
        [(HC, "            s[8 + i] = cap[i];\n", "")],
        forge("test_hash_equals_vectors"),
        "mds h5",
    ),
    # C-2: the label's hash missing from a ragequit's execution
    (
        "fr-c2-ragequit-no-label",
        [(PC, '    ("RAGEQUIT-PUB", "basic"): (LABEL,),\n', "")],
        ceilings("test_solidity_hashes_in_execution"),
        "RAGEQUIT-PUB",
    ),
    # C-2: the association leaf's hash missing from step 2
    (
        "fr-c2-no-assoc-leaf",
        [(PC, "(LABEL, LABEL, ASSOC_LEAF)", "(LABEL, LABEL)")],
        ceilings("test_solidity_hashes_in_execution"),
        "assoc-step-2",
    ),
    # C-4: the prices not checked
    (
        "fr-c4-price-unchecked",
        [(PC, '(("bound", bounds), ("price", prices))', '(("bound", bounds),)')],
        ceilings("test_invalid_prices_refused"),
        "InputError not raised",
    ),
    # E-1: a variant given twice
    (
        "fr-e1-duplicate-variant",
        [(PC, "            if k in out:\n                raise", "            if False:\n                raise")],
        ceilings("test_variant_sets_unique_and_equal"),
        "AssertionError",
    ),
    # E-1: a statement variant without its proof length
    (
        "fr-e1-missing-length",
        [(PC, "            if k not in ml:\n                raise", "            if False:\n                raise")],
        ceilings("test_variant_sets_unique_and_equal"),
        "AssertionError",
    ),
    # C-1: the valid groups' samples priced together
    (
        "fr-c1-valid-pooled",
        [
            (
                POOL,
                "        double v = valid.Max(x => x.p99);",
                "        double v = Cal.Pct(samples.Where(s => !s.Adversarial).SelectMany(s => s.Ms).ToList(), 0.99);",
            )
        ],
        run_tests(ROW),
        ROW,
    ),
    # C-1: the first adversarial group, not the dearest
    (
        "fr-c1-first-adversarial",
        [(POOL, "OrderByDescending(x => x.p99).FirstOrDefault()", "FirstOrDefault()")],
        run_tests(ROW),
        ROW,
    ),
    # E-2: the label not compared with the wire
    (
        "fr-e2-label-trusted",
        [
            (
                POOL,
                '            throw Bad($"the input is {modeLabel} {shape} matrix {matrix}");',
                "            mode += 0;",
            )
        ],
        run_tests(GROUP),
        GROUP,
    ),
    # E-2: a refusal expecting another answer taken
    (
        "fr-e2-control-any-answer",
        [(POOL, "            if (expect != new string('0', 64)) throw", "            if (expect.Length != 64) throw")],
        run_tests(GROUP),
        GROUP,
    ),
    # C-7: an unknown mode counted as a PATH control
    (
        "fr-c7-unknown-mode-in-path",
        [(POOL, "return matrix <= 1 && mode <= 1 ?", "return matrix <= 1 ?")],
        run_tests(GROUP),
        GROUP,
    ),
    # E-1: a shape given twice, another missing, taken
    (
        "fr-e1-shapes-unchecked",
        [(POOL, "        if (twice.Length + missing.Length + unknown.Length > 0)", "        if (unknown.Length > 0)")],
        run_tests(SHAPES),
        SHAPES,
    ),
    # C-5: a pool row's gas as op 6's price
    (
        "fr-c5-selftest-from-pool",
        [(CAL, 'Where(r => (int)r!["op"]! <= PqzSchedule.OpMulti)', 'Where(r => (int)r!["op"]! > 0)')],
        run_tests(SELF),
        SELF,
    ),
    # E-4: the pool group at every set by default
    (
        "fr-e4-pool-by-default",
        [(CAL, "?? setHasPool;", "?? true;")],
        run_tests(SELF),
        SELF,
    ),
    # C-5: the old import of whatever the pass holds
    (
        "fr-c5-selftest-import",
        [
            (
                ADD,
                '        if low is None or cs.get("selftestGas") != low:',
                '        low = cs.get("selftestGas", 1)\n        if False:',
            )
        ],
        "python3 -I pqz-core/nethermind/chain/add-schedule.py --check",
        "a pool-only pass",
    ),
    # B-1: a mismatch panics again (status 3, the zero word)
    (
        "fr-b1-mismatch-panics",
        [(REL, MISMATCH, '    assert!(same_shape(&b, k), "another circuit");')],
        FFI + " --test pool_fault",
        "another_cached_circuit_is_a_node_fault",
    ),
    # B-1 off chain: the panic is caught as Ok(false)
    (
        "fr-b1-mismatch-panics-offchain",
        [(REL, MISMATCH, '    assert!(same_shape(&b, k), "another circuit");')],
        OFF,
        "never a verdict",
    ),
    # A-2: a provider's failure rebuilt per call
    (
        "fr-a2-failure-rebuilt",
        [(REL, "            Err(_) => return Err(Fault::Cache),", "            Err(_) => None,")],
        COLD,
        "never a verdict of a rebuild",
    ),
    # A-1: no reservation before an on-demand build
    (
        "fr-a1-no-shape-reserve",
        [
            (
                CACHE,
                "            drop(crate::try_vec::<u8>(SHAPE_RESERVE).map_err(|_| CircuitCacheError::Reserve)?);\n",
                "",
            )
        ],
        COLD,
        "never a verdict of a rebuild",
    ),
    # A-1: the reserve below the largest shape build (36.5 MB at n2304) and above the verify's own allocations
    (
        "fr-a1-shape-reserve-one-build",
        [(CACHE, "pub const SHAPE_RESERVE: usize = 48 << 20;", "pub const SHAPE_RESERVE: usize = 34 << 20;")],
        COLD,
        "SHAPE_RESERVE",
    ),
    # A-1: the known length read after the lookup only
    (
        "fr-a1-lookup-first",
        [
            (
                REL,
                "    if rows_known(slot, p.ell).is_some_and(|r| proof.len() > p.max_len_rows(r)) {",
                "    if !cached && rows_known(slot, p.ell).is_some_and(|r| proof.len() > p.max_len_rows(r)) {",
            )
        ],
        COLD,
        "a length refusal builds no shape",
    ),
    # A-4: the virtual slots' sum wraps
    (
        "fr-a4-sum-wraps",
        [(CACHE, "slots.checked_add(nv).ok_or(CircuitCacheError::FileFormat)?", "slots.wrapping_add(nv)")],
        CIRCUIT_FILE,
        "the sum",
    ),
    # A-4: a constraint index loses its upper bits
    (
        "fr-a4-index-truncated",
        [
            (
                CACHE,
                "Ok((r.slot(lin.len())?, r.slot(slots)?, r.fq()?))",
                "Ok((r.u64()? as u32 as usize, r.slot(slots)?, r.fq()?))",
            )
        ],
        CIRCUIT_FILE,
        "refused_files_wrap_nothing_and_leave_no_form",
    ),
    # E-3: a refused file's forms kept
    (
        "fr-e3-forms-kept",
        [(CACHE, "    drop(parse(bytes, ell, |t| t.into())?);\n", "")],
        CIRCUIT_FILE,
        "a refused file leaves no form",
    ),
    # B-2: the named path read at a set without a pin
    (
        "fr-b2-unpinned-read",
        [(FPOOL, "        if circuit_cache::FILE_DIGEST.is_none() {", "        if false {")],
        FILE,
        "an unpinned set opens no file",
    ),
    # A-5: 0 smooth
    (
        "fr-a5-zero-smooth",
        [(FFT, "        return false; // every radix", "        return true; // every radix")],
        LIG + " --lib fft::",
        "!smooth(0)",
    ),
    # A-6: the full rows' range recording dropped, the remainder's kept
    (
        "fr-a6-full-row-unrecorded",
        [
            (
                CS,
                "X::from(x).range_word(off, bits, &mut self.over)",
                "X::from(x).range_word(off, bits, &mut X::from(Fq::ZERO))",
            )
        ],
        LIG + " --test pool_cs range_refuses_2_pow_32",
        "the honest builder's",
    ),
    # B-5: op 13 read as a frame
    (
        "fr-b5-no-early-op13",
        [
            (
                STMT,
                "    if op == pool::OP_POOL_MERKLE_HASH {\n        return Err(Reject::Op);\n    }\n    let n",
                "    let n",
            )
        ],
        T5 + "tests::merkle_hash_op_leaves_the_frame_decoder",
        "no frame",
    ),
    # B-4: pool support read from merkle-op.json's presence again
    (
        "fr-b4-pool-from-file",
        [
            (
                SEEDS,
                '    return pool_json("merkle-op.json")["rows"] if HAS_POOL else None',
                '    return pool_json("merkle-op.json")["rows"] if os.path.exists(os.path.join(PD, "merkle-op.json")) else None',
            )
        ],
        NO_MERKLE,
        "B-4: seeds written without merkle-op.json",
    ),
    # D-3: a chain script out of the pqz selection again
    (
        "fr-d3-chain-script-unselected",
        [
            (
                ".github/ci_changes.py",
                'review D-3)\n        "pqz-core/nethermind/chain/patch-chainspec.py",\n',
                "review D-3)\n",
            )
        ],
        "python3 -I .github/ci_changes.py",
        "patch-chainspec.py",
    ),
    # D-5: a float equal to the integer price
    (
        "fr-d5-float-price",
        [(CPI, "    return type(a[k]) is int and type(b[k]) is int and a[k] == b[k] > 0", "    return a[k] == b[k]")],
        f"python3 -I {CPI} --check",
        "float",
    ),
    # D-5: null equal to an absent key
    (
        "fr-d5-null-is-absent",
        [(CPI, "        return k not in a and k not in b", "        return a.get(k) == b.get(k)")],
        f"python3 -I {CPI} --check",
        "null",
    ),
    # F-2: the challenge's coordinates unreduced (above q at n2048-kmax1024)
    (
        "fr-f2-rho-unreduced",
        [(CC, ".map(|x| Fq(x % Q))", ".map(Fq)")],
        FFI.replace("set-n2304-kmax4096", "set-n2048-kmax1024") + " --test pool_circuit_cache",
        "canonical",
    ),
    # F-3: a class of refusals that contributes no row
    (
        "fr-f3-forced-skipped",
        [
            (
                CC,
                'lines("forced.json", "\\"circuit\\":") {',
                'lines("forced.json", "\\"circuit\\":").into_iter().take(0) {',
            )
        ],
        FFI + " --test pool_circuit_cache",
        "the forced rows",
    ),
]
