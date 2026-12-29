# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The Merkle hash plan's Task 9a mutants (docs/superpowers/plans/2026-12-08-pqz-merkle-hash.md; POOL_TASK=merkle-9a): the
Falcon precompile in the plugin and FnDsaKat (fndsa-precompile FP-2, FP-3's shell, FP-4's keys, FP-5). Run after the
task's commit, with the design set's artifacts exported (PQZ_SET, PQZ_FFI_DIR, PQZ_CORPUS, PQZ_HOOKS_DIR).
runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory."""

from _common import run_tests

FN = "pqz-core/nethermind/Nethermind.Pqz/FnDsaPrecompile.cs"
PLUGIN = "pqz-core/nethermind/Nethermind.Pqz/PqzPlugin.cs"
SPEC = "pqz-core/nethermind/Nethermind.Pqz/PqzChainSpecEngineParameters.cs"
REL = "pqz-core/nethermind/Nethermind.Pqz/PqzReleaseSpec.cs"
ILLEGAL = '        _ => throw new InvalidOperationException($"pqz_fndsa_verify status {status}: not a verdict"),\n'
PIN = "        (string sha, string st) = SelfTest.CheckLibrary(PqzNative.Call, expectedLibrarySha256);\n"
KAT = (
    "        // fndsa-precompile FP-5: the Falcon export's known answers, after the pin, before the precompile set is built\n"
    "        string fnKat = FnDsaKat.Run(fndsa ?? PqzNative.FnDsaVerify);\n"
)

MUTANTS = [
    # the fault status read as the word 0
    (
        "fp-zero-word-on-fault",
        [(FN, ILLEGAL, "        PqzNative.FnDsaFault => new byte[32],\n" + ILLEGAL)],
        run_tests("FnDsa_fault_status_is_node_fault"),
        "FnDsa_fault_status_is_node_fault",
    ),
    # an illegal status read as the word 0 (the fault status still a fault)
    (
        "fp-zero-word-on-illegal",
        [(FN, ILLEGAL, ILLEGAL.replace("        _ =>", "        PqzNative.FnDsaFault =>") + "        _ => new byte[32],\n")],
        run_tests("FnDsa_illegal_status_refuses_at_startup_and_faults_at_run_time"),
        "FnDsa_illegal_status_refuses_at_startup_and_faults_at_run_time",
    ),
    # the per-word term dropped (FNDSA512)
    (
        "fp-per-word-dropped",
        [(FN, "(ulong)FnDsa.Gas(inputData.Length, FnDsa.Pk512, FnDsa.Sig512, g)", "(ulong)g")],
        run_tests("FnDsa_price_at_0_32_33"),
        "FnDsa_price_at_0_32_33",
    ),
    # the Falcon known answers before the library's pin
    (
        "fp-kat-before-pin",
        [(PLUGIN, PIN + KAT, KAT + PIN)],
        run_tests("FnDsa_wrong_library_pin_zero_falcon_calls"),
        "FnDsa_wrong_library_pin_zero_falcon_calls",
    ),
    # a zero key accepted (fndsa512Gas)
    (
        "fp-key-zero-accepted",
        [(SPEC, "        if (FnDsa512Gas <= 0)", "        if (FnDsa512Gas < 0)")],
        run_tests("FnDsa_key_not_positive_refused"),
        "FnDsa_key_not_positive_refused",
    ),
    # the address in the set without its key (FNDSA512)
    (
        "fp-active-before-key",
        [
            (
                REL,
                "        if (ActiveSchedule.FnDsa512Gas is not null) set.Add(PqzAddresses.FnDsa512);",
                "        set.Add(PqzAddresses.FnDsa512);",
            )
        ],
        run_tests("FnDsa_absent_before_activation"),
        "FnDsa_absent_before_activation",
    ),
]
