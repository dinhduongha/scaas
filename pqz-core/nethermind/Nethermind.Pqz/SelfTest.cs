using System;
using System.IO;
using System.Security.Cryptography;

namespace Nethermind.Pqz;

/// <summary>P6f R3: the plugin runs <c>OP_SELFTEST</c> at start-up and refuses to start unless it equals the hash of
/// the library's parameter set's <c>selftest.json</c> (P6e D13; a test pins this constant to the file). The set is the
/// MSBuild property <c>PqzSet</c> (Directory.Build.props; default <c>n2304-kmax4096</c>, pqz-ffi's default build, plan
/// 5h Task 8d): <c>-p:PqzSet=&lt;set&gt;</c> builds the plugin for the library of that set (plan 5h Task 8d part 1b).</summary>
public static class SelfTest
{
#if PQZ_SET_N2048_KMAX1024
    public const string Set = "n2048-kmax1024", ExpectedHash = "37c45f201c3f7a8f4dd3c84df85176f85f574d31a0209435761b1056519bfa9d", ExpectedLibrarySha256 = "4cc0351bc3afe513ac07708cc53c2632ddbf48e9739c53635ed4474934c51eb0";
#elif PQZ_SET_N2304_KMAX4096
    public const string Set = "n2304-kmax4096", ExpectedHash = "d6c01fbcda23be8d8dc72d0b245be63713bd37a5ffa58c4093b39c83d6c4f68d", ExpectedLibrarySha256 = "6d9a7ebbb8ea12c2266a7459b66e69274ddccf941e69e57be278f57f926b61f0";
#elif PQZ_SET_N2560_KMAX16384
    public const string Set = "n2560-kmax16384", ExpectedHash = "fb14244dbd6a4ca4c44f673ef878937d2437f164246260ef45f427a9f98de1cb", ExpectedLibrarySha256 = "cfac7191db48027545d3033563941d61dd92b3c367e03945fc6673fcdfb33afd";
#elif PQZ_SET_N2816_KMAX65536
    public const string Set = "n2816-kmax65536", ExpectedHash = "1e69e3cd195ff67983e603a8ea969e73e6edcd70f4ac04fa4e5d75c09ddee740", ExpectedLibrarySha256 = "7eb794b1f45cf0d20a33dd315eb52cc0ac917b32193b986584fe2a4e57742165";
#else
#error "unknown PqzSet (MSBuild -p:PqzSet=<set>, a directory of pqz-core/params/sets)"
#endif

    // ExpectedLibrarySha256 (review W-G, 2026-10-19; per set since the R0 review fix part b, 2026-10-26): the SHA-256 of
    // the set's reviewed libpqz_ffi.so, the Dockerfile's `ffi` stage with --build-arg PQZ_SET=<set> (a reproducible
    // build: features pqzl-rust + set-<set>, no prove, no test-hooks). The plugin refuses to start with any other
    // library; build-image.sh reads the set's line and refuses an image whose freshly built library differs. A library
    // change = a reviewed new value here. The values above: the second auditor's library (plan 2026-12-27-second-auditor
    // P1 to P7, ops 18 to 22 and op 5 under PQZL_AUD2_ID), built by ffi-hashes.sh from b73960332's archive without the
    // build cache, rustc 1.100.1 (UNAUDITED); before them the taxed payment's (plan 2026-12-22-pqz-taxed-payment Part A,
    // op 16 and op 17; group A's tip 204f71a40), built the same way; before them the pool L1 final review's fixes and their re-review
    // (0c1c097e0 F-1; 52a1701b7 B-1, B-3, A-1..A-4, E-3, B-2, F-2, F-3; f56d06f86 A-5, A-6, B-5, B-6; 3362a5ad8 X-2,
    // preload records the row counts; e46043bd8 X-4, pool::CIRCUIT_CACHE_MODE; n2816-kmax65536, without PQZH,
    // unchanged), built by ffi-hashes.sh from commit 49aae719b's archive twice without the build cache, on the
    // rust:1.100.1-trixie image by digest (b9120ae4d, byte-neutral), rustc 1.100.1, byte-identical
    // (runs/2026-12-13-pins-pool-l1-rereview.txt); before them the pool Merkle hash tree with the lighter PQZH
    // verifier (0ad4dbd7e: P1b, the constants pass on a values-free builder; P2, the interleaved eta powers and batch
    // inversion; n2816-kmax65536, without PQZH, unchanged), built by ffi-hashes.sh from commit 116b93511's archive twice
    // without the build cache, rustc 1.100.1, toolchain digest 11b2fb3f…, byte-identical
    // (runs/2026-12-12-pins-pool-merkle-p1b-p2.txt); before them the pool Merkle hash tree with the gate
    // cth/wasm-div fix (90c8d4cd1: verify_circuit's omega_n by fft::root, no 64-bit division; n2816-kmax65536, without PQZH, unchanged),
    // built by ffi-hashes.sh from commit d3aac8d0a's archive twice without the build cache, rustc 1.100.1, toolchain
    // digest 11b2fb3f…, byte-identical (runs/2026-12-09-pins-pool-merkle-cth-fix.txt); before them the pool Merkle hash
    // tree (op 13, op 15's merkle_kat, the
    // Falcon export over the vendored falcon-rs 0.4.0 and 0.3.1; the Merkle hash plan's Task 10), built by ffi-hashes.sh
    // from commit 3149b56d2's archive (Task 8) twice without the build cache, rustc 1.100.1,
    // toolchain digest 11b2fb3f…, byte-identical (runs/2026-12-09-pins-pool-merkle.txt; its full pqz gate, CI run
    // 48211574433, was red at cth/wasm-div); before them the pool L0+L1 tree (pqz-pool L1 Task 28; the full pqz gate
    // PASSED on commit 2174db87f, CI run 47695781208, the repository's runs/2026-12-07-pqz-gate-all-summary.txt),
    // built by ffi-hashes.sh from the archives of 2174db87f and feb0d6770 (the same library inputs) without the build
    // cache, rustc 1.100.1, toolchain digest 11b2fb3f…, the same four values (runs/2026-12-07-pins-pool-l0-l1.txt);
    // before them the core-l0 tree (PQZL /v7, split-v2; the full pqz gate PASSED on
    // it, the repository's runs/2026-12-04-pqz-gate-all-summary.txt), built by ffi-hashes.sh from commit 8f508d2d2's archive without the build
    // cache (runs/2026-12-04-pins-core-l0.txt); before them the dev tree 45bd7d47c built on rust:1.100.0-trixie with rustc
    // 1.100.1 and clang 19.1.7 (deps round 2026-11-29, two builds each, the same hash; runs/2026-11-29-rust-1.100.1-pins.txt,
    // whose build context was the lane's work tree), rebuilt from a commit's archive with ffi-hashes.sh, no clang and the
    // toolchain pinned by digest, the same four values (wave-2 review fixes, runs/2026-11-30-pins-review-fixes.txt); before them the 3zh-core tree (group 1's pqz-core fixes; n2304-kmax4096 in
    // 2fe8f49e0, the other three in group 2, runs/2026-11-15-3zh-core-pins.txt); before them the three-key round tree (branch pqz-three-keys, PQZL v6,
    // PQZL_SPLIT_ID with R_TXS, PQZH v4; runs/2026-11-13-three-keys-pins.txt); before them the review 3w fix round tree (branch pqz-3w-fix, the S2+S3
    // commit b5ffca74; runs/2026-11-13-3w-pins.txt); before them the R0 review fix part b tree (branch pqz-r01, logs
    // runs/2026-10-26-r01b-ffi-<set>.txt) and one value for n2304-kmax4096 only (image 2.2.0-pqz4, 54c7c88e).
    public static ReadOnlySpan<byte> Input => [6, 0, 0, 0, 0];

    /// <summary>One call into the library (<see cref="PqzNative.Call"/>; a test passes a stub).</summary>
    public delegate int Precompile(ReadOnlySpan<byte> input, Span<byte> output);

    public static string Run() => Run(PqzNative.Call);

    public static string Run(Precompile call)
    {
        byte[] o = new byte[32];
        int st = call(Input, o);
        if (st != PqzNative.Ok) throw new InvalidOperationException($"OP_SELFTEST status {st}");
        return Convert.ToHexStringLower(o);
    }

    /// <summary>The start-up checks of the loaded library (<see cref="PqzStartupCheck"/>): its SHA-256 is the reviewed
    /// <paramref name="expectedSha256"/>, <c>OP_SELFTEST</c> is <see cref="ExpectedHash"/>, and <see cref="Probe(Precompile)"/>
    /// binds it to <see cref="PqzSetIds"/>, and op 15 answers <see cref="PqzSetIds.PoolSelftest"/> (<see cref="PoolProbe"/>). Returns (sha256, self-test); any failure throws.</summary>
    public static (string Sha256, string SelfTest) CheckLibrary(Precompile call, string expectedSha256 = ExpectedLibrarySha256)
    {
        string sha = CheckedLibrarySha256(expectedSha256);
        string st = Run(call);
        if (st != ExpectedHash) throw new InvalidOperationException($"OP_SELFTEST {st} != {ExpectedHash}");
        Probe(call);
        PoolProbe(call);
        return (sha, st);
    }

    /// <summary>PQP-0051 (pqz-pool L1 Task 27): the pool ids' probe, op 15 (the pool self-test, op 13 until the owner's
    /// numbering of 2026-12-08; it verifies a valid and an invalid pair under each pool id): its answer must be
    /// <see cref="PqzSetIds.PoolSelftest"/>; skipped at a set without a pool (R2-P-3).</summary>
    public static void PoolProbe(Precompile call)
    {
        string want = PqzSetIds.PoolSelftest; // a variable: the set's constant would make one branch unreachable (CS0162)
        if (want == "") return;
        string got = Verdict(call, [PqzSchedule.OpPoolSelftest, 0, 0, 0, 0]);
        if (got != want) throw new InvalidOperationException($"op {PqzSchedule.OpPoolSelftest} (the pool self-test) {got} != {want}");
    }

    /// <summary>core-l0 CPZ-1: <c>OP_SELFTEST</c> runs the library's R_REG vectors under the library's own ids, so it
    /// passes for a library of any id. The probe runs the set's R_REG vector (statement_register.json row 0, the
    /// REGISTER row of proof_&lt;sys&gt;.json: <c>PqzKeyVerifier</c>'s <c>PROBE_PQZL</c> / <c>PROBE_PQZH</c> input,
    /// compiled in by the csproj) as op 3 under <see cref="PqzSetIds"/>' ids, and requires <c>…01</c> for it and
    /// <c>…00</c> with the proof's middle byte flipped; the plugin's ids are then the library's.</summary>
    public static void Probe(Precompile call) => Probe(call, ProbeStatement);

    /// <param name="statement">the R_REG statement; its id word (bytes 32..63) is replaced by each id probed</param>
    public static void Probe(Precompile call, byte[] statement)
    {
        foreach ((string name, string id, byte[] proof) in PqzSetIds.PqzhId == ""
                     ? new[] { ("PQZL", PqzSetIds.PqzlId, ProbePqzl) }
                     : new[] { ("PQZL", PqzSetIds.PqzlId, ProbePqzl), ("PQZH", PqzSetIds.PqzhId, ProbePqzh) })
        {
            string valid = Verdict(call, ProbeInput(statement, id, proof, false)), flipped = Verdict(call, ProbeInput(statement, id, proof, true));
            if (valid != Accept || flipped != Reject)
                throw new InvalidOperationException($"R_REG probe under the plugin's {name} id {id}: {valid} for the set's vector, {flipped} with its proof flipped (want …01, …00)");
        }
    }

    private const string Accept = "0000000000000000000000000000000000000000000000000000000000000001", Reject = "0000000000000000000000000000000000000000000000000000000000000000";

    /// <summary><c>u8(3) ‖ be32(len(stmt)) ‖ stmt ‖ proof</c> (pqz_ffi.h), the statement under <paramref name="id"/>.</summary>
    public static byte[] ProbeInput(byte[] statement, string id, byte[] proof, bool flip)
    {
        byte[] b = new byte[5 + statement.Length + proof.Length];
        b[0] = 3;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(b.AsSpan(1), statement.Length);
        statement.CopyTo(b, 5);
        Convert.FromHexString(id).CopyTo(b, 5 + 32);
        proof.CopyTo(b, 5 + statement.Length);
        if (flip) b[5 + statement.Length + proof.Length / 2] ^= 1;
        return b;
    }

    private static string Verdict(Precompile call, byte[] input)
    {
        byte[] o = new byte[32];
        int st = call(input, o);
        return st == PqzNative.Ok ? Convert.ToHexStringLower(o) : $"status {st}";
    }

    public static readonly byte[] ProbeStatement = Resource("probe_stmt.hex"), ProbePqzl = Resource("probe_pqzl.hex"), ProbePqzh = Resource("probe_pqzh.hex");

    private static byte[] Resource(string name)
    {
        using Stream s = typeof(SelfTest).Assembly.GetManifestResourceStream(name) ?? throw new InvalidOperationException($"resource {name} missing");
        using StreamReader r = new(s);
        return Convert.FromHexString(r.ReadToEnd().Trim());
    }

    /// <summary>The SHA-256 of the bytes the plugin loads (<see cref="PqzNative.Image"/>, review F-10).</summary>
    public static string LibrarySha256() => Convert.ToHexStringLower(SHA256.HashData(PqzNative.Image));

    /// <summary>The library's SHA-256 if it equals <paramref name="expected"/>, else an exception (the plugin's
    /// <c>PQZ-REFUSE</c>).</summary>
    public static string CheckedLibrarySha256(string expected = ExpectedLibrarySha256)
    {
        string sha = LibrarySha256();
        if (sha != expected) throw new InvalidOperationException($"{PqzNative.LibraryPath} sha256 {sha} != the reviewed {expected}");
        return sha;
    }
}
