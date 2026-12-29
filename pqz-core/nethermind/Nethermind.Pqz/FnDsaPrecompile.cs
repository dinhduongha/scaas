// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.Pqz;

/// <summary>Falcon (fndsa-precompile FP-2, FP-3's shell, FP-5): input <c>pk ‖ sig ‖ msg</c>, split at the fixed lengths of
/// the address's degree by the library's export <c>pqz_fndsa_verify</c> (<see cref="PqzNative.FnDsaVerify"/>), which
/// computes the verdict (falcon-rs, Rust); output always exactly 32 bytes, the word 1 iff the export answers verdict 1,
/// else the word 0 (an input shorter than <c>PK + SIG</c> is verdict 0 there); never a revert. Gas = the schedule's
/// <c>fndsa512Gas</c> / <c>fndsa1024Gas</c> + 64·⌈max(0, L − PK − SIG)/32⌉ (<see cref="Gas"/>: Falcon's own measured charge
/// per message word, <see cref="WordGas"/>, owner 2026-12-09; ML-DSA's <see cref="MlDsa.Gas"/> keeps its 6). The shell
/// adds no cryptography: it maps verdict 0 and 1 to the word; any other status (the fault status included) and any
/// exception in the shell are a fault of this node (<see cref="PqzPrecompile.NodeFault(string, Exception, ReadOnlySpan{byte})"/>):
/// no word, exit 120 or the exit watchdog's abort (CTR-PQZ-0010, "Termination is bounded"). The whole operation, the
/// output allocation included, is inside that boundary.</summary>
public static class FnDsa
{
    public const int Pk512 = 897, Sig512 = 666, Pk1024 = 1793, Sig1024 = 1280;
    public const uint Logn512 = 9, Logn1024 = 10;

    /// <summary>FP-2 (revision 10, owner 2026-12-09): Falcon's charge per message word, a measured constant of the
    /// precompile, the same for both degrees, not a schedule key (HashToPoint's SHAKE256 absorb of <c>salt ‖ msg</c>).</summary>
    public const long WordGas = 64;

    /// <summary>FP-2: the key's price + <see cref="WordGas"/> per started 32-byte word after <c>PK + SIG</c>.</summary>
    public static long Gas(int len, int pk, int sig, long price) => price + WordGas * ((Math.Max(0, len - pk - sig) + 31L) / 32);

    /// <summary>The export's status for <c>(logn, input)</c>: <see cref="PqzNative.FnDsaVerify"/>, or a test's stand-in
    /// (the managed seam).</summary>
    public delegate int StatusFn(uint logn, ReadOnlySpan<byte> input);

    /// <summary>Verdict 0 ⇒ the word 0, verdict 1 ⇒ the word 1; any other status (fault or illegal) throws: never a word.</summary>
    public static byte[] Word(int status) => status switch
    {
        PqzNative.FnDsaVerdict0 => new byte[32],
        PqzNative.FnDsaVerdict1 => [.. new byte[31], 1],
        _ => throw new InvalidOperationException($"pqz_fndsa_verify status {status}: not a verdict"),
    };

    public static byte[] Verify(uint logn, ReadOnlySpan<byte> input) => Verify(logn, input, PqzNative.FnDsaVerify);

    /// <summary><paramref name="status"/> is the seam the tests use for a fault or an illegal status.</summary>
    public static byte[] Verify(uint logn, ReadOnlySpan<byte> input, StatusFn status)
    {
        try
        {
            return Word(status(logn, input));
        }
        catch (Exception e)
        {
            PqzPrecompile.NodeFault($"FNDSA logn {logn} ", e, input);
            throw; // not reached (NodeFault exits); never a word
        }
    }
}

/// <summary>Falcon-512 (FP-2) at <see cref="PqzAddresses.FnDsa512"/>. Its key <c>fndsa512Gas</c> is optional per schedule
/// (FP-4): a schedule without it leaves the address out of the precompile set (<see cref="PqzReleaseSpec"/>) and prices it
/// as no schedule does (<c>ulong.MaxValue</c>).</summary>
public sealed class FnDsa512Precompile : IPrecompile<FnDsa512Precompile>
{
    public static FnDsa512Precompile Instance { get; } = new();
    public static Address Address => PqzAddresses.FnDsa512;
    public static string Name => "FNDSA512";
    public ulong BaseGasCost(IReleaseSpec releaseSpec) => 0UL;

    public ulong DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) =>
        PqzReleaseSpec.ScheduleOf(releaseSpec) is { FnDsa512Gas: { } g } ? (ulong)FnDsa.Gas(inputData.Length, FnDsa.Pk512, FnDsa.Sig512, g) : ulong.MaxValue;

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) => FnDsa.Verify(FnDsa.Logn512, inputData.Span);
}

/// <summary>Falcon-1024 (FP-2) at <see cref="PqzAddresses.FnDsa1024"/>, under the optional key <c>fndsa1024Gas</c> as
/// <see cref="FnDsa512Precompile"/>.</summary>
public sealed class FnDsa1024Precompile : IPrecompile<FnDsa1024Precompile>
{
    public static FnDsa1024Precompile Instance { get; } = new();
    public static Address Address => PqzAddresses.FnDsa1024;
    public static string Name => "FNDSA1024";
    public ulong BaseGasCost(IReleaseSpec releaseSpec) => 0UL;

    public ulong DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) =>
        PqzReleaseSpec.ScheduleOf(releaseSpec) is { FnDsa1024Gas: { } g } ? (ulong)FnDsa.Gas(inputData.Length, FnDsa.Pk1024, FnDsa.Sig1024, g) : ulong.MaxValue;

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) => FnDsa.Verify(FnDsa.Logn1024, inputData.Span);
}
