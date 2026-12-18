// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Numerics;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.Pqz;

/// <summary>
/// <c>FNDSA_MULTI</c> (CTR-PQZ-0052, 0053) at <see cref="PqzAddresses.FnDsaMulti"/>: a Falcon-512 aggregate through
/// <c>pqz_fndsa_multi</c>. Input <c>op ‖ be16 count ‖ message(32) ‖ keys 897·count ‖ proof</c>. The plugin reads
/// <c>op</c>, <c>count</c> and the length, no other byte: an input over <c>FNDSA_MULTI_MAX_INPUT</c> is a failed call
/// first, with no library call; <c>op = 1</c> with <c>1 ≤ count ≤ 1,024</c> and <c>lo(count) ≤ len ≤ hi(count)</c> pays
/// <c>row[k] + 3·⌈len/32⌉</c>, <c>k = max(3, ⌈log2 count⌉)</c>, and reaches the library; exactly the byte <c>0x02</c>
/// (<c>OP_SELFTEST</c>) pays <c>fndsaMultiSelftestGas</c> and reaches it; any other input is a miss, the smallest row
/// plus the length term and <c>…00</c> without a library call. Statuses, faults and the exit watchdog are
/// <see cref="PqzPrecompile.Guarded"/> and <see cref="PqzPrecompile.CallLibrary"/>.
/// </summary>
public sealed class FnDsaMultiPrecompile : IPrecompile<FnDsaMultiPrecompile>
{
    public static FnDsaMultiPrecompile Instance { get; } = new();
    public static Address Address => PqzAddresses.FnDsaMulti;
    public static string Name => "FNDSA_MULTI";

    public const byte OpVerify512 = 1, OpSelftest = 2;
    /// <summary>At most 1,024 records, <c>k</c> 3 to 10 (CTR-PQZ-0045, 0053; owner 2026-12-15: 1,024, was 512).</summary>
    public const int MaxCount = 1_024, MinK = 3, MaxK = 10;

    /// <summary>The bytes before the keys (<c>op ‖ count ‖ message</c>) and the per-record bytes (a key, 897, plus the
    /// frame's 40 per record); the frame's fixed part below the smallest body is 27 + 1.</summary>
    public const int Prefix = 35, PerRecord = 897 + 40, FrameMin = 27 + 1;

    /// <summary>The OP_SELFTEST word (CTR-PQZ-0052): <c>keccak256("scaas/fndsa-multi/selftest/v1" ‖ 01 ‖ 00)</c>.</summary>
    public const string SelftestDigest = "1cf845ca2dffe15900ab1b2e5c5a2eeb18efffc6304766a40278b1cb15af4306";

    public static long Lo(int count) => Prefix + (long)PerRecord * count + FrameMin;

    /// <summary><c>FNDSA_MULTI_MAX_INPUT − 937·(1,024 − count)</c>: the one exported limit.</summary>
    public static long Hi(int count) => PqzNative.FnDsaMultiMaxInput - (long)PerRecord * (MaxCount - count);

    public static int K(int count) => Math.Max(MinK, count <= 1 ? 0 : 32 - BitOperations.LeadingZeroCount((uint)(count - 1)));

    private static bool IsSelftest(ReadOnlySpan<byte> input) => input.Length == 1 && input[0] == OpSelftest;

    /// <summary>The row an <c>op 1</c> input pays, or null (a miss). Reads <c>input[0..3]</c> and the length only.</summary>
    private static long? Row(ReadOnlySpan<byte> input, PqzSchedule s)
    {
        if (input.Length < 3 || input[0] != OpVerify512) return null;
        int count = input[1] << 8 | input[2];
        if (count is < 1 or > MaxCount || input.Length < Lo(count) || input.Length > Hi(count)) return null;
        return s.FnDsaMultiGas(K(count));
    }

    public ulong BaseGasCost(IReleaseSpec releaseSpec) => 0UL;

    public ulong DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) =>
        Gas(inputData.Span, PqzReleaseSpec.ScheduleOf(releaseSpec));

    /// <summary>CTR-PQZ-0053; no schedule with the rows ⇒ <c>ulong.MaxValue</c> (fail closed).</summary>
    public static ulong Gas(ReadOnlySpan<byte> input, PqzSchedule? s)
    {
        if (s?.FnDsaMulti is null) return ulong.MaxValue;
        if (IsSelftest(input)) return (ulong)s.FnDsaMultiSelftestGas!.Value;
        return (ulong)((Row(input, s) ?? s.FnDsaMultiMinGas) + 3L * ((input.Length + 31L) / 32));
    }

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) =>
        Run(inputData.Span, PqzReleaseSpec.ScheduleOf(releaseSpec));

    public static Result<byte[]> Run(ReadOnlySpan<byte> input, PqzSchedule? s) => Run(input, s, PqzNative.FnDsaMultiCall);

    /// <summary><paramref name="call"/> is the tests' seam, as <see cref="PqzPrecompile.Run(ReadOnlySpan{byte}, PqzSchedule?, PqzPrecompile.CallFn)"/>'s.</summary>
    public static Result<byte[]> Run(ReadOnlySpan<byte> input, PqzSchedule? s, PqzPrecompile.CallFn call) =>
        PqzPrecompile.Guarded(input, s, call, RunUnguarded);

    private static Result<byte[]> RunUnguarded(ReadOnlySpan<byte> input, PqzSchedule? s, PqzPrecompile.CallFn call)
    {
        if (s?.FnDsaMulti is null) return Result<byte[]>.Fail("FNDSA_MULTI: no active schedule");
        // CTR-PQZ-0052: the limit first, for every op and count
        if (input.Length > PqzNative.FnDsaMultiMaxInput) return Result<byte[]>.Fail("FNDSA_MULTI: input over FNDSA_MULTI_MAX_INPUT");
        if (!IsSelftest(input) && Row(input, s) is null) return new byte[32];
        return PqzPrecompile.CallLibrary(input, 32, call);
    }

    /// <summary>Start-up (CTR-PQZ-0052): the library's limit, then <c>OP_SELFTEST</c> against <see cref="SelftestDigest"/>;
    /// any difference throws (the plugin's <c>PQZ-REFUSE</c>). Returns the word.</summary>
    public static string CheckSelftest(PqzPrecompile.CallFn call)
    {
        if (PqzNative.FnDsaMultiMaxInput < Lo(MaxCount)) throw new InvalidOperationException($"pqz_fndsa_multi_max_input() = {PqzNative.FnDsaMultiMaxInput}");
        byte[] w = new byte[32];
        int st = call([OpSelftest], w, out int written);
        string got = Convert.ToHexStringLower(w);
        if (st != PqzNative.Ok || written != 32 || got != SelftestDigest)
            throw new InvalidOperationException($"FNDSA_MULTI OP_SELFTEST: status {st}, {written} bytes, word {got} != {SelftestDigest}");
        return got;
    }
}
