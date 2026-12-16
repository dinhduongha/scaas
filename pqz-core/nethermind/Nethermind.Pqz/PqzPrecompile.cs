using System;
using System.Threading;
using Nethermind.Core;
using Nethermind.Core.Crypto;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;
using Nethermind.Logging;

namespace Nethermind.Pqz;

/// <summary>
/// The one <c>PQZ</c> precompile (pq-zero-knowledge.md §9.1, CTR-PQZ-0010) at <see cref="PqzAddresses.Pqz"/>: both proof systems
/// through <c>pqz_precompile</c>. Gas (P6f D6) = the active schedule's row (op, id, stmtLen) + 3·⌈len/32⌉, a miss at
/// the smallest row (and <c>…00</c> without calling pqz-ffi: the rows are the allowlist), op 6 at the fixed
/// <c>selftestGas</c>, op 15 (PQP-0051; the pool self-test, op 13 until the owner's numbering of 2026-12-08) at
/// <c>poolSelftestGas</c> under a schedule with the complete pool row set (<see cref="PqzSchedule.PoolComplete"/>), else
/// a miss; op 13 (PQP-0054, the Merkle hash) at the fixed price its first three bytes select under such a schedule
/// (<see cref="PqzSchedule.MerkleGas"/>, no length term), else a miss. The library is called through its counted entry
/// and the call returns exactly the bytes it reports written: 32 for a word or a refusal, 64, 128 or 2,048 for an op 13
/// result. Statuses (D4): 0 ⇒ those bytes; 1 ⇒ failed call (all gas); 3 ⇒ <c>…00</c> + Warn
/// <c>PQZ-INPUT-PANIC</c>; anything else (5, a capacity below the result, the plugin's own error, included) ⇒
/// <c>PQZ-NODE-FAULT</c> and exit 120 (never a verdict, no partial result).
/// </summary>
public sealed class PqzPrecompile : IPrecompile<PqzPrecompile>
{
    public static PqzPrecompile Instance { get; } = new();
    public static Address Address => PqzAddresses.Pqz;
    public static string Name => "PQZ";

    public static ILogger Log { get; set; } = LimboLogs.Instance.GetClassLogger<PqzPrecompile>();

    private static long _ffiCalls;
    /// <summary>Calls that reached pqz-ffi (tests: a miss must not).</summary>
    public static long FfiCalls => Interlocked.Read(ref _ffiCalls);

    public ulong BaseGasCost(IReleaseSpec releaseSpec) => 0UL;

    public ulong DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) =>
        Gas(inputData.Span, PqzReleaseSpec.ScheduleOf(releaseSpec));

    /// <summary>D6; a function of the bytes only. No schedule ⇒ ulong.MaxValue (out of gas: fail closed; Nethermind 2.x
    /// prices precompiles in ulong).</summary>
    public static ulong Gas(ReadOnlySpan<byte> input, PqzSchedule? s)
    {
        if (s is null) return ulong.MaxValue;
        if (input.Length > 0 && input[0] == 6) return (ulong)s.SelftestGas;
        // PQP-0051: op 15 at its fixed price only under a schedule with the complete pool row set, a wrong input included;
        // otherwise a miss (no row has op 15)
        if (input.Length > 0 && input[0] == PqzSchedule.OpPoolSelftest && s.PoolComplete) return (ulong)s.PoolSelftestGas!.Value;
        // PQP-0054: op 13's selected price, charged once, no length term; otherwise a miss (no row has op 13)
        if (s.MerkleGas(input) is { } merkle) return (ulong)merkle;
        return (ulong)((s.RowGas(input) ?? s.MinGas) + 3L * ((input.Length + 31L) / 32));
    }

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) =>
        Run(inputData.Span, PqzReleaseSpec.ScheduleOf(releaseSpec));

    /// <summary>A managed exception on this path (outside the library's statuses: loading or binding the library, the
    /// log line) is a fault of this node (D4, review 3w T-16): <see cref="NodeFault(string, Exception, ReadOnlySpan{byte})"/>,
    /// never Nethermind's failed call. <see cref="DllNotFoundException"/> stays Nethermind's own exit 110.</summary>
    public static Result<byte[]> Run(ReadOnlySpan<byte> input, PqzSchedule? s) => Run(input, s, PqzNative.CallBytes);

    /// <summary>The library call (<see cref="PqzNative.CallBytes"/>: the status, and the bytes written to
    /// <paramref name="output"/>, whose length is the capacity); a seam for the fault-boundary tests, as
    /// <see cref="MlDsa.VerifyFn"/>.</summary>
    public delegate int CallFn(ReadOnlySpan<byte> input, Span<byte> output, out int written);

    /// <summary><paramref name="call"/> is the seam the tests use to raise an exception inside the boundary.</summary>
    public static Result<byte[]> Run(ReadOnlySpan<byte> input, PqzSchedule? s, CallFn call) => Guarded(input, s, call, RunUnguarded);

    /// <summary>A precompile's body inside <see cref="Guarded"/>: its own refusals and misses, then
    /// <see cref="CallLibrary"/>.</summary>
    public delegate Result<byte[]> Body(ReadOnlySpan<byte> input, PqzSchedule? s, CallFn call);

    /// <summary>The fault boundary of every precompile over a pqz-ffi export (PQZ and <c>FNDSA_MULTI</c>, CTR-PQZ-0052:
    /// "the PQZ precompile's, unchanged").</summary>
    public static Result<byte[]> Guarded(ReadOnlySpan<byte> input, PqzSchedule? s, CallFn call, Body body)
    {
        try
        {
            return body(input, s, call);
        }
        catch (Exception e) when (e is not DllNotFoundException)
        {
            NodeFault("", e, input); // the cause is built inside the fault boundary (review 3w-delta U3h-2)
            throw; // not reached (NodeFault exits)
        }
    }

    private static Result<byte[]> RunUnguarded(ReadOnlySpan<byte> input, PqzSchedule? s, CallFn call)
    {
        if (s is null) return Result<byte[]>.Fail("PQZ: no active schedule");
        if (input.Length > PqzNative.MaxInput) return Result<byte[]>.Fail("PQZ: input over MAX_INPUT");
        bool selftest = input.Length > 0 && (input[0] == 6 || (input[0] == PqzSchedule.OpPoolSelftest && s.PoolComplete));
        bool merkle = s.MerkleGas(input) is not null;
        if (!selftest && !merkle && s.RowGas(input) is null) return new byte[32];
        return CallLibrary(input, merkle ? PqzNative.MaxOutput : 32, call);
    }

    /// <summary>One counted library call (<see cref="FfiCalls"/>) and the status mapping of D4, shared by PQZ and
    /// <c>FNDSA_MULTI</c>: 0 ⇒ exactly the bytes written; 1 ⇒ failed call; 3 ⇒ <c>…00</c> + <c>PQZ-INPUT-PANIC</c>; any
    /// other ⇒ <see cref="NodeFault(int, ReadOnlySpan{byte})"/>. Called inside <see cref="Guarded"/> only.</summary>
    public static Result<byte[]> CallLibrary(ReadOnlySpan<byte> input, int capacity, CallFn call)
    {
        byte[] output = new byte[capacity];
        Interlocked.Increment(ref _ffiCalls);
        int status = call(input, output, out int written);
        switch (status)
        {
            case PqzNative.Ok:
                // exactly the bytes the library reports (PQP-0054: a refused PATH is 32 bytes, never the buffer)
                if (written is <= 0 || written > output.Length) throw new InvalidOperationException($"the library reports {written} bytes written of a {output.Length}-byte capacity");
                return written == output.Length ? output : output[..written];
            case PqzNative.Revert:
                return Result<byte[]>.Fail("PQZ: input over MAX_INPUT");
            case PqzNative.InputPanic:
                WarnPanic(input);
                return new byte[32];
            default:
                NodeFault(status, input);
                return Result<byte[]>.Fail("unreachable");
        }
    }

    /// <summary>The input-panic warning, best effort (3zh Fable F-6, as <c>MlDsa.WarnCrypto</c>): a logger that throws is
    /// swallowed, so the word stays <c>…00</c> on every node (it does not depend on the log).</summary>
    private static void WarnPanic(ReadOnlySpan<byte> input)
    {
        try
        {
            if (Log.IsWarn) Log.Warn($"PQZ-INPUT-PANIC keccak={Keccak.Compute(input)} len={input.Length}: a caught panic in the decoder / verifier (input-caused): …00");
        }
        catch
        {
            // the word is …00 regardless
        }
    }

    /// <summary>D4: a fault of this node is never a verdict; stop the process (the block is never sealed or imported,
    /// nothing is marked invalid; a restart re-processes). The same exit path Nethermind takes for a missing
    /// precompile library (110), here 120.</summary>
    public static void NodeFault(int status, ReadOnlySpan<byte> input) => Fault(null, null, status, input);

    /// <summary>D4 for a managed exception in a PQZ or ML-DSA call; <paramref name="where"/> prefixes the cause
    /// (<c>e.GetType().Name: e.Message</c>), which is built here, inside the boundary.</summary>
    public static void NodeFault(string where, Exception e, ReadOnlySpan<byte> input) => Fault(where, e, 0, input);

    /// <summary>The fixed line written when building or writing the <c>PQZ-NODE-FAULT</c> diagnostic itself failed.</summary>
    public const string FallbackLine = "PQZ-NODE-FAULT (the diagnostic failed): a fault of this node, not of the input; exit 120";

    /// <summary>Review 3w-delta U3h-2 (owner 2026-11-15): the exit watchdog starts first (3zh Fable F-1: a diagnostic that
    /// blocks cannot keep the process alive); then the cause, the line (Keccak of the input), stderr and the logger are
    /// inside a <c>try</c>; any exception there is caught, the fixed <see cref="FallbackLine"/> is tried once, and
    /// <see cref="ExitNow"/> runs from the <c>finally</c>.</summary>
    private static void Fault(string? where, Exception? e, int status, ReadOnlySpan<byte> input)
    {
        StartWatchdog();
        try
        {
            string cause = e is null ? $"status={status}" : $"{where}{e.GetType().Name}: {e.Message}";
            string msg = $"PQZ-NODE-FAULT {cause} keccak={Keccak.Compute(input)} len={input.Length}: a fault of this node, not of the input; exit 120";
            Console.Error.WriteLine(msg);
            Console.Error.Flush();
            if (Log.IsError) Log.Error(msg);
        }
        catch
        {
            try
            {
                Console.Error.WriteLine(FallbackLine);
                Console.Error.Flush();
            }
            catch
            {
                // nothing left to report through: terminate anyway
            }
        }
        finally
        {
            ExitNow();
        }
    }

    /// <summary>The exit watchdog's default bound (ms).</summary>
    public const int DefaultExitWatchdogMs = 10_000;

    /// <summary>The environment variable that overrides the bound (ms, 1 .. 600,000; 3zh Fable F-7); anything else keeps
    /// the default. Local to the node, consensus-irrelevant (it only decides when a stopping process is aborted).</summary>
    public const string ExitWatchdogEnv = "PQZ_EXIT_WATCHDOG_MS";

    /// <summary>The exit watchdog's bound: the dedicated thread calls <see cref="Environment.FailFast(string)"/> if the
    /// process still runs this long after the fault began (a diagnostic or a ProcessExit handler blocked).</summary>
    public static readonly int ExitWatchdogMs = int.TryParse(Environment.GetEnvironmentVariable(ExitWatchdogEnv), out int ms) && ms is > 0 and <= 600_000 ? ms : DefaultExitWatchdogMs;

    /// <summary>The watchdog's FailFast message.</summary>
    public const string WatchdogLine = "PQZ-NODE-FAULT exit watchdog: the process did not exit within the bound after exit 120; FailFast";

    /// <summary>Review 3w-delta U3h-2 + T-20 (owner 2026-11-15, the exit watchdog): a dedicated background thread
    /// (<c>pqz-exit-watchdog</c>, not the thread pool) that sleeps <see cref="ExitWatchdogMs"/>, then FailFast. Its
    /// FailFast ends the process with the runtime's abort status, not 120. A thread that cannot start is skipped.</summary>
    private static void StartWatchdog()
    {
        try
        {
            Thread w = new(() =>
            {
                Thread.Sleep(ExitWatchdogMs);
                Environment.FailFast(WatchdogLine);
            })
            { IsBackground = true, Name = "pqz-exit-watchdog" };
            w.Start();
        }
        catch
        {
            // no watchdog thread: Exit still runs
        }
    }

    /// <summary><c>Environment.Exit(120)</c>; should Exit return or throw, FailFast at once. Never returns.</summary>
    private static void ExitNow()
    {
        try
        {
            Environment.Exit(ExitCode);
        }
        finally
        {
            Environment.FailFast("PQZ-NODE-FAULT: Environment.Exit returned; FailFast");
        }
    }

    /// <summary>The watchdog, then exit 120 (<see cref="StartWatchdog"/>, <see cref="ExitNow"/>). Never returns.</summary>
    public static void Terminate()
    {
        StartWatchdog();
        ExitNow();
    }

    public const int ExitCode = 120;
}
