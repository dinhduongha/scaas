// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Nethermind.Pqz;

/// <summary>Plan 2026-12-13-fndsa-multi-l01 Task 14 (CTR-PQZ-0053, 0054): the <c>FNDSA_MULTI</c> rows, selected by
/// <c>--fndsa-multi</c> alone. The calibration corpus (the crate's <c>fndsa-multi-vectors --corpus</c>: <c>k&lt;k&gt;/*.bin</c>,
/// 33 valid inputs at N = 2^k for each k = 3 to 9) is checked whole before any clock read: a missing k, fewer than 33
/// inputs, or an input whose header is not <c>op 1, count 2^k</c> refuses the run. Every input is answered once against
/// <c>…01</c> through <see cref="FnDsaMultiPrecompile.Run(ReadOnlySpan{byte}, PqzSchedule?)"/>; then per k
/// <c>t_k</c> = the p99 over n calls cycling over its 33 inputs (valid inputs only, no adversarial set, spec §9 item 12),
/// <c>row[k] = 1000·⌈6000·t_k / t_ecMul / 1000⌉</c>; the cold first call in fresh processes and the peak resident memory
/// over the timed calls are recorded, not priced. <c>fndsaMultiSelftestGas</c> = the smallest row (as D6's
/// <c>selftestGas</c>). The output is one schedule holding exactly those keys; the live rows are not touched.</summary>
static class FnDsaMultiCal
{
    internal const int PerK = 33;

    internal static SortedDictionary<int, List<byte[]>> Load(string dir)
    {
        SortedDictionary<int, List<byte[]>> c = [];
        for (int k = FnDsaMultiPrecompile.MinK; k <= FnDsaMultiPrecompile.MaxK; k++)
        {
            string d = Path.Combine(dir, $"k{k}");
            List<byte[]> x = Directory.Exists(d) ? [.. Directory.GetFiles(d, "*.bin").Order(StringComparer.Ordinal).Select(File.ReadAllBytes)] : [];
            if (x.Count < PerK) throw new InvalidOperationException($"fndsa-multi corpus {dir}: k = {k} holds {x.Count} inputs, not {PerK} (CTR-PQZ-0054)");
            if (x.FirstOrDefault(i => i.Length < 3 || i[0] != FnDsaMultiPrecompile.OpVerify512 || (i[1] << 8 | i[2]) != 1 << k) is { } bad)
                throw new InvalidOperationException($"fndsa-multi corpus {dir}: k = {k} holds an input that is not op 1 at count {1 << k} ({bad.Length} B)");
            c[k] = x;
        }
        return c;
    }

    /// <summary>The run's schedule: fixture rows (not prices) so every input is priced and reaches the library.</summary>
    internal static PqzSchedule Sched() => Cal.Sched([new JsonObject { ["op"] = 1, ["id"] = "0x" + new string('0', 64), ["stmtLen"] = 1, ["gas"] = 1 }], 1, 6500, 9000, multi: true);

    static readonly byte[] One = [.. new byte[31], 1];

    internal static bool Verifies(byte[] x, PqzSchedule s) => FnDsaMultiPrecompile.Run(x, s) is { IsSuccess: true } r && r.Data!.AsSpan().SequenceEqual(One);

    /// <summary>Every input once against <c>…01</c>, no clock; the count of wrong answers.</summary>
    internal static int Check(SortedDictionary<int, List<byte[]>> c, PqzSchedule s, Action<string> w)
    {
        int wrong = 0;
        foreach (var (k, x) in c)
        {
            int bad = x.Count(i => !Verifies(i, s));
            wrong += bad;
            w($"fndsa-multi k = {k}: {x.Count} inputs, {x.Min(i => i.Length):N0} to {x.Max(i => i.Length):N0} B, wrong {bad}");
        }
        return wrong;
    }

    /// <summary>The schedule form of the seven rows and the self-test price (the smallest row).</summary>
    internal static JsonObject Schedule(IReadOnlyDictionary<int, long> gas) => new()
    {
        ["timestamp"] = "0x0", // filled in by add-schedule.py
        ["fndsaMulti"] = new JsonArray([.. gas.OrderBy(kv => kv.Key).Select(kv => (JsonNode)new JsonObject { ["k"] = kv.Key, ["gas"] = kv.Value })]),
        ["fndsaMultiSelftestGas"] = gas.Values.Min(),
    };

    /// <summary>The timed pass; returns the schedule form.</summary>
    internal static JsonObject Time(SortedDictionary<int, List<byte[]>> c, PqzSchedule s, string corpusDir, int n, int cold, double tEc, Action<string> w)
    {
        w("| k | N | inputs | p50 ms | p95 ms | p99 ms (t_k) | gas | cold first call p99 ms | peak RSS MiB |");
        w("|---|---|---|---|---|---|---|---|---|");
        Dictionary<int, long> gas = [];
        foreach (var (k, x) in c)
        {
            List<double> t = [];
            double peak = Pool.PeakMiB(() => t = Cal.Time(x, n, i => Verifies(i, s)));
            double p99 = Cal.Pct(t, 0.99);
            gas[k] = Cal.GasOf(p99, tEc);
            List<double> coldMs = [];
            string self = Environment.ProcessPath!, dll = typeof(FnDsaMultiCal).Assembly.Location;
            for (int i = 0; i < cold; i++)
            {
                ProcessStartInfo psi = new(self, [dll, "fndsa-multi-cold", Path.Combine(corpusDir, $"k{k}", "long.bin")]) { RedirectStandardOutput = true };
                using Process p = Process.Start(psi)!;
                string o = p.StandardOutput.ReadToEnd();
                p.WaitForExit();
                if (p.ExitCode != 0) throw new InvalidOperationException($"fndsa-multi cold k = {k}: " + o);
                coldMs.Add(double.Parse(o.Trim(), System.Globalization.CultureInfo.InvariantCulture));
            }
            w($"| {k} | {1 << k} | {x.Count} | {Cal.F(Cal.Pct(t, 0.5))} | {Cal.F(Cal.Pct(t, 0.95))} | {Cal.F(p99)} | {gas[k]:N0} | {(cold > 0 ? Cal.F(Cal.Pct(coldMs, 0.99)) : "-")} | {peak:F1} |");
            if (p99 > 60) w($"NOTE k = {k}: t_k {Cal.F(p99)} ms > 60 ms (CTR-PQZ-0011): the build stops, the numbers go to the owner");
        }
        JsonObject sched = Schedule(gas);
        w($"fndsaMultiSelftestGas = the smallest row = {(long)sched["fndsaMultiSelftestGas"]!:N0}");
        return sched;
    }

    /// <summary>Child: one first call in a fresh process (the verifier's cold setup), its milliseconds.</summary>
    internal static int Cold(string file)
    {
        byte[] x = File.ReadAllBytes(file);
        PqzSchedule s = Sched();
        long t0 = Cal.Clock();
        bool ok = Verifies(x, s);
        Console.WriteLine(Cal.F(Cal.Ms(t0)));
        return ok ? 0 : 1;
    }
}
