// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>Plan 2026-12-13-fndsa-multi-l01 Task 14: <c>Calibrate</c>'s <c>FNDSA_MULTI</c> rows. The corpus check
/// (33 inputs at N = 2^k for each k = 3 to 9, else refused before any clock read or file) and the output in the
/// schedule's form, which the plugin parses. No timing here.</summary>
public class FnDsaMultiCalibrateTests
{
    /// <summary>A corpus of header-only inputs (the check reads op, count and the file count; the timing would refuse
    /// them as unverified).</summary>
    private static string Corpus(Action<string>? edit = null)
    {
        string d = Path.Combine(Path.GetTempPath(), "fndsa-multi-cal-" + Guid.NewGuid().ToString("N"));
        for (int k = 3; k <= 10; k++)
        {
            Directory.CreateDirectory(Path.Combine(d, $"k{k}"));
            for (int i = 0; i < 33; i++)
                File.WriteAllBytes(Path.Combine(d, $"k{k}", i == 32 ? "long.bin" : $"{i:00}.bin"), [1, (byte)((1 << k) >> 8), (byte)(1 << k)]);
        }
        edit?.Invoke(d);
        return d;
    }

    [Test]
    public void FnDsaMulti_corpus_refused_unless_33_inputs_at_each_k()
    {
        string full = Corpus();
        try
        {
            Assert.That(FnDsaMultiCal.Load(full).Select(kv => (kv.Key, kv.Value.Count)), Is.EqualTo(Enumerable.Range(3, 8).Select(k => (k, 33))), "the full corpus (control)");
        }
        finally { Directory.Delete(full, true); }
        var cases = new (string Name, Action<string> Edit, string Want)[]
        {
            ("k 9 missing", d => Directory.Delete(Path.Combine(d, "k9"), true), "k = 9"),
            // Task 20: a corpus generated up to k = 9 only (the generator before Task 19), and k = 10 one input short
            ("k 10 missing", d => Directory.Delete(Path.Combine(d, "k10"), true), "k = 10"),
            ("32 inputs at k 10", d => File.Delete(Path.Combine(d, "k10", "long.bin")), "k = 10"),
            ("a count of 1,023 at k 10", d => File.WriteAllBytes(Path.Combine(d, "k10", "00.bin"), [1, 3, 255]), "k = 10"),
            ("32 inputs at k 5", d => File.Delete(Path.Combine(d, "k5", "long.bin")), "k = 5"),
            ("a count of 2^k - 1 at k 4", d => File.WriteAllBytes(Path.Combine(d, "k4", "00.bin"), [1, 0, 15]), "k = 4"),
            ("op 2 at k 3", d => File.WriteAllBytes(Path.Combine(d, "k3", "00.bin"), [2, 0, 8]), "k = 3"),
        };
        foreach (var (name, edit, want) in cases)
        {
            string d = Corpus(edit);
            try
            {
                Exception? e = Assert.Throws<InvalidOperationException>(() => FnDsaMultiCal.Load(d), name);
                Assert.That(e!.Message, Does.Contain(want), name);
            }
            finally { Directory.Delete(d, true); }
        }
    }

    /// <summary>An incomplete corpus ends the selected run with rc 2, before any clock read and with no file written.</summary>
    [Test]
    public void FnDsaMulti_selected_run_refuses_an_incomplete_corpus_before_any_clock()
    {
        string d = Corpus(d => Directory.Delete(Path.Combine(d, "k7"), true)), o = d + "-out";
        Func<long> clock = Cal.Clock;
        Cal.Clock = () => throw new InvalidOperationException("a clock read");
        try
        {
            Assert.That(Cal.Exec(["run", "x", "x", "x", o, "--label", "t", "--fndsa-multi", "--fndsa-multi-corpus", d]), Is.EqualTo(2));
            Assert.That(Directory.Exists(o) && Directory.EnumerateFileSystemEntries(o).Any(), Is.False, "no file written");
        }
        finally
        {
            Cal.Clock = clock;
            Directory.Delete(d, true);
            if (Directory.Exists(o)) Directory.Delete(o, true);
        }
    }

    /// <summary>CTR-PQZ-0053 (review B-2): a <c>t_k</c> above the 60 ms row limit stops the run: a non-zero return, no
    /// schedule file, the figure in the text output; at the limit and below, the file and 0. Injected durations: no
    /// clock read.</summary>
    [Test]
    public void FnDsaMulti_t_k_over_the_row_limit_stops_the_run()
    {
        Dictionary<int, long> gas = Enumerable.Range(3, 8).ToDictionary(k => k, k => 1000L * k);
        Func<long> clock = Cal.Clock;
        Cal.Clock = () => throw new InvalidOperationException("a clock read");
        try
        {
            foreach (var (name, t6, written) in new (string, double, bool)[] { ("all below", 59.0, true), ("k 6 at the limit", 60.0, true), ("k 6 just above", 60.001, false) })
            {
                SortedDictionary<int, double> tk = new(Enumerable.Range(3, 8).ToDictionary(k => k, k => k == 6 ? t6 : 10.0));
                string o = Path.Combine(Path.GetTempPath(), "fndsa-multi-cal-out-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(o);
                List<string> lines = [];
                try
                {
                    int rc = FnDsaMultiCal.Write(tk, FnDsaMultiCal.Schedule(gas), o, "t", lines.Add);
                    Assert.That((rc == 0, File.Exists(Path.Combine(o, "t-engine-pqz.json"))), Is.EqualTo((written, written)), $"{name}: (rc 0, schedule file)");
                    if (!written) Assert.That(lines, Has.Some.Contains("k = 6").And.Contains("60.001"), $"{name}: the figure in the text output");
                }
                finally { Directory.Delete(o, true); }
            }
        }
        finally { Cal.Clock = clock; }
    }

    /// <summary>Spec §9 item 21 (Task 20): a pass whose <c>row[10]</c> is at or above 8,000,000, the test fixtures'
    /// placeholder, writes no schedule file (the stop of a <c>t_k</c> above 60 ms: return 3, the table kept). Made-up
    /// times, no clock read: <c>t_ecMul</c> 0.016 ms and <c>t_10</c> 21.332 ms give exactly 8,000,000 and no file;
    /// 21.329 ms gives 7,999,000 and the file.</summary>
    [Test]
    public void FnDsaMulti_row_10_at_the_placeholder_writes_no_schedule()
    {
        Func<long> clock = Cal.Clock;
        Cal.Clock = () => throw new InvalidOperationException("a clock read");
        try
        {
            foreach (var (t10, row, written) in new (double, long, bool)[] { (21.329, 7_999_000, true), (21.332, 8_000_000, false) })
            {
                SortedDictionary<int, double> tk = new(Enumerable.Range(3, 8).ToDictionary(k => k, k => k == 10 ? t10 : 10.0));
                Dictionary<int, long> gas = tk.ToDictionary(kv => kv.Key, kv => Cal.GasOf(kv.Value, 0.016));
                Assert.That(gas[10], Is.EqualTo(row), $"t_10 {t10} ms: row[10]");
                string o = Path.Combine(Path.GetTempPath(), "fndsa-multi-cal-out-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(o);
                List<string> lines = [];
                try
                {
                    int rc = FnDsaMultiCal.Write(tk, FnDsaMultiCal.Schedule(gas), o, "t", lines.Add);
                    Assert.That((rc, File.Exists(Path.Combine(o, "t-engine-pqz.json"))), Is.EqualTo((written ? 0 : 3, written)), $"t_10 {t10} ms: (rc, schedule file)");
                    if (!written) Assert.That(lines, Has.Some.Contains("k = 10").And.Contains("8,000,000"), "the figure in the text output");
                }
                finally { Directory.Delete(o, true); }
            }
        }
        finally { Cal.Clock = clock; }
    }

    /// <summary>The output: one schedule holding exactly the eight rows and the self-test price (the smallest row, as
    /// D6's <c>selftestGas</c>), which the plugin's strict parser takes.</summary>
    [Test]
    public void FnDsaMulti_output_is_the_schedule_form()
    {
        Dictionary<int, long> gas = new() { [3] = 7000, [4] = 5000, [5] = 3000, [6] = 2000, [7] = 4000, [8] = 6000, [9] = 8000, [10] = 9000 };
        JsonObject s = FnDsaMultiCal.Schedule(gas);
        Assert.That(s.Select(kv => kv.Key).Order(), Is.EqualTo(new[] { "fndsaMulti", "fndsaMultiSelftestGas", "timestamp" }));
        Assert.That((long)s["fndsaMultiSelftestGas"]!, Is.EqualTo(2000));
        Assert.That(s["fndsaMulti"]!.AsArray().Select(r => ((int)r!["k"]!, (long)r["gas"]!)), Is.EqualTo(gas.OrderBy(kv => kv.Key).Select(kv => (kv.Key, kv.Value))));
        JsonObject full = SpecTests.Schedule(1_000_000);
        full["fndsaMulti"] = s["fndsaMulti"]!.DeepClone();
        full["fndsaMultiSelftestGas"] = s["fndsaMultiSelftestGas"]!.DeepClone();
        PqzSchedule p = PqzReleaseSpec.ScheduleOf(SpecTests.Provider(SpecTests.WithPqz(full)).GetSpec(new Nethermind.Core.Specs.ForkActivation(10_000, 2_000_000)))!;
        Assert.That((p.FnDsaMultiGas(3), p.FnDsaMultiGas(9), p.FnDsaMultiGas(10), p.FnDsaMultiMinGas, p.FnDsaMultiSelftestGas), Is.EqualTo((7000L, 8000L, 9000L, 2000L, (long?)2000)));
    }

    /// <summary>Task 23's first pass stopped before any clock read: the run's fixture schedule held the seven rows of k = 3
    /// to 9 while the plugin asks for every k up to <see cref="FnDsaMultiPrecompile.MaxK"/> (a reader of the row count
    /// Task 20 missed). The run's schedule validates and holds one row per k, each priced so every input reaches the
    /// library.</summary>
    [Test]
    public void FnDsaMulti_run_schedule_holds_a_row_for_every_k()
    {
        PqzSchedule s = FnDsaMultiCal.Sched();
        Assert.That(s.FnDsaMulti!.Select(r => r.K),
            Is.EqualTo(Enumerable.Range(FnDsaMultiPrecompile.MinK, FnDsaMultiPrecompile.MaxK - FnDsaMultiPrecompile.MinK + 1)));
        Assert.That(s.FnDsaMultiGas(FnDsaMultiPrecompile.MaxK), Is.GreaterThan(0));
    }
}
