// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Specs.ChainSpecStyle;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>CTR-PQZ-0052, 0053 (plan 2026-12-13-fndsa-multi-l01 Task 13): <c>FNDSA_MULTI</c> over the real library: the
/// vectors, the price from <c>op</c>, <c>count</c> and the length only, the misses, the limit, strict parsing, the start-up
/// compare. The expected prices are computed here from the spec's formula, not by the plugin's code.</summary>
public class FnDsaMultiTests
{
    private const ulong T1 = 1_000_000, T2 = 2_000_000;

    /// <summary>Fixture values (no price exists before the owner's run): pairwise distinct, the smallest at k = 6, so
    /// a miss priced at the first or the last row shows.</summary>
    private static readonly Dictionary<int, long> RowGas = new() { [3] = 1_007_000, [4] = 1_005_000, [5] = 1_003_000, [6] = 1_000_000, [7] = 1_002_000, [8] = 1_004_000, [9] = 1_006_000, [10] = 1_008_000 };
    private const long SelftestGas = 4_321, MinRow = 1_000_000;

    /// <summary>The spec's bounds, written out: the prefix, 897 per key, the frame's 27 + 40 per record, then 1 to
    /// MAX_BODY = 68,604 body bytes (at most 1,024 records, Task 18; was 68,438 and a limit of 548,244 at 512).</summary>
    private const int MaxBody = 68_604, MaxInput = 1_028_154;
    private static long Lo(int c) => 35 + 897L * c + 27 + 40L * c + 1;
    private static long Hi(int c) => 35 + 897L * c + 27 + 40L * c + MaxBody;

    private static int KOf(int c)
    {
        int k = 3;
        while ((1 << k) < c) k++;
        return k;
    }

    private static long Words(int len) => 3L * ((len + 31L) / 32);

    /// <summary>CTR-PQZ-0053 from the header and the length.</summary>
    private static ulong Expected(byte[] i)
    {
        if (i.Length == 1 && i[0] == 2) return SelftestGas;
        if (i.Length >= 3 && i[0] == 1)
        {
            int c = i[1] << 8 | i[2];
            if (c is >= 1 and <= 1_024 && i.Length >= Lo(c) && i.Length <= Hi(c)) return (ulong)(RowGas[KOf(c)] + Words(i.Length));
        }
        return (ulong)(MinRow + Words(i.Length));
    }

    private static JsonArray Rows(IEnumerable<KeyValuePair<int, long>> rows) => [.. rows.Select(r => (JsonNode)new JsonObject { ["k"] = r.Key, ["gas"] = r.Value })];

    private static JsonObject WithMulti(JsonObject s, JsonArray? rows = null, long? selftest = SelftestGas)
    {
        s["fndsaMulti"] = rows ?? Rows(RowGas);
        if (selftest is { } g) s["fndsaMultiSelftestGas"] = g;
        return s;
    }

    private static IReleaseSpec Spec(params JsonObject[] schedules) =>
        SpecTests.Provider(SpecTests.WithPqz(schedules)).GetSpec(new ForkActivation(10_000, T2));

    private static PqzSchedule Schedule() => PqzReleaseSpec.ScheduleOf(Spec(WithMulti(SpecTests.Schedule(T1))))!;

    public sealed record Vector(string Id, string? Control, int Count, int Expect, byte[] Input);

    private static List<Vector> Vectors(string part) =>
        JsonNode.Parse(File.ReadAllText(Repo.Path_("smartcontracts", "vectors", "fndsa-multi", "vectors.json")))![part]!.AsArray()
            .Select(r =>
            {
                byte[] input = Hex.B((string)r!["input"]!);
                return new Vector((string)r["id"]!, (string?)r["control"], input[1] << 8 | input[2], (int)r["expect"]!, input);
            }).ToList();

    private static byte[] Word(int b) => [.. new byte[31], (byte)b];

    /// <summary>One run: the word (never a failed call within the limit) and whether it reached the library.</summary>
    private static (byte[] Word, bool Called) Run(PqzSchedule s, byte[] input)
    {
        long before = PqzPrecompile.FfiCalls;
        Result<byte[]> r = FnDsaMultiPrecompile.Run(input, s);
        Assert.That(r.IsSuccess, $"len {input.Length}: never a failed call within the limit ({r.Error})");
        Assert.That(r.Data!.Length, Is.EqualTo(32));
        return (r.Data!, PqzPrecompile.FfiCalls != before);
    }

    private static byte[] Header(int len, int count, byte op = 1)
    {
        byte[] b = new byte[len];
        if (len > 0) b[0] = op;
        if (len > 2) (b[1], b[2]) = ((byte)(count >> 8), (byte)count);
        return b;
    }

    /// <summary>Every known answer is <c>…01</c>, every negative row its word, each through the library; the
    /// <c>BAD_COUNT</c> rows (count 0, 1,025) are misses and do not reach it. Plan Task 19 wrote the N = 513 row and the
    /// count 1,025 negative here; Task 20 raised the plugin's cap to 1,024.</summary>
    [Test]
    public void FnDsaMulti_vectors_and_negatives_through_plugin()
    {
        PqzSchedule s = Schedule();
        List<Vector> kat = Vectors("kat"), neg = Vectors("negative");
        Assert.That(kat.Select(v => v.Count), Is.EqualTo(new[] { 1, 8, 9, 64, 513 }));
        Assert.That(neg, Has.Count.EqualTo(16));
        Assert.That(neg.Single(v => v.Id == "neg-count-1025").Count, Is.EqualTo(1_025));
        foreach (Vector v in kat.Concat(neg))
        {
            var (w, called) = Run(s, v.Input);
            Assert.That(w, Is.EqualTo(Word(v.Expect)), v.Id);
            Assert.That(called, Is.EqualTo(v.Count is >= 1 and <= 1_024), $"{v.Id}: reaches the library iff it is priced");
        }
    }

    /// <summary>The price reads <c>op</c>, <c>count</c> and the length only: each negative row equal to its control in
    /// those three costs the control's price (a bad key, a bad frame and a false proof among them); each that changes one
    /// costs the formula at its own header and length.</summary>
    [Test]
    public void FnDsaMulti_gas_reads_op_count_and_length_only()
    {
        PqzSchedule s = Schedule();
        Dictionary<string, Vector> kat = Vectors("kat").ToDictionary(v => v.Id);
        foreach (Vector v in kat.Values) Assert.That(FnDsaMultiPrecompile.Gas(v.Input, s), Is.EqualTo(Expected(v.Input)), v.Id);
        int same = 0, changed = 0;
        foreach (Vector v in Vectors("negative"))
        {
            byte[] c = kat[v.Control!].Input;
            Assert.That(FnDsaMultiPrecompile.Gas(v.Input, s), Is.EqualTo(Expected(v.Input)), $"{v.Id}: the formula");
            if (v.Input[0] == c[0] && v.Count == (c[1] << 8 | c[2]) && v.Input.Length == c.Length)
            {
                same++;
                Assert.That(FnDsaMultiPrecompile.Gas(v.Input, s), Is.EqualTo(FnDsaMultiPrecompile.Gas(c, s)), $"{v.Id}: its control's price");
            }
            else changed++;
        }
        Assert.That((same, changed), Is.EqualTo((8, 8)), "rows that keep / change op, count or the length");
    }

    /// <summary><c>k = max(3, ⌈log2 count⌉)</c> at both sides of every power of two, each priced input reaching the
    /// library (a zero key: <c>…00</c>).</summary>
    [Test]
    public void FnDsaMulti_gas_formula_at_each_k()
    {
        PqzSchedule s = Schedule();
        foreach (var (c, k) in new[] { (1, 3), (2, 3), (8, 3), (9, 4), (16, 4), (17, 5), (32, 5), (33, 6), (64, 6), (65, 7), (128, 7), (129, 8), (256, 8), (257, 9), (512, 9), (513, 10), (1_023, 10), (1_024, 10) })
        {
            Assert.That(KOf(c), Is.EqualTo(k), $"count {c}: the table");
            byte[] i = Header(checked((int)Lo(c)), c);
            Assert.That(FnDsaMultiPrecompile.Gas(i, s), Is.EqualTo((ulong)(RowGas[k] + Words(i.Length))), $"count {c}: row[{k}]");
            var (w, called) = Run(s, i);
            Assert.That((w, called), Is.EqualTo((Word(0), true)), $"count {c}");
        }
    }

    /// <summary>Both sides of both length bounds; the limit before the miss rule: at count 1,024 the limit itself is
    /// priced at row[10] and reaches the library, one byte more is a failed call whatever <c>op</c> and <c>count</c> say;
    /// at count 1,023 one byte over hi is a miss with <c>…00</c>.</summary>
    [Test]
    public void FnDsaMulti_length_bounds_and_the_limit()
    {
        PqzSchedule s = Schedule();
        Assert.That(PqzNative.FnDsaMultiMaxInput, Is.EqualTo(MaxInput).And.EqualTo(Hi(1_024)), "the library's limit is hi(1,024)");
        foreach (int c in new[] { 1, 8, 300, 511, 512, 513, 1_023, 1_024 })
            foreach (var (len, priced) in new[] { (Lo(c) - 1, false), (Lo(c), true), (Hi(c), true), (Hi(c) + 1, false) })
            {
                byte[] i = Header(checked((int)len), c);
                if (len > MaxInput) continue;
                Assert.That(FnDsaMultiPrecompile.Gas(i, s), Is.EqualTo(priced ? (ulong)(RowGas[KOf(c)] + Words(i.Length)) : (ulong)(MinRow + Words(i.Length))), $"count {c} len {len}");
                Assert.That(Run(s, i), Is.EqualTo((Word(0), priced)), $"count {c} len {len}: reaches the library iff priced");
            }
        Assert.That(Run(s, Header(MaxInput, 1_024)), Is.EqualTo((Word(0), true)), "count 1,024, hi(1,024): priced (control)");
        Assert.That(FnDsaMultiPrecompile.Gas(Header(MaxInput, 1_024), s), Is.EqualTo((ulong)(RowGas[10] + Words(MaxInput))));
        Assert.That(Run(s, Header(checked((int)Hi(1_023)) + 1, 1_023)), Is.EqualTo((Word(0), false)), "count 1,023, hi(1,023) + 1: a miss");
        foreach (var (op, c) in new[] { ((byte)1, 1_024), ((byte)1, 1_023), ((byte)1, 512), ((byte)1, 0), ((byte)1, 1_025), ((byte)3, 8), ((byte)2, 0) })
        {
            long before = PqzPrecompile.FfiCalls;
            Result<byte[]> r = FnDsaMultiPrecompile.Run(Header(MaxInput + 1, c, op), s);
            Assert.That(r.IsSuccess, Is.False, $"op {op} count {c}, MAX_INPUT + 1: a failed call");
            Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before), $"op {op} count {c}: no library call");
        }
    }

    /// <summary>Spec §9 item 20 (plan Task 20): the <c>count</c> check alone. The count = 1,024 input of 1,028,154 B with
    /// only <c>count</c> changed to 1,025: its length is inside the limit and inside the bounds the formulas give count
    /// 1,025, so only the <c>count</c> check refuses it, a miss at the smallest row and the length term with no library
    /// call. Control: the unchanged input reaches the library. (The crate's 67,734 B negative is below <c>lo(1,025)</c>,
    /// so a plugin without the <c>count</c> check still answers it with a miss, on the length.)</summary>
    [Test]
    public void FnDsaMulti_count_1025_within_the_limit_is_a_miss()
    {
        PqzSchedule s = Schedule();
        Assert.That((Lo(1_025) <= MaxInput, MaxInput <= Hi(1_025)), Is.EqualTo((true, true)), "1,028,154 B is inside count 1,025's bounds");
        Assert.That(Run(s, Header(MaxInput, 1_024)), Is.EqualTo((Word(0), true)), "count 1,024 (control): reaches the library");
        byte[] i = Header(MaxInput, 1_025);
        Assert.That(FnDsaMultiPrecompile.Gas(i, s), Is.EqualTo((ulong)(MinRow + Words(MaxInput))), "count 1,025: the smallest row and the length term");
        Assert.That(Run(s, i), Is.EqualTo((Word(0), false)), "count 1,025: a miss, no library call");
    }

    /// <summary>Spec §8 item 6 (plan Task 20): the lengths that were the failed call before the cap rose, each with
    /// <c>op</c> = 1 and <c>count</c> = 512: 548,244 B, 548,245 B (the first byte the old limit refused) and 548,410 B =
    /// <c>hi(512)</c> are priced at row[9] and reach the library; 548,411 B and 1,028,154 B are misses with no library
    /// call; 1,028,155 B is the failed call. Control on <c>op</c>: 548,245 B with only <c>op</c> changed to 3 is a miss at
    /// the smallest row, with no library call.</summary>
    [Test]
    public void FnDsaMulti_lengths_that_were_the_failed_call()
    {
        PqzSchedule s = Schedule();
        Assert.That(Hi(512), Is.EqualTo(548_410));
        foreach (var (len, priced) in new[] { (548_244, true), (548_245, true), (548_410, true), (548_411, false), (MaxInput, false) })
        {
            byte[] i = Header(len, 512);
            Assert.That(FnDsaMultiPrecompile.Gas(i, s), Is.EqualTo((ulong)((priced ? RowGas[9] : MinRow) + Words(len))), $"len {len}: the price");
            Assert.That(Run(s, i), Is.EqualTo((Word(0), priced)), $"len {len}: reaches the library iff priced");
        }
        long before = PqzPrecompile.FfiCalls;
        Assert.That(FnDsaMultiPrecompile.Run(Header(MaxInput + 1, 512), s).IsSuccess, Is.False, "1,028,155 B: a failed call");
        Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before), "1,028,155 B: no library call");
        byte[] op3 = Header(548_245, 512, 3);
        Assert.That(FnDsaMultiPrecompile.Gas(op3, s), Is.EqualTo((ulong)(MinRow + Words(548_245))), "op 3: the smallest row");
        Assert.That(Run(s, op3), Is.EqualTo((Word(0), false)), "op 3: a miss, no library call");
    }

    /// <summary>A bad <c>op</c> (0, the reserved 3, 255) or a bad <c>count</c> within the limit: a miss.</summary>
    [Test]
    public void FnDsaMulti_bad_op_or_count_is_a_miss()
    {
        PqzSchedule s = Schedule();
        byte[] kat8 = Vectors("kat").First(v => v.Id == "kat-8").Input;
        foreach (byte op in new byte[] { 0, 3, 255 })
        {
            byte[] i = (byte[])kat8.Clone();
            i[0] = op;
            Assert.That(FnDsaMultiPrecompile.Gas(i, s), Is.EqualTo((ulong)(MinRow + Words(i.Length))), $"op {op}");
            Assert.That(Run(s, i), Is.EqualTo((Word(0), false)), $"op {op}");
        }
        foreach (byte[] i in new byte[][] { [], [1], [1, 0], Header(3, 1) })
            Assert.That(Run(s, i), Is.EqualTo((Word(0), false)), $"len {i.Length}");
    }

    /// <summary><c>OP_SELFTEST</c>: exactly the byte 0x02 at <c>fndsaMultiSelftestGas</c>, the compiled-in word; 0x02
    /// with another byte is a miss.</summary>
    [Test]
    public void FnDsaMulti_selftest_op()
    {
        PqzSchedule s = Schedule();
        Assert.That(FnDsaMultiPrecompile.Gas([2], s), Is.EqualTo((ulong)SelftestGas));
        var (w, called) = Run(s, [2]);
        Assert.That((Convert.ToHexStringLower(w), called), Is.EqualTo((FnDsaMultiPrecompile.SelftestDigest, true)));
        Assert.That(FnDsaMultiPrecompile.SelftestDigest, Is.EqualTo("1cf845ca2dffe15900ab1b2e5c5a2eeb18efffc6304766a40278b1cb15af4306"));
        Assert.That(FnDsaMultiPrecompile.Gas([2, 0], s), Is.EqualTo((ulong)(MinRow + Words(2))));
        Assert.That(Run(s, [2, 0]), Is.EqualTo((Word(0), false)));
    }

    /// <summary>The statuses are <c>PqzPrecompile</c>'s: an input panic (3) is <c>…00</c>, a revert (1) a failed call.</summary>
    [Test]
    public void FnDsaMulti_statuses_are_pqz_precompiles()
    {
        PqzSchedule s = Schedule();
        Result<byte[]> panic = FnDsaMultiPrecompile.Run([2], s, (ReadOnlySpan<byte> _, Span<byte> _, out int w) => { w = 0; return PqzNative.InputPanic; });
        Assert.That((panic.IsSuccess, panic.Data), Is.EqualTo((true, Word(0))));
        Result<byte[]> revert = FnDsaMultiPrecompile.Run([2], s, (ReadOnlySpan<byte> _, Span<byte> _, out int w) => { w = 0; return PqzNative.Revert; });
        Assert.That(revert.IsSuccess, Is.False);
    }

    /// <summary>The address; absent before the first schedule that carries the rows, priced <c>ulong.MaxValue</c> there.</summary>
    [Test]
    public void FnDsaMulti_absent_before_activation()
    {
        ISpecProvider p = SpecTests.Provider(SpecTests.WithPqz(SpecTests.Schedule(T1), WithMulti(SpecTests.Schedule(T2))));
        foreach (var (ts, on) in new[] { (T1, false), (T2, true) })
        {
            IReleaseSpec spec = p.GetSpec(new ForkActivation(10_000, ts));
            FrozenSet<AddressAsKey> set = spec.Precompiles;
            Assert.That(set.Contains(PqzAddresses.Pqz), $"{ts}: PQZ (control)");
            Assert.That(set.Contains(PqzAddresses.FnDsaMulti), Is.EqualTo(on), $"{ts}: FNDSA_MULTI in the set");
            Assert.That(FnDsaMultiPrecompile.Instance.DataGasCost(new byte[] { 2 }, spec), Is.EqualTo(on ? (ulong)SelftestGas : ulong.MaxValue), $"{ts}: price");
        }
        Assert.That(new PqzPrecompileProvider().GetPrecompiles().Keys, Does.Contain((AddressAsKey)PqzAddresses.FnDsaMulti));
        Assert.That(PqzAddresses.FnDsaMulti, Is.EqualTo(new Address("0x000000000000000000000000000000005caa0f02")));
        Assert.That(PqzAddresses.Reserved, Does.Contain(PqzAddresses.FnDsaMulti));
    }

    /// <summary>Strict: the eight rows (k 3 to 10) and the self-test price, or none.</summary>
    [Test]
    public void FnDsaMulti_schedule_parsed_strictly()
    {
        Assert.DoesNotThrow(() => Spec(WithMulti(SpecTests.Schedule(T1))), "eight rows and the self-test price (control)");
        Assert.DoesNotThrow(() => Spec(SpecTests.Schedule(T1)), "none (control)");
        var cases = new (string Name, Func<JsonObject> Make)[]
        {
            ("a missing row (k 9)", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Where(r => r.Key != 9)))),
            ("a duplicate k", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Select(r => r.Key == 9 ? new KeyValuePair<int, long>(3, r.Value) : r)))),
            ("the seven rows k 3 .. 9", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Where(r => r.Key != 10)))),
            ("a ninth row", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Append(new(3, 1))))),
            ("k 2", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Select(r => r.Key == 9 ? new KeyValuePair<int, long>(2, r.Value) : r)))),
            ("k 11 for k 10", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Select(r => r.Key == 10 ? new KeyValuePair<int, long>(11, r.Value) : r)))),
            ("k 11 beside the eight", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Append(new(11, 1_009_000))))),
            ("gas 0", () => WithMulti(SpecTests.Schedule(T1), Rows(RowGas.Select(r => r.Key == 5 ? new KeyValuePair<int, long>(5, 0) : r)))),
            ("rows without the self-test price", () => WithMulti(SpecTests.Schedule(T1), selftest: null)),
            ("the self-test price without rows", () => { JsonObject o = SpecTests.Schedule(T1); o["fndsaMultiSelftestGas"] = SelftestGas; return o; }),
            ("self-test price 0", () => WithMulti(SpecTests.Schedule(T1), selftest: 0)),
            ("an unknown key in a row", () => { JsonArray a = Rows(RowGas); a[0]!["n"] = 8; return WithMulti(SpecTests.Schedule(T1), a); }),
            ("an unknown schedule key", () => { JsonObject o = WithMulti(SpecTests.Schedule(T1)); o["fndsaMultiGas"] = 1; return o; }),
        };
        foreach (var (name, make) in cases)
            Assert.Catch<Exception>(() => Spec(make()), name);
    }

    private static string Startup(PqzPrecompile.CallFn? multi)
    {
        ChainSpec cs = SpecTests.WithPqz(WithMulti(SpecTests.Schedule(T1)));
        return PqzStartupCheck.Check(cs, SpecTests.Provider(cs), new PqzPrecompileProvider(), T1, 1, SelfTest.LibrarySha256(), null, multi);
    }

    /// <summary>Start-up compares <c>OP_SELFTEST</c> with the compiled-in word: a different word or a fault status
    /// refuses (<c>PQZ-REFUSE</c>); the real library starts (control) and the line names the word and the address.</summary>
    [Test]
    public void FnDsaMulti_startup_refuses_a_wrong_selftest_word()
    {
        string line = Startup(null);
        Assert.That(line, Does.StartWith("PQZ-START ").And.Contain($"fndsa_multi_selftest={FnDsaMultiPrecompile.SelftestDigest} ").And.Contain($"FNDSA_MULTI:{PqzAddresses.FnDsaMulti}").And.Contain("fndsa_multi_at_head=on"));
        PqzPrecompile.CallFn flipped = (ReadOnlySpan<byte> i, Span<byte> o, out int w) =>
        {
            int st = PqzNative.FnDsaMultiCall(i, o, out w);
            o[31] ^= 1;
            return st;
        };
        Exception? e = Assert.Throws<InvalidOperationException>(() => Startup(flipped));
        Assert.That(e!.Message, Does.Contain("OP_SELFTEST"));
        e = Assert.Throws<InvalidOperationException>(() => Startup((ReadOnlySpan<byte> _, Span<byte> _, out int w) => { w = 0; return PqzNative.NodeFault; }));
        Assert.That(e!.Message, Does.Contain("OP_SELFTEST").And.Contain("status 4"));
    }
}
