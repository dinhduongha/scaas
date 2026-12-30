using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Serialization.Json;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>P6f Task 2: every PQZ vector through the C# class (P/Invoke into the production cdylib), the gas rows
/// (D6), the status mapping (D4).</summary>
public class PqzPrecompileTests
{
    public static PqzSchedule Schedule(JsonArray? rows = null, long? mldsa87Gas = null, long? mldsa44Gas = null, long? mldsa65Gas = null)
    {
        JsonObject s = SpecTests.Schedule(1);
        if (rows is not null) s["pqz"] = rows;
        if (mldsa87Gas is { } g) s["mldsa87Gas"] = g;
        if (mldsa44Gas is { } g44) s["mldsa44Gas"] = g44;
        if (mldsa65Gas is { } g65) s["mldsa65Gas"] = g65;
        PqzSchedule p = new EthereumJsonSerializer().Deserialize<PqzSchedule>(s.ToJsonString())!;
        p.Validate();
        return p;
    }

    private static readonly byte[] Zero = new byte[32];
    private static readonly byte[] One = [.. new byte[31], 1];

    private static string Show(Result<byte[]> r) => r.IsSuccess ? Convert.ToHexStringLower(r.Data!) : "fail:" + r.Error;

    [Test]
    public void Every_corpus_input_gives_its_expected_output()
    {
        PqzSchedule s = Schedule();
        List<string> bad = [];
        Dictionary<string, int> n = [];
        foreach (CorpusRow r in Corpus.Rows)
        {
            Result<byte[]> got = PqzPrecompile.Run(r.Input, s);
            string want = r.Expect switch { "1" => Convert.ToHexStringLower(One), "0" => Convert.ToHexStringLower(Zero), "revert" => "fail:PQZ: input over MAX_INPUT", var h => h };
            if (Show(got) != want) bad.Add($"{r.Kind} {r.Name} ({r.Id}): {Show(got)} != {want}");
            n[r.Kind + "/" + r.Expect[..Math.Min(6, r.Expect.Length)]] = n.GetValueOrDefault(r.Kind + "/" + r.Expect[..Math.Min(6, r.Expect.Length)]) + 1;
        }
        TestContext.Progress.WriteLine("corpus through PqzPrecompile.Run: " + string.Join(", ", n.OrderBy(x => x.Key).Select(x => $"{x.Key} {x.Value}")));
        Assert.That(bad, Is.Empty);
    }

    /// <summary>The taxed payment (plan 2026-12-22-pqz-taxed-payment B1): op 16's four forms of PQZL_TAX_ID are honest inputs
    /// with a schedule row each; the four of PQZL_TAX_SPLIT_ID have none and answer zero at a miss's price, as a row absent
    /// from the schedule does (PTX-0021: never on the precompile path).</summary>
    [Test]
    public void Op16_rows_under_the_tax_id_and_none_under_the_split_id()
    {
        PqzSchedule s = Schedule();
        List<CorpusRow> honest = Corpus.Rows.Where(r => r.Op == 16 && r.Kind == "honest").ToList();
        List<CorpusRow> split = Corpus.Rows.Where(r => r.Op == 16 && r.Kind == "split").ToList();
        Assert.That((honest.Count, split.Count), Is.EqualTo((4, 4)), "the eight forms");
        Assert.That(honest.Select(r => Convert.ToHexStringLower(r.Input.AsSpan(37, 32))).Distinct(), Is.EqualTo(new[] { PqzSetIds.PqzlTaxId }));
        Assert.That(Corpus.ScheduleRows().Count(o => (int)o!["op"]! == 16), Is.EqualTo(4), "one row per S = 0 form");
        long min = Corpus.ScheduleRows().Min(o => (long)o!["gas"]!);
        foreach (CorpusRow r in split)
        {
            Assert.That(Show(PqzPrecompile.Run(r.Input, s)), Is.EqualTo(Convert.ToHexStringLower(Zero)), r.Name);
            Assert.That(PqzPrecompile.Gas(r.Input, s), Is.EqualTo(min + 3 * ((r.Input.Length + 31) / 32)), $"{r.Name}: a miss");
        }
    }

    /// <summary>The second auditor's payments (SAU-0020 to SAU-0027, SAU-0050): ops 18 and 19 and C's disclosure under
    /// PQZL_AUD2_ID are honest inputs with one schedule row per form (keyed by op, id and length: no two forms of a length),
    /// the disclosure's apart from the auditor's; the forms of PQZL_AUD2_SPLIT_ID have none and answer zero at a miss's
    /// price. A proof for op 18 of between 98,304 and 147,456 B is no refusal of its length: the id's own limit.</summary>
    [Test]
    public void Aud2_rows_under_the_aud2_id_and_none_under_the_split_id()
    {
        PqzSchedule s = Schedule();
        List<CorpusRow> honest = Corpus.Rows.Where(r => r.Id == "pqzl_aud2" && r.Kind == "honest").ToList();
        List<CorpusRow> split = Corpus.Rows.Where(r => r.Id == "pqzl_aud2_split" && r.Kind == "split").ToList();
        Assert.That(new[] { 18, 19, 5 }.Select(op => (honest.Count(r => r.Op == op), split.Count(r => r.Op == op))), Is.EqualTo(new[] { (8, 2), (4, 4), (4, 0) }), "the forms and the four disclosures");
        Assert.That(honest.Select(r => Convert.ToHexStringLower(r.Input.AsSpan(37, 32))).Distinct(), Is.EqualTo(new[] { PqzSetIds.PqzlAud2Id }));
        List<JsonNode> rows = Corpus.ScheduleRows().Where(o => (string)o!["id"]! == "0x" + PqzSetIds.PqzlAud2Id).ToList()!;
        Assert.That(rows.Select(o => (int)o["op"]!).GroupBy(x => x).Select(g => (g.Key, g.Count())), Is.EquivalentTo(new[] { (5, 1), (18, 8), (19, 4) }), "one row per form, one for the disclosure");
        long c = (long)rows.Single(o => (int)o["op"]! == 5)["gas"]!;
        foreach (CorpusRow r in honest.Where(r => r.Op == 5))
            Assert.That(PqzPrecompile.Gas(r.Input, s), Is.EqualTo((ulong)(c + 3 * ((r.Input.Length + 31) / 32))), $"{r.Name}: its own row, not the auditor's");
        ulong min = (ulong)Corpus.ScheduleRows().Min(o => (long)o!["gas"]!);
        foreach (CorpusRow r in split)
        {
            Assert.That(Show(PqzPrecompile.Run(r.Input, s)), Is.EqualTo(Convert.ToHexStringLower(Zero)), r.Name);
            Assert.That(PqzPrecompile.Gas(r.Input, s), Is.EqualTo(min + (ulong)(3 * ((r.Input.Length + 31) / 32))), $"{r.Name}: a miss");
        }
    }

    /// <summary>The two opening-only tags of op 22 (SAU-0021, SAU-0028; at n2048-kmax1024 alone) answer zero to their
    /// honest proofs under the complete schedule, as op 16's forms under the split id do. The one whose length is a
    /// split shape's pays that shape's row, and the split shape's proof answers one there (control); the other pays a miss.</summary>
    [Test]
    public void Op22_opening_only_tags_answer_zero()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule();
        // a prefix of the line tells the kind and the op: the file holds hundreds of megabytes of other inputs
        List<JsonObject> rows = File.ReadLines(CalibrateTests.PoolCorpus()).Where(l => l.StartsWith("{\"kind\": \"split\"") || l.StartsWith("{\"kind\": \"honest\"") && l[..400].Contains("\"op\": 22"))
            .Select(l => JsonNode.Parse(l)!.AsObject()).ToList();
        List<JsonObject> only = rows.Where(r => (string)r["kind"]! == "split").ToList(), served = rows.Where(r => (string)r["kind"]! == "honest").ToList();
        Assert.That(only.Select(r => (string)r["form"]!), Is.EqualTo(Repo.Set == "n2048-kmax1024" ? new[] { "NOTE-OUT-TAX-AUD2 A0C0L0U1 mds", "NOTE-OUT-TAX-FEE2-AUD2 A0C0L0U1 mds" } : []));
        Assert.That(served, Is.Not.Empty);
        // op 15 makes the pool circuits, as the node's start-up does: a pool proof before it is a node fault, which exits
        Assert.That(Show(PqzPrecompile.Run([PqzSchedule.OpPoolSelftest, 0, 0, 0, 0], s)), Is.EqualTo(PqzSetIds.PoolSelftest));
        foreach (JsonObject r in served)
            Assert.That(PqzPrecompile.Run(Hex.B((string)r["input"]!), s).Data, Is.EqualTo(One), (string)r["name"]!);
        List<bool> priced = [];
        foreach (JsonObject r in only)
        {
            byte[] x = Hex.B((string)r["input"]!);
            Assert.That(((string)r["expect"]!, Show(PqzPrecompile.Run(x, s))), Is.EqualTo(("0", Convert.ToHexStringLower(Zero))), (string)r["name"]!);
            bool twin = served.Any(t => (string)t["id"]! == (string)r["id"]! && (int)t["stmt_len"]! == (int)r["stmt_len"]!);
            priced.Add(twin);
            Assert.That(PqzPrecompile.Gas(x, s), Is.EqualTo((twin ? 2_000_000UL : (ulong)s.MinGas) + (ulong)(3 * ((x.Length + 31) / 32))), (string)r["name"]!);
        }
        if (only.Count > 0) Assert.That(priced, Is.EqualTo(new[] { false, true }), "one length is a split shape's");
    }

    [Test]
    public void Selftest_constant_equals_the_vector_file()
    {
        Assert.That(SelfTest.Set, Is.EqualTo(Repo.Set), "plugin built for another set (-p:PqzSet) than PQZ_SET");
        JsonObject st = JsonNode.Parse(File.ReadAllText(Path.Combine(Repo.VectorDir, "selftest.json")))!.AsObject();
        Assert.That((string)st["hash"]!, Is.EqualTo(SelfTest.ExpectedHash));
        Assert.That(SelfTest.Run(), Is.EqualTo(SelfTest.ExpectedHash));
    }

    [Test]
    public void Library_sha256_is_compared_with_the_reviewed_value()
    {
        // review W-G (2026-10-19): the plugin refuses a library whose SHA-256 is not the reviewed one; build-image.sh
        // reads the same constant from SelfTest.cs with this pattern. Review S2-4: against the set's pinned value, never
        // the library with itself; PQZ_EXPECT_PINNED=1 (the pins runs) requires the loaded library to be the pinned one,
        // else a host build (the default) must be refused by name.
        string sha = SelfTest.LibrarySha256();
        if (sha == SelfTest.ExpectedLibrarySha256) Assert.That(SelfTest.CheckedLibrarySha256(), Is.EqualTo(sha));
        else
        {
            Assert.That(Environment.GetEnvironmentVariable("PQZ_EXPECT_PINNED"), Is.Not.EqualTo("1"), $"PQZ_EXPECT_PINNED=1: {PqzNative.LibraryPath} sha256 {sha} is not the set's pinned library");
            Exception? r = Assert.Throws<InvalidOperationException>(() => SelfTest.CheckedLibrarySha256());
            Assert.That(r!.Message, Does.EndWith($"sha256 {sha} != the reviewed {SelfTest.ExpectedLibrarySha256}"));
        }
        Exception? e = Assert.Throws<InvalidOperationException>(() => SelfTest.CheckedLibrarySha256(new string('0', 64)));
        Assert.That(e!.Message, Does.Contain("!= the reviewed " + new string('0', 64)));
        string src = File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "Nethermind.Pqz", "SelfTest.cs"));
        // one reviewed value per set (R0 review fix part b), on the set's line, as build-image.sh reads it
        var m = System.Text.RegularExpressions.Regex.Matches(src, @"Set = ""([a-z0-9-]+)"", ExpectedHash = ""[0-9a-f]{64}"", ExpectedLibrarySha256 = ""([0-9a-f]{64})"";");
        Assert.That(m.Select(x => x.Groups[1].Value), Is.EqualTo(new[] { "n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384", "n2816-kmax65536" }));
        Assert.That(m.Single(x => x.Groups[1].Value == SelfTest.Set).Groups[2].Value, Is.EqualTo(SelfTest.ExpectedLibrarySha256));
        Assert.That(m.Select(x => x.Groups[2].Value).Distinct().Count(), Is.EqualTo(4), "a library per set");
        Assert.That(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "build-image.sh")), Does.Contain(@"ExpectedLibrarySha256 = ""\([0-9a-f]\{64\}\)"";"));
    }

    private static bool IsReg(ReadOnlySpan<byte> input, string id) =>
        input.Length > 69 && input[0] == 3 && Convert.ToHexStringLower(input.Slice(37, 32)) == id;

    private static int Answer(Span<byte> output, byte last)
    {
        output[..32].Clear();
        output[31] = last;
        return PqzNative.Ok;
    }

    /// <summary>core-l0 CPZ-1: the start-up checks of the library (<see cref="SelfTest.CheckLibrary"/>, the hash check
    /// bypassed: the expected SHA-256 is the loaded library's own) against stub libraries, the library under test with
    /// op 3 answered by the stub under the plugin's ids. Only the library itself starts.</summary>
    [TestCase("library")]
    [TestCase("pqzl rejects")]
    [TestCase("pqzl accepts flipped")]
    [TestCase("pqzl status 4")]
    [TestCase("pqzh rejects")]
    public void Startup_binds_the_library_to_the_plugin_ids(string stub)
    {
        if (stub.StartsWith("pqzh") && PqzSetIds.PqzhId == "") Assert.Ignore("no PQZH at " + SelfTest.Set);
        SelfTest.Precompile call = stub switch
        {
            "library" => PqzNative.Call,
            "pqzl rejects" => (i, o) => IsReg(i, PqzSetIds.PqzlId) ? Answer(o, 0) : PqzNative.Call(i, o),
            "pqzl accepts flipped" => (i, o) => IsReg(i, PqzSetIds.PqzlId) ? Answer(o, 1) : PqzNative.Call(i, o),
            "pqzl status 4" => (i, o) => IsReg(i, PqzSetIds.PqzlId) ? PqzNative.NodeFault : PqzNative.Call(i, o),
            "pqzh rejects" => (i, o) => IsReg(i, PqzSetIds.PqzhId) ? Answer(o, 0) : PqzNative.Call(i, o),
            _ => throw new ArgumentException(stub),
        };
        string own = SelfTest.LibrarySha256();
        if (stub == "library")
        {
            Assert.That(SelfTest.CheckLibrary(call, own), Is.EqualTo((own, SelfTest.ExpectedHash)));
            return;
        }
        Exception? e = Assert.Throws<InvalidOperationException>(() => SelfTest.CheckLibrary(call, own), $"stub '{stub}' started");
        Assert.That(e!.Message, Does.StartWith($"R_REG probe under the plugin's {stub[..4].ToUpperInvariant()} id"));
    }

    /// <summary>core-l0 CPZ-1: the probe's statement carries the plugin's id, never the one it was given: a library of
    /// another id (a stub: it accepts the set's vector relabelled to its own id and rejects the plugin's) is refused
    /// even when the statement handed to the probe carries that other id.</summary>
    [Test]
    public void Probe_uses_the_plugin_id_not_the_statement_id()
    {
        string other = new('a', 64);
        byte[] relabelled = (byte[])SelfTest.ProbeStatement.Clone();
        Convert.FromHexString(other).CopyTo(relabelled, 32);
        SelfTest.Precompile call = (i, o) =>
        {
            if (IsReg(i, PqzSetIds.PqzlId)) return Answer(o, 0);
            if (!IsReg(i, other)) return PqzNative.Call(i, o);
            byte[] back = i.ToArray();
            Convert.FromHexString(PqzSetIds.PqzlId).CopyTo(back, 37);
            return PqzNative.Call(back, o);
        };
        Exception? e = Assert.Throws<InvalidOperationException>(() => SelfTest.Probe(call, relabelled));
        Assert.That(e!.Message, Does.StartWith("R_REG probe under the plugin's PQZL id " + PqzSetIds.PqzlId));
    }

    [Test]
    public void The_library_loaded_is_the_bytes_hashed_not_the_file_read_again()
    {
        // review F-10: a file replaced between the hash and the load is never what runs (the resolver loads Image)
        string dir = Directory.CreateTempSubdirectory("pqz-f10-").FullName, before = PqzNative.LibraryDirectory;
        try
        {
            File.Copy(PqzNative.LibraryPath, Path.Combine(dir, "libpqz_ffi.so"));
            PqzNative.LibraryDirectory = dir;
            string sha = SelfTest.LibrarySha256();
            File.WriteAllBytes(PqzNative.LibraryPath, new byte[64]); // replaced after the hash: not a library at all
            IntPtr h = PqzNative.LoadImage();
            Assert.That(NativeLibrary.TryGetExport(h, "pqz_max_input", out _), Is.True);
            Assert.That(SelfTest.LibrarySha256(), Is.EqualTo(sha), "the hash is of the bytes read once");
        }
        finally
        {
            PqzNative.LibraryDirectory = before;
            Directory.Delete(dir, true);
        }
    }

    [Test]
    public void A_second_library_loads_its_own_bytes_not_the_first_one()
    {
        // review S2-2: glibc finds a loaded object by its name before it opens the file; a memfd closed after the load
        // frees its /proc/self/fd/<n> name for the next memfd, and a second load would hand back the first library
        string hooks = Path.Combine(Repo.HooksDir, "libpqz_ffi.so"), before = PqzNative.LibraryDirectory;
        Assert.That(File.Exists(hooks), "fault-hooks build");
        try
        {
            IntPtr first = PqzNative.LoadImage();
            Assert.That(NativeLibrary.TryGetExport(first, "pqz_test_panic", out _), Is.False, "the library under test has no test hook");
            PqzNative.LibraryDirectory = Repo.HooksDir;
            IntPtr second = PqzNative.LoadImage();
            Assert.That(NativeLibrary.TryGetExport(second, "pqz_test_panic", out _), Is.True, "the second library's own export");
            Assert.That(second, Is.Not.EqualTo(first));
        }
        finally
        {
            PqzNative.LibraryDirectory = before;
        }
    }

    [Test]
    public void Gas_is_the_row_plus_the_length_term_and_never_depends_on_validity()
    {
        PqzSchedule s = Schedule();
        Dictionary<(int, string, long, int, int), long> rowGas = Corpus.ScheduleRows().Select(o => o!.AsObject())
            .ToDictionary(o => ((int)o["op"]!, ((string)o["id"]!)[2..], (long)o["stmtLen"]!, (int?)o["legs"] ?? 0, (int?)o["auditorOn"] ?? 0), o => (long)o["gas"]!);
        foreach (CorpusRow r in Corpus.Rows.Where(r => r.Kind is "honest" or "flip" or "fee0"))
        {
            var (m, a) = Corpus.Shape(r.Input);
            long want = rowGas[(r.Op, Corpus.Ids[r.Id], r.StmtLen, m, a)] + 3 * ((r.Input.Length + 31) / 32);
            Assert.That(PqzPrecompile.Gas(r.Input, s), Is.EqualTo(want), r.Name);
        }
        // valid and invalid inputs of the same row and length: equal gas (the flip keeps the statement and the length)
        foreach (CorpusRow h in Corpus.Rows.Where(r => r.Kind == "honest"))
        {
            int stmtEnd = 5 + (int)h.StmtLen;
            CorpusRow? f = Corpus.Rows.FirstOrDefault(r => r.Kind == "flip" && r.Id == h.Id && r.Input.Length == h.Input.Length
                && r.Input.AsSpan(0, stmtEnd).SequenceEqual(h.Input.AsSpan(0, stmtEnd)));
            // no flip: op 7 rows, and the op 7 disclosures (op 5 rows named by their case, R0 review fix): same row and
            // length as their form's honest input, which has one. Name-based on purpose (review m11, kept): corpus.py
            // names an honest row "<form> <id>" and only the vectors' op 7 disclosures "<case> <id>", the one marker the
            // corpus carries; a new honest op 1-5 row with a case name would skip this check, so give it a flip row
            bool ofMulti = h.Op == PqzSchedule.OpMulti || !h.Name.StartsWith(h.Form + " ");
            if (f is null) { Assert.That(ofMulti, Is.True, $"every op 1-5 honest input has a flip: {h.Name}"); continue; }
            Assert.That(PqzPrecompile.Gas(f.Input, s), Is.EqualTo(PqzPrecompile.Gas(h.Input, s)), h.Name);
        }
        // misses: the smallest row + the length term; op 6: selftestGas, fixed
        long min = rowGas.Values.Min();
        byte[] h0 = Corpus.Rows.First(r => r.Kind == "honest").Input;
        byte[] unknownId = (byte[])h0.Clone();
        unknownId[40] ^= 1;
        Assert.That(PqzPrecompile.Gas(unknownId, s), Is.EqualTo(min + 3 * ((h0.Length + 31) / 32)));
        Assert.That(PqzPrecompile.Gas([], s), Is.EqualTo(min));
        Assert.That(PqzPrecompile.Gas([1, 0, 0], s), Is.EqualTo(min + 3));
        Assert.That(PqzPrecompile.Gas(new byte[68], s), Is.EqualTo(min + 9));
        Assert.That(PqzPrecompile.Gas([6, 0, 0, 0, 0], s), Is.EqualTo(s.SelftestGas));
        Assert.That(PqzPrecompile.Gas(new byte[] { 6 }.Concat(new byte[100_000]).ToArray(), s), Is.EqualTo(s.SelftestGas));
        Assert.That(PqzPrecompile.Gas(h0, null), Is.EqualTo(ulong.MaxValue), "no schedule: out of gas (fail closed)");
    }

    [Test]
    public void Op7_rows_are_keyed_by_the_M_and_auditorOn_words()
    {
        PqzSchedule s = Schedule();
        // (1, on) and (2, off) have the same length (83,072 B) and get their own rows
        CorpusRow on1 = Corpus.Rows.First(r => r.Kind == "honest" && r.Id == "pqzl" && Corpus.Shape(r.Input) == (1, 1));
        CorpusRow off2 = Corpus.Rows.First(r => r.Kind == "honest" && r.Id == "pqzl" && Corpus.Shape(r.Input) == (2, 0));
        Assert.That(on1.StmtLen, Is.EqualTo(off2.StmtLen));
        Assert.That(s.RowGas(on1.Input), Is.Not.EqualTo(s.RowGas(off2.Input)));
        Assert.That(PqzPrecompile.Run(on1.Input, s).Data, Is.EqualTo(One));
        Assert.That(PqzPrecompile.Run(off2.Input, s).Data, Is.EqualTo(One));
        // an M or auditorOn word outside the rows (or not a small integer): a miss — smallest row, …00, no FFI call
        foreach ((int at, byte v) in new[] { (5 + 351, (byte)3), (5 + 479, (byte)2), (5 + 320, (byte)1), (5 + 448, (byte)1) })
        {
            byte[] x = (byte[])on1.Input.Clone();
            x[at] = v;
            long before = PqzPrecompile.FfiCalls;
            Assert.That(s.RowGas(x), Is.Null, $"byte {at} = {v}");
            Assert.That(PqzPrecompile.Gas(x, s), Is.EqualTo(s.MinGas + 3 * ((x.Length + 31) / 32)));
            Assert.That(PqzPrecompile.Run(x, s).Data, Is.EqualTo(Zero));
            Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before));
        }
        // an op 7 input too short to hold the auditorOn word: a miss
        Assert.That(s.RowGas(on1.Input.AsSpan(0, 5 + 479).ToArray()), Is.Null);
    }

    [Test]
    public void A_row_absent_from_the_schedule_is_zero_without_an_ffi_call()
    {
        // only the PQZL rows: every PQZH honest input is now a miss
        JsonArray pqzl = new(Corpus.ScheduleRows().Where(o => ((string)o!["id"]!).EndsWith(Corpus.Ids["pqzl"])).Select(o => o!.DeepClone()).ToArray());
        PqzSchedule s = Schedule(pqzl);
        foreach (CorpusRow h in Corpus.Rows.Where(r => r.Kind == "honest" && r.Id == "pqzh"))
        {
            long before = PqzPrecompile.FfiCalls;
            Assert.That(PqzPrecompile.Run(h.Input, s).Data, Is.EqualTo(Zero), h.Name);
            Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before), "no FFI call for a miss");
        }
        CorpusRow l = Corpus.Rows.First(r => r.Kind == "honest" && r.Id == "pqzl");
        long b = PqzPrecompile.FfiCalls;
        Assert.That(PqzPrecompile.Run(l.Input, s).Data, Is.EqualTo(One));
        Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(b + 1));
        Assert.That(PqzPrecompile.Run(l.Input, null).IsError, "no schedule: failed call");
    }

    [Test]
    public void Boundary_lengths()
    {
        PqzSchedule s = Schedule();
        byte[] h = Corpus.Rows.First(r => r.Kind == "honest" && r.Form == "TRANSFER" && r.Id == "pqzl").Input;
        byte[] max = new byte[PqzNative.MaxInput];
        h.CopyTo(max, 0);
        Assert.That(PqzPrecompile.Run(max, s).Data, Is.EqualTo(Zero), "len = MAX_INPUT (row present, proof too long): …00");
        byte[] over = new byte[PqzNative.MaxInput + 1];
        h.CopyTo(over, 0);
        Assert.That(PqzPrecompile.Run(over, s).IsError, "len = MAX_INPUT + 1: failed call");
        Assert.That(PqzPrecompile.Run([], s).Data, Is.EqualTo(Zero), "len = 0");
        Assert.That(PqzNative.Call([], new byte[32]), Is.EqualTo(PqzNative.Ok), "len = 0 through the ABI (null pointer)");
        Assert.That(PqzPrecompile.Run([6], s).Data, Is.EqualTo(Zero), "op 6 with a short input: …00 from pqz-ffi");
    }

    /// <summary>Review R4-C6: <c>PqzNative</c>'s status constants are pqz_ffi.h's <c>#define PQZ_FFI_*</c> (a renumbered
    /// status would otherwise land in <c>default:</c>, exit 120 on every node).</summary>
    [Test]
    public void Status_constants_are_the_header_s()
    {
        string h = File.ReadAllText(Repo.Path_("pqz-core", "ffi", "pqz_ffi.h"));
        int Def(string n) => int.Parse(System.Text.RegularExpressions.Regex.Match(h, $@"^#define {n} (\d+)", System.Text.RegularExpressions.RegexOptions.Multiline) is { Success: true } m ? m.Groups[1].Value : throw new AssertionException(n));
        Assert.That((Def("PQZ_FFI_OK"), Def("PQZ_FFI_REVERT"), Def("PQZ_FFI_BAD_ARGS"), Def("PQZ_FFI_INTERNAL"), Def("PQZ_FFI_NODE_FAULT"), Def("PQZ_FFI_CAPACITY")),
            Is.EqualTo((PqzNative.Ok, PqzNative.Revert, PqzNative.BadArgs, PqzNative.InputPanic, PqzNative.NodeFault, PqzNative.Capacity)));
        Assert.That(Def("PQZ_FFI_OUT_BYTES"), Is.EqualTo(32));
    }

    /// <summary>Review R4-C6 (plan 5h Task 8d part 2b): an input panic (status 3, the fault-hook library's
    /// <c>pqz_test_panic</c>) through <c>PqzPrecompile.Run</c> in a child process: …00, one <c>PQZ-INPUT-PANIC</c>
    /// warning, the process goes on (exit 0) and the next call verifies again.</summary>
    [Test]
    public void Input_panic_gives_zero_and_the_node_goes_on()
    {
        string hooks = Path.Combine(Repo.HooksDir, "libpqz_ffi.so");
        Assert.That(File.Exists(hooks), $"{hooks} (fault-hooks build, run.sh)");
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "panic", Repo.HooksDir, Repo.CorpusPath]) { RedirectStandardError = true, RedirectStandardOutput = true };
        using Process p = Process.Start(psi)!;
        string err = p.StandardError.ReadToEnd();
        string outp = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        TestContext.Progress.WriteLine($"panic child: exit {p.ExitCode}; stdout: {outp.Trim()}; stderr: {err.Trim()}");
        Assert.That(p.ExitCode, Is.EqualTo(0));
        Assert.That(outp, Does.Contain("panic child: ok"));
        Assert.That(err, Does.Contain("PQZ-INPUT-PANIC"));
    }

    [Test]
    public void Node_fault_exits_120_with_the_tag()
    {
        string hooks = Path.Combine(Repo.HooksDir, "libpqz_ffi.so");
        Assert.That(File.Exists(hooks), $"{hooks} (fault-hooks build, run.sh)");
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "fault", Repo.HooksDir, Repo.CorpusPath]) { RedirectStandardError = true, RedirectStandardOutput = true };
        using Process p = Process.Start(psi)!;
        string err = p.StandardError.ReadToEnd();
        string outp = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        TestContext.Progress.WriteLine($"fault child: exit {p.ExitCode}; stdout: {outp.Trim()}; stderr: {err.Trim()}");
        Assert.That(p.ExitCode, Is.EqualTo(120));
        Assert.That(err, Does.Contain("PQZ-NODE-FAULT status=4"));
    }

    /// <summary>Review 3w-delta U3h-2 on the PQZ seam (the fault-hook library): a throwing logger or stderr on the worker
    /// fault (status 4), and an exception with a throwing <c>Message</c> from the input-panic warning (Run's catch):
    /// each exit 120, never a word; a child past its bound is killed and fails this test.</summary>
    [TestCase("logger")]
    [TestCase("stderr")]
    [TestCase("message")]
    public void A_failing_diagnostic_on_the_pqz_path_still_exits_120(string variant)
    {
        Assert.That(File.Exists(Path.Combine(Repo.HooksDir, "libpqz_ffi.so")), "fault-hooks build");
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "fault", Repo.HooksDir, Repo.CorpusPath, variant]) { RedirectStandardError = true, RedirectStandardOutput = true };
        using Process p = Process.Start(psi)!;
        System.Threading.Tasks.Task<string> err = p.StandardError.ReadToEndAsync(), outp = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(120_000))
        {
            p.Kill(entireProcessTree: true);
            Assert.Fail($"fault child {variant}: still running after 120 s (killed)");
        }
        p.WaitForExit();
        TestContext.Progress.WriteLine($"fault child {variant}: exit {p.ExitCode}; stdout: {outp.Result.Trim()}; stderr: {err.Result.Trim()}");
        Assert.That(p.ExitCode, Is.EqualTo(PqzPrecompile.ExitCode), variant);
        Assert.That(outp.Result, Does.Not.Contain("must not happen"), variant);
        if (variant == "logger") Assert.That(err.Result, Does.Contain("PQZ-NODE-FAULT status=4"));
        if (variant == "message") Assert.That(err.Result, Does.Contain(PqzPrecompile.FallbackLine));
    }

    /// <summary>3zh Fable F-6: the input-panic status with a throwing logger is still the word …00 and the node goes on
    /// (exit 0), as ML-DSA's zero word.</summary>
    [Test]
    public void An_input_panic_with_a_throwing_logger_is_the_zero_word()
    {
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "fault", Repo.HooksDir, Repo.CorpusPath, "panic-logger"]) { RedirectStandardError = true, RedirectStandardOutput = true };
        using Process p = Process.Start(psi)!;
        System.Threading.Tasks.Task<string> err = p.StandardError.ReadToEndAsync(), outp = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(120_000))
        {
            p.Kill(entireProcessTree: true);
            Assert.Fail("panic-logger child: still running after 120 s (killed)");
        }
        p.WaitForExit();
        TestContext.Progress.WriteLine($"panic-logger child: exit {p.ExitCode}; stdout: {outp.Result.Trim()}; stderr: {err.Result.Trim()}");
        Assert.That(p.ExitCode, Is.EqualTo(0));
        Assert.That(outp.Result, Does.Contain("word " + new string('0', 64)));
    }

    // ---- PQP-0051 (pqz-pool L1 Task 27): op 15, the pool self-test (op 13 until the owner's numbering of 2026-12-08:
    // the Merkle hash takes op 13, the self-test op 15) ----

    private static readonly byte[] Op15 = [15, 0, 0, 0, 0];
    /// <summary>the self-test's input before 2026-12-08: no longer the self-test, a miss until op 13 is built</summary>
    private static readonly byte[] Op13 = [13, 0, 0, 0, 0];

    /// <summary>A schedule without the complete pool row set: op 15 answers <c>…00</c>, a successful call, at a miss's
    /// price (D6: <c>MinGas + 3·⌈len/32⌉</c>), without calling the library; the old probe op 13 alike.</summary>
    [Test]
    public void Op15_zero_with_incomplete_schedule()
    {
        PqzChainSpecEngineParameters p = SpecTests.Params(SpecTests.Schedule(1));
        p.CheckPool(1, PqzNative.PoolRows(), SpecTests.PoolIdGroups);
        PqzSchedule s = p.Schedules[0];
        Assert.That(s.PoolComplete, Is.False);
        long before = PqzPrecompile.FfiCalls;
        foreach (byte[] i in new byte[][] { Op15, [15, 0, 0, 0, 1], Op13 })
        {
            Result<byte[]> r = PqzPrecompile.Run(i, s);
            Assert.That(r.IsSuccess, Is.True, "op 15 never fails");
            Assert.That(r.Data, Is.EqualTo(Zero));
            Assert.That(PqzPrecompile.Gas(i, s), Is.EqualTo((ulong)(s.MinGas + 3 * ((i.Length + 31) / 32))), "a miss's price");
        }
        Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before), "no FFI call for op 15 without the pool rows");
    }

    /// <summary>A schedule with the complete pool row set: op 15 costs exactly <c>poolSelftestGas</c> (op 6's fixed
    /// form), the exact input and a wrong one alike; the exact input answers the set's digest, the wrong one <c>…00</c>.
    /// (The old probe <c>0d 00000000</c>: <see cref="Old_selftest_probe_is_a_merkle_input"/>.)</summary>
    [Test]
    public void Op15_digest_with_complete_schedule()
    {
        if (SpecTests.PoolIds.Length == 0) Assert.Ignore("no pool at " + SelfTest.Set);
        PqzChainSpecEngineParameters p = SpecTests.Params(SpecTests.WithPool(SpecTests.Schedule(1), poolSelftestGas: 123_456));
        p.CheckPool(1, PqzNative.PoolRows(), SpecTests.PoolIdGroups);
        PqzSchedule s = p.Schedules[0];
        Assert.That(s.PoolComplete);
        Assert.That(PqzPrecompile.Gas(Op15, s), Is.EqualTo(123_456UL));
        Assert.That(PqzPrecompile.Gas([15, 0, 0, 0, 1], s), Is.EqualTo(123_456UL));
        Assert.That(Show(PqzPrecompile.Run(Op15, s)), Is.EqualTo(PqzSetIds.PoolSelftest));
        Assert.That(PqzPrecompile.Run([15, 0, 0, 0, 1], s).Data, Is.EqualTo(Zero));
    }

    /// <summary>An ordinary (non-pool id) row naming the self-test's op, 15, is refused at start-up, as op 6's: the
    /// self-test is priced by <c>poolSelftestGas</c>, never by a row.</summary>
    [Test]
    public void Ordinary_row_naming_selftest_op_refused()
    {
        Assert.DoesNotThrow(() => SpecTests.Params(SpecTests.Schedule(1)).Validate(), "control: the schedule without the row");
        JsonObject s = SpecTests.Schedule(1);
        s["pqz"]!.AsArray().Add(new JsonObject { ["op"] = 15, ["id"] = "0x" + PqzSetIds.PqzlId, ["stmtLen"] = 1000, ["gas"] = 1_000_000 });
        Exception? e = Assert.Catch<Exception>(() => SpecTests.Params(s).Validate());
        Assert.That(e!.ToString(), Does.Contain("op 15 (1..255, not 6, 13 or 15)"));
    }

    /// <summary>The plugin's pool proof rows are exactly ops 8 to 12, 14, 17 and 20 to 22 (<c>stmt</c>'s <c>is_pool_op</c>), never
    /// "8 to 14 but the self-test": under an otherwise complete schedule an extra row at op 13 or op 15 with a legitimate
    /// pool id is refused at start-up and never counted as a pool row; op 14's rows count.</summary>
    [Test]
    public void Pool_proof_rows_are_exactly_8_to_12_14_17_and_20_to_22()
    {
        for (int op = 0; op < 256; op++)
            Assert.That(PqzSchedule.IsPoolOp(op), Is.EqualTo(op is (>= 8 and <= 12) or 14 or 17 or (>= 20 and <= 22)), $"IsPoolOp({op})");
        if (SpecTests.PoolIds.Length == 0) Assert.Ignore("no pool at " + SelfTest.Set);
        PoolRow[] lib = PqzNative.PoolRows();
        Assert.That(lib.Select(r => r.Op).Distinct().OrderBy(o => o), Is.EqualTo(new[] { 8, 9, 10, 11, 12, 14, 17, 20, 21, 22 }), "the library's pool ops");
        PqzChainSpecEngineParameters ok = SpecTests.Params(SpecTests.WithPool(SpecTests.Schedule(1)));
        Assert.DoesNotThrow(() => ok.CheckPool(1, lib, SpecTests.PoolIdGroups), "control: the complete schedule");
        Assert.That(ok.Schedules[0].PoolComplete);
        int at14 = Array.FindIndex(lib, r => r.Op == 14);
        Exception? e = Assert.Throws<ArgumentException>(() => SpecTests.Params(SpecTests.WithPool(SpecTests.Schedule(1), skip: at14)).CheckPool(1, lib, SpecTests.PoolIdGroups));
        Assert.That(e!.Message, Does.Contain("without the complete row set"), "an op 14 row is counted");
        foreach (int op in new[] { 13, 15 })
            foreach (string id in SpecTests.PoolIds)
            {
                JsonObject s = SpecTests.WithPool(SpecTests.Schedule(1));
                s["pqz"]!.AsArray().Add(new JsonObject { ["op"] = op, ["id"] = "0x" + id, ["stmtLen"] = lib[0].StmtLen, ["gas"] = 2_000_000 });
                Assert.Catch<Exception>(() => SpecTests.Params(s).CheckPool(1, lib, SpecTests.PoolIdGroups), $"an op {op} row under pool id {id[..8]}");
            }
    }

    /// <summary>The start-up probe of op 15 (<see cref="SelfTest.PoolProbe"/>, inside <see cref="SelfTest.CheckLibrary"/>):
    /// a library whose op 15 answers another digest is refused; the library itself passes.</summary>
    [Test]
    public void Pool_selftest_mismatch_refused()
    {
        if (SpecTests.PoolIds.Length == 0) Assert.Ignore("no pool at " + SelfTest.Set);
        Assert.DoesNotThrow(() => SelfTest.PoolProbe(PqzNative.Call), "control: the library");
        SelfTest.Precompile wrong = (i, o) =>
        {
            int st = PqzNative.Call(i, o);
            if (i.Length > 0 && i[0] == 15) o[31] ^= 1;
            return st;
        };
        Exception? e = Assert.Throws<InvalidOperationException>(() => SelfTest.PoolProbe(wrong));
        Assert.That(e!.Message, Does.StartWith("op 15 (the pool self-test)"));
        string own = SelfTest.LibrarySha256();
        Assert.Throws<InvalidOperationException>(() => SelfTest.CheckLibrary(wrong, own), "CheckLibrary runs the probe");
    }

    // ---- PQP-0054 (the Merkle hash plan's Task 9): op 13's price, its miss and its returned length ----

    /// <summary>One row of the set's <c>merkle-op.json</c> (Task 4: the precompile's counted answer).</summary>
    public sealed record MerkleRow(string Class, string Name, int Matrix, byte[] Input, int Status, int Len, byte[] Output);

    /// <summary>The set's <c>smartcontracts/vectors/pqz-pool/&lt;set&gt;/merkle-op.json</c>; a missing file fails.</summary>
    public static List<MerkleRow> MerkleRows() =>
        JsonNode.Parse(File.ReadAllText(Repo.Path_("smartcontracts", "vectors", "pqz-pool", Repo.Set, "merkle-op.json")))!["rows"]!.AsArray()
            .Select(r => new MerkleRow((string)r!["class"]!, (string)r["name"]!, (string)r["matrix"]! == "mds" ? 0 : 1, Hex.B((string)r["input"]!),
                (int)r["status"]!, (int)r["len"]!, Hex.B((string)r["output"]!))).ToList();

    /// <summary>A schedule with the complete pool row set and <see cref="SpecTests.MerklePrices"/> (start-up check run).</summary>
    private static PqzSchedule CompleteSchedule()
    {
        PqzChainSpecEngineParameters p = SpecTests.Params(SpecTests.WithPool(SpecTests.Schedule(1), poolSelftestGas: 123_456));
        p.CheckPool(1, PqzNative.PoolRows(), SpecTests.PoolIdGroups);
        Assert.That(p.Schedules[0].PoolComplete, "the complete schedule");
        return p.Schedules[0];
    }

    /// <summary>A schedule without any pool field (start-up check run): op 13 is a miss there.</summary>
    private static PqzSchedule PoolFreeSchedule()
    {
        PqzChainSpecEngineParameters p = SpecTests.Params(SpecTests.Schedule(1));
        p.CheckPool(1, PqzNative.PoolRows(), SpecTests.PoolIdGroups);
        Assert.That(p.Schedules[0].PoolComplete, Is.False);
        return p.Schedules[0];
    }

    private static void NeedPool()
    {
        if (SpecTests.PoolIds.Length == 0) Assert.Ignore("no pool at " + SelfTest.Set);
    }

    private static ulong Miss(PqzSchedule s, int len) => (ulong)(s.MinGas + 3L * ((len + 31) / 32));

    /// <summary>Every row of <c>merkle-op.json</c> through the plugin and the real library under a complete schedule:
    /// success, the returned length and every byte equal the row's; each result length (32, 64, 128, 2,048) per matrix,
    /// a valid and a refused <c>PATH</c> among them.</summary>
    [Test]
    public void MerkleHash_vector_rows_through_plugin()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule();
        List<MerkleRow> rows = MerkleRows();
        List<string> bad = [];
        HashSet<(int, int)> lens = [];
        HashSet<int> refusedPath = [], validPath = [];
        foreach (MerkleRow r in rows)
        {
            Assert.That(r.Status, Is.EqualTo(PqzNative.Ok), r.Name);
            Result<byte[]> got = PqzPrecompile.Run(r.Input, s);
            if (!got.IsSuccess || got.Data!.Length != r.Len || !got.Data.AsSpan().SequenceEqual(r.Output))
                bad.Add($"{r.Name}: {(got.IsSuccess ? $"{got.Data!.Length} bytes" : "fail " + got.Error)}, want {r.Len}");
            lens.Add((r.Matrix, r.Len));
            if (r.Input.Length > 2 && r.Input[2] == 1) (r.Len == 32 ? refusedPath : validPath).Add(r.Matrix);
        }
        TestContext.Progress.WriteLine($"merkle-op.json through PqzPrecompile.Run: {rows.Count} rows, {bad.Count} wrong");
        Assert.That(bad, Is.Empty);
        foreach (int m in new[] { 0, 1 })
        {
            foreach (int len in new[] { 32, 64, 128, 2048 }) Assert.That(lens, Does.Contain((m, len)), $"matrix {m}: a row of {len} bytes");
            Assert.That(refusedPath, Does.Contain(m), $"matrix {m}: a refused PATH");
            Assert.That(validPath, Does.Contain(m), $"matrix {m}: a valid PATH");
        }
    }

    /// <summary>Review Focus 1: a refused <c>PATH</c> behind a 2,048-byte buffer is 32 bytes, never the buffer.</summary>
    [Test]
    public void MerkleHash_refused_path_returns_32_bytes()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule();
        MerkleRow valid = MerkleRows().First(r => r.Input[2] == 1 && r.Len == 2048);
        Assert.That(PqzPrecompile.Run(valid.Input, s).Data, Is.EqualTo(valid.Output), "control: a valid PATH, 2,048 bytes");
        byte[] bad = (byte[])valid.Input.Clone();
        bad[3] = 1; // a non-zero header pad byte
        Result<byte[]> r = PqzPrecompile.Run(bad, s);
        Assert.That(r.IsSuccess, "a refusal is a successful call");
        Assert.That(r.Data, Is.EqualTo(Zero), "exactly the 32-byte zero word");
        MerkleRow refused = MerkleRows().First(x => x.Input.Length > 2 && x.Input[2] == 1 && x.Input[1] <= 1 && x.Len == 32);
        Assert.That(PqzPrecompile.Run(refused.Input, s).Data, Is.EqualTo(Zero), refused.Name);
    }

    /// <summary>With enough gas, 524,288 B of op 13 input is a refusal (a wrong length: 32 bytes) and 524,289 B a failed
    /// call, as for every op.</summary>
    [Test]
    public void MerkleHash_max_input_boundary()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule();
        byte[] max = new byte[PqzNative.MaxInput];
        max[0] = 13;
        max[2] = 1;
        Assert.That(PqzPrecompile.Gas(max, s), Is.EqualTo(107UL), "the PATH / MDS price, no length term");
        Result<byte[]> r = PqzPrecompile.Run(max, s);
        Assert.That(r.IsSuccess && r.Data!.Length == 32 && r.Data.AsSpan().SequenceEqual(Zero), "MAX_INPUT: success, the zero word");
        byte[] over = new byte[PqzNative.MaxInput + 1];
        over[0] = 13;
        over[2] = 1;
        Assert.That(PqzPrecompile.Run(over, s).IsError, "MAX_INPUT + 1: a failed call");
    }

    /// <summary>The four (matrix, mode) cases: the gas is that field's fixed price exactly, charged once with no length
    /// term, for a valid body and for a refused, priceable body behind the same three bytes.</summary>
    [TestCase(0, 0, 101UL)]
    [TestCase(1, 0, 103UL)]
    [TestCase(0, 1, 107UL)]
    [TestCase(1, 1, 109UL)]
    public void MerkleHash_selected_price_good_and_bad_body(int matrix, int mode, ulong gas)
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule();
        MerkleRow good = MerkleRows().First(r => r.Input[1] == matrix && r.Input[2] == mode && r.Len != 32);
        Assert.That(PqzPrecompile.Gas(good.Input, s), Is.EqualTo(gas), good.Name);
        Assert.That(PqzPrecompile.Run(good.Input, s).Data, Is.EqualTo(good.Output), good.Name);
        byte[] bad = (byte[])good.Input.Clone();
        bad[3] = 1;
        Assert.That(PqzPrecompile.Gas(bad, s), Is.EqualTo(gas), "a refused body pays the selected price");
        Assert.That(PqzPrecompile.Run(bad, s).Data, Is.EqualTo(Zero), "a refused body: the zero word");
        byte[] shortBody = good.Input[..40];
        Assert.That(PqzPrecompile.Gas(shortBody, s), Is.EqualTo(gas), "a short body: the same price");
        Assert.That(PqzPrecompile.Run(shortBody, s).Data, Is.EqualTo(Zero));
    }

    /// <summary>The miss: a one- or two-byte header, matrix 2, mode 2, and a valid input under a schedule without the
    /// complete pool set: the zero word, <c>MinGas + 3·⌈len/32⌉</c>, no native call.</summary>
    [Test]
    public void MerkleHash_miss_cases_price_and_no_native_call()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule(), free = PoolFreeSchedule();
        byte[] valid = MerkleRows().First(r => r.Len == 128).Input;
        long b0 = PqzPrecompile.FfiCalls;
        Assert.That(PqzPrecompile.Run(valid, s).Data!.Length, Is.EqualTo(128), "control: the valid input under the complete schedule");
        Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(b0 + 1), "control: one native call");
        byte[] m2 = (byte[])valid.Clone();
        m2[1] = 2;
        byte[] mode2 = (byte[])valid.Clone();
        mode2[2] = 2;
        foreach ((string name, byte[] x, PqzSchedule sch) in new[] { ("one byte", new byte[] { 13 }, s), ("two bytes", new byte[] { 13, 0 }, s), ("matrix 2", m2, s), ("mode 2", mode2, s), ("incomplete schedule", valid, free) })
        {
            long before = PqzPrecompile.FfiCalls;
            Assert.That(PqzPrecompile.Gas(x, sch), Is.EqualTo(Miss(sch, x.Length)), name + ": a miss's price");
            Result<byte[]> r = PqzPrecompile.Run(x, sch);
            Assert.That(r.IsSuccess && r.Data!.AsSpan().SequenceEqual(Zero), name + ": the zero word");
            Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before), name + ": no native call");
        }
    }

    /// <summary>The four prices (below every proof row) are in neither <c>MinGas</c> nor op 15's price.</summary>
    [Test]
    public void MinGas_and_selftest_price_ignore_merkle_hash()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule();
        Assert.That(s.MinGas, Is.EqualTo(s.Pqz.Min(r => r.Gas)), "MinGas: the smallest (op, id, stmtLen) row");
        Assert.That(s.MinGas, Is.GreaterThan(SpecTests.MerklePrices.Max()), "the fixture: every op 13 price below every row");
        Assert.That(PqzPrecompile.Gas([15, 0, 0, 0, 0], s), Is.EqualTo(123_456UL), "op 15: poolSelftestGas");
        Assert.That(PqzPrecompile.Gas([1, 0, 0], s), Is.EqualTo(Miss(s, 3)), "another miss: MinGas + 3");
    }

    /// <summary>The self-test's input before 2026-12-08, <c>0d 00000000</c>: under the complete schedule an op 13 input
    /// (matrix 0, <c>APPEND</c>) at exactly <c>poolAppendMdsGas</c>, its body short, so the zero word; under the pool-free
    /// schedule a miss: <c>MinGas + 3</c>, the zero word, no native call.</summary>
    [Test]
    public void Old_selftest_probe_is_a_merkle_input()
    {
        NeedPool();
        PqzSchedule s = CompleteSchedule(), free = PoolFreeSchedule();
        Assert.That(PqzPrecompile.Gas(Op13, s), Is.EqualTo(101UL), "poolAppendMdsGas");
        long before = PqzPrecompile.FfiCalls;
        Result<byte[]> r = PqzPrecompile.Run(Op13, s);
        Assert.That(r.IsSuccess && r.Data!.AsSpan().SequenceEqual(Zero), "the zero word");
        Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before + 1), "priced: the native call refuses it");
        Assert.That(PqzPrecompile.Gas(Op13, free), Is.EqualTo((ulong)(free.MinGas + 3)), "pool-free: a miss's price");
        before = PqzPrecompile.FfiCalls;
        r = PqzPrecompile.Run(Op13, free);
        Assert.That(r.IsSuccess && r.Data!.AsSpan().SequenceEqual(Zero), "pool-free: the zero word");
        Assert.That(PqzPrecompile.FfiCalls, Is.EqualTo(before), "pool-free: no native call");
    }
}

/// <summary>The calibration's selection (owner 2026-12-08; the Merkle hash plan's Task 11: op 13 joins the pool group, so
/// the pool dry run is entered by <c>--ops 13,15</c>, was <c>--ops 15</c> alone, now refused): the production entry
/// <c>Cal.Exec</c> on the set's library, its main corpus and its pool corpus (<c>corpus.py --pool</c>, beside the main
/// corpus at the default set, else <c>PQZ_POOL_CORPUS</c>: another set's file beside it is never taken). The start-up probe runs before the selection, so its success alone proves nothing:
/// the test requires the pool dry run's op 15 line, op 13's four cases, a positive row count and no wrong answer.</summary>
public class CalibrateTests
{
    public static string PoolCorpus() => Environment.GetEnvironmentVariable("PQZ_POOL_CORPUS")
        ?? (Repo.Set == "n2304-kmax4096" ? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(Repo.CorpusPath))!, "corpus-pool.jsonl")
            : throw new InvalidOperationException($"PQZ_POOL_CORPUS: the pool corpus of {Repo.Set} (corpus.py --pool)"));

    [Test]
    public void Calibrate_pool_dry_13_15()
    {
        if (SpecTests.PoolIds.Length == 0) Assert.Ignore("no pool at " + SelfTest.Set);
        string pool = PoolCorpus();
        string ceil = Repo.Path_("pqz-core", "nethermind", "pool-ceilings.json");
        string tmp = Directory.CreateTempSubdirectory("pqz-calibrate-").FullName;
        Func<long> clock = Cal.Clock;
        Cal.Clock = () => throw new InvalidOperationException("a clock read in --dry");
        try
        {
            string fresh = Path.Combine(tmp, "fresh.jsonl");
            File.WriteAllText(fresh, "");
            int rc = Cal.Exec(["run", Repo.CorpusPath, fresh, tmp, tmp, "--ops", "13,15", "--dry", "--label", "dry", "--pool", pool, "--ceilings", ceil]);
            string log = File.ReadAllText(Path.Combine(tmp, "dry.txt"));
            TestContext.Progress.WriteLine(string.Join("\n", log.Split('\n').Where(l => l.StartsWith("op 1") || l.StartsWith("| 13 ") || l.StartsWith("pool dry") || l.StartsWith("WRONG"))));
            Assert.That(log, Does.Contain("op 15: the set's digest"), "the pool dry run's op 15 line");
            Assert.That(log, Does.Contain("op 13: 4 mode and matrix cases"), "op 13's four cases");
            Match m = Regex.Match(log, @"pool dry: (\d+) rows, (\d+) corpus inputs, wrong answers (\d+)");
            Assert.That(m.Success, "the pool dry run's summary");
            Assert.That(int.Parse(m.Groups[1].Value), Is.GreaterThan(0), "pool rows");
            Assert.That(int.Parse(m.Groups[3].Value), Is.EqualTo(0), "wrong answers");
            Assert.That(rc, Is.EqualTo(0));
        }
        finally
        {
            Cal.Clock = clock;
            Directory.Delete(tmp, true);
        }
    }

    /// <summary>The rows a calibration must give, from the set's committed schedule: the last of chain/engine-pqz.json at the
    /// default set; another set has its ordinary rows in chain/engine-pqz-provisional-&lt;n…&gt;.json and its pool rows in the
    /// library's table, which start-up holds a schedule to. That table is the calibrator's own list too, so for these pool rows
    /// the comparison finds nothing: what holds them is <c>Pool.Run</c>'s check of the list against <c>pool-ceilings.json</c>,
    /// whose keys come from the vectors.</summary>
    static List<(int op, string row)> ScheduledRows()
    {
        bool whole = Repo.Set == "n2304-kmax4096";
        JsonNode file = JsonNode.Parse(File.ReadAllText(Repo.Path_("pqz-core", "nethermind", "chain", whole ? "engine-pqz.json" : $"engine-pqz-provisional-{Repo.Set.Split('-')[0]}.json")))!;
        JsonArray rows = file["schedules"]!.AsArray()[^1]!["pqz"]!.AsArray();
        var want = rows.Select(r => ((int)r!["op"]!, $"| {r["op"]} | {((string)r["id"]!)[2..10]} | {r["stmtLen"]}{(r["legs"] is { } m ? $" [{m}, {r["auditorOn"]}]" : "")} |")).ToList();
        if (!whole && SpecTests.PoolIds.Length != 0) want.AddRange(Pool.LibKeys().Select(k => (k.op, $"| {k.op} | {k.id[..8]} | {k.len} |")));
        return want;
    }

    /// <summary>Every row of the set's schedule has its calibration row and no other row is there (plan
    /// 2026-12-22-pqz-taxed-payment B1; SAU-0025): --ops names the schedule's own ops (with 13, the pool group's), no clock. An
    /// op 17 row without a corpus proof is "via dearest" until fresh.jsonl holds a proof of its key, and a fresh proof that
    /// answers 0 fails the run (the negative control). A named op without a row is refused, and so is --no-pq without --ops.</summary>
    [Test]
    public void Calibrate_dry_covers_every_scheduled_row()
    {
        bool hasPool = SpecTests.PoolIds.Length != 0;
        List<(int op, string row)> want = ScheduledRows();
        string tmp = Directory.CreateTempSubdirectory("pqz-calibrate-").FullName;
        Func<long> clock = Cal.Clock;
        Cal.Clock = () => throw new InvalidOperationException("a clock read in --dry");
        string fresh = Path.Combine(tmp, "fresh.jsonl"), pool = Path.Combine(tmp, "pool.jsonl");
        (int rc, string[] log) Run(string corpus, string freshLines, params string[] sel)
        {
            File.WriteAllText(fresh, freshLines);
            int rc = Cal.Exec(["run", corpus, fresh, tmp, tmp, "--dry", "--label", "dry", "--pool", pool,
                "--ceilings", Repo.Path_("pqz-core", "nethermind", "pool-ceilings.json"), "--ops", .. sel]);
            if (rc == 2) return (rc, []);
            // the log is the process': this run's part starts at the last header
            string log = File.ReadAllText(Path.Combine(tmp, "dry.txt"));
            return (rc, log[log.LastIndexOf("# dry run (")..].Split('\n'));
        }
        try
        {
            Assert.That(Cal.Exec(["run", "none", "none", tmp, tmp, "--no-pq"]), Is.EqualTo(2));
            string one = Path.Combine(tmp, "one.jsonl");
            File.WriteAllText(one, File.ReadLines(Repo.CorpusPath).First(l => l.StartsWith("{\"kind\": \"honest\"")) + "\n");
            int has = (int)JsonNode.Parse(File.ReadAllText(one))!["op"]!;
            Assert.That(Run(one, "", $"{has}").rc, Is.EqualTo(0), "a corpus of one op (positive control)");
            foreach (int op in want.Select(r => r.op).Distinct().Where(o => o != has && !PqzSchedule.IsPoolOp(o)))
                Assert.That(Run(one, "", $"{has},{op}").rc, Is.EqualTo(2), $"op {op} named and without a row");

            JsonObject? moved = null;
            if (hasPool)
            {
                List<string> lines = [.. File.ReadLines(PoolCorpus())];
                // the first op 17 proof that is no dearest one leaves the corpus (only the design set has one)
                int i = lines.FindIndex(l => JsonNode.Parse(l)! is var o && (string)o["kind"]! == "honest" && (int)o["op"]! == 17 && !(bool)o["dearest"]!);
                Assert.That(i >= 0, Is.EqualTo(Repo.Set == "n2304-kmax4096"));
                if (i >= 0) { moved = JsonNode.Parse(lines[i])!.AsObject(); lines.RemoveAt(i); }
                File.WriteAllLines(pool, lines);
            }
            var (rc, log) = Run(Repo.CorpusPath, "", string.Join(",", want.Select(r => r.op).Concat(hasPool ? [PqzSchedule.OpPoolMerkleHash] : []).Distinct()));
            Assert.That(rc, Is.EqualTo(0), string.Join("\n", log.Where(l => l.Contains("WRONG"))));
            // an ordinary row names its id, a pool row gives the id's first 8 digits; op 13 has its own cases and no row
            Dictionary<string, string> name = Corpus.Ids.ToDictionary(k => k.Key, k => k.Value[..8]);
            List<string> got = log.Where(l => Regex.IsMatch(l, @"^\| \d+ \| \w+ \| \d+( \[\d+, \d\])? \|")).Select(l => l.Split('|')).Where(c => c[1] != " 13 ")
                .Select(c => $"|{c[1]}| {name.GetValueOrDefault(c[2].Trim(), c[2].Trim())} |{c[3]}|").ToList();
            Assert.That(got, Is.EquivalentTo(want.Select(r => r.row)), "the calibration's rows are the schedule's");
            if (moved is null) return;
            string id = ((string)moved["id"]!)[2..10], row = $"| 17 | {id} | {(int)moved["stmt_len"]!} | ", input = (string)moved["input"]!;
            string[] only = ["13,17", "--pool-rows", $"17:{id}:{(int)moved["stmt_len"]!}"];
            string Line(string hex) => new JsonObject { ["id"] = "pqzh_pool_tax", ["form"] = "own", ["op"] = 17, ["input"] = hex }.ToJsonString() + "\n";
            Assert.That(log.Single(l => l.StartsWith(row)), Does.Contain("via dearest"), "no proof of the key");
            (rc, log) = Run(one, Line(input), only);
            Assert.That(rc, Is.EqualTo(0));
            Assert.That(log.Single(l => l.StartsWith(row)), Does.StartWith(row + "own | 1 | "), "the fresh proof of the key");
            (rc, log) = Run(one, Line(input[..^2] + (input.EndsWith("00") ? "01" : "00")), only);
            Assert.That(rc, Is.EqualTo(1), "a fresh proof that does not verify");
        }
        finally
        {
            Cal.Clock = clock;
            Directory.Delete(tmp, true);
        }
    }

    /// <summary>Owner 2026-12-13: a --pool-rows selector naming no pool row, several, or malformed is refused by name;
    /// through Exec, rc 2 and nothing written, before any clock read (the clock throws here), dry or priced; a selector
    /// naming one row each passes (positive control, on synthetic keys and on the library's).</summary>
    [Test]
    public void Calibrate_pool_rows_selector_refused_by_name()
    {
        List<(int op, uint len, string id)> keys = [(9, 648, "0217a990aa"), (9, 648, "0217a990bb"), (9, 680, "0217a990aa"), (10, 55992, "1ac4d8e7cc")];
        Assert.That(Pool.PoolRowsGap(keys, ["9:0217a990a:648", "10:1ac4d8e7:55992"], out var pick), Is.Null, "positive control");
        Assert.That(pick, Is.EqualTo(new[] { keys[0], keys[3] }));
        foreach (var (sel, want) in new[] { ("9:0217a990:648", "names 2 pool rows"), ("9:0217a990aa:649", "names 0 pool rows"),
            ("9:0217a9:648", "8 or more hex digits"), ("9:0217a990aa", "not op:id:stmtLen"), ("x:0217a990aa:648", "not op:id:stmtLen") })
            Assert.That(Pool.PoolRowsGap(keys, [sel], out _), Does.Contain(want), sel);
        Assert.That(Pool.PoolRowsGap(keys, [], out _), Does.Contain("no selector"));
        if (SpecTests.PoolIds.Length == 0) Assert.Pass("synthetic keys only: no pool at " + SelfTest.Set);
        Assert.That(Pool.LibKeys(), Is.Not.Empty, "the library has pool rows at this set");
        var lib = Pool.LibKeys()[0];
        Assert.That(Pool.PoolRowsGap(Pool.LibKeys(), [$"{lib.op}:{lib.id[..8]}:{lib.len}"], out _), Is.Null, "a library row (positive control)");
        Func<long> clock = Cal.Clock;
        TextWriter stdout = Console.Out;
        Cal.Clock = () => throw new InvalidOperationException("a clock read before the selection was decided");
        try
        {
            foreach (string sel in new[] { $"{lib.op}:{lib.id[..8]}:{lib.len + 1}", "9:0217a9:648" })
                foreach (bool dry in new[] { false, true })
                {
                    string tmp = Directory.CreateTempSubdirectory("pqz-calibrate-").FullName;
                    try
                    {
                        StringWriter o = new();
                        Console.SetOut(o);
                        string[] a = ["run", Path.Combine(tmp, "none.jsonl"), Path.Combine(tmp, "none.jsonl"), tmp, Path.Combine(tmp, "out"), "--ops", "8,9,10,11,12,13,14,15", "--pool-rows", sel, "--label", "x"];
                        int rc = Cal.Exec(dry ? [.. a, "--dry"] : a);
                        Console.SetOut(stdout);
                        Assert.That(o.ToString(), Does.Contain($"--pool-rows {sel}").And.Contain("nothing timed, no schedule written"), $"{sel} dry {dry}");
                        Assert.That(rc, Is.EqualTo(2), $"{sel} dry {dry}");
                        Assert.That(Directory.Exists(Path.Combine(tmp, "out")), Is.False, $"{sel} dry {dry}: nothing written");
                    }
                    finally
                    {
                        Console.SetOut(stdout);
                        Directory.Delete(tmp, true);
                    }
                }
        }
        finally
        {
            Cal.Clock = clock;
        }
    }

    /// <summary>The Merkle hash plan's Task 11: a selection naming pool ops and not op 13, op 15 alone (a selection that
    /// reaches no pool branch, which a group holding 8 or 14 would hide), or op 13 alone prints its missing group and
    /// writes nothing, decided before any clock read (the clock throws here), dry or priced.</summary>
    [Test]
    public void MerkleHash_selector_incomplete_writes_nothing()
    {
        Func<long> clock = Cal.Clock;
        TextWriter stdout = Console.Out;
        Cal.Clock = () => throw new InvalidOperationException("a clock read before the selection was decided");
        try
        {
            foreach (string sel in new[] { "8,9,10,11,12,14,15", "15", "13" })
                foreach (bool dry in new[] { false, true })
                {
                    string tmp = Directory.CreateTempSubdirectory("pqz-calibrate-").FullName;
                    try
                    {
                        StringWriter o = new();
                        Console.SetOut(o);
                        string[] a = ["run", Path.Combine(tmp, "none.jsonl"), Path.Combine(tmp, "none.jsonl"), tmp, Path.Combine(tmp, "out"), "--ops", sel, "--label", "x"];
                        int rc = Cal.Exec(dry ? [.. a, "--dry"] : a);
                        Console.SetOut(stdout);
                        string want = sel == "13" ? "op 13 without a pool op" : "pool ops without op 13";
                        Assert.That(o.ToString(), Does.Contain(want).And.Contain("no schedule written"), $"--ops {sel} dry {dry}");
                        Assert.That(rc, Is.EqualTo(2), $"--ops {sel} dry {dry}");
                        Assert.That(Directory.Exists(Path.Combine(tmp, "out")), Is.False, $"--ops {sel} dry {dry}: nothing written");
                    }
                    finally
                    {
                        Console.SetOut(stdout);
                        Directory.Delete(tmp, true);
                    }
                }
            Assert.That(Cal.MerkleGroupGap([8, 9, 10, 11, 12, 13, 14, 15]), Is.Null, "the complete group (positive control)");
            Assert.That(Cal.MerkleGroupGap([13, 15]), Is.Null);
            Assert.That(Cal.MerkleGroupGap([13, 17]), Is.Null, "op 17 is a pool op");
            Assert.That(Cal.MerkleGroupGap([16, 17]), Does.Contain("pool ops without op 13"));
            Assert.That(Cal.MerkleGroupGap(null), Is.Null, "no --ops: every op");
            Assert.That(Cal.MerkleGroupGap([7]), Is.Null, "no pool op, no op 13");
        }
        finally
        {
            Cal.Clock = clock;
        }
    }

    /// <summary>The Merkle hash plan's Task 11 (PQP-0054): op 13's price selection over fixed samples, no clock. The two
    /// APPEND shapes at constant 2 and 7 ms, controls at 101 ms (enough to move a p99 they entered), PATH at 5 ms: the
    /// APPEND p99 is 7 whichever shape is the dearer, PATH keeps its own, the controls' p99 is reported apart; with
    /// t_ecMul = 6 the production conversion gives 7,000 for 7, 5,000 for 5 (a literal 7 is never a price).</summary>
    [Test]
    public void MerkleHash_price_selection_over_fixed_samples()
    {
        static List<double> C(double v, int n) => Enumerable.Repeat(v, n).ToList();
        foreach ((double a32, double a31) in new[] { (2.0, 7.0), (7.0, 2.0) })
        {
            List<Pool.MerkleSamples> samples = [];
            for (int matrix = 0; matrix <= 1; matrix++)
            {
                samples.Add(new(matrix, 0, "append-32", false, C(a32, 100)));
                samples.Add(new(matrix, 0, "append-31", false, C(a31, 100)));
                samples.Add(new(matrix, 0, "refusal", true, C(101, 60)));
                samples.Add(new(matrix, 1, "path", false, C(5, 100)));
                samples.Add(new(matrix, 1, "refusal", true, C(101, 60)));
            }
            List<Pool.MerklePrice> p = Pool.SelectMerkle(samples, 6);
            Assert.That(p.Select(x => x.Field), Is.EqualTo(PqzSchedule.MerkleFields), "the four fields, in the schedule's order");
            foreach (Pool.MerklePrice x in p)
            {
                bool append = x.Field.StartsWith("poolAppend");
                Assert.That(x.P99Ms, Is.EqualTo(append ? 7.0 : 5.0), $"{x.Field} ({a32}, {a31})");
                Assert.That(x.Shape, Is.EqualTo(append ? (a32 > a31 ? "append-32" : "append-31") : "path"), x.Field);
                Assert.That(x.ControlP99Ms, Is.EqualTo(101.0), $"{x.Field}: the controls apart");
                Assert.That(x.Gas, Is.EqualTo(append ? 7_000 : 5_000), x.Field);
            }
        }
        Assert.That((Cal.GasOf(7, 6), Cal.GasOf(2, 6), Cal.GasOf(101, 6)), Is.EqualTo((7_000L, 2_000L, 101_000L)));
        // a missing APPEND shape is refused, never priced on one shape
        List<Pool.MerkleSamples> one = [];
        for (int matrix = 0; matrix <= 1; matrix++)
        {
            one.Add(new(matrix, 0, "append-32", false, C(2, 10)));
            one.Add(new(matrix, 1, "path", false, C(5, 10)));
        }
        Assert.Throws<InvalidOperationException>(() => Pool.SelectMerkle(one, 6));
    }

    /// <summary>Final review C-1 (PQP-0053): a key shared by two variants is priced from the dearest group's own p99, no
    /// clock. Six slow samples among one variant's 500 move its p99 and are past the p99 of the two variants' 1,000
    /// together; the same for its adversarial groups.</summary>
    [Test]
    public void Pool_row_price_is_the_dearest_groups_own_p99()
    {
        static List<double> Tail(double v, double slow) => [.. Enumerable.Repeat(v, 494), .. Enumerable.Repeat(slow, 6)];
        static List<double> C(double v) => Enumerable.Repeat(v, 500).ToList();
        Assert.That(Cal.Pct([.. Tail(2, 9), .. C(2)], 0.99), Is.EqualTo(2.0), "the control: the pooled p99 hides the tail");
        Pool.RowTime t = Pool.SelectRow([new("a", false, C(2)), new("b", false, Tail(2, 9)), new("a: flips", true, C(1)), new("b: flips", true, C(3))]);
        Assert.That((t.P50Valid, t.P99Valid, t.P99Adversarial, t.Worst, t.TRow), Is.EqualTo((2.0, 9.0, 3.0, "b: flips", 9.0)), "a valid tail");
        t = Pool.SelectRow([new("a", false, C(2)), new("b", false, C(2)), new("a: flips", true, Tail(1, 11)), new("b: flips", true, C(3))]);
        Assert.That((t.P99Valid, t.P99Adversarial, t.Worst, t.TRow), Is.EqualTo((2.0, 11.0, "a: flips", 11.0)), "an adversarial tail");
        Assert.Throws<InvalidOperationException>(() => Pool.SelectRow([new("a", true, C(2))]), "no valid group");
    }

    /// <summary>Owner 2026-12-13: p95 beside p99, information only. The six slow samples of 500 are past p95 and inside
    /// p99: p95 stays 2 while t_row and the price stay p99's 9; over random samples p95 never exceeds p99; the timed pool
    /// table carries the p95 column and the p95 gas column beside the p99 ones.</summary>
    [Test]
    public void Pool_row_p95_is_information_beside_p99()
    {
        static List<double> Tail(double v, double slow) => [.. Enumerable.Repeat(v, 494), .. Enumerable.Repeat(slow, 6)];
        static List<double> C(double v) => Enumerable.Repeat(v, 500).ToList();
        Pool.RowTime t = Pool.SelectRow([new("a", false, C(2)), new("b", false, Tail(2, 9)), new("a: flips", true, C(1)), new("b: flips", true, C(3))]);
        Assert.That((t.P95Valid, t.TRow95, t.P99Valid, t.TRow), Is.EqualTo((2.0, 3.0, 9.0, 9.0)));
        Random r = new(7622);
        for (int i = 0; i < 200; i++)
        {
            List<double> S() => Enumerable.Range(0, 1 + r.Next(600)).Select(_ => r.NextDouble() * (r.Next(20) == 0 ? 50 : 5)).ToList();
            t = Pool.SelectRow([new("a", false, S()), new("b", false, S()), new("a: flips", true, S())]);
            Assert.That(t.P95Valid, Is.LessThanOrEqualTo(t.P99Valid), $"sample {i}");
            Assert.That(t.TRow95, Is.LessThanOrEqualTo(t.TRow), $"sample {i}");
        }
        Assert.That(Pool.TimedHeader, Does.Contain("| p50 valid ms | p95 valid ms | p99 valid ms |").And.Contain("| gas | gas at p95 (information) |"));
        Assert.That(Pool.TimedHeader.Count(c => c == '|') - 1, Is.EqualTo(15), "15 columns, as the timed rows");
    }

    /// <summary>Final review E-2 and C-7 (PQP-0054): an op 13 row's group comes from its bytes and lengths; a label naming
    /// another matrix, mode or shape, and a refusal expecting anything but the zero word, are refused; a control whose
    /// matrix or mode byte names nothing has its own group.</summary>
    [Test]
    public void MerkleHash_group_is_the_wires()
    {
        static byte[] In(int matrix, int mode, int len) => [13, (byte)matrix, (byte)mode, .. new byte[len - 3]];
        static string Out(int len) => new('1', 2 * len);
        string zero = new('0', 64);
        // positive controls: every group
        foreach ((int m, string name) in new[] { (0, "mds"), (1, "p2") })
        {
            Assert.That(Pool.MerkleKey("merkle", $"APPEND append-32 {name}", In(m, 0, 2_144), Out(64)), Is.EqualTo((m, 0, "append-32")));
            Assert.That(Pool.MerkleKey("merkle", $"APPEND append-31 {name}", In(m, 0, 2_080), Out(128)), Is.EqualTo((m, 0, "append-31")));
            Assert.That(Pool.MerkleKey("merkle", $"PATH path {name}", In(m, 1, 2_144), Out(2_048)), Is.EqualTo((m, 1, "path")));
            Assert.That(Pool.MerkleKey("merkle-control", $"PATH refusal {name}", In(m, 1, 100), zero), Is.EqualTo((m, 1, "refusal")));
            Assert.That(Pool.MerkleKey("merkle-control", $"REFUSED refusal {name}", In(m, 2, 100), zero), Is.EqualTo((-1, -1, "refusal")), "an unknown mode");
            Assert.That(Pool.MerkleKey("merkle-control", $"APPEND refusal {name}", In(255, 0, 100), zero), Is.EqualTo((-1, -1, "refusal")), "an unknown matrix");
        }
        void Refused(string why, string kind, string form, byte[] x, string expect) =>
            Assert.Throws<InvalidOperationException>(() => Pool.MerkleKey(kind, form, x, expect), why);
        Refused("another matrix", "merkle", "PATH path p2", In(0, 1, 2_144), Out(2_048));
        Refused("another mode", "merkle", "APPEND append-32 mds", In(0, 1, 2_144), Out(2_048));
        Refused("another shape", "merkle", "APPEND append-31 mds", In(0, 0, 2_144), Out(64));
        Refused("a length of no shape", "merkle", "APPEND append-32 mds", In(0, 0, 2_144), Out(128));
        Refused("a valid row of an unknown matrix", "merkle", "PATH path mds", In(2, 1, 2_144), Out(2_048));
        Refused("a refusal that answers", "merkle-control", "PATH refusal mds", In(0, 1, 100), zero[..63] + "1");
        Refused("a refusal of another matrix", "merkle-control", "PATH refusal p2", In(0, 1, 100), zero);
        Refused("a refusal of another mode", "merkle-control", "APPEND refusal mds", In(0, 1, 100), zero);
        Refused("not op 13", "merkle-control", "PATH refusal mds", [12, 0, 1], zero);
    }

    /// <summary>Final review E-1 (PQP-0053): the committed <c>pool-ceilings.json</c> holds every variant's every shape once at
    /// each set; one shape replaced by a copy of another keeps every count and is refused, naming both.</summary>
    [Test]
    public void PoolCeilings_shapes_complete_and_unique()
    {
        string path = Repo.Path_("pqz-core", "nethermind", "pool-ceilings.json");
        foreach (string set in new[] { "n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384" })
        {
            List<Pool.Shape> shapes = Pool.ReadCeilings(path, set).Values.SelectMany(x => x).ToList();
            Pool.CheckShapes(shapes);
            Assert.That(shapes, Has.Count.EqualTo(86), set);
            int i = shapes.FindIndex(x => x.Variant == "WITHDRAW A1C1L0U0 mds" && x.Name == "pass"), j = shapes.FindIndex(x => x.Variant == "WITHDRAW A1C1L0U0 mds" && x.Name == "basic");
            shapes[i] = shapes[j];
            string? why = Assert.Throws<InvalidOperationException>(() => Pool.CheckShapes(shapes))!.Message;
            Assert.That(why, Does.Contain("twice [WITHDRAW A1C1L0U0 mds basic]").And.Contain("missing [WITHDRAW A1C1L0U0 mds pass]"), set);
        }
    }

    /// <summary>Re-review Y-2 (PQP-0053, call 14): each shape sits under its own variant's key at each set; op 11's two MDS
    /// keys with their shape lists exchanged keep every variant and shape (<c>CheckShapes</c> passes) and are refused,
    /// naming a moved shape.</summary>
    [Test]
    public void PoolCeilings_shapes_under_their_keys()
    {
        string path = Repo.Path_("pqz-core", "nethermind", "pool-ceilings.json");
        foreach (string set in new[] { "n2048-kmax1024", "n2304-kmax4096", "n2560-kmax16384" })
        {
            var ceil = Pool.ReadCeilings(path, set);
            var rows = Pool.ReadRows(path, set);
            Pool.CheckKeys(ceil, rows);
            var mds = ceil.Keys.Where(k => k.op == 11 && k.id == rows["NOTE-OUT A0C0L0U0 mds"].id).ToArray();
            Assert.That(mds, Has.Length.EqualTo(2), set);
            (ceil[mds[0]], ceil[mds[1]]) = (ceil[mds[1]], ceil[mds[0]]);
            Pool.CheckShapes(ceil.Values.SelectMany(x => x));
            string? why = Assert.Throws<InvalidOperationException>(() => Pool.CheckKeys(ceil, rows))!.Message;
            Assert.That(why, Does.Contain("shapes under another key").And.Contain("NOTE-OUT A0C0L0U"), set);
        }
    }

    /// <summary>Final review C-5 and E-4: a pass that timed no PQZ row has no <c>selftestGas</c> (it exported
    /// <c>long.MaxValue</c>); with no <c>--ops</c> the pool group runs where the set has a pool, and a selection naming it
    /// runs it at any set (refused there by <c>Pool.Run</c>).</summary>
    [Test]
    public void Calibrate_selftest_price_and_default_group()
    {
        static JsonArray Rows(params (int op, long gas)[] r) => new(r.Select(x => (JsonNode)new JsonObject { ["op"] = x.op, ["gas"] = x.gas }).ToArray());
        Assert.That(Cal.SelftestGas(Rows((8, 5), (14, 3))), Is.Null, "a pool-only pass");
        Assert.That(Cal.SelftestGas(Rows((1, 9), (7, 6), (8, 5))), Is.EqualTo(6), "the smallest PQZ row, never a pool row");
        Assert.That((Cal.PoolGroup(null, true), Cal.PoolGroup(null, false)), Is.EqualTo((true, false)), "no --ops: the set's");
        Assert.That((Cal.PoolGroup([13, 15], false), Cal.PoolGroup([7], true)), Is.EqualTo((true, false)), "--ops: the selection's");
    }

    /// <summary>L1 plan Task 29's reader_dispositions (PQP-0053's pins; untimed, no clock): <c>Calibrate/Pool.cs</c> reads
    /// every shape of a key from a <c>pool-ceilings.json</c> and checks one scheduled price against each, on the
    /// <c>CREATOR</c> <c>U1</c> key with its two figures (11,360,790 basic <c>7825-margin</c>, 11,445,230 pass
    /// <c>floor-bound</c>, the length charge 26,886 already deducted): 11,350,000 passes both (a second deduction would
    /// fail the basic shape); 11,373,114 raises the basic ceiling by 12,324 and leaves the pass shape 72,116 under;
    /// 11,473,114 raises the basic ceiling by 112,324 and puts the pass shape 27,884 over, to the owner.</summary>
    [Test]
    public void PoolCeilings_reader_dispositions()
    {
        string tmp = Directory.CreateTempSubdirectory("pqz-ceilings-").FullName;
        try
        {
            static JsonObject Sh(string shape, string kind, long fig, long cd) => new()
            {
                ["variant"] = "WITHDRAW-HIDDEN A0C1L0U1 mds",
                ["shape"] = shape,
                ["maxProofLen"] = 230_728,
                ["calldata"] = cd,
                ["floor"] = 15_000 + 64 * cd,
                ["kind"] = kind,
                ["lengthCharge"] = 26_886,
                ["figure"] = fig,
                ["status"] = "resolved",
                ["execution"] = new JsonArray(new JsonObject { ["item"] = "fixture", ["gas"] = 435_148 }),
            };
            JsonObject j = new()
            {
                ["sets"] = new JsonObject
                {
                    ["n2304-kmax4096"] = new JsonObject
                    {
                        ["keys"] = new JsonArray(new JsonObject
                        {
                            ["op"] = 10,
                            ["id"] = "0x" + new string('a', 64),
                            ["stmtLen"] = 56_024,
                            ["shapes"] = new JsonArray(Sh("basic", "7825-margin", 11_360_790, 246_212), Sh("pass", "floor-bound", 11_445_230, 248_068)),
                        }),
                    },
                },
            };
            string path = Path.Combine(tmp, "pool-ceilings.json");
            File.WriteAllText(path, j.ToJsonString());
            var ceil = Pool.ReadCeilings(path, "n2304-kmax4096");
            List<Pool.Shape> shapes = ceil[(10, 56_024u, new string('a', 64))];
            Assert.That(shapes.Select(x => (x.Name, x.Kind, x.Figure)), Is.EqualTo(new[] { ("basic", "7825-margin", (long?)11_360_790), ("pass", "floor-bound", (long?)11_445_230) }), "every shape of the key");

            List<string> d = Pool.Dispositions(11_350_000, shapes);
            Assert.That(d[0], Does.Contain("basic: ok: 10,790 under"), "11,350,000 basic");
            Assert.That(d[1], Does.Contain("pass: ok: at or under its floor-bound figure by 95,230"), "11,350,000 pass");
            d = Pool.Dispositions(11_373_114, shapes);
            Assert.That(d[0], Does.Contain("above its 7825-margin ceiling by 12,324: raise the ceiling to 11,373,114"), "11,373,114 basic");
            Assert.That(d[1], Does.Contain("ok: at or under its floor-bound figure by 72,116"), "11,373,114 pass");
            d = Pool.Dispositions(11_473_114, shapes);
            Assert.That(d[0], Does.Contain("above its 7825-margin ceiling by 112,324: raise the ceiling"), "11,473,114 basic");
            Assert.That(d[1], Does.Contain("over its floor-bound figure by 27,884: to the owner (ARCH-POS-0018), POOL_MERGED_WITHDRAW unchanged"), "11,473,114 pass");
            Assert.That(d.All(x => x.Contains("headroom under 2^24 at this price")), "each merged shape's headroom, whatever its disposition");
            Assert.That(Pool.Dispositions(11_350_000, [shapes[0] with { Figure = null, Status = "unresolved: codec" }])[0], Does.Contain("unresolved: codec: not passed"));
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }
}
