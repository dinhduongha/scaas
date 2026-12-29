// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Specs.ChainSpecStyle;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>fndsa-precompile FP-2, FP-3's shell, FP-4's keys, FP-5 (the Merkle hash plan's Task 9a): the Falcon precompile
/// over the library's export, its price and activation, <see cref="FnDsaKat"/> and the start-up order, its faults.</summary>
public class FnDsaTests
{
    private const ulong T1 = 1_000_000, T2 = 2_000_000, T3 = 3_000_000;

    /// <summary>Fixture values (not prices; no price exists before the owner's run): small, pairwise distinct.</summary>
    private const long Gas512 = 211, Gas1024 = 223;

    public sealed record Row(string Id, string Kind, string Class, int Expect, byte[] Input);

    /// <summary>The <c>wire</c> rows of <c>smartcontracts/vectors/fndsa/verify.json</c> (FP-7); a missing file fails.</summary>
    public static List<Row> WireRows() =>
        JsonNode.Parse(File.ReadAllText(Repo.Path_("smartcontracts", "vectors", "fndsa", "verify.json")))!["wire"]!.AsArray()
            .Select(r => new Row((string)r!["id"]!, (string)r["kind"]!, (string)r["class"]!, (int)r["expect"]!, Hex.B((string)r["input"]!))).ToList();

    private static (uint Logn, int Pk, int Sig, Address At, Func<byte[], Result<byte[]>> Run) Kind(string kind) => kind switch
    {
        "fndsa512" => (FnDsa.Logn512, FnDsa.Pk512, FnDsa.Sig512, PqzAddresses.FnDsa512, i => FnDsa512Precompile.Instance.Run(i, null!)),
        "fndsa1024" => (FnDsa.Logn1024, FnDsa.Pk1024, FnDsa.Sig1024, PqzAddresses.FnDsa1024, i => FnDsa1024Precompile.Instance.Run(i, null!)),
        _ => throw new ArgumentException(kind),
    };

    private static readonly string[] Kinds = ["fndsa512", "fndsa1024"];

    private static byte[] Word(int b) => [.. new byte[31], (byte)b];

    private static byte[] Answer(Func<byte[], Result<byte[]>> run, byte[] input)
    {
        Result<byte[]> r = run(input);
        Assert.That(r.IsSuccess, "never a failed call");
        Assert.That(r.Data!.Length, Is.EqualTo(32), "always 32 bytes");
        return r.Data!;
    }

    private static JsonObject With(JsonObject s, string key, JsonNode v) { s[key] = v; return s; }

    /// <summary>FP-2, FP-7: every <c>wire</c> row through the precompile of its kind (the real library): 32 bytes, the row's
    /// word; both kinds, accepts and refusals among them.</summary>
    [Test]
    public void FnDsa_wire_rows_through_plugin()
    {
        List<Row> rows = WireRows();
        List<string> bad = [];
        foreach (Row r in rows)
            if (!Answer(Kind(r.Kind).Run, r.Input).AsSpan().SequenceEqual(Word(r.Expect))) bad.Add($"{r.Id} (want {r.Expect})");
        foreach (string k in Kinds)
            foreach (int e in new[] { 0, 1 })
                Assert.That(rows.Count(r => r.Kind == k && r.Expect == e), Is.GreaterThan(0), $"{k}: rows with the word {e}");
        TestContext.Progress.WriteLine($"verify.json wire rows through the plugin: {rows.Count}");
        Assert.That(bad, Is.Empty);
    }

    /// <summary>FP-2: an input shorter than <c>PK + SIG</c> is the word 0, never a revert.</summary>
    [Test]
    public void FnDsa_short_input_is_zero_word()
    {
        foreach (string k in Kinds)
        {
            var (_, pk, sig, _, run) = Kind(k);
            byte[] good = WireRows().First(r => r.Id == $"{k}-kat-0").Input;
            Assert.That(Answer(run, good), Is.EqualTo(Word(1)), $"{k}: the valid row (control)");
            foreach (int l in new[] { 0, 1, pk - 1, pk, pk + 1, pk + sig - 1 })
                Assert.That(Answer(run, good[..l]), Is.EqualTo(Word(0)), $"{k}: L = {l} < PK + SIG");
        }
    }

    /// <summary>FP-2 (revision 10, owner 2026-12-09): the key's price + 64 per started 32-byte word after <c>PK + SIG</c>
    /// (Falcon's own constant), at 0, 32 and 33 message bytes (and below the split: the key alone); the ML-DSA prices at
    /// the same lengths keep 6 per word (+ 0, 6 and 12).</summary>
    [Test]
    public void FnDsa_price_at_0_32_33()
    {
        JsonObject s = With(With(With(SpecTests.Schedule(T1), "fndsa512Gas", Gas512), "fndsa1024Gas", Gas1024), "mldsa87Gas", 13_501);
        IReleaseSpec spec = SpecTests.Provider(SpecTests.WithPqz(s)).GetSpec(new ForkActivation(10_000, T1));
        foreach (var (pk, sig, g, w, gas) in new (int, int, long, long, Func<byte[], ulong>)[]
                 {
                     (FnDsa.Pk512, FnDsa.Sig512, Gas512, 64, i => FnDsa512Precompile.Instance.DataGasCost(i, spec)),
                     (FnDsa.Pk1024, FnDsa.Sig1024, Gas1024, 64, i => FnDsa1024Precompile.Instance.DataGasCost(i, spec)),
                     (MlDsa.Pk44, MlDsa.Sig44, 6500, 6, i => MlDsa44Precompile.Instance.DataGasCost(i, spec)),
                     (MlDsa.Pk65, MlDsa.Sig65, 9000, 6, i => MlDsa65Precompile.Instance.DataGasCost(i, spec)),
                     (MlDsa.Pk87, MlDsa.Sig87, 13_501, 6, i => MlDsa87Precompile.Instance.DataGasCost(i, spec)),
                 })
        {
            Assert.That(gas(new byte[pk + sig]), Is.EqualTo((ulong)g), $"PK {pk}: 0 message bytes");
            Assert.That(gas(new byte[pk + sig + 32]), Is.EqualTo((ulong)(g + w)), $"PK {pk}: 32");
            Assert.That(gas(new byte[pk + sig + 33]), Is.EqualTo((ulong)(g + 2 * w)), $"PK {pk}: 33");
            Assert.That(gas(new byte[pk]), Is.EqualTo((ulong)g), $"PK {pk}: below the split");
        }
    }

    /// <summary>FP-4: before a key's first schedule its address is out of the precompile set and priced
    /// <c>ulong.MaxValue</c>; from that schedule on, in the set at its price; each key on its own.</summary>
    [Test]
    public void FnDsa_absent_before_activation()
    {
        ISpecProvider p = SpecTests.Provider(SpecTests.WithPqz(
            SpecTests.Schedule(T1),
            With(SpecTests.Schedule(T2), "fndsa512Gas", Gas512),
            With(With(SpecTests.Schedule(T3), "fndsa512Gas", Gas512), "fndsa1024Gas", Gas1024)));
        byte[] in512 = new byte[FnDsa.Pk512 + FnDsa.Sig512], in1024 = new byte[FnDsa.Pk1024 + FnDsa.Sig1024];
        foreach (var (ts, on512, on1024) in new[] { (T1, false, false), (T2, true, false), (T3, true, true) })
        {
            IReleaseSpec spec = p.GetSpec(new ForkActivation(10_000, ts));
            FrozenSet<AddressAsKey> set = spec.Precompiles;
            Assert.That(set.Contains(PqzAddresses.Pqz), $"{ts}: the PQZ address (control)");
            Assert.That(set.Contains(PqzAddresses.FnDsa512), Is.EqualTo(on512), $"{ts}: FNDSA512 in the set");
            Assert.That(set.Contains(PqzAddresses.FnDsa1024), Is.EqualTo(on1024), $"{ts}: FNDSA1024 in the set");
            Assert.That(spec.IsPrecompile(PqzAddresses.FnDsa512), Is.EqualTo(on512), $"{ts}: IsPrecompile FNDSA512");
            Assert.That(FnDsa512Precompile.Instance.DataGasCost(in512, spec), Is.EqualTo(on512 ? (ulong)Gas512 : ulong.MaxValue), $"{ts}: FNDSA512 price");
            Assert.That(FnDsa1024Precompile.Instance.DataGasCost(in1024, spec), Is.EqualTo(on1024 ? (ulong)Gas1024 : ulong.MaxValue), $"{ts}: FNDSA1024 price");
        }
        Assert.That(new PqzPrecompileProvider().GetPrecompiles().Keys, Does.Contain((AddressAsKey)PqzAddresses.FnDsa512).And.Contain((AddressAsKey)PqzAddresses.FnDsa1024));
        Assert.That(PqzAddresses.FnDsa512, Is.EqualTo(new Address("0x000000000000000000000000000000005caa0015")));
        Assert.That(PqzAddresses.FnDsa1024, Is.EqualTo(new Address("0x000000000000000000000000000000005caa0016")));
    }

    /// <summary>FP-4: each key a positive integer; <c>0</c> and <c>−1</c> refused at start-up, naming the key.</summary>
    [Test]
    public void FnDsa_key_not_positive_refused()
    {
        foreach (string key in new[] { "fndsa512Gas", "fndsa1024Gas" })
        {
            Assert.DoesNotThrow(() => SpecTests.Provider(SpecTests.WithPqz(With(SpecTests.Schedule(T1), key, 1))), $"{key} 1 (control)");
            foreach (long v in new long[] { 0, -1 })
            {
                Exception? e = Assert.Catch<Exception>(() => SpecTests.Provider(SpecTests.WithPqz(With(SpecTests.Schedule(T1), key, v))), $"{key} {v}");
                Assert.That(e!.ToString(), Does.Contain($"{key} {v}"), $"{key} {v}: named");
            }
        }
    }

    /// <summary>The start-up checks (<see cref="PqzStartupCheck.Check"/>) on a schedule the library passes; the expected
    /// library hash is the loaded library's own (the pin is Task 10's) unless <paramref name="pin"/>.</summary>
    private static string Startup(FnDsa.StatusFn fndsa, string? pin = null)
    {
        ChainSpec cs = SpecTests.WithPqz(SpecTests.Schedule(T1));
        return PqzStartupCheck.Check(cs, SpecTests.Provider(cs), new PqzPrecompileProvider(), null, null, pin ?? SelfTest.LibrarySha256(), fndsa);
    }

    /// <summary>FP-5: the library's pin first; a wrong pin refuses with zero Falcon calls (the managed seam's count).</summary>
    [Test]
    public void FnDsa_wrong_library_pin_zero_falcon_calls()
    {
        int calls = 0;
        FnDsa.StatusFn seam = (l, i) => { calls++; return PqzNative.FnDsaVerify(l, i); };
        Assert.That(Startup(seam), Does.StartWith("PQZ-START "), "the right pin starts (control)");
        Assert.That(calls, Is.EqualTo(FnDsaKat.Rows.Length), "the control ran the known answers");
        calls = 0;
        Exception? e = Assert.Throws<InvalidOperationException>(() => Startup(seam, new string('0', 64)));
        Assert.That(e!.Message, Does.Contain("sha256"));
        Assert.That(calls, Is.EqualTo(0), "no Falcon call before the pin");
    }

    /// <summary>FP-5: per degree, a backend answering 0 to every input refuses the start (the positive and equality rows).</summary>
    [Test]
    public void FnDsaKat_always_zero_backend_refused()
    {
        foreach ((uint logn, string kind) in new[] { (FnDsa.Logn512, "fndsa512"), (FnDsa.Logn1024, "fndsa1024") })
        {
            FnDsa.StatusFn zero = (l, i) => l == logn ? PqzNative.FnDsaVerdict0 : PqzNative.FnDsaVerify(l, i);
            Exception? e = Assert.Throws<InvalidOperationException>(() => Startup(zero), kind);
            Assert.That(e!.Message, Does.Contain($"{kind}-kat-0"), kind);
        }
    }

    /// <summary>The child <c>Harness fndsa-fault &lt;status&gt;</c>: the shell given that status at the seam.</summary>
    private static (int Exit, string Out, string Err) Child(int status)
    {
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "fndsa-fault", status.ToString()]) { RedirectStandardError = true, RedirectStandardOutput = true };
        int bound = PqzPrecompile.ExitWatchdogMs + 60_000;
        using Process p = Process.Start(psi)!;
        System.Threading.Tasks.Task<string> err = p.StandardError.ReadToEndAsync(), outp = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(bound))
        {
            p.Kill(entireProcessTree: true);
            Assert.Fail($"fndsa fault child {status}: still running after {bound} ms (killed)");
        }
        p.WaitForExit();
        TestContext.Progress.WriteLine($"fndsa fault child {status}: exit {p.ExitCode}; stdout: {outp.Result.Trim()}; stderr: {err.Result.Trim()}");
        return (p.ExitCode, outp.Result, err.Result);
    }

    /// <summary>CTR-PQZ-0010 "Termination is bounded": exit 120, or the watchdog's abort status (134 on Linux); never a
    /// word; any other status fails.</summary>
    private static void AssertNodeFault(int status)
    {
        var (exit, outp, err) = Child(status);
        Assert.That(exit, Is.EqualTo(PqzPrecompile.ExitCode).Or.EqualTo(134), $"status {status}: exit");
        Assert.That(err, Does.Contain("PQZ-NODE-FAULT ").And.Contain($"status {status}"), $"status {status}");
        Assert.That(outp, Does.Contain("the seam answers").And.Not.Contain("must not happen"), $"status {status}: no word");
    }

    /// <summary>FP-3, FP-5: an illegal status (7) refuses the start and is a node fault at run time.</summary>
    [Test]
    public void FnDsa_illegal_status_refuses_at_startup_and_faults_at_run_time()
    {
        Exception? e = Assert.Throws<InvalidOperationException>(() => Startup((_, _) => 7));
        Assert.That(e!.Message, Does.Contain("status 7"));
        AssertNodeFault(7);
    }

    /// <summary>FP-3, FP-5: the export's fault status (2: here an unknown degree) is a node fault, never a word; at start-up
    /// a refusal.</summary>
    [Test]
    public void FnDsa_fault_status_is_node_fault()
    {
        byte[] good = WireRows().First(r => r.Id == "fndsa512-kat-0").Input;
        Assert.That(PqzNative.FnDsaVerify(FnDsa.Logn512, good), Is.EqualTo(PqzNative.FnDsaVerdict1), "the export (control)");
        Assert.That(PqzNative.FnDsaVerify(11, good), Is.EqualTo(PqzNative.FnDsaFault), "the export's fault status");
        Exception? e = Assert.Throws<InvalidOperationException>(() => Startup((_, _) => PqzNative.FnDsaFault));
        Assert.That(e!.Message, Does.Contain($"status {PqzNative.FnDsaFault}"));
        AssertNodeFault(PqzNative.FnDsaFault);
    }

    /// <summary>FP-5, FP-18: the compiled-in rows are verify.json's by id, in order, with their expected words; the words'
    /// SHA-256 is the pinned constant, through the real export too.</summary>
    [Test]
    public void FnDsaKat_digest_pinned()
    {
        Dictionary<string, Row> byId = WireRows().ToDictionary(r => r.Id);
        byte[][] inputs = FnDsaKat.Inputs();
        Assert.That(inputs.Length, Is.EqualTo(12));
        string[] classes = ["kat", "msg", "norm-eq", "norm-over", "pk-header-other", "dec-2048"];
        for (int i = 0; i < FnDsaKat.Rows.Length; i++)
        {
            var (logn, id, expect) = FnDsaKat.Rows[i];
            string kind = i < 6 ? "fndsa512" : "fndsa1024";
            Row r = byId[id];
            Assert.That((r.Kind, r.Class, Kind(kind).Logn), Is.EqualTo((kind, classes[i % 6], logn)), id);
            Assert.That(r.Expect, Is.EqualTo(expect), id);
            Assert.That(inputs[i], Is.EqualTo(r.Input), id + ": the compiled-in input");
        }
        byte[] words = FnDsaKat.Rows.SelectMany(r => Word(r.Expect)).ToArray();
        Assert.That(Convert.ToHexStringLower(SHA256.HashData(words)), Is.EqualTo(FnDsaKat.ExpectedHash));
        Assert.That(FnDsaKat.Run(PqzNative.FnDsaVerify), Is.EqualTo(FnDsaKat.ExpectedHash));
        Assert.That(FnDsaKat.ExpectedHash, Is.EqualTo("a03849fee03113c8a677a75324ca6b4a4239afb053788ff97509b1bc0587cac2"));
    }

    /// <summary>FP-5: <c>PQZ-START</c> logs FnDsaKat's hash beside the ML-DSA one, and the two addresses.</summary>
    [Test]
    public void PqzStart_logs_fndsa_hash()
    {
        string line = Startup(PqzNative.FnDsaVerify);
        TestContext.Progress.WriteLine(line);
        Assert.That(line, Does.StartWith("PQZ-START "));
        Assert.That(line, Does.Contain($"mldsa_kat={MlDsaKat.ExpectedHash} fndsa_kat={FnDsaKat.ExpectedHash} "));
        Assert.That(line, Does.Contain($"FNDSA512:{PqzAddresses.FnDsa512},FNDSA1024:{PqzAddresses.FnDsa1024}"));
    }
}
