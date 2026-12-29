using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Core.Crypto;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>P6f Task 3: ML-DSA-44 / -65 in the EIP-8355 layout through .NET 10's MLDsa (OpenSSL), D5 / R4; ML-DSA-87 since
/// CTR-UA-0039 (owner 2026-11-04).</summary>
public class MlDsaTests
{
    private static JsonObject Ext => JsonNode.Parse(File.ReadAllText(Repo.Path_("smartcontracts", "vectors", "ua", "pq_external.json")))!.AsObject();
    private static JsonObject Sigs => JsonNode.Parse(File.ReadAllText(Repo.Path_("smartcontracts", "vectors", "ua", "pq_signatures.json")))!.AsObject();

    private static bool Valid(JsonNode? v) => v!.GetValueKind() == System.Text.Json.JsonValueKind.String ? bool.Parse((string)v!) : (bool)v!;

    public static (MLDsaAlgorithm alg, int pk, int sig, Func<byte[], byte[]> run) Level(int pkLen) => pkLen switch
    {
        MlDsa.Pk44 => (MLDsaAlgorithm.MLDsa44, MlDsa.Pk44, MlDsa.Sig44, i => MlDsa44Precompile.Instance.Run(i, null!).Data!),
        MlDsa.Pk65 => (MLDsaAlgorithm.MLDsa65, MlDsa.Pk65, MlDsa.Sig65, i => MlDsa65Precompile.Instance.Run(i, null!).Data!),
        MlDsa.Pk87 => (MLDsaAlgorithm.MLDsa87, MlDsa.Pk87, MlDsa.Sig87, i => MlDsa87Precompile.Instance.Run(i, null!).Data!),
        _ => throw new ArgumentException($"pk length {pkLen}"),
    };

    private static byte[] Word(bool b) => [.. new byte[31], (byte)(b ? 1 : 0)];

    /// <summary>The level of an input <c>pk ‖ sig ‖ 32-byte msg</c>, by its length.</summary>
    private static int PkOf(int inputLength) =>
        new[] { MlDsa.Pk44, MlDsa.Pk65, MlDsa.Pk87 }.First(p => Level(p) is var (_, pk, sig, _) && pk + sig + 32 == inputLength);

    private static readonly int[] Pks = [MlDsa.Pk44, MlDsa.Pk65, MlDsa.Pk87];

    [Test]
    public void Supported_and_runtime_recorded()
    {
        TestContext.Progress.WriteLine($"MLDsa.IsSupported={MLDsa.IsSupported} runtime={Environment.Version} os={System.Runtime.InteropServices.RuntimeInformation.OSDescription}");
        Assert.That(MLDsa.IsSupported);
    }

    [Test]
    public void Acvp_sigver_cases()
    {
        List<string> bad = [], skipped = [];
        int ext = 0, intl = 0, viaPrecompile = 0;
        foreach (JsonObject c in Ext["acvp_mldsa"]!["cases"]!.AsArray().Select(x => x!.AsObject()))
        {
            byte[] pk = Hex.B((string)c["pk"]!), sig = Hex.B((string)c["sig"]!), mp = Hex.B((string)c["mprime"]!);
            bool want = Valid(c["valid"]);
            var (alg, _, _, run) = Level(pk.Length);
            using MLDsa key = MLDsa.ImportMLDsaPublicKey(alg, pk);
            string id = $"{c["set"]} tc {c["tc"]} {c["iface"]}";
            if ((string)c["iface"]! == "external")
            {
                // M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M (pure ML-DSA)
                if (mp[0] != 0) { skipped.Add(id + " (pre-hash)"); continue; }
                byte[] ctx = mp[2..(2 + mp[1])], msg = mp[(2 + mp[1])..];
                ext++;
                if (key.VerifyData(msg, sig, ctx) != want) bad.Add(id);
                if (ctx.Length == 0)
                {
                    viaPrecompile++;
                    if (!run([.. pk, .. sig, .. msg]).AsSpan().SequenceEqual(Word(want))) bad.Add(id + " via the precompile");
                }
            }
            else
            {
                // μ = SHAKE256(tr ‖ M', 64), tr = SHAKE256(pk, 64); the external-μ API
                byte[] mu = Shake256.HashData([.. Shake256.HashData(pk, 64), .. mp], 64);
                try
                {
                    intl++;
#pragma warning disable SYSLIB5006 // external-μ verify is [Experimental] in .NET 10 (test only; the plugin uses VerifyData)
                    if (key.VerifyMu(mu, sig) != want) bad.Add(id);
#pragma warning restore SYSLIB5006
                }
                catch (Exception e) when (e is PlatformNotSupportedException or CryptographicException)
                {
                    intl--;
                    skipped.Add($"{id} ({e.GetType().Name})");
                }
            }
        }
        TestContext.Progress.WriteLine($"ACVP ML-DSA sigVer: external {ext} (of them {viaPrecompile} with the empty context also through the precompile), internal via VerifyMu {intl}, skipped {skipped.Count}: [{string.Join("; ", skipped)}]");
        Assert.That(bad, Is.Empty);
        Assert.That(ext + intl, Is.EqualTo(90 - skipped.Count)); // 30 per level
    }

    [Test]
    public void Eip8355_cases()
    {
        foreach (JsonObject c in Ext["eip8355"]!["cases"]!.AsArray().Select(x => x!.AsObject()))
        {
            byte[] input = Hex.B((string)c["input"]!);
            bool want = Valid(c["valid"]);
            foreach (Func<byte[], byte[]> run in c["pk"] is null
                         ? new Func<byte[], byte[]>[] { Level(MlDsa.Pk44).run, Level(MlDsa.Pk65).run }
                         : [Level(Hex.B((string)c["pk"]!).Length).run])
                Assert.That(run(input), Is.EqualTo(Word(want)), (string)c["name"]!);
        }
    }

    public static IEnumerable<(string name, byte[] input, bool valid)> UaRows()
    {
        JsonObject d = Sigs;
        IEnumerable<JsonObject> keys = d["kinds"]!.AsArray().Concat(d["extraKeys"]!.AsArray()).Select(k => k!.AsObject())
            .Where(k => (string)k["name"]! is "mldsa44" or "mldsa65" or "mldsa87");
        foreach (JsonObject k in keys)
        {
            byte[] pk = Hex.B((string)k["keyData"]!);
            byte[] tag = Keccak.Compute(Encoding.ASCII.GetBytes($"scaas.ua.{k["name"]}.v1")).BytesToArray();
            byte[] In(JsonNode s) => [.. pk, .. Hex.B((string)s["sig"]!), .. Keccak.Compute([.. tag, .. Hex.B((string)s["message"]!)]).BytesToArray()];
            foreach (string p in new[] { "pop", "popOther" }) if (k[p] is { } s) yield return ($"{k["name"]} {p}", In(s), true);
            if (k["sigs"] is JsonArray sigs) foreach (JsonNode? s in sigs) yield return ($"{k["name"]} {s!["purpose"]}", In(s), true);
            // (the file's negatives are UA-level rejections — other chain, other registry — whose raw signatures can be
            // valid; the invalid side is Every_length_and_one_bit_flips)
        }
    }

    [Test]
    public void Ua_pq_signatures_rows()
    {
        List<string> bad = [];
        int n = 0;
        foreach (var (name, input, valid) in UaRows())
        {
            n++;
            if (!Level(PkOf(input.Length)).run(input).AsSpan().SequenceEqual(Word(valid)))
                bad.Add(name);
        }
        TestContext.Progress.WriteLine($"pq_signatures ML-DSA rows through the precompile: {n}");
        Assert.That(bad, Is.Empty);
    }

    [Test]
    public void Every_length_and_one_bit_flips()
    {
        foreach (int pkLen in Pks)
        {
            var (_, pk, sigLen, run) = Level(pkLen);
            byte[] good = UaRows().First(r => r.valid && r.input.Length == pk + sigLen + 32).input;
            Assert.That(run(good), Is.EqualTo(Word(true)));
            for (int l = 0; l <= pk + sigLen + 33; l++)
            {
                byte[] x = l <= good.Length ? good[..l] : [.. good, 0];
                byte[] o = run(x);
                Assert.That(o.Length, Is.EqualTo(32));
                if (l < pk + sigLen) Assert.That(o, Is.EqualTo(Word(false)), $"L = {l} < PK + SIG");
                else if (l != good.Length) Assert.That(o, Is.EqualTo(Word(false)), $"L = {l}");
            }
            foreach (int at in new[] { 0, pk / 2, pk - 1, pk, pk + sigLen / 2, pk + sigLen - 1, pk + sigLen, good.Length - 1 })
            {
                byte[] f = (byte[])good.Clone();
                f[at] ^= 1;
                Assert.That(run(f), Is.EqualTo(Word(false)), $"flip at {at}");
            }
        }
    }

    [Test]
    public void A_cryptographic_exception_is_the_failure_word()
    {
        // review W-R (2026-10-19): EIP-8355 never reverts. No real input is known to make .NET's import / verify throw
        // (every pk bit pattern decodes; a malformed signature is false), so the throw comes through the seam.
        foreach (int pkLen in Pks)
        {
            var (alg, pk, sig, run) = Level(pkLen);
            byte[] good = UaRows().First(r => r.valid && r.input.Length == pk + sig + 32).input;
            Assert.That(MlDsa.Verify(alg, pk, sig, good, (_, _, _, _) => throw new CryptographicException("seam")), Is.EqualTo(Word(false)));
            Assert.That(MlDsa.Verify(alg, pk, sig, good, (_, _, _, _) => true), Is.EqualTo(Word(true)), "the seam decides the word");
            byte[] ff = [.. Enumerable.Repeat((byte)0xff, pk + sig), .. new byte[32]];
            Assert.That(run(ff), Is.EqualTo(Word(false)), "all-0xff pk and signature: false");
        }
    }

    /// <summary>Review 3w T-16 (D4): any other exception in the verify (here <see cref="InvalidOperationException"/>
    /// through the seam) is a fault of this node: <c>PQZ-NODE-FAULT</c> and exit 120 in a child process, never a word and
    /// never Nethermind's failed call.</summary>
    [Test]
    public void Another_exception_is_a_node_fault()
    {
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "mldsa-fault"]) { RedirectStandardError = true, RedirectStandardOutput = true };
        using Process p = Process.Start(psi)!;
        string err = p.StandardError.ReadToEnd();
        string outp = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        TestContext.Progress.WriteLine($"mldsa fault child: exit {p.ExitCode}; stdout: {outp.Trim()}; stderr: {err.Trim()}");
        Assert.That(p.ExitCode, Is.EqualTo(PqzPrecompile.ExitCode));
        Assert.That(err, Does.Contain("PQZ-NODE-FAULT ").And.Contain("InvalidOperationException: seam"));
        Assert.That(outp, Does.Not.Contain("must not happen"));
    }

    /// <summary>Review 3w-delta U3h-2: the child (<c>Harness mldsa-fault &lt;variant&gt;</c>) within
    /// <paramref name="boundMs"/>; killed and failed past it, so a hang fails this test by its own bound. (exit code,
    /// stdout, stderr, elapsed ms)</summary>
    private static (int Exit, string Out, string Err, long Ms) Child(string variant, int boundMs, int? watchdogMs = null)
    {
        string harness = Path.Combine(AppContext.BaseDirectory, "Harness.dll");
        ProcessStartInfo psi = new("dotnet", [harness, "mldsa-fault", variant]) { RedirectStandardError = true, RedirectStandardOutput = true };
        if (watchdogMs is { } w) psi.Environment[PqzPrecompile.ExitWatchdogEnv] = w.ToString();
        Stopwatch sw = Stopwatch.StartNew();
        using Process p = Process.Start(psi)!;
        System.Threading.Tasks.Task<string> err = p.StandardError.ReadToEndAsync(), outp = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(boundMs))
        {
            p.Kill(entireProcessTree: true);
            Assert.Fail($"mldsa fault child {variant}: still running after {boundMs} ms (killed)");
        }
        p.WaitForExit();
        TestContext.Progress.WriteLine($"mldsa fault child {variant}: exit {p.ExitCode} after {sw.ElapsedMilliseconds} ms; stdout: {outp.Result.Trim()}; stderr: {err.Result.Trim()}");
        return (p.ExitCode, outp.Result, err.Result, sw.ElapsedMilliseconds);
    }

    /// <summary>Review 3w-delta U3h-2: termination is unconditional when the diagnostic fails: a throwing logger, a
    /// throwing stderr, an exception whose Message throws, each exit 120 and never a word.</summary>
    [TestCase("logger")]
    [TestCase("stderr")]
    [TestCase("message")]
    public void A_failing_diagnostic_still_exits_120(string variant)
    {
        var (exit, outp, err, _) = Child(variant, 60_000);
        Assert.That(exit, Is.EqualTo(PqzPrecompile.ExitCode), variant);
        Assert.That(outp, Does.Not.Contain("must not happen"), variant);
        if (variant == "logger") Assert.That(err, Does.Contain("PQZ-NODE-FAULT ").And.Contain("InvalidOperationException: seam"));
        if (variant == "message") Assert.That(err, Does.Contain(PqzPrecompile.FallbackLine));
    }

    /// <summary>Review 3w-delta U3h-2 + T-20 (owner 2026-11-15): a ProcessExit handler that blocks forever cannot hang
    /// the node: the exit watchdog ends the child within <see cref="PqzPrecompile.ExitWatchdogMs"/> + 20 s (start-up
    /// included), with its line, never a word.</summary>
    [Test]
    public void A_blocking_shutdown_handler_is_ended_by_the_watchdog()
    {
        var (exit, outp, err, ms) = Child("blocking-exit", PqzPrecompile.ExitWatchdogMs + 20_000);
        Assert.That(exit, Is.Not.EqualTo(0));
        Assert.That(err, Does.Contain("PQZ-NODE-FAULT ").And.Contain("InvalidOperationException: seam"));
        Assert.That(err, Does.Contain(PqzPrecompile.WatchdogLine));
        Assert.That(outp, Does.Not.Contain("must not happen"));
        Assert.That(ms, Is.GreaterThanOrEqualTo(PqzPrecompile.ExitWatchdogMs), "ended by the watchdog, not earlier");
    }

    /// <summary>3zh Fable F-1: a diagnostic that blocks (stderr, the logger) cannot hang the node: the watchdog starts
    /// before the diagnostic and ends the child within its bound (here 3,000 ms through
    /// <see cref="PqzPrecompile.ExitWatchdogEnv"/>, which this also checks; F-7), never a word.</summary>
    [TestCase("blocking-stderr")]
    [TestCase("blocking-logger")]
    public void A_blocking_diagnostic_is_ended_by_the_watchdog(string variant)
    {
        var (exit, outp, err, ms) = Child(variant, 3_000 + 20_000, 3_000);
        Assert.That(exit, Is.Not.EqualTo(0).And.Not.EqualTo(PqzPrecompile.ExitCode), variant);
        Assert.That(err, Does.Contain(PqzPrecompile.WatchdogLine), variant);
        Assert.That(outp, Does.Not.Contain("must not happen"), variant);
        Assert.That(ms, Is.GreaterThanOrEqualTo(3_000), "ended by the watchdog, not earlier");
    }

    /// <summary>W-R kept (review 3w-delta U3h-2): a CryptographicException with a throwing logger is still the zero
    /// word, and the node goes on (exit 0).</summary>
    [Test]
    public void A_crypto_exception_with_a_throwing_logger_is_the_zero_word()
    {
        var (exit, outp, _, _) = Child("crypto-logger", 60_000);
        Assert.That(exit, Is.EqualTo(0));
        Assert.That(outp, Does.Contain("word " + new string('0', 64)));
    }

    /// <summary>Review R4-C4: the start-up known-answer set gives (1, then seven 0) per level through the precompile
    /// path, and its hash is the compiled-in constant; every case differs from the valid input.</summary>
    [Test]
    public void Startup_known_answers()
    {
        for (int l = 0; l < 3; l++)
        {
            byte[][] c = MlDsaKat.Cases(l);
            Assert.That(c.Length, Is.EqualTo(8));
            var (_, pk, sig, run) = Level(Pks[l]); // MlDsaKat's level order: 44, 65, 87
            for (int i = 0; i < c.Length; i++)
            {
                Assert.That(run(c[i]), Is.EqualTo(Word(i == 0)), $"level {l} case {i}");
                if (i > 0) Assert.That(c[i], Is.Not.EqualTo(c[0]), $"level {l} case {i} changes the input");
            }
        }
        Assert.That(MlDsaKat.Run(), Is.EqualTo(MlDsaKat.ExpectedHash));
        Assert.That(Convert.ToHexStringLower(SHA256.HashData([1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])),
            Is.EqualTo(MlDsaKat.ExpectedHash));
        TestContext.Progress.WriteLine($"ML-DSA KAT {MlDsaKat.Run()}, OpenSSL {MlDsaKat.OpenSslVersion}");
    }

    [Test]
    public void Gas_is_eip8355_at_minimum()
    {
        Assert.That(MlDsa.Gas(0, MlDsa.Pk44, MlDsa.Sig44, MlDsa.Base44), Is.EqualTo(6500));
        Assert.That(MlDsa.Gas(MlDsa.Pk44 + MlDsa.Sig44 + 32, MlDsa.Pk44, MlDsa.Sig44, MlDsa.Base44), Is.EqualTo(6506));
        Assert.That(MlDsa.Gas(MlDsa.Pk65 + MlDsa.Sig65 + 33, MlDsa.Pk65, MlDsa.Sig65, MlDsa.Base65), Is.EqualTo(9012));
        PqzSchedule s = PqzPrecompileTests.Schedule();
        IReleaseSpecStub spec = new(s);
        Assert.That(MlDsa44Precompile.Instance.DataGasCost(new byte[MlDsa.Pk44 + MlDsa.Sig44 + 32], spec.Spec), Is.EqualTo(s.MlDsa44Gas + 6));
    }

    /// <summary>TODO 3zd (owner 2026-11-15): the calibrated ML-DSA-44 price, written by <c>add-schedule.py --mldsa</c>,
    /// prices the address at its own value + 6 per word above the split.</summary>
    [Test]
    public void Calibrated_mldsa44_price()
    {
        Assert.That(MlDsa.Calibrated44Gas, Is.EqualTo(111_712).And.GreaterThanOrEqualTo(MlDsa.Base44));
        IReleaseSpecStub spec = new(PqzPrecompileTests.Schedule(mldsa44Gas: MlDsa.Calibrated44Gas));
        Assert.That(MlDsa44Precompile.Instance.DataGasCost(new byte[MlDsa.Pk44 + MlDsa.Sig44 + 32], spec.Spec), Is.EqualTo(111_718));
    }

    /// <summary>TODO 3zg (owner 2026-11-15): the calibrated ML-DSA-65 price, written by <c>add-schedule.py --mldsa</c>,
    /// prices the address at its own value + 6 per word above the split.</summary>
    [Test]
    public void Calibrated_mldsa65_price()
    {
        Assert.That(MlDsa.Calibrated65Gas, Is.EqualTo(151_712).And.GreaterThanOrEqualTo(MlDsa.Base65));
        IReleaseSpecStub spec = new(PqzPrecompileTests.Schedule(mldsa65Gas: MlDsa.Calibrated65Gas));
        Assert.That(MlDsa65Precompile.Instance.DataGasCost(new byte[MlDsa.Pk65 + MlDsa.Sig65 + 32], spec.Spec), Is.EqualTo(151_718));
    }

    /// <summary>CTR-UA-0039 Q4: EIP-8355's ML-DSA-87 base 13,500 + 6 per word above the split; a schedule without
    /// <c>mldsa87Gas</c> prices the address as no schedule does (it is not in that schedule's precompile set either:
    /// SpecTests), a schedule with it at its own value. The calibrated value (2026-11-15) is above the base.</summary>
    [Test]
    public void Mldsa87_gas_needs_its_schedule_key()
    {
        Assert.That(MlDsa.Gas(MlDsa.Pk87 + MlDsa.Sig87 + 32, MlDsa.Pk87, MlDsa.Sig87, MlDsa.Base87), Is.EqualTo(13_506));
        byte[] input = new byte[MlDsa.Pk87 + MlDsa.Sig87 + 32];
        PqzSchedule without = PqzPrecompileTests.Schedule();
        Assert.That(without.MlDsa87Gas, Is.Null);
        Assert.That(MlDsa87Precompile.Instance.DataGasCost(input, new IReleaseSpecStub(without).Spec), Is.EqualTo(ulong.MaxValue));
        PqzSchedule with = PqzPrecompileTests.Schedule(mldsa87Gas: MlDsa.Calibrated87Gas);
        Assert.That(MlDsa87Precompile.Instance.DataGasCost(input, new IReleaseSpecStub(with).Spec), Is.EqualTo(MlDsa.Calibrated87Gas + 6));
        Assert.That(MlDsa.Calibrated87Gas, Is.EqualTo(203_712).And.GreaterThanOrEqualTo(MlDsa.Base87));
        Assert.That(PqzAddresses.MlDsa87, Is.EqualTo(new Address("0x000000000000000000000000000000005caa0014")));
    }

    /// <summary>pq-kind-path review D-9 (KP-22): every ML-DSA row of <c>smartcontracts/vectors/ua/pq_precompile_edge.json</c>
    /// (the z rows at and past the bound on each side, the hint rows) through the plugin's own precompile of the row's
    /// level: the word the row expects, as <c>MlDsa.sol</c> answers it in forge. A disagreement between the plugin and the
    /// Solidity verifier on a row would otherwise show nowhere. Every level has rows; a missing file fails.</summary>
    [Test]
    public void Edge_rows_through_the_precompile()
    {
        JsonArray rows = JsonNode.Parse(File.ReadAllText(Repo.Path_("smartcontracts", "vectors", "ua", "pq_precompile_edge.json")))!["rows"]!.AsArray();
        List<string> bad = [];
        Dictionary<string, int> seen = [];
        foreach (JsonObject r in rows.Select(x => x!.AsObject()).Where(x => ((string)x["kind"]!).StartsWith("mldsa")))
        {
            string kind = (string)r["kind"]!;
            byte[] input = Hex.B((string)r["input"]!);
            int want = (int)r["expect"]!;
            byte[] got = Level(PkOf(input.Length)).run(input);
            if (!got.AsSpan().SequenceEqual(Word(want == 1))) bad.Add($"{r["id"]} (want {want})");
            seen[kind] = seen.GetValueOrDefault(kind) + 1;
        }
        TestContext.Progress.WriteLine($"pq_precompile_edge.json ML-DSA rows through the plugin: {string.Join(", ", seen.Select(e => $"{e.Key} {e.Value}"))}");
        Assert.That(seen.Keys, Is.EquivalentTo(new[] { "mldsa44", "mldsa65", "mldsa87" }));
        Assert.That(bad, Is.Empty, string.Join("; ", bad));
    }
}

/// <summary>A release spec whose precompile set carries <paramref name="s"/> (through PqzReleaseSpec).</summary>
public sealed class IReleaseSpecStub(PqzSchedule s)
{
    public Nethermind.Core.Specs.IReleaseSpec Spec { get; } = new PqzReleaseSpec { ActiveSchedule = s };
}
