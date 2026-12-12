// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Nethermind.Core;
using NUnit.Framework;

namespace Nethermind.Pqz.Test;

/// <summary>fndsa-precompile FP-10 and FP-13 (h), the Merkle hash plan's Task 11a: the calibration's Falcon and ML-DSA
/// inputs (<c>Calibrate/PqVerify.cs</c>) through the plugin, no clock.</summary>
public class PqVerifyTests
{
    private static string Falcon => Repo.Path_("smartcontracts", "vectors", "fndsa", "verify.json");
    private static string MlDsaRows => Repo.Path_("pqz-core", "nethermind", "mldsa-rows.json");

    /// <summary>FP-10: one row's expected word flipped gives exactly one <c>WRONG</c>, naming that row; the unflipped
    /// rows all answer (positive control).</summary>
    [Test]
    public void PqVerify_wrong_word_is_wrong()
    {
        List<PqVerify.Row> rows = PqVerify.Load(Falcon, MlDsaRows);
        List<string> log = [];
        Assert.That(PqVerify.Check(rows, log.Add), Is.EqualTo(0), "every row answers its word: " + string.Join("; ", log.Where(l => l.StartsWith("WRONG"))));
        foreach (string id in new[] { "fndsa512-timed-valid-1024", "fndsa1024-timed-late-0000", "mldsa65-timed-valid-2048", "mldsa87-timed-late-0071" })
        {
            int i = rows.FindIndex(r => r.Id == id);
            Assert.That(i, Is.GreaterThanOrEqualTo(0), id);
            List<PqVerify.Row> flipped = [.. rows];
            flipped[i] = rows[i] with { Expect = 1 - rows[i].Expect };
            log.Clear();
            Assert.That(PqVerify.Check(flipped, log.Add), Is.EqualTo(1), id);
            Assert.That(log.Where(l => l.StartsWith("WRONG")).ToList(), Is.EqualTo(new[] { log.Single(l => l.StartsWith("WRONG")) }));
            Assert.That(log.Single(l => l.StartsWith("WRONG")), Does.StartWith($"WRONG {id}:"));
        }
    }

    /// <summary>FP-13 (h): an all-zero backend (every call the word 0) fails the calibration before any schedule or pass
    /// output is produced and before any clock read (the clock throws here), in a PQ verify pass and in a full run.</summary>
    [Test]
    public void PqVerify_all_zero_backend_writes_no_schedule()
    {
        Func<string, byte[], Result<byte[]>> backend = PqVerify.Backend;
        Func<long> clock = Cal.Clock;
        PqVerify.Backend = (_, _) => new byte[32];
        Cal.Clock = () => throw new InvalidOperationException("a clock read before the PQ rows were checked");
        try
        {
            foreach (string[] sel in new[] { new[] { "--pq" }, Array.Empty<string>() })
            {
                string tmp = Directory.CreateTempSubdirectory("pqz-calibrate-").FullName;
                try
                {
                    string fresh = Path.Combine(tmp, "fresh.jsonl");
                    File.WriteAllText(fresh, "");
                    string outDir = Path.Combine(tmp, "out");
                    int rc = Cal.Exec(["run", Repo.CorpusPath, fresh, tmp, outDir, .. sel, "--label", "zero", "--pq-falcon", Falcon, "--pq-mldsa", MlDsaRows]);
                    Assert.That(rc, Is.EqualTo(1), $"[{string.Join(" ", sel)}]");
                    string[] files = Directory.Exists(outDir) ? Directory.GetFiles(outDir).Select(f => Path.GetFileName(f)).ToArray() : [];
                    Assert.That(files.Where(f => f.EndsWith("-engine-pqz.json") || f.EndsWith("-pq.json")), Is.Empty, $"[{string.Join(" ", sel)}]: no schedule, no pass output");
                    Assert.That(File.ReadAllText(Path.Combine(outDir, "zero.txt")), Does.Contain("WRONG fndsa512-timed-valid-0000:"));
                }
                finally
                {
                    Directory.Delete(tmp, true);
                }
            }
        }
        finally
        {
            PqVerify.Backend = backend;
            Cal.Clock = clock;
        }
    }

    /// <summary>FP-10: the Falcon rows are <c>verify.json</c>'s timed rows, by id, none added.</summary>
    [Test]
    public void PqVerify_falcon_rows_are_verify_json_ids()
    {
        var want = JsonNode.Parse(File.ReadAllText(Falcon))!["wire"]!.AsArray()
            .Where(r => r!["timed"] is JsonNode t && (bool)t).Select(r => (string)r!["id"]!).ToList();
        Assert.That(want, Has.Count.GreaterThan(0));
        List<string> got = PqVerify.Load(Falcon, MlDsaRows).Where(r => r.Kind.StartsWith("fndsa")).Select(r => r.Id).ToList();
        Assert.That(got, Is.EqualTo(want));
    }

    /// <summary>FP-13 (h): each ML-DSA positive verifies under the plugin's ML-DSA path (pure ML-DSA, the empty context)
    /// and each late refusal does not; per level both classes, with two or more distinct word counts of at least 1 KiB and
    /// one row of 65,536 B and none longer (FP-7, revision 10); each row's input is pk + sig + its msgLen bytes.</summary>
    [Test]
    public void PqVerify_mldsa_rows_empty_context()
    {
        if (!System.Security.Cryptography.MLDsa.IsSupported) Assert.Fail("ML-DSA not supported by this OpenSSL: the test needs the SDK image");
        List<PqVerify.Row> rows = PqVerify.Load(Falcon, MlDsaRows).Where(r => r.Kind.StartsWith("mldsa")).ToList();
        // msgLen comes from the file: every loaded row (calibration times them all, any class) holds that many message bytes
        foreach (PqVerify.Row r in rows)
        {
            int frame = r.Kind switch { "mldsa44" => MlDsa.Pk44 + MlDsa.Sig44, "mldsa65" => MlDsa.Pk65 + MlDsa.Sig65, _ => MlDsa.Pk87 + MlDsa.Sig87 };
            Assert.That(r.Input.Length, Is.EqualTo(frame + r.MsgLen), $"{r.Id}: pk + sig + msgLen bytes");
        }
        foreach (string level in new[] { "mldsa44", "mldsa65", "mldsa87" })
            foreach ((string cls, int word) in new[] { ("timed-valid", 1), ("timed-late", 0) })
            {
                var mine = rows.Where(r => r.Kind == level && r.Class == cls).ToList();
                Assert.That(mine.All(r => r.Expect == word), $"{level} {cls}: expect {word}");
                Assert.That(mine.Where(r => r.MsgLen >= 1024).Select(r => (r.MsgLen + 31) / 32).Distinct().Count(), Is.GreaterThanOrEqualTo(2), $"{level} {cls}");
                Assert.That(mine.Count(r => r.MsgLen == 65_536), Is.EqualTo(1), $"{level} {cls}: the 65,536 B row");
                Assert.That(mine.Max(r => r.MsgLen), Is.EqualTo(65_536), $"{level} {cls}: none longer");
                foreach (PqVerify.Row r in mine)
                {
                    Result<byte[]> res = PqVerify.Plugin(r.Kind, r.Input);
                    Assert.That(res.IsSuccess && res.Data!.Length == 32 && res.Data[31] == word && res.Data.Take(31).All(b => b == 0), $"{r.Id}: the word {word}");
                }
            }
    }
}
