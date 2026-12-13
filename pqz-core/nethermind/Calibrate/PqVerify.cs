// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Nethermind.Core;
using Nethermind.Pqz;

/// <summary>fndsa-precompile FP-10 and FP-13 (h) (the Merkle hash plan's Task 11a): the calibration's Falcon and ML-DSA
/// rows. Falcon: <c>verify.json</c>'s timed <c>wire</c> rows, by id, none added. ML-DSA: <c>mldsa-rows.json</c>
/// (<c>mldsa_rows.mjs</c>), wire rows whose words hold for the empty context the precompile uses. Every call goes through
/// the plugin's precompile of the row's kind and checks the exact expected word; <see cref="Check"/> answers every row once
/// before any timing, so a backend answering the wrong word (all zero, say) fails the run before any schedule or pass
/// output exists. The timed pass writes <c>&lt;label&gt;-pq.json</c> for <c>pq_price.py</c>.</summary>
static class PqVerify
{
    internal sealed record Row(string Id, string Kind, string Class, int MsgLen, byte[] Input, int Expect);

    /// <summary>The plugin's precompile of a kind.</summary>
    internal static Result<byte[]> Plugin(string kind, byte[] x) => kind switch
    {
        "fndsa512" => FnDsa512Precompile.Instance.Run(x, null!),
        "fndsa1024" => FnDsa1024Precompile.Instance.Run(x, null!),
        "mldsa44" => MlDsa44Precompile.Instance.Run(x, null!),
        "mldsa65" => MlDsa65Precompile.Instance.Run(x, null!),
        "mldsa87" => MlDsa87Precompile.Instance.Run(x, null!),
        _ => throw new ArgumentException($"PQ verify kind {kind}"),
    };

    /// <summary>The backend every call takes (a test replaces it).</summary>
    internal static Func<string, byte[], Result<byte[]>> Backend = Plugin;

    static int Frame(string kind) => kind switch
    {
        "fndsa512" => FnDsa.Pk512 + FnDsa.Sig512,
        "fndsa1024" => FnDsa.Pk1024 + FnDsa.Sig1024,
        _ => throw new ArgumentException(kind),
    };

    internal static List<Row> Load(string falconPath, string mldsaPath)
    {
        List<Row> rows = JsonNode.Parse(File.ReadAllText(falconPath))!["wire"]!.AsArray()
            .Where(r => r!["timed"] is JsonNode t && (bool)t)
            .Select(r =>
            {
                string kind = (string)r!["kind"]!;
                byte[] input = Convert.FromHexString(((string)r["input"]!)[2..]);
                return new Row((string)r["id"]!, kind, (string)r["class"]!, input.Length - Frame(kind), input, (int)r["expect"]!);
            }).ToList();
        rows.AddRange(JsonNode.Parse(File.ReadAllText(mldsaPath))!["rows"]!.AsArray().Select(r => new Row((string)r!["id"]!, (string)r["kind"]!,
            (string)r["class"]!, (int)r["msgLen"]!, Convert.FromHexString(((string)r["input"]!)[2..]), (int)r["expect"]!)));
        if (rows.Count == 0 || rows.Select(r => r.Id).Distinct().Count() != rows.Count)
            throw new InvalidOperationException($"PQ verify rows: {rows.Count}, ids not distinct or none");
        return rows;
    }

    /// <summary>The row's exact word, never only a successful call.</summary>
    internal static bool Answers(Row r) =>
        Backend(r.Kind, r.Input) is { IsSuccess: true } x && x.Data!.AsSpan().SequenceEqual([.. new byte[31], (byte)r.Expect]);

    /// <summary>Every row answered once against its word, no clock: the wrong rows by id, one summary per kind; the count
    /// of wrong rows.</summary>
    internal static int Check(IReadOnlyList<Row> rows, Action<string> w)
    {
        int wrong = 0;
        foreach (Row r in rows.Where(r => !Answers(r)))
        {
            wrong++;
            Result<byte[]> x = Backend(r.Kind, r.Input);
            w($"WRONG {r.Id}: {(x.IsSuccess ? Convert.ToHexStringLower(x.Data!) : "fail: " + x.Error)} (want the word {r.Expect})");
        }
        foreach (var g in rows.GroupBy(r => r.Kind))
            w($"PQ verify {g.Key}: {g.Count()} rows ({g.Count(r => r.Expect == 1)} with the word 1), lengths {string.Join(", ", g.Select(r => r.MsgLen).Distinct().Order())}");
        w($"PQ verify rows checked once: {rows.Count}, wrong {wrong}");
        return wrong;
    }

    /// <summary>The timed pass: per row the p99 of <paramref name="n"/> calls, each checking its word (a wrong word throws),
    /// and its gas against the reference (D6). Returns the pass output for <c>pq_price.py</c>.</summary>
    internal static JsonObject Time(IReadOnlyList<Row> rows, int n, double tEc, string label, Action<string> w)
    {
        w("| PQ verify row | kind | class | msg B | p50 ms | p95 ms | p99 ms | gas |");
        w("|---|---|---|---|---|---|---|---|");
        JsonArray out_ = [];
        foreach (Row r in rows)
        {
            List<double> t = Cal.Time([r.Input], n, _ => Answers(r));
            double p99 = Cal.Pct(t, 0.99);
            long gas = Cal.GasOf(p99, tEc);
            w($"| {r.Id} | {r.Kind} | {r.Class} | {r.MsgLen} | {Cal.F(Cal.Pct(t, 0.5))} | {Cal.F(Cal.Pct(t, 0.95))} | {Cal.F(p99)} | {gas:N0} |");
            out_.Add(new JsonObject { ["id"] = r.Id, ["kind"] = r.Kind, ["class"] = r.Class, ["msgLen"] = r.MsgLen, ["p99Ms"] = p99, ["gas"] = gas });
        }
        return new JsonObject { ["pass"] = label, ["tEcMs"] = tEc, ["rows"] = out_ };
    }
}
