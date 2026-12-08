// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using Nethermind.Core.Crypto;
using Nethermind.Pqz;

/// <summary>L1 plan Task 29 (PQP-0053): the pool rows of the calibration. One row per row of the library's pool table
/// (<c>pqz_pool_rows</c>), each priced like a PQZ row (D6: t_row = max(p99 valid, p99 adversarial), gas =
/// 1000·⌈6000·t_row / t_ecMul / 1000⌉), with the process' peak resident memory over the row's calls (VmHWM after a
/// clear_refs reset; review U-2) and the row's figure from <c>pool-ceilings.json</c> (controller call 14). Valid
/// inputs: every proved variant of the pool corpus sharing the row's (op, id, stmtLen), the dearest variant sharing it
/// among them (plan: one row per key at the dearest variant sharing it); a row none of whose variants has its own
/// proof is timed on its (op, id)'s dearest variant (item 12), an upper bound, marked "via dearest". Adversarial:
/// one-bit proof flips of the valid inputs, the corpus' negative, forced and cheat rows of the key, and the statement's
/// last word flipped. Dry: each input verified once, no clock.</summary>
static class Pool
{
    sealed record In(string Kind, string Name, string Id, string Form, byte[] Input, string Expect, bool Dearest);

    static readonly byte[] One = [.. new byte[31], 1], Zero = new byte[32];

    static (int op, uint len, string id) Key(byte[] x) =>
        (x[0], (uint)(x[1] << 24 | x[2] << 16 | x[3] << 8 | x[4]), Convert.ToHexStringLower(x.AsSpan(37, 32)));

    /// <summary>kB of a /proc/self/status line (VmRSS, VmHWM).</summary>
    static long Kb(string field)
    {
        foreach (string l in File.ReadLines("/proc/self/status"))
            if (l.StartsWith(field + ":")) return long.Parse(l.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]);
        throw new InvalidOperationException($"/proc/self/status: no {field}");
    }

    /// <summary>Runs <paramref name="f"/> and returns the process' peak resident memory during it, in MiB: VmHWM
    /// reset to the current RSS (clear_refs 5), then the absolute VmHWM after the call (controller 2026-12-07; was
    /// VmHWM less the VmRSS read after the reset, below zero on calls adding < 1 MiB: both kernel readings are
    /// approximate per-CPU counters). A reset the kernel refuses throws; so does a value not above zero.</summary>
    static double PeakMiB(Action f)
    {
        GC.Collect();
        File.WriteAllText("/proc/self/clear_refs", "5");
        f();
        long hwm = Kb("VmHWM");
        if (hwm <= 0) throw new InvalidOperationException($"peak VmHWM {hwm} kB after the reset: not above zero");
        return hwm / 1024.0;
    }

    public static int Run(string corpusPath, string ceilPath, bool dry, double tEc, int n, Random rng, Action<string> w,
        out JsonArray rowsOut, out List<string> notes)
    {
        rowsOut = [];
        notes = [];
        string[] ids = PqzSetIds.PoolIdMds == "" ? [] : [PqzSetIds.PoolIdMds, PqzSetIds.PoolIdP2];
        PoolRow[] lib = PqzNative.PoolRows();
        if (ids.Length == 0 || lib.Length == 0) throw new InvalidOperationException($"no pool at {SelfTest.Set} (ids {ids.Length}, library rows {lib.Length})");
        List<In> corpus = File.ReadLines(corpusPath).Select(l => JsonNode.Parse(l)!.AsObject()).Select(o =>
            new In((string)o["kind"]!, (string)o["name"]!, (string)o["id"]!, (string)o["form"]!, Convert.FromHexString((string)o["input"]!),
                (string)o["expect"]!, (bool)o["dearest"]!)).ToList();
        JsonObject set = JsonNode.Parse(File.ReadAllText(ceilPath))!["sets"]?[SelfTest.Set]?.AsObject()
            ?? throw new InvalidOperationException($"{ceilPath}: no set {SelfTest.Set}");
        Dictionary<(int, uint, string), (string kind, long? fig, string variant)> ceil = set["keys"]!.AsArray().Select(k => k!.AsObject())
            .ToDictionary(k => ((int)k["op"]!, (uint)k["stmtLen"]!, ((string)k["id"]!)[2..]), k => ((string)k["kind"]!, (long?)k["price"], (string)k["variant"]!));
        var keys = lib.Select(r => (op: r.Op, len: (uint)r.StmtLen, id: Convert.ToHexStringLower(r.Id))).OrderBy(k => k.op).ThenBy(k => k.id).ThenBy(k => k.len).ToList();
        if (keys.Distinct().Count() != keys.Count || ceil.Count != keys.Count || keys.Any(k => !ceil.ContainsKey(k)))
            throw new InvalidOperationException($"the library's {keys.Count} pool rows are not pool-ceilings.json's {ceil.Count} keys at {SelfTest.Set}");

        // a schedule holding the complete pool row set and poolSelftestGas (PQP-0051), so op 15 answers its digest
        JsonArray rows = new(keys.Select(k => (JsonNode)new JsonObject { ["op"] = k.op, ["id"] = "0x" + k.id, ["stmtLen"] = k.len, ["gas"] = 1 }).ToArray());
        PqzSchedule s = Cal.Sched(rows, 1, 6500, 9000, poolSelf: 1);
        new PqzChainSpecEngineParameters { Schedules = [s] }.CheckPool(0, lib, ids);
        if (!s.PoolComplete) throw new InvalidOperationException("the pool schedule is not complete");
        bool Is(byte[] x, byte[] want) => PqzPrecompile.Run(x, s) is { IsSuccess: true } r && r.Data!.AsSpan().SequenceEqual(want);

        int bad = 0;
        w(dry
            ? "| op | id | stmtLen | valid inputs | valid n | adversarial n (the key's) | wrong valid answers | peak MiB | figure (call 14) |"
            : "| op | id | stmtLen | valid inputs | valid n | p50 valid ms | p99 valid ms | p99 adversarial ms | worst adversarial set | t_row ms | gas | peak MiB | figure (call 14) | verdict (Task 30 Step 2) |");
        w(dry ? "|---|---|---|---|---|---|---|---|---|" : "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
        long? minGas = null;
        foreach (var k in keys)
        {
            bool Mine(byte[] x) => x.Length >= 69 && Key(x) == k;
            List<In> own = corpus.Where(r => r.Kind == "honest" && Mine(r.Input)).ToList();
            List<In> src = own.Count > 0 ? own
                : corpus.Where(r => r.Kind == "honest" && r.Dearest && r.Input[0] == k.op && r.Id == "0x" + k.id).ToList();
            if (src.Count == 0) throw new InvalidOperationException($"pool row op {k.op} {k.id} {k.len}: no valid input, own or dearest");
            string via = (own.Count > 0 ? "" : "via dearest ") + string.Join(" + ", src.Select(r => r.Form));
            List<byte[]> valid = src.Select(r => r.Input).ToList();
            List<byte[]> negs = corpus.Where(r => r.Kind is "negative" or "forced" or "cheat" && r.Expect == "0" && Mine(r.Input) && r.Input.Length <= PqzNative.MaxInput)
                .Select(r => r.Input).ToList();
            var (kind, fig, variant) = ceil[k];
            string figure = $"{kind} {(fig is { } f ? f.ToString("N0") : "none")} ({variant})";
            string id8 = k.id[..8];
            if (dry)
            {
                int wrong = 0;
                double peak = PeakMiB(() => wrong = valid.Count(x => !Is(x, One)));
                bad += wrong;
                w($"| {k.op} | {id8} | {k.len} | {via} | {valid.Count} | {negs.Count} | {wrong} | {Cal.F(peak)} | {figure} |");
                continue;
            }
            List<double> tv = [];
            double peakMiB = PeakMiB(() => tv = Cal.Time(valid, n, x => Is(x, One)));
            List<byte[]> flips = [];
            HashSet<string> seen = [];
            while (flips.Count < n)
            {
                byte[] x = (byte[])valid[rng.Next(valid.Count)].Clone();
                int stmtEnd = 5 + (int)Key(x).len;
                x[stmtEnd + rng.Next(x.Length - stmtEnd)] ^= (byte)(1 << rng.Next(8));
                if (seen.Add(Convert.ToHexString(Keccak.Compute(x).Bytes))) flips.Add(x);
            }
            List<byte[]> lastWord = valid.Select(b =>
            {
                byte[] x = (byte[])b.Clone();
                x[5 + (int)Key(x).len - 1] ^= 1;
                return x;
            }).ToList();
            double pAdv = 0;
            string worst = "";
            foreach (var (name, inputs) in new[] { ("proof bit flips", flips), ("pool negatives", negs), ("stmt last word", lastWord) }.Where(t => t.Item2.Count > 0))
            {
                double p = Cal.Pct(Cal.Time(inputs, n, x => Is(x, Zero)), 0.99);
                if (p > pAdv) { pAdv = p; worst = $"{name} ({inputs.Count})"; }
            }
            double p99v = Cal.Pct(tv, 0.99), tRow = Math.Max(p99v, pAdv);
            long gas = 1000L * (long)Math.Ceiling(6000 * tRow / tEc / 1000);
            minGas = Math.Min(minGas ?? long.MaxValue, gas);
            // Task 30 Step 2, by the row's kind (controller call 14); an over-cap row gates nothing but is recorded
            string verdict = kind switch
            {
                "7825-margin" when gas <= fig => "ok",
                "7825-margin" when gas <= fig + 1_000_000 => $"above: raise the ceiling to {gas:N0} (owner 2026-12-07; Fable Change)",
                "7825-margin" => "above ceiling + 1,000,000: to owner (ARCH-POS-18)",
                "floor-bound" when gas <= fig => "ok: the set keeps the merged form",
                "floor-bound" => "above the floor-binding price: to owner (ARCH-POS-18); POOL_MERGED_WITHDRAW unchanged",
                _ => "over-cap, to owner (ARCH-POS-18)",
            };
            if (verdict != "ok" && !verdict.StartsWith("ok:")) notes.Add($"pool op {k.op} {id8} {k.len}: {verdict} (gas {gas:N0}, {figure})");
            w($"| {k.op} | {id8} | {k.len} | {via} | {valid.Count} | {Cal.F(Cal.Pct(tv, 0.5))} | {Cal.F(p99v)} | {Cal.F(pAdv)} | {worst} | {Cal.F(tRow)} | {gas:N0} | {Cal.F(peakMiB)} | {figure} | {verdict} |");
            rowsOut.Add(new JsonObject { ["op"] = k.op, ["id"] = "0x" + k.id, ["stmtLen"] = k.len, ["gas"] = gas });
        }
        // the rows the controller queued for the owner, recorded whatever the prices (calls of 2026-12-07)
        foreach (var (k, (kind, fig, variant)) in ceil.Where(c => c.Value.kind == "over-cap"))
            w($"over-cap, to owner (ARCH-POS-18): op {k.Item1} {k.Item3[..8]} {k.Item2} ({variant})");

        // dry: every corpus input once against its expected answer (an input over MAX_INPUT reverts, pqz-ffi)
        if (dry)
        {
            Dictionary<string, (int n, int wrong)> by = [];
            foreach (In r in corpus.Where(r => r.Kind != "selftest"))
            {
                var res = PqzPrecompile.Run(r.Input, s);
                bool ok = r.Input.Length > PqzNative.MaxInput ? !res.IsSuccess
                    : res.IsSuccess && res.Data!.AsSpan().SequenceEqual(r.Expect == "1" ? One : Zero);
                var (c, wr) = by.GetValueOrDefault(r.Kind);
                by[r.Kind] = (c + 1, wr + (ok ? 0 : 1));
                if (!ok) w($"WRONG {r.Kind} {r.Name}: {(res.IsSuccess ? Convert.ToHexStringLower(res.Data!) : "fail:" + res.Error)} (want {r.Expect})");
            }
            bad += by.Values.Sum(v => v.wrong);
            w("corpus inputs checked once: " + string.Join(", ", by.OrderBy(x => x.Key).Select(x => $"{x.Key} {x.Value.n} ({x.Value.wrong} wrong)")));
        }

        // op 15: the corpus' input and digest, which must be the plugin's PqzSetIds.PoolSelftest
        In st = corpus.Single(r => r.Kind == "selftest");
        bool stOk = st.Expect == PqzSetIds.PoolSelftest && Is(st.Input, Convert.FromHexString(st.Expect)) && Is([15, 0, 0, 0, 1], Zero);
        if (!stOk) bad++;
        w($"op 15: {(stOk ? "the set's digest" : "WRONG")} ({st.Expect[..16]}…, PqzSetIds.PoolSelftest {PqzSetIds.PoolSelftest[..Math.Min(16, PqzSetIds.PoolSelftest.Length)]}…)");
        int checkedN = corpus.Count;
        w(dry ? $"pool dry: {keys.Count} rows, {checkedN} corpus inputs, wrong answers {bad}, rc {(bad == 0 ? 0 : 1)}" : $"pool rows {keys.Count}; smallest {minGas:N0}");
        return bad == 0 ? 0 : 1;
    }
}
