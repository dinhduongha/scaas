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
/// clear_refs reset; review U-2) and every shape of the row's key from <c>pool-ceilings.json</c> (controller call 14 as
/// amended: one scheduled price per key, one disposition per shape). Valid inputs: every proved variant of the pool
/// corpus sharing the row's (op, id, stmtLen), the dearest variant sharing it among them (plan: one row per key at the
/// dearest variant sharing it); a row none of whose variants has its own proof is timed on its (op, id)'s dearest
/// variant (item 12), an upper bound, marked "via dearest". Adversarial: one-bit proof flips of the valid inputs, the
/// corpus' negative, forced and cheat rows of the key, and the statement's last word flipped. Op 13 (PQP-0054, the
/// Merkle hash plan's Task 11): per mode and matrix the p99 of each valid shape through the plugin's call, the APPEND
/// price the larger of its two shapes', the refusals timed apart as controls and never inside a valid p99 (controller
/// call 4). Dry: each input answered once against its expected bytes, no clock.</summary>
static class Pool
{
    sealed record In(string Kind, string Name, string Id, string Form, byte[] Input, string Expect, bool Dearest);

    /// <summary>One shape of a key in <c>pool-ceilings.json</c>: its figure bounds the key's scheduled price; a null figure
    /// is over-cap, unresolved or informational (its status).</summary>
    internal sealed record Shape(string Variant, string Name, string Kind, long? Figure, long LengthCharge, string Status, long Calldata, long Floor, long? Execution);

    /// <summary>One sample list of op 13 for <see cref="SelectMerkle"/>: a valid shape's times or a control's.</summary>
    internal sealed record MerkleSamples(int Matrix, int Mode, string Shape, bool Control, List<double> Ms);

    /// <summary>One of op 13's four prices: the chainspec field, the selected p99, the shape it came from, the controls'
    /// p99 (reported apart) and the gas.</summary>
    internal sealed record MerklePrice(string Field, double P99Ms, string Shape, double ControlP99Ms, long Gas);

    static readonly byte[] One = [.. new byte[31], 1], Zero = new byte[32];

    static (int op, uint len, string id) Key(byte[] x) =>
        (x[0], (uint)(x[1] << 24 | x[2] << 16 | x[3] << 8 | x[4]), Convert.ToHexStringLower(x.AsSpan(37, 32)));

    static byte[] Want(string expect) => expect switch { "1" => One, "0" => Zero, _ => Convert.FromHexString(expect) };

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

    /// <summary>The set's keys of <c>pool-ceilings.json</c>, each with every shape (controller call 14 as amended: no key
    /// reduced to one figure).</summary>
    internal static Dictionary<(int op, uint len, string id), List<Shape>> ReadCeilings(string path, string set)
    {
        JsonObject s = JsonNode.Parse(File.ReadAllText(path))!["sets"]?[set]?.AsObject()
            ?? throw new InvalidOperationException($"{path}: no set {set}");
        return s["keys"]!.AsArray().Select(k => k!.AsObject()).ToDictionary(
            k => ((int)k["op"]!, (uint)k["stmtLen"]!, ((string)k["id"]!)[2..]),
            k => k["shapes"]!.AsArray().Select(x => x!.AsObject()).Select(x => new Shape((string)x["variant"]!, (string)x["shape"]!,
                (string)x["kind"]!, (long?)x["figure"], (long)x["lengthCharge"]!, (string)x["status"]!, (long)x["calldata"]!, (long)x["floor"]!,
                x["execution"] is JsonArray ex && ex.All(e => e!["gas"] is not null) ? ex.Sum(e => (long)e!["gas"]!) : null)).ToList());
    }

    /// <summary>Task 30 Step 2 (PQP-0053), one scheduled price of a key against each of its shapes, by the shape's kind; the
    /// figure already holds the proof call's length charge. A merged shape (op 10) reports its headroom under 2^24 at
    /// the price wherever its execution is known.</summary>
    internal static List<string> Dispositions(long price, IReadOnlyList<Shape> shapes) => shapes.Select(x =>
    {
        string d = (x.Kind, x.Figure) switch
        {
            ("over-cap", _) => "over-cap: no price fits, to the owner (ARCH-POS-0018)",
            (_, null) => $"{x.Status}: not passed",
            ("7825-margin", { } f) when price <= f => $"ok: {f - price:N0} under its 7825-margin ceiling",
            ("7825-margin", { } f) when price <= f + 1_000_000 => $"above its 7825-margin ceiling by {price - f:N0}: raise the ceiling to {price:N0} (owner 2026-12-07; a decisions Change)",
            ("7825-margin", { } f) => $"above its 7825-margin ceiling by {price - f:N0}, more than 1,000,000: to the owner (ARCH-POS-0018)",
            ("floor-bound", { } f) when price <= f => $"ok: at or under its floor-bound figure by {f - price:N0}: the set keeps the merged form",
            ("floor-bound", { } f) => $"over its floor-bound figure by {price - f:N0}: to the owner (ARCH-POS-0018), POOL_MERGED_WITHDRAW unchanged",
            _ => throw new InvalidOperationException($"{x.Variant} {x.Name}: kind {x.Kind}"),
        };
        if (x.Variant.StartsWith("WITHDRAW-HIDDEN ") && x.Execution is { } e)
            d += $"; headroom under 2^24 at this price {(1L << 24) - Math.Max(x.Floor, 15_000 + 16 * x.Calldata + e + x.LengthCharge + price):N0}";
        return $"{x.Variant} {x.Name}: {d}";
    }).ToList();

    /// <summary>Op 13's four prices from fixed samples, no clock (PQP-0054): per mode and matrix the larger p99 of its valid
    /// shapes (APPEND: the 32- and 31-set-bit inputs; PATH: one shape), each shape's p99 over its own samples; a control's
    /// samples never enter a valid p99, their p99 is reported apart. Gas = 1000·⌈6000·p99 / t_ecMul / 1000⌉ (D6).</summary>
    internal static List<MerklePrice> SelectMerkle(IReadOnlyList<MerkleSamples> samples, double tEc)
    {
        List<MerklePrice> out_ = [];
        for (int mode = 0; mode <= 1; mode++)
            for (int matrix = 0; matrix <= 1; matrix++)
            {
                string field = PqzSchedule.MerkleFields[2 * mode + matrix];
                var mine = samples.Where(s => s.Matrix == matrix && s.Mode == mode).ToList();
                var valid = mine.Where(s => !s.Control).GroupBy(s => s.Shape).Select(g => (shape: g.Key, p99: Cal.Pct(g.SelectMany(s => s.Ms).ToList(), 0.99))).ToList();
                string[] want = mode == 0 ? ["append-32", "append-31"] : ["path"];
                if (!want.All(w => valid.Any(v => v.shape == w)) || valid.Count != want.Length)
                    throw new InvalidOperationException($"{field}: valid shapes [{string.Join(", ", valid.Select(v => v.shape))}], want [{string.Join(", ", want)}]");
                var top = valid.MaxBy(v => v.p99);
                var ctl = mine.Where(s => s.Control).SelectMany(s => s.Ms).ToList();
                out_.Add(new MerklePrice(field, top.p99, top.shape, ctl.Count > 0 ? Cal.Pct(ctl, 0.99) : 0, Cal.GasOf(top.p99, tEc)));
            }
        return out_;
    }

    public static int Run(string corpusPath, string ceilPath, bool dry, double tEc, int n, Random rng, Action<string> w,
        out JsonArray rowsOut, out List<string> notes, out List<MerklePrice> merkle)
    {
        rowsOut = [];
        notes = [];
        merkle = [];
        string[] ids = PqzSetIds.PoolIdMds == "" ? [] : [PqzSetIds.PoolIdMds, PqzSetIds.PoolIdP2];
        PoolRow[] lib = PqzNative.PoolRows();
        if (ids.Length == 0 || lib.Length == 0) throw new InvalidOperationException($"no pool at {SelfTest.Set} (ids {ids.Length}, library rows {lib.Length})");
        List<In> corpus = File.ReadLines(corpusPath).Select(l => JsonNode.Parse(l)!.AsObject()).Select(o =>
            new In((string)o["kind"]!, (string)o["name"]!, (string)o["id"]!, (string)o["form"]!, Convert.FromHexString((string)o["input"]!),
                (string)o["expect"]!, (bool)o["dearest"]!)).ToList();
        var ceil = ReadCeilings(ceilPath, SelfTest.Set);
        var keys = lib.Select(r => (op: r.Op, len: (uint)r.StmtLen, id: Convert.ToHexStringLower(r.Id))).OrderBy(k => k.op).ThenBy(k => k.id).ThenBy(k => k.len).ToList();
        if (keys.Distinct().Count() != keys.Count || ceil.Count != keys.Count || keys.Any(k => !ceil.ContainsKey(k)))
            throw new InvalidOperationException($"the library's {keys.Count} pool rows are not pool-ceilings.json's {ceil.Count} keys at {SelfTest.Set}");

        // a schedule holding the complete pool row set, poolSelftestGas and op 13's four prices (PQP-0051), so op 15
        // answers its digest and op 13 is priced
        JsonArray rows = new(keys.Select(k => (JsonNode)new JsonObject { ["op"] = k.op, ["id"] = "0x" + k.id, ["stmtLen"] = k.len, ["gas"] = 1 }).ToArray());
        PqzSchedule s = Cal.Sched(rows, 1, 6500, 9000, poolSelf: 1);
        new PqzChainSpecEngineParameters { Schedules = [s] }.CheckPool(0, lib, ids);
        if (!s.PoolComplete) throw new InvalidOperationException("the pool schedule is not complete");
        bool Is(byte[] x, byte[] want) => PqzPrecompile.Run(x, s) is { IsSuccess: true } r && r.Data!.AsSpan().SequenceEqual(want);

        int bad = 0;
        w(dry
            ? "| op | id | stmtLen | valid inputs | valid n | adversarial n (the key's) | wrong valid answers | peak MiB | shapes (call 14) |"
            : "| op | id | stmtLen | valid inputs | valid n | p50 valid ms | p99 valid ms | p99 adversarial ms | worst adversarial set | t_row ms | gas | peak MiB | dispositions per shape (Task 30 Step 2) |");
        w(dry ? "|---|---|---|---|---|---|---|---|---|" : "|---|---|---|---|---|---|---|---|---|---|---|---|---|");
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
            List<Shape> shapes = ceil[k];
            string id8 = k.id[..8];
            if (dry)
            {
                string sh = string.Join("; ", shapes.Select(x => $"{x.Variant} {x.Name} {x.Kind} {(x.Figure is { } f ? f.ToString("N0") : x.Status)}"));
                int wrong = 0;
                double peak = PeakMiB(() => wrong = valid.Count(x => !Is(x, One)));
                bad += wrong;
                w($"| {k.op} | {id8} | {k.len} | {via} | {valid.Count} | {negs.Count} | {wrong} | {Cal.F(peak)} | {sh} |");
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
            long gas = Cal.GasOf(tRow, tEc);
            minGas = Math.Min(minGas ?? long.MaxValue, gas);
            List<string> disp = Dispositions(gas, shapes);
            foreach (string d in disp.Where(d => !d.Contains(": ok: ")))
                notes.Add($"pool op {k.op} {id8} {k.len} (gas {gas:N0}): {d}");
            w($"| {k.op} | {id8} | {k.len} | {via} | {valid.Count} | {Cal.F(Cal.Pct(tv, 0.5))} | {Cal.F(p99v)} | {Cal.F(pAdv)} | {worst} | {Cal.F(tRow)} | {gas:N0} | {Cal.F(peakMiB)} | {string.Join("; ", disp)} |");
            rowsOut.Add(new JsonObject { ["op"] = k.op, ["id"] = "0x" + k.id, ["stmtLen"] = k.len, ["gas"] = gas });
        }
        // the shapes the controller queued for the owner, recorded whatever the prices (calls of 2026-12-07)
        foreach (var (k, shapes) in ceil)
            foreach (Shape x in shapes.Where(x => x.Kind == "over-cap"))
                w($"over-cap, to owner (ARCH-POS-0018): op {k.op} {k.id[..8]} {k.len} ({x.Variant} {x.Name})");

        // op 13 (PQP-0054): per mode and matrix its valid shapes and its controls
        var merkleIn = corpus.Where(r => r.Kind is "merkle" or "merkle-control").ToList();
        static (int matrix, int mode, string shape) MKey(In r) => (r.Form.EndsWith(" p2") ? 1 : 0, r.Form.StartsWith("PATH ") ? 1 : 0, r.Form.Split(' ')[1]);
        string[] modeName = ["APPEND", "PATH"], matrixName = ["mds", "p2"];
        w("");
        w(dry ? "| op 13 | mode | matrix | valid inputs by shape | controls | wrong answers or lengths |" : "| op 13 | mode | matrix | p99 by shape (ms) | p99 controls (ms) | price p99 ms | gas |");
        w(dry ? "|---|---|---|---|---|---|" : "|---|---|---|---|---|---|---|");
        int cases = 0;
        List<MerkleSamples> samples = [];
        for (int mode = 0; mode <= 1; mode++)
            for (int matrix = 0; matrix <= 1; matrix++)
            {
                var mine = merkleIn.Where(r => r.Form.Split(' ')[0] == modeName[mode] && MKey(r).matrix == matrix).ToList();
                var validBy = mine.Where(r => r.Kind == "merkle").GroupBy(r => MKey(r).shape).OrderBy(g => g.Key).ToList();
                var ctl = mine.Where(r => r.Kind == "merkle-control").ToList();
                string[] want = mode == 0 ? ["append-31", "append-32"] : ["path"];
                if (!validBy.Select(g => g.Key).SequenceEqual(want) || ctl.Count == 0)
                    throw new InvalidOperationException($"op 13 {modeName[mode]} {matrixName[matrix]}: valid shapes [{string.Join(", ", validBy.Select(g => g.Key))}], controls {ctl.Count}");
                cases++;
                if (dry)
                {
                    int wrong = mine.Count(r => !Is(r.Input, Want(r.Expect)));
                    bad += wrong;
                    w($"| 13 | {modeName[mode]} | {matrixName[matrix]} | {string.Join(", ", validBy.Select(g => $"{g.Key} {g.Count()} ({g.First().Input.Length:N0} B in, {g.First().Expect.Length / 2:N0} B out)"))} | {ctl.Count} | {wrong} |");
                    continue;
                }
                foreach (var g in validBy)
                {
                    Dictionary<byte[], byte[]> want_ = g.ToDictionary(r => r.Input, r => Want(r.Expect));
                    samples.Add(new MerkleSamples(matrix, mode, g.Key, false, Cal.Time(want_.Keys.ToList(), n, x => Is(x, want_[x]))));
                }
                samples.Add(new MerkleSamples(matrix, mode, "refusal", true, Cal.Time(ctl.Select(r => r.Input).ToList(), n, x => Is(x, Zero))));
            }
        if (!dry)
        {
            merkle = SelectMerkle(samples, tEc);
            foreach (MerklePrice p in merkle)
            {
                int i = Array.IndexOf(PqzSchedule.MerkleFields, p.Field);
                var by = samples.Where(x => x.Mode == i / 2 && x.Matrix == i % 2 && !x.Control).Select(x => $"{x.Shape} {Cal.F(Cal.Pct(x.Ms, 0.99))}");
                w($"| 13 | {modeName[i / 2]} | {matrixName[i % 2]} | {string.Join(", ", by)} | {Cal.F(p.ControlP99Ms)} | {Cal.F(p.P99Ms)} ({p.Shape}) | {p.Gas:N0} |");
                if (p.ControlP99Ms > p.P99Ms)
                    notes.Add($"op 13 {p.Field}: the controls' p99 {Cal.F(p.ControlP99Ms)} ms is above the priced p99 {Cal.F(p.P99Ms)} ms: to the owner (PQP-0054, a refusal path not bounded by the priced work)");
            }
        }
        if (cases != 4) bad++;
        w($"op 13: {cases} mode and matrix cases, {merkleIn.Count(r => r.Kind == "merkle")} valid inputs, {merkleIn.Count(r => r.Kind == "merkle-control")} controls");

        // dry: every corpus input once against its expected answer (an input over MAX_INPUT reverts, pqz-ffi)
        if (dry)
        {
            Dictionary<string, (int n, int wrong)> by = [];
            foreach (In r in corpus.Where(r => r.Kind != "selftest"))
            {
                var res = PqzPrecompile.Run(r.Input, s);
                bool ok = r.Input.Length > PqzNative.MaxInput ? !res.IsSuccess
                    : res.IsSuccess && res.Data!.AsSpan().SequenceEqual(Want(r.Expect));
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
