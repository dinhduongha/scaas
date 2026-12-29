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
/// corpus sharing the row's (op, id, stmtLen), each variant timed apart with its own adversarial inputs, the row's price from
/// the dearest group's own p99 (<see cref="SelectRow"/>); a row none of whose variants has its own proof is timed on its (op, id)'s dearest
/// variant (item 12), an upper bound, marked "via dearest". Adversarial: one-bit proof flips of the valid inputs, the
/// corpus' negative, forced and cheat rows of the key, and the statement's last word flipped. Op 13 (PQP-0054, the
/// Merkle hash plan's Task 11): per mode and matrix the p99 of each valid shape through the plugin's call, the APPEND
/// price the larger of its two shapes', the refusals timed apart as controls and never inside a valid p99 (controller
/// call 4); matrix, mode and shape are the input's own bytes and lengths, never its label's word. Dry: each input answered once against its expected bytes, no clock.</summary>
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

    /// <summary>One sample list of a proof row for <see cref="SelectRow"/>: one variant's valid inputs, or one of its
    /// adversarial groups.</summary>
    internal sealed record RowSamples(string Name, bool Adversarial, List<double> Ms);

    /// <summary>A row's times: the largest p50 and p99 of its valid groups, the largest p99 of its adversarial groups with
    /// its name, and t_row, the larger p99. P95Valid and TRow95 (the larger p95, the same rule) are information only
    /// (owner 2026-12-13): the price stays t_row's.</summary>
    internal sealed record RowTime(double P50Valid, double P99Valid, double P99Adversarial, string Worst, double TRow, double P95Valid, double TRow95);

    /// <summary>The timed pool table's header: p95 and the gas at the p95 t_row are information only (owner 2026-12-13).</summary>
    internal const string TimedHeader = "| op | id | stmtLen | valid inputs | valid n | p50 valid ms | p95 valid ms | p99 valid ms | p99 adversarial ms | worst adversarial set | t_row ms | gas | gas at p95 (information) | peak MiB | dispositions per shape (Task 30 Step 2) |";

    /// <summary>The time a key is priced at, no clock (final review C-1; PQP-0053): the largest p99 over its groups, each
    /// group's over its own samples. A p99 over the variants' samples together can hide one variant's slow tail.</summary>
    internal static RowTime SelectRow(IReadOnlyList<RowSamples> samples)
    {
        var p = samples.Select(s => (s.Name, s.Adversarial, p50: Cal.Pct(s.Ms, 0.5), p95: Cal.Pct(s.Ms, 0.95), p99: Cal.Pct(s.Ms, 0.99))).ToList();
        var valid = p.Where(x => !x.Adversarial).ToList();
        if (valid.Count == 0) throw new InvalidOperationException("a row without a valid group");
        var adv = p.Where(x => x.Adversarial).OrderByDescending(x => x.p99).FirstOrDefault();
        double v = valid.Max(x => x.p99);
        double v95 = valid.Max(x => x.p95), a95 = p.Where(x => x.Adversarial).Select(x => x.p95).DefaultIfEmpty(0).Max();
        return new RowTime(valid.Max(x => x.p50), v, adv.p99, adv.Name ?? "", Math.Max(v, adv.p99), v95, Math.Max(v95, a95));
    }

    /// <summary>The library's pool row keys, sorted as <see cref="Run"/> times them.</summary>
    internal static List<(int op, uint len, string id)> LibKeys() =>
        PqzNative.PoolRows().Select(r => (op: r.Op, len: (uint)r.StmtLen, id: Convert.ToHexStringLower(r.Id))).OrderBy(k => k.op).ThenBy(k => k.id).ThenBy(k => k.len).ToList();

    /// <summary>--pool-rows (owner 2026-12-13): each selector "op:id:stmtLen", id a hex prefix of at least 8 digits, must
    /// name exactly one of <paramref name="keys"/>; null and the picked keys, else the first refusal by name.</summary>
    internal static string? PoolRowsGap(IReadOnlyList<(int op, uint len, string id)> keys, IReadOnlyList<string> only, out List<(int op, uint len, string id)> pick)
    {
        pick = [];
        if (only.Count == 0) return "--pool-rows: no selector";
        foreach (string sel in only)
        {
            string[] f = sel.Split(':');
            if (f.Length != 3 || f[1].Length < 8 || !int.TryParse(f[0], out int op) || !uint.TryParse(f[2], out uint len))
                return $"--pool-rows {sel}: not op:id:stmtLen with an id of 8 or more hex digits";
            var hit = keys.Where(k => k.op == op && k.len == len && k.id.StartsWith(f[1].ToLowerInvariant())).ToList();
            if (hit.Count != 1) return $"--pool-rows {sel}: names {hit.Count} pool rows at {SelfTest.Set}, not one";
            pick.Add(hit[0]);
        }
        return null;
    }

    static readonly byte[] One = [.. new byte[31], 1], Zero = new byte[32];

    static (int op, uint len, string id) Key(byte[] x) =>
        (x[0], (uint)(x[1] << 24 | x[2] << 16 | x[3] << 8 | x[4]), Convert.ToHexStringLower(x.AsSpan(37, 32)));

    /// <summary>The variant's opTag, the statement's first word: the variants sharing a key differ in it.</summary>
    static string OpTag(byte[] x) => Convert.ToHexStringLower(x.AsSpan(5, 32));

    /// <summary>The group of an op 13 row from its wire bytes and lengths (final review E-2): (matrix, mode, shape); a
    /// control's shape is "refusal", (-1, -1) where its matrix or mode byte names nothing. A label naming another group
    /// is refused, and so is a control expecting anything but the zero word: either would price one operation's time as
    /// another's. An APPEND's set bits are its length, which the op itself checks against the index.</summary>
    internal static (int matrix, int mode, string shape) MerkleKey(string kind, string form, byte[] x, string expect)
    {
        Exception Bad(string why) => new InvalidOperationException($"op 13 {kind} \"{form}\": {why}");
        if (x.Length < 3 || x[0] != PqzSchedule.OpPoolMerkleHash) throw Bad("not an op 13 input");
        (int matrix, int mode) = (x[1], x[2]);
        string[] label = form.Split(' ');
        string shape, modeLabel = mode switch { 0 => "APPEND", 1 => "PATH", _ => "REFUSED" };
        if (kind == "merkle-control")
        {
            if (expect != new string('0', 64)) throw Bad($"a refusal expects the zero word, not {expect}");
            shape = "refusal";
        }
        else
        {
            shape = (mode, x.Length, expect.Length / 2) switch
            {
                (0, 2_144, 64) => "append-32",
                (0, 2_080, 128) => "append-31",
                (1, 2_144, 2_048) => "path",
                _ => throw Bad($"mode {mode}, {x.Length} B in, {expect.Length / 2} B out: no calibrated shape"),
            };
            if (matrix > 1) throw Bad($"matrix {matrix}");
        }
        if (label.Length != 3 || label[0] != modeLabel || label[1] != shape || (matrix <= 1 && label[2] != MatrixName[matrix]))
            throw Bad($"the input is {modeLabel} {shape} matrix {matrix}");
        return matrix <= 1 && mode <= 1 ? (matrix, mode, shape) : (-1, -1, shape);
    }

    static readonly string[] ModeName = ["APPEND", "PATH"], MatrixName = ["mds", "p2"];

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
    internal static double PeakMiB(Action f)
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

    /// <summary>The set's statement rows of <c>pool-ceilings.json</c>: per variant ("RELATION AxCxLxUx matrix") its key.</summary>
    internal static Dictionary<string, (int op, uint len, string id)> ReadRows(string path, string set) =>
        JsonNode.Parse(File.ReadAllText(path))!["sets"]![set]!["rows"]!.AsArray().Select(r => r!.AsObject()).ToDictionary(
            r => $"{(string)r["relation"]!} {(string)r["flags"]!} {(string)r["matrix"]!}",
            r => ((int)r["op"]!, (uint)r["stmtLen"]!, ((string)r["id"]!)[2..]));

    /// <summary>Each shape under its own variant's key (re-review Y-2): two keys' shape lists exchanged keep every
    /// variant and shape of the set, so <see cref="CheckShapes"/> passes, and a price would meet the other key's
    /// ceilings.</summary>
    internal static void CheckKeys(Dictionary<(int op, uint len, string id), List<Shape>> ceil, Dictionary<string, (int op, uint len, string id)> rows)
    {
        string[] bad = ceil.SelectMany(k => k.Value.Where(x => !rows.TryGetValue(x.Variant, out var r) || r != k.Key)
            .Select(x => $"{x.Variant} {x.Name} under op {k.Key.op} stmtLen {k.Key.len}")).ToArray();
        if (bad.Length > 0)
            throw new InvalidOperationException($"pool-ceilings.json: shapes under another key [{string.Join(", ", bad)}]");
    }

    /// <summary>The shapes a set must hold (final review E-1): every (variant, matrix) basic; a withdraw of the CREATOR
    /// flag C as a pass too; a note-in as the stored-node association step too. A shape missing or doubled would leave
    /// its key's other shapes in place and lose that one's ceiling.</summary>
    internal static void CheckShapes(IEnumerable<Shape> shapes)
    {
        HashSet<string> want = [];
        foreach (string mx in MatrixName)
            foreach ((string rel, string flags) in new[] { ("NOTE-IN", "C"), ("WITHDRAW", "ACL"), ("WITHDRAW-COMMIT", "ACL"),
                ("WITHDRAW-HIDDEN", "CU"), ("NOTE-OUT", "U"), ("RAGEQUIT-PUB", "C"), ("RAGEQUIT-HID", "CU"), ("LINK", "") })
                for (int f = 0; f < 1 << flags.Length; f++)
                {
                    int Bit(char c) => flags.IndexOf(c) is var i and >= 0 ? f >> i & 1 : 0;
                    string v = $"{rel} A{Bit('A')}C{Bit('C')}L{Bit('L')}U{Bit('U')} {mx}";
                    want.Add(v + " basic");
                    if (rel == "NOTE-IN") want.Add(v + " assoc-step-2");
                    if (rel.StartsWith("WITHDRAW") && Bit('C') == 1) want.Add(v + " pass");
                }
        List<string> got = shapes.Select(x => $"{x.Variant} {x.Name}").ToList();
        string[] twice = got.GroupBy(x => x).Where(g => g.Count() > 1).Select(g => g.Key).ToArray();
        string[] missing = want.Except(got).ToArray(), unknown = got.Except(want).ToArray();
        if (twice.Length + missing.Length + unknown.Length > 0)
            throw new InvalidOperationException($"pool-ceilings.json: twice [{string.Join(", ", twice)}], missing [{string.Join(", ", missing)}], unknown [{string.Join(", ", unknown)}]");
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

    /// <param name="only">--pool-rows (owner 2026-12-13, a re-measure): "op:id:stmtLen" selectors, id a hex prefix of at
    /// least 8 digits, each naming exactly one key; only those rows are timed (or, dry, listed); null: every row.</param>
    /// <param name="fresh">fresh.jsonl's pool proofs (op 17, one per variant and matrix): each joins the corpus as an honest
    /// input when its key has no honest corpus input, so its row is timed on its own proof and never "via dearest".</param>
    public static int Run(string corpusPath, string ceilPath, bool dry, double tEc, int n, Random rng, Action<string> w,
        out JsonArray rowsOut, out List<string> notes, out List<MerklePrice> merkle, IReadOnlyList<string>? only = null, IReadOnlyList<(string form, byte[] input)>? fresh = null)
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
        HashSet<(int, uint, string)> proved = corpus.Where(r => r.Kind == "honest").Select(r => Key(r.Input)).ToHashSet();
        corpus.AddRange((fresh ?? []).Where(f => !proved.Contains(Key(f.input)))
            .Select(f => new In("honest", "fresh " + f.form, "0x" + Key(f.input).id, f.form, f.input, "1", false)));
        var ceil = ReadCeilings(ceilPath, SelfTest.Set);
        var keys = lib.Select(r => (op: r.Op, len: (uint)r.StmtLen, id: Convert.ToHexStringLower(r.Id))).OrderBy(k => k.op).ThenBy(k => k.id).ThenBy(k => k.len).ToList();
        // op 17 (plan 2026-12-22-pqz-taxed-payment B1) has no key in pool-ceilings.json: its rows are timed without a
        // disposition, and spec 2026-12-22-pqz-pool-taxed-payment §10's ceilings are read on the figures
        var withCeil = keys.Where(k => k.op != PqzSchedule.OpPoolNoteOutTax).ToList();
        if (keys.Distinct().Count() != keys.Count || ceil.Count != withCeil.Count || withCeil.Any(k => !ceil.ContainsKey(k)))
            throw new InvalidOperationException($"the library's {withCeil.Count} pool rows are not pool-ceilings.json's {ceil.Count} keys at {SelfTest.Set}");

        CheckShapes(ceil.Values.SelectMany(x => x));
        CheckKeys(ceil, ReadRows(ceilPath, SelfTest.Set));

        // a schedule holding the complete pool row set, poolSelftestGas and op 13's four prices (PQP-0051), so op 15
        // answers its digest and op 13 is priced
        JsonArray rows = new(keys.Select(k => (JsonNode)new JsonObject { ["op"] = k.op, ["id"] = "0x" + k.id, ["stmtLen"] = k.len, ["gas"] = 1 }).ToArray());
        PqzSchedule s = Cal.Sched(rows, 1, 6500, 9000, poolSelf: 1);
        string[] taxIds = PqzSetIds.PoolTaxIdMds == "" ? [] : [PqzSetIds.PoolTaxIdMds, PqzSetIds.PoolTaxIdP2];
        new PqzChainSpecEngineParameters { Schedules = [s] }.CheckPool(0, lib, ids, taxIds);
        if (!s.PoolComplete) throw new InvalidOperationException("the pool schedule is not complete");
        bool Is(byte[] x, byte[] want) => PqzPrecompile.Run(x, s) is { IsSuccess: true } r && r.Data!.AsSpan().SequenceEqual(want);

        if (only is not null)
        {
            if (PoolRowsGap(keys, only, out var pick) is { } gap) throw new InvalidOperationException(gap); // Exec refuses first
            keys = keys.Where(pick.Contains).ToList();
            w($"# --pool-rows: {keys.Count} of the set's pool rows, {string.Join(", ", only)}");
        }
        int bad = 0;
        w(dry
            ? "| op | id | stmtLen | valid inputs | valid n | adversarial n (the key's) | wrong valid answers | peak MiB | shapes (call 14) |"
            : TimedHeader);
        w(dry ? "|---|---|---|---|---|---|---|---|---|" : "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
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
            List<In> negs = corpus.Where(r => r.Kind is "negative" or "forced" or "cheat" && r.Expect == "0" && Mine(r.Input) && r.Input.Length <= PqzNative.MaxInput).ToList();
            List<Shape> shapes = ceil.GetValueOrDefault(k) ?? []; // op 17: none (above)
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
            // each variant of the key apart (one opTag each), and each of its adversarial groups apart
            List<RowSamples> rs = [];
            void Adv(string name, List<byte[]> inputs) => rs.Add(new($"{name} ({inputs.Count})", true, Cal.Time(inputs, n, x => Is(x, Zero))));
            double peakMiB = PeakMiB(() =>
            {
                foreach (In r in src) rs.Add(new(r.Form, false, Cal.Time([r.Input], n, x => Is(x, One))));
            });
            foreach (In r in src)
            {
                int stmtEnd = 5 + (int)Key(r.Input).len;
                List<byte[]> flips = [];
                HashSet<string> seen = [];
                while (flips.Count < n)
                {
                    byte[] x = (byte[])r.Input.Clone();
                    x[stmtEnd + rng.Next(x.Length - stmtEnd)] ^= (byte)(1 << rng.Next(8));
                    if (seen.Add(Convert.ToHexString(Keccak.Compute(x).Bytes))) flips.Add(x);
                }
                Adv($"{r.Form}: proof bit flips", flips);
                byte[] last = (byte[])r.Input.Clone();
                last[stmtEnd - 1] ^= 1;
                Adv($"{r.Form}: stmt last word", [last]);
            }
            foreach (var g in negs.GroupBy(r => OpTag(r.Input)))
                Adv($"{g.First().Form}: pool negatives", g.Select(r => r.Input).ToList());
            RowTime t = SelectRow(rs);
            long gas = Cal.GasOf(t.TRow, tEc);
            minGas = Math.Min(minGas ?? long.MaxValue, gas);
            List<string> disp = Dispositions(gas, shapes);
            foreach (string d in disp.Where(d => !d.Contains(": ok: ")))
                notes.Add($"pool op {k.op} {id8} {k.len} (gas {gas:N0}): {d}");
            w($"| {k.op} | {id8} | {k.len} | {via} | {valid.Count} | {Cal.F(t.P50Valid)} | {Cal.F(t.P95Valid)} | {Cal.F(t.P99Valid)} | {Cal.F(t.P99Adversarial)} | {t.Worst} | {Cal.F(t.TRow)} | {gas:N0} | {Cal.GasOf(t.TRow95, tEc):N0} | {Cal.F(peakMiB)} | {string.Join("; ", disp)} |");
            rowsOut.Add(new JsonObject { ["op"] = k.op, ["id"] = "0x" + k.id, ["stmtLen"] = k.len, ["gas"] = gas });
        }
        // the shapes the controller queued for the owner, recorded whatever the prices (calls of 2026-12-07)
        foreach (var (k, shapes) in ceil)
            foreach (Shape x in shapes.Where(x => x.Kind == "over-cap"))
                w($"over-cap, to owner (ARCH-POS-0018): op {k.op} {k.id[..8]} {k.len} ({x.Variant} {x.Name})");

        // op 13 (PQP-0054): per mode and matrix its valid shapes and its controls, then the controls whose selector names
        // neither (final review C-7), each row in one group
        var merkleIn = corpus.Where(r => r.Kind is "merkle" or "merkle-control").Select(r => (r.Kind, r.Input, r.Expect, key: MerkleKey(r.Kind, r.Form, r.Input, r.Expect))).ToList();
        int grouped = 0;
        w("");
        w(dry ? "| op 13 | mode | matrix | valid inputs by shape | controls | wrong answers or lengths |" : "| op 13 | mode | matrix | p99 by shape (ms) | p99 controls (ms) | price p99 ms | gas |");
        w(dry ? "|---|---|---|---|---|---|" : "|---|---|---|---|---|---|---|");
        int cases = 0;
        List<MerkleSamples> samples = [];
        for (int mode = 0; mode <= 1; mode++)
            for (int matrix = 0; matrix <= 1; matrix++)
            {
                var mine = merkleIn.Where(r => (r.key.matrix, r.key.mode) == (matrix, mode)).ToList();
                var validBy = mine.Where(r => r.Kind == "merkle").GroupBy(r => r.key.shape).OrderBy(g => g.Key).ToList();
                grouped += mine.Count;
                var ctl = mine.Where(r => r.Kind == "merkle-control").ToList();
                string[] want = mode == 0 ? ["append-31", "append-32"] : ["path"];
                if (!validBy.Select(g => g.Key).SequenceEqual(want) || ctl.Count == 0)
                    throw new InvalidOperationException($"op 13 {ModeName[mode]} {MatrixName[matrix]}: valid shapes [{string.Join(", ", validBy.Select(g => g.Key))}], controls {ctl.Count}");
                cases++;
                if (dry)
                {
                    int wrong = mine.Count(r => !Is(r.Input, Want(r.Expect)));
                    bad += wrong;
                    w($"| 13 | {ModeName[mode]} | {MatrixName[matrix]} | {string.Join(", ", validBy.Select(g => $"{g.Key} {g.Count()} ({g.First().Input.Length:N0} B in, {g.First().Expect.Length / 2:N0} B out)"))} | {ctl.Count} | {wrong} |");
                    continue;
                }
                foreach (var g in validBy)
                {
                    Dictionary<byte[], byte[]> want_ = g.ToDictionary(r => r.Input, r => Want(r.Expect));
                    samples.Add(new MerkleSamples(matrix, mode, g.Key, false, Cal.Time(want_.Keys.ToList(), n, x => Is(x, want_[x]))));
                }
                samples.Add(new MerkleSamples(matrix, mode, "refusal", true, Cal.Time(ctl.Select(r => r.Input).ToList(), n, x => Is(x, Zero))));
            }
        var none = merkleIn.Where(r => r.key.matrix < 0).ToList();
        if (grouped + none.Count != merkleIn.Count || none.Count == 0)
            throw new InvalidOperationException($"op 13: {grouped} inputs in the four cases and {none.Count} of an unknown selector, of {merkleIn.Count}");
        if (dry)
        {
            int wrong = none.Count(r => !Is(r.Input, Zero));
            bad += wrong;
            w($"| 13 | unknown selector | - | - | {none.Count} | {wrong} |");
        }
        else
        {
            merkle = SelectMerkle(samples, tEc);
            double noneP99 = Cal.Pct(Cal.Time(none.Select(r => r.Input).ToList(), n, x => Is(x, Zero)), 0.99);
            w($"| 13 | unknown selector | - | - | {Cal.F(noneP99)} | - | - |");
            if (noneP99 > merkle.Min(p => p.P99Ms))
                notes.Add($"op 13: the unknown selectors' p99 {Cal.F(noneP99)} ms is above the smallest priced p99 {Cal.F(merkle.Min(p => p.P99Ms))} ms: to the owner (PQP-0054)");
            foreach (MerklePrice p in merkle)
            {
                int i = Array.IndexOf(PqzSchedule.MerkleFields, p.Field);
                var by = samples.Where(x => x.Mode == i / 2 && x.Matrix == i % 2 && !x.Control).Select(x => $"{x.Shape} {Cal.F(Cal.Pct(x.Ms, 0.99))}");
                w($"| 13 | {ModeName[i / 2]} | {MatrixName[i % 2]} | {string.Join(", ", by)} | {Cal.F(p.ControlP99Ms)} | {Cal.F(p.P99Ms)} ({p.Shape}) | {p.Gas:N0} |");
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
