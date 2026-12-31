using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Nethermind.Core.Crypto;
using Nethermind.Evm.Precompiles;
using Nethermind.Pqz;

// P6f Task 6 (D6, D7): gas calibration inside the built image, on the chain host.
//   Calibrate run <corpus.jsonl> <fresh.jsonl> <ua vectors dir> <out dir> [--n 1000] [--cold 200] [--label L] [--ops 7] [--keys a-b]
// --ops: only the rows of these ops (comma list; P6-ANON S8 calibrates op 7 alone, the other rows stay as calibrated).
// --keys a-b: only rows a..b of the sorted row list (after --ops); a > b: no row (fs3 Task 13: slices of one run).
// --pool-rows op:id:stmtLen,...: only those pool rows (id a hex prefix of 8+ digits, each naming one key; owner 2026-12-13,
// a re-measure); no poolSelftestGas is written then. p95 columns are information only: t_row and gas stay p99.
// --no-pq: a priced --ops run without the PQ verify rows (no <label>-pq.json, no mldsa*Gas): the taxed rows' short window.
// Pool rows (L1 plan Task 29, PQP-0053): with no --ops or an --ops naming a pool op (8 .. 12, 14, 17, 20 .. 22, or the pool self-test
// 15), one row per row of the library's pool table (pqz_pool_rows), timed on every proved variant of corpus-pool.jsonl
// sharing its (op, id, stmtLen) (a pool row without one: fresh.jsonl's proof of it), or, where none has its own proof, on its (op, id)'s dearest variant (an upper bound, "via dearest"); per row the
// process' peak resident memory over the row's calls (the absolute VmHWM after /proc/self/clear_refs 5, review U-2) and
// the row's figure from pool-ceilings.json (controller call 14); poolSelftestGas = the smallest pool row's gas
// (controller call 39). Op 13 (PQP-0054, the Merkle hash plan's Task 11) belongs to the pool group: a selection naming a
// pool op (8 .. 12, 14, 15, 17, 20 .. 22) and not op 13, or op 13 and no pool op, prints its missing group and writes nothing, decided
// before any clock read or file write; a priced run times op 13's valid shapes per mode and matrix through the plugin's
// call (the APPEND price the larger p99 of its 32- and 31-set-bit inputs) and its refusals apart as controls
// (controller call 4), and writes the four prices beside the pool rows; poolSelftestGas never takes one of them.
//   --pool <corpus-pool.jsonl> --ceilings <pool-ceilings.json>   default: beside the corpus
//   --dry   every input of the selected ops answered once against its expected answer: ops 0 .. 7, 16, 18 and 19 every corpus.jsonl
//           input (its row by key, or "no row": op 0, the op 6 self-test) and every fresh proof; the pool inputs
//           decoded and verified once, op 13's four mode and matrix cases answered (every output's bytes and length) and
//           op 15's digest checked; no clock read (no ecMul, no timing), no price written;
//           rc 1 on any wrong answer or an op 1 .. 7, 16, 18 or 19 selection without a row
// PQ verify (fndsa-precompile FP-10, FP-13 (h); the Merkle hash plan's Task 11a): Falcon's timed rows of verify.json and
// the ML-DSA rows of mldsa-rows.json (PqVerify.cs), each answered once against its exact word before any clock read in a
// full run, every priced run and a --pq pass; a wrong word: rc 1, no schedule, no pass output. A priced run writes
// <label>-pq.json (the rows' p99 and gas, for pq_price.py) and its mldsa*Gas from the same rows (at least EIP-8355's base).
//   --pq    the PQ verify rows only (no --ops): with --dry checked once, else timed into <label>-pq.json; no schedule
//   --pq-falcon <verify.json> --pq-mldsa <mldsa-rows.json>   default: beside the corpus
//   Calibrate cold                         (child: one cold OP_SELFTEST, prints its milliseconds)
// FNDSA_MULTI (plan 2026-12-13-fndsa-multi-l01 Task 14; FnDsaMulti.cs): --fndsa-multi, a selection of its own (no --ops,
// no --pq): the eight rows k = 3 .. 10 and fndsaMultiSelftestGas from the calibration corpus (--fndsa-multi-corpus DIR,
// default beside the corpus: fndsa-multi/), refused whole before any clock read when a k lacks its 33 inputs; with --dry
// every input answered once; else <label>-engine-pqz.json holds one schedule with exactly those keys (live rows untouched),
// none when a t_k is over 60 ms or row[10] is at or above 8,000,000 (the test fixtures' placeholder, spec §9 item 21).
// --multi-cold n: fresh processes per k for the cold first call (default 20).
//   Calibrate fndsa-multi-cold <input>     (child: one first FNDSA_MULTI call in a fresh process, prints its milliseconds)
// t_ecMul = median of Nethermind's own BN254MulPrecompile.Run (EIP-196 vector, same process and JIT; after 2 s warm-up,
// the smallest of 5 repeats' medians); per row
// t_row = max(p99 over n calls on the row's valid inputs (vectors + fresh proofs), p99 over n distinct adversarial
// inputs); gas = 1000·⌈6000·t_row / t_ecMul / 1000⌉ (D6). Everything through PqzPrecompile.Run / MlDsa*.Run.
if (args[0] == "cold")
{
    long t0 = Cal.Clock();
    string h = SelfTest.Run();
    double ms = Cal.Ms(t0);
    Console.WriteLine(FormattableString.Invariant($"{ms:F3} {h}"));
    return h == SelfTest.ExpectedHash ? 0 : 1;
}
if (args[0] == "fndsa-multi-cold") return FnDsaMultiCal.Cold(args[1]);
return Cal.Exec(args);

static class Cal
{
    static int N = 1000;
    static readonly StringBuilder Log = new();

    /// <summary>Every clock read of the calibration (a test replaces it with one that throws, to show a path reads none).</summary>
    internal static Func<long> Clock = Stopwatch.GetTimestamp;

    internal static double Ms(long t0) => (Clock() - t0) * 1000.0 / Stopwatch.Frequency;

    /// <summary>D6: gas = 1000·⌈6000·t / t_ecMul / 1000⌉.</summary>
    internal static long GasOf(double t, double tEc) => 1000L * (long)Math.Ceiling(6000 * t / tEc / 1000);

    /// <summary>The Merkle hash plan's Task 11: op 13 and the pool proof ops are one group; null when the selection is
    /// complete (no --ops: every op), else the missing group's diagnostic.</summary>
    internal static string? MerkleGroupGap(HashSet<int>? ops)
    {
        if (ops is null) return null;
        bool pool = ops.Any(o => PqzSchedule.IsPoolOp(o) || o == 15), merkle = ops.Contains(PqzSchedule.OpPoolMerkleHash);
        if (pool && !merkle) return $"--ops {string.Join(",", ops.Order())}: pool ops without op 13 (the Merkle hash prices belong to the complete pool set, PQP-0054); add 13";
        if (merkle && !pool) return $"--ops {string.Join(",", ops.Order())}: op 13 without a pool op (8 .. 12, 14, 15, 17, 20 .. 22; PQP-0054); add the pool ops";
        return null;
    }

    /// <summary>Whether the pool group runs: with no --ops the set decides (a set without a pool has no row to price,
    /// final review E-4); a selection naming op 13 runs it at any set, and <see cref="Pool.Run"/> refuses a set without
    /// a pool.</summary>
    internal static bool PoolGroup(HashSet<int>? ops, bool setHasPool) => ops?.Contains(PqzSchedule.OpPoolMerkleHash) ?? setHasPool;

    /// <summary>D6: selftestGas is the smallest gas of the PQZ rows (ops 1 .. 7) timed; null where none was (a pool-only
    /// pass): that output then has no selftestGas (final review C-5).</summary>
    internal static long? SelftestGas(JsonArray rows) =>
        rows.Where(r => (int)r!["op"]! <= PqzSchedule.OpMulti).Min(r => (long?)(long)r!["gas"]!);

    /// <summary>The ops of corpus.jsonl's rows: every op outside the pool group (its proof ops, 13 and 15). No list of its own: a
    /// new op is ordinary or, in the plugin's own table, a pool op.</summary>
    static bool IsOrdinary(int op) => !PqzSchedule.IsPoolOp(op) && op is not (PqzSchedule.OpPoolMerkleHash or PqzSchedule.OpPoolSelftest);

    static void W(string s)
    {
        Console.WriteLine(s);
        Log.AppendLine(s);
    }

    internal static string F(double v) => v.ToString("F3", System.Globalization.CultureInfo.InvariantCulture);

    internal static double Pct(List<double> v, double p)
    {
        v.Sort();
        return v[(int)Math.Round((v.Count - 1) * p)];
    }

    internal static List<double> Time(IReadOnlyList<byte[]> inputs, int n, Func<byte[], bool> f)
    {
        foreach (byte[] x in inputs.Take(Math.Min(inputs.Count, 20))) f(x); // warm (relation keys, tables, JIT)
        List<double> t = new(n);
        for (int i = 0; i < n; i++)
        {
            byte[] x = inputs[i % inputs.Count];
            long t0 = Clock();
            bool ok = f(x);
            t.Add(Ms(t0));
            if (!ok) throw new InvalidOperationException("unexpected result while timing");
        }
        return t;
    }

    public static int Exec(string[] a)
    {
        string corpusPath = a[1], freshPath = a[2], uaDir = a[3], outDir = a[4];
        int Arg(string name, int def) { int i = Array.IndexOf(a, name); return i >= 0 ? int.Parse(a[i + 1]) : def; }
        N = Arg("--n", 1000);
        int cold = Arg("--cold", 200);
        string label = Array.IndexOf(a, "--label") is var li and >= 0 ? a[li + 1] : "calib";
        HashSet<int>? ops = Array.IndexOf(a, "--ops") is var oi and >= 0 ? a[oi + 1].Split(',').Select(int.Parse).ToHashSet() : null;
        // the Merkle hash plan's Task 11: an incomplete pool group says so and writes nothing, before any clock read
        if (MerkleGroupGap(ops) is { } gap)
        {
            Console.WriteLine($"# {gap}; no schedule written");
            return 2;
        }
        bool pq = Array.IndexOf(a, "--pq") >= 0, noPq = Array.IndexOf(a, "--no-pq") >= 0, dryRun = Array.IndexOf(a, "--dry") >= 0;
        if (noPq && ops is null)
        {
            Console.WriteLine("# --no-pq without --ops: a full run times the PQ verify rows; no schedule written");
            return 2;
        }
        // --pool-rows op:id:stmtLen,... (owner 2026-12-13): only those pool rows (Pool.Run); no poolSelftestGas then
        string[]? poolOnly = Array.IndexOf(a, "--pool-rows") is var pi and >= 0 ? a[pi + 1].Split(',') : null;
        // a selector naming no row, or several, is refused by name before any clock read or file write
        if (poolOnly is not null && (ops is null || !ops.Contains(PqzSchedule.OpPoolMerkleHash) ? "--pool-rows: needs --ops with the pool group (op 13 and a pool op)"
                : Pool.PoolRowsGap(Pool.LibKeys(), poolOnly, out _)) is { } rowsGap)
        {
            Console.WriteLine($"# {rowsGap}; nothing timed, no schedule written");
            return 2;
        }
        if (pq && ops is not null)
        {
            Console.WriteLine("# --pq and --ops: one selection; no schedule written");
            return 2;
        }
        if (Array.IndexOf(a, "--fndsa-multi") >= 0)
        {
            if (pq || ops is not null)
            {
                Console.WriteLine("# --fndsa-multi with --pq or --ops: one selection; no schedule written");
                return 2;
            }
            string mdir = Array.IndexOf(a, "--fndsa-multi-corpus") is var mi and >= 0 ? a[mi + 1] : Path.Combine(Path.GetDirectoryName(Path.GetFullPath(corpusPath))!, "fndsa-multi");
            return Multi(mdir, outDir, label, Arg("--multi-cold", 20), dryRun);
        }
        Directory.CreateDirectory(outDir);
        // the pool circuit cache (owner 2026-12-07): the plugin's start-up op 15 probe, which builds the pool verifier's cached circuits
        // before any timed call, as at a node's start (a pool input before it is a node fault)
        SelfTest.PoolProbe(PqzNative.Call);
        string Opt(string name, string def) => Array.IndexOf(a, name) is var i and >= 0 ? a[i + 1] : def;
        string dataDir = Path.GetDirectoryName(Path.GetFullPath(corpusPath))!;
        string poolPath = Opt("--pool", Path.Combine(dataDir, "corpus-pool.jsonl")), ceilPath = Opt("--ceilings", Path.Combine(dataDir, "pool-ceilings.json"));
        // the pool group: the proof ops 8 .. 12, 14, 17 and 20 .. 22, the Merkle hash 13 and the pool self-test 15 (complete: above)
        bool poolOps = PoolGroup(ops, PqzSetIds.PoolIdMds != "");
        // fndsa-precompile FP-10, FP-13 (h): the Falcon and ML-DSA rows (a full run, every priced run, a --pq pass), each
        // answered once against its word before anything is timed or written: a wrong word (an all-zero backend, say)
        // ends the run with no schedule and no pass output
        List<PqVerify.Row>? pqRows = pq || ops is null || (!dryRun && !noPq)
            ? PqVerify.Load(Opt("--pq-falcon", Path.Combine(dataDir, "verify.json")), Opt("--pq-mldsa", Path.Combine(dataDir, "mldsa-rows.json")))
            : null;
        if (pqRows is not null && PqVerify.Check(pqRows, W) > 0)
        {
            W("PQ verify: a wrong word; no schedule, no pass output (fndsa-precompile FP-13 (h))");
            File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
            return 1;
        }
        var corpus = File.ReadLines(corpusPath).Select(l => JsonNode.Parse(l)!.AsObject()).Select(o =>
            (kind: (string)o["kind"]!, name: (string)o["name"]!, id: (string)o["id"]!, form: (string)o["form"]!, input: Convert.FromHexString((string)o["input"]!), expect: (string)o["expect"]!)).ToList();
        var fresh = File.ReadLines(freshPath).Select(l => JsonNode.Parse(l)!.AsObject())
            .Select(o => (id: (string)o["id"]!, form: (string)o["form"]!, input: Convert.FromHexString((string)o["input"]!))).ToList();
        List<(string form, byte[] input)> FreshPool() => fresh.Where(f => PqzSchedule.IsPoolOp(f.input[0])).Select(f => (f.form, f.input)).ToList();
        // op 7: (M, auditorOn) from header words 320 / 448 (plan D19; the low byte, as the corpus' shapes are small)
        static (int op, uint len, string idHex, int legs, int aud) Key(byte[] x) =>
            (x[0], (uint)(x[1] << 24 | x[2] << 16 | x[3] << 8 | x[4]), Convert.ToHexStringLower(x.AsSpan(37, 32)),
             x[0] == PqzSchedule.OpMulti && x.Length > 485 ? x[5 + 351] : 0, x[0] == PqzSchedule.OpMulti && x.Length > 485 ? x[5 + 479] : 0);
        static JsonObject Row((int op, uint len, string idHex, int legs, int aud) k, long gas)
        {
            JsonObject o = new() { ["op"] = k.op, ["id"] = "0x" + k.idHex, ["stmtLen"] = k.len, ["gas"] = gas };
            if (k.op == PqzSchedule.OpMulti) { o["legs"] = k.legs; o["auditorOn"] = k.aud; }
            return o;
        }

        // every row of pqz-ffi's forms (D12): the distinct keys of the honest inputs; one schedule admitting all
        var keys = corpus.Where(r => r.kind == "honest").Select(r => (k: Key(r.input), r.id)).Distinct().OrderBy(r => r.k.op).ThenBy(r => r.id).ThenByDescending(r => r.k.len).ThenBy(r => r.k.legs).ThenBy(r => r.k.aud).ToList();
        JsonArray rows0 = new(keys.Select(k => (JsonNode)Row(k.k, 1)).ToArray());
        keys = keys.Where(k => IsOrdinary(k.k.op) && (ops is null || ops.Contains(k.k.op))).ToList();
        // a named op that no row prices (ops 0 and 6 have none by design) is refused by name, never skipped
        if (ops?.Where(o => o is not (0 or 6) && IsOrdinary(o) && keys.All(k => k.k.op != o)).Order().ToList() is { Count: > 0 } none)
        {
            Console.WriteLine($"# --ops {string.Join(",", none)}: no honest corpus input, so no calibration row; nothing timed, no schedule written");
            return 2;
        }
        // --keys a-b: only rows a..b (0-based, inclusive) of the sorted list, so a run splits into short slices (fs3 Task 13:
        // each slice must end within the shell's 3-minute limit); a > b selects none (a --cold-only slice)
        if (Array.IndexOf(a, "--keys") is var ki and >= 0 && a[ki + 1].Split('-') is [var k0, var k1])
            keys = keys.Skip(int.Parse(k0)).Take(Math.Max(0, int.Parse(k1) - int.Parse(k0) + 1)).ToList();
        PqzSchedule sched = Sched(rows0, 1, 6500, 9000);
        byte[] One = [.. new byte[31], 1], Zero = new byte[32];
        bool Is(byte[] x, byte[] want) => PqzPrecompile.Run(x, sched) is { IsSuccess: true } r && r.Data!.AsSpan().SequenceEqual(want);
        if (Array.IndexOf(a, "--dry") >= 0)
        {
            W($"# dry run ({label}) set {SelfTest.Set}; libpqz_ffi.so {PqzNative.LibraryPath} sha256 {SelfTest.LibrarySha256()}; no clock read, no price");
            if (pq)
            {
                File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
                return 0;
            }
            int rc = 0;
            if (ops is null || ops.Any(IsOrdinary)) rc |= Dry17(corpus.Select(r => (r.input, r.expect)), fresh.Where(f => IsOrdinary(f.input[0])).Select(f => f.input), keys, ops, sched, W);
            if (poolOps)
            {
                W("");
                rc |= Pool.Run(poolPath, ceilPath, dry: true, tEc: 0, n: 0, new Random(7622), W, out _, out _, out _, poolOnly, FreshPool());
            }
            File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
            return rc;
        }

        W($"# P6f calibration ({label}) {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z  host {Environment.MachineName}  cpus {Environment.ProcessorCount}  .NET {Environment.Version}");
        W($"# libpqz_ffi.so {PqzNative.LibraryPath} sha256 {SelfTest.LibrarySha256()}; n = {N} per set; cold self-test {cold} processes");
        W($"# {File.ReadAllText("/proc/cpuinfo").Split('\n').FirstOrDefault(l => l.StartsWith("model name"))}");

        var (tEc, ec, reps) = EcMul();
        if (pq)
        {
            W($"t_ecMul median {F(tEc)} ms ({F(6000 / tEc / 1e6)} M gas per ms)");
            W("");
            File.WriteAllText(Path.Combine(outDir, $"{label}-pq.json"), PqVerify.Time(pqRows!, N, tEc, label, W).ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
            File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
            return 0;
        }
        W($"t_ecMul median {F(tEc)} ms (p99 {F(Pct(ec, 0.99))}, n {ec.Count}) ⇒ {F(6000 / tEc / 1e6)} M gas per ms; min of 5 medians after 2 s warm-up: {string.Join(" ", reps.Select(r => F(Pct(r, 0.5))))}");

        W($"# rows {keys.Count}: {string.Join("; ", keys.Select(k => $"op {k.k.op} {k.id} {k.k.len}" + (k.k.op == PqzSchedule.OpMulti ? $" [{k.k.legs}, {k.k.aud}]" : "")))}");

        Random rng = new(7622);
        JsonArray rowsOut = [];
        W("");
        W("| op | id | stmtLen [M, auditorOn] | forms | valid n | p50 valid ms | p95 valid ms | p99 valid ms | p99 adversarial ms | worst adversarial set | t_row ms | gas | + calldata floor of the largest honest input (direct tx) |");
        W("|---|---|---|---|---|---|---|---|---|---|---|---|---|");
        List<string> notes = [];
        foreach (var (k, id) in keys)
        {
            bool Mine(byte[] x) => x.Length >= 69 && Key(x) == k;
            var valid = corpus.Where(r => r.expect == "1" && Mine(r.input)).Select(r => r.input).Concat(fresh.Where(f => Mine(f.input)).Select(f => f.input)).ToList();
            string forms = string.Join("+", corpus.Where(r => r.kind == "honest" && Mine(r.input)).Select(r => r.form));
            int freshN = fresh.Count(f => Mine(f.input));
            List<double> tv = Time(valid, N, x => Is(x, One));

            // adversarial sets: (1) N distinct one-bit proof flips of the honest / fresh inputs that decode and fail;
            // (2) the negative.json rows of this key (decoder- or verifier-rejected); (3) PQZH: the honest proof under
            // the statement with its last word changed
            List<byte[]> flips = [];
            HashSet<string> seen = [];
            while (flips.Count < N)
            {
                byte[] b = valid[rng.Next(valid.Count)];
                int stmtEnd = 5 + (int)k.len;
                byte[] x = (byte[])b.Clone();
                int at = stmtEnd + rng.Next(x.Length - stmtEnd);
                x[at] ^= (byte)(1 << rng.Next(8));
                if (seen.Add(Convert.ToHexString(Keccak.Compute(x).Bytes))) flips.Add(x);
            }
            var negs = corpus.Where(r => r.kind is "negative" or "flip" && r.expect == "0" && Mine(r.input) && r.input.Length <= PqzNative.MaxInput).Select(r => r.input).ToList();
            List<byte[]> lastWord = valid.Take(Math.Min(valid.Count, 50)).Select(b =>
            {
                byte[] x = (byte[])b.Clone();
                x[5 + (int)k.len - 1] ^= 1;
                return x;
            }).ToList();
            var sets = new List<(string name, List<byte[]> inputs)> { ("proof bit flips", flips), ("negative.json", negs), ("stmt last word", lastWord) };
            double pAdv = 0;
            string worst = "";
            foreach (var (name, inputs) in sets.Where(s => s.inputs.Count > 0))
            {
                double p = Pct(Time(inputs, N, x => Is(x, Zero)), 0.99);
                if (p > pAdv) { pAdv = p; worst = $"{name} ({inputs.Count})"; }
            }
            double p99v = Pct(tv, 0.99), tRow = Math.Max(p99v, pAdv);
            long gas = GasOf(tRow, tEc);
            byte[] big = valid.MaxBy(x => x.Length)!;
            long direct = DirectTx(big, gas);
            long maxProof = id == "pqzh" ? 262_144 : id == "pqzl_aud2" ? PqzSetIds.PqzlAud2MaxProof : 98_304; // else pqzl and pqzl_tax
            long directMax = DirectTx(new byte[5 + k.len + maxProof].Select((_, i) => (byte)(i % 251 + 1)).ToArray(), gas);
            W($"| {k.op} | {id} | {k.len}{(k.op == PqzSchedule.OpMulti ? $" [{k.legs}, {k.aud}]" : "")} | {forms} | {valid.Count} ({freshN} fresh) | {F(Pct(tv, 0.5))} | {F(Pct(tv, 0.95))} | {F(p99v)} | {F(pAdv)} | {worst} | {F(tRow)} | {gas:N0} | {direct:N0} ({big.Length:N0} B){(direct > 16_777_216 ? " **> EIP-7825**" : "")} |");
            if (tRow > 60) notes.Add($"op {k.op} {id} {k.len}: t_row {F(tRow)} ms > 60 ms (CTR-PQZ-09)");
            if (directMax > 16_777_216) notes.Add($"op {k.op} {id} stmtLen {k.len}: an input at MAX_PROOF ({5 + k.len + maxProof:N0} B, all non-zero) as a direct tx needs {directMax:N0} gas > 16,777,216 (P6g note; honest proofs: {direct:N0})");
            rowsOut.Add(Row(k, gas));
        }

        // cold OP_SELFTEST: fresh processes (R3: the plugin computes it at start-up; recorded, not priced)
        List<double> coldMs = [];
        string self = Environment.ProcessPath!, dll = typeof(Cal).Assembly.Location;
        for (int i = 0; i < cold; i++)
        {
            ProcessStartInfo psi = new(self, [dll, "cold"]) { RedirectStandardOutput = true };
            using Process p = Process.Start(psi)!;
            string o = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode != 0) throw new InvalidOperationException("cold self-test: " + o);
            coldMs.Add(double.Parse(o.Split(' ')[0], System.Globalization.CultureInfo.InvariantCulture));
        }
        List<double> warm = Time([[6, 0, 0, 0, 0]], N, x => PqzPrecompile.Run(x, sched).Data!.AsSpan().SequenceEqual(Convert.FromHexString(SelfTest.ExpectedHash)));
        // the pool rows (L1 plan Task 29): their own table, after the PQZ rows
        long? poolSelf = null;
        List<Pool.MerklePrice> merkle = [];
        if (poolOps)
        {
            W("");
            if (Pool.Run(poolPath, ceilPath, dry: false, tEc, N, rng, W, out JsonArray poolRows, out List<string> poolNotes, out merkle, poolOnly, FreshPool()) != 0)
                throw new InvalidOperationException("a pool input gave an unexpected answer");
            foreach (JsonNode? r in poolRows) rowsOut.Add(r!.DeepClone());
            notes.AddRange(poolNotes);
            if (poolOnly is null)
            {
                poolSelf = poolRows.Min(r => (long)r!["gas"]!); // controller call 39: the smallest pool row's gas
                W($"poolSelftestGas = the smallest pool row = {poolSelf:N0} (controller call 39)");
            }
            else W("--pool-rows: a part of the pool rows, no poolSelftestGas written");
        }

        long? selftestGas = SelftestGas(rowsOut);
        W("");
        if (cold > 0) W($"OP_SELFTEST cold (first call in a fresh process, {coldMs.Count} processes): p50 {F(Pct(coldMs, 0.5))} ms, p99 {F(Pct(coldMs, 0.99))} ms ⇒ cold price would be {GasOf(Pct(coldMs, 0.99), tEc):N0} gas");
        W($"OP_SELFTEST warm (cached): p50 {F(Pct(warm, 0.5))} ms, p99 {F(Pct(warm, 0.99))} ms; {(selftestGas is { } sg ? $"selftestGas = the smallest row = {sg:N0} (D6, R3)" : "no op 1 .. 7 row timed: no selftestGas written")}");

        // ML-DSA and Falcon (fndsa-precompile FP-10, FP-13 (h)): the PQ verify rows, every call checking its word; the pass
        // output for pq_price.py. The three ML-DSA keys of this one-schedule output are the rows' largest raw gas (the
        // 65,536 B rows included, review 3w T-18: level 87 too), at least EIP-8355's base, kept so the file has the
        // schedule's required fields; they are never installed (a schedule keeps its ML-DSA keys, FP-10; the plan's
        // Task 13), and the figure for the owner is pq_price.py's
        long[] mlGas = new long[3];
        if (pqRows is not null)
        {
            JsonObject pqPass = PqVerify.Time(pqRows, N, tEc, label, W);
            File.WriteAllText(Path.Combine(outDir, $"{label}-pq.json"), pqPass.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
            var levels = new[] { (44, MlDsa.Base44), (65, MlDsa.Base65), (87, MlDsa.Base87) };
            for (int lv = 0; lv < levels.Length; lv++)
            {
                var (lvl, bas) = levels[lv];
                long cal = pqPass["rows"]!.AsArray().Where(r => (string)r!["kind"]! == $"mldsa{lvl}").Max(r => (long)r!["gas"]!);
                mlGas[lv] = Math.Max(bas, cal);
                W($"ML-DSA-{lvl}: the PQ verify rows' largest raw gas {cal:N0} (the long row included; not installed: a schedule keeps its ML-DSA keys, FP-10; the figure for the owner is pq_price.py's)");
            }
        }

        W("");
        foreach (string n in notes) W("NOTE " + n);
        if (notes.Count == 0) W("sanity: every t_row ≤ 60 ms; every honest and MAX_PROOF input fits a direct transaction");

        JsonObject sched0 = new()
        {
            ["timestamp"] = "0x0", // filled in by patch-chainspec.py / the runbook
            ["pqz"] = rowsOut,
        };
        if (pqRows is not null) (sched0["mldsa44Gas"], sched0["mldsa65Gas"], sched0["mldsa87Gas"]) = (mlGas[0], mlGas[1], mlGas[2]);
        if (selftestGas is { } sgas) sched0["selftestGas"] = sgas;
        if (poolSelf is { } ps) sched0["poolSelftestGas"] = ps;
        foreach (Pool.MerklePrice m in merkle) sched0[m.Field] = m.Gas; // PQP-0054: the four prices with the pool rows
        JsonObject engine = new() { ["schedules"] = new JsonArray(sched0) };
        File.WriteAllText(Path.Combine(outDir, $"{label}-engine-pqz.json"), engine.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
        File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
        return 0;
    }

    /// <summary>t_ecMul: EIP-196 vector (bn256ScalarMul_chfast1), priced 6,000 (EIP-1108); the median, the repeat it came
    /// from and the five repeats.</summary>
    static (double tEc, List<double> ec, List<List<double>> reps) EcMul()
    {
        byte[] mulIn = Convert.FromHexString("2bd3e6d0f3b142924f5ca7b49ce5b9d54c4703d7ae5648e61d02268b1a0a9fb721611ce0a6af85915e2f1d70300909ce2e49dfad4a4619c8390cae66cefdb20400000000000000000000000000000000000000000000000011138ce750fa15c2");
        string mulOut = "070a8d6a982153cae4be29d434e8faef8a47b274a053f5a4ee2a6c9c13c31e5c031b8ce914eba3a9ffb989f9cdd5b0f01943074bf4f0f315690ec3cec6981afc";
        if (Convert.ToHexStringLower(BN254MulPrecompile.Instance.Run(mulIn, null!).Data!) != mulOut) throw new InvalidOperationException("BN254 mul vector");
        // fs3 Task 13 option (c), 2026-10-31: one median right at process start was bimodal across processes (0.016 or
        // 0.025 ms) while the rows, timed later in the same processes, varied <= 6 %: a start-up transient (tier-up /
        // TieredPGO re-JIT, CPU ramp). So: 2 s of ecMul warm-up, then the smallest median of 5 repeats.
        long w0 = Clock();
        while (Ms(w0) < 2000) BN254MulPrecompile.Instance.Run(mulIn, null!);
        List<List<double>> reps = [.. Enumerable.Range(0, 5).Select(_ => Time([mulIn], Math.Max(N * 10, 10_000), x => BN254MulPrecompile.Instance.Run(x, null!).IsSuccess))];
        List<double> ec = reps.MinBy(r => Pct(r, 0.5))!;
        return (Pct(ec, 0.5), ec, reps);
    }

    /// <summary>--fndsa-multi (Task 14): the corpus refused whole before any clock read or file; every input answered
    /// once; with --dry nothing timed; else the seven rows and the self-test price.</summary>
    static int Multi(string dir, string outDir, string label, int cold, bool dry)
    {
        SortedDictionary<int, List<byte[]>> c;
        try
        {
            c = FnDsaMultiCal.Load(dir);
        }
        catch (InvalidOperationException e)
        {
            Console.WriteLine($"# {e.Message}; nothing timed, no schedule written");
            return 2;
        }
        Directory.CreateDirectory(outDir);
        PqzSchedule s = FnDsaMultiCal.Sched();
        W($"# FNDSA_MULTI calibration ({label}){(dry ? " dry: no clock read, no price" : "")}; libpqz_ffi.so {PqzNative.LibraryPath} sha256 {SelfTest.LibrarySha256()}; corpus {dir}; n = {N} per k; cold {cold} processes per k");
        if (FnDsaMultiCal.Check(c, s, W) > 0)
        {
            W("FNDSA_MULTI: a wrong answer; no schedule written");
            File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
            return 1;
        }
        int rc = 0;
        if (!dry)
        {
            double tEc = EcMul().tEc;
            W($"t_ecMul median {F(tEc)} ms ({F(6000 / tEc / 1e6)} M gas per ms)");
            var (tk, sched) = FnDsaMultiCal.Time(c, s, dir, N, cold, tEc, W);
            rc = FnDsaMultiCal.Write(tk, sched, outDir, label, W);
        }
        File.WriteAllText(Path.Combine(outDir, $"{label}.txt"), Log.ToString());
        return rc;
    }

    /// <summary>--dry for ops 0 .. 7 and 16: every corpus input of the selected ops against its <c>expect</c> ("1", "0",
    /// "revert", or the output's hex) and every fresh proof against "1", one table row per row key.</summary>
    static int Dry17(IEnumerable<(byte[] input, string expect)> corpus, IEnumerable<byte[]> fresh, List<((int op, uint len, string idHex, int legs, int aud) k, string id)> keys, HashSet<int>? ops, PqzSchedule sched, Action<string> w)
    {
        byte[] one = [.. new byte[31], 1];
        bool Answers(byte[] x, string expect)
        {
            var r = PqzPrecompile.Run(x, sched);
            return expect switch
            {
                "revert" => !r.IsSuccess,
                "1" => r.IsSuccess && r.Data!.AsSpan().SequenceEqual(one),
                "0" => r.IsSuccess && r.Data!.AsSpan().SequenceEqual(new byte[32]),
                _ => r.IsSuccess && Convert.ToHexStringLower(r.Data!) == expect.ToLowerInvariant(),
            };
        }
        var ins = corpus.Where(r => r.input.Length > 0 && (ops is null || ops.Contains(r.input[0]))).Concat(fresh.Where(x => ops is null || ops.Contains(x[0])).Select(x => (input: x, expect: "1"))).ToList();
        var key = keys.ToDictionary(k => k.k, k => k.id);
        static (int, uint, string, int, int) Key(byte[] x) =>
            (x[0], (uint)(x[1] << 24 | x[2] << 16 | x[3] << 8 | x[4]), Convert.ToHexStringLower(x.AsSpan(37, 32)),
             x[0] == PqzSchedule.OpMulti && x.Length > 485 ? x[5 + 351] : 0, x[0] == PqzSchedule.OpMulti && x.Length > 485 ? x[5 + 479] : 0);
        var groups = ins.GroupBy(x => x.input.Length >= 69 && key.ContainsKey(Key(x.input)) ? Key(x.input) : (-1, 0u, "", 0, 0)).OrderBy(g => g.Key.Item1).ThenBy(g => g.Key.Item3).ThenByDescending(g => g.Key.Item2).ThenBy(g => g.Key.Item4).ThenBy(g => g.Key.Item5).ToList();
        w("");
        w("| op | id | stmtLen [M, auditorOn] | inputs | expected 1 / 0 / revert / output | wrong answers |");
        w("|---|---|---|---|---|---|");
        int wrong = 0;
        foreach (var g in groups)
        {
            var k = g.Key;
            int bad = g.Count(x => !Answers(x.input, x.expect));
            wrong += bad;
            string Kind(string e) => e is "1" or "0" or "revert" ? e : "output";
            string mix = string.Join(" / ", new[] { "1", "0", "revert", "output" }.Select(e => g.Count(x => Kind(x.expect) == e)));
            w(k.Item1 < 0
                ? $"| - | - | no row (op 0, the op 6 self-test, a key without an honest row) | {g.Count()} | {mix} | {bad} |"
                : $"| {k.Item1} | {key[k]} | {k.Item2}{(k.Item1 == PqzSchedule.OpMulti ? $" [{k.Item4}, {k.Item5}]" : "")} | {g.Count()} | {mix} | {bad} |");
        }
        int rows = groups.Count(g => g.Key.Item1 >= 0);
        bool wantRow = ops is null || ops.Any(o => o != 0 && o != 6 && IsOrdinary(o));
        w($"ops 0 .. 7, 16, 18, 19 dry: {rows} rows of {keys.Count}, {ins.Count} inputs, {wrong} wrong{(wantRow && keys.Count == 0 ? "; NO ROW for ops 1 .. 7, 16, 18, 19" : "")}");
        return wrong > 0 || rows != keys.Count || (wantRow && keys.Count == 0) ? 1 : 0;
    }

    internal static PqzSchedule Sched(JsonArray rows, long self, long m44, long m65, long? poolSelf = null, bool multi = false)
    {
        JsonObject s = new() { ["timestamp"] = 1, ["pqz"] = rows.DeepClone(), ["selftestGas"] = self, ["mldsa44Gas"] = m44, ["mldsa65Gas"] = m65 };
        if (multi)
        {
            // FNDSA_MULTI's rows, one per k = MinK .. MaxK, and its self-test price (fixture values, not prices; Tasks 14
            // and 23 time them)
            s["fndsaMulti"] = new JsonArray([.. Enumerable.Range(FnDsaMultiPrecompile.MinK, FnDsaMultiPrecompile.MaxK - FnDsaMultiPrecompile.MinK + 1)
                .Select(k => (JsonNode)new JsonObject { ["k"] = k, ["gas"] = 1 })]);
            s["fndsaMultiSelftestGas"] = 1;
        }
        if (poolSelf is { } ps)
        {
            s["poolSelftestGas"] = ps;
            // PQP-0054: op 13's four prices belong to the complete pool set (fixture values, not prices; Task 11 times them)
            foreach (string f in PqzSchedule.MerkleFields) s[f] = 1;
        }
        PqzSchedule p = new Nethermind.Serialization.Json.EthereumJsonSerializer().Deserialize<PqzSchedule>(s.ToJsonString())!;
        p.Validate();
        return p;
    }

    /// <summary>Gas of a transaction sent straight to PQZ with <paramref name="input"/> as calldata: max(standard,
    /// EIP-7623 floor) with the precompile's gas as execution.</summary>
    internal static long DirectTx(byte[] input, long rowGas)
    {
        long zeros = input.Count(b => b == 0), nonzero = input.Length - zeros;
        long tokens = zeros + 4 * nonzero;
        long standard = 21_000 + 4 * tokens + rowGas + 3 * ((input.Length + 31) / 32);
        long floor = 21_000 + 10 * tokens;
        return Math.Max(standard, floor);
    }
}
