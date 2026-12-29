// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
using System;
using System.IO;
using System.Security.Cryptography;

namespace Nethermind.Pqz;

/// <summary>fndsa-precompile FP-5: the start-up known answers of the Falcon export, run after the library's pin
/// (<see cref="SelfTest.CheckLibrary"/>) and before the precompile set is built (<see cref="PqzStartupCheck"/>). The rows are
/// <c>smartcontracts/vectors/fndsa/verify.json</c>'s <c>wire</c> rows by id, compiled into the plugin by the csproj
/// (resource <c>fndsa_kat.hex</c>, one input per line in <see cref="Rows"/>' order; start-up reads no repository file):
/// per degree, <c>fndsa512</c> then <c>fndsa1024</c>, one valid positive, one late refusal (a well-encoded signature over
/// another message), the norm-equality row (accept), the norm bound + 1 row (refuse), one header refusal and one decoder
/// refusal. Each row's 32-byte word must equal its expected word, and the SHA-256 of the 12 words in that order must equal
/// <see cref="ExpectedHash"/> (a pin, fndsa-precompile FP-18); a mismatch, a fault or an illegal status throws (the
/// plugin's <c>PQZ-REFUSE</c>). A backend answering 0 to everything fails on the positive and equality rows.</summary>
public static class FnDsaKat
{
    /// <summary>SHA-256 of the words 1, 0, 1, 0, 0, 0 (each 32 bytes) per degree, twice.</summary>
    public const string ExpectedHash = "a03849fee03113c8a677a75324ca6b4a4239afb053788ff97509b1bc0587cac2";

    /// <summary>(logn, verify.json id, expected word) in the order hashed; the csproj's <c>FnDsaKatRow</c> list is the same ids
    /// in the same order.</summary>
    public static readonly (uint Logn, string Id, int Expect)[] Rows =
    [
        (FnDsa.Logn512, "fndsa512-kat-0", 1),
        (FnDsa.Logn512, "fndsa512-msg", 0),
        (FnDsa.Logn512, "fndsa512-norm-eq", 1),
        (FnDsa.Logn512, "fndsa512-norm-over", 0),
        (FnDsa.Logn512, "fndsa512-pk-header-other", 0),
        (FnDsa.Logn512, "fndsa512-dec-2048", 0),
        (FnDsa.Logn1024, "fndsa1024-kat-0", 1),
        (FnDsa.Logn1024, "fndsa1024-msg", 0),
        (FnDsa.Logn1024, "fndsa1024-norm-eq", 1),
        (FnDsa.Logn1024, "fndsa1024-norm-over", 0),
        (FnDsa.Logn1024, "fndsa1024-pk-header-other", 0),
        (FnDsa.Logn1024, "fndsa1024-dec-2048", 0),
    ];

    /// <summary>The compiled-in inputs, in <see cref="Rows"/>' order.</summary>
    public static byte[][] Inputs()
    {
        using Stream s = typeof(FnDsaKat).Assembly.GetManifestResourceStream("fndsa_kat.hex") ?? throw new InvalidOperationException("resource fndsa_kat.hex missing");
        using StreamReader r = new(s);
        string[] lines = r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length != Rows.Length) throw new InvalidOperationException($"fndsa_kat.hex: {lines.Length} rows, want {Rows.Length}");
        return Array.ConvertAll(lines, l => Convert.FromHexString(l.StartsWith("0x") ? l[2..] : l));
    }

    /// <summary>Runs the rows through <paramref name="status"/> (the export, <see cref="PqzNative.FnDsaVerify"/>, at start-up)
    /// and returns the words' SHA-256 (lower-case hex), which equals <see cref="ExpectedHash"/>; else throws.</summary>
    public static string Run(FnDsa.StatusFn status)
    {
        byte[][] inputs = Inputs();
        byte[] words = new byte[32 * Rows.Length];
        for (int i = 0; i < Rows.Length; i++)
        {
            (uint logn, string id, int expect) = Rows[i];
            int st = status(logn, inputs[i]);
            byte[] w = FnDsa.Word(st); // a fault or an illegal status throws here: never a word
            if (w[31] != expect) throw new InvalidOperationException($"Falcon known answer {id}: word {w[31]}, want {expect}");
            w.CopyTo(words, 32 * i);
        }
        string h = Convert.ToHexStringLower(SHA256.HashData(words));
        if (h != ExpectedHash) throw new InvalidOperationException($"Falcon known-answer words {h} != {ExpectedHash}");
        return h;
    }
}
