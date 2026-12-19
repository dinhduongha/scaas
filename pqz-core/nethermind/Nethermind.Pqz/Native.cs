using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Nethermind.Pqz;

/// <summary>P/Invoke into <c>pqz-ffi</c>'s C ABI (<c>pqz-core/ffi/pqz_ffi.h</c>). The resolver loads exactly the bytes of
/// <c>&lt;LibraryDirectory&gt;/libpqz_ffi.so</c> (default: the plugin's own directory) that the start-up check hashed
/// (<see cref="Image"/>), no search path and no second read of the file (review F-10).</summary>
public static unsafe partial class PqzNative
{
    private static int _maxInput;

    /// <summary>The loaded library's input limit, <c>pqz_max_input()</c> (pqz-stmt's <c>MAX_INPUT</c> of the parameter set
    /// the library was built for: 524,288 at the default <c>n2304-kmax4096</c>; plan 5h Task 8d: read from the library,
    /// no literal here). The first read loads the library (set <see cref="LibraryDirectory"/> before it).</summary>
    public static int MaxInput => _maxInput != 0 ? _maxInput : (_maxInput = checked((int)pqz_max_input()));
    public const int Ok = 0, Revert = 1, BadArgs = 2, InputPanic = 3, NodeFault = 4, Capacity = 5;

    /// <summary>The longest result the library writes (PQP-0054: op 13's <c>PATH</c>, 2,048 bytes); the capacity the
    /// plugin gives a priced op 13 call.</summary>
    public const int MaxOutput = 2048;

    /// <summary>Set before the first call (tests, harness); the node uses the default.</summary>
    public static string LibraryDirectory { get; set; } = Path.GetDirectoryName(typeof(PqzNative).Assembly.Location)!;

    public static string LibraryPath => Path.Combine(LibraryDirectory, "libpqz_ffi.so");

    static PqzNative() => NativeLibrary.SetDllImportResolver(typeof(PqzNative).Assembly, Resolve);

    private static IntPtr Resolve(string name, Assembly assembly, DllImportSearchPath? path) =>
        name == "pqz_ffi" ? LoadImage() : IntPtr.Zero;

    private static (string Path, byte[] Bytes)? _image;

    /// <summary>Guards <see cref="Image"/> and <see cref="LoadImage"/> (review S2-2; re-entrant).</summary>
    private static readonly System.Threading.Lock Loading = new();

    /// <summary>The library's bytes, read once from <see cref="LibraryPath"/> (again only if the path changes): what
    /// <see cref="SelfTest.LibrarySha256"/> hashes and what <see cref="LoadImage"/> loads.</summary>
    public static byte[] Image
    {
        get
        {
            lock (Loading)
            {
                string p = LibraryPath;
                if (_image is not { } i || i.Path != p) _image = i = (p, File.ReadAllBytes(p));
                return i.Bytes;
            }
        }
    }

    private static (string Path, IntPtr Handle)? _loaded;

    /// <summary>Loads <see cref="Image"/> itself: its bytes go into a sealed anonymous file (<c>memfd_create</c>, then
    /// write, shrink and grow sealed) and the loader opens that, so a file replaced after the hash is never what runs.
    /// Once per <see cref="LibraryPath"/>, under a lock: the resolver and a caller that needs an export (the test
    /// harness's hooks) get the same handle, one copy of the library's state.</summary>
    public static IntPtr LoadImage()
    {
        lock (Loading)
        {
            if (_loaded is { } l && l.Path == LibraryPath) return l.Handle;
            IntPtr h = LoadBytes(Image);
            _loaded = (LibraryPath, h);
            return h;
        }
    }

    /// <summary>The memfd stays open for the life of the process (review S2-2): the loader knows the library by the name
    /// <c>/proc/self/fd/&lt;n&gt;</c> and returns a loaded object of that name without opening the file, so a closed
    /// <c>n</c> reused by the next memfd would hand a later load the earlier library. One descriptor per load.</summary>
    private static IntPtr LoadBytes(byte[] b)
    {
        int fd = memfd_create("libpqz_ffi.so", MfdCloexec | MfdAllowSealing);
        if (fd < 0) throw new InvalidOperationException($"memfd_create: errno {Marshal.GetLastPInvokeError()}");
        try
        {
            fixed (byte* p = b)
                for (nint done = 0; done < b.Length;)
                {
                    nint n = write(fd, p + done, (nuint)(b.Length - done));
                    if (n <= 0) throw new InvalidOperationException($"write to memfd: errno {Marshal.GetLastPInvokeError()}");
                    done += n;
                }
            if (fcntl(fd, FAddSeals, SealShrink | SealGrow | SealWrite | SealSeal) != 0)
                throw new InvalidOperationException($"memfd seals: errno {Marshal.GetLastPInvokeError()}");
            return NativeLibrary.Load($"/proc/self/fd/{fd}");
        }
        catch
        {
            close(fd);
            throw;
        }
    }

    private const uint MfdCloexec = 1, MfdAllowSealing = 2;
    private const int FAddSeals = 1033, SealSeal = 1, SealShrink = 2, SealGrow = 4, SealWrite = 8;

    [LibraryImport("libc", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int memfd_create(string name, uint flags);

    [LibraryImport("libc", SetLastError = true)]
    private static partial nint write(int fd, byte* buf, nuint count);

    [LibraryImport("libc", SetLastError = true)]
    private static partial int fcntl(int fd, int cmd, int arg);

    [LibraryImport("libc")]
    private static partial int close(int fd);

    [LibraryImport("pqz_ffi")]
    private static partial int pqz_precompile(byte* input, nuint len, byte* output, nuint outLen);

    [LibraryImport("pqz_ffi")]
    private static partial int pqz_precompile_bytes(byte* input, nuint len, byte* output, nuint cap, nuint* written);

    [LibraryImport("pqz_ffi")]
    private static partial nuint pqz_max_input();

    [LibraryImport("pqz_ffi")]
    private static partial int pqz_fndsa_verify(uint logn, byte* input, nuint len);

    /// <summary><c>pqz_fndsa_verify</c>'s three legal statuses (pqz_ffi.h, fndsa-precompile FP-3, controller call 8); any
    /// other value is illegal.</summary>
    public const int FnDsaVerdict0 = 0, FnDsaVerdict1 = 1, FnDsaFault = 2;

    /// <summary>The Falcon export (fndsa-precompile FP-3): the status for <c>pk ‖ sig ‖ msg</c> at degree
    /// <paramref name="logn"/> (9 or 10); the input is pinned for the call (an empty span is a null pointer with length 0,
    /// which the ABI allows).</summary>
    public static int FnDsaVerify(uint logn, ReadOnlySpan<byte> input)
    {
        fixed (byte* i = input)
            return pqz_fndsa_verify(logn, i, (nuint)input.Length);
    }

    [LibraryImport("pqz_ffi")]
    private static partial int pqz_fndsa_multi(byte* input, nuint len, byte* output, nuint outLen);

    [LibraryImport("pqz_ffi")]
    private static partial nuint pqz_fndsa_multi_max_input();

    private static int _fnDsaMultiMaxInput;

    /// <summary>The loaded library's <c>FNDSA_MULTI_MAX_INPUT</c> (<c>pqz_fndsa_multi_max_input()</c>, CTR-PQZ-0052: the one
    /// exported limit; no literal here). Read first at start-up.</summary>
    public static int FnDsaMultiMaxInput => _fnDsaMultiMaxInput != 0 ? _fnDsaMultiMaxInput : (_fnDsaMultiMaxInput = checked((int)pqz_fndsa_multi_max_input()));

    /// <summary><c>pqz_fndsa_multi</c> (CTR-PQZ-0052) in the shape of <see cref="PqzPrecompile.CallFn"/>: the status, and
    /// 32 bytes written on status 0, else none.</summary>
    public static int FnDsaMultiCall(ReadOnlySpan<byte> input, Span<byte> output, out int written)
    {
        int st;
        fixed (byte* i = input)
        fixed (byte* o = output)
            st = pqz_fndsa_multi(i, (nuint)input.Length, o, (nuint)output.Length);
        written = st == Ok ? 32 : 0;
        return st;
    }

    [LibraryImport("pqz_ffi")]
    private static partial nint pqz_pool_rows(byte* output, nuint cap);

    /// <summary>The library's pool length table (<c>pqz_pool_rows</c>, PQP-0051): one 37-byte row
    /// <c>u8(op) ‖ id ‖ be32(stmtLen)</c> per row; empty at a set without a pool. A missing symbol or a size the second
    /// call does not confirm throws (the start-up check's PQZ-REFUSE).</summary>
    public static PoolRow[] PoolRows()
    {
        nint need = -pqz_pool_rows(null, 0);
        if (need < 0 || need % 37 != 0) throw new InvalidOperationException($"pqz_pool_rows: size {need}");
        byte[] b = new byte[need];
        fixed (byte* p = b)
            if (pqz_pool_rows(p, (nuint)b.Length) != need) throw new InvalidOperationException("pqz_pool_rows: the table changed between calls");
        PoolRow[] rows = new PoolRow[need / 37];
        for (int i = 0; i < rows.Length; i++)
            rows[i] = new PoolRow(b[i * 37], b.AsSpan(i * 37 + 1, 32).ToArray(),
                checked((int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(i * 37 + 33, 4))));
        return rows;
    }

    /// <summary>The counted entry (<c>pqz_precompile_bytes</c>, PQP-0054 "The native boundary"): the status, and in
    /// <paramref name="written"/> the bytes written to <paramref name="output"/> (its length is the capacity).</summary>
    public static int CallBytes(ReadOnlySpan<byte> input, Span<byte> output, out int written)
    {
        nuint n = 0;
        int st;
        fixed (byte* i = input)
        fixed (byte* o = output)
            st = pqz_precompile_bytes(i, (nuint)input.Length, o, (nuint)output.Length, &n);
        written = checked((int)n);
        return st;
    }

    /// <summary>One call; <paramref name="output"/> must hold 32 bytes. The input is pinned for the call (an empty span
    /// is a null pointer with length 0, which the ABI allows).</summary>
    public static int Call(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (output.Length < 32) throw new ArgumentException("output < 32 bytes");
        fixed (byte* i = input)
        fixed (byte* o = output)
            return pqz_precompile(i, (nuint)input.Length, o, 32);
    }
}
