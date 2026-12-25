// SCaaS Universal Account identity layer (accounts.md §1.3–§1.6) for .NET client systems: the kind table, ids, keyHash,
// purpose tags, ua_msg, the portable PoP / KEM record / PQZ key record (typed EIP-712 records, typed-signing TS-D1 … TS-D4), the registry's UAAuth digest, member digests, canonical ids and key-data validation.
// The same rules live in Solidity (UAKinds.sol), JS (clientkeys ua.js), Rust (scaas-ua), Python and Go;
// smartcontracts/vectors/ua pins all six. UNAUDITED.
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Digests;

namespace Scaas.Ua;

/// <summary>An error whose <see cref="Code"/> every implementation and the vector files share.</summary>
public class UAException(string code, string? reason = null)
    : Exception(reason is null ? code : $"{code}: {reason}")
{
    public string Code { get; } = code;
    public string? Reason { get; } = reason;
}

/// <summary>Why a registration of <see cref="Kind"/> does not belong on a registry (<see cref="UA.RegistrationTargetOk"/>): code
/// <c>UAVerifyOnly</c> (register at <see cref="KindHome"/>) or <c>UAKindNotOnLine</c> (<see cref="KindHome"/> zero: no generation of
/// the line enables the kind).</summary>
public sealed class TargetException(string code, ushort kind, byte[] kindHome)
    : UAException(code, $"kind 0x{kind:x4} kindHome 0x{Convert.ToHexStringLower(kindHome)}")
{
    public ushort Kind { get; } = kind;
    public byte[] KindHome { get; } = kindHome;
}

/// <summary>One row of the kind table; <c>Lengths</c> empty = variable-length key data; <c>Group</c> null = none.</summary>
public sealed record Kind(ushort Number, string Name, bool Native, int[] Lengths, string? Group);

public static partial class UA
{
    public static readonly Kind[] Kinds =
    [
        new(0x0001, "evm-eoa", true, [20], null),
        new(0x0002, "evm-contract", true, [20], null),
        new(0x0003, "hedera-native", true, [20], null),
        new(0x0010, "solana-ed25519", true, [32], null),
        new(0x0011, "stellar-account", true, [32], null),
        new(0x0012, "soroban-contract", true, [32], null),
        new(0x0013, "aptos-account", true, [32], null),
        new(0x0014, "sui-address", true, [32], null),
        new(0x0015, "cosmos-account", true, [20, 32], null),
        new(0x0016, "ton-wallet", true, [32], null),
        new(0x0017, "near-account", true, [32], null),
        new(0x0018, "algorand-address", true, [32], null),
        new(0x0019, "icp-principal", true, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29], null), // NET-ICP-0005: 1 to 29 bytes
        new(0x0100, "webauthn-p256", false, [96], "p256"),
        new(0x0101, "p256", false, [64], "p256"),
        new(0x0102, "ed25519", false, [32], "ed25519"),
        new(0x0103, "bip340", false, [32], "secp256k1"),
        new(0x0104, "schnorr-bn254", false, [64], "bn254-g1"),
        new(0x0105, "schnorr-bls12381", false, [128], "bls12381-g1"),
        new(0x0106, "bls12381-minsig", false, [256], "bls12381-g2"),
        new(0x0107, "bls-bn254-minsig", false, [128], "bn254-g2"),
        new(0x0110, "musig2-secp256k1", false, [], "secp256k1"),
        new(0x0111, "frost-secp256k1", false, [], "secp256k1"),
        new(0x0112, "musig2-bn254", false, [], "bn254-g1"),
        new(0x0113, "frost-bn254", false, [], "bn254-g1"),
        new(0x0120, "msig", false, [], null),
        new(0x0130, "mldsa44", false, [1312], "mldsa44"),
        new(0x0131, "mldsa65", false, [1952], "mldsa65"),
        new(0x0132, "fndsa512", false, [897], "fndsa512"),
        new(0x0133, "slhdsa128s", false, [32], "slhdsa128s"),
        new(0x0141, "zether-bls12381", false, [128], "bls12381-g1"),
        new(0x0108, "secp256k1", false, [64], "secp256k1"), // 2026-10-17, appended as in kinds.json
        new(0x0134, "mldsa87", false, [2592], "mldsa87"), // CTR-UA-0039, 2026-11-04, appended as in kinds.json
        new(0x0135, "fndsa1024", false, [1793], "fndsa1024"), // CTR-UA-0040, 2026-11-04, appended as in kinds.json
        new(0x0121, "bls12381-multi", false, [], null), // spec 2026-11-19-bls12381-multi, appended as in kinds.json; no keyHash
    ];

    /// <summary>Schemes are not kinds (UA-6 U14): 0x0142 is the PQZ key attribute of a PQ holder; it keeps its tag and keyHash group.</summary>
    public static readonly Kind[] Schemes = [new(0x0142, "pqz-mlwe", false, [16384, 18432, 20480, 22528], "pqz-mlwe")];

    public static readonly string[] Groups =
        ["p256", "ed25519", "secp256k1", "bn254-g1", "bls12381-g1", "bls12381-g2", "bn254-g2", "mldsa44", "mldsa65",
         "fndsa512", "slhdsa128s", "mldsa87", "fndsa1024", "pqz-mlwe"];

    public static readonly string[] Purposes =
        ["pop", "metatx", "metatx-cancel", "member", "zether-auth", "zether-owner", "keyop", "payee-fee", "vp",
         "vc-anchor", "trade", "kem", "pqz-key", "membership", "msig-update", "pqz-verdict", "auditor-consent",
         "zether-pool"];

    public const string DomainType =
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract,bytes32 salt)";
    public const string UAAuthType = "UAAuth(bytes32 ua,bytes32 purpose,bytes32 digest)";
    public const string RegistryName = "SCaaS UARegistry";

    public static byte[] Keccak256(params byte[][] parts)
    {
        var d = new KeccakDigest(256);
        foreach (var p in parts) d.BlockUpdate(p, 0, p.Length);
        var o = new byte[32];
        d.DoFinal(o, 0);
        return o;
    }

    static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    public static readonly byte[] MsgTag = Keccak256(Utf8("scaas.ua.msg.v1"));

    /// <summary>The governance bits 0-34 (spec 2026-11-02-governance §1.2), (name, type) by bit. The disclosure sentences are read by the
    /// app from smartcontracts/vectors/governance/governance_bits.json; bits 35-127 are free, 128-255 the application's bitLabel(bit).</summary>
    public static readonly (string Name, string Type)[] GovernanceBits =
    [
        ("PAYABLE", "capability"), ("MINTABLE", "power"), ("BURNABLE", "capability"), ("RATE_ADJUSTABLE", "power"),
        ("WRAP_DISABLEABLE", "power"), ("FREEZE", "power"), ("FORCE", "power"), ("PAUSE", "power"), ("ALLOWLIST", "power"),
        ("DENYLIST", "power"), ("RECORD", "power"), ("LISTING", "power"), ("FEE_ROUTING", "power"), ("", "unused"), ("", "unused"),
        ("ARBITRATE", "reserved"), ("CORRECT", "reserved"), ("RESCUABLE", "capability"), ("PUBLISH", "power"), ("DEPRECATE", "power"),
        ("ENABLE_KIND", "power"), ("MODERATE", "power"), ("OPERATOR_TRANSFER", "power"), ("TAX", "power"), ("PQZ_PROOF", "power"),
        // group 3l (wrap limits spec 2026-11-10 §2): the hybrids' wrap controls
        ("WRAP_LIMIT", "capability"), ("WRAP_LIST", "power"), ("REDEEMER", "power"),
        // round 3s (CTR-GOV-0024): 8, 9 the token's lists (powers), 28 the compliance registry check
        ("KYC", "capability"),
        // CTR-DEX-0032 (owner 2026-11-12): the DEX's closed markets
        ("CLOSED_MARKETS", "capability"),
        // round 3zb + 3zc (CTR-GOV-0029, CTR-GOV-0030): the Normal kinds' burner role, the wrapped kinds' adjustable caps
        ("BURNER", "power"), ("SUPPLY_CAP_ADJUSTABLE", "capability"),
        // the setAuditor round (CTR-GOV-0031): the confidential kinds' auditor replacement
        ("AUDITOR", "power"),
        // CTR-GOV-0035, CTR-GOV-0036 (owner 2026-12-22): a hidden relayer fee's minimums, the per-seller tax account
        ("RELAY_FEE_MIN", "power"), ("TAX_ACCOUNT", "power"),
    ];

    public static Kind KindInfo(ushort kind) =>
        Array.Find(Kinds, k => k.Number == kind) ?? throw new UAException("UAKindUnknown", $"0x{kind:x4}");

    // tag / keyHash / message accept a kind or a scheme; id derivation and key-data validation accept kinds only
    static Kind Tagged(ushort kind) => Array.Find(Schemes, s => s.Number == kind) ?? Derived(kind);

    static Kind Derived(ushort kind)
    {
        if (Array.Find(Schemes, s => s.Number == kind) is { } s) throw new UAException("UAKindNotDerived", s.Name);
        var k = KindInfo(kind);
        return k.Native ? throw new UAException("UAKindNotDerived", k.Name) : k;
    }

    static bool SingleSigning(ushort k) => k is (>= 0x0100 and <= 0x0108) or (>= 0x0110 and <= 0x0113) or (>= 0x0130 and <= 0x0135);
    public static bool IsNative(ushort kind) => Array.Exists(Kinds, k => k.Number == kind && k.Native);
    public static bool IsZether(ushort kind) => kind == 0x0141;
    public static bool IsSigning(ushort kind) => kind is 0x0120 or 0x0121 or 0x0141 || SingleSigning(kind);

    /// <summary>The kinds whose signatures have a surplus form (spec 2026-11-19-bls12381-multi §5.3): bls12381-multi only.</summary>
    public static bool HasSurplusForm(ushort kind) => kind == 0x0121;

    /// <summary>Kinds that may hold a PQZ key attribute: mldsa44, mldsa65, fndsa512, mldsa87, fndsa1024 (CTR-UA-0039 / -0040; an msig per
    /// <see cref="MsigPqzEligible"/>).</summary>
    public static bool IsPqzHolder(ushort kind) => kind is (>= 0x0130 and <= 0x0132) or 0x0134 or 0x0135;
    /// <summary>An msig too, one level down: a record that holds one is refused as a member by the registry.</summary>
    public static bool IsMember(ushort kind, bool hederaNative = false) =>
        SingleSigning(kind) || kind is 0x0120 or 0x0121 or 0x0001 or 0x0002 || (hederaNative && kind == 0x0003);

    /// <summary>CTR-UA-0065 (spec 2026-11-19-registry-verify-only-kinds §12 "Clients"): a registration of <paramref name="kind"/>
    /// is sent to <paramref name="registry"/> only where <paramref name="kindHome"/> (the registry's <c>kindHome(kind)</c>, read by the
    /// caller: no RPC here) equals it. Both 20 bytes. Throws <see cref="TargetException"/>.</summary>
    public static void RegistrationTargetOk(ushort kind, byte[] registry, byte[] kindHome)
    {
        Sized(registry, 20, "registry");
        var home = (byte[])Sized(kindHome, 20, "kindHome").Clone();
        if (home.AsSpan().IndexOfAnyExcept((byte)0) < 0) throw new TargetException("UAKindNotOnLine", kind, home);
        if (!home.AsSpan().SequenceEqual(registry)) throw new TargetException("UAVerifyOnly", kind, home);
    }

    public static string KindTagString(ushort kind) => $"scaas.ua.{Tagged(kind).Name}.v1";
    public static byte[] Tag(ushort kind) => Keccak256(Utf8(KindTagString(kind)));

    public static string GroupTagString(string group) =>
        Array.IndexOf(Groups, group) >= 0 ? $"scaas.ua.group.{group}.v1" : throw new ArgumentException($"unknown keyHash group {group}");
    public static byte[] GroupTag(string group) => Keccak256(Utf8(GroupTagString(group)));

    /// <summary>Every purpose is v1; <c>pop</c> is also v2 (UA-8: the portable PoP).</summary>
    public static byte[] PurposeTag(string purpose, uint version = 1) =>
        Array.IndexOf(Purposes, purpose) >= 0 && (version == 1 || (purpose == "pop" && version == 2))
            ? Keccak256(Utf8($"scaas.ua.purpose.{purpose}.v{version}")) : throw new UAException("UAPurposeUnknown", purpose);

    static byte[] Sized(byte[] b, int n, string what) => b.Length == n ? b : throw new ArgumentException($"{what} must be {n} bytes");

    /// <summary><c>keccak256(TAG(kind) ‖ keyData)</c>; no validation (see <see cref="DeriveUA"/>).</summary>
    public static byte[] UAOf(ushort kind, byte[] keyData) => Keccak256(Tag(Derived(kind).Number), keyData);

    public static bool InNativeSpace(byte[] id) => Sized(id, 32, "id").AsSpan(0, 12).IndexOfAnyExcept((byte)0) < 0;

    /// <summary>Validate, derive, refuse an id whose top 96 bits are zero (CTR-UA-0003).</summary>
    public static byte[] DeriveUA(ushort kind, byte[] keyData, bool hederaNative = false)
    {
        ValidateKeyData(kind, keyData, hederaNative);
        var ua = UAOf(kind, keyData);
        return InNativeSpace(ua) ? throw new UAException("UAIdInNativeSpace", Convert.ToHexStringLower(ua)) : ua;
    }

    /// <summary>A native id left-padded to 32 bytes.</summary>
    public static byte[] NativeId(ushort kind, byte[] raw)
    {
        var k = KindInfo(kind);
        if (!k.Native) throw new UAException("UAKindNotNative", k.Name);
        if (Array.IndexOf(k.Lengths, raw.Length) < 0) throw new UAException("UAKeyData", "length");
        var id = new byte[32];
        raw.CopyTo(id, 32 - raw.Length);
        if (kind == 0x0019) // icp-principal (NET-ICP-0005): u8 n ‖ 0x00 × (31 − n) ‖ principal
        {
            if (raw.Length == 1 && raw[0] == 0x04) throw new UAException("UAKeyData", "anonymous principal");
            id[0] = (byte)raw.Length;
        }
        return id;
    }

    /// <summary><c>keccak256(GROUP(g) ‖ canonical pubkey)</c>, null for structures. Call on validated key data.</summary>
    public static byte[]? KeyHashOf(ushort kind, byte[] keyData)
    {
        var k = Tagged(kind);
        if (k.Group is null) return null;
        var (lo, hi) = kind switch
        {
            0x0100 or 0x0101 or 0x0108 => (0, 32),
            0x0110 or 0x0111 => (1, 33),
            0x0112 or 0x0113 => (0, 64),
            _ => (0, keyData.Length),
        };
        if (keyData.Length < hi) throw new UAException("UAKeyData", "length");
        return Keccak256(GroupTag(k.Group), keyData[lo..hi]);
    }

    public static byte[] UAMessage(ushort kind, byte[] purpose, byte[] digest) =>
        Keccak256(MsgTag, Tag(kind), Sized(purpose, 32, "purposeTag"), Sized(digest, 32, "digest"));

    public static byte[] ChainKeyHash(ulong chainId) => Keccak256(Utf8("evm:" + chainId.ToString(CultureInfo.InvariantCulture)));

    static byte[] Word(ulong v)
    {
        var w = new byte[32];
        for (var i = 0; i < 8; i++) w[31 - i] = (byte)(v >> (8 * i));
        return w;
    }

    static byte[] AddressWord(byte[] a)
    {
        var w = new byte[32];
        Sized(a, 20, "registry").CopyTo(w, 12);
        return w;
    }

    public static readonly byte[] PopV2Tag = PurposeTag("pop", 2);
    /// <summary>The 1,601-byte <c>0x01</c> ‖ ML-KEM-1024 ek ‖ X25519 pk the registry stores (UA-8 P7, CTR-UA-0032); <c>kemPk[0]</c> is the scheme id.</summary>
    public const byte KemSchemeMlkem1024X25519 = 1;
    public const int KemPkLength = 1601;

    /// <summary>The portable EIP-712 domain (TS-D1): name and version only, no chainId / verifyingContract / salt (CTR-UA-0007).</summary>
    public const string PortableDomainType = "EIP712Domain(string name,string version)";
    public const string PortableDomainName = "SCaaS UA Portable";
    public const string PortableDomainVersion = "1";
    /// <summary><c>DS_P = keccak256(keccak256(type) ‖ keccak256(name) ‖ keccak256(version))</c>.</summary>
    public static readonly byte[] PortableDomainSeparator =
        Keccak256(Keccak256(Utf8(PortableDomainType)), Keccak256(Utf8(PortableDomainName)), Keccak256(Utf8(PortableDomainVersion)));

    const string KemType = "UAKemRecord(bytes32 ua,uint64 version,uint8 scheme,bytes32 kemPkHash)";
    const string RecordType = "UAPortableRecord(bytes32 ua,uint16 kind,bytes32 pqzKeyHash,UAKemRecord kem)";
    const string PqzKeyType = "UAPqzKey(bytes32 ua,bytes32 pqzKeyHash)";
    const string PqzKeyVersionType = "UAPqzKeyVersion(bytes32 ua,uint64 version,bytes32 pqzKeyHash)";

    /// <summary>The EIP-712 <c>encodeType</c> of each portable struct (primary, then the referenced types sorted by name).</summary>
    public static readonly IReadOnlyDictionary<string, string> PortableTypes = new Dictionary<string, string>
    {
        ["UAKemRecord"] = KemType,
        ["UAPortableRecord"] = RecordType + KemType,
        ["UARegistration"] = "UARegistration(UAPortableRecord record,bytes32 pqzPopHash)" + KemType + RecordType,
        ["UAPqzKey"] = PqzKeyType,
        ["UAPqzKeyRecord"] = "UAPqzKeyRecord(UAPqzKey key,bytes32 pqzPopHash)" + PqzKeyType,
        ["UAPqzKeyVersion"] = PqzKeyVersionType,
        ["UAPqzKeyVersionRecord"] = "UAPqzKeyVersionRecord(UAPqzKeyVersion key,bytes32 pqzPopHash)" + PqzKeyVersionType,
        ["UAMembership"] = "UAMembership(bytes32 ua,bytes32 member)",
        // CTR-UA-0044 (TODO 3ze): an msig's structure update on one registry
        ["UAMsigUpdate"] = "UAMsigUpdate(bytes32 ua,bytes32 chainUid,address registry,uint64 version,uint16 threshold,UAMsigMember[] members,"
            + "uint256 enabled,uint64 validUntilBlock)" + MsigMemberType,
        ["UAMsigMember"] = MsigMemberType,
    };

    const string MsigMemberType = "UAMsigMember(uint16 kind,bytes32 id,uint16 weight)";

    /// <summary>CTR-UA-0044: the typed <c>UAMsigUpdate{ua, chainUid, registry, version, threshold, members, enabled, validUntilBlock}</c>,
    /// <c>members</c> an EIP-712 array of <c>UAMsigMember</c>, <c>enabled</c> the uint256 bitmap as 32 big-endian bytes (bit i = slot i): what a
    /// quorum of the stored structure signs for <c>updateMsig</c> on that one registry, under <c>UAMessage(MSIG, PURPOSE_MSIG_UPDATE, ·)</c>.</summary>
    public static byte[] MsigUpdateDigest(byte[] ua, byte[] chainUid, byte[] registry, ulong version, ushort threshold,
        IReadOnlyList<MsigMember> members, byte[] enabled, ulong validUntilBlock) =>
        Typed(HashStruct("UAMsigUpdate", ua, chainUid, AddressWord(registry), Word(version), Word(threshold),
            Keccak256(members.Select(m => HashStruct("UAMsigMember", Word(m.Kind), m.Id, Word(m.Weight))).ToArray()),
            Sized(enabled, 32, "enabled"), Word(validUntilBlock)));

    public static byte[] PortableTypehash(string name) => Keccak256(Utf8(PortableTypes[name]));

    /// <summary><c>keccak256(typehash(name) ‖ words)</c>: every portable field is a 32-byte word or a nested struct hash.</summary>
    public static byte[] HashStruct(string name, params byte[][] words) =>
        Keccak256([PortableTypehash(name), .. words.Select(w => Sized(w, 32, "word"))]);

    /// <summary><c>keccak256(0x1901 ‖ DS_P ‖ structHash)</c>: what <c>eth_signTypedData_v4</c> returns for a portable record.</summary>
    static byte[] Typed(byte[] structHash) => Keccak256(new byte[] { 0x19, 0x01 }, PortableDomainSeparator, structHash);

    static readonly BigInteger P25519 = BigInteger.Pow(2, 255) - 19;

    /// <summary>The canonical X25519 values of small order: 0, 1, the two of order 8, p - 1.</summary>
    static readonly BigInteger[] X25519SmallOrder =
    [
        0,
        1,
        BigInteger.Parse("325606250916557431795983626356110631294008115727848805560023387167927233504", CultureInfo.InvariantCulture),
        BigInteger.Parse("39382357235489614581723060781553021112529911719440698176882885853963445705823", CultureInfo.InvariantCulture),
        P25519 - 1,
    ];

    /// <summary>The public admission check of a scheme-1 <c>kemPk</c> (CTR-UA-0079), as the contracts, clientkeys and ua-rs: scheme
    /// byte 1, 1,601 B, every 12-bit coefficient of <c>ek</c> below 3,329 (FIPS 203 §7.2), <c>pk_X</c> canonical (bit 255 clear,
    /// below p) and of none of the five small orders. Null when admitted, else the reason. A rule on bytes only.</summary>
    public static string? KemAdmission(byte[] kemPk)
    {
        if (kemPk.Length == 0 || kemPk[0] != KemSchemeMlkem1024X25519) return "wrong scheme byte";
        if (kemPk.Length != KemPkLength) return "wrong length";
        for (var i = 1; i < 1537; i += 3)
            if ((kemPk[i] | (kemPk[i + 1] & 15) << 8) >= 3329 || (kemPk[i + 1] >> 4 | kemPk[i + 2] << 4) >= 3329)
                return "modulus check";
        var x = new BigInteger(kemPk.AsSpan(1569), isUnsigned: true); // little-endian
        if (x >> 255 != 0) return "pkX bit 255";
        if (x >= P25519) return "pkX not below p";
        return X25519SmallOrder.Contains(x) ? "pkX small order" : null;
    }

    /// <summary><c>hashStruct(UAKemRecord{ua, version, scheme = kemPk[0], kemPkHash = keccak256(kemPk)})</c>: version 0 … 2^64 − 1
    /// (version 0 = the key given at <c>register</c>, owner 2026-10-31), <c>kemPk</c> = scheme byte ‖ key (<c>UAKemScheme</c> for an
    /// id other than 1, 0 included; <c>UAKemCheck</c> for a key <see cref="KemAdmission"/> refuses). No key (version 0, no key) is the zero record <c>UAKemRecord{ua, 0, 0, 0}</c> (TS-D2: a present
    /// record has scheme ≠ 0): the <c>kem</c> word of a <c>UAPortableRecord</c>.</summary>
    public static byte[] KemRecordHash(byte[] ua, ulong version, byte[] kemPk)
    {
        kemPk ??= []; // ponytail: a null key is an empty key (UAKemKeyLength), not a NullReferenceException
        if (version == 0 && kemPk.Length == 0) return HashStruct("UAKemRecord", ua, new byte[32], new byte[32], new byte[32]);
        if (kemPk.Length > 0 && kemPk[0] != KemSchemeMlkem1024X25519) throw new UAException("UAKemScheme", kemPk[0].ToString(CultureInfo.InvariantCulture));
        if (kemPk.Length != KemPkLength) throw new UAException("UAKemKeyLength", kemPk.Length.ToString(CultureInfo.InvariantCulture));
        if (KemAdmission(kemPk) is { } why) throw new UAException("UAKemCheck", why);
        return HashStruct("UAKemRecord", ua, Word(version), Word(kemPk[0]), Keccak256(kemPk));
    }

    /// <summary>The typed <c>UAKemRecord</c> digest <c>setKemKey</c> signs (versions ≥ 1: version 0 is the <c>register</c> key,
    /// <c>UAKemVersion</c> here).</summary>
    public static byte[] KemRecordDigest(byte[] ua, ulong version, byte[] kemPk) =>
        version == 0 ? throw new UAException("UAKemVersion", "0") : Typed(KemRecordHash(ua, version, kemPk));

    /// <summary><c>hashStruct(UAPortableRecord{ua, kind, pqzKeyHash, kem})</c>; <paramref name="kemRecordHash"/> = <see cref="KemRecordHash"/> (the zero record's when none).</summary>
    public static byte[] PortableRecordHash(byte[] ua, ushort kind, byte[] pqzKeyHash, byte[] kemRecordHash) =>
        HashStruct("UAPortableRecord", ua, Word(kind), pqzKeyHash, kemRecordHash);

    /// <summary>The typed <c>UAPortableRecord</c>: what R_REG proves over at <c>register</c> / the first <c>storePqzPop</c>.</summary>
    public static byte[] PortableRecordDigest(byte[] ua, ushort kind, byte[] pqzKeyHash, byte[] kemRecordHash) =>
        Typed(PortableRecordHash(ua, kind, pqzKeyHash, kemRecordHash));

    /// <summary>The typed <c>UARegistration{record, pqzPopHash}</c>: what the signer's <c>pop</c> signs under <c>UAMessage(kind, POP_V2, ·)</c>
    /// (and a native msig member signs itself, TS-D4).</summary>
    public static byte[] RegistrationDigest(byte[] ua, ushort kind, byte[] pqzKeyHash, byte[] kemRecordHash, byte[] pqzPopHash) =>
        Typed(HashStruct("UARegistration", PortableRecordHash(ua, kind, pqzKeyHash, kemRecordHash), pqzPopHash));

    /// <summary><c>UAMessage(kind, PURPOSE_KEM, KemRecordDigest(ua, version, kemPk))</c>: what the UA signs for <c>setKemKey</c>; a KEM holder only (UAKemHolder).</summary>
    public static byte[] KemRecordMessage(ushort kind, byte[] ua, ulong version, byte[] kemPk) =>
        IsKemHolder(kind) ? UAMessage(kind, PurposeTag("kem"), KemRecordDigest(ua, version, kemPk))
            : throw new UAException("UAKemHolder", $"0x{kind:x4} may not hold a KEM key");

    /// <summary>A KEM key holder (CTR-UA-0032, T66a): a single PQ kind only; an <c>msig</c> holds no KEM key (UAKemHolder, as the registry).</summary>
    public static bool IsKemHolder(ushort kind) => IsPqzHolder(kind);

    static bool Holds(ushort kind, byte[] keyData, Func<byte[], byte[]?>? inner) => IsPqzHolder(kind) || (kind == 0x0120 && keyData.Length > 0 && MsigPqzEligible(keyData, inner));

    static byte[] PqzKeyHashOf(byte[] pqzKey) =>
        Schemes[0].Lengths.Contains(pqzKey.Length) ? KeyHashOf(0x0142, pqzKey)! : throw new UAException("UAKeyData", "PQZ key length");

    static readonly byte[] EmptyHash = Keccak256();

    /// <summary>Proof hash from the proof bytes and / or the hash (absent = 0); both given and different, or <c>keccak256("")</c>, is UAPqzPopHash.</summary>
    static byte[] ProofHashOf(byte[]? pop, byte[]? hash)
    {
        var proof = pop is { Length: > 0 } ? Keccak256(pop) : null;
        if (hash is { Length: 0 }) hash = null; // absent
        if (hash is { Length: not 32 }) throw new UAException("UAPqzPopHash", "hash must be 32 bytes");
        var given = hash is not null && hash.Any(b => b != 0) ? hash : null;
        if (proof is not null && given is not null && !proof.AsSpan().SequenceEqual(given)) throw new UAException("UAPqzPopHash", "mismatch");
        var h = proof ?? given ?? new byte[32];
        return h.AsSpan().SequenceEqual(EmptyHash) ? throw new UAException("UAPqzPopHash", "empty proof") : h;
    }

    /// <summary>The portable PoP of a registration as <see cref="HolderPopMessage"/> returns it: <c>KemRecordHash</c> = hashStruct(UAKemRecord)
    /// (the zero record's when none), <c>PortableRecordDigest</c> / <c>RegistrationDigest</c> the typed records; <c>MemberDigest</c> is
    /// set for an <c>msig</c> only (what a derived member signs; a native member signs <c>RegistrationDigest</c> itself, TS-D4).</summary>
    public sealed record HolderPop(byte[] PqzKeyHash, byte[] PqzPopHash, byte[] KemRecordHash, byte[] PortableRecordDigest,
        byte[] RegistrationDigest, byte[] Message, byte[]? MemberDigest);

    /// <summary>The portable PoP message of a registration (UA-8 P1, P2). Attributes: <paramref name="pqzKey"/> with its proof
    /// <paramref name="pqzPop"/> (or only its hash; a relayer may hold only that) and the initial KEM key <paramref name="kemPk"/>
    /// (its record is always version 0, owner 2026-10-31); null / empty = absent.
    /// Only holders may carry them (UAPqzHolder: an <c>msig</c> needs <paramref name="keyData"/> to show it is PQ-eligible; UAKemHolder: a single PQ kind only, never an <c>msig</c>);
    /// a PQZ key always comes with its proof hash and only with it (UAPqzPopHash).</summary>
    public static HolderPop HolderPopMessage(ushort kind, byte[] ua, byte[] keyData, byte[]? pqzKey = null, byte[]? pqzPop = null,
        byte[]? pqzPopHash = null, byte[]? kemPk = null, Func<byte[], byte[]?>? inner = null)
    {
        if (pqzKey is { Length: 0 }) pqzKey = null;
        var kem = kemPk is { Length: > 0 } ? kemPk : null; // null / [] = absent
        if (pqzKey is not null && !Holds(kind, keyData, inner)) throw new UAException("UAPqzHolder", $"0x{kind:x4} may not hold a PQZ key");
        if (kem is not null && !IsKemHolder(kind)) throw new UAException("UAKemHolder", $"0x{kind:x4} may not hold a KEM key");
        var popHash = ProofHashOf(pqzPop, pqzPopHash);
        if ((pqzKey is not null) != popHash.Any(b => b != 0)) throw new UAException("UAPqzPopHash", "key and proof hash go together");
        var keyHash = pqzKey is null ? new byte[32] : PqzKeyHashOf(pqzKey);
        var kemHash = KemRecordHash(ua, 0, kem ?? []);
        var reg = RegistrationDigest(ua, kind, keyHash, kemHash, popHash);
        var msg = UAMessage(kind, PopV2Tag, reg);
        return new(keyHash, popHash, kemHash, PortableRecordDigest(ua, kind, keyHash, kemHash), reg, msg, kind == 0x0120 ? MemberDigest(ua, msg) : null);
    }

    /// <summary>The typed <c>UAPqzKey{ua, pqzKeyHash}</c>: what a later PQZ key's R_REG proves over (no proof hash: no cycle).</summary>
    public static byte[] PqzKeyDigest(byte[] ua, byte[] pqzKeyHash) => Typed(HashStruct("UAPqzKey", ua, pqzKeyHash));

    /// <summary>The typed <c>UAPqzKeyRecord{UAPqzKey{ua, pqzKeyHash}, pqzPopHash}</c>: what <c>setPqzKey</c>'s signature signs under
    /// <c>UAMessage(kind, PURPOSE_PQZ_KEY, ·)</c> (and a native msig member signs itself, TS-D4).</summary>
    public static byte[] PqzKeyRecordDigest(byte[] ua, byte[] pqzKeyHash, byte[] pqzPopHash) =>
        Typed(HashStruct("UAPqzKeyRecord", HashStruct("UAPqzKey", ua, pqzKeyHash), pqzPopHash));

    /// <summary>The typed <c>UAMembership{ua, member}</c>: what <c>member</c> signs to accept its slot in the msig <c>ua</c> (CTR-UA-0037):
    /// a native member this digest itself, a derived member <c>MemberDigest(ua, UAMessage(MSIG, PURPOSE_MEMBERSHIP, ·))</c> under
    /// <c>member</c>.</summary>
    public static byte[] MembershipDigest(byte[] ua, byte[] member) => Typed(HashStruct("UAMembership", ua, member));

    /// <summary>The PQZ key record of <c>setPqzKey</c> (ruling A1-I1): <c>Message</c> is what the UA signs, <c>PqzRegMessage</c> what the key's R_REG proves over.</summary>
    public sealed record PqzKeyRecord(byte[] PqzKeyHash, byte[] PqzPopHash, byte[] PqzKeyDigest, byte[] RecordDigest, byte[] Message,
        byte[] PqzRegMessage, byte[]? MemberDigest);

    /// <summary>The signed, portable, write-once PQZ key record: accepted only by a registration without a PQZ key
    /// (<paramref name="alreadySet"/> = it has one: UAPqzKeySet). Holder rules of <see cref="HolderPopMessage"/>; the key and its proof hash are both required.
    /// Check order: UAPqzHolder, UAPqzKeySet, then UAKeyData / UAPqzPopHash.</summary>
    public static PqzKeyRecord PqzKeyRecordMessage(ushort kind, byte[] ua, byte[] keyData, byte[] pqzKey, byte[]? pqzPop = null,
        byte[]? pqzPopHash = null, bool alreadySet = false, Func<byte[], byte[]?>? inner = null)
    {
        if (!Holds(kind, keyData, inner)) throw new UAException("UAPqzHolder", $"0x{kind:x4} may not hold a PQZ key");
        if (alreadySet) throw new UAException("UAPqzKeySet");
        var keyHash = PqzKeyHashOf(pqzKey);
        var popHash = ProofHashOf(pqzPop, pqzPopHash);
        if (popHash.All(b => b == 0)) throw new UAException("UAPqzPopHash", "required");
        var keyDigest = PqzKeyDigest(ua, keyHash);
        var recordDigest = PqzKeyRecordDigest(ua, keyHash, popHash);
        var tag = PurposeTag("pqz-key");
        var msg = UAMessage(kind, tag, recordDigest);
        return new(keyHash, popHash, keyDigest, recordDigest, msg, UAMessage(0x0142, tag, keyDigest), kind == 0x0120 ? MemberDigest(ua, msg) : null);
    }

    /// <summary>Group 3g: the typed <c>UAPqzKeyVersion{ua, version, pqzKeyHash}</c>, what version v &gt;= 1's R_REG proves over.</summary>
    public static byte[] PqzKeyVersionDigest(byte[] ua, ulong version, byte[] pqzKeyHash) => Typed(HashStruct("UAPqzKeyVersion", ua, Word(version), pqzKeyHash));

    /// <summary>Group 3g: the typed <c>UAPqzKeyVersionRecord{UAPqzKeyVersion{ua, version, pqzKeyHash}, pqzPopHash}</c>, what the UA signs for
    /// version v &gt;= 1 under <c>UAMessage(kind, PURPOSE_PQZ_KEY, ·)</c>.</summary>
    public static byte[] PqzKeyVersionRecordDigest(byte[] ua, ulong version, byte[] pqzKeyHash, byte[] pqzPopHash) =>
        Typed(HashStruct("UAPqzKeyVersionRecord", HashStruct("UAPqzKeyVersion", ua, Word(version), pqzKeyHash), pqzPopHash));

    /// <summary>PQZ key version v &gt;= 1 of <c>setPqzKey(ua, version, ...)</c>: <c>Message</c> is what the UA signs, <c>PqzRegMessage</c> what the key's R_REG proves over.</summary>
    public sealed record PqzKeyVersionRecord(byte[] PqzKeyHash, byte[] PqzPopHash, byte[] VersionDigest, byte[] RecordDigest, byte[] Message,
        byte[] PqzRegMessage, byte[]? MemberDigest);

    /// <summary>Group 3g (KV-1). <paramref name="stored"/>: the UA's stored versions (the chain's <c>pqzKeyAt</c>). Refuses version 0 (UAPqzKeySet: a
    /// new key gets a new version), a version other than latest + 1 or no version 0 (UAPqzKeyVersion), a key a stored version holds (UAKeyInUse).</summary>
    public static PqzKeyVersionRecord PqzKeyVersionRecordMessage(ushort kind, byte[] ua, byte[] keyData, ulong version, byte[] pqzKey, byte[]? pqzPop = null,
        byte[]? pqzPopHash = null, IReadOnlyList<(ulong Version, byte[] PqzKeyHash)>? stored = null, Func<byte[], byte[]?>? inner = null)
    {
        if (!Holds(kind, keyData, inner)) throw new UAException("UAPqzHolder", $"0x{kind:x4} may not hold a PQZ key");
        if (version == 0) throw new UAException("UAPqzKeySet", "version 0 is write-once: a new key gets a new version");
        stored ??= [];
        if (!stored.Any(s => s.Version == 0) || version != stored.Max(s => s.Version) + 1) throw new UAException("UAPqzKeyVersion", version.ToString());
        var keyHash = PqzKeyHashOf(pqzKey);
        if (stored.Any(s => s.PqzKeyHash.SequenceEqual(keyHash))) throw new UAException("UAKeyInUse", "a stored version holds this key");
        var popHash = ProofHashOf(pqzPop, pqzPopHash);
        if (popHash.All(b => b == 0)) throw new UAException("UAPqzPopHash", "required");
        var versionDigest = PqzKeyVersionDigest(ua, version, keyHash);
        var recordDigest = PqzKeyVersionRecordDigest(ua, version, keyHash, popHash);
        var tag = PurposeTag("pqz-key");
        var msg = UAMessage(kind, tag, recordDigest);
        return new(keyHash, popHash, versionDigest, recordDigest, msg, UAMessage(0x0142, tag, versionDigest), kind == 0x0120 ? MemberDigest(ua, msg) : null);
    }

    /// <summary>The message R_REG proves over: <c>UAMessage(0x0142, POP_V2, PortableRecordDigest(ua, kind, keyHash(0x0142, pqzKey),
    /// kemRecordHash))</c>, <paramref name="kind"/> the registering kind (TS-D3); <paramref name="kemPk"/> the register KEM key (version 0), null / empty = none.</summary>
    public static byte[] PqzRegMessage(ushort kind, byte[] ua, byte[] pqzKey, byte[]? kemPk = null)
    {
        var kemHash = KemRecordHash(ua, 0, kemPk ?? []);
        return UAMessage(0x0142, PopV2Tag, PortableRecordDigest(ua, kind, PqzKeyHashOf(pqzKey), kemHash));
    }

    /// <summary>True when the classical members of an msig weigh less than its threshold (CTR-PQZ-0012): a member is PQ if its kind is in
    /// 0x0130-0x0135, or it is an msig that is PQ-eligible itself. <paramref name="inner"/>: an msig member's key data by its id, the record's;
    /// none, or an inner that holds an msig (two levels only), is UAMemberUnknown: the key data alone does not show it.</summary>
    public static bool MsigPqzEligible(byte[] keyData, Func<byte[], byte[]?>? inner = null)
    {
        var d = keyData;
        if (d.Length < 4 || d.Length != 4 + 36 * ((d[2] << 8) | d[3])) throw new UAException("UAKeyData", "length");
        var classical = 0;
        for (var o = 4; o < d.Length; o += 36)
        {
            var k = (d[o] << 8) | d[o + 1];
            var pq = k == 0x0120
                ? MsigPqzEligible(inner?.Invoke(d[(o + 2)..(o + 34)]) ?? throw new UAException("UAMemberUnknown", "0x" + Convert.ToHexStringLower(d[(o + 2)..(o + 34)])))
                : k is >= 0x0130 and <= 0x0135;
            if (!pq) classical += (d[o + 34] << 8) | d[o + 35];
        }
        return classical < ((d[0] << 8) | d[1]);
    }

    /// <summary>The registry's EIP-712 domain ("SCaaS UARegistry", "&lt;generation&gt;", chainId, registry, salt = chainUid).</summary>
    public sealed record Domain(uint Generation, ulong ChainId, byte[] Registry, byte[] ChainUid);

    public static byte[] UAAuthDomainSeparator(Domain d) =>
        Keccak256(Keccak256(Utf8(DomainType)), Keccak256(Utf8(RegistryName)),
            Keccak256(Utf8(d.Generation.ToString(CultureInfo.InvariantCulture))), Word(d.ChainId), AddressWord(d.Registry),
            Sized(d.ChainUid, 32, "chainUid"));

    /// <summary>POP_V2, KEM, PQZ_KEY, MEMBERSHIP. Under these, and under the portable record purposes this predicate does not
    /// list (ua-rs <c>portable_record_purposes</c>, clientkeys <c>PORTABLE_RECORD_TAGS</c>: pqz-scoped-key and payment-kem,
    /// ZAP-0054's payment KEM record and payment request) and under msig-update, a code-less native msig member signs the
    /// record's typed digest itself (<c>eth_signTypedData_v4</c>, 65-byte r ‖ s ‖ v; a contract member answers ERC-1271 over
    /// it; TS-D4). <c>false</c> here alone does not mean UAAuth.</summary>
    public static bool IsPortablePurpose(byte[] tag) =>
        new[] { PopV2Tag, PurposeTag("kem"), PurposeTag("pqz-key"), PurposeTag("membership") }.Any(t => t.AsSpan().SequenceEqual(tag));

    /// <summary>EIP-712 digest of <c>UAAuth(ua, purpose, digest)</c>: what native signers behind the registry sign, except that
    /// under the portable purposes (<see cref="IsPortablePurpose"/>, and the portable record purposes it does not list:
    /// pqz-scoped-key, payment-kem, and msig-update) a code-less native msig member signs the record's typed digest instead
    /// (CTR-MTX-0014, TS-D4).</summary>
    public static byte[] UAAuthDigest(Domain d, byte[] ua, byte[] purpose, byte[] digest) =>
        Keccak256(new byte[] { 0x19, 0x01 }, UAAuthDomainSeparator(d),
            Keccak256(Keccak256(Utf8(UAAuthType)), Sized(ua, 32, "ua"), Sized(purpose, 32, "purposeTag"), Sized(digest, 32, "digest")));

    /// <summary><c>md_I = MemberDigest(I, UAMessage(MSIG, member, md_U))</c>: what the members of the inner msig sign for its slot in an outer whose
    /// member digest is <paramref name="md"/>, purpose member whatever the outer's.</summary>
    public static byte[] InnerDigest(byte[] inner, byte[] md) => MemberDigest(inner, UAMessage(0x0120, PurposeTag("member"), md));

    public static byte[] MemberDigest(byte[] structureUa, byte[] uaMsg) =>
        Keccak256(Sized(structureUa, 32, "structureUa"), Sized(uaMsg, 32, "uaMsg"));

    [GeneratedRegex(@"\A0x([0-9a-fA-F]{40}|[0-9a-fA-F]{64})\z")]
    private static partial Regex IdPattern();

    /// <summary>Lower-case hex; a 32-byte id with the top 96 bits zero is written as its 20-byte native id (CTR-UA-0003).</summary>
    public static string CanonicalId(string text)
    {
        var m = IdPattern().Match(text);
        if (!m.Success) throw new UAException("UAIdFormat", text);
        var h = m.Groups[1].Value.ToLowerInvariant();
        return "0x" + (h.Length == 64 && h.StartsWith(new string('0', 24), StringComparison.Ordinal) ? h[24..] : h);
    }

    [GeneratedRegex(@"\A0x([0-9a-fA-F]{64})\z")]
    private static partial Regex Id32Pattern();

    /// <summary>How a client shows a bytes32 id before the user signs (ua-mtx-merge spec §6, MD-9): the EIP-55 address of an id in
    /// the native space (top 96 bits zero, CTR-UA-0003), else the URN <c>urn:scaas:ua:v1:&lt;kind name&gt;:&lt;hex32&gt;</c>
    /// (NET-ALL-0021) under <paramref name="kind"/>, the id's registry kind (0 = none known: refused, never an address).
    /// <paramref name="id"/> is <c>0x</c> + 64 hex digits.</summary>
    public static string IdDisplay(string id, ushort kind)
    {
        var m = Id32Pattern().Match(id);
        if (!m.Success) throw new UAException("UAIdFormat", id);
        var h = m.Groups[1].Value.ToLowerInvariant();
        if (h.StartsWith(new string('0', 24), StringComparison.Ordinal))
        {
            var a = h[24..].ToCharArray();
            var d = Keccak256(Encoding.ASCII.GetBytes(a));
            for (var i = 0; i < a.Length; i++)
                if (((d[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 0xf) >= 8) a[i] = char.ToUpperInvariant(a[i]);
            return "0x" + new string(a);
        }
        var k = KindInfo(kind);
        if (k.Native) throw new UAException("UAKindNotDerived", k.Name);
        return $"urn:scaas:ua:v1:{k.Name}:{h}";
    }

    /// <summary><c>u16 threshold ‖ u16 count ‖ count × (u16 kind ‖ bytes32 id ‖ u16 weight)</c>.</summary>
    public static byte[] EncodeMsig(ushort threshold, IReadOnlyList<(ushort Kind, byte[] Id, ushort Weight)> members)
    {
        var o = new List<byte> { (byte)(threshold >> 8), (byte)threshold, (byte)(members.Count >> 8), (byte)members.Count };
        foreach (var (kind, id, weight) in members)
        {
            o.Add((byte)(kind >> 8));
            o.Add((byte)kind);
            o.AddRange(Sized(id, 32, "member id"));
            o.Add((byte)(weight >> 8));
            o.Add((byte)weight);
        }
        return [.. o];
    }
}
