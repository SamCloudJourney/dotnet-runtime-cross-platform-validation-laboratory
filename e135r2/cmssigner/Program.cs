using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// usage: cmssigner <unsigned.nupkg> <out.nupkg> <signer.pfx> <pwd> <root.cer>
//                  [<repository.pfx> <repositoryPwd> <v3ServiceIndexUrl>]
//
// Minimal custom CMS signer for the inert E135 R2 probe. It does not use the
// shipped NuGet signer (which refuses time-invalid certificates); it builds the
// NuGet signature content and CMS itself, then appends .signature.p7s in the
// layout NuGet's own writer uses.
string inPkg = args[0], outPkg = args[1], pfx = args[2], pwd = args[3], rootPath = args[4];
bool withRepo = args.Length > 5;
string? repoPfx = withRepo ? args[5] : null;
string? repoPwd = withRepo ? args[6] : null;
string v3url = withRepo ? args[7] : "https://api.nuget.org/v3/index.json";
Console.WriteLine($"SIGN_START_UTC={DateTime.UtcNow:O}");

static X509Certificate2 LoadCert(string pfx, string pwd) =>
    X509CertificateLoader.LoadPkcs12FromFile(pfx, pwd, X509KeyStorageFlags.Exportable);
static X509Certificate2 LoadCertFile(string path) =>
    path.EndsWith(".pem", StringComparison.OrdinalIgnoreCase)
        ? X509Certificate2.CreateFromPemFile(path)
        : X509CertificateLoader.LoadCertificateFromFile(path);

static byte[] DerLen(int len) => len < 0x80 ? new[] { (byte)len }
    : len < 0x100 ? new byte[] { 0x81, (byte)len }
    : new byte[] { 0x82, (byte)(len >> 8), (byte)len };
static byte[] DerSeq(params byte[][] items)
{
    var body = items.SelectMany(x => x).ToArray();
    return new byte[] { 0x30 }.Concat(DerLen(body.Length)).Concat(body).ToArray();
}
static byte[] DerOid(string oid)
{
    var parts = oid.Split('.').Select(long.Parse).ToArray();
    var body = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
    for (int i = 2; i < parts.Length; i++)
    {
        long v = parts[i];
        var tmp = new List<byte> { (byte)(v & 0x7F) };
        v >>= 7;
        while (v > 0) { tmp.Insert(0, (byte)((v & 0x7F) | 0x80)); v >>= 7; }
        body.AddRange(tmp);
    }
    return new byte[] { 0x06 }.Concat(DerLen(body.Count)).Concat(body).ToArray();
}
static byte[] DerOctet(byte[] v) => new byte[] { 0x04 }.Concat(DerLen(v.Length)).Concat(v).ToArray();
static byte[] DerIA5(string s)
{
    var b = Encoding.ASCII.GetBytes(s);
    return new byte[] { 0x16 }.Concat(DerLen(b.Length)).Concat(b).ToArray();
}
static byte[] DerInt(byte[] bigEndian)
{
    int i = 0;
    while (i < bigEndian.Length - 1 && bigEndian[i] == 0) i++;
    var v = bigEndian.Skip(i).ToArray();
    if ((v[0] & 0x80) != 0) v = new byte[] { 0 }.Concat(v).ToArray();
    return new byte[] { 0x02 }.Concat(DerLen(v.Length)).Concat(v).ToArray();
}
static byte[] DerExplicit4(byte[] inner) => new byte[] { 0xA4 }.Concat(DerLen(inner.Length)).Concat(inner).ToArray();

static byte[] CommitmentAttr(bool repository)
{
    var oid = DerOid(repository ? "1.2.840.113549.1.9.16.6.2" : "1.2.840.113549.1.9.16.6.1");
    return DerSeq(oid);
}
static byte[] EssAttr(X509Certificate2 cert)
{
    var alg = DerSeq(DerOid("2.16.840.1.101.3.4.2.1"));
    var hash = DerOctet(SHA256.HashData(cert.RawData));
    var issuer = DerExplicit4(cert.IssuerName.RawData);
    var generalNames = DerSeq(issuer);
    var serialBytes = cert.GetSerialNumber(); // little-endian on .NET
    Array.Reverse(serialBytes);
    var serial = DerInt(serialBytes);
    var issuerSerial = DerSeq(generalNames, serial);
    var essId = DerSeq(alg, hash, issuerSerial);
    return DerSeq(DerSeq(essId)); // SigningCertificateV2 = SEQUENCE { SEQUENCE OF ESSCertIDv2 }
}
static CmsSigner MakeSigner(X509Certificate2 cert, X509Certificate2 root, bool repository, string? v3)
{
    var s = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, cert)
    {
        IncludeOption = X509IncludeOption.None,
        DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
    };
    s.Certificates.Add(root);
    s.Certificates.Add(cert);
    s.SignedAttributes.Add(new Pkcs9SigningTime(DateTime.UtcNow));
    s.SignedAttributes.Add(new CryptographicAttributeObject(
        new Oid("1.2.840.113549.1.9.16.2.16"),
        new AsnEncodedDataCollection(new AsnEncodedData(new Oid("1.2.840.113549.1.9.16.2.16"), CommitmentAttr(repository)))));
    s.SignedAttributes.Add(new CryptographicAttributeObject(
        new Oid("1.2.840.113549.1.9.16.2.47"),
        new AsnEncodedDataCollection(new AsnEncodedData(new Oid("1.2.840.113549.1.9.16.2.47"), EssAttr(cert)))));
    if (repository)
    {
        s.SignedAttributes.Add(new CryptographicAttributeObject(
            new Oid("1.3.6.1.4.1.311.84.2.1.1.1"),
            new AsnEncodedDataCollection(new AsnEncodedData(new Oid("1.3.6.1.4.1.311.84.2.1.1.1"), DerIA5(v3!)))));
    }
    return s;
}

var bytes = File.ReadAllBytes(inPkg);
var hash = SHA256.HashData(bytes);
var content = Encoding.UTF8.GetBytes(
    $"Version:1\n\n2.16.840.1.101.3.4.2.1-Hash:{Convert.ToBase64String(hash)}\n\n");
var cert = LoadCert(pfx, pwd);
var root = LoadCertFile(rootPath);
var cms = new SignedCms(new ContentInfo(content));
cms.ComputeSignature(MakeSigner(cert, root, false, null));
if (withRepo)
{
    var repoCert = LoadCert(repoPfx!, repoPwd!);
    cms.SignerInfos[0].ComputeCounterSignature(MakeSigner(repoCert, root, true, v3url));
}
var sig = cms.Encode();
Console.WriteLine($"CMS_SIGNER_SUBJECT={cert.Subject}");
Console.WriteLine($"CMS_SIGNER_NOTBEFORE={cert.NotBefore:O}");
Console.WriteLine($"CMS_SIGNER_NOTAFTER={cert.NotAfter:O}");
if (withRepo)
{
    Console.WriteLine($"CMS_REPO_COUNTERSIG_COUNT={cms.SignerInfos[0].CounterSignerInfos.Count}");
}

byte[] AppendSignature(byte[] zipBytes, byte[] signature)
{
    int eocd = -1;
    for (int i = zipBytes.Length - 22; i >= 0 && i >= zipBytes.Length - 65557; i--)
        if (zipBytes[i] == 0x50 && zipBytes[i + 1] == 0x4B && zipBytes[i + 2] == 0x05 && zipBytes[i + 3] == 0x06) { eocd = i; break; }
    if (eocd < 0) throw new Exception("EOCD not found");
    ushort entries = BinaryPrimitives.ReadUInt16LittleEndian(zipBytes.AsSpan(eocd + 10));
    uint cdSize = BinaryPrimitives.ReadUInt32LittleEndian(zipBytes.AsSpan(eocd + 12));
    uint cdOffset = BinaryPrimitives.ReadUInt32LittleEndian(zipBytes.AsSpan(eocd + 16));
    if (entries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF) throw new Exception("zip64 unsupported");
    if (cdOffset + cdSize != (uint)eocd) throw new Exception($"unexpected layout cdOffset={cdOffset} cdSize={cdSize} eocd={eocd}");
    string name = ".signature.p7s";
    var nameBytes = Encoding.ASCII.GetBytes(name);
    var crc = Crc32(signature);
    var local = new List<byte>();
    void U16(List<byte> l, ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16LittleEndian(b, v); l.AddRange(b); }
    void U32(List<byte> l, uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, v); l.AddRange(b); }
    local.AddRange(new byte[] { 0x50, 0x4B, 0x03, 0x04 });
    U16(local, 20); U16(local, 0); U16(local, 0); U16(local, 0); U16(local, 0);
    U32(local, crc); U32(local, (uint)signature.Length); U32(local, (uint)signature.Length);
    U16(local, (ushort)nameBytes.Length); U16(local, 0);
    local.AddRange(nameBytes); local.AddRange(signature);

    var central = new List<byte>();
    central.AddRange(new byte[] { 0x50, 0x4B, 0x01, 0x02 });
    U16(central, 20); U16(central, 20); U16(central, 0); U16(central, 0); U16(central, 0); U16(central, 0);
    U32(central, crc); U32(central, (uint)signature.Length); U32(central, (uint)signature.Length);
    U16(central, (ushort)nameBytes.Length); U16(central, 0); U16(central, 0); U16(central, 0); U16(central, 0);
    U32(central, 0); U32(central, cdOffset);
    central.AddRange(nameBytes);

    var outBytes = new List<byte>(zipBytes.Length + local.Count + central.Count);
    outBytes.AddRange(zipBytes.AsSpan(0, (int)cdOffset).ToArray());
    outBytes.AddRange(local);
    outBytes.AddRange(zipBytes.AsSpan((int)cdOffset, (int)cdSize).ToArray());
    outBytes.AddRange(central);
    var eocdBytes = new List<byte>();
    eocdBytes.AddRange(new byte[] { 0x50, 0x4B, 0x05, 0x06 });
    U16(eocdBytes, 0); U16(eocdBytes, 0);
    U16(eocdBytes, (ushort)(entries + 1)); U16(eocdBytes, (ushort)(entries + 1));
    U32(eocdBytes, cdSize + (uint)central.Count);
    U32(eocdBytes, cdOffset + (uint)local.Count);
    U16(eocdBytes, 0);
    outBytes.AddRange(eocdBytes);
    return outBytes.ToArray();
}
static uint Crc32(byte[] data)
{
    uint[] table = new uint[256];
    for (uint i = 0; i < 256; i++)
    {
        uint c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        table[i] = c;
    }
    uint crc = 0xFFFFFFFF;
    foreach (var b in data) crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFF;
}

var signedAt = DateTime.UtcNow;
File.WriteAllBytes(outPkg, AppendSignature(bytes, sig));
Console.WriteLine($"CMS_SIGN_END_UTC={signedAt:O}");
Console.WriteLine($"CMS_AUTHOR_SIGNED_AFTER_NOTAFTER={(signedAt > cert.NotAfter.ToUniversalTime() ? "yes" : "no")}");
if (withRepo)
{
    var repoCheck = LoadCert(repoPfx!, repoPwd!);
    Console.WriteLine($"CMS_REPO_SIGNED_AFTER_NOTAFTER={(signedAt > repoCheck.NotAfter.ToUniversalTime() ? "yes" : "no")}");
}
Console.WriteLine($"CMS_PKG_HASH_B64={Convert.ToBase64String(hash)}");
Console.WriteLine($"CMS_WROTE={outPkg} SIZE={new FileInfo(outPkg).Length}");
