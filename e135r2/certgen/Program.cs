using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// usage: certgen <dir> <shortLifetimeSeconds> <pfxPassword>
// shortLifetimeSeconds > 0: the "signer" leaf expires that many seconds from now.
// shortLifetimeSeconds < 0: the "signer" leaf already expired that many seconds ago.
string dir = args[0];
int shortSeconds = int.Parse(args[1]);
string pwd = args[2];
Directory.CreateDirectory(dir);
var now = DateTimeOffset.UtcNow;

static string Fp(X509Certificate2 c) => Convert.ToHexString(c.GetCertHash(HashAlgorithmName.SHA256));
static string Clean(string cn) => cn.Replace(" ", "_");

using var rootKey = RSA.Create(3072);
var rr = new CertificateRequest("CN=E135 R2 Synthetic Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
rr.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
rr.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
using var root = rr.CreateSelfSigned(now.AddDays(-1), now.AddYears(2));
File.WriteAllText(Path.Combine(dir, "root.pem"), root.ExportCertificatePem());
File.WriteAllBytes(Path.Combine(dir, "root.cer"), root.Export(X509ContentType.Cert));

X509Certificate2 Leaf(X509Certificate2 issuer, DateTimeOffset nb, DateTimeOffset na, string cn)
{
    var k = RSA.Create(3072);
    var r = new CertificateRequest("CN=" + cn, k, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    r.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    r.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    r.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, true));
    var serial = RandomNumberGenerator.GetBytes(16);
    serial[0] &= 0x7F;
    using var pub = r.Create(issuer, nb, na, serial);
    var withKey = pub.CopyWithPrivateKey(k);
    File.WriteAllBytes(Path.Combine(dir, Clean(cn) + ".pfx"), withKey.Export(X509ContentType.Pfx, pwd));
    k.Dispose();
    return withKey;
}

DateTimeOffset signerNotAfter = now.AddSeconds(shortSeconds);
DateTimeOffset signerNotBefore = shortSeconds < 0 ? signerNotAfter.AddMinutes(-5) : now.AddMinutes(-2);
var signer = Leaf(root, signerNotBefore, signerNotAfter, "signer");
var valid = Leaf(root, now.AddMinutes(-2), now.AddYears(1), "valid");

var lines = new List<string>
{
    $"SIGNER_FP={Fp(signer)}",
    $"VALID_FP={Fp(valid)}",
    $"ROOT_FP={Fp(root)}",
    $"SIGNER_NOTBEFORE={signer.NotBefore.ToUniversalTime():O}",
    $"SIGNER_NOTAFTER={signer.NotAfter.ToUniversalTime():O}",
    $"SIGNER_NOTAFTER_EPOCH={(long)(signer.NotAfter.ToUniversalTime() - DateTime.UnixEpoch).TotalSeconds}",
    $"CERT_CREATED_UTC={now:O}",
};
File.WriteAllLines(Path.Combine(dir, "meta.env"), lines);
foreach (var l in lines) Console.WriteLine(l);
