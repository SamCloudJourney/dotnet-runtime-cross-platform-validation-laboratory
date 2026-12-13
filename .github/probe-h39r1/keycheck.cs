// H39 R1 — inert capability check (file-based app, shipped runtime).
// Reads the browser-tools key pair documents the SDK wrote into the project's intermediate
// output, verifies the private key derives to the pinned public key, and decrypts an
// RSA-OAEP-SHA256 ciphertext that the browser would produce for the provider handshake.
// Prints markers only; never prints key material.
using System.Security.Cryptography;
using System.Text.Json;

var dir = args.Length > 0 ? args[0] : ".";
var privPath = Path.Combine(dir, "browser-tools-key.private.json");
var pubPath = Path.Combine(dir, "browser-tools-key.public.json");

static byte[] B64(JsonElement e, string name)
{
    var s = e.GetProperty(name).GetString() ?? "";
    s = s.Replace('-', '+').Replace('_', '/');
    switch (s.Length % 4)
    {
        case 2: s += "=="; break;
        case 3: s += "="; break;
    }
    return Convert.FromBase64String(s);
}

using var privDoc = JsonDocument.Parse(File.ReadAllBytes(privPath));
using var pubDoc = JsonDocument.Parse(File.ReadAllBytes(pubPath));
var root = privDoc.RootElement;
var p = root.GetProperty("parameters");

var parameters = new RSAParameters
{
    Modulus = B64(p, "modulus"),
    Exponent = B64(p, "exponent"),
    D = B64(p, "d"),
    P = B64(p, "p"),
    Q = B64(p, "q"),
    DP = B64(p, "dp"),
    DQ = B64(p, "dq"),
    InverseQ = B64(p, "inverseQ"),
};

using var rsa = RSA.Create();
rsa.ImportParameters(parameters);
var spki = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
var pinned = pubDoc.RootElement.GetProperty("publicKey").GetString() ?? "";
var recorded = root.GetProperty("publicKey").GetString() ?? "";
Console.WriteLine("H39R1|CAPABILITY_KEY_SIZE=" + rsa.KeySize);
Console.WriteLine("H39R1|CAPABILITY_PRIVATE_PARSED=1");
Console.WriteLine("H39R1|CAPABILITY_DERIVED_EQ_PINNED=" + (spki == pinned ? 1 : 0));
Console.WriteLine("H39R1|CAPABILITY_RECORDED_EQ_PINNED=" + (recorded == pinned ? 1 : 0));

var secret = RandomNumberGenerator.GetBytes(32);
var cipher = rsa.Encrypt(secret, RSAEncryptionPadding.OaepSHA256);
var plain = rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA256);
Console.WriteLine("H39R1|CAPABILITY_OAEP_DECRYPT_OK=" + (plain.AsSpan().SequenceEqual(secret) ? 1 : 0));
