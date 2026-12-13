// H15 r1 — inert loopback probe: CertificateAuthenticationHandler validation-cache key
// stability across a re-entrant second certificate scheme (served 10.0.16 / 11.0.1).
//
// SAFETY: inert, loopback only (127.0.0.1, ephemeral port), synthetic in-process PKI, no external
// targets, no secrets, no customer data, no persistence, no files written.
//
// The app models a multi-tenant certificate-authentication gateway:
//   scheme "A" trusts synthetic root A, scheme "B" trusts synthetic root B.
//   A's OnCertificateValidated callback re-entrantly asks the Authentication service for scheme "B"
//   (documented app pattern: a second, alternative certificate scheme is resolved for the same request).
//   AddCertificateCache() is the documented performance feature.
// Modes (fresh process each, H15_MODE env):
//   off     -> cache ON,  re-entrant callback OFF   (control: no corruption)
//   on      -> cache ON,  re-entrant callback ON    (candidate configuration)
//   nocache -> cache OFF, re-entrant callback ON    (control: cache is the vehicle)
//
// The transport feature is synthesised from a request header (loopback only) because the property under
// test is the handler's validation/caching decision, not the TLS handshake. The handler, the X509 chain
// build, the cache and the authentication pipeline are the shipped product code.

using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Http.Features;

const string CertHeader = "X-H15-Cert";

string mode = Environment.GetEnvironmentVariable("H15_MODE") ?? "off";
bool reentrant = mode == "on";
bool useCache = mode != "nocache";

var stats = new Stats();

var pki = new Pki();
var rootA = pki.MakeCa("H15-Root-A");
var leafA = pki.MakeLeaf(rootA, "tenant-A-user");
var rootB = pki.MakeCa("H15-Root-B");
var leafB = pki.MakeLeaf(rootB, "tenant-B-user");

var builder = WebApplication.CreateBuilder();
builder.WebHost.UseUrls("http://127.0.0.1:0");
builder.Logging.SetMinimumLevel(LogLevel.Warning);

var auth = builder.Services.AddAuthentication();

auth.AddCertificate("A", o =>
{
    o.AllowedCertificateTypes = CertificateTypes.Chained;
    o.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
    o.CustomTrustStore = new X509Certificate2Collection { rootA };
    o.ValidateCertificateUse = false;
    o.RevocationMode = X509RevocationMode.NoCheck;
    o.Events = new CertificateAuthenticationEvents
    {
        OnCertificateValidated = async ctx =>
        {
            stats.AValidate++;
            if (reentrant)
            {
                // The modelled app pattern: scheme A's certificate-validation callback asks the
                // authentication service to resolve the alternative certificate scheme for the
                // same request (linked-account / cross-tenant registration check).
                var other = await ctx.HttpContext.AuthenticateAsync("B");
                stats.ACallbackSawBSuccess = other.Succeeded;
            }
            ctx.Success();
        },
        OnAuthenticationFailed = _ => { stats.AFailed++; return Task.CompletedTask; }
    };
});

auth.AddCertificate("B", o =>
{
    o.AllowedCertificateTypes = CertificateTypes.Chained;
    o.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
    o.CustomTrustStore = new X509Certificate2Collection { rootB };
    o.ValidateCertificateUse = false;
    o.RevocationMode = X509RevocationMode.NoCheck;
    o.Events = new CertificateAuthenticationEvents
    {
        OnCertificateValidated = ctx => { stats.BValidate++; ctx.Success(); return Task.CompletedTask; },
        OnAuthenticationFailed = _ => { stats.BFailed++; return Task.CompletedTask; }
    };
});

if (useCache)
{
    auth.AddCertificateCache();
}

var app = builder.Build();

// Inert transport-feature synthesis: the loopback client names a synthetic certificate in a header so a
// single HTTP listener can exercise both client-certificate identities without a TLS stack in the harness.
app.Use(async (http, next) =>
{
    var header = http.Request.Headers[CertHeader].ToString();
    if (!string.IsNullOrEmpty(header))
    {
        http.Request.Scheme = "https";
        var cert = new X509Certificate2(Convert.FromBase64String(header));
        http.Features.Set<ITlsConnectionFeature>(new SyntheticTlsFeature(cert));
    }
    await next(http);
});

app.UseAuthentication();

app.MapGet("/a", (HttpContext ctx) => ProbeAsync(ctx, "A"));
app.MapGet("/b", (HttpContext ctx) => ProbeAsync(ctx, "B"));
app.MapGet("/stats", (HttpContext ctx) => ctx.Response.WriteAsync(stats.Line(mode, useCache, reentrant)));

await app.StartAsync();
var baseAddress = app.Urls.First();

Console.WriteLine("=========== H15 CERTCACHE REENTRANT PROBE ===========");
Console.WriteLine($"ENV mode={mode} cache={useCache} reentrant={reentrant}");
Console.WriteLine($"ENV runtime={Environment.Version} framework={RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture}");
Console.WriteLine($"ENV base={baseAddress}");
var certAsm = typeof(CertificateAuthenticationOptions).Assembly;
Console.WriteLine($"ENV cert_assembly={certAsm.GetName().Name} version={certAsm.GetName().Version} info={certAsm.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false).OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion}");
Console.WriteLine($"ENV aspnetcore_shared={Path.GetFileName(Path.GetDirectoryName(typeof(Microsoft.AspNetCore.Builder.WebApplication).Assembly.Location))}");
Console.WriteLine($"ENV rootA={rootA.Subject} leafA={leafA.Subject} rootB={rootB.Subject} leafB={leafB.Subject}");
Console.WriteLine($"ENV sha256_leafA={leafA.GetCertHashString(HashAlgorithmName.SHA256)}");
Console.WriteLine($"ENV sha256_leafB={leafB.GetCertHashString(HashAlgorithmName.SHA256)}");

var http = new HttpClient { BaseAddress = new Uri(baseAddress) };

string Get(string path, X509Certificate2? cert)
{
    using var req = new HttpRequestMessage(HttpMethod.Get, path);
    if (cert is not null)
    {
        req.Headers.TryAddWithoutValidation(CertHeader, Convert.ToBase64String(cert.RawData));
    }
    using var resp = http.Send(req);
    var body = new StreamReader(resp.Content.ReadAsStream()).ReadToEnd();
    Console.WriteLine($"ARM {(int)resp.StatusCode} {path} cert={(cert?.Subject ?? "-")} body=[{body}]");
    return body;
}

// S1: B must reject A's certificate before any priming (B trusts only root B).
var s1 = Get("/b", leafA);
var s2 = Get("/stats", null);
// S2: A accepts its own certificate; in `on` mode its callback re-enters scheme B for the same request.
var s3 = Get("/a", leafA);
var s4 = Get("/stats", null);
// S3: with the cache on, scheme B's lookup for A's certificate is a cache access. Vulnerable served code
// stores A's result under B's key (slot corrupted by the re-entrant call); fixed code keeps it under A.
var s5 = Get("/b", leafA);
var s6 = Get("/stats", null);
var s7 = Get("/b", leafA);
var s8 = Get("/stats", null);
// S4: legitimate scheme-B certificate must keep working (no availability regression).
var s9 = Get("/b", leafB);
var s10 = Get("/a", leafB);
var s11 = Get("/stats", null);

await app.StopAsync();

bool bAfterPrimeOk = s5.Contains("OK=True");
bool crossSchemeTicket = s5.Contains("SCHEME=A");
bool bAfterPrimePrincipalA = s5.Contains("NAME=tenant-A-user");
bool legitBWorks = s9.Contains("OK=True") && s9.Contains("SCHEME=B");
bool aRejectsB = s10.Contains("OK=False");
bool bUnprimedRejected = s1.Contains("OK=False");

Console.WriteLine($"SUMMARY mode={mode} cache={useCache} reentrant={reentrant} "
    + $"B_X_unprimed_ok={s1.Contains("OK=True")} B_X_afterprime_ok={bAfterPrimeOk} "
    + $"B_X_afterprime_scheme_A={crossSchemeTicket} B_X_afterprime_principal_A={bAfterPrimePrincipalA} "
    + $"B_Y_legit_ok={legitBWorks} A_Y_rejected={aRejectsB} "
    + $"A_callback_saw_B_success={stats.ACallbackSawBSuccess} "
    + $"A_validate={stats.AValidate} A_failed={stats.AFailed} B_validate={stats.BValidate} B_failed={stats.BFailed}");

int exit = 0;
if (!bUnprimedRejected) { Console.WriteLine("SELFTEST B_X_unprimed expected rejection"); exit = 11; }
if (!legitBWorks) { Console.WriteLine("SELFTEST B_Y legit path expected success"); exit = 12; }
if (!aRejectsB) { Console.WriteLine("SELFTEST A must reject root-B certificate"); exit = 13; }
Console.WriteLine(exit == 0 ? "PROBE_EXIT=0" : $"PROBE_EXIT={exit}");
return exit;

static async Task ProbeAsync(HttpContext ctx, string scheme)
{
    var result = await ctx.AuthenticateAsync(scheme);
    ctx.Response.StatusCode = result.Succeeded ? StatusCodes.Status200OK : StatusCodes.Status403Forbidden;
    await ctx.Response.WriteAsync(
        $"AUTH:{scheme} OK={result.Succeeded} SCHEME={result.Ticket?.AuthenticationScheme ?? "-"} "
        + $"NAME={result.Principal?.Identity?.Name ?? "-"} FAIL={result.Failure?.Message ?? "-"}");
}

sealed class Stats
{
    public int AValidate;
    public int AFailed;
    public int BValidate;
    public int BFailed;
    public bool ACallbackSawBSuccess;

    public string Line(string mode, bool cache, bool reentrant) =>
        $"STATS mode={mode} cache={cache} reentrant={reentrant} "
        + $"A_validate={AValidate} A_failed={AFailed} B_validate={BValidate} B_failed={BFailed} "
        + $"A_callback_saw_B_success={ACallbackSawBSuccess}";
}

sealed class SyntheticTlsFeature : ITlsConnectionFeature
{
    private readonly X509Certificate2? _certificate;

    public SyntheticTlsFeature(X509Certificate2? certificate) => _certificate = certificate;

    public X509Certificate2? ClientCertificate { get => _certificate; set { } }

    public Task<X509Certificate2?> GetClientCertificateAsync(CancellationToken cancellationToken) =>
        Task.FromResult(_certificate);
}

sealed class Pki
{
    public X509Certificate2 MakeCa(string name)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    public X509Certificate2 MakeLeaf(X509Certificate2 issuer, string commonName)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false)); // clientAuth
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var serial = new byte[8];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7f;
        var cert = req.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60), serial);
        return cert; // public-only certificate is all the handler needs
    }
}
