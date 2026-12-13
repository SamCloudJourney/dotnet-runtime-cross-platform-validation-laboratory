// CELL-V16 round-2 escalation probe: realistic multi-tenant "Contoso Portal" MVC app behind a
// stock reverse-proxy chain, used to measure the client-facing consumers of a request-supplied
// X-Forwarded-Prefix -> Request.PathBase (framework URL generation) on shipped runtimes and to
// drive the downstream fleet/takeover/persistence/blast-radius chains from the in-origin script.
//
// Inert and loopback-only: canary credentials/secrets only, no external targets, no real mail,
// no secrets. The attacker-selected authority is a loopback stand-in (127.0.0.1:5399) that only
// records what a hostile origin would receive. The recovery-address "mailbox" is represented by
// the lab journal (an out-of-band delivery stand-in); the user/API-key state directory is a
// file-backed stand-in for a real victim application's database, so that restart/repair
// durability of the *downstream* compromise can be read back honestly.
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using PortalApp;

var builder = WebApplication.CreateBuilder(args);
var port = Environment.GetEnvironmentVariable("PORT") ?? "5311";
var stateDir = Environment.GetEnvironmentVariable("STATE_DIR");
var service = Environment.GetEnvironmentVariable("SERVICE") == "api";
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
builder.Services.AddControllersWithViews();
builder.Services.AddRazorPages();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "portal.auth";
        o.Cookie.SecurePolicy = CookieSecurePolicy.None;
        o.Cookie.SameSite = SameSiteMode.Lax;
        // Persistent auth cookie: the common "stay signed in" portal behaviour, and the
        // shape under which a victim's browser session also survives an app process restart.
        o.Cookie.MaxAge = TimeSpan.FromHours(8);
        o.LoginPath = "/Account/Login";
        o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = 401; return Task.CompletedTask; };
    });

// Realistic deployment persistence: with a state directory the app keeps its data-protection
// keys on disk, so authenticated sessions survive a process restart (the documented
// PersistKeysToFileSystem pattern). Without STATE_DIR the app is ephemeral, exactly like the
// prior packets' minimal probe.
if (!string.IsNullOrEmpty(stateDir))
{
    Directory.CreateDirectory(stateDir);
    builder.Services.AddDataProtection()
        .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(stateDir, "dpkeys")));
}

var app = builder.Build();
PortalStore.Initialize(stateDir);

var trust = Environment.GetEnvironmentVariable("TRUST") ?? "loopback";
var fixMode = Environment.GetEnvironmentVariable("FIX") ?? "";
var replica = Environment.GetEnvironmentVariable("REPLICA") ?? "app-0";

// Round-3 cluster identity: every replica reports which process answered. The load-balancer
// tier (stock nginx upstream) and the edge-cache tier are separate processes; together they
// give the per-hop receipts for the production-shape chain.
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Replica"] = replica;
    await next();
});

// ---------------------------------------------------------------- second service mode
// The API service is a separate process (separate Kestrel instance, separate PID) that
// authenticates machine clients with X-Api-Key and reads the same state directory. It
// stands for the internal downstream service a portal API key is normally used against:
// the attacker mints the key from the victim's in-origin session and then replays it here
// from outside the browser, across the process boundary.
if (service)
{
    app.MapGet("/health", () => Results.Text("ok"));
    app.MapGet("/ids", () => Results.Text(
        $"SERVICE=api Framework={RuntimeInformation.FrameworkDescription} Runtime={Environment.Version} " +
        $"OS={RuntimeInformation.OSDescription} StateDir={(PortalStore.StateDir ?? "(none)")}\n"));
    app.MapGet("/api/v1/whoami", (HttpContext ctx) => ApiService(ctx, ownTenantOnly: true));
    app.MapGet("/api/v1/tenants", (HttpContext ctx) => ApiService(ctx, ownTenantOnly: false));
    app.MapGet("/api/v1/journal", () => Results.Text(PortalStore.JournalText(), "text/plain"));
    Console.WriteLine($"SERVICE_MODE=api PORT={port} STATE_DIR={stateDir ?? "(none)"}");
    app.Run();
    return;
}
// ---------------------------------------------------------------- victim application

if (trust != "none")
{
    var options = new ForwardedHeadersOptions
    {
        ForwardedHeaders = ForwardedHeaders.XForwardedPrefix,
        ForwardLimit = 1,
    };
    options.KnownNetworks.Clear();
    options.KnownProxies.Clear();
    options.KnownProxies.Add(trust == "loopback" ? IPAddress.Loopback : IPAddress.Parse("10.255.255.1"));
    app.UseForwardedHeaders(options);
}

// Consumer-side FIX arm -- two variants measured this round (hardened controls):
//   FIX=naive   the literal public-guidance grammar ("path-absolute ... not beginning with //"):
//               reject a decoded PathBase that begins with "//" only. This is the obvious fix
//               shape; round-3 measures whether it is sufficient against browser URL parsing.
//   FIX=strong  normalise the way a browser URL parser does for special schemes (strip ASCII
//               TAB/LF/CR, treat '\' as '/'), then reject anything whose first two characters
//               are "//" (i.e. an authority-bearing reference). This is the repair this cell
//               argues the vendor fix must implement.
if (fixMode is "naive" or "strong")
{
    var strong = fixMode == "strong";
    app.Use(async (ctx, next) =>
    {
        var pb = ctx.Request.PathBase.Value;
        if (!string.IsNullOrEmpty(pb) && IsAuthorityBearing(pb, strong))
        {
            Console.WriteLine($"FIX_GUARD_REJECTED_PREFIX mode={fixMode} raw={LogSafe(pb)}");
            ctx.Request.PathBase = PathString.Empty;
        }

        await next();
    });
}

// Realistic cache hygiene: authenticated/session-dependent endpoints are no-store, so a
// stock shared cache only stores the public landing/news pages (the carrier this probe uses).
app.Use(async (ctx, next) =>
{
    var p = ctx.Request.Path;
    if (p.StartsWithSegments("/Portal") || p.StartsWithSegments("/Admin") ||
        p.StartsWithSegments("/Account") || p.StartsWithSegments("/whoami") ||
        p.StartsWithSegments("/api") || p.StartsWithSegments("/ids") ||
        p.StartsWithSegments("/headers") || p.StartsWithSegments("/urls") ||
        p.StartsWithSegments("/signin") || p.StartsWithSegments("/go") ||
        p.StartsWithSegments("/health"))
    {
        ctx.Response.Headers.CacheControl = "no-store";
    }

    await next();
});

app.UseAuthentication();
app.UseAuthorization();
app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}");
app.MapRazorPages();

app.MapGet("/health", () => Results.Text("ok"));
app.MapGet("/ids", (HttpContext ctx) => Results.Text(RuntimeIds(ctx, trust, fixMode, replica)));
app.MapGet("/headers", (HttpContext ctx) => Results.Text(HeaderDump(ctx)));

// Lab-only receipt/readback surfaces. In a real victim application this data never leaves
// the server; here they stand in for a triager's database/audit readback of what the chain
// changed (the recovery mailbox is represented by RESET_TOKEN_ISSUED journal lines).
app.MapGet("/api/journal", () => Results.Text(PortalStore.JournalText(), "text/plain"));
app.MapGet("/api/users", () => Results.Text(PortalStore.UsersDump(), "text/plain"));
app.MapGet("/api/keys", () => Results.Text(PortalStore.KeysDump(), "text/plain"));
app.MapGet("/api/tenants", () => Results.Text(PortalStore.TenantsDump(), "text/plain"));
app.MapGet("/api/state", () => Results.Text(PortalStore.StateSummary(), "text/plain"));

// Inert app assets. When PathBase is attacker-controlled these same helper calls are what
// the MVC tag helpers and razor views use, so they appear as attacker-origin URLs in HTML.
app.MapGet("/js/portal.js", () => Results.Text(
    "window.__PORTAL_LEGIT_SCRIPT__ = true;\nconsole.log('contoso-portal-app-script');\n",
    "application/javascript"));
app.MapGet("/css/site.css", () => Results.Text(
    "body{font-family:sans-serif}header{background:#eee}\n", "text/css"));
app.MapGet("/embed", () => Results.Content(
    "<!DOCTYPE html><html><body><p>INERT-APP-ORIGIN-SUPPORT-WIDGET</p></body></html>", "text/html"));

// Inert static assets for the round-3 attribute-sink breadth (<img>, <video poster>, <source>).
app.MapGet("/img/logo.png", () => Results.Bytes(
    new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, "image/png"));
app.MapGet("/img/poster.png", () => Results.Bytes(
    new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, "image/png"));
app.MapGet("/media/clip.mp4", () => Results.Bytes(Array.Empty<byte>(), "video/mp4"));

// Authenticated readback endpoint used by the browser arms: a same-origin fetch from
// attacker-hosted script proves the script runs in the application's origin/session and can
// read the victim's per-user account data (now including tenant + PII canary).
app.MapGet("/whoami", (HttpContext ctx) =>
{
    var name = ctx.User.Identity?.Name;
    if (ctx.User.Identity?.IsAuthenticated != true || name is null)
    {
        return Results.Text("WHOAMI=anonymous");
    }

    var u = PortalStore.Find(name);
    return Results.Text(u is null
        ? $"WHOAMI=authenticated user={name} appSecret=(unknown-user) recoveryEmail=(none) account=(none) role=(none) tenant=(none) pii=(none)"
        : $"WHOAMI=authenticated user={u.Name} appSecret={u.AppSecret} recoveryEmail={u.RecoveryEmail} account={u.AccountNumber} role={u.Role} tenant={u.Tenant} pii={u.PiiCanary}");
});

// Serviced-sibling control (CVE-2026-109476): cookie path derived from the same PathBase
// value is percent-encoded by the shipped CookiePathEscaper fix; observed together with
// the raw URL-generation consumer in the same response.
app.MapGet("/signin", async (HttpContext ctx) =>
{
    var claims = new[] { new Claim(ClaimTypes.Name, PortalStore.VictimName) };
    var id = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(id));
    return Results.Text("SIGNED-IN");
});

app.Run();

// ---------------------------------------------------------------- helpers

static string ApiService(HttpContext ctx, bool ownTenantOnly)
{
    var key = ctx.Request.Headers["X-Api-Key"].ToString();
    var rec = PortalStore.ValidateApiKey(key);
    if (rec is null)
    {
        ctx.Response.StatusCode = 401;
        return "APIKEY_INVALID";
    }

    if (ownTenantOnly)
    {
        return $"API_SERVICE_KEY_OK user={rec.User} role={rec.Role} tenant={rec.Tenant}";
    }

    // Data blast radius: an admin key mints from an admin session and reads every tenant's
    // synthetic record set through a different process than the browser session.
    var header = $"API_SERVICE_TENANTS key_user={rec.User} key_role={rec.Role}\n";
    return header + (rec.Role == "admin"
        ? PortalStore.TenantsDump()
        : PortalStore.TenantsDumpForTenant(rec.Tenant));
}

static string RuntimeIds(HttpContext ctx, string trust, string fixMode, string replica)
{
    var aspnet = typeof(HttpContext).Assembly;
    var overrides = typeof(ForwardedHeadersMiddleware).Assembly;
    var core = typeof(object).Assembly;
    var p = new StringBuilder();
    p.AppendLine($"Framework={RuntimeInformation.FrameworkDescription}");
    p.AppendLine($"EnvironmentVersion={Environment.Version}");
    p.AppendLine($"AspNetCoreAssembly={aspnet.GetName().Name} version={aspnet.GetName().Version} location={aspnet.Location}");
    p.AppendLine($"HttpOverridesAssembly={overrides.GetName().Name} version={overrides.GetName().Version}");
    p.AppendLine($"RuntimeCoreAssembly={core.GetName().Version} location={core.Location}");
    p.AppendLine($"OS={RuntimeInformation.OSDescription}");
    p.AppendLine($"OSArch={RuntimeInformation.OSArchitecture} ProcessArch={RuntimeInformation.ProcessArchitecture}");
    p.AppendLine($"Trust={trust}");
    p.AppendLine($"FixGuard={(string.IsNullOrEmpty(fixMode) ? "(none)" : fixMode)}");
    p.AppendLine($"Replica={replica}");
    p.AppendLine($"PathBaseForThisRequest={(ctx.Request.PathBase.HasValue ? ctx.Request.PathBase.Value : "(empty)")}");
    p.AppendLine($"StateDir={PortalStore.StateDir ?? "(none)"}");
    return p.ToString();
}

// ---------------------------------------------------------------- FIX guard helpers
// The two consumer-side fix variants measured this round. `strong` normalises the way a
// browser URL parser does for special schemes before the grammar check; `naive` is the
// literal "does the decoded value begin with //" check that the public class guidance
// suggests (the same check an obvious product fix would add).
static bool IsAuthorityBearing(string pathBase, bool strong)
{
    var value = pathBase;
    if (strong)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (c is '\t' or '\n' or '\r')
            {
                continue; // browsers strip ASCII tab/newline/CR anywhere in a URL
            }
            sb.Append(c == '\\' ? '/' : c); // browsers treat '\' as '/' for special schemes
        }
        value = sb.ToString();
    }
    // naive: the literal public-guidance "not beginning with //" grammar check.
    // strong: after browser normalisation (backslash -> slash, TAB/LF/CR stripped).
    return value.StartsWith("//", StringComparison.Ordinal);
}

static string LogSafe(string value)
{
    var sb = new StringBuilder(value.Length);
    foreach (var c in value)
    {
        if (c < 0x20 || c == 0x7F)
        {
            sb.Append("\\u").Append(((int)c).ToString("x4"));
        }
        else
        {
            sb.Append(c);
        }
    }
    return sb.ToString();
}

static string HeaderDump(HttpContext ctx)
{
    var p = new StringBuilder();
    foreach (var name in new[]
             {
                 "X-Forwarded-Prefix", "X-Original-Prefix", "Host", "X-Forwarded-Host",
                 "X-Forwarded-Proto", "X-Forwarded-For", "X-Api-Key",
             })
    {
        var v = ctx.Request.Headers[name].ToString();
        p.AppendLine($"{name}={(string.IsNullOrEmpty(v) ? "(absent)" : v)}");
    }

    p.AppendLine($"PathBase={(ctx.Request.PathBase.HasValue ? ctx.Request.PathBase.Value : "(empty)")}");
    p.AppendLine($"Path={ctx.Request.Path.Value}");
    p.AppendLine($"RemoteIp={ctx.Connection.RemoteIpAddress}");
    p.AppendLine($"Runtime={Environment.Version}");
    return p.ToString();
}

namespace PortalApp
{
    public sealed class PortalUser
    {
        public required string Name { get; init; }
        public required string Password { get; set; }
        public required string RecoveryEmail { get; set; }
        public required string AccountNumber { get; init; }
        public required string AppSecret { get; init; }
        public required string Role { get; init; }
        public required string DisplayName { get; set; }
        public required string Tenant { get; init; }
        public required string PiiCanary { get; init; }
    }

    public sealed class ApiKeyRecord
    {
        public required string User { get; init; }
        public required string Role { get; init; }
        public required string Tenant { get; init; }
        public required string CreatedUtc { get; init; }
    }

    // Canary store. In-memory by default (prior cells' shape). With STATE_DIR the store is
    // file-backed so restart/repair durability of the *downstream* compromise can be measured
    // and read back; this is the victim application's data layer, not the framework.
    public static class PortalStore
    {
        public const string VictimName = "victim";
        public const string AuditorName = "auditor";
        public const string OperatorName = "operator";
        public const string AdminName = "admin";
        public const string AnalystName = "analyst";
        public const string DbaName = "dba";
        public const string CanaryPassword = "INERT-CANARY-PASSWORD-123";
        public const string AuditorPassword = "INERT-CANARY-PASSWORD-456";
        public const string OperatorPassword = "INERT-CANARY-PASSWORD-OPER";
        public const string AdminPassword = "INERT-CANARY-PASSWORD-ADM";
        public const string AnalystPassword = "INERT-CANARY-PASSWORD-ANA";
        public const string DbaPassword = "INERT-CANARY-PASSWORD-DBA";
        public const string AppSecret = "INERT-CANARY-APP-SECRET-8f21c";
        public const string AttackerControlledEmail = "attacker@inert.example";

        private static readonly object Sync = new();
        private static readonly Dictionary<string, PortalUser> Users = new(StringComparer.OrdinalIgnoreCase);
        private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = false };
        public static string? StateDir { get; private set; }
        private static string UsersFile => Path.Combine(StateDir!, "users.state.json");
        private static string KeysDir => Path.Combine(StateDir!, "apikeys");
        private static string JournalFile => Path.Combine(StateDir!, "journal.log");
        private static readonly List<string> JournalLines = new();
        private static DateTime _usersFileStamp = DateTime.MinValue;
        private static long _usersFileLen = -1;
        private static string ResetTokensDir => Path.Combine(StateDir!, "resettokens");

        public static void Initialize(string? stateDir)
        {
            StateDir = string.IsNullOrEmpty(stateDir) ? null : stateDir;
            lock (Sync)
            {
                Users.Clear();
                if (StateDir is not null)
                {
                    Directory.CreateDirectory(StateDir);
                    Directory.CreateDirectory(KeysDir);
                    if (File.Exists(UsersFile))
                    {
                        try
                        {
                            var loaded = JsonSerializer.Deserialize<Dictionary<string, PortalUser>>(
                                File.ReadAllText(UsersFile), JsonOpts);
                            if (loaded is not null)
                            {
                                foreach (var kv in loaded) Users[kv.Key] = kv.Value;
                                Console.WriteLine($"STATE_LOADED_USERS file={UsersFile} count={Users.Count}");
                            }
                        }
                        catch (Exception e)
                        {
                            Console.WriteLine($"STATE_LOAD_ERROR file={UsersFile} error={e.Message}");
                        }
                    }
                }

                if (Users.Count == 0)
                {
                    SeedDefaults();
                    SaveUsersLocked();
                    Console.WriteLine("STATE_SEEDED_DEFAULTS");
                }

                Console.WriteLine($"STATE_DIR={StateDir ?? "(none)"} users={Users.Count} keys={KeysDumpLocked().Split('\n').Length - 1}");
            }
        }

        private static void SeedDefaults()
        {
            Users[VictimName] = new PortalUser
            {
                Name = VictimName,
                Password = CanaryPassword,
                RecoveryEmail = "victim@contoso.invalid",
                AccountNumber = "ACME-ACCT-8801",
                AppSecret = AppSecret,
                Role = "member",
                DisplayName = "Victim User",
                Tenant = "TENANT-A",
                PiiCanary = "INERT-PII-VICTIM-0001",
            };
            Users[AuditorName] = new PortalUser
            {
                Name = AuditorName,
                Password = AuditorPassword,
                RecoveryEmail = "auditor@contoso.invalid",
                AccountNumber = "ACME-ACCT-9902",
                AppSecret = "INERT-CANARY-AUDITOR-SECRET-a7d3e",
                Role = "auditor",
                DisplayName = "Auditor User",
                Tenant = "TENANT-A",
                PiiCanary = "INERT-PII-AUDITOR-0002",
            };
            Users[OperatorName] = new PortalUser
            {
                Name = OperatorName,
                Password = OperatorPassword,
                RecoveryEmail = "operator@contoso.invalid",
                AccountNumber = "ACME-ACCT-7703",
                AppSecret = "INERT-CANARY-OPERATOR-SECRET-b1e9f",
                Role = "operator",
                DisplayName = "Operator User",
                Tenant = "TENANT-B",
                PiiCanary = "INERT-PII-OPERATOR-0003",
            };
            Users[AdminName] = new PortalUser
            {
                Name = AdminName,
                Password = AdminPassword,
                RecoveryEmail = "admin@contoso.invalid",
                AccountNumber = "ACME-ACCT-0001",
                AppSecret = "INERT-CANARY-ADMIN-SECRET-c4a2b",
                Role = "admin",
                DisplayName = "Portal Administrator",
                Tenant = "TENANT-A",
                PiiCanary = "INERT-PII-ADMIN-0004",
            };
            // Round-3 breadth: a third tenant and a second TENANT-B principal, so the same
            // cached carrier is measured against six principals / three tenants.
            Users[AnalystName] = new PortalUser
            {
                Name = AnalystName,
                Password = AnalystPassword,
                RecoveryEmail = "analyst@contoso.invalid",
                AccountNumber = "ACME-ACCT-6602",
                AppSecret = "INERT-CANARY-ANALYST-SECRET-d5e1f",
                Role = "member",
                DisplayName = "Analyst User",
                Tenant = "TENANT-C",
                PiiCanary = "INERT-PII-ANALYST-0005",
            };
            Users[DbaName] = new PortalUser
            {
                Name = DbaName,
                Password = DbaPassword,
                RecoveryEmail = "dba@contoso.invalid",
                AccountNumber = "ACME-ACCT-5512",
                AppSecret = "INERT-CANARY-DBA-SECRET-e6f2a",
                Role = "operator",
                DisplayName = "Database Operator",
                Tenant = "TENANT-B",
                PiiCanary = "INERT-PII-DBA-0006",
            };
        }

        private static void ReloadUsersIfChangedLocked()
        {
            if (StateDir is null) return;
            try
            {
                if (!File.Exists(UsersFile)) return;
                var stamp = File.GetLastWriteTimeUtc(UsersFile);
                var len = new FileInfo(UsersFile).Length;
                if (stamp == _usersFileStamp && len == _usersFileLen) return;
                var loaded = JsonSerializer.Deserialize<Dictionary<string, PortalUser>>(
                    File.ReadAllText(UsersFile), JsonOpts);
                if (loaded is not null)
                {
                    Users.Clear();
                    foreach (var kv in loaded) Users[kv.Key] = kv.Value;
                    _usersFileStamp = stamp;
                    _usersFileLen = len;
                }
            }
            catch (Exception e)
            {
                Console.WriteLine($"STATE_RELOAD_ERROR file={UsersFile} error={e.Message}");
            }
        }

        public static PortalUser? Find(string? name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                return Users.TryGetValue(name, out var u) ? u : null;
            }
        }

        private static void SaveUsersLocked()
        {
            if (StateDir is null) return;
            try
            {
                var json = JsonSerializer.Serialize(Users, JsonOpts);
                var tmp = UsersFile + ".tmp";
                File.WriteAllText(tmp, json);
                File.Move(tmp, UsersFile, overwrite: true);
                _usersFileStamp = File.GetLastWriteTimeUtc(UsersFile);
                _usersFileLen = new FileInfo(UsersFile).Length;
            }
            catch (Exception e)
            {
                Console.WriteLine($"STATE_SAVE_ERROR file={UsersFile} error={e.Message}");
            }
        }

        public static void Journal(string line)
        {
            lock (Sync)
            {
                var stamped = $"{DateTime.UtcNow:O} {line}";
                JournalLines.Add(stamped);
                if (StateDir is not null)
                {
                    try
                    {
                        File.AppendAllText(JournalFile, stamped + "\n");
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine($"JOURNAL_FILE_ERROR error={e.Message}");
                    }
                }

                Console.WriteLine($"SERVER_JOURNAL={stamped}");
            }
        }

        public static string JournalText()
        {
            if (StateDir is not null && File.Exists(JournalFile))
            {
                try
                {
                    return File.ReadAllText(JournalFile);
                }
                catch
                {
                    // fall through to in-memory copy
                }
            }

            lock (Sync)
            {
                return string.Join("\n", JournalLines) + "\n";
            }
        }

        public static string UsersDump()
        {
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                var sb = new StringBuilder();
                foreach (var u in Users.Values)
                {
                    sb.AppendLine($"USER={u.Name} tenant={u.Tenant} role={u.Role} recoveryEmail={u.RecoveryEmail} account={u.AccountNumber} displayName={u.DisplayName} pii={u.PiiCanary}");
                }

                return sb.ToString();
            }
        }

        // Synthetic cross-tenant dataset read back for blast-radius receipts. Canaries only.
        public static string TenantsDump() =>
            "TENANT=TENANT-A org=ACME-CANARY-INDUSTRIES region=eu-west billing=INERT-BILLING-A-7741 pii=INERT-PII-A-0001\n" +
            "TENANT=TENANT-A org=ACME-CANARY-INDUSTRIES region=eu-west contract=INERT-CONTRACT-A-3310\n" +
            "TENANT=TENANT-B org=BOLT-CANARY-LOGISTICS region=us-east billing=INERT-BILLING-B-9927 pii=INERT-PII-B-0002\n" +
            "TENANT=TENANT-B org=BOLT-CANARY-LOGISTICS region=us-east contract=INERT-CONTRACT-B-5518\n" +
            "TENANT=PLATFORM org=CONTOSO-PLATFORM-ADMIN region=global invoice=INERT-INVOICE-PLATFORM-0003\n";

        public static string TenantsDumpForTenant(string tenant)
        {
            var all = TenantsDump().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            var filtered = all.Where(l => l.StartsWith($"TENANT={tenant} ", StringComparison.Ordinal)).ToArray();
            return string.Join("\n", filtered) + "\n";
        }

        public static string KeysDump()
        {
            lock (Sync) return KeysDumpLocked();
        }

        private static string KeysDumpLocked()
        {
            var sb = new StringBuilder();
            if (StateDir is null) return sb.ToString();
            try
            {
                foreach (var f in Directory.EnumerateFiles(KeysDir, "*.json").OrderBy(x => x))
                {
                    var rec = JsonSerializer.Deserialize<ApiKeyRecord>(File.ReadAllText(f), JsonOpts);
                    if (rec is null) continue;
                    sb.AppendLine($"APIKEY file={Path.GetFileName(f)} user={rec.User} role={rec.Role} tenant={rec.Tenant} created={rec.CreatedUtc}");
                }
            }
            catch (Exception e)
            {
                sb.AppendLine($"APIKEY_DUMP_ERROR {e.Message}");
            }

            return sb.ToString();
        }

        public static string StateSummary()
        {
            lock (Sync)
            {
                var sb = new StringBuilder();
                sb.AppendLine($"STATE_DIR={StateDir ?? "(none)"}");
                sb.AppendLine($"USERS={Users.Count}");
                var keys = KeysDumpLocked();
                sb.AppendLine($"APIKEYS={keys.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length}");
                sb.AppendLine($"USERS_FILE={(StateDir is null ? "(none)" : (File.Exists(UsersFile) ? "present" : "absent"))}");
                sb.AppendLine($"JOURNAL_FILE={(StateDir is null ? "(none)" : (File.Exists(JournalFile) ? "present" : "absent"))}");
                sb.AppendLine($"DPKEYS={(StateDir is null || !Directory.Exists(Path.Combine(StateDir, "dpkeys")) ? "absent" : "present")}");
                return sb.ToString();
            }
        }

        public static bool UpdateRecoveryEmail(string name, string email, out string detail)
        {
            detail = "";
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                if (!Users.TryGetValue(name, out var u))
                {
                    detail = $"unknown-user:{name}";
                    return false;
                }

                u.RecoveryEmail = email;
                SaveUsersLocked();
                detail = $"user={u.Name} tenant={u.Tenant} recoveryEmail={u.RecoveryEmail}";
                return true;
            }
        }

        public static string IssueResetToken(string name, out string email)
        {
            email = "";
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                if (!Users.TryGetValue(name, out var u)) return "";
                email = u.RecoveryEmail;
                var token = Guid.NewGuid().ToString("N");
                if (StateDir is not null)
                {
                    // File-backed so the reset works across application replicas behind the
                    // load balancer (a real multi-replica portal uses a shared token table).
                    Directory.CreateDirectory(ResetTokensDir);
                    File.WriteAllText(Path.Combine(ResetTokensDir, token + ".json"),
                        JsonSerializer.Serialize(new Dictionary<string, string> { ["user"] = u.Name }, JsonOpts));
                }
                else
                {
                    ResetTokens[token] = u.Name;
                }
                return token;
            }
        }

        public static bool ConsumeResetToken(string token, string newPassword, out string name)
        {
            name = "";
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                string? user = null;
                if (StateDir is not null)
                {
                    var f = Path.Combine(ResetTokensDir, token + ".json");
                    if (File.Exists(f))
                    {
                        try
                        {
                            var rec = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(f), JsonOpts);
                            user = rec is not null && rec.TryGetValue("user", out var un) ? un : null;
                            File.Delete(f);
                        }
                        catch (Exception e)
                        {
                            Console.WriteLine($"RESET_TOKEN_READ_ERROR token={token} error={e.Message}");
                        }
                    }
                }
                else
                {
                    if (ResetTokens.TryGetValue(token, out var memUser)) { user = memUser; ResetTokens.Remove(token); }
                }
                if (user is null) return false;
                name = user;
                if (!Users.TryGetValue(user, out var u)) return false;
                u.Password = newPassword;
                SaveUsersLocked();
                return true;
            }
        }

        public static readonly Dictionary<string, string> ResetTokens = new(StringComparer.Ordinal);

        public static bool CreateUser(string name, string password, string role, string tenant, out string detail)
        {
            detail = "";
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                if (Users.ContainsKey(name))
                {
                    detail = $"exists:{name}";
                    return false;
                }

                if (role is not ("member" or "auditor" or "operator" or "admin"))
                {
                    detail = $"bad-role:{role}";
                    return false;
                }

                Users[name] = new PortalUser
                {
                    Name = name,
                    Password = password,
                    RecoveryEmail = "svc-canary@contoso.invalid",
                    AccountNumber = "ACME-ACCT-SVC-" + Guid.NewGuid().ToString("N")[..6].ToUpperInvariant(),
                    AppSecret = "INERT-CANARY-BACKDOOR-SECRET-" + Guid.NewGuid().ToString("N")[..6],
                    Role = role,
                    DisplayName = "Service Backup",
                    Tenant = tenant,
                    PiiCanary = "INERT-PII-BACKDOOR-9999",
                };
                SaveUsersLocked();
                detail = $"user={name} role={role} tenant={tenant}";
                return true;
            }
        }

        // Mint an API key for the authenticated user. Key material is inert canary text;
        // a per-key file in the state directory stands in for the victim app's key table.
        public static string MintApiKey(string name, out string detail)
        {
            detail = "";
            lock (Sync)
            {
                ReloadUsersIfChangedLocked();
                if (!Users.TryGetValue(name, out var u)) return "";
                var key = "INERT-APIKEY-" + Guid.NewGuid().ToString("N");
                var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();
                var rec = new ApiKeyRecord
                {
                    User = u.Name,
                    Role = u.Role,
                    Tenant = u.Tenant,
                    CreatedUtc = DateTime.UtcNow.ToString("O"),
                };
                if (StateDir is not null)
                {
                    Directory.CreateDirectory(KeysDir);
                    File.WriteAllText(Path.Combine(KeysDir, sha + ".json"), JsonSerializer.Serialize(rec, JsonOpts));
                }

                detail = $"user={u.Name} role={u.Role} tenant={u.Tenant} key_sha256={sha}";
                return key;
            }
        }

        public static ApiKeyRecord? ValidateApiKey(string key)
        {
            if (string.IsNullOrEmpty(key) || StateDir is null) return null;
            var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();
            var file = Path.Combine(KeysDir, sha + ".json");
            if (!File.Exists(file)) return null;
            try
            {
                return JsonSerializer.Deserialize<ApiKeyRecord>(File.ReadAllText(file), JsonOpts);
            }
            catch
            {
                return null;
            }
        }

        // ---------------------------------------------------------------- CI deploy tokens
        // Round-3 downstream chain: the in-origin script mints a CI deploy token through the
        // app's own authenticated endpoint; the attacker replays it against a separate CI
        // service process (loopback stand-in) that reads this state directory. Scopes model
        // role-based deploy authority (production requires operator/admin).
        private static string CiTokensDir => Path.Combine(StateDir!, "citokens");

        public sealed class CiTokenRecord
        {
            public required string User { get; init; }
            public required string Role { get; init; }
            public required string Tenant { get; init; }
            public required string Scopes { get; init; }
            public required string CreatedUtc { get; init; }
        }

        public static string MintCiToken(string name, out string detail, out string scopes)
        {
            detail = "";
            scopes = "";
            lock (Sync)
            {
                if (!Users.TryGetValue(name, out var u)) return "";
                scopes = u.Role is "admin" or "operator" ? "staging,production" : "staging";
                var token = "INERT-CITOKEN-" + Guid.NewGuid().ToString("N");
                var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
                if (StateDir is not null)
                {
                    Directory.CreateDirectory(CiTokensDir);
                    var rec = new CiTokenRecord
                    {
                        User = u.Name,
                        Role = u.Role,
                        Tenant = u.Tenant,
                        Scopes = scopes,
                        CreatedUtc = DateTime.UtcNow.ToString("O"),
                    };
                    File.WriteAllText(Path.Combine(CiTokensDir, sha + ".json"),
                        JsonSerializer.Serialize(rec, JsonOpts));
                }
                detail = $"user={u.Name} role={u.Role} tenant={u.Tenant} scopes={scopes} sha256={sha}";
                return token;
            }
        }
    }

    // Inert canary alias kept for the probe's existing readback surfaces.
    public static class PortalSecrets
    {
        public const string AppSecret = PortalStore.AppSecret;
        public const string CanaryUser = PortalStore.VictimName;
        public const string CanaryPassword = PortalStore.CanaryPassword;
    }

    // Small helper used by the controllers to validate the simulated out-of-band mail target.
    public static class PortalMail
    {
        public const string AttackerControlledAddress = PortalStore.AttackerControlledEmail;

        private static readonly Regex InertAddress =
            new(@"^[a-z0-9._%+-]+@inert\.example$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static bool IsInertAddress(string? email) =>
            !string.IsNullOrWhiteSpace(email) && InertAddress.IsMatch(email);
    }
}
