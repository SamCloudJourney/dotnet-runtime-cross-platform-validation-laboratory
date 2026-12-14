// E144 R3 — inert, synthetic probe for the minimal-API validation error-count decision (ULTRA round 3).
// Same served 11.0.1 bits, the same original arms as R1/R2, plus the R3 instruments:
//   (a) blast2  : continuous N-way hostile/benign load with a realistic 1 s health-probe deadline (n=6 reps)
//   (b) single  : one request of an exact byte size on /v (1 error/element) or /v3 (3 errors/element),
//                 optionally gzip Content-Encoding (--gzip 1) for the UseRequestDecompression arm
//   (c) sustain : low-rate N-stream attacker against a restarted container (streams=3 for the fan-out arm)
//   (d) serve   : H14_DECOMPRESS=1 enables the documented request-decompression opt-in (AddRequestDecompression
//                 + UseRequestDecompression) so the gzip arm is measured, not inferred
// R3 additions (instrumentation only, no change to the /v attack path):
//   - every arm prints BODY| endpoint/items/bytes so element count and error count are separable by construction;
//   - sustain additionally counts connection-refused legit and attacker requests, so downtime is attributable
//     without inference from status codes (R1 S1's 42.41% was all refusals; this names the mechanism).
// Owner-only campaign artifact. Loopback only, bodies generated in-process, no external target, no real data.

using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Validation;

namespace H14Probe;

[ValidatableType]
public sealed class Batch
{
    [Required]
    public string? Tag { get; set; } = "synthetic";

    public Item[] Items { get; set; } = Array.Empty<Item>();
}

[ValidatableType]
public sealed class Item
{
    [Required]
    public string? Name { get; set; }
}

// Escalation DTO: three independent [Required] properties per element => three distinct errors per element,
// each with a unique path (Items[i].A/.B/.C), so the accumulator retains 3x the errors for the same body bytes.
[ValidatableType]
public sealed class MultiItem
{
    [Required]
    public string? A { get; set; }

    [Required]
    public string? B { get; set; }

    [Required]
    public string? C { get; set; }
}

[ValidatableType]
public sealed class MultiBatch
{
    [Required]
    public string? Tag { get; set; } = "synthetic";

    public MultiItem[] Items { get; set; } = Array.Empty<MultiItem>();
}

[ApiController]
public sealed class MvcProbeController : ControllerBase
{
    [HttpPost("/mvc")]
    public IActionResult Post([FromBody] Batch batch) => Ok(new { count = batch.Items?.Length ?? 0 });
}

public static class Program
{
    private static readonly HttpClient Client = new() { Timeout = Timeout.InfiniteTimeSpan };
    private const int ElemBytesSingle = 14;   // {"Name":null}
    private const int ElemBytesMulti = 28;    // {"A":null,"B":null,"C":null}
    private const int Items24 = 24_000_000 / ElemBytesSingle;
    private const int Items4 = 4_000_000 / ElemBytesSingle;

    public static async Task<int> Main(string[] args)
    {
        var mode = args.Length > 0 ? args[0] : "drive";
        if (mode == "serve") { await Serve(args); return 0; }
        if (mode == "identity") { Identity(); return 0; }
        await Drive(args);
        return 0;
    }

    private static string? Arg(string[] a, string name)
    {
        for (var i = 0; i < a.Length - 1; i++) if (a[i] == name) return a[i + 1];
        return null;
    }

    private static int IntArg(string[] a, string name, int dflt) =>
        int.TryParse(Arg(a, name), out var v) ? v : dflt;

    private static double DblArg(string[] a, string name, double dflt) =>
        double.TryParse(Arg(a, name), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : dflt;

    private static string ReadFile(string path)
    {
        try { return File.ReadAllText(path).Trim(); } catch { return "NA"; }
    }

    private static string Sha256(string path)
    {
        try { using var s = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant(); }
        catch { return "NA"; }
    }

    private static void DumpAssembly(Assembly asm, string label)
    {
        Console.WriteLine($"IDENT|{label}|version={asm.GetName().Version}|sha256={Sha256(asm.Location)}|path={asm.Location}");
    }

    private static void Identity()
    {
        Console.WriteLine($"RUNTIME|{System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}|{Environment.Version}|os={Environment.OSVersion.VersionString}|rid={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");
        DumpAssembly(typeof(ValidateContext).Assembly, "Microsoft.Extensions.Validation");
        DumpAssembly(Assembly.Load("Microsoft.AspNetCore.Routing"), "Microsoft.AspNetCore.Routing");
        DumpAssembly(Assembly.Load("Microsoft.AspNetCore.Server.Kestrel.Core"), "Microsoft.AspNetCore.Server.Kestrel.Core");
        var optsType = typeof(ValidationOptions);
        var optProps = string.Join(",", optsType.GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(p => p.Name));
        object opts = Activator.CreateInstance(optsType)!;
        var maxDepth = optsType.GetProperty("MaxDepth")?.GetValue(opts);
        var ctxType = typeof(ValidateContext);
        var ctxProps = string.Join(",", ctxType.GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(p => p.Name));
        var ctxMethods = string.Join(",", ctxType.GetMethods(BindingFlags.Public | BindingFlags.Instance).Where(m => m.DeclaringType == ctxType).Select(m => m.Name).Distinct());
        var errsProp = ctxType.GetProperty("ValidationErrors");
        Console.WriteLine($"CAP_PROBE|maxDepth={maxDepth}|optionsProps={optProps}|contextProps={ctxProps}|contextMethods={ctxMethods}|errorsPropType={errsProp?.PropertyType.FullName}");
        var gi = GC.GetGCMemoryInfo();
        Console.WriteLine($"CGROUP|memory.max={ReadFile("/sys/fs/cgroup/memory.max")}|memory.current={ReadFile("/sys/fs/cgroup/memory.current")}|memory.peak={ReadFile("/sys/fs/cgroup/memory.peak")}|cpu.max={ReadFile("/sys/fs/cgroup/cpu.max")}|self={ReadFile("/proc/self/cgroup")}");
        Console.WriteLine($"BUDGET|totalAvailable={gi.TotalAvailableMemoryBytes}|processorCount={Environment.ProcessorCount}|gcServer={System.Runtime.GCSettings.IsServerGC}|envHeapHardLimit={Environment.GetEnvironmentVariable("DOTNET_GCHeapHardLimit") ?? "unset"}|maxErrors={Environment.GetEnvironmentVariable("H14_MAXERRORS") ?? "unset"}|decompress={Environment.GetEnvironmentVariable("H14_DECOMPRESS") ?? "unset"}");
        Console.WriteLine($"BODIES|single_elem={ElemBytesSingle}|multi_elem={ElemBytesMulti}|items4m={Items4}|items24m={Items24}");
        Console.WriteLine("IDENTITY_DONE");
    }

    private static async Task Serve(string[] args)
    {
        var url = Arg(args, "--url") ?? "http://127.0.0.1:5199";
        var repair = int.TryParse(Environment.GetEnvironmentVariable("H14_MAXERRORS"), out var mr) && mr > 0;
        var decompress = Environment.GetEnvironmentVariable("H14_DECOMPRESS") == "1";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(o => { o.SingleLine = true; o.TimestampFormat = "HH:mm:ss.fff "; });
        builder.WebHost.UseUrls(url);
        builder.Services.AddControllers().AddApplicationPart(typeof(MvcProbeController).Assembly);
        builder.Services.AddValidation();
        // Documented app opt-in for compressed request bodies: AddRequestDecompression + UseRequestDecompression.
        // The middleware enforces the Kestrel body-size limit on the DECOMPRESSED stream (SizeLimitedStream),
        // so a 24 MB decompressed body from ~25 KB on the wire is still below the 30 MB default.
        if (decompress) builder.Services.AddRequestDecompression();
#if NET11_0_OR_GREATER
        if (repair)
        {
            builder.Services.Configure<ValidationOptions>(o => o.Resolvers.Insert(0, new Esc34CapResolver(mr)));
            Console.WriteLine($"REPAIR|installed|cap={mr}");
        }
#else
        if (repair) Console.WriteLine("REPAIR|unsupported_on_net10_stock_accumulation");
#endif
        var app = builder.Build();
        if (decompress) app.UseRequestDecompression();
        Console.WriteLine($"DECOMPRESS|enabled={decompress.ToString().ToLowerInvariant()}|middleware={(decompress ? "UseRequestDecompression" : "none")}");

        app.Use(async (ctx, next) =>
        {
            if (!ctx.Request.Path.StartsWithSegments("/v"))
            {
                await next();
                return;
            }
            var sw = Stopwatch.StartNew();
            var alloc0 = GC.GetTotalAllocatedBytes(precise: false);
            Exception? ex = null;
            try { await next(); }
            catch (Exception e) { ex = e; throw; }
            finally
            {
                sw.Stop();
                var alloc = GC.GetTotalAllocatedBytes(precise: false) - alloc0;
                var info = GC.GetGCMemoryInfo();
                Console.WriteLine($"SERVED|{ctx.Request.Path}|{ctx.Response.StatusCode}|{sw.ElapsedMilliseconds}ms|alloc={alloc}|heap={info.HeapSizeBytes}|committed={info.TotalCommittedBytes}|ex={ex?.GetType().Name ?? "none"}");
            }
        });

        app.MapGet("/health", () => Results.Text("ok"));
        app.MapPost("/v", ([FromBody] Batch batch) => Results.Ok(new { count = batch.Items?.Length ?? 0, tag = batch.Tag }));
        app.MapPost("/v3", ([FromBody] MultiBatch batch) => Results.Ok(new { count = batch.Items?.Length ?? 0, tag = batch.Tag }));
        app.MapControllers();

        app.Lifetime.ApplicationStarted.Register(() => Console.WriteLine($"SERVER_READY|{url}|{Environment.ProcessId}"));
        await app.RunAsync();
    }

    // ---- repair control (net11 only): cap the accumulator, keep genuine per-field errors ----
#if NET11_0_OR_GREATER
    private sealed class Esc34CapResolver : IValidatableInfoResolver
    {
        private readonly int _max;
        public Esc34CapResolver(int max) => _max = max;
        public bool TryGetValidatableTypeInfo(Type type, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IValidatableTypeInfo? info)
        {
            if (type == typeof(Batch)) { info = new Esc34CapBatchInfo(_max); return true; }
            info = null; return false;
        }
        public bool TryGetValidatableParameterInfo(ParameterInfo parameterInfo, out IValidatableParameterInfo? info) { info = null; return false; }
    }

    private sealed class Esc34CapBatchInfo : IValidatableTypeInfo
    {
        private readonly int _max;
        public Esc34CapBatchInfo(int max) => _max = max;
        public void Validate(object? value, ValidateContext context) => ValidateAsync(value, context, CancellationToken.None).GetAwaiter().GetResult();

        public async Task ValidateAsync(object? value, ValidateContext context, CancellationToken cancellationToken)
        {
            if (value is not Batch batch || batch.Items is not { Length: > 0 } items) return;
            var options = context.ValidationOptions;
            var added = 0;
            for (var i = 0; i < items.Length && added < _max; i++)
            {
                if (!options.TryGetValidatableTypeInfo(typeof(Item), out var itemInfo)) return;
                var child = new ValidateContext
                {
                    ValidationOptions = options,
                    ServiceProvider = context.ServiceProvider,
                    CurrentValidationPath = $"Items[{i}]",
                };
                await itemInfo.ValidateAsync(items[i], child, cancellationToken);
                if (child.ValidationErrors is not { Count: > 0 } errs) continue;
                foreach (var kvp in errs)
                {
                    foreach (var e in kvp.Value)
                    {
                        if (added >= _max) break;
                        context.AddValidationError(e);
                        added++;
                    }
                    if (added >= _max) break;
                }
            }
            if (added >= _max)
            {
                context.AddValidationError(new ValidationError
                {
                    Name = "Items",
                    Path = "Items",
                    ErrorMessage = $"Too many validation errors; only the first {_max} were reported.",
                    Container = null,
                });
                Console.WriteLine($"REPAIR|cap_reached|added={added}");
            }
            else if (added > 0)
            {
                Console.WriteLine($"REPAIR|below_cap|added={added}");
            }
        }

        public bool TryFindProperty(string propertyName, ValidationOptions validationOptions, out IValidatablePropertyInfo? validatablePropertyInfo)
        {
            validatablePropertyInfo = null;
            return false;
        }
    }
#endif

    // ---- body builders (no whitespace, no newline; exact sizes recorded per arm) ----
    private static byte[] BuildBody(int items, bool valid)
    {
        var sb = new StringBuilder(64 + items * ElemBytesSingle);
        sb.Append("{\"Tag\":\"synthetic\",\"Items\":[");
        for (var i = 0; i < items; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(valid ? "{\"Name\":\"x\"}" : "{\"Name\":null}");
        }
        sb.Append("]}");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static byte[] BuildBodyMulti(int items, bool valid)
    {
        var sb = new StringBuilder(64 + items * ElemBytesMulti);
        sb.Append("{\"Tag\":\"synthetic\",\"Items\":[");
        for (var i = 0; i < items; i++)
        {
            if (i > 0) sb.Append(',');
            sb.Append(valid ? "{\"A\":\"x\",\"B\":\"x\",\"C\":\"x\"}" : "{\"A\":null,\"B\":null,\"C\":null}");
        }
        sb.Append("]}");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static (byte[] body, int items) BodyFor(string endpoint, int targetBytes, bool valid)
    {
        if (endpoint == "/v3")
        {
            var n = Math.Max(1, targetBytes / ElemBytesMulti);
            return (BuildBodyMulti(n, valid), n);
        }
        var n2 = Math.Max(1, targetBytes / ElemBytesSingle);
        return (BuildBody(n2, valid), n2);
    }

    private sealed record Arm(string Name, int Status, long ReqBytes, long BodyBytes, long RespBytes, long ElapsedMs, long Errors, string? FirstError, string? ClientErr);

    private static string Describe(Exception ex)
    {
        var inner = ex.InnerException;
        var s = $"{ex.GetType().Name}:{ex.Message}";
        if (inner is not null) s += $" <- {inner.GetType().Name}:{inner.Message}";
        s = s.Replace('\n', ' ').Replace('\r', ' ');
        return s.Length > 220 ? s[..220] : s;
    }

    private static string? FirstError(JsonElement errors)
    {
        foreach (var p in errors.EnumerateObject())
            foreach (var e in p.Value.EnumerateArray())
                return $"{p.Name}={e.GetString()}";
        return null;
    }

    private static byte[] Gzip(byte[] body)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true)) gz.Write(body, 0, body.Length);
        return ms.ToArray();
    }

    private static async Task<Arm> Post(string name, string url, string endpoint, byte[] body, int timeoutMs, bool countErrors, bool gzip = false)
    {
        var sw = Stopwatch.StartNew();
        var status = 0; long respBytes = 0; long errors = -1; string? err = null; string? first = null;
        var wire = gzip ? Gzip(body) : body;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(Math.Max(1, timeoutMs)));
            using var req = new HttpRequestMessage(HttpMethod.Post, url + endpoint) { Content = new ByteArrayContent(wire) };
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            if (gzip) req.Content.Headers.ContentEncoding.Add("gzip");
            using var resp = await Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            status = (int)resp.StatusCode;
            await using var s = await resp.Content.ReadAsStreamAsync(cts.Token);
            var buf = new byte[256 * 1024];
            using var ms = countErrors ? new MemoryStream() : null;
            int n;
            while ((n = await s.ReadAsync(buf, cts.Token)) > 0)
            {
                respBytes += n;
                if (countErrors && ms!.Length < (256L << 20)) ms.Write(buf, 0, n);
            }
            if (countErrors && ms is { Length: > 0 })
            {
                try
                {
                    using var doc = JsonDocument.Parse(ms.ToArray());
                    if (doc.RootElement.TryGetProperty("errors", out var errs))
                    {
                        errors = errs.EnumerateObject().Count();
                        first = FirstError(errs);
                    }
                }
                catch (Exception ex) { err = "count:" + ex.GetType().Name; }
            }
        }
        catch (Exception ex) { err = Describe(ex); }
        sw.Stop();
        return new Arm(name, status, wire.LongLength, body.LongLength, respBytes, sw.ElapsedMilliseconds, errors, first, err);
    }

    private static void Print(Arm a) =>
        Console.WriteLine($"ARM|{a.Name}|status={a.Status}|reqBytes={a.ReqBytes}|bodyBytes={a.BodyBytes}|respBytes={a.RespBytes}|elapsedMs={a.ElapsedMs}|errors={a.Errors}|firstError={a.FirstError ?? "none"}|clientErr={a.ClientErr ?? "none"}");

    private static long Pct(List<long> lat, double q)
    {
        if (lat.Count == 0) return 0;
        var sorted = new List<long>(lat); sorted.Sort();
        return sorted[Math.Min(sorted.Count - 1, (int)(q * sorted.Count))];
    }

    private static async Task Drive(string[] args)
    {
        var mode = Arg(args, "--mode") ?? "pair4m";
        var url = Arg(args, "--url") ?? "http://127.0.0.1:5199";
        var validity = Arg(args, "--validity") ?? "hostile";
        var endpoint = Arg(args, "--endpoint") ?? "/v";
        var bytes = IntArg(args, "--bytes", 24_000_000);
        var loads = IntArg(args, "--loads", 3);
        var seconds = IntArg(args, "--seconds", 20);
        var probeTimeoutMs = IntArg(args, "--probeTimeoutMs", 1000);
        var requestTimeoutMs = IntArg(args, "--requestTimeoutMs", 300_000);
        var streams = IntArg(args, "--streams", 1);
        var gzip = Arg(args, "--gzip") == "1";
        var label = Arg(args, "--label") ?? "";
        Console.WriteLine($"DRIVE|mode={mode}|label={label}|url={url}|validity={validity}|endpoint={endpoint}|bytes={bytes}|loads={loads}|seconds={seconds}|streams={streams}|gzip={gzip}|probeTimeoutMs={probeTimeoutMs}|requestTimeoutMs={requestTimeoutMs}");

        if (mode == "pair4m")
        {
            var h = await Post("HOSTILE_4M", url, "/v", BuildBody(Items4, valid: false), 180_000, true);
            var b = await Post("BENIGN_4M", url, "/v", BuildBody(Items4, valid: true), 180_000, false);
            Print(h); Print(b);
        }
        else if (mode == "legit")
        {
            var one = await Post("LEGIT_ONE_INVALID", url, "/v", BuildBody(1, valid: false), 60_000, true);
            Print(one);
        }
        else if (mode == "single24")
        {
            var a = await Post($"SINGLE_24M_{validity.ToUpperInvariant()}", url, "/v", BuildBody(Items24, valid: validity == "benign"), 300_000, false);
            Print(a);
        }
        else if (mode == "single")
        {
            // exact-size one-shot arm: 1 error/element on /v, 3 errors/element on /v3
            var (body, items) = BodyFor(endpoint, bytes, validity == "benign");
            Console.WriteLine($"BODY|{endpoint}|items={items}|bodyBytes={body.LongLength}|validity={validity}|errorsPerItem={(endpoint == "/v3" ? 3 : 1)}");
            var tag = gzip ? "GZIP_" : "";
            var a = await Post($"{label}SINGLE_{endpoint.Replace("/", "")}_{bytes}_{tag}{validity.ToUpperInvariant()}", url, endpoint, body, requestTimeoutMs, true, gzip);
            Print(a);
        }
        else if (mode == "blast")
        {
            await Blast(url, validity, loads, seconds, "/v", 24_000_000, 5000, 30_000, label);
        }
        else if (mode == "blast2")
        {
            // continuous N-way load; health probed with a realistic deadline; victim traffic with a client deadline
            await Blast(url, validity, loads, seconds, endpoint, bytes, probeTimeoutMs, requestTimeoutMs, label);
        }
        else if (mode == "sustain")
        {
            await Sustain(url, validity, endpoint, bytes, DblArg(args, "--period", 6), seconds, probeTimeoutMs, IntArg(args, "--legitTimeoutMs", 1500), streams, label);
        }
        Console.WriteLine("DRIVE_DONE");
    }

    // One-way load with continuous pressure and deadline-realistic probes.
    private static async Task Blast(string url, string validity, int loads, int seconds, string endpoint, int bytes, int probeTimeoutMs, int victimTimeoutMs, string label)
    {
        var tiny = BuildBody(0, valid: true);
        var one = BuildBody(1, valid: true);
        var (body, bodyItems) = BodyFor(endpoint, bytes, validity == "benign");
        Console.WriteLine($"BODY|{endpoint}|items={bodyItems}|bodyBytes={body.LongLength}|validity={validity}|errorsPerItem={(endpoint == "/v3" ? 3 : 1)}");
        for (var i = 0; i < 3; i++) await Post($"WARM_{i}", url, "/v", one, 60_000, false);
        var baseline = new List<long>();
        for (var i = 0; i < 10; i++) baseline.Add((await Post($"BASE_{i}", url, "/v", tiny, 30_000, false)).ElapsedMs);

        var stop = false;
        var health = new List<(string raw, long ms, bool bad)>();
        var healthTask = Task.Run(async () =>
        {
            while (!stop)
            {
                var swh = Stopwatch.StartNew();
                var bad = false; string raw;
                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(probeTimeoutMs));
                    using var r = await Client.GetAsync(url + "/health", cts.Token);
                    raw = $"{(int)r.StatusCode}/{swh.ElapsedMilliseconds}ms";
                    bad = (int)r.StatusCode != 200;
                }
                catch (Exception ex) { raw = $"ex:{ex.GetType().Name}/{swh.ElapsedMilliseconds}ms"; bad = true; }
                // a probe is also "bad" when it answers 200 but later than the deadline
                if (!bad && swh.ElapsedMilliseconds > probeTimeoutMs) bad = true;
                health.Add((raw, swh.ElapsedMilliseconds, bad));
                try { await Task.Delay(1000); } catch { }
            }
        });

        // continuous loaders: each loop sends one body until the deadline
        var attackLog = new List<string>();
        var deadline = Stopwatch.StartNew();
        var loadTasks = Enumerable.Range(0, loads).Select(async i =>
        {
            var n = 0;
            while (deadline.Elapsed < TimeSpan.FromSeconds(seconds))
            {
                var a = await Post($"LOAD_{i}_{n}", url, endpoint, body, 300_000, false);
                lock (attackLog) attackLog.Add($"L{i}#{n}:{a.Status}/{a.ElapsedMs}ms/{(a.ClientErr ?? "ok")}");
                n++;
            }
        }).ToArray();

        await Task.Delay(1000);
        var lat = new List<long>();
        var ok = 0; var fail = 0; var timeout = 0; var refused = 0;
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(Math.Max(1, seconds - 1)))
        {
            var a = await Post("VICTIM", url, "/v", tiny, victimTimeoutMs, false);
            if (a.Status == 200) { ok++; lat.Add(a.ElapsedMs); }
            else if (a.Status == 0 && (a.ClientErr?.Contains("TaskCanceled") ?? false)) timeout++;
            else { fail++; if (a.ClientErr?.Contains("Connection refused") ?? false) refused++; }
            try { await Task.Delay(100); } catch { }
        }
        await Task.WhenAll(loadTasks);
        stop = true;
        try { await healthTask; } catch { }
        var recovery = await Post("RECOVER", url, "/v", tiny, 60_000, false);

        var healthMax = health.Count == 0 ? 0 : health.Max(h => h.ms);
        var healthBad = health.Count(h => h.bad);
        var healthOver = health.Count(h => h.ms > probeTimeoutMs);
        var loadsStr = string.Join(",", attackLog.Take(40));
        var victimTotal = ok + fail + timeout;
        var avail = victimTotal == 0 ? 0.0 : Math.Round(100.0 * ok / victimTotal, 2);
        Console.WriteLine($"PHASE2|{validity.ToUpperInvariant()}|loads={loads}|seconds={seconds}|endpoint={endpoint}|bodyItems={bodyItems}|bodyBytes={body.LongLength}|baseline={string.Join(",", baseline)}|victimOk={ok}|victimFail={fail}|victimTimeout={timeout}|victimRefused={refused}|victimAvail={avail}|p50={Pct(lat, 0.5)}|p95={Pct(lat, 0.95)}|p99={Pct(lat, 0.99)}|max={(lat.Count == 0 ? 0 : lat.Max())}|healthProbes={health.Count}|healthBad={healthBad}|healthOverDeadline={healthOver}|healthMax={healthMax}ms|probeTimeoutMs={probeTimeoutMs}|recovery={recovery.Status}/{recovery.ElapsedMs}ms|recoveryErr={recovery.ClientErr ?? "none"}|loadArms={loadsStr}|label={label}");
    }

    // Low-rate single-stream attacker against a restart-on-exit container; legit availability sampled throughout.
    private static async Task Sustain(string url, string validity, string endpoint, int bytes, double periodSec, int seconds, int probeTimeoutMs, int legitTimeoutMs, int streams, string label)
    {
        var (body, bodyItems) = BodyFor(endpoint, bytes, validity == "benign");
        Console.WriteLine($"BODY|{endpoint}|items={bodyItems}|bodyBytes={body.LongLength}|validity={validity}|errorsPerItem={(endpoint == "/v3" ? 3 : 1)}");
        var tiny = BuildBody(0, valid: true);
        for (var i = 0; i < 3; i++) await Post($"WARM_{i}", url, "/v", tiny, 60_000, false);

        var stop = false;
        var health = new List<(long ms, bool bad)>();
        var legitLat = new List<long>();
        var legitOk = 0; var legitFail = 0; var legitTimeout = 0; var legitRefused = 0;
        var attackRefused = 0; var attackOk = 0;
        var buckets = new List<int[]>();
        for (var i = 0; i < (seconds / 10) + 2; i++) buckets.Add(new int[3]); // ok, fail, timeout per 10 s window
        var swAll = Stopwatch.StartNew();
        var attack = new List<string>();

        var healthTask = Task.Run(async () =>
        {
            while (!stop)
            {
                var swh = Stopwatch.StartNew();
                var bad = false;
                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(probeTimeoutMs));
                    using var r = await Client.GetAsync(url + "/health", cts.Token);
                    bad = (int)r.StatusCode != 200;
                }
                catch { bad = true; }
                if (!bad && swh.ElapsedMilliseconds > probeTimeoutMs) bad = true;
                health.Add((swh.ElapsedMilliseconds, bad));
                try { await Task.Delay(1000); } catch { }
            }
        });

        var legitTask = Task.Run(async () =>
        {
            while (!stop)
            {
                var a = await Post("LEGIT", url, "/v", tiny, legitTimeoutMs, false);
                var w = (int)(swAll.Elapsed.TotalSeconds / 10);
                if (w >= buckets.Count) w = buckets.Count - 1;
                if (a.Status == 200) { legitOk++; legitLat.Add(a.ElapsedMs); buckets[w][0]++; }
                else if (a.Status == 0 && (a.ClientErr?.Contains("TaskCanceled") ?? false)) { legitTimeout++; buckets[w][2]++; }
                else { legitFail++; buckets[w][1]++; if (a.ClientErr?.Contains("Connection refused") ?? false) legitRefused++; }
                try { await Task.Delay(250); } catch { }
            }
        });

        var attackTasks = Enumerable.Range(0, Math.Max(1, streams)).Select(s => Task.Run(async () =>
        {
            var n = 0;
            while (!stop)
            {
                var sw = Stopwatch.StartNew();
                var a = await Post($"ATTACK{s}_{n}", url, endpoint, body, 300_000, false);
                lock (attack) attack.Add($"S{s}ATK{n}:{a.Status}/{a.ElapsedMs}ms/{(a.ClientErr ?? "ok")}");
                if (a.Status == 200) attackOk++;
                if (a.ClientErr?.Contains("Connection refused") ?? false) attackRefused++;
                n++;
                var waitMs = (int)(periodSec * 1000) - (int)sw.ElapsedMilliseconds;
                if (waitMs > 0) { try { await Task.Delay(waitMs); } catch { } }
            }
        })).ToArray();

        await Task.Delay(TimeSpan.FromSeconds(seconds));
        stop = true;
        try { await Task.WhenAll(healthTask, legitTask); } catch { }
        try { await Task.WhenAll(attackTasks); } catch { }
        var recovery = await Post("RECOVER", url, "/v", tiny, 60_000, false);

        var legitTotal = legitOk + legitFail + legitTimeout;
        var avail = legitTotal == 0 ? 0.0 : Math.Round(100.0 * legitOk / legitTotal, 2);
        var healthBad = health.Count(h => h.bad);
        var healthMax = health.Count == 0 ? 0 : health.Max(h => h.ms);
        var windowStr = string.Join(";", buckets.Select((b, i) => $"w{i * 10}-{(i + 1) * 10}:{b[0]}/{b[1]}/{b[2]}"));
        Console.WriteLine($"SUSTAIN|{validity.ToUpperInvariant()}|endpoint={endpoint}|bodyItems={bodyItems}|bodyBytes={body.LongLength}|periodSec={periodSec}|seconds={seconds}|streams={streams}|attackers={attack.Count}|attackOk={attackOk}|attackRefused={attackRefused}|attackArms={string.Join(",", attack.Take(60))}|legitOk={legitOk}|legitFail={legitFail}|legitTimeout={legitTimeout}|legitRefused={legitRefused}|legitAvail={avail}|legitP95={Pct(legitLat, 0.95)}|legitMax={(legitLat.Count == 0 ? 0 : legitLat.Max())}|healthProbes={health.Count}|healthBad={healthBad}|healthMax={healthMax}ms|probeTimeoutMs={probeTimeoutMs}|legitTimeoutMs={legitTimeoutMs}|windows={windowStr}|recovery={recovery.Status}/{recovery.ElapsedMs}ms|recoveryErr={recovery.ClientErr ?? "none"}|label={label}");
    }
}
