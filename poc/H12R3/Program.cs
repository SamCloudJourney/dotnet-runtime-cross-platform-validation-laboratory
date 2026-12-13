#nullable enable
// CELL-W10 round-3 independent probe for the H12 MVC index-less simple-collection binder.
// Inert synthetic MVC app: every action returns a JSON snapshot of per-type instance counters and
// per-request timing taken AFTER model binding. No business effect, no external target, loopback only.
//
// Round-3 additions over the round-2 probe:
//  * single-letter chain N1..N12 (property name "a") -> a sub-1-KB body reaches the same class of
//    amplification (cheapest measured point; defeats <1 KB body-size rules);
//  * per-request bind records exposed on GET /stats so a client that never reads its response (or
//    disconnects) still proves whether the server completed the bind and how much CPU it burned;
//  * optional built-in request-timeout middleware (H12_TIMEOUT_SEC) to measure repair viability;
//  * array-shaped and minimal-API consumer shapes in addition to MVC [FromForm] List<T>.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding.Binders;
using Microsoft.Extensions.Options;

namespace CellH12R3;

public sealed record BindRec(int Seq, string Path, double StartMs, double EndMs, int Instances,
    long AllocBytes, double CpuMs, bool Completed);

public static class Probe
{
    public static readonly ConcurrentDictionary<string, int> Counters = new(StringComparer.Ordinal);
    private static readonly object Sync = new();
    private static readonly List<BindRec> Recs = new();
    private static readonly Stopwatch Uptime = Stopwatch.StartNew();
    private static int _seq;

    public static void Hit(string name) => Counters.AddOrUpdate(name, 1, static (_, v) => v + 1);

    public static void Begin(HttpContext ctx)
    {
        Counters.Clear();
        var p = Process.GetCurrentProcess();
        p.Refresh();
        ctx.Items["t0"] = Uptime.Elapsed.TotalMilliseconds;
        ctx.Items["c0"] = p.TotalProcessorTime.TotalMilliseconds;
        ctx.Items["a0"] = GC.GetTotalAllocatedBytes(true);
    }

    public static object Snap(HttpContext ctx, IOptions<MvcOptions> mo, IOptions<FormOptions> fo)
    {
        var p = Process.GetCurrentProcess();
        p.Refresh();
        var mvc = typeof(CollectionModelBinder<>).Assembly;
        string sha;
        try
        {
            using var fs = File.OpenRead(mvc.Location);
            sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        catch { sha = "unavailable"; }

        int formValues = -1, formKeys = -1;
        string? formError = null;
        try
        {
            if (ctx.Request.HasFormContentType)
            {
                formValues = ctx.Request.Form.Sum(kv => kv.Value.Count);
                formKeys = ctx.Request.Form.Count;
            }
        }
        catch (Exception ex) { formError = ex.GetType().Name + ": " + ex.Message; }

        var counts = Counters.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        long total = 0;
        foreach (var v in counts.Values) total += v;

        double t0 = ctx.Items.TryGetValue("t0", out var t0v) && t0v is double d ? d : 0;
        double c0 = ctx.Items.TryGetValue("c0", out var c0v) && c0v is double c ? c : 0;
        long a0 = ctx.Items.TryGetValue("a0", out var a0v) && a0v is long a ? a : 0;
        double now = Uptime.Elapsed.TotalMilliseconds;
        int seq;
        lock (Sync)
        {
            seq = ++_seq;
            Recs.Add(new BindRec(seq, ctx.Request.Path, t0, now, (int)total,
                GC.GetTotalAllocatedBytes(true) - a0, p.TotalProcessorTime.TotalMilliseconds - c0, true));
            if (Recs.Count > 256) Recs.RemoveAt(0);
        }

        return new
        {
            seq,
            runtimeVersion = Environment.Version.ToString(),
            framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
            mvcAssembly = mvc.GetName().Name,
            mvcSha256 = sha,
            counters = counts,
            totalInstances = total,
            formValues,
            formKeys,
            formError,
            bodyBytes = ctx.Request.ContentLength ?? -1,
            elapsedMs = Math.Round(now - t0, 3),
            cpuMs = Math.Round(p.TotalProcessorTime.TotalMilliseconds - c0, 3),
            allocBytes = GC.GetTotalAllocatedBytes(true) - a0,
            liveHeapBytes = GC.GetTotalMemory(false),
            workingSetBytes = p.WorkingSet64,
            peakWorkingSetBytes = p.PeakWorkingSet64,
            cpuCount = Environment.ProcessorCount,
            timeoutSec = ProbeTimeout,
            limits = new
            {
                formValueCountLimit = fo.Value.ValueCountLimit,
                maxModelBindingCollectionSize = mo.Value.MaxModelBindingCollectionSize,
                maxModelBindingRecursionDepth = mo.Value.MaxModelBindingRecursionDepth,
                multipartBodyLengthLimit = fo.Value.MultipartBodyLengthLimit,
                maxRequestBodySize = ctx.Features.Get<IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize
            }
        };
    }

    public static string ProbeTimeout = "off";

    public static object Stats(HttpContext ctx)
    {
        List<BindRec> recs;
        lock (Sync) recs = new List<BindRec>(Recs);
        var p = Process.GetCurrentProcess();
        p.Refresh();
        return new
        {
            uptimeMs = Math.Round(Uptime.Elapsed.TotalMilliseconds, 1),
            cpuMs = Math.Round(p.TotalProcessorTime.TotalMilliseconds, 3),
            workingSetBytes = p.WorkingSet64,
            peakWorkingSetBytes = p.PeakWorkingSet64,
            gcTotalAllocated = GC.GetTotalAllocatedBytes(true),
            gcTotalMemory = GC.GetTotalMemory(false),
            gen0 = GC.CollectionCount(0),
            gen1 = GC.CollectionCount(1),
            gen2 = GC.CollectionCount(2),
            timeoutSec = ProbeTimeout,
            records = recs
        };
    }
}

// --- 12-level chain with single-letter property name: cheapest known body shape -------------
public sealed class N1 { public List<N2>? a { get; set; } public N1() => Probe.Hit("N1"); }
public sealed class N2 { public List<N3>? a { get; set; } public N2() => Probe.Hit("N2"); }
public sealed class N3 { public List<N4>? a { get; set; } public N3() => Probe.Hit("N3"); }
public sealed class N4 { public List<N5>? a { get; set; } public N4() => Probe.Hit("N4"); }
public sealed class N5 { public List<N6>? a { get; set; } public N5() => Probe.Hit("N5"); }
public sealed class N6 { public List<N7>? a { get; set; } public N6() => Probe.Hit("N6"); }
public sealed class N7 { public List<N8>? a { get; set; } public N7() => Probe.Hit("N7"); }
public sealed class N8 { public List<N9>? a { get; set; } public N8() => Probe.Hit("N8"); }
public sealed class N9 { public List<N10>? a { get; set; } public N9() => Probe.Hit("N9"); }
public sealed class N10 { public List<N11>? a { get; set; } public N10() => Probe.Hit("N10"); }
public sealed class N11 { public List<N12>? a { get; set; } public N11() => Probe.Hit("N11"); }
public sealed class N12 { public string? b { get; set; } public N12() => Probe.Hit("N12"); }

// --- round-1/2 shapes kept for a same-run differential ------------------------------------
public sealed class Order { public List<Line>? Lines { get; set; } public Order() => Probe.Hit("Order"); }
public sealed class Line { public List<Tag>? Tags { get; set; } public Line() => Probe.Hit("Line"); }
public sealed class Tag { public string? Name { get; set; } public Tag() => Probe.Hit("Tag"); }

public sealed class B9 { public List<B10>? Next { get; set; } public B9() => Probe.Hit("B9"); }
public sealed class B10 { public List<B11>? Next { get; set; } public B10() => Probe.Hit("B10"); }
public sealed class B11 { public List<B12>? Next { get; set; } public B11() => Probe.Hit("B11"); }
public sealed class B12 { public List<B13>? Next { get; set; } public B12() => Probe.Hit("B12"); }
public sealed class B13 { public List<B14>? Next { get; set; } public B13() => Probe.Hit("B13"); }
public sealed class B14 { public List<B15>? Next { get; set; } public B14() => Probe.Hit("B14"); }
public sealed class B15 { public List<B16>? Next { get; set; } public B15() => Probe.Hit("B15"); }
public sealed class B16 { public string? Name { get; set; } public B16() => Probe.Hit("B16"); }

public sealed class ProbeController : ControllerBase
{
    private readonly IOptions<MvcOptions> _mo;
    private readonly IOptions<FormOptions> _fo;
    public ProbeController(IOptions<MvcOptions> mo, IOptions<FormOptions> fo) { _mo = mo; _fo = fo; }
    private IActionResult Snap() => new JsonResult(Probe.Snap(HttpContext, _mo, _fo));

    [HttpGet("/env")] public IActionResult Env() => Snap();
    [HttpGet("/healthz")] public IActionResult Healthz() => Ok(new { ok = true });
    [HttpGet("/stats")] public IActionResult Stats() => new JsonResult(Probe.Stats(HttpContext));

    // cheapest body shapes: 10 list levels with 6 values each -> sum(6^0..6^10) = 72,597,031 instances
    [HttpPost("/c10")] public IActionResult C10([FromForm] List<N2> r) => Snap();
    [HttpPost("/c10-array")] public IActionResult C10Array([FromForm] N2[] r) => Snap();
    [HttpPost("/c9")] public IActionResult C9([FromForm] List<N3> r) => Snap();
    [HttpPost("/c8")] public IActionResult C8([FromForm] List<N4> r) => Snap();
    [HttpPost("/c8-array")] public IActionResult C8Array([FromForm] N4[] r) => Snap();

    // round-2 comparison shapes
    [HttpPost("/l8")] public IActionResult L8([FromForm] List<B9> roots) => Snap();
    [HttpPost("/orders")] public IActionResult Orders([FromForm] List<Order> orders) => Snap();
    [HttpPost("/orders-array")] public IActionResult OrdersArray([FromForm] Order[] orders) => Snap();
    [HttpPost("/scalar")] public IActionResult Scalar([FromForm] List<int> nums) => Snap();
    [HttpPost("/echo")] public IActionResult Echo() => Snap();
}

[ApiController]
public sealed class ApiProbeController : ControllerBase
{
    private readonly IOptions<MvcOptions> _mo;
    private readonly IOptions<FormOptions> _fo;
    public ApiProbeController(IOptions<MvcOptions> mo, IOptions<FormOptions> fo) { _mo = mo; _fo = fo; }
    [HttpPost("/api-c8")]
    public IActionResult ApiC8([FromForm] List<N4> r) => new JsonResult(Probe.Snap(HttpContext, _mo, _fo));
}

public static class Program
{
    public static void Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        int formLimit = int.TryParse(Environment.GetEnvironmentVariable("H12_FORMLIMIT"), out var fl) ? fl : 1024;
        int maxCollection = int.TryParse(Environment.GetEnvironmentVariable("H12_MAXCOLLECTION"), out var mc) ? mc : 1024;
        int maxDepth = int.TryParse(Environment.GetEnvironmentVariable("H12_MAXDEPTH"), out var md) ? md : 32;

        builder.Services.Configure<FormOptions>(o =>
        {
            o.ValueCountLimit = formLimit;
            o.MultipartBodyLengthLimit = long.MaxValue;
        });
        builder.Services.AddControllers(o =>
        {
            o.MaxModelBindingCollectionSize = maxCollection;
            o.MaxModelBindingRecursionDepth = maxDepth;
        });

        // repair-viability arm: the shipped ASP.NET Core request-timeout middleware
        string tmoRaw = Environment.GetEnvironmentVariable("H12_TIMEOUT_SEC") ?? "off";
        int tmoSec = 0;
        bool useTimeout = int.TryParse(tmoRaw, out tmoSec) && tmoSec > 0;
        Probe.ProbeTimeout = useTimeout ? tmoSec.ToString() : "off";
        if (useTimeout)
        {
            builder.Services.AddRequestTimeouts(o =>
            {
                o.DefaultPolicy = new RequestTimeoutPolicy
                {
                    Timeout = TimeSpan.FromSeconds(tmoSec),
                    TimeoutStatusCode = 504
                };
            });
        }

        var app = builder.Build();

        if (useTimeout) app.UseRequestTimeouts();

        app.Use(async (ctx, next) =>
        {
            if (HttpMethods.IsPost(ctx.Request.Method)) Probe.Begin(ctx);
            await next();
        });

        if (Environment.GetEnvironmentVariable("H12_DIAG") == "1")
        {
            app.UseExceptionHandler(errApp => errApp.Run(async ctx =>
            {
                var ex = ctx.Features.Get<Microsoft.AspNetCore.Diagnostics.IExceptionHandlerFeature>()?.Error;
                ctx.Response.StatusCode = 500;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsJsonAsync(new
                {
                    errorType = ex?.GetType().FullName,
                    message = ex?.Message,
                    innerType = ex?.InnerException?.GetType().FullName,
                    innerMessage = ex?.InnerException?.Message
                });
            }));
        }

        app.MapControllers();

        // new consumer shape: minimal API [FromForm] complex-type binding (antiforgery disabled for
        // the inert probe only; stock MVC forms in the packet do not use minimal APIs)
        app.MapPost("/mini-c8", (HttpContext ctx, [FromForm] List<N4> r) =>
        {
            var mo = ctx.RequestServices.GetRequiredService<IOptions<MvcOptions>>();
            var fo = ctx.RequestServices.GetRequiredService<IOptions<FormOptions>>();
            return Results.Json(Probe.Snap(ctx, mo, fo));
        }).DisableAntiforgery();

        app.Run();
    }
}
