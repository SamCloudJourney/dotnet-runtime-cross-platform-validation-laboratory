// H20 round-1 inert loopback harness (source only, no secrets, no external targets).
// Minimal ASP.NET Core app: HTTP/2 (h2c, prior knowledge) on H2_PORT, HTTP/1 diagnostics on H2_PORT+1.
// POST /body reads the whole request body immediately (normal shape) and logs start/end.
// All Kestrel limits stay at their documented defaults (MinRequestBodyDataRate 240 B/s / 5 s grace).
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Options;

var h2Port = int.Parse(Environment.GetEnvironmentVariable("H2_PORT") ?? "5999");
var h1Port = h2Port + 1;
var counter = 0;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(o =>
{
    o.ListenAnyIP(h2Port, l => l.Protocols = HttpProtocols.Http2);
    o.ListenAnyIP(h1Port, l => l.Protocols = HttpProtocols.Http1);
    // Every limit left at the product default on purpose.
});

var app = builder.Build();

static void Log(string s) => Console.WriteLine($"{DateTime.UtcNow:O} APP {s}");

static long RssKb()
{
    try
    {
        var parts = File.ReadAllText("/proc/self/statm").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return long.Parse(parts[1]) * (Environment.SystemPageSize / 1024);
    }
    catch
    {
        return -1;
    }
}

app.MapPost("/body", async (HttpContext ctx) =>
{
    var id = Interlocked.Increment(ref counter);
    Log($"REQ_START id={id} rss_kb={RssKb()}");
    long total = 0;
    var buf = new byte[16 * 1024];
    try
    {
        while (true)
        {
            var n = await ctx.Request.Body.ReadAsync(buf, ctx.RequestAborted);
            if (n == 0)
            {
                break;
            }
            total += n;
        }
    }
    catch (Exception ex)
    {
        Log($"REQ_ERR id={id} bytes={total} {ex.GetType().Name}");
        throw;
    }
    Log($"REQ_END id={id} bytes={total} rss_kb={RssKb()}");
    return Results.Text("ok");
});

app.MapGet("/ping", () => "pong");

app.MapGet("/stats", () =>
{
    var proc = Process.GetCurrentProcess();
    return Results.Json(new
    {
        rss_kb = RssKb(),
        gc_bytes = GC.GetTotalMemory(false),
        threads = proc.Threads.Count,
        threadpool_threads = ThreadPool.ThreadCount,
    });
});

app.Lifetime.ApplicationStarted.Register(() =>
{
    string kestrelInfo = "?";
    string kestrelFile = "?";
    long? minReqRate = null;
    double? minReqGraceS = null;
    long? minRespRate = null;
    try
    {
        var asm = Assembly.Load(new AssemblyName("Microsoft.AspNetCore.Server.Kestrel.Core"));
        kestrelInfo = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?";
        kestrelFile = asm.GetName().Version?.ToString() ?? "?";
        var limits = app.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.Limits;
        minReqRate = (long?)limits.MinRequestBodyDataRate?.BytesPerSecond;
        minReqGraceS = limits.MinRequestBodyDataRate?.GracePeriod.TotalSeconds;
        minRespRate = (long?)limits.MinResponseDataRate?.BytesPerSecond;
    }
    catch (Exception ex)
    {
        kestrelInfo = "ERR:" + ex.GetType().Name;
    }
    Log($"ENV framework={RuntimeInformation.FrameworkDescription} runtime={Environment.Version} " +
        $"kestrel_informational={kestrelInfo} kestrel_fileversion={kestrelFile} " +
        $"os={RuntimeInformation.OSDescription} h2_port={h2Port} h1_port={h1Port} " +
        $"minRequestBytesPerSec={minReqRate} minRequestGraceSec={minReqGraceS} minResponseBytesPerSec={minRespRate}");
    Log($"LISTENING h2={h2Port} h1={h1Port} rss_kb={RssKb()}");
});

app.Run();
