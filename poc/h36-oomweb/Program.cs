// Inert loopback web consumer: an ASP.NET Core service that registers a
// MeterListener (as OpenTelemetry metric exporters do) and serves a bounded
// allocation endpoint. A managed OOM raised by one loopback request is caught by
// the app; the question is whether the process survives (as it does without a
// MeterListener) or terminates.
using System.Diagnostics.Metrics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
var app = builder.Build();

var diag = typeof(MeterListener).Assembly;
string sha = "";
if (!string.IsNullOrEmpty(diag.Location) && File.Exists(diag.Location))
{
    sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(diag.Location)));
}
app.Logger.LogInformation("H36 WEB FRAMEWORK={fw} OS={os} DIAGSRC={diag} SHA256={sha} HARDLIMIT={lim} LISTENER={lis}",
    RuntimeInformation.FrameworkDescription, RuntimeInformation.OSDescription, diag.FullName, sha,
    Environment.GetEnvironmentVariable("DOTNET_GCHeapHardLimit"), Environment.GetEnvironmentVariable("H36_LISTENER"));

MeterListener? listener = null;
if (Environment.GetEnvironmentVariable("H36_LISTENER") == "1")
{
    listener = new MeterListener();
    listener.InstrumentPublished = static (inst, l) => l.EnableMeasurementEvents(inst);
    listener.SetMeasurementEventCallback<long>(static (inst, m, tags, st) => { });
    listener.Start();
    Console.WriteLine("H36_LISTENER=started");
}

app.MapGet("/health", () => Results.Text("HEALTHY"));
app.MapGet("/alloc", () =>
{
    // App owns the OOM: allocates a bounded working set, catches OOM and degrades.
    try
    {
        var keep = new List<byte[]>(capacity: 4096);
        for (int i = 0; i < 4096; i++)
        {
            keep.Add(new byte[1024 * 1024]);
        }
        return Results.Text("ALLOC_OK");
    }
    catch (OutOfMemoryException)
    {
        return Results.Text("DEGRADED_503", statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

app.Run("http://127.0.0.1:5083");
listener?.Dispose();
