// H09 round 1 — inert loopback probe.
// Question: on shipped ASP.NET Core that contains the CVE-2026-136568 fix ("quadratic error
// accumulation during validation", 7.5 High), does a single validated object that publishes many
// DISTINCT memberless/member-named errors at ONE ValidationErrors key still accumulate quadratically?
// All traffic is loopback, synthetic, no external targets, no secrets.

using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Validation;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    EnvironmentName = "Production",
});
builder.Logging.ClearProviders();
builder.Services.AddValidation();

var app = builder.Build();
app.Urls.Add("http://127.0.0.1:5199");

// Server-side measurement: record elapsed ms and managed allocation up to the moment the
// response headers are written (i.e. after model binding + validation produced the result).
app.Use(async (ctx, next) =>
{
    var allocatedBefore = GC.GetTotalAllocatedBytes(precise: true);
    var sw = Stopwatch.StartNew();
    ctx.Response.OnStarting(() =>
    {
        ctx.Response.Headers["X-H09-Ms"] = sw.Elapsed.TotalMilliseconds.ToString("F3", CultureInfo.InvariantCulture);
        ctx.Response.Headers["X-H09-Alloc"] = (GC.GetTotalAllocatedBytes(precise: true) - allocatedBefore).ToString(CultureInfo.InvariantCulture);
        return Task.CompletedTask;
    });
    await next();
});

// Arm A (residual candidate): single validated object publishes N distinct MEMBERLESS errors.
// All of them land on one ValidationErrors key (the object's own path, "" at the root).
app.MapPost("/distinct", (DistinctOrder order) => Results.Ok(new { ok = true }));

// Arm B (one-factor control): identical shape, but every message is identical, so the
// existing Contains() de-duplication keeps the key at one entry.
app.MapPost("/constant", (ConstantOrder order) => Results.Ok(new { ok = true }));

// Arm C (one-factor control): single validated object publishes N distinct errors but names
// the same member; those also land on one ValidationErrors key ("Items").
app.MapPost("/membered", (MemberedOrder order) => Results.Ok(new { ok = true }));

// Arm D (fixed-path control, mirrors the serviced fix's own regression test): the N objects are
// collection ELEMENTS, so each error is published under its own items[i] key.
app.MapPost("/items", (List<ItemRoot> items) => Results.Ok(new { ok = true }));

// Arm E (benign baseline): no validation errors at all.
app.MapPost("/valid", (DistinctOrder order) => Results.Ok(new { ok = true }));

app.MapGet("/health", () => "ok");

await app.StartAsync();

var validationAssembly = typeof(ValidateContext).Assembly;
var aspnetAssembly = typeof(Microsoft.AspNetCore.Builder.WebApplication).Assembly;
Console.WriteLine("H09R1|RUNTIME|" + Environment.Version + "|" + RuntimeInformation.FrameworkDescription);
Console.WriteLine("H09R1|OS|" + RuntimeInformation.OSDescription + "|" + RuntimeInformation.ProcessArchitecture);
Console.WriteLine("H09R1|ASM_VALIDATION|" + validationAssembly.GetName().Name + "|" + validationAssembly.GetName().Version
    + "|" + validationAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);
Console.WriteLine("H09R1|ASM_ASPNET|" + aspnetAssembly.GetName().Name + "|" + aspnetAssembly.GetName().Version
    + "|" + aspnetAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);
Console.WriteLine("H09R1|ASM_VALIDATION_LOC|" + validationAssembly.Location);
Console.WriteLine("H09R1|VALIDATION_FIX_MARKER|" + (typeof(ValidateContext).GetMethod("AddOrExtendValidationError",
    BindingFlags.Instance | BindingFlags.NonPublic) is not null ? "AddOrExtendValidationError_present" : "marker_missing"));
Console.WriteLine("H09R1|SERVER|http://127.0.0.1:5199");

using var client = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:5199"), Timeout = TimeSpan.FromMinutes(5) };

// DIAG: prove the validation pipeline is live and that the errors land on the expected key.
{
    var payload = BuildOrderPayload(distinct: true, count: 4);
    var response = await client.PostAsync("/distinct", JsonContent(payload));
    var body = await response.Content.ReadAsStringAsync();
    Console.WriteLine("H09R1|DIAG|status=" + (int)response.StatusCode + "|keys=" + ExtractKeys(body)
        + "|errorCount=" + ExtractErrorCount(body) + "|bodyHead=" + Head(body, 160));
    var itemsPayload = BuildItemsPayload(count: 4, bad: true);
    var itemsResponse = await client.PostAsync("/items", JsonContent(itemsPayload));
    var itemsBody = await itemsResponse.Content.ReadAsStringAsync();
    Console.WriteLine("H09R1|DIAG_ITEMS|status=" + (int)itemsResponse.StatusCode + "|keys=" + ExtractKeys(itemsBody)
        + "|errorCount=" + ExtractErrorCount(itemsBody));
}

// Scaling matrix. Each arm/N is measured twice (warm + measured); the measured row is printed.
var armPaths = new (string Name, string Path, int[] Counts)[]
{
    ("distinct", "/distinct", new[] { 500, 1000, 2000, 4000, 8000, 16000 }),
    ("constant", "/constant", new[] { 500, 1000, 2000, 4000, 8000, 16000 }),
    ("membered", "/membered", new[] { 500, 1000, 2000, 4000, 8000, 16000 }),
    ("items", "/items", new[] { 500, 1000, 2000, 4000, 8000, 16000 }),
    ("valid", "/valid", new[] { 500, 1000, 2000, 4000, 8000, 16000 }),
};

foreach (var arm in armPaths)
{
    foreach (var count in arm.Counts)
    {
        byte[] payload = arm.Path switch
        {
            "/items" => BuildItemsPayload(count, bad: true),
            "/valid" => BuildOrderPayload(distinct: false, count: count, bad: false),
            _ => BuildOrderPayload(distinct: arm.Name != "constant", count: count),
        };

        // warm-up request (same payload) so JIT/tiering is not the variable
        using (var warm = await client.PostAsync(arm.Path, JsonContent(payload)))
        {
            _ = await warm.Content.ReadAsByteArrayAsync();
        }

        var response = await client.PostAsync(arm.Path, JsonContent(payload));
        var responseBody = await response.Content.ReadAsByteArrayAsync();
        var serverMs = response.Headers.TryGetValues("X-H09-Ms", out var ms) ? ms.First() : "?";
        var serverAlloc = response.Headers.TryGetValues("X-H09-Alloc", out var alloc) ? alloc.First() : "?";
        Console.WriteLine("H09R1|ROW|" + arm.Name + "|" + count + "|" + (int)response.StatusCode
            + "|reqBytes=" + payload.Length + "|respBytes=" + responseBody.Length
            + "|serverMs=" + serverMs + "|serverAlloc=" + serverAlloc);
    }
}

Console.WriteLine("H09R1|DONE");
await app.StopAsync();

static byte[] BuildOrderPayload(bool distinct, int count, bool bad = true)
{
    using var ms = new MemoryStream();
    using (var writer = new Utf8JsonWriter(ms))
    {
        writer.WriteStartObject();
        writer.WritePropertyName("items");
        writer.WriteStartArray();
        for (var i = 0; i < count; i++)
        {
            writer.WriteStartObject();
            writer.WriteNumber("id", i);
            if (bad)
            {
                writer.WriteBoolean("bad", true);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
    }
    return ms.ToArray();
}

static byte[] BuildItemsPayload(int count, bool bad)
{
    using var ms = new MemoryStream();
    using (var writer = new Utf8JsonWriter(ms))
    {
        writer.WriteStartArray();
        for (var i = 0; i < count; i++)
        {
            writer.WriteStartObject();
            writer.WriteNumber("id", i);
            if (bad)
            {
                writer.WriteBoolean("bad", true);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }
    return ms.ToArray();
}

static ByteArrayContent JsonContent(byte[] payload)
{
    var content = new ByteArrayContent(payload);
    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
    return content;
}

static string Head(string value, int length) => value.Length <= length ? value : value[..length];

static string ExtractKeys(string body)
{
    try
    {
        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.TryGetProperty("errors", out var errors))
        {
            return string.Join(",", errors.EnumerateObject().Select(e => "[" + e.Name + "]"));
        }
    }
    catch
    {
        // not JSON
    }
    return "none";
}

static int ExtractErrorCount(string body)
{
    try
    {
        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.TryGetProperty("errors", out var errors))
        {
            var total = 0;
            foreach (var entry in errors.EnumerateObject())
            {
                total += entry.Value.GetArrayLength();
            }
            return total;
        }
    }
    catch
    {
        // not JSON
    }
    return -1;
}

// ---- inert synthetic models -------------------------------------------------

public sealed class BadItem
{
    public int Id { get; set; }
    public bool Bad { get; set; }
}

// Arm A: one object publishes N DISTINCT memberless errors -> all under one key.
public sealed class DistinctOrder : IValidatableObject
{
    public List<BadItem> Items { get; set; } = new();

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        foreach (var item in Items)
        {
            if (item.Bad)
            {
                yield return new ValidationResult("item " + item.Id + " is invalid");
            }
        }
    }
}

// Arm B: one object publishes N identical memberless errors -> one key, de-duplicated.
public sealed class ConstantOrder : IValidatableObject
{
    public List<BadItem> Items { get; set; } = new();

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        foreach (var item in Items)
        {
            if (item.Bad)
            {
                yield return new ValidationResult("item is invalid");
            }
        }
    }
}

// Arm C: one object publishes N distinct errors naming the SAME member -> one key ("Items").
public sealed class MemberedOrder : IValidatableObject
{
    public List<BadItem> Items { get; set; } = new();

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        foreach (var item in Items)
        {
            if (item.Bad)
            {
                yield return new ValidationResult("item " + item.Id + " is invalid", new[] { nameof(Items) });
            }
        }
    }
}

// Arm D: collection elements; each error lands under its own items[i] key.
public sealed class ItemRoot : IValidatableObject
{
    public int Id { get; set; }
    public bool Bad { get; set; } = true;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        yield return new ValidationResult("item " + Id + " is invalid");
    }
}
