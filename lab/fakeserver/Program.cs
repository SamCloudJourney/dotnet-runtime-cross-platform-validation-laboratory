// H10 round-2 inert synthetic gRPC-Web endpoint + page/chain result collector.
// Serves synthetic grpc-web response bytes only (no third-party targets, no real services, no secrets).
// Arm selection: first path segment "/a/<arm>/..."; otherwise the --arm default. All bodies are synthetic.
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

var defaultArm = "A_benign_plain";
var port = 43101;
var host = "0.0.0.0";
for (var i = 0; i < args.Length; i++)
{
    if (args[i] == "--arm" && i + 1 < args.Length) defaultArm = args[++i];
    else if (args[i] == "--port" && i + 1 < args.Length) int.TryParse(args[++i], out port);
    else if (args[i] == "--host" && i + 1 < args.Length) host = args[++i];
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
builder.Logging.ClearProviders();
builder.WebHost.UseUrls("http://" + host + ":" + port);
var app = builder.Build();

var plans = new ConcurrentDictionary<string, Plan>(StringComparer.Ordinal);

app.Use(async (ctx, next) =>
{
    // CORS for the browser page (different origin than this endpoint) and for the collector call.
    ctx.Response.Headers["Access-Control-Allow-Origin"] = "*";
    ctx.Response.Headers["Access-Control-Allow-Methods"] = "POST, OPTIONS, GET";
    ctx.Response.Headers["Access-Control-Allow-Headers"] = "*";
    ctx.Response.Headers["Access-Control-Expose-Headers"] = "grpc-status, grpc-message, grpc-encoding";
    ctx.Response.Headers["Access-Control-Max-Age"] = "600";
    if (HttpMethods.IsOptions(ctx.Request.Method))
    {
        ctx.Response.StatusCode = 204;
        return;
    }
    await next();
});

app.MapGet("/health", () => "OK");
app.MapGet("/report", (HttpContext ctx) =>
{
    var msg = ctx.Request.Query["msg"].ToString();
    Console.WriteLine("REPORT|" + DateTime.UtcNow.ToString("O") + "|" + msg);
    Console.Out.Flush();
    ctx.Response.StatusCode = 204;
    return Task.CompletedTask;
});
app.MapGet("/stats", () => "OK");

app.MapPost("/{**path}", async (HttpContext ctx) =>
{
    await ctx.Request.Body.CopyToAsync(Stream.Null);
    var requestPath = ctx.Request.Path.Value ?? "/";
    var arm = SelectArm(ctx, defaultArm);
    Plan plan;
    try
    {
        plan = plans.GetOrAdd(arm, BuildPlan);
    }
    catch (ArgumentException)
    {
        ctx.Response.StatusCode = 404;
        await ctx.Response.WriteAsync("unknown arm: " + arm);
        Console.WriteLine("FAKESERVER|UNKNOWN_ARM|ARM=" + arm + "|PATH=" + requestPath);
        Console.Out.Flush();
        return;
    }

    var body = plan.TextMode ? Encoding.ASCII.GetBytes(Convert.ToBase64String(plan.Body)) : plan.Body;
    ctx.Response.StatusCode = 200;
    ctx.Response.ContentType = plan.ContentType;
    if (plan.Encoding != null)
    {
        ctx.Response.Headers["grpc-encoding"] = plan.Encoding;
    }
    ctx.Response.ContentLength = body.Length;
    await ctx.Response.Body.WriteAsync(body);
    var forwarded = ctx.Request.Headers["X-Forwarded-For"].ToString();
    Console.WriteLine("FAKESERVER|SERVED|ARM=" + arm + "|REQUEST_PATH=" + requestPath
        + "|RESP_BYTES=" + body.Length + "|BODY_BYTES=" + plan.Body.Length
        + "|SHA=" + Sha(body) + "|TEXT_MODE=" + plan.TextMode
        + "|CONTENT_TYPE=" + plan.ContentType
        + "|ENCODING=" + (plan.Encoding ?? "(none)")
        + "|REMOTE=" + (ctx.Connection.RemoteIpAddress?.ToString() ?? "(none)")
        + "|X_FORWARDED_FOR=" + (forwarded.Length > 0 ? forwarded : "(none)")
        + "|UA=" + OneLine(ctx.Request.Headers.UserAgent.ToString()));
    Console.Out.Flush();
});

Console.WriteLine("FAKESERVER|START|DEFAULT_ARM=" + defaultArm + "|PORT=" + port + "|HOST=" + host);
foreach (var known in KnownArms())
{
    try
    {
        var p = BuildPlan(known);
        plans[known] = p;
        Console.WriteLine("FAKESERVER|ARM_READY|" + known + "|BODY_BYTES=" + p.Body.Length
            + "|TEXT_MODE=" + p.TextMode + "|CONTENT_TYPE=" + p.ContentType
            + "|ENCODING=" + (p.Encoding ?? "(none)"));
    }
    catch (Exception ex)
    {
        Console.WriteLine("FAKESERVER|ARM_ERROR|" + known + "|" + OneLine(ex.Message));
    }
}
Console.Out.Flush();
await app.RunAsync();

static string SelectArm(HttpContext ctx, string fallback)
{
    // Additive test-double switch: an explicit inert "x-arm" request header selects the synthetic bytes.
    var headerArm = ctx.Request.Headers["x-arm"].ToString();
    if (!string.IsNullOrEmpty(headerArm))
    {
        return headerArm;
    }
    var path = ctx.Request.Path.Value ?? "/";
    // "/a/<arm>/greet.Greeter/SayHello" -> <arm>; plain paths use the default arm.
    var trimmed = path.TrimStart('/');
    if (trimmed.StartsWith("a/", StringComparison.Ordinal))
    {
        var rest = trimmed.Substring(2);
        var slash = rest.IndexOf('/');
        var arm = slash >= 0 ? rest.Substring(0, slash) : rest;
        if (arm.Length > 0)
        {
            return arm;
        }
    }
    return fallback;
}

static IEnumerable<string> KnownArms()
{
    yield return "A_benign_plain";
    yield return "A_malformed_trailer";
    yield return "G_legit_8k_trailer";
    yield return "D_trailer_len_1GB_default";
    yield return "D_trailer_len_2GB";
    yield return "E_compressed_trailer_bomb_default";
    yield return "E_compressed_trailer_bomb_4m";
    yield return "E_bomb_1G";
    yield return "E_bomb_2G";
    yield return "F_compressed_trailer_benign";
    yield return "S_stream_benign";
    yield return "S_stream_D_1GB";
    yield return "S_stream_E_bomb";
    yield return "T_A_benign_plain";
    yield return "T_D_trailer_len_1GB_default";
    yield return "T_E_compressed_trailer_bomb_default";
    yield return "BAD_CONTENT_TYPE";
    yield return "GARBAGE_BODY";
    yield return "EMPTY_BODY";
}

static Plan BuildPlan(string requestedArm)
{
    var arm = requestedArm;
    var textMode = false;
    if (arm.StartsWith("T_", StringComparison.Ordinal))
    {
        textMode = true;
        arm = arm.Substring(2);
    }

    var benignTrailer = Encoding.ASCII.GetBytes("grpc-status: 0\r\nx-legit: yes\r\n");
    var benign = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(compressed: false, benignTrailer));
    var plan = arm switch
    {
        "A_benign_plain" => new Plan(benign, null),
        "A_malformed_trailer" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(false, Encoding.ASCII.GetBytes("BROKEN\r\n"))), null),
        "G_legit_8k_trailer" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(false, TrailerExactSize(8 * 1024))), null),
        "F_compressed_trailer_benign" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(true, GzipBytes(benignTrailer))), "gzip"),
        "D_trailer_len_1GB_default" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerHeader(1_000_000_000)), null),
        "D_trailer_len_2GB" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerHeader(2_000_000_000)), null),
        "E_compressed_trailer_bomb_default" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(true, GzipZeros(512L * 1024 * 1024))), "gzip"),
        "E_compressed_trailer_bomb_4m" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(true, GzipZeros(4L * 1024 * 1024))), "gzip"),
        "E_bomb_1G" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(true, GzipZeros(1024L * 1024 * 1024))), "gzip"),
        "E_bomb_2G" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(true, GzipZeros(2048L * 1024 * 1024))), "gzip"),
        "S_stream_benign" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(false, benignTrailer)), null),
        "S_stream_D_1GB" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerHeader(1_000_000_000)), null),
        "S_stream_E_bomb" => new Plan(Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }), TrailerFrame(true, GzipZeros(512L * 1024 * 1024))), "gzip"),
        "BAD_CONTENT_TYPE" => new Plan(benign, null, "text/plain"),
        "GARBAGE_BODY" => new Plan(Encoding.ASCII.GetBytes("this is not a grpc-web body"), null, "application/grpc-web"),
        "EMPTY_BODY" => new Plan(Array.Empty<byte>(), null),
        _ => throw new ArgumentException("unknown arm: " + requestedArm)
    };
    plan.TextMode = textMode;
    if (textMode)
    {
        plan.ContentType = "application/grpc-web-text";
    }
    return plan;
}

static byte[] MessageFrame(byte[] payload)
{
    var bytes = new byte[5 + payload.Length];
    bytes[0] = 0;
    BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(1), (uint)payload.Length);
    payload.CopyTo(bytes.AsSpan(5));
    return bytes;
}

static byte[] TrailerFrame(bool compressed, byte[] payload)
{
    var bytes = new byte[5 + payload.Length];
    bytes[0] = (byte)(0x80 | (compressed ? 1 : 0));
    BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(1), (uint)payload.Length);
    payload.CopyTo(bytes.AsSpan(5));
    return bytes;
}

static byte[] TrailerHeader(int length)
{
    var bytes = new byte[5];
    bytes[0] = 0x80;
    BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(1), (uint)length);
    return bytes;
}

static byte[] TrailerExactSize(int size)
{
    var sb = new StringBuilder();
    sb.Append("grpc-status: 0\r\n");
    var i = 0;
    while (sb.Length + 100 < size)
    {
        sb.Append("x-legit-").Append(i++).Append(": ").Append('a', 60).Append("\r\n");
    }
    var name = "x-fill-" + i + ": ";
    var need = size - sb.Length - name.Length - 2;
    sb.Append(name).Append('a', need).Append("\r\n");
    return Encoding.ASCII.GetBytes(sb.ToString());
}

static byte[] Concat(params byte[][] parts)
{
    var total = parts.Sum(p => p.Length);
    var result = new byte[total];
    var offset = 0;
    foreach (var part in parts)
    {
        part.CopyTo(result.AsSpan(offset));
        offset += part.Length;
    }
    return result;
}

static byte[] GzipBytes(byte[] data)
{
    using var output = new MemoryStream();
    using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
    {
        gzip.Write(data, 0, data.Length);
    }
    return output.ToArray();
}

static byte[] GzipZeros(long byteCount)
{
    using var output = new MemoryStream();
    using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
    {
        var chunk = new byte[1024 * 1024];
        var remaining = byteCount;
        while (remaining > 0)
        {
            var count = (int)Math.Min(chunk.Length, remaining);
            gzip.Write(chunk, 0, count);
            remaining -= count;
        }
    }
    return output.ToArray();
}

static string Sha(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));
static string OneLine(string value) => value.Replace('\r', ' ').Replace('\n', ' ');

internal sealed class Plan
{
    public Plan(byte[] body, string? encoding, string? contentType = null)
    {
        Body = body;
        Encoding = encoding;
        ContentType = contentType ?? "application/grpc-web";
    }

    public byte[] Body { get; }
    public string? Encoding { get; }
    public string ContentType { get; set; }
    public bool TextMode { get; set; }
}
