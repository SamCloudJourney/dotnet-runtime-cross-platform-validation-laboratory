// H02 round-2 inert loopback harness (sanitized; no secrets, no external targets).
// HTTP/3 (QUIC) SERVER-side protocol-state mutant matrix against stock Kestrel.
//
// One process = stock Kestrel HTTP/3 server (TLS, loopback) + HTTP/1 diagnostics listener
// + a raw HTTP/3 client built directly on System.Net.Quic (no HttpClient h3 abstraction) so
// every frame/stream is attacker-controlled. Each arm opens a fresh QUIC connection, sends
// one mutated HTTP/3 state sequence, records what the client observed (stream abort code /
// connection close code / served response) and what the APPLICATION layer saw (app log),
// then polls the HTTP/1 listener to prove the server is still serving other clients.
//
// No product modification. No mitigations disabled. Default Kestrel limits/protocol config.
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;

var h3Port = int.Parse(Environment.GetEnvironmentVariable("H3_PORT") ?? "5555");
var h1Port = int.Parse(Environment.GetEnvironmentVariable("H1_PORT") ?? (h3Port + 1).ToString());
var runTag = Environment.GetEnvironmentVariable("RUN_TAG") ?? "local";
var reqCounter = 0;
var appLog = new List<string>();
var appLogLock = new object();

void Sink(string s)
{
    lock (appLogLock) { appLog.Add(s); }
    Console.WriteLine($"{DateTime.UtcNow:O} {s}");
    Console.Out.Flush();
}

void Mark(string s) => Sink("MARK " + s);
void App(string s) => Sink("APP " + s);

List<string> TakeAppLog()
{
    lock (appLogLock)
    {
        var copy = appLog.Where(l => l.StartsWith("APP ", StringComparison.Ordinal)).ToList();
        appLog.RemoveAll(l => l.StartsWith("APP ", StringComparison.Ordinal));
        return copy;
    }
}

static string Fmt(string? s) => s == null ? "<null>" : s.Replace("\r", "\\r").Replace("\n", "\\n").Replace(" ", "_");

// ---------------- served-bits identity + environment ----------------
static X509Certificate2 CreateSelfSigned()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(
        X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
        new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));
    return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
}

var cert = CreateSelfSigned();

// ---------------- stock Kestrel server ----------------
var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o => { o.SingleLine = true; o.TimestampFormat = "HH:mm:ss.fff "; });
builder.Logging.SetMinimumLevel(LogLevel.Debug);
builder.Logging.AddFilter("Microsoft.AspNetCore.Server.Kestrel", LogLevel.Debug);
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting", LogLevel.Warning);
builder.Logging.AddFilter("Microsoft.Extensions.Hosting", LogLevel.Warning);

builder.WebHost.ConfigureKestrel(o =>
{
    // Documented, supported HTTP/3 configuration: TLS + Http3 (plus 1/2 on the same endpoint).
    o.Listen(IPAddress.Loopback, h3Port, l =>
    {
        l.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
        l.UseHttps(cert);
    });
    // Plain HTTP/1 diagnostics listener: proves the process/other clients still served.
    o.Listen(IPAddress.Loopback, h1Port, l => l.Protocols = HttpProtocols.Http1);
});

var app = builder.Build();

app.Run(async ctx =>
{
    if (ctx.Request.Path == "/alive")
    {
        ctx.Response.StatusCode = 200;
        await ctx.Response.WriteAsync("ALIVE");
        return;
    }

    var id = Interlocked.Increment(ref reqCounter);
    var bodyDetection = ctx.Features.Get<IHttpRequestBodyDetectionFeature>();
    var extConnect = ctx.Features.Get<IHttpExtendedConnectFeature>();
    string H(string name, string fallback = "<none>")
        => ctx.Request.Headers.TryGetValue(name, out var v) ? Fmt(v.ToString()) : fallback;
    string arm = H("x-arm", "-");

    var line = $"APP REQ id={id} arm={arm} proto={ctx.Request.Protocol} method={ctx.Request.Method} path={Fmt(ctx.Request.Path.Value)} " +
               $"isHttps={ctx.Request.IsHttps} canHaveBody={bodyDetection?.CanHaveBody} cl={Fmt(ctx.Request.ContentLength?.ToString())} " +
               $"te={H("te")} connection={H("connection")} transfer-encoding={H("transfer-encoding")} upgrade={H("upgrade")} " +
               $"keep-alive={H("keep-alive")} proxy-connection={H("proxy-connection")} " +
               $"extconnect={extConnect?.IsExtendedConnect} extproto={Fmt(extConnect?.Protocol)}";
    App(line);

    long total = 0;
    var buf = new byte[16384];
    try
    {
        int n;
        while ((n = await ctx.Request.Body.ReadAsync(buf)) > 0) { total += n; }
    }
    catch (Exception ex)
    {
        App($"BODYERR arm={arm} type={ex.GetType().Name}");
    }
    App($"BODY arm={arm} bytes={total}");

    try
    {
        var tf = ctx.Features.Get<IHttpRequestTrailersFeature>();
        if (tf?.Trailers is { Count: > 0 } trailers)
        {
            App($"TRAILERS arm={arm} count={trailers.Count} names={string.Join(",", trailers.Keys)} values={string.Join(",", trailers.Select(kv => Fmt(kv.Value.ToString())))}");
        }
    }
    catch (Exception ex)
    {
        App($"TRAILERERR arm={arm} type={ex.GetType().Name}");
    }

    ctx.Response.StatusCode = 200;
    try
    {
        await ctx.Response.WriteAsync("OK");
    }
    catch (Exception ex)
    {
        App($"RESPWRITEERR arm={arm} type={ex.GetType().Name}");
    }
});

app.Lifetime.ApplicationStarted.Register(() =>
{
    string kestrelInfo = "?";
    string sha = "?";
    string kestrelVersion = "?";
    try
    {
        var asm = Assembly.Load(new AssemblyName("Microsoft.AspNetCore.Server.Kestrel.Core"));
        kestrelInfo = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?";
        kestrelVersion = asm.GetName().Version?.ToString() ?? "?";
        try
        {
            using var fs = File.OpenRead(asm.Location!);
            sha = Convert.ToHexString(SHA256.HashData(fs));
        }
        catch (Exception e) { sha = "ERR:" + e.GetType().Name; }
    }
    catch (Exception ex) { kestrelInfo = "ERR:" + ex.GetType().Name; }

    var msquic = File.Exists("/usr/lib/x86_64-linux-gnu/libmsquic.so.2") || File.Exists("/usr/lib/x86_64-linux-gnu/libmsquic.so")
        || File.Exists("/usr/lib/aarch64-linux-gnu/libmsquic.so.2");
    Mark($"env run_tag={runTag} framework={RuntimeInformation.FrameworkDescription} os={RuntimeInformation.OSDescription} " +
         $"arch={RuntimeInformation.ProcessArchitecture} quic_supported={QuicConnection.IsSupported} msquic_lib_present={msquic} " +
         $"h3_port={h3Port} h1_port={h1Port}");
    Mark($"served kestrel_assembly_version={kestrelVersion} kestrel_informational={kestrelInfo} kestrel_core_sha256={sha}");
    Mark("SERVER_READY");
});

try
{
    await app.StartAsync();
}
catch (Exception ex)
{
    Mark($"startup_failed type={ex.GetType().Name} msg={Fmt(ex.Message)} inner={Fmt(ex.InnerException?.GetType().Name + ":" + ex.InnerException?.Message)} quic_supported={QuicConnection.IsSupported}");
    Console.Out.Flush();
    return 3;
}

// ---------------- HTTP/3 raw client primitives ----------------
static void Varint(List<byte> b, ulong v)
{
    if (v <= 0x3f) { b.Add((byte)v); return; }
    if (v <= 0x3fff) { b.Add((byte)(0x40 | (v >> 8))); b.Add((byte)v); return; }
    if (v <= 0x3fffffff)
    {
        b.Add((byte)(0x80 | (v >> 24))); b.Add((byte)(v >> 16)); b.Add((byte)(v >> 8)); b.Add((byte)v); return;
    }
    b.Add((byte)(0xc0 | (v >> 56))); b.Add((byte)(v >> 48)); b.Add((byte)(v >> 40)); b.Add((byte)(v >> 32));
    b.Add((byte)(v >> 24)); b.Add((byte)(v >> 16)); b.Add((byte)(v >> 8)); b.Add((byte)v);
}

static void PrefixedInt(List<byte> b, byte firstMask, int prefixBits, ulong v)
{
    ulong max = (1UL << prefixBits) - 1;
    if (v < max) { b.Add((byte)(firstMask | (byte)v)); return; }
    b.Add((byte)(firstMask | (byte)max));
    v -= max;
    while (v >= 128) { b.Add((byte)((v % 128) + 128)); v /= 128; }
    b.Add((byte)v);
}

static byte[] Frame(ulong type, byte[] payload)
{
    var b = new List<byte>();
    Varint(b, type);
    Varint(b, (ulong)payload.Length);
    b.AddRange(payload);
    return b.ToArray();
}

static byte[] FrameWithDeclaredLength(ulong type, ulong declaredLength, byte[] payload)
{
    var b = new List<byte>();
    Varint(b, type);
    Varint(b, declaredLength);
    b.AddRange(payload);
    return b.ToArray();
}

static byte[] SettingsFrame(params (ulong id, ulong value)[] pairs)
{
    var p = new List<byte>();
    foreach (var (id, value) in pairs) { Varint(p, id); Varint(p, value); }
    return Frame(0x04, p.ToArray());
}

// QPACK: required insert count = 0, base = 0 (no dynamic table; Kestrel never advertises capacity > 0
// for the request decoder path and rejects dynamic references with H3_INTERNAL_ERROR).
static List<byte> QpackStart() => new() { 0x00, 0x00 };

static void QpackIndexedStatic(List<byte> b, ulong index) => PrefixedInt(b, 0xC0, 6, index);

static void QpackLiteralStaticName(List<byte> b, ulong nameIndex, string value)
{
    PrefixedInt(b, 0x50, 4, nameIndex);
    var bytes = Encoding.ASCII.GetBytes(value);
    PrefixedInt(b, 0x00, 7, (ulong)bytes.Length);
    b.AddRange(bytes);
}

static void QpackLiteralNameValue(List<byte> b, string name, string value)
{
    // 0 0 1 N H nameLen(3+): literal name (no huffman), then value length 7+ (no huffman)
    var nameBytes = Encoding.ASCII.GetBytes(name);
    var valueBytes = Encoding.ASCII.GetBytes(value);
    PrefixedInt(b, 0x20, 3, (ulong)nameBytes.Length);
    b.AddRange(nameBytes);
    PrefixedInt(b, 0x00, 7, (ulong)valueBytes.Length);
    b.AddRange(valueBytes);
}

static byte[] HeadersFrame(byte[] block) => Frame(0x01, block);
static byte[] DataFrame(byte[] data) => Frame(0x00, data);
static byte[] GoAwayFrame(ulong id) { var p = new List<byte>(); Varint(p, id); return Frame(0x07, p.ToArray()); }
static byte[] MaxPushIdFrame(ulong id) { var p = new List<byte>(); Varint(p, id); return Frame(0x0d, p.ToArray()); }

static byte[] GetBlock(string path = "/", string authority = "localhost", string method = "GET", bool withPath = true,
    params (string name, string value)[] extra)
{
    var b = QpackStart();
    QpackIndexedStatic(b, method == "GET" ? 17UL : 20UL); // :method GET / POST
    QpackIndexedStatic(b, 23);                            // :scheme https
    if (withPath) QpackLiteralStaticName(b, 1, path);     // :path
    QpackLiteralStaticName(b, 0, authority);              // :authority
    foreach (var (name, value) in extra) QpackLiteralNameValue(b, name, value);
    return b.ToArray();
}

static byte[] ConnectBlock(bool extended, string protocol = "websocket")
{
    var b = QpackStart();
    QpackIndexedStatic(b, 15);                            // :method CONNECT
    QpackLiteralStaticName(b, 0, "localhost");            // :authority
    if (extended)
    {
        QpackIndexedStatic(b, 23);                        // :scheme https
        QpackLiteralStaticName(b, 1, "/");                // :path
        QpackLiteralNameValue(b, ":protocol", protocol);  // :protocol
    }
    return b.ToArray();
}

var ssl = new SslClientAuthenticationOptions
{
    ApplicationProtocols = [new SslApplicationProtocol("h3")],
    RemoteCertificateValidationCallback = (_, _, _, _) => true,
    TargetHost = "localhost"
};

async Task<QuicConnection> Conn(int maxUni = 3, int maxBidi = 10)
{
    var opts = new QuicClientConnectionOptions
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, h3Port),
        DefaultCloseErrorCode = 0x100,
        DefaultStreamErrorCode = 0x10c,
        MaxInboundBidirectionalStreams = maxBidi,
        MaxInboundUnidirectionalStreams = maxUni,
        ClientAuthenticationOptions = ssl
    };
    using var cts = new CancellationTokenSource(5000);
    return await QuicConnection.ConnectAsync(opts, cts.Token);
}

static async Task SendControlAsync(QuicConnection conn, params (ulong id, ulong value)[] settings)
{
    var ctrl = await conn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
    var head = new List<byte> { 0x00 };                  // control stream type
    head.AddRange(SettingsFrame(settings));
    await ctrl.WriteAsync(head.ToArray());
}

static string H3Code(long code) => code switch
{
    0x100 => "H3_NO_ERROR", 0x101 => "H3_GENERAL_PROTOCOL_ERROR", 0x102 => "H3_INTERNAL_ERROR",
    0x103 => "H3_STREAM_CREATION_ERROR", 0x104 => "H3_CLOSED_CRITICAL_STREAM", 0x105 => "H3_FRAME_UNEXPECTED",
    0x106 => "H3_FRAME_ERROR", 0x107 => "H3_EXCESSIVE_LOAD", 0x108 => "H3_ID_ERROR", 0x109 => "H3_SETTINGS_ERROR",
    0x10a => "H3_MISSING_SETTINGS", 0x10b => "H3_REQUEST_REJECTED", 0x10c => "H3_REQUEST_CANCELLED",
    0x10d => "H3_REQUEST_INCOMPLETE", 0x10e => "H3_MESSAGE_ERROR", 0x10f => "H3_CONNECT_ERROR",
    0x110 => "H3_VERSION_FALLBACK", _ => "code"
};

static string Exc(Exception ex)
{
    if (ex is QuicException q)
    {
        return $"QUICERR({q.QuicError},app=0x{q.ApplicationErrorCode:x}:{H3Code((long)(q.ApplicationErrorCode ?? 0))},msg={Fmt(q.Message)})";
    }
    return $"{ex.GetType().Name}:{Fmt(ex.Message)}";
}

async Task<string> ReadStreamAsync(QuicStream stream, int ms = 2500)
{
    var buf = new byte[8192];
    using var cts = new CancellationTokenSource(ms);
    try
    {
        var n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), cts.Token);
        if (n == 0) return "EOF";
        return $"RESP bytes={n} hex={Convert.ToHexString(buf, 0, Math.Min(n, 24))}";
    }
    catch (OperationCanceledException) { return "NO_RESPONSE"; }
    catch (Exception ex) { return Exc(ex); }
}

async Task<string> TryValidRequestAsync(QuicConnection conn, string armTag, int ms = 2500)
{
    try
    {
        var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
        var block = GetBlock("/after", extra: [("x-arm", armTag + "-after")]);
        await req.WriteAsync(HeadersFrame(block));
        req.CompleteWrites();
        var r = await ReadStreamAsync(req, ms);
        return "AFTER_" + r;
    }
    catch (Exception ex) { return "AFTER_" + Exc(ex); }
}

async Task<string> AliveProbe()
{
    try
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
        var resp = await http.GetAsync($"http://127.0.0.1:{h1Port}/alive");
        var body = await resp.Content.ReadAsStringAsync();
        return resp.IsSuccessStatusCode && body.Contains("ALIVE") ? "YES" : $"NO(status={(int)resp.StatusCode})";
    }
    catch (Exception ex) { return "NO(" + ex.GetType().Name + ")"; }
}

async Task Arm(string name, Func<QuicConnection, Task<string>> body)
{
    TakeAppLog(); // reset buffer
    Mark($"ARM_BEGIN {name}");
    string result;
    try
    {
        await using var conn = await Conn();
        await SendControlAsync(conn, (0x01UL, 0UL), (0x06UL, 65536UL), (0x07UL, 0UL)); // QPACK max table 0, max field section, blocked streams
        result = await body(conn);
        try { await conn.CloseAsync(0x100); } catch { }
    }
    catch (Exception ex) { result = "CONN_" + Exc(ex); }

    await Task.Delay(150);
    var alive = await AliveProbe();
    var appLines = TakeAppLog().Where(l => !l.Contains("alive") && !l.Contains("/alive")).ToList();
    Mark($"PROBE arm={name} result={Fmt(result)} alive={alive} app_lines={appLines.Count}");
    foreach (var l in appLines) Sink("ARM_APPLOG " + l);
}

void Fail(string what) => Mark("HARNESS_FAIL " + what);

// ---------------- the mutant matrix ----------------
var pass = Environment.GetEnvironmentVariable("PASS") ?? "1";
Mark($"MATRIX_BEGIN run_tag={runTag} pass={pass}");

// A01 benign baseline: well-formed GET, fin after HEADERS.
await Arm("a01_baseline_get", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(GetBlock("/ok", extra: [("x-arm", "a01_baseline_get")])));
    req.CompleteWrites();
    return await ReadStreamAsync(req);
});

// A02 DATA frame before HEADERS (RFC 9114 7.2.1 -> connection error H3_FRAME_UNEXPECTED).
await Arm("a02_data_before_headers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(DataFrame("HELLO"u8.ToArray()));
    var read = await ReadStreamAsync(req, 1500);
    return read + " | " + await TryValidRequestAsync(conn, "a02_data_before_headers");
});

// A03 SETTINGS frame on a request stream (control-stream-only frame -> H3_FRAME_UNEXPECTED connection error).
await Arm("a03_settings_on_request_stream", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(SettingsFrame((0x01UL, 0UL)));
    var read = await ReadStreamAsync(req, 1500);
    return read + " | " + await TryValidRequestAsync(conn, "a03_settings_on_request_stream");
});

// A04 PUSH_PROMISE from client on a request stream (server-only frame -> H3_FRAME_UNEXPECTED).
await Arm("a04_push_promise_from_client", async conn =>
{
    var payload = new List<byte>();
    Varint(payload, 0);                       // push ID 0
    payload.AddRange(GetBlock("/push"));
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(Frame(0x05, payload.ToArray()));
    var read = await ReadStreamAsync(req, 1500);
    return read + " | " + await TryValidRequestAsync(conn, "a04_push_promise_from_client");
});

// A05 third HEADERS section after trailers (frame after trailers -> H3_FRAME_UNEXPECTED).
await Arm("a05_headers_after_trailers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(HeadersFrame(GetBlock("/t", extra: [("x-arm", "a05")])));
    w.AddRange(HeadersFrame(QpackStart().ToArray()));            // trailers (empty section)
    w.AddRange(HeadersFrame(QpackStart().ToArray()));            // illegal third section
    await req.WriteAsync(w.ToArray());
    req.CompleteWrites();
    var read = await ReadStreamAsync(req, 1500);
    return read + " | " + await TryValidRequestAsync(conn, "a05_headers_after_trailers");
});

// A06 DATA after trailers (frame after trailers -> H3_FRAME_UNEXPECTED, connection error).
await Arm("a06_data_after_trailers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(HeadersFrame(GetBlock("/t", extra: [("x-arm", "a06")])));
    w.AddRange(HeadersFrame(QpackStart().ToArray()));            // trailers
    w.AddRange(DataFrame("X"u8.ToArray()));                       // illegal DATA after trailers
    await req.WriteAsync(w.ToArray());
    req.CompleteWrites();
    var read = await ReadStreamAsync(req, 1500);
    return read + " | " + await TryValidRequestAsync(conn, "a06_data_after_trailers");
});

// A07 unknown (GREASE-shaped) frame before HEADERS: RFC 9114 9/7.2 -> MUST be ignored, request served.
await Arm("a07_unknown_frame_before_headers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(Frame(0x21, new byte[] { 0xde, 0xad, 0xbe, 0xef })); // GREASE frame type, arbitrary payload
    w.AddRange(HeadersFrame(GetBlock("/after-unknown", extra: [("x-arm", "a07_unknown_frame_before_headers")])));
    await req.WriteAsync(w.ToArray());
    req.CompleteWrites();
    return await ReadStreamAsync(req);
});

// A08 valid request with an (empty) trailer section: benign trailer control for A05/A06.
await Arm("a08_valid_empty_trailers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(HeadersFrame(GetBlock("/trailers-ok", extra: [("x-arm", "a08_valid_empty_trailers")])));
    w.AddRange(HeadersFrame(QpackStart().ToArray()));
    await req.WriteAsync(w.ToArray());
    req.CompleteWrites();
    return await ReadStreamAsync(req);
});

// A09 truncated HEADERS frame then clean FIN (RFC 9114 7.1: incomplete frame = H3_REQUEST_INCOMPLETE-ish;
// public PR aspnetcore#70942 says incomplete-frame state was previously accepted at clean EOF).
await Arm("a09_truncated_headers_fin", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(FrameWithDeclaredLength(0x01, 100, GetBlock("/trunc").Take(12).ToArray()));
    await req.WriteAsync(w.ToArray());
    req.CompleteWrites();
    var read = await ReadStreamAsync(req, 1500);
    return read + " | " + await TryValidRequestAsync(conn, "a09_truncated_headers_fin");
});

// A10 truncated trailer HEADERS frame then clean FIN (same public-record area, trailer variant).
await Arm("a10_truncated_trailers_fin", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(HeadersFrame(GetBlock("/trunc-trailers", extra: [("x-arm", "a10_truncated_trailers_fin")])));
    w.AddRange(DataFrame("BODY"u8.ToArray()));
    w.AddRange(FrameWithDeclaredLength(0x01, 60, new byte[] { 0x00, 0x00, 0x40 }));
    await req.WriteAsync(w.ToArray());
    req.CompleteWrites();
    var read = await ReadStreamAsync(req, 2000);
    return read + " | " + await TryValidRequestAsync(conn, "a10_truncated_trailers_fin");
});

// A11 request stream FIN with no HEADERS: RFC 9114 4.1 -> H3_REQUEST_INCOMPLETE stream error.
await Arm("a11_fin_without_headers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    req.CompleteWrites();
    return await ReadStreamAsync(req, 1500);
});

// A12 duplicate :path pseudo-header (malformed message -> stream error H3_MESSAGE_ERROR).
await Arm("a12_duplicate_path_pseudo", async conn =>
{
    var block = QpackStart();
    QpackIndexedStatic(block, 17);         // :method GET
    QpackIndexedStatic(block, 23);         // :scheme https
    QpackLiteralStaticName(block, 1, "/a");
    QpackLiteralStaticName(block, 1, "/b"); // duplicate :path
    QpackLiteralStaticName(block, 0, "localhost");
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(block.ToArray()));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2000);
});

// A13 pseudo-header after a regular header (RFC 9114 4.3 -> malformed).
await Arm("a13_pseudo_after_regular", async conn =>
{
    var block = QpackStart();
    QpackIndexedStatic(block, 17);                    // :method GET
    QpackIndexedStatic(block, 23);                    // :scheme https
    QpackLiteralNameValue(block, "x-foo", "bar");     // regular header first
    QpackLiteralStaticName(block, 1, "/late");        // :path after regular header
    QpackLiteralStaticName(block, 0, "localhost");
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(block.ToArray()));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2000);
});

// A14 literal "te: gzip" (rejected by both shipped trains: connection-specific header, RFC 9114 4.2).
await Arm("a14_te_gzip_literal", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(GetBlock("/te", extra: [("x-arm", "a14_te_gzip_literal"), ("te", "gzip")])));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2000);
});

// A15 literal "transfer-encoding: chunked": RFC 9114 4.2 connection-specific; v10.0.16 lacked the extended
// name list (public fix PR #66669/#67584 shipped in 11.0.1) -> served-train differential readback.
await Arm("a15_transfer_encoding_literal", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(GetBlock("/te-chunked", extra: [("x-arm", "a15_transfer_encoding_literal"), ("transfer-encoding", "chunked")])));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2000);
});

// A16 "connection: keep-alive" literal (also connection-specific per RFC 9114 4.2).
await Arm("a16_connection_header_literal", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(GetBlock("/conn", extra: [("x-arm", "a16_connection_header_literal"), ("connection", "keep-alive")])));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2000);
});

// A17 client GOAWAY on its control stream, then a fresh request stream (graceful-stop semantics).
await Arm("a17_client_goaway_then_request", async conn =>
{
    var ctrl = await conn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
    var head = new List<byte> { 0x00 };
    head.AddRange(SettingsFrame((0x01UL, 0UL)));
    head.AddRange(GoAwayFrame(0));
    await ctrl.WriteAsync(head.ToArray());
    await Task.Delay(300);
    return await TryValidRequestAsync(conn, "a17_after_goaway");
});

// A18 client control stream closed (FIN) after SETTINGS: RFC 9114 6.2.1 critical-stream closure.
await Arm("a18_control_stream_close", async conn =>
{
    var ctrl = await conn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
    var head = new List<byte> { 0x00 };
    head.AddRange(SettingsFrame((0x01UL, 0UL)));
    await ctrl.WriteAsync(head.ToArray());
    ctrl.CompleteWrites();      // FIN the client control stream
    await Task.Delay(300);
    var read = await TryValidRequestAsync(conn, "a18_after_control_close");
    return read;
});

// A19 duplicate control stream (H3_STREAM_CREATION_ERROR, RFC 9114 6.2.1).
await Arm("a19_duplicate_control_stream", async conn =>
{
    var ctrl2 = await conn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
    var head = new List<byte> { 0x00 };
    head.AddRange(SettingsFrame((0x01UL, 0UL)));
    await ctrl2.WriteAsync(head.ToArray());
    await Task.Delay(300);
    return await TryValidRequestAsync(conn, "a19_after_dup_control");
});

// A20 client-created push stream type 0x01 (server-only stream type; RFC 9114 6.2 -> connection error).
await Arm("a20_client_push_stream_type", async conn =>
{
    var uni = await conn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
    await uni.WriteAsync(new byte[] { 0x01, 0x01, 0x02, 0x03 });
    uni.CompleteWrites();
    await Task.Delay(300);
    return await TryValidRequestAsync(conn, "a20_after_push_type");
});

// A21 reserved/GREASE unidirectional stream type 0x21 (0x1f*0+0x21): RFC 9114 6.2.3 says ignore, not error.
await Arm("a21_client_grease_stream_type", async conn =>
{
    var uni = await conn.OpenOutboundStreamAsync(QuicStreamType.Unidirectional);
    await uni.WriteAsync(new byte[] { 0x21, 0xde, 0xad });
    uni.CompleteWrites();
    await Task.Delay(300);
    return await TryValidRequestAsync(conn, "a21_after_grease_type");
});

// A22 client resets the server's outbound control stream (accept inbound uni, read, then abort it).
await Arm("a22_reset_server_control_stream", async conn =>
{
    string detail;
    try
    {
        using var cts = new CancellationTokenSource(2500);
        var serverCtrl = await conn.AcceptInboundStreamAsync(cts.Token);
        var buf = new byte[256];
        _ = await serverCtrl.ReadAsync(buf.AsMemory(), cts.Token);
        serverCtrl.Abort(QuicAbortDirection.Read, 0);   // RESET/STOP_SENDING the server control stream
        detail = "server_ctrl_aborted_read_direction";
        await Task.Delay(300);
    }
    catch (Exception ex) { detail = "accept_" + Exc(ex); }
    return detail + " | " + await TryValidRequestAsync(conn, "a22_after_server_ctrl_reset");
});

// A23 reset a request stream before Kestrel has read its stream header (public issue #70396 shape; the
// issue is WebTransport-specific, this measures the plain request-stream path).
await Arm("a23_reset_before_header", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    req.Abort(QuicAbortDirection.Write, 0);
    await Task.Delay(250);
    return await TryValidRequestAsync(conn, "a23_after_early_reset");
});

// A24 reset after a partial HEADERS frame was written.
await Arm("a24_reset_after_partial_headers", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(FrameWithDeclaredLength(0x01, 80, GetBlock("/partial").Take(9).ToArray()));
    req.Abort(QuicAbortDirection.Write, 0);
    await Task.Delay(250);
    return await TryValidRequestAsync(conn, "a24_after_partial_reset");
});

// A25 plain CONNECT dispatch (RFC 9114 4.4): app-layer request view readback (not a claim; #46002 is public H2 design).
await Arm("a25_plain_connect", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(ConnectBlock(extended: false)));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2500);
});

// A26 extended CONNECT with :protocol (WebTransport switch off): app-layer view readback.
await Arm("a26_extended_connect_protocol", async conn =>
{
    var req = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await req.WriteAsync(HeadersFrame(ConnectBlock(extended: true)));
    req.CompleteWrites();
    return await ReadStreamAsync(req, 2500);
});

// A27 pooled-stream reuse: POST with DATA first, then a bodyless GET on the same QUIC connection
// (public issue #70845: _requestBodyStarted not reset on reused Http3Stream -> CanHaveBody=True on GET).
await Arm("a27_post_body_then_bodyless_get", async conn =>
{
    var post = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var w = new List<byte>();
    w.AddRange(HeadersFrame(GetBlock("/body", method: "POST", extra: [("x-arm", "a27_post_body_then_bodyless_get"), ("content-length", "5")])));
    w.AddRange(DataFrame("HELLO"u8.ToArray()));
    await post.WriteAsync(w.ToArray());
    post.CompleteWrites();
    var r1 = await ReadStreamAsync(post, 2000);
    await Task.Delay(150);
    var get = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    await get.WriteAsync(HeadersFrame(GetBlock("/no-body", extra: [("x-arm", "a27_post_body_then_bodyless_get-2")])));
    get.CompleteWrites();
    var r2 = await ReadStreamAsync(get, 2000);
    return "post=" + r1 + " get=" + r2;
});

Mark("MATRIX_END");

var aliveFinal = await AliveProbe();
Mark($"FINAL alive={aliveFinal}");
Mark("SHUTDOWN_BEGIN");
var stopTask = app.StopAsync();
var finished = await Task.WhenAny(stopTask, Task.Delay(TimeSpan.FromSeconds(15)));
Mark($"SHUTDOWN exit_completed={finished == stopTask}");
if (finished != stopTask)
{
    Console.Out.Flush();
    return 0;
}
try { await stopTask; } catch (Exception ex) { Mark("SHUTDOWN_THREW " + Exc(ex)); }
Mark("DONE");
Console.Out.Flush();
return 0;
