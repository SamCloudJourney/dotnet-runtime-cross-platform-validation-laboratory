// H10 round-3 inert synthetic gRPC-Web probe for the .NET Framework 4.8 train (net462 client asset +
// netstandard2.0 grpc-web asset, both from the served 2.85.0 release). Synthetic loopback bytes only:
// a local raw-socket HTTP/1.1 test double serves fixed synthetic grpc-web response bytes; no third-party
// targets, no real services, no secrets, no protocol logic beyond framing.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Grpc.Core;
using Grpc.Net.Client;
using Grpc.Net.Client.Web;

internal static class Program
{
    private static int Port = 43101;
    private static string Arm = "A_benign_plain";
    private static string ExternalUrl;
    private static string ExternalArm;
    private static int? ClientLimit;
    private static bool TextMode;
    private static byte[] Body = new byte[0];
    private static string EncodingHeader;
    private static string ContentType = "application/grpc-web";
    private static TcpListener Listener;

    private static int Main(string[] args)
    {
        Arm = Environment.GetEnvironmentVariable("U29_ARM") ?? "A_benign_plain";
        int p;
        if (int.TryParse(Environment.GetEnvironmentVariable("U29_PORT"), out p)) { Port = p; }
        ExternalUrl = Environment.GetEnvironmentVariable("H10_EXTERNAL_URL");
        ExternalArm = Environment.GetEnvironmentVariable("H10_EXTERNAL_ARM");
        int lim;
        if (int.TryParse(Environment.GetEnvironmentVariable("H10_CLIENT_LIMIT"), out lim)) { ClientLimit = lim; }

        Console.WriteLine("R3N48|ARM=" + Arm);
        Console.WriteLine("R3N48|RUNTIME=" + RuntimeInformation.FrameworkDescription);
        Console.WriteLine("R3N48|OS=" + RuntimeInformation.OSDescription + "|ARCH=" + RuntimeInformation.ProcessArchitecture);
        Console.WriteLine("R3N48|CLIENT_LIMIT=" + (ClientLimit.HasValue ? ClientLimit.Value.ToString() : "(default)"));
        Console.WriteLine("R3N48|EXTERNAL_URL=" + (ExternalUrl ?? "(none)") + "|EXTERNAL_ARM=" + (ExternalArm ?? "(none)"));
        PrintAssembly("Grpc.Net.Client.Web", typeof(GrpcWebHandler).Assembly);
        PrintAssembly("Grpc.Net.Client", typeof(GrpcChannel).Assembly);
        try
        {
            AppDomain.MonitoringIsEnabled = true;
            Console.WriteLine("R3N48|APPDOMAIN_MONITORING=enabled");
        }
        catch (Exception ex)
        {
            Console.WriteLine("R3N48|APPDOMAIN_MONITORING=failed|" + OneLine(ex.Message));
        }

        try
        {
            return RunAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Console.WriteLine("R3N48|FATAL|" + ex.GetType().FullName + "|" + OneLine(ex.Message));
            return 70;
        }
    }

    private static async Task<int> RunAsync()
    {
        BuildPlan(ExternalUrl != null ? (ExternalArm ?? Arm) : Arm);
        string baseUrl;
        if (ExternalUrl != null)
        {
            baseUrl = ExternalUrl;
            Console.WriteLine("R3N48|EXTERNAL_MODE|" + baseUrl);
        }
        else
        {
            Listener = new TcpListener(IPAddress.Loopback, Port);
            Listener.Start();
            var accept = Task.Run(AcceptLoop);
            baseUrl = "http://127.0.0.1:" + Port;
            Console.WriteLine("R3N48|SERVER_STARTED|" + baseUrl);
        }

        var httpHandler = new HttpClientHandler();
        var grpcWeb = new GrpcWebHandler(TextMode ? GrpcWebMode.GrpcWebText : GrpcWebMode.GrpcWeb, httpHandler);
        var options = new GrpcChannelOptions { HttpHandler = grpcWeb };
        if (ClientLimit.HasValue) { options.MaxReceiveMessageSize = ClientLimit.Value; }

        var method = new Method<byte[], byte[]>(
            MethodType.Unary, "greet.Greeter", "SayHello",
            Marshallers.Create<byte[]>(b => b, d => d),
            Marshallers.Create<byte[]>(b => b, d => d));

        long allocBefore = AllocatedBytes();
        long memBefore = GC.GetTotalMemory(false);
        var sw = Stopwatch.StartNew();
        string outcome;
        long replyLen = -1;
        try
        {
            using (var channel = GrpcChannel.ForAddress(baseUrl, options))
            {
                var invoker = channel.CreateCallInvoker();
                var call = invoker.AsyncUnaryCall(method, null, new CallOptions(deadline: DateTime.UtcNow.AddSeconds(150)), new byte[] { 0x01 });
                var reply = await call.ResponseAsync.ConfigureAwait(false);
                var trailers = call.GetTrailers();
                replyLen = reply.Length;
                outcome = "SUCCESS|trailers=" + trailers.Count;
            }
        }
        catch (RpcException ex)
        {
            var inner = ex.InnerException;
            while (inner != null && inner.InnerException != null) { inner = inner.InnerException; }
            outcome = ex.StatusCode + "|" + OneLine(ex.Status.Detail) + (inner != null ? "|INNER=" + inner.GetType().Name + ":" + OneLine(inner.Message) : "");
        }
        catch (OutOfMemoryException ex)
        {
            outcome = "OOM|" + OneLine(ex.Message);
        }
        catch (Exception ex)
        {
            outcome = "EXCEPTION|" + ex.GetType().Name + "|" + OneLine(ex.Message);
        }
        sw.Stop();
        Thread.Sleep(100);

        long allocAfter = AllocatedBytes();
        long memAfter = GC.GetTotalMemory(false);
        long peakWs = 0, privWs = 0;
        try
        {
            var proc = Process.GetCurrentProcess();
            peakWs = proc.PeakWorkingSet64;
            privWs = proc.PrivateMemorySize64;
        }
        catch { }
        Console.WriteLine("R3N48|RESULT|" + Arm
            + "|ALLOC_B=" + Math.Max(0, allocAfter - allocBefore)
            + "|GC_MEM_DELTA_B=" + (memAfter - memBefore)
            + "|PEAK_WS=" + peakWs
            + "|PRIV_WS=" + privWs
            + "|MS=" + sw.ElapsedMilliseconds
            + "|OUTCOME=" + outcome
            + "|REPLY_LEN=" + replyLen
            + "|BODY_BYTES=" + Body.Length
            + "|TEXT_MODE=" + TextMode
            + "|ENCODING=" + (EncodingHeader ?? "(none)"));
        if (Listener != null) { try { Listener.Stop(); } catch { } }
        return 0;
    }

    private static void AcceptLoop()
    {
        while (true)
        {
            TcpClient client;
            try { client = Listener.AcceptTcpClient(); }
            catch { return; }
            Task.Run(() => HandleClient(client));
        }
    }

    private static void HandleClient(TcpClient client)
    {
        try
        {
            using (client)
            using (var ns = client.GetStream())
            {
                var buf = new byte[65536];
                int total = 0, headerEnd = -1;
                while (total < buf.Length)
                {
                    int n = ns.Read(buf, total, buf.Length - total);
                    if (n <= 0) { break; }
                    total += n;
                    for (int i = total - n - 3; i <= total - 4; i++)
                    {
                        if (i < 0) { continue; }
                        if (buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10) { headerEnd = i + 4; break; }
                    }
                    if (headerEnd > 0) { break; }
                }
                if (headerEnd < 0) { return; }
                var header = Encoding.ASCII.GetString(buf, 0, headerEnd);
                int contentLength = 0;
                foreach (var line in header.Split(new[] { "\r\n" }, StringSplitOptions.None))
                {
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                    {
                        int.TryParse(line.Substring(15).Trim(), out contentLength);
                    }
                }
                int consumed = total - headerEnd;
                while (consumed < contentLength)
                {
                    int n = ns.Read(buf, 0, Math.Min(buf.Length, contentLength - consumed));
                    if (n <= 0) { break; }
                    consumed += n;
                }
                var responseHead = Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: " + ContentType + "\r\n"
                    + (EncodingHeader != null ? "grpc-encoding: " + EncodingHeader + "\r\n" : string.Empty)
                    + "Content-Length: " + Body.Length + "\r\n"
                    + "Connection: close\r\n\r\n");
                ns.Write(responseHead, 0, responseHead.Length);
                ns.Write(Body, 0, Body.Length);
                ns.Flush();
            }
        }
        catch
        {
            // Synthetic test double: connection errors end this request only.
        }
    }

    private static void BuildPlan(string requestedArm)
    {
        var arm = requestedArm ?? "A_benign_plain";
        TextMode = false;
        if (arm.StartsWith("T_", StringComparison.Ordinal)) { TextMode = true; arm = arm.Substring(2); }
        var benignTrailer = Encoding.ASCII.GetBytes("grpc-status: 0\r\nx-legit: yes\r\n");
        var benign = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(benignTrailer, false));
        ContentType = "application/grpc-web";
        switch (arm)
        {
            case "A_benign_plain": Body = benign; break;
            case "A_malformed_trailer":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(Encoding.ASCII.GetBytes("BROKEN\r\n"), false));
                break;
            case "G_legit_8k_trailer":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(LegitTrailerBytes(8 * 1024), false));
                break;
            case "F_compressed_trailer_benign":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(GzipZeros(0, benignTrailer), true));
                EncodingHeader = "gzip";
                break;
            case "D3_trailer_len_small_recovery":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(Encoding.ASCII.GetBytes("grpc-status: 0\r\n"), false));
                break;
            case "B_msg_over_limit":
                Body = Concat(MessageFrame(new byte[8 * 1024 * 1024], false), TrailerFrame(benignTrailer, false));
                break;
            case "C_compressed_msg_over_limit":
                Body = Concat(MessageFrame(GzipZeros(8L * 1024 * 1024), true), TrailerFrame(benignTrailer, false));
                EncodingHeader = "gzip";
                break;
            case "C2_reverse_compressed_msg_accepted":
                Body = Concat(MessageFrame(GzipZeros(8L * 1024 * 1024), true), TrailerFrame(benignTrailer, false));
                EncodingHeader = "gzip";
                break;
            case "D_trailer_len_1GB_default":
            case "D_limit_1024":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerHeader(1_000_000_000));
                break;
            case "D_maxint_trailer_len":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerHeader(int.MaxValue));
                break;
            case "D_trailer_len_2GB":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerHeader(2_000_000_000));
                break;
            case "E_compressed_trailer_bomb_default":
            case "E_limit_1024":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(GzipZeros(512L * 1024 * 1024), true));
                EncodingHeader = "gzip";
                break;
            case "E_bomb_1G":
                Body = Concat(MessageFrame(new byte[] { 0x11, 0x22, 0x33, 0x44 }, false), TrailerFrame(GzipZeros(1024L * 1024 * 1024), true));
                EncodingHeader = "gzip";
                break;
            case "T_A_benign_plain":
            case "A_benign_plain_text":
                Body = benign; break;
            default:
                throw new ArgumentException("unknown arm: " + requestedArm);
        }
        if (TextMode)
        {
            ContentType = "application/grpc-web-text";
            Body = Encoding.ASCII.GetBytes(Convert.ToBase64String(Body));
        }
    }

    private static byte[] LegitTrailerBytes(int target)
    {
        // Valid grpc-web metadata bytes (header lines), synthetic padding only.
        var sb = new StringBuilder();
        sb.Append("grpc-status: 0\r\n");
        int i = 0;
        while (sb.Length < target - 40)
        {
            sb.Append("x-pad").Append(i.ToString("D4")).Append(": ").Append(new string('a', 40)).Append("\r\n");
            i++;
        }
        return Encoding.ASCII.GetBytes(sb.ToString());
    }

    private static byte[] MessageFrame(byte[] payload, bool compressed)
    {
        var frame = new byte[5 + payload.Length];
        frame[0] = (byte)(compressed ? 0x01 : 0x00);
        WriteUInt32BigEndian(frame, 1, (uint)payload.Length);
        Buffer.BlockCopy(payload, 0, frame, 5, payload.Length);
        return frame;
    }

    private static byte[] TrailerFrame(byte[] payload, bool compressed)
    {
        var frame = new byte[5 + payload.Length];
        frame[0] = (byte)(0x80 | (compressed ? 0x01 : 0x00));
        WriteUInt32BigEndian(frame, 1, (uint)payload.Length);
        Buffer.BlockCopy(payload, 0, frame, 5, payload.Length);
        return frame;
    }

    private static byte[] TrailerHeader(int declaredLength)
    {
        var frame = new byte[5];
        frame[0] = 0x80;
        WriteUInt32BigEndian(frame, 1, (uint)declaredLength);
        return frame;
    }

    private static byte[] GzipZeros(long bytes, byte[] prefix = null)
    {
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, true))
            {
                if (prefix != null) { gz.Write(prefix, 0, prefix.Length); }
                var chunk = new byte[65536];
                long left = bytes;
                while (left > 0)
                {
                    int n = (int)Math.Min(chunk.Length, left);
                    gz.Write(chunk, 0, n);
                    left -= n;
                }
            }
            return ms.ToArray();
        }
    }

    private static void WriteUInt32BigEndian(byte[] buffer, int offset, uint value)
    {
        buffer[offset] = (byte)(value >> 24);
        buffer[offset + 1] = (byte)(value >> 16);
        buffer[offset + 2] = (byte)(value >> 8);
        buffer[offset + 3] = (byte)value;
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var result = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, result, 0, a.Length);
        Buffer.BlockCopy(b, 0, result, a.Length, b.Length);
        return result;
    }

    private static long AllocatedBytes()
    {
        try { return AppDomain.CurrentDomain.MonitoringTotalAllocatedMemorySize; }
        catch { return -1; }
    }

    private static void PrintAssembly(string name, Assembly assembly)
    {
        string sha = "(unavailable)";
        try
        {
            if (!string.IsNullOrEmpty(assembly.Location))
            {
                using (var sha256 = SHA256.Create())
                using (var fs = File.OpenRead(assembly.Location))
                {
                    sha = BitConverter.ToString(sha256.ComputeHash(fs)).Replace("-", string.Empty);
                }
            }
        }
        catch { }
        Console.WriteLine("R3N48|ASM|" + name + "|" + assembly.GetName().Version + "|" + assembly.ImageRuntimeVersion + "|SHA256=" + sha);
    }

    private static string OneLine(string value)
    {
        if (value == null) { return string.Empty; }
        return value.Replace('\r', ' ').Replace('\n', ' ').Replace("|", "/");
    }
}
