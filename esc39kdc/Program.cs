// ESC-39 rung-3 attempt: KDC-backed Kerberos relay acceptance against served 11.0.1.
// Inert, loopback only, synthetic realm (ESC39.TEST) + synthetic certificates. No real
// credentials, no third-party service. Structure:
//   client --TLS(cert F)--> front relay --TLS(cert B)--> Kestrel+AddNegotiate backend
// The client binds its Kerberos exchange to the FRONT TLS channel (cert F). The front
// terminates TLS and opens its own TLS connection to the backend; the backend's Kestrel
// channel binding is its own certificate B. A bound backend must reject the relay
// (BadBinding); the PSS backend has no binding to check and would accept it.

using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal static class KdcProbe
{
    private static readonly List<string> BackendLog = new();
    private static readonly object Gate = new();

    private static async Task<int> Main()
    {
        Console.WriteLine($"ENV_OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"ENV_FRAMEWORK={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"ENV_RUNTIME_VERSION={Environment.Version}");
        Console.WriteLine($"KRB5CCNAME={Environment.GetEnvironmentVariable("KRB5CCNAME")}");
        Console.WriteLine($"KRB5_KTNAME={Environment.GetEnvironmentVariable("KRB5_KTNAME")}");
        Console.WriteLine($"KRB5_CONFIG={Environment.GetEnvironmentVariable("KRB5_CONFIG")}");
        Console.WriteLine($"HOSTNAME={Dns.GetHostName()}");

        using RSA frontKey = RSA.Create(2048);
        using RSA pssKey = RSA.Create(2048);
        using RSA pkcs1Key = RSA.Create(2048);
        using X509Certificate2 frontCert = SelfSigned(frontKey, "localhost-front-pkcs1");
        using X509Certificate2 pssCert = SelfSigned(pssKey, "localhost-backend-pss", RSASignaturePadding.Pss);
        using X509Certificate2 pkcs1Cert = SelfSigned(pkcs1Key, "localhost-backend-pkcs1");
        Console.WriteLine($"CERT front sigalg={frontCert.SignatureAlgorithm.Value} sha256={Sha256(frontCert)}");
        Console.WriteLine($"CERT pss sigalg={pssCert.SignatureAlgorithm.Value} sha256={Sha256(pssCert)}");
        Console.WriteLine($"CERT pkcs1 sigalg={pkcs1Cert.SignatureAlgorithm.Value} sha256={Sha256(pkcs1Cert)}");

        string selfTest = await GssSelfTest();
        Console.WriteLine($"SELFTEST {selfTest}");

        RelayResult pss = await RunRelayArm("PSS", pssCert, frontCert);
        Console.WriteLine($"RELAY PSS {pss}");
        RelayResult pkcs1 = await RunRelayArm("PKCS1", pkcs1Cert, frontCert);
        Console.WriteLine($"RELAY PKCS1 {pkcs1}");
        Console.WriteLine($"RESULT_RELAY PSS={pss.Accepted} PKCS1={pkcs1.Accepted}");
        Console.WriteLine("ESC39_KDC_PROBE_DONE");
        return 0;
    }

    private static async Task<string> GssSelfTest()
    {
        try
        {
            using NegotiateAuthentication server = new NegotiateAuthentication(
                new NegotiateAuthenticationServerOptions());
            using NegotiateAuthentication client = new NegotiateAuthentication(
                new NegotiateAuthenticationClientOptions { TargetName = "HTTP/server.esc39.test" });
            byte[]? blob = client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out NegotiateAuthenticationStatusCode cs);
            Console.WriteLine($"SELFTEST round0 client={cs} blob={(blob is null ? 0 : blob.Length)}");
            for (int i = 0; i < 6 && blob is not null; i++)
            {
                byte[]? reply = server.GetOutgoingBlob(blob, out NegotiateAuthenticationStatusCode ss);
                Console.WriteLine($"SELFTEST round{i + 1} server={ss} reply={(reply is null ? 0 : reply.Length)}");
                if (ss == NegotiateAuthenticationStatusCode.Completed)
                    return $"OK server_identity={server.RemoteIdentity?.Name} client_auth={client.IsAuthenticated}";
                if (ss != NegotiateAuthenticationStatusCode.ContinueNeeded && ss != NegotiateAuthenticationStatusCode.Completed)
                    return $"SERVER_ERROR {ss}";
                blob = client.GetOutgoingBlob(reply, out cs);
                Console.WriteLine($"SELFTEST round{i + 1} client={cs} blob={(blob is null ? 0 : blob.Length)}");
                if (cs == NegotiateAuthenticationStatusCode.Completed)
                {
                    if (blob is null) return $"CLIENT_COMPLETED_NO_FINAL server_identity={server.RemoteIdentity?.Name}";
                    byte[]? finalReply = server.GetOutgoingBlob(blob, out ss);
                    Console.WriteLine($"SELFTEST final server={ss}");
                    return ss == NegotiateAuthenticationStatusCode.Completed
                        ? $"OK server_identity={server.RemoteIdentity?.Name} client_auth={client.IsAuthenticated}"
                        : $"SERVER_ERROR {ss}";
                }
                if (cs != NegotiateAuthenticationStatusCode.ContinueNeeded)
                    return $"CLIENT_ERROR {cs}";
            }
            return "LOOP_EXHAUSTED";
        }
        catch (Exception ex)
        {
            return $"EXCEPTION {ex.GetType().Name}: {ex.Message}";
        }
    }

    private static async Task<RelayResult> RunRelayArm(string name, X509Certificate2 backendCert, X509Certificate2 frontCert)
    {
        RelayResult result = new RelayResult { Name = name };
        WebApplication? backend = null;
        TcpListener? listener = null;
        try
        {
            lock (Gate) BackendLog.Clear();
            backend = BuildBackend(backendCert);
            await backend.StartAsync();
            string baseAddress = backend.Services.GetRequiredService<IServer>().Features
                .Get<IServerAddressesFeature>()!.Addresses.First();
            int backendPort = new Uri(baseAddress).Port;
            Console.WriteLine($"ARM {name} backend={baseAddress}");

            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int frontPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            Console.WriteLine($"ARM {name} front_port={frontPort}");

            Task relay = RelayOnceAsync(listener, backendPort, frontCert);
            ClientOutcome outcome = await RunClientAsync(frontPort);
            result.ClientStatus = outcome.ClientStatus;
            result.Accepted = outcome.Accepted;
            result.HttpStatus = outcome.HttpStatus;
            result.Body = outcome.Body;
            result.Error = outcome.Error;
            result.ChallengeToken = outcome.ChallengeToken;
            try { await relay.WaitAsync(TimeSpan.FromSeconds(20)); } catch { }
            lock (Gate) result.BackendErrors = string.Join(" | ", BackendLog.ToArray());
        }
        catch (Exception ex)
        {
            result.Error = $"{ex.GetType().Name}: {ex.Message}";
        }
        finally
        {
            try { listener?.Stop(); } catch { }
            if (backend is not null)
            {
                try { await backend.StopAsync(); } catch { }
                await backend.DisposeAsync();
            }
        }
        return result;
    }

    private static WebApplication BuildBackend(X509Certificate2 cert)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Debug);
        builder.Logging.AddSimpleConsole(options => options.SingleLine = true);
        builder.Logging.AddProvider(new CaptureLoggerProvider());
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(cert));
        });
        builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
        builder.Services.AddAuthorization();
        WebApplication app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/", (HttpContext context) =>
            $"AUTH={context.User.Identity?.IsAuthenticated};NAME={context.User.Identity?.Name};TYPE={context.User.Identity?.AuthenticationType}");
        app.MapGet("/health", () => "ok");
        return app;
    }

    private static async Task RelayOnceAsync(TcpListener listener, int backendPort, X509Certificate2 frontCert)
    {
        try
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using SslStream clientTls = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            await clientTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = frontCert
            });
            Console.WriteLine("RELAY client TLS accepted");
            using TcpClient backendClient = new TcpClient();
            await backendClient.ConnectAsync(IPAddress.Loopback, backendPort);
            using SslStream backendTls = new SslStream(backendClient.GetStream(), leaveInnerStreamOpen: false,
                (_, _, _, _) => true);
            await backendTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            });
            Console.WriteLine("RELAY backend TLS established");
            Task up = PumpAsync(clientTls, backendTls);
            Task down = PumpAsync(backendTls, clientTls);
            await Task.WhenAny(up, down);
            Console.WriteLine("RELAY stream ended");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"RELAY_ERROR {ex.GetType().Name}: {ex.Message}");
        }
    }

    private static async Task PumpAsync(Stream from, Stream to)
    {
        byte[] buffer = new byte[16384];
        try
        {
            while (true)
            {
                int read = await from.ReadAsync(buffer);
                if (read <= 0) break;
                await to.WriteAsync(buffer.AsMemory(0, read));
                await to.FlushAsync();
            }
        }
        catch
        {
        }
    }

    private static async Task<ClientOutcome> RunClientAsync(int frontPort)
    {
        ClientOutcome outcome = new ClientOutcome();
        try
        {
            using TcpClient tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, frontPort);
            using SslStream ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, _, _, _) => true
            });
            outcome.FrontTls = true;
            using ChannelBinding? binding = ssl.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint);
            outcome.BindingLength = binding?.Size ?? 0;
            Console.WriteLine($"CLIENT front cert CBT size={outcome.BindingLength}");
            using NegotiateAuthentication auth = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
            {
                TargetName = "HTTP/server.esc39.test",
                Binding = binding
            });
            byte[]? blob = auth.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out NegotiateAuthenticationStatusCode status);
            Console.WriteLine($"CLIENT initial status={status} blob={(blob is null ? 0 : blob.Length)}");
            for (int round = 0; round < 8; round++)
            {
                (int httpStatus, Dictionary<string, string> headers, string body) =
                    await ExchangeAsync(ssl, blob);
                outcome.HttpStatus = httpStatus;
                outcome.Body = body;
                Console.WriteLine($"CLIENT round={round} http={httpStatus} wwwauth={(headers.TryGetValue("www-authenticate", out string? wa) ? wa : "")} body={body}");
                if (httpStatus == 200)
                {
                    outcome.Accepted = true;
                    break;
                }
                string challenge = headers.TryGetValue("www-authenticate", out string? value) ? value : "";
                string tokenText = challenge.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase)
                    ? challenge["Negotiate ".Length..].Trim()
                    : "";
                if (tokenText.Length == 0)
                {
                    outcome.Error = "challenge-without-token";
                    outcome.ChallengeToken = "plain";
                    if (blob is not null && round == 0)
                    {
                        Console.WriteLine("CLIENT plain challenge; retrying initial blob");
                        continue;
                    }
                    break;
                }
                byte[] serverBlob;
                try { serverBlob = Convert.FromBase64String(tokenText); }
                catch { outcome.Error = "challenge-token-not-base64"; break; }
                outcome.ChallengeToken = $"len={serverBlob.Length}";
                byte[]? next = auth.GetOutgoingBlob(serverBlob, out status);
                outcome.ClientStatus = status.ToString();
                Console.WriteLine($"CLIENT after server blob status={status} next={(next is null ? 0 : next.Length)}");
                if (status != NegotiateAuthenticationStatusCode.ContinueNeeded &&
                    status != NegotiateAuthenticationStatusCode.Completed)
                {
                    outcome.Error = $"client-status={status}";
                    break;
                }
                if (next is null)
                {
                    outcome.Error = $"client-status={status}-with-no-final-blob";
                    break;
                }
                blob = next;
            }
        }
        catch (Exception ex)
        {
            outcome.Error = $"{ex.GetType().Name}: {ex.Message}";
        }
        return outcome;
    }

    private static async Task<(int Status, Dictionary<string, string> Headers, string Body)> ExchangeAsync(
        Stream stream, byte[]? blob)
    {
        StringBuilder request = new StringBuilder();
        request.Append("GET / HTTP/1.1\r\n");
        request.Append("Host: server.esc39.test\r\n");
        request.Append("Connection: keep-alive\r\n");
        if (blob is not null)
            request.Append("Authorization: Negotiate ").Append(Convert.ToBase64String(blob)).Append("\r\n");
        request.Append("\r\n");
        byte[] requestBytes = Encoding.ASCII.GetBytes(request.ToString());
        await stream.WriteAsync(requestBytes);
        await stream.FlushAsync();

        List<byte> headerBytes = new List<byte>();
        byte[] one = new byte[1];
        while (headerBytes.Count < 65536)
        {
            int read = await stream.ReadAsync(one);
            if (read <= 0) throw new IOException("connection closed while reading headers");
            headerBytes.Add(one[0]);
            int n = headerBytes.Count;
            if (n >= 4 && headerBytes[n - 4] == (byte)'\r' && headerBytes[n - 3] == (byte)'\n' &&
                headerBytes[n - 2] == (byte)'\r' && headerBytes[n - 1] == (byte)'\n')
                break;
        }
        string headerText = Encoding.ASCII.GetString(headerBytes.ToArray());
        string[] lines = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        int status = 0;
        if (lines.Length > 0)
        {
            string[] parts = lines[0].Split(' ');
            if (parts.Length >= 2) int.TryParse(parts[1], out status);
        }
        Dictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines.Skip(1))
        {
            int idx = line.IndexOf(':');
            if (idx > 0)
            {
                string key = line[..idx].Trim();
                string value = line[(idx + 1)..].Trim();
                headers[key] = headers.TryGetValue(key, out string? existing) ? existing + ", " + value : value;
            }
        }
        string body = "";
        if (headers.TryGetValue("Content-Length", out string? lengthText) &&
            int.TryParse(lengthText, out int length) && length > 0)
        {
            byte[] bodyBytes = new byte[length];
            int offset = 0;
            while (offset < length)
            {
                int read = await stream.ReadAsync(bodyBytes.AsMemory(offset, length - offset));
                if (read <= 0) break;
                offset += read;
            }
            body = Encoding.UTF8.GetString(bodyBytes, 0, offset);
        }
        return (status, headers, body);
    }

    private static X509Certificate2 SelfSigned(RSA rsa, string label, RSASignaturePadding? padding = null)
    {
        RSASignaturePadding pad = padding ?? RSASignaturePadding.Pkcs1;
        CertificateRequest req = new CertificateRequest($"CN={label}", rsa, HashAlgorithmName.SHA256, pad);
        SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddDnsName("server.esc39.test");
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: false));
        X509SignatureGenerator gen = X509SignatureGenerator.CreateForRSA(rsa, pad);
        return req.Create(new X500DistinguishedName($"CN={label}"), gen,
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1),
            RandomNumberGenerator.GetBytes(16)).CopyWithPrivateKey(rsa);
    }

    private static string Sha256(X509Certificate2 cert)
        => Convert.ToHexString(SHA256.HashData(cert.RawData));

    private sealed class CaptureLoggerProvider : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new CaptureLogger(categoryName);
        public void Dispose() { }

        private sealed class CaptureLogger(string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Debug;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                string message = formatter(state, exception);
                if (exception is not null) message += " || " + exception.Message;
                if (message.Contains("Negotiate", StringComparison.OrdinalIgnoreCase) ||
                    message.Contains("binding", StringComparison.OrdinalIgnoreCase) ||
                    message.Contains("Kerberos", StringComparison.OrdinalIgnoreCase))
                {
                    lock (Gate) BackendLog.Add($"[{category}] {logLevel}: {message}");
                }
            }
        }
    }

    private sealed class RelayResult
    {
        public string Name { get; set; } = "";
        public bool Accepted { get; set; }
        public int HttpStatus { get; set; }
        public string? Body { get; set; }
        public string? ClientStatus { get; set; }
        public string? ChallengeToken { get; set; }
        public string? BackendErrors { get; set; }
        public string? Error { get; set; }
        public override string ToString() =>
            $"accepted={Accepted} http={HttpStatus} client={ClientStatus} challenge={ChallengeToken} body={Body} backend={BackendErrors} error={Error}";
    }

    private sealed class ClientOutcome
    {
        public bool FrontTls { get; set; }
        public int BindingLength { get; set; }
        public bool Accepted { get; set; }
        public int HttpStatus { get; set; }
        public string? Body { get; set; }
        public string? ClientStatus { get; set; }
        public string? ChallengeToken { get; set; }
        public string? Error { get; set; }
    }
}
