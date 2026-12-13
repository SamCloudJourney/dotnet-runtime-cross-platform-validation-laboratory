// H05 round 7 (F197) — inert served-bits probe for the desktop-only NuGet STS realm/endpoint trust.
// Runs on the owner-authorized Aeora Windows runner under .NET Framework 4.8 against the shipped
// NuGet.Protocol 8.0.1 net472 assembly. Synthetic realm/endpoint/token; loopback listeners only.
// Does not print credential bytes: the mock STS records only the auth scheme and NTLM message type.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using NuGet.Configuration;
using NuGet.Protocol;

internal static class Program
{
    private static readonly string Realm = "urn:h05r7:synthetic-realm:" + Guid.NewGuid().ToString("N");
    private static readonly string SyntheticAssertion = "SYNTHETIC-H05R7-STS-ASSERTION-NOT-A-REAL-TOKEN";

    private static void Main()
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        Console.WriteLine("H05R7_PROBE_START=" + DateTime.UtcNow.ToString("o"));
        var watchdog = new Thread(() =>
        {
            Thread.Sleep(240000);
            Console.WriteLine("H05R7_WATCHDOG_TIMEOUT");
            Console.Out.Flush();
            Environment.Exit(3);
        });
        watchdog.IsBackground = true;
        watchdog.Start();
        RunArm("SERVEDBITS", ServedBits);
        RunArm("SETUP", SetupSts);
        RunArm("A", ArmA_NoHeaders);
        RunArm("A2", ArmA2_EndpointOnly);
        RunArm("B", ArmB_HeaderTrust);
        RunArm("C", ArmC_RealFactory);
        RunArm("D", ArmD_RepairControl);
        RunArm("E", ArmE_HttpEndpoint);
        if (StsServer != null) StsServer.Stop();
        Console.WriteLine("H05R7_PROBE_DONE");
    }

    // Creates the synthetic TLS STS certificate, trusts it for this ephemeral runner user only,
    // and starts the loopback mock on 127.0.0.2 (a different origin from the 127.0.0.1 feed).
    private static void SetupSts()
    {
        Console.WriteLine("SETUP_CERT_BEGIN");
        var cert = CreateServerCertificate();
        Console.WriteLine("SETUP_CERT_OK=" + cert.Subject);
        Console.WriteLine("SETUP_TRUST_BEGIN");
        var expected = Sha256Bytes(cert.RawData);
        ServicePointManager.ServerCertificateValidationCallback = (sender, certificate, chain, errors) =>
        {
            try
            {
                tlsCallbackHits++;
                if (certificate == null) return false;
                return Sha256Bytes(certificate.GetRawCertData()) == expected;
            }
            catch { return false; }
        };
        Console.WriteLine("SETUP_TLS_TRUST=callback-pin(SHA256=" + expected + ")");
        Console.WriteLine("SETUP_TRUST_OK");
        Console.WriteLine("SETUP_LISTEN_BEGIN");
        StsServer = new TlsStsServer(cert, (idx, req) =>
        {
            // The WCF binding uses Windows transport auth, so the client's configured scheme is
            // Negotiate. Challenge with the scheme the client is configured for, and if the token
            // contains an NTLMSSP message, answer with a Type-2 challenge to try to complete it.
            if (req.AuthScheme == "Negotiate")
            {
                if (req.NtlmType == 3)
                {
                    return "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
                if (req.NtlmType == 1)
                {
                    var t2 = req.Spnego ? BuildSpnegoType2() : BuildNtlmType2();
                    return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate " +
                           Convert.ToBase64String(t2) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
                return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            if (req.NtlmType == 3)
            {
                return "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            if (req.NtlmType == 1)
            {
                return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM " +
                       Convert.ToBase64String(BuildNtlmType2()) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        });
        Endpoint = "https://127.0.0.2:" + StsServer.Port + "/sts";
        Console.WriteLine("SETUP_LISTEN_OK");
        Console.WriteLine("STS_ENDPOINT=" + Endpoint);
        Console.WriteLine("STS_CERT_SUBJECT=" + cert.Subject);
        Console.WriteLine("STS_CERT_THUMBPRINT_SHA256=" + StsServer.CertSha256);
    }

    private static void RunArm(string name, Action arm)
    {
        Console.WriteLine("H05R7_ARM_" + name + "_BEGIN");
        try { arm(); }
        catch (Exception e) { Console.WriteLine("H05R7_ARM_" + name + "_ERR=" + e.GetType().Name + ":" + OneLine(e.Message)); }
        Console.WriteLine("H05R7_ARM_" + name + "_END");
    }

    private static void ServedBits()
    {
        var asm = typeof(StsAuthenticationHandler).Assembly;
        Console.WriteLine("NUGET_PROTOCOL_ASM=" + asm.FullName);
        Console.WriteLine("NUGET_CONFIGURATION_ASM=" + typeof(PackageSource).Assembly.FullName);
        var fvi = (AssemblyFileVersionAttribute)Attribute.GetCustomAttribute(asm, typeof(AssemblyFileVersionAttribute));
        var aiv = (AssemblyInformationalVersionAttribute)Attribute.GetCustomAttribute(asm, typeof(AssemblyInformationalVersionAttribute));
        Console.WriteLine("NUGET_PROTOCOL_FILEVERSION=" + (fvi != null ? fvi.Version : "(none)"));
        Console.WriteLine("NUGET_PROTOCOL_INFORMATIONAL=" + (aiv != null ? aiv.InformationalVersion : "(none)"));
        Console.WriteLine("NUGET_PROTOCOL_LOCATION=" + asm.Location);
        Console.WriteLine("NUGET_PROTOCOL_SHA256=" + Sha256File(asm.Location));
        var nupkg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ".nuget", "packages", "nuget.protocol", "8.0.1", "nuget.protocol.8.0.1.nupkg");
        Console.WriteLine("NUGET_PROTOCOL_NUPKG_PATH=" + nupkg);
        Console.WriteLine("NUGET_PROTOCOL_NUPKG_SHA256=" + (File.Exists(nupkg) ? Sha256File(nupkg) : "MISSING"));
        Console.WriteLine("RUNTIME=" + Environment.Version);
        Console.WriteLine("FRAMEWORK=" + System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription);
        Console.WriteLine("OS=" + System.Runtime.InteropServices.RuntimeInformation.OSDescription);

        Console.WriteLine("CONST_STS_ENDPOINT_HEADER=" + ConstValue("STSEndPointHeader"));
        Console.WriteLine("CONST_STS_REALM_HEADER=" + ConstValue("STSRealmHeader"));
        Console.WriteLine("CONST_STS_TOKEN_HEADER=" + ConstValue("STSTokenHeader"));
        Console.WriteLine("CONSTRUCTOR_COUNT=" + typeof(StsAuthenticationHandler).GetConstructors().Length);

        PrintIl("TRYRETRIEVESTSTOKEN", "TryRetrieveSTSToken", BindingFlags.Public | BindingFlags.Instance);
        PrintIl("ACQUIRESTSTOKEN", "AcquireSTSToken", BindingFlags.NonPublic | BindingFlags.Static);
        PrintIl("PREPARESTSTREQUEST", "PrepareSTSRequest", BindingFlags.NonPublic | BindingFlags.Instance);
        PrintIl("SENDASYNC", "SendAsync", BindingFlags.NonPublic | BindingFlags.Instance);
        Console.WriteLine("SYNTHETIC_REALM=" + Realm);
        Console.WriteLine("SYNTHETIC_ASSERTION_SHA256=" + Sha256Bytes(Encoding.UTF8.GetBytes(SyntheticAssertion)));
    }

    // A — negative control: a 401 without STS headers. The handler must not invoke the token factory.
    private static void ArmA_NoHeaders()
    {
        var feed = new FeedServer((i, req) =>
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        try
        {
            bool called = false;
            var pkg = new PackageSource("http://127.0.0.1:" + feed.Port + "/v3/index.json");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(pkg, store, (ep, re) => { called = true; return "SHOULD-NOT-HAPPEN"; })
            { InnerHandler = new HttpClientHandler() };
            int status = -1; string err = null;
            try
            {
                using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) })
                {
                    status = (int)client.GetAsync(pkg.SourceUri).GetAwaiter().GetResult().StatusCode;
                }
            }
            catch (Exception e) { err = e.GetType().Name + ":" + OneLine(e.Message); }
            Console.WriteLine("A_FINAL_STATUS=" + status);
            Console.WriteLine("A_FACTORY_CALLED=" + (called ? "TRUE" : "FALSE"));
            Console.WriteLine("A_FEED_REQUESTS=" + feed.Requests().Length);
            Console.WriteLine("A_TOKEN_STORED=" + (store.GetToken(pkg.SourceUri) != null ? "TRUE" : "FALSE"));
            if (err != null) Console.WriteLine("A_ERR=" + err);
        }
        finally { feed.Stop(); }
    }

    // A2 — one-factor control: endpoint header present, realm header absent -> no factory call.
    private static void ArmA2_EndpointOnly()
    {
        var feed = new FeedServer((i, req) =>
            "HTTP/1.1 401 Unauthorized\r\nX-NuGet-STS-EndPoint: " + Endpoint + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        try
        {
            bool called = false;
            var pkg = new PackageSource("http://127.0.0.1:" + feed.Port + "/v3/index.json");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(pkg, store, (ep, re) => { called = true; return "SHOULD-NOT-HAPPEN"; })
            { InnerHandler = new HttpClientHandler() };
            int status = -1; string err = null;
            try
            {
                using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) })
                {
                    status = (int)client.GetAsync(pkg.SourceUri).GetAwaiter().GetResult().StatusCode;
                }
            }
            catch (Exception e) { err = e.GetType().Name + ":" + OneLine(e.Message); }
            Console.WriteLine("A2_FINAL_STATUS=" + status);
            Console.WriteLine("A2_FACTORY_CALLED=" + (called ? "TRUE" : "FALSE"));
            Console.WriteLine("A2_FEED_REQUESTS=" + feed.Requests().Length);
            if (err != null) Console.WriteLine("A2_ERR=" + err);
        }
        finally { feed.Stop(); }
    }

    // B — the handler decision, measured with an injected recording factory: the 401 headers are
    //     handed to the factory unvalidated, and the returned token is stored and attached on retry.
    private static void ArmB_HeaderTrust()
    {
        var feed = new FeedServer((i, req) =>
        {
            if (!req.HasStsToken)
            {
                return "HTTP/1.1 401 Unauthorized\r\nX-NuGet-STS-EndPoint: " + Endpoint +
                       "\r\nX-NuGet-STS-Realm: " + Realm + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        });
        try
        {
            string gotEndpoint = "(none)"; string gotRealm = "(none)"; bool called = false;
            var pkg = new PackageSource("http://127.0.0.1:" + feed.Port + "/v3/index.json");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(pkg, store, (ep, re) =>
            {
                called = true; gotEndpoint = ep; gotRealm = re; return SyntheticAssertion;
            })
            { InnerHandler = new HttpClientHandler() };
            int status = -1; string err = null;
            try
            {
                using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) })
                {
                    status = (int)client.GetAsync(pkg.SourceUri).GetAwaiter().GetResult().StatusCode;
                }
            }
            catch (Exception e) { err = e.GetType().Name + ":" + OneLine(e.Message); }
            var reqs = feed.Requests();
            string expected = Convert.ToBase64String(Encoding.UTF8.GetBytes(SyntheticAssertion));
            var retry = reqs.Length > 1 ? reqs[1] : null;
            Console.WriteLine("B_FINAL_STATUS=" + status);
            Console.WriteLine("B_FACTORY_CALLED=" + (called ? "TRUE" : "FALSE"));
            Console.WriteLine("B_FACTORY_ENDPOINT=" + gotEndpoint);
            Console.WriteLine("B_FACTORY_REALM=" + gotRealm);
            Console.WriteLine("B_FACTORY_ENDPOINT_IS_HEADER=" + (gotEndpoint == Endpoint ? "TRUE" : "FALSE"));
            Console.WriteLine("B_FACTORY_REALM_IS_HEADER=" + (gotRealm == Realm ? "TRUE" : "FALSE"));
            Console.WriteLine("B_FEED_REQUESTS=" + reqs.Length);
            Console.WriteLine("B_TOKEN_STORE_MATCH=" + (store.GetToken(pkg.SourceUri) == expected ? "TRUE" : "FALSE"));
            Console.WriteLine("B_RETRY_HAS_TOKEN=" + (retry != null && retry.HasStsToken ? "TRUE" : "FALSE"));
            Console.WriteLine("B_RETRY_TOKEN_MATCH=" + (retry != null && retry.StsTokenValue == expected ? "TRUE" : "FALSE"));
            if (err != null) Console.WriteLine("B_ERR=" + err);
        }
        finally { feed.Stop(); }
    }

    // C — protected effect: the real default factory (WSTrustChannelFactory over WS2007HttpBinding
    //     Transport) is driven to the 401-chosen HTTPS endpoint; the mock STS records the WS-Trust
    //     Issue request, the server-chosen realm in the body, and the Windows auth attempt.
    private static void ArmC_RealFactory()
    {
        var feed = new FeedServer((i, req) =>
        {
            if (!req.HasStsToken)
            {
                return "HTTP/1.1 401 Unauthorized\r\nX-NuGet-STS-EndPoint: " + Endpoint +
                       "\r\nX-NuGet-STS-Realm: " + Realm + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        });
        try
        {
            if (StsServer == null) { Console.WriteLine("C_SETUP_MISSING=TRUE"); return; }
            var pkg = new PackageSource("http://127.0.0.1:" + feed.Port + "/v3/index.json");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(pkg, store) { InnerHandler = new HttpClientHandler() };
            int status = -1; string err = null;
            var t = new Thread(() =>
            {
                try
                {
                    using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(40) })
                    {
                        status = (int)client.GetAsync(pkg.SourceUri).GetAwaiter().GetResult().StatusCode;
                    }
                }
                catch (Exception e) { err = e.GetType().Name + ":" + OneLine(e.Message); }
            });
            t.IsBackground = true; t.Start();
            bool finished = t.Join(45000);

            var stsReqs = StsServer.Requests();
            Console.WriteLine("C_HANDLER_FINISHED=" + (finished ? "TRUE" : "FALSE"));
            Console.WriteLine("C_FINAL_STATUS=" + status);
            Console.WriteLine("C_FEED_REQUESTS=" + feed.Requests().Length);
            Console.WriteLine("C_STS_REQUEST_COUNT=" + stsReqs.Length);
            Console.WriteLine("C_STS_TLS_ERROR=" + (StsServer.LastTlsError.Length == 0 ? "(none)" : StsServer.LastTlsError));
            if (stsReqs.Length > 0)
            {
                var first = stsReqs[0];
                Console.WriteLine("C_STS_REQUEST_LINE=" + first.RequestLine);
                Console.WriteLine("C_STS_HOST=" + first.Host);
                Console.WriteLine("C_STS_SOAP_ACTION=" + first.SoapAction);
                Console.WriteLine("C_STS_BODY_BYTES=" + first.Body.Length);
                Console.WriteLine("C_STS_BODY_HAS_RST=" + (first.Body.IndexOf("RequestSecurityToken", StringComparison.Ordinal) >= 0 ? "TRUE" : "FALSE"));
                Console.WriteLine("C_STS_BODY_HAS_ISSUE=" + (first.Body.IndexOf("Issue", StringComparison.Ordinal) >= 0 ? "TRUE" : "FALSE"));
                Console.WriteLine("C_STS_BODY_HAS_REALM=" + (first.Body.IndexOf(Realm, StringComparison.Ordinal) >= 0 ? "TRUE" : "FALSE"));
                var seq = new List<string>();
                bool type3 = false; bool tokenSent = false; bool spnego = false;
                var lengths = new List<string>();
                foreach (var r in stsReqs)
                {
                    string tag = r.AuthScheme.Length > 0 ? r.AuthScheme : "none";
                    if (r.NtlmType >= 0) tag += ":" + r.NtlmType;
                    seq.Add(tag);
                    if (r.AuthScheme.Length > 0 && r.AuthTokenLength > 0) { tokenSent = true; lengths.Add(Convert.ToString(r.AuthTokenLength)); }
                    if (r.Spnego) spnego = true;
                    if (r.NtlmType == 3) type3 = true;
                }
                Console.WriteLine("C_STS_AUTH_SEQUENCE=" + string.Join(",", seq.ToArray()));
                Console.WriteLine("C_AUTH_TOKEN_SENT=" + (tokenSent ? "TRUE" : "FALSE"));
                Console.WriteLine("C_AUTH_TOKEN_LENGTHS=" + string.Join(",", lengths.ToArray()));
                Console.WriteLine("C_SPNEGO_SEEN=" + (spnego ? "TRUE" : "FALSE"));
                Console.WriteLine("C_NTLM_TYPE3_SENT=" + (type3 ? "TRUE" : "FALSE"));
            }
            Console.WriteLine("C_TOKEN_STORED=" + (store.GetToken(pkg.SourceUri) != null ? "TRUE" : "FALSE"));
            Console.WriteLine("C_CERT_SHA256=" + (StsServer != null ? StsServer.CertSha256 : "(none)"));
            Console.WriteLine("C_TLS_CALLBACK_HITS=" + tlsCallbackHits);
            if (err != null) Console.WriteLine("C_ERR=" + err);
        }
        finally { feed.Stop(); }
    }

    // D — repair-model control (simulation, not a product build): an origin-bound token factory
    //     (allowlist) refuses the header-chosen endpoint, so no token is minted and no retry occurs.
    private static void ArmD_RepairControl()
    {
        var feed = new FeedServer((i, req) =>
        {
            if (!req.HasStsToken)
            {
                return "HTTP/1.1 401 Unauthorized\r\nX-NuGet-STS-EndPoint: " + Endpoint +
                       "\r\nX-NuGet-STS-Realm: " + Realm + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            }
            return "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        });
        try
        {
            string gotEndpoint = "(none)";
            var pkg = new PackageSource("http://127.0.0.1:" + feed.Port + "/v3/index.json");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(pkg, store, (ep, re) =>
            {
                gotEndpoint = ep;
                Uri u;
                if (!Uri.TryCreate(ep, UriKind.Absolute, out u)) return null;
                if (!string.Equals(u.Scheme, "https", StringComparison.OrdinalIgnoreCase)) return null;
                if (!string.Equals(u.Host, "trusted-sts.invalid", StringComparison.OrdinalIgnoreCase)) return null;
                return SyntheticAssertion;
            })
            { InnerHandler = new HttpClientHandler() };
            int status = -1; string err = null;
            try
            {
                using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) })
                {
                    status = (int)client.GetAsync(pkg.SourceUri).GetAwaiter().GetResult().StatusCode;
                }
            }
            catch (Exception e) { err = e.GetType().Name + ":" + OneLine(e.Message); }
            Console.WriteLine("D_REPAIR_POLICY=endpoint-host-allowlist(https,trusted-sts.invalid)");
            Console.WriteLine("D_FACTORY_ENDPOINT=" + gotEndpoint);
            Console.WriteLine("D_FINAL_STATUS=" + status);
            Console.WriteLine("D_FEED_REQUESTS=" + feed.Requests().Length);
            Console.WriteLine("D_TOKEN_STORED=" + (store.GetToken(pkg.SourceUri) != null ? "TRUE" : "FALSE"));
            Console.WriteLine("D_REPAIR_DENIED=" + (gotEndpoint == Endpoint && status == 401 && store.GetToken(pkg.SourceUri) == null ? "TRUE" : "FALSE"));
            if (err != null) Console.WriteLine("D_ERR=" + err);
        }
        finally { feed.Stop(); }
    }

    // E — boundary control: the same headers with a plain-HTTP STS endpoint. Does the default
    //     factory refuse the scheme before contact, or send the request (and Windows auth) in clear?
    private static void ArmE_HttpEndpoint()
    {
        var plain = new FeedServer((i, req) =>
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        string httpEndpoint = "http://127.0.0.1:" + plain.Port + "/sts";
        var feed = new FeedServer((i, req) =>
            "HTTP/1.1 401 Unauthorized\r\nX-NuGet-STS-EndPoint: " + httpEndpoint +
            "\r\nX-NuGet-STS-Realm: " + Realm + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        try
        {
            var pkg = new PackageSource("http://127.0.0.1:" + feed.Port + "/v3/index.json");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(pkg, store) { InnerHandler = new HttpClientHandler() };
            int status = -1; string err = null;
            var t = new Thread(() =>
            {
                try
                {
                    using (var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) })
                    {
                        status = (int)client.GetAsync(pkg.SourceUri).GetAwaiter().GetResult().StatusCode;
                    }
                }
                catch (Exception e) { err = e.GetType().Name + ":" + OneLine(e.Message); }
            });
            t.IsBackground = true; t.Start();
            bool finished = t.Join(35000);
            var plainReqs = plain.Requests();
            Console.WriteLine("E_HANDLER_FINISHED=" + (finished ? "TRUE" : "FALSE"));
            Console.WriteLine("E_PLAINTEXT_STS_CONTACTED=" + (plainReqs.Length > 0 ? "TRUE" : "FALSE"));
            Console.WriteLine("E_PLAINTEXT_STS_REQUESTS=" + plainReqs.Length);
            if (plainReqs.Length > 0)
            {
                Console.WriteLine("E_PLAINTEXT_REQUEST_LINE=" + plainReqs[0].RequestLine);
                Console.WriteLine("E_PLAINTEXT_AUTH_SCHEME=" + (plainReqs[0].AuthScheme.Length == 0 ? "(none)" : plainReqs[0].AuthScheme));
            }
            Console.WriteLine("E_FINAL_STATUS=" + status);
            Console.WriteLine("E_TOKEN_STORED=" + (store.GetToken(pkg.SourceUri) != null ? "TRUE" : "FALSE"));
            if (err != null) Console.WriteLine("E_ERR=" + err);
        }
        finally { feed.Stop(); plain.Stop(); }
    }

    // ---- mock servers -------------------------------------------------------------------------

    private static TlsStsServer StsServer;
    private static string Endpoint = "https://127.0.0.2:9/sts";
    private static int tlsCallbackHits;

    private sealed class FeedServer
    {
        private readonly TcpListener _listener;
        private readonly Func<int, Captured, string> _responder;
        private readonly Thread _thread;
        private readonly List<Captured> _requests = new List<Captured>();
        private volatile bool _stop;
        private readonly int _maxConnections;
        public readonly int Port;

        public FeedServer(Func<int, Captured, string> responder) : this(responder, 6) { }

        public FeedServer(Func<int, Captured, string> responder, int maxConnections)
        {
            _responder = responder; _maxConnections = maxConnections;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _thread = new Thread(Run) { IsBackground = true };
            _thread.Start();
        }

        private void Run()
        {
            int accepted = 0;
            while (!_stop && accepted < _maxConnections)
            {
                TcpClient client = null;
                try
                {
                    client = _listener.AcceptTcpClient();
                    accepted++;
                    client.ReceiveTimeout = 15000;
                    using (client)
                    using (var s = client.GetStream())
                    {
                        Captured cap;
                        if (!HttpWire.TryRead(s, out cap)) continue;
                        int idx;
                        lock (_requests) { idx = _requests.Count; _requests.Add(cap); }
                        var bytes = Encoding.ASCII.GetBytes(_responder(idx, cap));
                        s.Write(bytes, 0, bytes.Length);
                        s.Flush();
                    }
                }
                catch (Exception) { if (_stop) break; }
            }
        }

        public void Stop() { _stop = true; try { _listener.Stop(); } catch { } }
        public Captured[] Requests() { lock (_requests) { return _requests.ToArray(); } }
    }

    private sealed class TlsStsServer
    {
        private readonly TcpListener _listener;
        private readonly Func<int, Captured, string> _responder;
        private readonly X509Certificate2 _cert;
        private readonly Thread _thread;
        private readonly List<Captured> _requests = new List<Captured>();
        private volatile bool _stop;
        private readonly int _maxConnections = 6;
        public readonly int Port;
        public string LastTlsError = "";
        public string CertSha256 { get; private set; }

        public TlsStsServer(X509Certificate2 cert, Func<int, Captured, string> responder)
        {
            _cert = cert; _responder = responder;
            CertSha256 = Sha256Bytes(cert.RawData);
            _listener = new TcpListener(IPAddress.Parse("127.0.0.2"), 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _thread = new Thread(Run) { IsBackground = true };
            _thread.Start();
        }

        private void Run()
        {
            int accepted = 0;
            while (!_stop && accepted < _maxConnections)
            {
                TcpClient client = null;
                try
                {
                    client = _listener.AcceptTcpClient();
                    accepted++;
                    client.ReceiveTimeout = 15000;
                    using (client)
                    using (var ssl = new SslStream(client.GetStream(), false))
                    {
                        try { ssl.AuthenticateAsServer(_cert, false, SslProtocols.Tls12, false); }
                        catch (Exception e) { LastTlsError = e.GetType().Name + ":" + OneLine(e.Message); break; }
                        ssl.ReadTimeout = 15000; ssl.WriteTimeout = 15000;
                        Captured cap;
                        if (!HttpWire.TryRead(ssl, out cap)) continue;
                        int idx;
                        lock (_requests) { idx = _requests.Count; _requests.Add(cap); }
                        var bytes = Encoding.ASCII.GetBytes(_responder(idx, cap));
                        ssl.Write(bytes, 0, bytes.Length);
                        ssl.Flush();
                    }
                }
                catch (Exception) { if (_stop) break; }
            }
        }

        public void Stop() { _stop = true; try { _listener.Stop(); } catch { } }
        public Captured[] Requests() { lock (_requests) { return _requests.ToArray(); } }
    }

    private sealed class Captured
    {
        public string RequestLine = "";
        public string Host = "";
        public string SoapAction = "";
        public string Body = "";
        public string AuthScheme = "";
        public int NtlmType = -1;
        public int AuthTokenLength;
        public bool Spnego;
        public bool HasStsToken;
        public string StsTokenValue = "";
    }

    private static class HttpWire
    {
        public static bool TryRead(Stream s, out Captured cap)
        {
            cap = new Captured();
            var sb = new StringBuilder();
            var one = new byte[1];
            int guard = 0;
            bool complete = false;
            while (guard++ < 131072)
            {
                int n;
                try { n = s.Read(one, 0, 1); } catch { return false; }
                if (n <= 0) return false;
                sb.Append((char)one[0]);
                int len = sb.Length;
                if (len >= 4 && sb[len - 4] == '\r' && sb[len - 3] == '\n' && sb[len - 2] == '\r' && sb[len - 1] == '\n')
                { complete = true; break; }
            }
            if (!complete) return false;
            var headerText = sb.ToString();
            var lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
            cap.RequestLine = lines.Length > 0 ? lines[0] : "";
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 1; i < lines.Length; i++)
            {
                int c = lines[i].IndexOf(':');
                if (c <= 0) continue;
                var k = lines[i].Substring(0, c).Trim();
                var v = lines[i].Substring(c + 1).Trim();
                if (!map.ContainsKey(k)) map[k] = v; else map[k] = map[k] + ", " + v;
            }
            string tmp;
            if (map.TryGetValue("Host", out tmp)) cap.Host = tmp;
            if (map.TryGetValue("SOAPAction", out tmp)) cap.SoapAction = tmp;
            if (map.TryGetValue("X-NuGet-STS-Token", out tmp)) { cap.HasStsToken = true; cap.StsTokenValue = tmp; }
            if (map.TryGetValue("Authorization", out tmp)) ParseAuth(tmp, cap);
            int contentLength = 0;
            if (map.TryGetValue("Content-Length", out tmp)) int.TryParse(tmp, out contentLength);
            bool expectContinue = false;
            if (map.TryGetValue("Expect", out tmp)) expectContinue = tmp.IndexOf("100-continue", StringComparison.OrdinalIgnoreCase) >= 0;
            if (expectContinue && contentLength > 0)
            {
                var cont = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                s.Write(cont, 0, cont.Length); s.Flush();
            }
            if (contentLength > 0)
            {
                var body = new byte[contentLength];
                int read = 0;
                while (read < contentLength)
                {
                    int n;
                    try { n = s.Read(body, read, contentLength - read); } catch { break; }
                    if (n <= 0) break;
                    read += n;
                }
                cap.Body = Encoding.UTF8.GetString(body, 0, read);
            }
            else if (map.TryGetValue("Transfer-Encoding", out tmp) && tmp.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                var acc = new StringBuilder();
                var buf = new byte[4096];
                while (acc.Length < 262144)
                {
                    int n;
                    try { n = s.Read(buf, 0, buf.Length); } catch { break; }
                    if (n <= 0) break;
                    acc.Append(Encoding.UTF8.GetString(buf, 0, n));
                    if (acc.ToString().EndsWith("0\r\n\r\n", StringComparison.Ordinal)) break;
                }
                cap.Body = acc.ToString();
            }
            return true;
        }

        private static int FindNtlm(byte[] bin)
        {
            var sig = new byte[] { 0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00 };
            for (int i = 0; i + sig.Length <= bin.Length; i++)
            {
                bool ok = true;
                for (int j = 0; j < sig.Length; j++) { if (bin[i + j] != sig[j]) { ok = false; break; } }
                if (ok) return i;
            }
            return -1;
        }

        private static void ParseAuth(string value, Captured cap)
        {
            if (value.StartsWith("NTLM", StringComparison.OrdinalIgnoreCase))
            {
                cap.AuthScheme = "NTLM";
                var b64 = value.Substring(4).Trim();
                if (b64.Length == 0) return;
                try
                {
                    var bin = Convert.FromBase64String(b64);
                    if (bin.Length >= 12 && Encoding.ASCII.GetString(bin, 0, 8) == "NTLMSSP\0")
                    {
                        cap.NtlmType = BitConverter.ToInt32(bin, 8);
                    }
                }
                catch { }
            }
            else if (value.StartsWith("Negotiate", StringComparison.OrdinalIgnoreCase))
            {
                cap.AuthScheme = "Negotiate";
                var b64 = value.Substring("Negotiate".Length).Trim();
                if (b64.Length == 0) return;
                try
                {
                    var bin = Convert.FromBase64String(b64);
                    cap.AuthTokenLength = bin.Length;
                    cap.Spnego = bin.Length > 0 && bin[0] == 0x60;
                    int idx = FindNtlm(bin);
                    if (idx >= 0 && bin.Length >= idx + 12)
                    {
                        cap.NtlmType = BitConverter.ToInt32(bin, idx + 8);
                    }
                }
                catch { }
            }
            else
            {
                int sp = value.IndexOf(' ');
                cap.AuthScheme = sp > 0 ? value.Substring(0, sp) : value;
            }
        }
    }

    private static byte[] BuildNtlmType2()
    {
        // 52-byte CHALLENGE: empty TargetName, 4-byte TargetInfo EOL pair (AV_EOL) so NTLMv2
        // clients have a well-formed target-info list to compute the Type-3 response over.
        var b = new byte[52];
        Buffer.BlockCopy(Encoding.ASCII.GetBytes("NTLMSSP\0"), 0, b, 0, 8);
        WriteU32(b, 8, 2);
        WriteU16(b, 12, 0); WriteU16(b, 14, 0); WriteU32(b, 16, 0);
        WriteU32(b, 20, 0x00888205); // UNICODE | REQUEST_TARGET | NTLM | ALWAYS_SIGN | EXT_SESS_SEC | TARGET_INFO
        var challenge = new byte[8];
        using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(challenge); }
        Buffer.BlockCopy(challenge, 0, b, 24, 8);
        WriteU16(b, 40, 4); WriteU16(b, 42, 4); WriteU32(b, 44, 48);
        // bytes 48-51 stay zero: AV_EOL
        return b;
    }

    /** SPNEGO NegTokenResp(accept-incomplete, supportedMech none, responseToken = NTLM Type-2):
        SEQUENCE { [0] ENUMERATED 1, [2] OCTET STRING <type2> }. Lengths are < 128 here. */
    private static byte[] BuildSpnegoType2()
    {
        var ntlm = BuildNtlmType2();
        var wrapped = new byte[11 + ntlm.Length];
        wrapped[0] = 0x30; wrapped[1] = (byte)(wrapped.Length - 2);
        wrapped[2] = 0xA0; wrapped[3] = 0x03; wrapped[4] = 0x0A; wrapped[5] = 0x01; wrapped[6] = 0x01;
        wrapped[7] = 0xA2; wrapped[8] = (byte)(4 + ntlm.Length);
        wrapped[9] = 0x04; wrapped[10] = (byte)ntlm.Length;
        Buffer.BlockCopy(ntlm, 0, wrapped, 11, ntlm.Length);
        return wrapped;
    }

    private static void WriteU16(byte[] b, int o, int v)
    {
        b[o] = (byte)(v & 0xff); b[o + 1] = (byte)((v >> 8) & 0xff);
    }

    private static void WriteU32(byte[] b, int o, uint v)
    {
        b[o] = (byte)(v & 0xff); b[o + 1] = (byte)((v >> 8) & 0xff);
        b[o + 2] = (byte)((v >> 16) & 0xff); b[o + 3] = (byte)((v >> 24) & 0xff);
    }

    private static X509Certificate2 CreateServerCertificate()
    {
        using (var rsa = RSA.Create())
        {
            rsa.KeySize = 2048;
            Console.WriteLine("CERT_RSA_OK=" + rsa.KeySize);
            var req = new CertificateRequest("CN=sts.h05r7.invalid", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            san.AddDnsName("sts.h05r7.invalid");
            san.AddIpAddress(IPAddress.Parse("127.0.0.2"));
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            var oids = new OidCollection(); oids.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
            var self = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
            Console.WriteLine("CERT_SELF_SIGNED_OK=hasPrivateKey:" + self.HasPrivateKey);
            // Schannel needs a usable persisted key: round-trip through PFX (user key set), no
            // certificate-store writes at all.
            var pfx = self.Export(X509ContentType.Pfx, "h05r7");
            var persisted = new X509Certificate2(pfx, "h05r7",
                X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);
            Console.WriteLine("CERT_PFX_IMPORT_OK=hasPrivateKey:" + persisted.HasPrivateKey + ";thumbprint:" + persisted.Thumbprint);
            return persisted;
        }
    }

    // Prefer the PFX created and trusted by the workflow's Windows PowerShell cert step (no
    // CertificateRequest / Root-store write inside the probe); fall back to a probe-generated cert.
    private static X509Certificate2 LoadServerCertificate()
    {
        var dir = Environment.GetEnvironmentVariable("RUNNER_TEMP");
        if (!string.IsNullOrEmpty(dir))
        {
            var pfx = Path.Combine(dir, "h05r7-sts.pfx");
            if (File.Exists(pfx))
            {
                Console.WriteLine("SETUP_CERT_SOURCE=workflow-pfx:" + pfx);
                return new X509Certificate2(pfx, "h05r7", X509KeyStorageFlags.Exportable);
            }
        }
        Console.WriteLine("SETUP_CERT_SOURCE=probe-selfsigned");
        return CreateServerCertificate();
    }

    private static int RunProcess(string file, string args, int timeoutMs)
    {
        var psi = new ProcessStartInfo(file, args)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using (var p = Process.Start(psi))
        {
            var so = p.StandardOutput.ReadToEndAsync();
            var se = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(); } catch { }
                return -999;
            }
            try { so.Wait(2000); se.Wait(2000); } catch { }
            return p.ExitCode;
        }
    }

    // ---- helpers ------------------------------------------------------------------------------

    private static string ConstValue(string name)
    {
        var f = typeof(StsAuthenticationHandler).GetField(name, BindingFlags.Public | BindingFlags.Static);
        return f == null ? "(missing)" : Convert.ToString(f.GetRawConstantValue());
    }

    private static void PrintIl(string label, string method, BindingFlags flags)
    {
        var m = typeof(StsAuthenticationHandler).GetMethod(method, flags);
        if (m == null) { Console.WriteLine(label + "_IL=MISSING"); return; }
        var il = m.GetMethodBody().GetILAsByteArray();
        Console.WriteLine(label + "_IL_BYTES=" + il.Length);
        Console.WriteLine(label + "_IL_SHA256=" + Sha256Bytes(il));
    }

    private static string OneLine(string s)
    {
        if (s == null) return "";
        s = s.Replace("\r", " ").Replace("\n", " ");
        return s.Length > 240 ? s.Substring(0, 240) : s;
    }

    private static string Sha256File(string path)
    {
        using (var sha = SHA256.Create())
        using (var fs = File.OpenRead(path))
        {
            return Hex(sha.ComputeHash(fs));
        }
    }

    private static string Sha256Bytes(byte[] bytes)
    {
        using (var sha = SHA256.Create()) { return Hex(sha.ComputeHash(bytes)); }
    }

    private static string Hex(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length * 2);
        foreach (var b in bytes) sb.Append(b.ToString("x2"));
        return sb.ToString();
    }
}
