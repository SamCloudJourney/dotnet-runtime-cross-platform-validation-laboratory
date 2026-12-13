// H04 r1 - inert X509Chain time-zone validity probe (loopback / synthetic PKI only).
//
// Question: on the OpenSSL chain backend, is the chain verdict time-sensitive to the process
// time-zone source?  Vulnerable shape (served .NET 10.0.16): verification time is converted to
// broken-down local fields with .NET's cached zone and reconstructed with mktime() against libc's
// cached zone.  Two independent resolutions => a mid-process zone desync shifts the effective
// verification time; an expired certificate can be accepted (westward) / a valid certificate
// rejected (eastward).  Fixed shape (served .NET 11.0.1): the time is passed as a UTC timestamp to
// X509_VERIFY_PARAM_set_time, so the zone source cannot shift the verdict.
//
// No network, no external targets, no real data: synthetic in-memory PKI, loopback TLS only.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class Program
{
    private static readonly DateTimeOffset V = new DateTimeOffset(2024, 6, 15, 12, 0, 0, TimeSpan.Zero);
    private static string s_arm = "info";

    private static int Main(string[] args)
    {
        s_arm = args.Length > 0 ? args[0] : "info";
        PrintRuntime();

        try
        {
            switch (s_arm)
            {
                case "stable_valid": StableArm(expired: false); break;
                case "stable_expired": StableArm(expired: true); break;
                case "stable_notyet": NotYetArm(); break;
                case "eastward_valid": EastwardArm(); break;
                case "westward_expired": WestwardArm(validCert: false, asLocal: false); break;
                case "westward_expired_local": WestwardArm(validCert: false, asLocal: true); break;
                case "westward_valid_symptom": WestwardArm(validCert: true, asLocal: false); break;
                case "westward_recovery": RecoveryArm(); break;
                case "consumer": ConsumerArm(changeZone: true); break;
                case "consumer_control": ConsumerArm(changeZone: false); break;
                case "consumer_valid_control": ConsumerValidControlArm(); break;
                default:
                    Console.WriteLine("ARM_UNKNOWN=" + s_arm);
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine("ARM_EXCEPTION=" + ex.GetType().Name + ":" + OneLine(ex.Message));
            Console.WriteLine("ARM_EXCEPTION_STACK=" + OneLine(ex.ToString()));
            return 3;
        }

        Console.WriteLine("ARM_DONE");
        return 0;
    }

    // ---------------------------------------------------------------- receipts

    private static void PrintRuntime()
    {
        Console.WriteLine("ARM=" + s_arm);
        Console.WriteLine("RUNTIME=" + RuntimeInformation.FrameworkDescription);
        Console.WriteLine("RUNTIME_VERSION=" + Environment.Version);
        Console.WriteLine("OS=" + RuntimeInformation.OSDescription + " ARCH=" + RuntimeInformation.ProcessArchitecture);
        Console.WriteLine("TZ_ENV_AT_START=" + (Environment.GetEnvironmentVariable("TZ") ?? "(unset)"));
        Console.WriteLine("LOCAL_ZONE_AT_START=" + TimeZoneInfo.Local.Id);

        Assembly asm = typeof(X509Chain).Assembly;
        Console.WriteLine("CRYPTO_ASM=" + asm.GetName().Name + " VER=" + asm.GetName().Version + " LOC=" + asm.Location);
        try
        {
            using FileStream fs = File.OpenRead(asm.Location);
            Console.WriteLine("CRYPTO_ASM_SHA256=" + Convert.ToHexString(SHA256.HashData(fs)));
        }
        catch (Exception e)
        {
            Console.WriteLine("CRYPTO_ASM_SHA256_ERROR=" + e.GetType().Name);
        }

        Assembly ssl = typeof(SslStream).Assembly;
        Console.WriteLine("NET_SECURITY_ASM=" + ssl.GetName().Name + " VER=" + ssl.GetName().Version + " LOC=" + ssl.Location);
        try
        {
            using FileStream fs = File.OpenRead(ssl.Location);
            Console.WriteLine("NET_SECURITY_ASM_SHA256=" + Convert.ToHexString(SHA256.HashData(fs)));
        }
        catch (Exception e)
        {
            Console.WriteLine("NET_SECURITY_ASM_SHA256_ERROR=" + e.GetType().Name);
        }
    }

    private static string OneLine(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        return s.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ');
    }

    private static void SetZone(string tz)
    {
        Environment.SetEnvironmentVariable("TZ", tz);
        TimeZoneInfo.ClearCachedData();
        Console.WriteLine("SET_ZONE=" + tz + " LOCAL_ZONE_NOW=" + TimeZoneInfo.Local.Id +
            " LOCAL_OFFSET_NOW=" + TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow));
    }

    // ---------------------------------------------------------------- synthetic PKI

    private sealed class TestChain : IDisposable
    {
        public required X509Certificate2 Root;
        public required X509Certificate2 Leaf;

        public void Dispose()
        {
            Leaf.Dispose();
            Root.Dispose();
        }
    }

    private static TestChain MakeChain(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using RSA rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=H04-R1-Inert-Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        X509Certificate2 root = rootReq.CreateSelfSigned(notBefore.AddHours(-24), notAfter.AddHours(24));

        using RSA leafKey = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection
            {
                new Oid("1.3.6.1.5.5.7.3.1"), // serverAuth
                new Oid("1.3.6.1.5.5.7.3.2"), // clientAuth
            }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        leafReq.CertificateExtensions.Add(san.Build());

        byte[] serial = new byte[] { 0x04, 0x1D, 0x2A, 0x3B, 0x4C, 0x5D, 0x6E, 0x7F, 0x08, 0x19, 0x2A, 0x3B, 0x4C, 0x5D, 0x6E, 0x7F, 0x08, 0x19 };
        X509Certificate2 leafNoKey = leafReq.Create(root, notBefore, notAfter, serial);
        X509Certificate2 leaf = leafNoKey.CopyWithPrivateKey(leafKey);
        leafNoKey.Dispose();

        return new TestChain { Root = root, Leaf = leaf };
    }

    // Chain verdict helper: does the chain report NotTimeValid for the caller-supplied time?
    private static (bool Build, bool TimeValid, string Flags) ChainVerdict(
        X509Certificate2 root, X509Certificate2 leaf, DateTime verificationTime)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = verificationTime;

        bool build = chain.Build(leaf);
        X509ChainStatusFlags flags = X509ChainStatusFlags.NoError;
        foreach (X509ChainStatus s in chain.ChainStatus) flags |= s.Status;

        for (int i = 0; i < chain.ChainElements.Count; i++)
        {
            chain.ChainElements[i].Certificate.Dispose();
        }

        return (build, (flags & X509ChainStatusFlags.NotTimeValid) == 0, flags.ToString());
    }

    private static void ReportVerdict(string label, TestChain tc, DateTime verify)
    {
        var v = ChainVerdict(tc.Root, tc.Leaf, verify);
        Console.WriteLine($"{label}: BUILD={v.Build} TIME_VALID={v.TimeValid} FLAGS={v.Flags}");
    }

    // ---------------------------------------------------------------- chain arms (explicit verification time V)

    private static void StableArm(bool expired)
    {
        SetZone("UTC");
        using TestChain tc = expired
            ? MakeChain(V.AddHours(-20), V.AddMinutes(-30))
            : MakeChain(V.AddHours(-2), V.AddHours(2));

        ReportVerdict("VERDICT_UTC_UTC_KIND", tc, V.UtcDateTime);
        ReportVerdict("VERDICT_UTC_LOCAL_KIND", tc, V.LocalDateTime);
    }

    private static void NotYetArm()
    {
        SetZone("UTC");
        using TestChain tc = MakeChain(V.AddHours(2), V.AddHours(4));
        ReportVerdict("VERDICT_NOTYET", tc, V.UtcDateTime);
    }

    private static void EastwardArm()
    {
        // Baseline UTC: libc caches UTC when the first chain build converts the time.
        SetZone("UTC");
        using TestChain tc = MakeChain(V.AddHours(-2), V.AddHours(2));
        ReportVerdict("BEFORE_ZONE_CHANGE", tc, V.UtcDateTime);

        // Eastward: .NET zone becomes UTC+14 while libc stays at its cached zone.
        SetZone("Pacific/Kiritimati");
        ReportVerdict("AFTER_EASTWARD_CHANGE", tc, V.UtcDateTime);
    }

    private static void WestwardArm(bool validCert, bool asLocal)
    {
        // Baseline UTC+14 (the workflow starts the process with TZ=Pacific/Kiritimati so libc's
        // first resolution caches +14 as well).
        SetZone("Pacific/Kiritimati");
        using TestChain tc = validCert
            ? MakeChain(V.AddHours(-2), V.AddHours(2))
            : MakeChain(V.AddHours(-20), V.AddMinutes(-30));
        ReportVerdict("BEFORE_ZONE_CHANGE", tc, asLocal ? V.LocalDateTime : V.UtcDateTime);

        // Westward: .NET moves to UTC while libc stays cached at +14 => effective time ~14h earlier.
        SetZone("UTC");
        ReportVerdict("AFTER_WESTWARD_CHANGE", tc, asLocal ? V.LocalDateTime : V.UtcDateTime);
    }

    private static void RecoveryArm()
    {
        SetZone("Pacific/Kiritimati");
        using TestChain tc = MakeChain(V.AddHours(-20), V.AddMinutes(-30));
        ReportVerdict("BEFORE_ZONE_CHANGE", tc, V.UtcDateTime);

        SetZone("UTC");
        ReportVerdict("DURING_WESTWARD_CHANGE", tc, V.UtcDateTime);

        // Reverse: restoring the zone the process started with makes both resolutions agree.
        SetZone("Pacific/Kiritimati");
        ReportVerdict("AFTER_RECOVERY", tc, V.UtcDateTime);
    }

    // ---------------------------------------------------------------- SslStream consumer arm (verification time = now)

    private static (TcpListener Listener, Task ServerTask) StartTlsServer(X509Certificate2 serverCert)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                using NetworkStream net = client.GetStream();
                using var ssl = new SslStream(net, leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCert,
                }).ConfigureAwait(false);
                await Task.Delay(100).ConfigureAwait(false);
            }
            catch
            {
                // no-op: server side failure is not the signal
            }
        });
        return (listener, serverTask);
    }

    private static string ClientHandshake(X509Certificate2 root, int port, int timeoutMs)
    {
        try
        {
            using var tcp = new TcpClient();
            Task connect = tcp.ConnectAsync(IPAddress.Loopback, port);
            if (!connect.Wait(5000)) return "CONNECT_TIMEOUT";

            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            var policy = new X509ChainPolicy
            {
                RevocationMode = X509RevocationMode.NoCheck,
                TrustMode = X509ChainTrustMode.CustomRootTrust,
            };
            policy.CustomTrustStore.Add(root);

            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                CertificateChainPolicy = policy,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            };

            Task auth = ssl.AuthenticateAsClientAsync(options);
            if (!auth.Wait(timeoutMs)) return "HANDSHAKE_TIMEOUT";
            return "HANDSHAKE_OK";
        }
        catch (AggregateException ae)
        {
            Exception inner = ae.InnerException ?? ae;
            return "AUTH_FAILED:" + inner.GetType().Name + ":" + OneLine(inner.Message);
        }
        catch (Exception e)
        {
            return "AUTH_FAILED:" + e.GetType().Name + ":" + OneLine(e.Message);
        }
    }

    private static void ConsumerArm(bool changeZone)
    {
        if (changeZone)
        {
            SetZone("Pacific/Kiritimati");
        }
        else
        {
            SetZone("UTC");
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using TestChain tc = MakeChain(now.AddHours(-20), now.AddMinutes(-30));

        // Warm libc's cached zone through the chain-build time conversion (this is the same call
        // site the vulnerable runtime uses for the verification time).
        ReportVerdict("WARM_EXPIRED_NOW", tc, DateTime.UtcNow);

        if (changeZone)
        {
            // Westward: .NET cached zone is re-synced to UTC while libc keeps the start zone.
            SetZone("UTC");
        }
        ReportVerdict("CONSUMER_CHAIN_VERDICT_NOW", tc, DateTime.UtcNow);

        (TcpListener listener, Task serverTask) = StartTlsServer(tc.Leaf);
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Console.WriteLine("CONSUMER_PORT=" + port);
        string result = ClientHandshake(tc.Root, port, 20000);
        Console.WriteLine("CONSUMER_RESULT=" + result);
        try { listener.Stop(); } catch { }
        try { serverTask.Wait(5000); } catch { }
    }

    private static void ConsumerValidControlArm()
    {
        // Same westward desync, but the server certificate is valid: both trains must accept.
        SetZone("Pacific/Kiritimati");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using TestChain tc = MakeChain(now.AddHours(-20), now.AddHours(2));
        ReportVerdict("WARM_VALID_NOW", tc, DateTime.UtcNow);

        SetZone("UTC");
        (TcpListener listener, Task serverTask) = StartTlsServer(tc.Leaf);
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Console.WriteLine("CONSUMER_VALID_PORT=" + port);
        string result = ClientHandshake(tc.Root, port, 20000);
        Console.WriteLine("CONSUMER_VALID_RESULT=" + result);
        try { listener.Stop(); } catch { }
        try { serverTask.Wait(5000); } catch { }
    }
}
