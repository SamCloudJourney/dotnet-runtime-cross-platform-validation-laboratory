// Inert probe: does registering a MeterListener (the listener type used by
// OpenTelemetry metric exporters) turn a recoverable managed OutOfMemoryException
// into a fatal process crash on the served .NET 10/11 runtime builds?
// Loopback only. No network, no files outside the workspace, no persistence.
using System.Diagnostics.Metrics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal static class Program
{
    private static long s_measurements;

    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "benign";
        Console.WriteLine($"MODE={mode}");
        Console.WriteLine($"FRAMEWORK={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"OS={RuntimeInformation.OSDescription} ARCH={RuntimeInformation.ProcessArchitecture}");
        Console.WriteLine($"GC_HARD_LIMIT={Environment.GetEnvironmentVariable("DOTNET_GCHeapHardLimit")}");
        Console.WriteLine($"PID={Environment.ProcessId}");
        var diag = typeof(MeterListener).Assembly;
        Console.WriteLine($"DIAGSRC_ASSEMBLY={diag.FullName}");
        if (!string.IsNullOrEmpty(diag.Location) && File.Exists(diag.Location))
        {
            Console.WriteLine($"DIAGSRC_PATH={diag.Location}");
            Console.WriteLine($"DIAGSRC_SHA256={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(diag.Location)))}");
        }

        MeterListener? listener = null;
        if (mode.StartsWith("listener", StringComparison.Ordinal))
        {
            listener = new MeterListener();
            listener.InstrumentPublished = static (inst, l) => l.EnableMeasurementEvents(inst);
            listener.SetMeasurementEventCallback<long>(static (inst, m, tags, st) => Interlocked.Increment(ref s_measurements));
            listener.Start();
            Console.WriteLine("LISTENER=constructed+started");
        }

        string fill = Environment.GetEnvironmentVariable("FILL") ?? "mib";
        long count = 0;
        try
        {
            if (fill == "small")
            {
                int capacity = int.TryParse(Environment.GetEnvironmentVariable("CAP"), out int c) ? c : 3_000_000;
                byte[][] keep = new byte[capacity][];
                while (true) { keep[count] = new byte[8]; count++; }
            }
            else
            {
                var keep = new List<byte[]>(capacity: 8192);
                while (true) { keep.Add(new byte[1024 * 1024]); count++; }
            }
        }
        catch (OutOfMemoryException)
        {
            Console.WriteLine($"OOM_CAUGHT_AFTER_UNITS={count} FILL={fill}");
        }
        catch (IndexOutOfRangeException)
        {
            Console.WriteLine($"FILL_CAPACITY_EXHAUSTED_UNITS={count} FILL={fill}");
        }

        int x = 0;
        for (int i = 0; i < 100000; i++) { x += i; }
        Console.WriteLine($"SURVIVED=1 POST_OOM_COMPUTE={x} MEASUREMENTS={Interlocked.Read(ref s_measurements)}");
        listener?.Dispose();
        return 0;
    }
}
