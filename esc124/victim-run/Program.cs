using System;
using System.IO;

internal static class Program
{
    private static int Main()
    {
        File.WriteAllText(Path.Combine(Environment.CurrentDirectory, "run_main.txt"), "RUN_MAIN_OK");
        return 0;
    }
}
