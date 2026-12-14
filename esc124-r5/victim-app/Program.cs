using System;
using System.IO;

internal static class Program
{
    private static int Main()
    {
        File.WriteAllText(Path.Combine(Environment.CurrentDirectory, "victim_app_run.txt"), "H03_R5_BENIGN_APP");
        Console.WriteLine("H03_R5_BENIGN_APP");
        return 0;
    }
}
