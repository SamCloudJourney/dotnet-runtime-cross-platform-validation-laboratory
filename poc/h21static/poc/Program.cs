using System.Reflection;
using Microsoft.AspNetCore.Builder;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

var mode = Environment.GetEnvironmentVariable("H21MODE") ?? "msa";
if (string.Equals(mode, "usf", StringComparison.OrdinalIgnoreCase))
{
    app.UseStaticFiles();
}
else
{
    app.MapStaticAssets();
}

app.Lifetime.ApplicationStarted.Register(() =>
{
    static string Ver(Type t)
    {
        try { var n = t.Assembly.GetName(); return $"{n.Name}/{n.Version}"; }
        catch { return "n/a"; }
    }

    string http, sf, sa;
    try { http = Ver(typeof(Microsoft.AspNetCore.Http.HttpContext)); } catch { http = "n/a"; }
    try { sf = Ver(typeof(Microsoft.AspNetCore.Builder.StaticFilesEndpointRouteBuilderExtensions)); } catch { sf = "n/a"; }
    try { sa = Ver(typeof(Microsoft.AspNetCore.Builder.StaticAssetsEndpointRouteBuilderExtensions)); } catch { sa = "n/a"; }

    Console.WriteLine($"H21_BANNER|runtime={Environment.Version}|http={http}|staticfiles={sf}|staticassets={sa}|contentroot={builder.Environment.ContentRootPath}|webroot={builder.Environment.WebRootPath ?? ""}|env={builder.Environment.EnvironmentName}");
    Console.Out.Flush();
});

app.Run();
