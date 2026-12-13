using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace PortalApp.Controllers;

public class HomeController : Controller
{
    private readonly LinkGenerator _linkGenerator;

    public HomeController(LinkGenerator linkGenerator)
    {
        _linkGenerator = linkGenerator;
    }

    // Realistic public landing page: no antiforgery token, no Set-Cookie, no cache
    // headers -> a stock shared cache in front of the app may store it (cache arm).
    public IActionResult Index() => View();

    [HttpGet("/news")]
    public IActionResult News() => View();

    // Server-side redirect consumer: apps redirect after login/form posts with
    // RedirectToAction; the framework computes the Location from URL generation.
    [HttpGet("/go")]
    public IActionResult Go() => RedirectToAction(nameof(Index), "Home");

    // Round-3 consumer breadth: additional framework redirect sinks (Razor Pages and
    // route-name redirect) -- both compute the Location through the same PathBase consumer.
    [HttpGet("/gopage")]
    public IActionResult GoPage() => RedirectToPage("/Status");

    [HttpGet("/goroute")]
    public IActionResult GoRoute() => RedirectToRoute("default", new { controller = "Home", action = "News" });

    // Plain-text readback of each framework URL-generation decision for the current request.
    [HttpGet("/urls")]
    public IActionResult Urls()
    {
        var pathBase = Request.PathBase.Value ?? "(empty)";
        var content = Url.Content("~/js/portal.js");
        var action = Url.Action("Index", "Home");
        var actionSubmit = Url.Action("Submit", "Home");
        var page = Url.Page("/Status");
        var routeUrl = Url.RouteUrl("default", new { controller = "Home", action = "News" });
        var linkPath = _linkGenerator.GetPathByAction(HttpContext, "Index", "Home");
        var redirectTo = Url.Action("Dashboard", "Portal");
        var actionLink = Url.ActionLink("Index", "Home");
        return Content(
            $"PathBase={pathBase}\n" +
            $"Content={content}\n" +
            $"Action={action}\n" +
            $"ActionSubmit={actionSubmit}\n" +
            $"Page={page}\n" +
            $"RouteUrl={routeUrl}\n" +
            $"LinkGeneratorPath={linkPath}\n" +
            $"RedirectTo={redirectTo}\n" +
            $"ActionLink={actionLink}\n" +
            $"Runtime={Environment.Version}\n" +
            $"Replica={Environment.GetEnvironmentVariable("REPLICA") ?? "app-0"}\n");
    }

    // JSON consumer shape: the framework-generated URLs as an API/SPA would receive them
    // (a second reader of the same PathBase value, distinct from the HTML browser path).
    [HttpGet("/api/links")]
    public IActionResult ApiLinks()
    {
        var payload = new Dictionary<string, string?>
        {
            ["pathBase"] = Request.PathBase.Value ?? "(empty)",
            ["content"] = Url.Content("~/js/portal.js"),
            ["action"] = Url.Action("Index", "Home"),
            ["page"] = Url.Page("/Status"),
            ["routeUrl"] = Url.RouteUrl("default", new { controller = "Home", action = "News" }),
            ["linkGenerator"] = _linkGenerator.GetPathByAction(HttpContext, "Index", "Home"),
            ["redirectTo"] = Url.Action("Dashboard", "Portal"),
        };
        return Content(JsonSerializer.Serialize(payload), "application/json");
    }

    public IActionResult Submit() => Content("SUBMIT-REACHED");
}
