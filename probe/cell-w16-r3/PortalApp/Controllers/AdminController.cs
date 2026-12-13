using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PortalApp;

namespace PortalApp.Controllers;

// Administrative surface: the blast-radius destination a real portal exposes to tenant
// administrators. In the measured chain the admin's own browser session is driven by the
// attacker-hosted script that the framework chose to load in the application origin, so the
// script performs these privileged actions as the admin. Canary data only.
[Authorize(Roles = "admin")]
public class AdminController : Controller
{
    // Cross-tenant readback: the data an admin session can reach in this representative app.
    [HttpGet]
    public IActionResult AllTenants()
    {
        PortalStore.Journal($"ADMIN_TENANT_DUMP user={User.Identity?.Name}");
        return Content(PortalStore.TenantsDump(), "text/plain");
    }

    // Durable privilege persistence: create an attacker-known admin account in the victim
    // application. Survives the victim's password reset and a process restart (state directory).
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult CreateUser(string? username, string? password, string? role, string? tenant)
    {
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
        {
            return Content("ADMIN_CREATE_REJECTED missing-fields");
        }

        var effectiveRole = string.IsNullOrEmpty(role) ? "admin" : role;
        var effectiveTenant = string.IsNullOrEmpty(tenant) ? "TENANT-A" : tenant;
        if (!PortalStore.CreateUser(username, password, effectiveRole, effectiveTenant, out var detail))
        {
            PortalStore.Journal($"ADMIN_CREATE_REJECTED {detail}");
            return Content($"ADMIN_CREATE_REJECTED {detail}");
        }

        PortalStore.Journal($"ADMIN_USER_CREATED {detail} by={User.Identity?.Name}");
        return Content($"ADMIN_USER_CREATED {detail}");
    }
}
