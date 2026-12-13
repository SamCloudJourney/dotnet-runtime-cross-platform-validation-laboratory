using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using PortalApp;

namespace PortalApp.Controllers;

[Authorize]
public class PortalController : Controller
{
    public IActionResult Dashboard() => View();

    // Victim-only account data. Same-origin script that executes in this origin reads it.
    public IActionResult Profile()
    {
        var user = PortalStore.Find(User.Identity?.Name);
        if (user is null)
        {
            return NotFound();
        }

        return View(user);
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Update(string? displayName)
    {
        var user = PortalStore.Find(User.Identity?.Name);
        if (user is not null)
        {
            user.DisplayName = displayName ?? user.DisplayName;
            PortalStore.Journal($"PROFILE_UPDATED user={user.Name} displayName={user.DisplayName}");
        }

        return RedirectToAction(nameof(Dashboard));
    }

    // State-changing account action reachable from a same-origin script with the page
    // antiforgery token: swapping the recovery address is the classic takeover primitive
    // (the attacker then controls password-reset delivery). Inert address only.
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult UpdateRecoveryEmail(string? email)
    {
        var user = PortalStore.Find(User.Identity?.Name);
        if (user is null)
        {
            return Unauthorized();
        }

        if (!PortalMail.IsInertAddress(email))
        {
            PortalStore.Journal($"RECOVERY_EMAIL_REJECTED user={user.Name} attempted={email}");
            return Content("RECOVERY_EMAIL_REJECTED_INERT_ONLY");
        }

        if (!PortalStore.UpdateRecoveryEmail(user.Name!, email!, out var detail))
        {
            return Content("RECOVERY_EMAIL_UPDATE_FAILED");
        }

        PortalStore.Journal($"RECOVERY_EMAIL_CHANGED {detail}");
        return Content($"RECOVERY_EMAIL_UPDATED {detail}");
    }

    // API-key mint: a normal portal feature the attacker's in-origin script uses to create a
    // durable machine credential for the victim (or admin) account. The key is written to the
    // app's key table (state directory) and is not revoked by a password reset, exactly like
    // the portal API keys this shape models. Canary key material only.
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult ApiKeys()
    {
        var user = PortalStore.Find(User.Identity?.Name);
        if (user is null)
        {
            return Unauthorized();
        }

        var key = PortalStore.MintApiKey(user.Name, out var detail);
        if (string.IsNullOrEmpty(key))
        {
            return Content("APIKEY_CREATE_FAILED");
        }

        PortalStore.Journal($"APIKEY_ISSUED {detail}");
        return Content($"APIKEY_CREATED key={key} user={user.Name} role={user.Role} tenant={user.Tenant}");
    }

    // CI deploy-token mint: the round-3 downstream leg. A normal portal feature (CI/CD deploy
    // credentials issued from the signed-in portal) that the attacker's in-origin script uses
    // with the page antiforgery token. The attacker then replays the token against a separate
    // CI service process. Inert token material only; scopes model role-based deploy authority.
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult CiToken()
    {
        var user = PortalStore.Find(User.Identity?.Name);
        if (user is null)
        {
            return Unauthorized();
        }

        var token = PortalStore.MintCiToken(user.Name, out var detail, out var scopes);
        if (string.IsNullOrEmpty(token))
        {
            return Content("CI_TOKEN_CREATE_FAILED");
        }

        PortalStore.Journal($"CI_TOKEN_ISSUED {detail}");
        return Content($"CI_TOKEN_CREATED token={token} user={user.Name} role={user.Role} scopes={scopes}");
    }
}
