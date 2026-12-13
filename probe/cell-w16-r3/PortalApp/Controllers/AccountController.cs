using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using PortalApp;

namespace PortalApp.Controllers;

public class AccountController : Controller
{
    [HttpGet]
    public IActionResult Login()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            return RedirectToAction("Dashboard", "Portal");
        }

        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(string? username, string? password)
    {
        var user = PortalStore.Find(username);
        if (user is not null && password == user.Password)
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.Name, user.Name),
                new Claim(ClaimTypes.Role, user.Role),
                new Claim("tenant", user.Tenant),
            };
            var id = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(id));
            PortalStore.Journal($"LOGIN_OK user={user.Name} role={user.Role} tenant={user.Tenant}");
            // Post-login redirect computed through framework URL generation.
            return RedirectToAction("Dashboard", "Portal");
        }

        ViewData["Error"] = "invalid canary credentials";
        return View();
    }

    // Password-reset request. Realistic shape: the response is generic and the token is
    // delivered out of band to the recovery address on file. In this lab the delivery is
    // represented by the RESET_TOKEN_ISSUED journal line (lab mailbox stand-in), which is
    // exactly what an attacker who controls the recovery address would receive.
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult ForgotPassword(string? username)
    {
        var user = PortalStore.Find(username);
        if (user is not null)
        {
            var token = PortalStore.IssueResetToken(user.Name, out var email);
            if (!string.IsNullOrEmpty(token))
            {
                PortalStore.Journal($"RESET_TOKEN_ISSUED user={user.Name} mail_to={email} token={token}");
            }
        }

        // Same generic answer whether or not the account exists (no enumeration).
        return Content("RESET_EMAIL_SENT");
    }

    // Possession of the mailed token is the authentication factor; no antiforgery cookie
    // requirement on this endpoint (standard reset-link flow).
    [HttpPost]
    public IActionResult ResetPassword(string? token, string? newPassword)
    {
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(newPassword))
        {
            return Content("RESET_PASSWORD_BAD_REQUEST");
        }

        if (!PortalStore.ConsumeResetToken(token, newPassword, out var name))
        {
            PortalStore.Journal("PASSWORD_RESET_REJECTED invalid-token");
            return Content("RESET_PASSWORD_INVALID_TOKEN");
        }

        PortalStore.Journal($"PASSWORD_RESET user={name}");
        return Content("RESET_PASSWORD_OK");
    }
}
