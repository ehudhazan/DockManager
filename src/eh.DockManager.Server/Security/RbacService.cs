// File: src/eh.DockManager.Server/Security/RbacService.cs
using System.Security.Claims;
using eh.DockManager.Server.Data;
using eh.DockManager.Server.McpAndWebhooks;
using eh.DockManager.Server.Models;

namespace eh.DockManager.Server.Security;

public sealed record EffectiveRbacInfo(
    string ScopeString,
    string? CustomRoleName,
    List<string> TeamNames,
    McpScopes Scopes);

/// <summary>
/// Resolves effective enterprise RBAC permissions from a user's base <see cref="UserRole"/>,
/// assigned <see cref="CustomRole"/>, and member <see cref="Team"/>s.
/// </summary>
public sealed class RbacService
{
    private readonly SqliteWalStore _store;

    public RbacService(SqliteWalStore store) => _store = store;

    public async Task<EffectiveRbacInfo> ResolveEffectiveAsync(User user, CancellationToken ct = default)
    {
        if (user.Role == UserRole.Admin)
            return new EffectiveRbacInfo("*:*", "Admin", new List<string>(), McpScopes.Parse("*:*"));
        if (user.Role == UserRole.Pending || !user.Approved || user.Disabled)
            return new EffectiveRbacInfo("", null, new List<string>(), McpScopes.Parse(""));

        var parts = new List<string> { "portal:read", "system:read" };
        string? customRoleName = null;

        if (user.CustomRoleId.HasValue)
        {
            var role = await _store.GetCustomRoleByIdAsync(user.CustomRoleId.Value, ct).ConfigureAwait(false);
            if (role is not null && !string.IsNullOrWhiteSpace(role.Scopes))
            {
                customRoleName = role.Name;
                parts.Add(role.Scopes);
            }
        }

        var teams = await _store.GetTeamsForUserAsync(user.Id, ct).ConfigureAwait(false);
        var teamNames = new List<string>(teams.Count);
        foreach (var team in teams)
        {
            teamNames.Add(team.Name);
            if (!string.IsNullOrWhiteSpace(team.Scopes))
                parts.Add(team.Scopes);
            if (team.RoleId.HasValue)
            {
                var teamRole = await _store.GetCustomRoleByIdAsync(team.RoleId.Value, ct).ConfigureAwait(false);
                if (teamRole is not null && !string.IsNullOrWhiteSpace(teamRole.Scopes))
                    parts.Add(teamRole.Scopes);
            }
        }

        var scopeString = string.Join(';', parts.Where(p => !string.IsNullOrWhiteSpace(p)));
        return new EffectiveRbacInfo(scopeString, customRoleName, teamNames, McpScopes.Parse(scopeString));
    }

    public async Task<EffectiveRbacInfo> ResolveForPrincipalAsync(ClaimsPrincipal principal, CancellationToken ct = default)
    {
        if (principal.IsInRole(nameof(UserRole.Admin)))
            return new EffectiveRbacInfo("*:*", "Admin", new List<string>(), McpScopes.Parse("*:*"));
        if (!long.TryParse(principal.FindFirst(EhClaims.UserId)?.Value, out var uid))
            return new EffectiveRbacInfo("", null, new List<string>(), McpScopes.Parse(""));
        var user = await _store.GetUserByIdAsync(uid, ct).ConfigureAwait(false);
        if (user is null)
            return new EffectiveRbacInfo("", null, new List<string>(), McpScopes.Parse(""));
        return await ResolveEffectiveAsync(user, ct).ConfigureAwait(false);
    }

    public async Task<bool> HasPermissionAsync(ClaimsPrincipal principal, string resource, string action,
        string? target = null, CancellationToken ct = default)
    {
        var eff = await ResolveForPrincipalAsync(principal, ct).ConfigureAwait(false);
        return eff.Scopes.Allows(resource, action, target);
    }

    public static string VaultTarget(string scope, string? stackName, string secretName)
    {
        var cleanName = (secretName ?? "*").Trim();
        if (string.Equals(scope, "stack", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(stackName))
            return $"{stackName.Trim()}/{cleanName}";
        return $"global/{cleanName}";
    }

    public async Task<(bool CanList, bool CanRead, bool CanReveal, bool CanWrite, bool CanDelete, bool CanBackup)>
        ResolveVaultCapabilitiesAsync(ClaimsPrincipal principal, CancellationToken ct = default)
    {
        var eff = await ResolveForPrincipalAsync(principal, ct).ConfigureAwait(false);
        var s = eff.Scopes;
        var canList = s.AllowsResourceAction("vault", "list");
        var canRead = s.AllowsResourceAction("vault", "read");
        var canReveal = s.AllowsResourceAction("vault", "reveal");
        var canWrite = s.AllowsResourceAction("vault", "write");
        var canDelete = s.AllowsResourceAction("vault", "delete");
        var canBackup = s.AllowsResourceAction("vault", "backup");
        return (canList, canRead, canReveal, canWrite, canDelete, canBackup);
    }
}
