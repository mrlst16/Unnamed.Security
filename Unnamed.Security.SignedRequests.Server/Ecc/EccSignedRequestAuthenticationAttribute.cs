using Microsoft.AspNetCore.Authorization;

namespace Unnamed.Security.SignedRequests.Server.Ecc;

/// <summary>Requires a signed request on a controller or action.</summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false)]
public sealed class EccSignedRequestAuthenticationAttribute : AuthorizeAttribute
{
    public EccSignedRequestAuthenticationAttribute() => AuthenticationSchemes = EccSignedRequestAuthenticationHandler.SchemeName;
}
