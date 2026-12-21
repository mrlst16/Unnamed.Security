using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Unnamed.Security.SignedRequests.AspNetCore;

public static class EccSignedRequestAuthenticationExtensions
{
    /// <summary>Adds the EccSignedRequest scheme. Register an <see cref="IKeyStore"/> as well.</summary>
    public static AuthenticationBuilder AddEccSignedRequest(this AuthenticationBuilder builder, Action<EccSignedRequestAuthenticationOptions>? configure = null)
    {
        builder.Services.TryAddSingleton(TimeProvider.System);
        return builder.AddScheme<EccSignedRequestAuthenticationOptions, EccSignedRequestAuthenticationHandler>(EccSignedRequestAuthenticationHandler.SchemeName, configure);
    }
}
