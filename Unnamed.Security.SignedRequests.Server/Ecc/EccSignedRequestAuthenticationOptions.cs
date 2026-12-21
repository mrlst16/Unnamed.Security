using Microsoft.AspNetCore.Authentication;

namespace Unnamed.Security.SignedRequests.Server.Ecc;

public sealed class EccSignedRequestAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>How far the signature's created time may be from the server's clock.</summary>
    public TimeSpan MaxAge { get; set; } = TimeSpan.FromMinutes(5);
}
