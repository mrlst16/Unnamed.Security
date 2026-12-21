using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Unnamed.Security.SignedRequests.AspNetCore;

/// <summary>The EccSignedRequest scheme: checks the signature <see cref="EccRequestSigningHandler"/> makes.</summary>
public sealed partial class EccSignedRequestAuthenticationHandler(
    IOptionsMonitor<EccSignedRequestAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IKeyStore keys,
    TimeProvider timeProvider)
    : AuthenticationHandler<EccSignedRequestAuthenticationOptions>(options, logger, encoder)
{
    public const string SchemeName = "EccSignedRequest";

    [GeneratedRegex("""^sig1=(?<parameters>\("@method" "@authority" "@path" "@query" "content-digest"\);created=(?<created>\d{1,15});keyid="(?<keyid>[^"]+)";alg="ecdsa-p256-sha256")$""")]
    private static partial Regex SignatureInput();

    [GeneratedRegex("^sig1=:(?<signature>[A-Za-z0-9+/=]+):$")]
    private static partial Regex Signature();

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var input = SignatureInput().Match(Request.Headers["Signature-Input"].ToString());
        var signature = Signature().Match(Request.Headers["Signature"].ToString());
        if (!input.Success || !signature.Success)
        {
            return Request.Headers.ContainsKey("Signature") ? AuthenticateResult.Fail("Malformed signature.") : AuthenticateResult.NoResult();
        }

        var created = long.Parse(input.Groups["created"].Value);
        if (Math.Abs(timeProvider.GetUtcNow().ToUnixTimeSeconds() - created) > Options.MaxAge.TotalSeconds)
        {
            return AuthenticateResult.Fail("Signature too old.");
        }

        var keyId = input.Groups["keyid"].Value;
        if (await keys.FindKeyAsync(keyId, Context.RequestAborted) is not { } pem)
        {
            return AuthenticateResult.Fail("Unknown key.");
        }

        Request.EnableBuffering();
        using var body = new MemoryStream();
        await Request.Body.CopyToAsync(body, Context.RequestAborted);
        Request.Body.Position = 0;

        // The path and query exactly as the client sent them.
        var target = Context.Features.Get<IHttpRequestFeature>()?.RawTarget is { Length: > 0 } raw
            ? raw
            : Request.PathBase.ToUriComponent() + Request.Path.ToUriComponent() + Request.QueryString.Value;
        var queryStart = target.IndexOf('?');
        var canonicalString = CanonicalString.Create(
            Request.Method,
            Request.Host.Value ?? string.Empty,
            queryStart < 0 ? target : target[..queryStart],
            queryStart < 0 ? string.Empty : target[(queryStart + 1)..],
            $"sha-256=:{Convert.ToBase64String(SHA256.HashData(body.ToArray()))}:",
            input.Groups["parameters"].Value);

        using var publicKey = ECDsa.Create();
        publicKey.ImportFromPem(pem);
        if (!publicKey.VerifyData(
                Encoding.ASCII.GetBytes(canonicalString),
                Convert.FromBase64String(signature.Groups["signature"].Value),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            return AuthenticateResult.Fail("Invalid signature.");
        }

        var identity = new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, keyId)], Scheme.Name);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }
}
