using System.Security.Cryptography;
using System.Text;

namespace Unnamed.Security.SignedRequests.Client.Ecc;

/// <summary>Signs every outgoing request with an ECDSA P-256 private key, which never leaves the client.</summary>
public sealed class EccRequestSigningHandler(string keyId, ECDsa privateKey, TimeProvider timeProvider) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("A signed request needs an absolute URI.");
        var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(cancellationToken);
        var digest = $"sha-256=:{Convert.ToBase64String(SHA256.HashData(body))}:";
        var created = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var parameters = $"(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");created={created};keyid=\"{keyId}\";alg=\"ecdsa-p256-sha256\"";
        var canonicalString = CanonicalString.Create(request.Method.Method, uri.Authority, uri.AbsolutePath, uri.Query.TrimStart('?'), digest, parameters);
        var signature = privateKey.SignData(
            Encoding.ASCII.GetBytes(canonicalString),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        request.Headers.Remove("Content-Digest");
        request.Headers.Remove("Signature-Input");
        request.Headers.Remove("Signature");
        request.Headers.TryAddWithoutValidation("Content-Digest", digest);
        request.Headers.TryAddWithoutValidation("Signature-Input", $"sig1={parameters}");
        request.Headers.TryAddWithoutValidation("Signature", $"sig1=:{Convert.ToBase64String(signature)}:");

        return await base.SendAsync(request, cancellationToken);
    }
}
