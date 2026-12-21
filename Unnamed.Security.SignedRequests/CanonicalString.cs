namespace Unnamed.Security.SignedRequests;

/// <summary>The text both sides sign: method, authority, path, query and body digest (RFC 9421, section 2.5).</summary>
internal static class CanonicalString
{
    public static string Create(string method, string authority, string path, string query, string digest, string parameters) =>
        $"\"@method\": {method}\n" +
        $"\"@authority\": {authority.ToLowerInvariant()}\n" +
        $"\"@path\": {(path.Length == 0 ? "/" : path)}\n" +
        $"\"@query\": ?{query}\n" +
        $"\"content-digest\": {digest}\n" +
        $"\"@signature-params\": {parameters}";
}
