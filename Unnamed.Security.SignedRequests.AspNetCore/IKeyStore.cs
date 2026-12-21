namespace Unnamed.Security.SignedRequests.AspNetCore;

/// <summary>Finds a client's key by its key id. Each scheme has its own implementation.</summary>
public interface IKeyStore
{
    /// <summary>The key as a string; null when the key id is unknown or revoked.</summary>
    Task<string?> FindKeyAsync(string keyId, CancellationToken cancellationToken);
}
