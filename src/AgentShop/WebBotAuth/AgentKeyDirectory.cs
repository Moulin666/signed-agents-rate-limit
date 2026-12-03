using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AgentShop.WebBotAuth;

/// <summary>
/// Allowlist of agents we trust, with their public keys by Signature-Agent URL and keyid.
/// In production this is filled by fetching
/// https://{agent}/.well-known/http-message-signatures-directory (a JWKS, HTTPS only, no redirects)
/// and caching it, but only for agents on your own allowlist. Here it is in memory so the demo runs offline.
/// </summary>
public sealed class AgentKeyDirectory
{
    // Key parameters, not ECDsa instances: AsymmetricAlgorithm objects aren't documented as thread-safe.
    private readonly ConcurrentDictionary<(string AgentUrl, string KeyId), ECParameters> _keys = new();

    /// <summary>Adds an EC P-256 public key and returns its keyid (RFC 7638 JWK thumbprint).</summary>
    public string AddKey(string agentUrl, ECParameters publicKey)
    {
        var keyId = JwkThumbprint(publicKey);
        _keys[(agentUrl, keyId)] = new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = publicKey.Q };
        return keyId;
    }

    public ECParameters? Find(string agentUrl, string keyId) =>
        _keys.TryGetValue((agentUrl, keyId), out var key) ? key : null;

    /// <summary>RFC 7638 thumbprint of an EC key: SHA-256 over {"crv","kty","x","y"} in that order, base64url.</summary>
    public static string JwkThumbprint(ECParameters key)
    {
        var json = $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{B64Url(key.Q.X!)}\",\"y\":\"{B64Url(key.Q.Y!)}\"}}";
        return B64Url(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
    }

    /// <summary>The JWKS an agent would publish at /.well-known/http-message-signatures-directory.</summary>
    public static string ToJwks(ECParameters key) => JsonSerializer.Serialize(new
    {
        keys = new[]
        {
            new { kty = "EC", crv = "P-256", x = B64Url(key.Q.X!), y = B64Url(key.Q.Y!), kid = JwkThumbprint(key) }
        }
    });

    private static string B64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
