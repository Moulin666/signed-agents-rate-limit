using System.Security.Cryptography;
using System.Text;

namespace AgentShop.WebBotAuth;

public sealed record VerifiedAgent(string AgentUrl, string KeyId);

public sealed record VerificationResult(VerifiedAgent? Agent, string? Error)
{
    public static VerificationResult NoSignature { get; } = new(null, "no signature");
    public static VerificationResult Fail(string error) => new(null, error);
}

/// <summary>
/// Minimal verifier for Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol), built on
/// RFC 9421 HTTP Message Signatures. Demo scope: ecdsa-p256-sha256 only, covered components
/// @authority, @method, @path and "signature-agent";key=... .
///
/// A valid signature only tells you which published key signed the request.
/// It is authentication, not authorization.
/// </summary>
public sealed class WebBotAuthVerifier(AgentKeyDirectory directory, TimeProvider time)
{
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(24);
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    public VerificationResult Verify(HttpRequest request)
    {
        var sigInputHeader = request.Headers["Signature-Input"].ToString();
        var sigHeader = request.Headers["Signature"].ToString();
        var agentHeader = request.Headers["Signature-Agent"].ToString();
        if (sigInputHeader.Length == 0 || sigHeader.Length == 0) return VerificationResult.NoSignature;

        // Pick the signature labelled for Web Bot Auth.
        var candidates = StructuredFields.SplitDictionary(sigInputHeader)
            .Select(kv => (Label: kv.Key, Raw: kv.Value, Parsed: StructuredFields.ParseInnerList(kv.Value)))
            .Where(c => c.Parsed is not null && c.Parsed.Value.Parameters.GetValueOrDefault("tag") == "web-bot-auth")
            .ToList();
        if (candidates.Count == 0) return VerificationResult.Fail("no web-bot-auth signature");

        // One signature per request: many junk signatures would mean many ECDSA verifies before any limit.
        if (candidates.Count > 1) return VerificationResult.Fail("multiple web-bot-auth signatures");
        var c = candidates[0];
        return VerifyOne(request, c.Label, c.Raw, c.Parsed!.Value.Components, c.Parsed.Value.Parameters, sigHeader, agentHeader);
    }

    private VerificationResult VerifyOne(HttpRequest request, string label, string signatureParams,
        List<string> components, Dictionary<string, string> parameters, string sigHeader, string agentHeader)
    {

        if (!parameters.TryGetValue("keyid", out var keyId)) return VerificationResult.Fail("no keyid");
        if (parameters.TryGetValue("alg", out var alg) && alg != "ecdsa-p256-sha256")
            return VerificationResult.Fail("unsupported alg");
        if (!long.TryParse(parameters.GetValueOrDefault("created"), out var created) ||
            !long.TryParse(parameters.GetValueOrDefault("expires"), out var expires))
            return VerificationResult.Fail("created and expires are required");
        // DateTimeOffset.FromUnixTimeSeconds throws outside this range.
        const long MaxUnix = 253402300799;
        if (created is < 0 or > MaxUnix || expires is < 0 or > MaxUnix) return VerificationResult.Fail("bad created or expires");
        if (components.Distinct().Count() != components.Count) return VerificationResult.Fail("duplicate component");

        var now = time.GetUtcNow();
        if (DateTimeOffset.FromUnixTimeSeconds(created) > now + ClockSkew) return VerificationResult.Fail("created in the future");
        if (DateTimeOffset.FromUnixTimeSeconds(expires) <= now) return VerificationResult.Fail("expired");
        if (expires - created > MaxLifetime.TotalSeconds) return VerificationResult.Fail("lifetime over 24h");

        // The draft requires @authority or @target-uri; this demo supports @authority. The signature-agent member must be signed too.
        if (!components.Contains("\"@authority\"")) return VerificationResult.Fail("@authority not signed");
        var agentComponent = components.FirstOrDefault(c => c.StartsWith("\"signature-agent\";key="));
        if (agentComponent is null) return VerificationResult.Fail("signature-agent not signed");

        var agentKeyName = agentComponent["\"signature-agent\";key=".Length..].Trim('"');
        var agents = StructuredFields.SplitDictionary(agentHeader);
        if (!agents.TryGetValue(agentKeyName, out var agentValue)) return VerificationResult.Fail("Signature-Agent member missing");
        var agentUrl = StructuredFields.StringItem(agentValue);
        if (agentUrl is null) return VerificationResult.Fail("bad Signature-Agent");
        if (!agentUrl.StartsWith("https://", StringComparison.Ordinal)) return VerificationResult.Fail("agent URL must be https");

        var key = directory.Find(agentUrl, keyId);
        if (key is null) return VerificationResult.Fail("unknown agent key");

        // RFC 9421 section 2.5: one line per covered component, then @signature-params.
        var signatureBase = new StringBuilder();
        foreach (var component in components)
        {
            var value = component switch
            {
                "\"@authority\"" => request.Host.Value?.ToLowerInvariant(),
                "\"@method\"" => request.Method.ToUpperInvariant(),
                "\"@path\"" => request.Path.HasValue ? request.Path.Value : "/",
                _ when component == agentComponent => agentValue,
                _ => null
            };
            if (value is null) return VerificationResult.Fail("unsupported component");
            signatureBase.Append(component).Append(": ").Append(value).Append('\n');
        }
        signatureBase.Append("\"@signature-params\": ").Append(signatureParams);

        var signatures = StructuredFields.SplitDictionary(sigHeader);
        if (!signatures.TryGetValue(label, out var sigValue) || sigValue.Length < 2 || sigValue[0] != ':' || sigValue[^1] != ':')
            return VerificationResult.Fail("no matching Signature");

        byte[] signature;
        try { signature = Convert.FromBase64String(sigValue[1..^1]); }
        catch (FormatException) { return VerificationResult.Fail("bad base64"); }

        // ecdsa-p256-sha256 in RFC 9421 is r||s (IEEE P1363), which is the .NET default.
        using var ecdsa = ECDsa.Create(key.Value);
        var ok = ecdsa.VerifyData(Encoding.ASCII.GetBytes(signatureBase.ToString()), signature, HashAlgorithmName.SHA256);
        return ok ? new VerificationResult(new VerifiedAgent(agentUrl, keyId), null) : VerificationResult.Fail("bad signature");
    }
}
