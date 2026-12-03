using System.Security.Cryptography;
using System.Text;
using AgentShop.WebBotAuth;

namespace Scenarios;

/// <summary>Plays the AI agent: signs requests the way Web Bot Auth describes.</summary>
public sealed class AgentSigner(string agentUrl)
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public string AgentUrl { get; } = agentUrl;
    public ECParameters PublicKey => _key.ExportParameters(false);
    public string KeyId => AgentKeyDirectory.JwkThumbprint(PublicKey);

    public void Sign(HttpRequestMessage request, DateTimeOffset created, TimeSpan lifetime, string? authorityOverride = null)
    {
        var authority = authorityOverride ?? request.RequestUri!.Authority.ToLowerInvariant();
        var method = request.Method.Method.ToUpperInvariant();
        var path = request.RequestUri!.AbsolutePath;
        var agentValue = $"\"{AgentUrl}\"";
        var signatureParams =
            "(\"@authority\" \"@method\" \"@path\" \"signature-agent\";key=\"agent1\")" +
            $";created={created.ToUnixTimeSeconds()};expires={(created + lifetime).ToUnixTimeSeconds()}" +
            $";keyid=\"{KeyId}\";alg=\"ecdsa-p256-sha256\";tag=\"web-bot-auth\"";

        var signatureBase =
            $"\"@authority\": {authority}\n" +
            $"\"@method\": {method}\n" +
            $"\"@path\": {path}\n" +
            $"\"signature-agent\";key=\"agent1\": {agentValue}\n" +
            $"\"@signature-params\": {signatureParams}";

        var signature = _key.SignData(Encoding.ASCII.GetBytes(signatureBase), HashAlgorithmName.SHA256);

        request.Headers.TryAddWithoutValidation("Signature-Agent", $"agent1={agentValue}");
        request.Headers.TryAddWithoutValidation("Signature-Input", $"sig1={signatureParams}");
        request.Headers.TryAddWithoutValidation("Signature", $"sig1=:{Convert.ToBase64String(signature)}:");
    }
}
