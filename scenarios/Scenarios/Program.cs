using System.Diagnostics;
using System.Net;
using System.Text.Json;
using AgentShop;
using AgentShop.WebBotAuth;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Scenarios;

// Every request below comes from 127.0.0.1: that's the agent's server.
// Limits: 5 checkout requests per minute per IP (or per shopper session of a verified agent),
// 30 per minute in total for one verified agent key.
const string AgentUrl = "https://agent.example";
var failures = 0;

Console.WriteLine("Limits: 5/min per IP or per agent session, 30/min per agent key. All requests come from one IP.\n");


await Run("20 shoppers, one agent, per-IP limit", RateLimitMode.PerIp, expectOk: 5,
    (signer, url) => Shoppers(20, i => Signed(signer, url, $"shopper-{i}")));

await Run("20 shoppers, one agent, per-agent limit", RateLimitMode.PerAgent, expectOk: 20,
    (signer, url) => Shoppers(20, i => Signed(signer, url, $"shopper-{i}")));

await Run("1 shopper sends 8 checkouts, per-agent limit", RateLimitMode.PerAgent, expectOk: 5,
    (signer, url) => Shoppers(8, _ => Signed(signer, url, "same-shopper")));

await Run("Copied signature + 100 fake sessions", RateLimitMode.PerAgent, expectOk: 30,
    (signer, url) =>
    {
        var template = Signed(signer, url, "x");
        return Shoppers(100, i => CopyWithSession(template, url, $"fake-{i}"));
    });

await Run("Same, without the total limit per agent key", RateLimitMode.PerAgent, expectOk: 100,
    (signer, url) =>
    {
        var template = Signed(signer, url, "x");
        return Shoppers(100, i => CopyWithSession(template, url, $"fake-{i}"));
    }, totalLimit: null);

await Run("Signed with an unknown key, 20 shoppers", RateLimitMode.PerAgent, expectOk: 5,
    (_, url) => Shoppers(20, i => Signed(new AgentSigner(AgentUrl), url, $"shopper-{i}")), expectCheck: "unknown agent key");

await Run("Expired signature, 20 shoppers", RateLimitMode.PerAgent, expectOk: 5,
    (signer, url) => Shoppers(20, i => Signed(signer, url, $"shopper-{i}", created: DateTimeOffset.UtcNow.AddHours(-2))), expectCheck: "expired");

await Run("Signed for another host, 20 shoppers", RateLimitMode.PerAgent, expectOk: 5,
    (signer, url) => Shoppers(20, i => Signed(signer, url, $"shopper-{i}", authority: "shop.example")), expectCheck: "bad signature");

await Run("Out-of-range created: no 500, per-IP fallback", RateLimitMode.PerAgent, expectOk: 1,
    (signer, url) =>
    {
        var r = new HttpRequestMessage(HttpMethod.Post, $"{url}/checkout");
        r.Headers.TryAddWithoutValidation("Signature-Agent", $"agent1=\"{AgentUrl}\"");
        r.Headers.TryAddWithoutValidation("Signature-Input", $"sig1=(\"@authority\" \"signature-agent\";key=\"agent1\");created=99999999999999;expires=99999999999999;keyid=\"{signer.KeyId}\";tag=\"web-bot-auth\"");
        r.Headers.TryAddWithoutValidation("Signature", "sig1=:AAAA:");
        return new[] { r };
    }, expectCheck: "bad created or expires");

await RunPythonInterop();

Console.WriteLine(failures == 0 ? "\nAll scenarios passed." : $"\n{failures} scenario(s) failed.");
return failures == 0 ? 0 : 1;

// ---------------------------------------------------------------------------

static IEnumerable<HttpRequestMessage> Shoppers(int count, Func<int, HttpRequestMessage> make) =>
    Enumerable.Range(0, count).Select(make);

static HttpRequestMessage Signed(AgentSigner signer, string url, string session, DateTimeOffset? created = null, string? authority = null)
{
    var request = new HttpRequestMessage(HttpMethod.Post, $"{url}/checkout");
    request.Headers.Add("X-Session-Id", session);
    signer.Sign(request, created ?? DateTimeOffset.UtcNow, TimeSpan.FromMinutes(5), authority);
    return request;
}

static HttpRequestMessage CopyWithSession(HttpRequestMessage template, string url, string session)
{
    var copy = new HttpRequestMessage(HttpMethod.Post, $"{url}/checkout");
    foreach (var h in new[] { "Signature-Agent", "Signature-Input", "Signature" })
        copy.Headers.TryAddWithoutValidation(h, template.Headers.GetValues(h));
    copy.Headers.Add("X-Session-Id", session);
    return copy;
}

async Task Run(string name, RateLimitMode mode, int expectOk, Func<AgentSigner, string, IEnumerable<HttpRequestMessage>> requests, int? totalLimit = 30, string expectCheck = "verified")
{
    var (app, url, signer) = await StartShop(mode, totalLimit);
    using var client = new HttpClient();
    int ok = 0, limited = 0, total = 0, noRetryAfter = 0;
    var checks = new Dictionary<string, int>();
    foreach (var request in requests(signer, url))
    {
        using var response = await client.SendAsync(request);
        total++;
        if (response.StatusCode == HttpStatusCode.OK) ok++;
        else if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            limited++;
            if (response.Headers.RetryAfter is null) noRetryAfter++;
        }
        var check = response.Headers.TryGetValues("X-Agent-Check", out var v) ? v.First() : "?";
        checks[check] = checks.GetValueOrDefault(check) + 1;
    }
    await app.StopAsync();

    // Pass only if the 200 count matches, only 200/429 came back, every 429 has Retry-After,
    // and every request got the expected signature result.
    var pass = ok == expectOk && ok + limited == total && checks.Count == 1 && checks.ContainsKey(expectCheck) && noRetryAfter == 0;
    if (!pass) failures++;
    var why = string.Join(", ", checks.Keys);
    Console.WriteLine($"{(pass ? "PASS" : "FAIL")}  {name,-48} {mode,-9} {ok,3} ok  {limited,3} x 429   signature: {why}");
}

async Task<(WebApplication App, string Url, AgentSigner Signer)> StartShop(RateLimitMode mode, int? totalLimit)
{
    var signer = new AgentSigner(AgentUrl);
    var directory = new AgentKeyDirectory();
    directory.AddKey(signer.AgentUrl, signer.PublicKey);
    var app = AgentShopApp.Create(new ShopOptions { Mode = mode, PerAgentTotalLimit = totalLimit }, directory);
    app.Urls.Add("http://127.0.0.1:0");
    await app.StartAsync();
    var url = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
    return (app, url, signer);
}

// Cross-check: a request signed by an independent implementation
// (Python package http-message-signatures) must pass this verifier.
async Task RunPythonInterop()
{
    var script = Path.Combine(FindRepoRoot(), "interop", "sign.py");
    var directory = new AgentKeyDirectory();
    var app = AgentShopApp.Create(new ShopOptions { Mode = RateLimitMode.PerAgent }, directory);
    app.Urls.Add("http://127.0.0.1:0");
    await app.StartAsync();
    var url = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
    try
    {
        var psi = new ProcessStartInfo("python3", $"\"{script}\" {new Uri(url).Authority} {AgentUrl}") { RedirectStandardOutput = true, RedirectStandardError = true };
        string output;
        try
        {
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            output = await stdout;
            if (p.ExitCode != 0) throw new Exception(await stderr);
        }
        catch (Exception e)
        {
            Console.WriteLine($"SKIP  Python-signed request (needs: pip install http-message-signatures cryptography requests) {e.Message.Split('\n')[0]}");
            if (Environment.GetEnvironmentVariable("CI") == "true") failures++;
            return;
        }

        var json = JsonDocument.Parse(output).RootElement;
        var key = new System.Security.Cryptography.ECParameters
        {
            Curve = System.Security.Cryptography.ECCurve.NamedCurves.nistP256,
            Q = new() { X = FromB64Url(json.GetProperty("x").GetString()!), Y = FromB64Url(json.GetProperty("y").GetString()!) }
        };
        directory.AddKey(AgentUrl, key);

        using var client = new HttpClient();
        var request = new HttpRequestMessage(HttpMethod.Post, $"{url}/checkout");
        foreach (var h in json.GetProperty("headers").EnumerateObject())
            request.Headers.TryAddWithoutValidation(h.Name, h.Value.GetString());
        request.Headers.Add("X-Session-Id", "python-shopper");
        using var response = await client.SendAsync(request);
        var check = response.Headers.GetValues("X-Agent-Check").First();
        var pass = check == "verified";
        if (!pass) failures++;
        Console.WriteLine($"{(pass ? "PASS" : "FAIL")}  {"Python-signed request (independent signer)",-48} {"PerAgent",-9} signature: {check}");
    }
    finally { await app.StopAsync(); }
}

static byte[] FromB64Url(string s)
{
    s = s.Replace('-', '+').Replace('_', '/');
    return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
}

static string FindRepoRoot()
{
    var dir = new DirectoryInfo(AppContext.BaseDirectory);
    while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "interop"))) dir = dir.Parent;
    return dir?.FullName ?? Directory.GetCurrentDirectory();
}
