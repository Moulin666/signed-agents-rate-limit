using System.Threading.RateLimiting;
using AgentShop.WebBotAuth;

namespace AgentShop;

public enum RateLimitMode
{
    /// <summary>The usual setup: one bucket per client IP.</summary>
    PerIp,

    /// <summary>Verified agents get a bucket per shopper session, plus one total bucket per agent key.</summary>
    PerAgent,
}

public sealed class ShopOptions
{
    public RateLimitMode Mode { get; set; } = RateLimitMode.PerIp;

    /// <summary>Checkout requests per minute for one IP, or for one shopper session of a verified agent.</summary>
    public int PerClientLimit { get; set; } = 5;

    /// <summary>Checkout requests per minute for all sessions of one verified agent key together. Null turns it off (only to show the problem).</summary>
    public int? PerAgentTotalLimit { get; set; } = 30;
}

public static class AgentShopApp
{
    public const string AgentItemKey = "web-bot-auth-agent";

    public static WebApplication Create(ShopOptions shop, AgentKeyDirectory directory, TimeProvider? time = null, string[]? args = null)
    {
        var builder = WebApplication.CreateSlimBuilder(args ?? []);
        builder.Logging.ClearProviders();

        builder.Services.AddSingleton(directory);
        builder.Services.AddSingleton(time ?? TimeProvider.System);
        builder.Services.AddSingleton<WebBotAuthVerifier>();

        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = (context, _) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                    context.HttpContext.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
                return ValueTask.CompletedTask;
            };
            options.GlobalLimiter = shop.Mode == RateLimitMode.PerIp
                ? PerIpLimiter(shop)
                : shop.PerAgentTotalLimit is int total
                    // Total first: a request rejected by the total never creates a session partition.
                    ? PartitionedRateLimiter.CreateChained(PerAgentTotalLimiter(total), PerClientLimiter(shop))
                    : PerClientLimiter(shop);
        });

        var app = builder.Build();

        // Verify the signature first, so the rate limiter can see who is calling.
        app.Use(async (context, next) =>
        {
            var result = context.RequestServices.GetRequiredService<WebBotAuthVerifier>().Verify(context.Request);
            if (result.Agent is not null) context.Items[AgentItemKey] = result.Agent;
            // Demo only: in production log the reason and don't send it to the client.
            context.Response.Headers["X-Agent-Check"] = result.Agent is not null ? "verified" : result.Error;
            await next();
        });

        app.UseRateLimiter();

        app.MapPost("/checkout", (HttpContext context) =>
            Results.Ok(new { ok = true, verifiedAgent = Agent(context)?.AgentUrl }));

        return app;
    }

    private static VerifiedAgent? Agent(HttpContext context) => context.Items[AgentItemKey] as VerifiedAgent;

    // Demo: the shopper session comes from a header. In a real shop use your own server-issued session or cart id.
    private static string Session(HttpContext context)
    {
        var id = context.Request.Headers["X-Session-Id"].ToString();
        if (id.Length == 0) return "none";
        return id.Length <= 64 ? id : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(id)));
    }

    // Behind a proxy or CDN this is the proxy unless forwarded headers are configured.
    private static string Ip(HttpContext context) => context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static FixedWindowRateLimiterOptions PerMinute(int limit) => new()
    {
        PermitLimit = limit,
        Window = TimeSpan.FromMinutes(1),
        QueueLimit = 0,
    };

    // Typical setup: partition by client IP.
    private static PartitionedRateLimiter<HttpContext> PerIpLimiter(ShopOptions shop) =>
        PartitionedRateLimiter.Create<HttpContext, string>(context =>
            RateLimitPartition.GetFixedWindowLimiter($"ip:{Ip(context)}", _ => PerMinute(shop.PerClientLimit)));

    // Verified agent: one bucket per shopper session. Everyone else: per IP, as before.
    private static PartitionedRateLimiter<HttpContext> PerClientLimiter(ShopOptions shop) =>
        PartitionedRateLimiter.Create<HttpContext, string>(context =>
        {
            var agent = Agent(context);
            var key = agent is null
                ? $"ip:{Ip(context)}"
                : $"agent:{agent.KeyId}:session:{Session(context)}";
            return RateLimitPartition.GetFixedWindowLimiter(key, _ => PerMinute(shop.PerClientLimit));
        });

    // The session id is not covered by the signature. A copied signature plus random session ids
    // would give unlimited buckets, so each agent key also gets one total limit.
    private static PartitionedRateLimiter<HttpContext> PerAgentTotalLimiter(int total) =>
        PartitionedRateLimiter.Create<HttpContext, string>(context =>
        {
            var agent = Agent(context);
            return agent is null
                ? RateLimitPartition.GetNoLimiter("unsigned")
                : RateLimitPartition.GetFixedWindowLimiter($"agent:{agent.KeyId}", _ => PerMinute(total));
        });
}
