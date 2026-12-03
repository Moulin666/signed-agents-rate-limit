using AgentShop;
using AgentShop.WebBotAuth;

// Run the shop on its own: dotnet run --project src/AgentShop -- PerAgent
var mode = args.Length > 0 && Enum.TryParse<RateLimitMode>(args[0], out var m) ? m : RateLimitMode.PerIp;
var app = AgentShopApp.Create(new ShopOptions { Mode = mode }, new AgentKeyDirectory(), args: args.Skip(1).ToArray());
Console.WriteLine($"Rate limit mode: {mode}");
app.Run();
