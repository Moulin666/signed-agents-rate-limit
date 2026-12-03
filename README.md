# Signed AI agents vs. per-IP rate limits in ASP.NET Core

[![scenarios](https://github.com/Moulin666/signed-agents-rate-limit/actions/workflows/scenarios.yml/badge.svg)](https://github.com/Moulin666/signed-agents-rate-limit/actions/workflows/scenarios.yml)

**In short:** 20 shoppers behind one AI agent, per-IP limit: 5 ok, 15 x 429. Per verified agent session: 20 ok. One copied signature + 100 fake sessions: 100 ok without a total limit per agent key, 30 ok / 70 x 429 with it.

Run: `dotnet run --project scenarios/Scenarios` (needs the .NET 10 SDK, nothing else).

AI shopping agents are starting to pay in online stores. OpenAI launched ChatGPT Wallet on 13 Nov 2026 and asked stores to set up their CDN or firewall to recognize signed agent requests (Web Bot Auth) and not block ChatGPT agents.

A common ASP.NET Core setup partitions the rate limiter by client IP. An agent service sends requests for many shoppers from its own servers, so all of them share one bucket.

This repo is a small, dependency-free demo of that problem and one way to handle it:

- a minimal Web Bot Auth verifier (RFC 9421 HTTP Message Signatures) in plain .NET 10,
- two rate limit setups with the built-in `Microsoft.AspNetCore.RateLimiting`: per IP, and per verified agent,
- scenarios that run the shop on Kestrel and send real HTTP requests,
- a cross-check against an independent RFC 9421 implementation (Python `http-message-signatures`).

No NuGet packages. Only the .NET 10 SDK.

## Results

Limits in the demo: 5 checkout requests per minute per IP (or per shopper session of a verified agent), 30 per minute in total per agent key. All requests come from one IP, like an agent's server.

```
PASS  20 shoppers, one agent, per-IP limit             PerIp       5 ok   15 x 429   signature: verified
PASS  20 shoppers, one agent, per-agent limit          PerAgent   20 ok    0 x 429   signature: verified
PASS  1 shopper sends 8 checkouts, per-agent limit     PerAgent    5 ok    3 x 429   signature: verified
PASS  Copied signature + 100 fake sessions             PerAgent   30 ok   70 x 429   signature: verified
PASS  Same, without the total limit per agent key      PerAgent  100 ok    0 x 429   signature: verified
PASS  Signed with an unknown key, 20 shoppers          PerAgent    5 ok   15 x 429   signature: unknown agent key
PASS  Expired signature, 20 shoppers                   PerAgent    5 ok   15 x 429   signature: expired
PASS  Signed for another host, 20 shoppers             PerAgent    5 ok   15 x 429   signature: bad signature
PASS  Out-of-range created: no 500, per-IP fallback    PerAgent    1 ok    0 x 429   signature: bad created or expires
PASS  Python-signed request (independent signer)       PerAgent  signature: verified
```

A scenario passes only if the 200 count matches, nothing but 200/429 comes back, every 429 has `Retry-After`, and every request got the expected signature result. `PerIp` mode verifies signatures but ignores them for limiting.

What it shows:

1. **Per IP:** 20 different shoppers behind one agent get 5 successful checkouts. The other 15 get 429.
2. **Per verified agent:** each shopper session gets its own bucket, so all 20 go through. One shopper is still limited to 5.
3. **The trap:** the session id is not covered by the signature. With a copied signature (valid until it expires) and random session ids, every request gets a fresh bucket: 100 fake sessions, 100 requests through. That's why each agent key also has one total limit, combined with the session limit using `PartitionedRateLimiter.CreateChained`. With it, 30 of 100 get through.
4. **The total limit has a cost.** Whoever holds a copied signature can use up that agent's total and block its real shoppers. 30 is a demo number: size it to the agent's real traffic. The real defence against copying is a short `expires` plus a nonce cache, so each signature works once. This demo doesn't have that.
   A request rejected by the session limit still uses one of the agent's 30, so one noisy session drains the total. The total is per key: an agent with several keys gets 30 for each, so in production partition it by agent URL.
5. **Anything that doesn't verify** (unknown key, expired, signed for another host, broken parameters) falls back to the per-IP bucket, like any other client.

A valid signature only tells you which published key signed the request. It doesn't tell you who the shopper is, so normal fraud checks on checkout still apply.

## Run it

```bash
dotnet run --project scenarios/Scenarios
```

The Python cross-check runs if `python3` with these packages is available, otherwise it's skipped:

```bash
pip install http-message-signatures cryptography requests
```

Run the shop alone: `dotnet run --project src/AgentShop -- PerAgent`

## How it works

- `src/AgentShop/WebBotAuth/WebBotAuthVerifier.cs` reads `Signature-Input`, `Signature` and `Signature-Agent`, checks `created`/`expires` (max 24 h), requires `@authority` and the `signature-agent` member to be signed (the demo signer also covers `@method` and `@path`), accepts one web-bot-auth signature per request, rebuilds the RFC 9421 signature base and verifies it with the agent's key.
- `AgentKeyDirectory` holds agent keys by Signature-Agent URL and keyid (RFC 7638 JWK thumbprint). In production you'd fetch `https://{agent}/.well-known/http-message-signatures-directory` (JWKS over HTTPS, no redirects) and cache it. Do this only for agents on your own allowlist: a valid signature from an unknown agent proves who signed the request, not that the agent deserves its own limits.
- `AgentShopApp.cs` runs the verifier as middleware before `UseRateLimiter()` and picks the partition key:
  - per IP: `ip:{RemoteIpAddress}`
  - per agent: `agent:{keyid}` (total) chained with `agent:{keyid}:session:{session}`. The total goes first, so a rejected request never creates a session partition. Unverified requests stay on `ip:{RemoteIpAddress}`.
- In the demo the shopper session is an `X-Session-Id` header (long values are hashed). In a real shop use your own server-issued session or cart id. New ones are cheap to get too, which is why the total limit matters.
- `@authority` is checked against the request's Host header. Set `AllowedHosts` in production, or a signature made for another shop verifies when someone sends it with that shop's Host.
- Rejected requests get `429` with `Retry-After`.

## Things I found while building it

- **.NET 10 has no built-in Ed25519.** The Web Bot Auth draft doesn't require a specific algorithm (its examples use `ed25519` and `rsa-pss-sha512`). This demo uses `ecdsa-p256-sha256`, which .NET supports out of the box. For Ed25519 you need a library such as NSec or BouncyCastle. RSA-PSS works with the built-in `RSA` class.
- **The session isn't signed.** Splitting a limit by session only makes sense together with a total limit per agent key.
- **Behind a proxy or CDN** `RemoteIpAddress` is the proxy unless you configure forwarded headers. If the CDN verifies signatures for you, check how it tells your app about it.
- **Verification costs CPU.** Every request with a signature gets an ECDSA verify before any limit. In production put a cheap per-IP limit in front of it.
- **An earlier version crashed with a 500** on `created=99999999999999`: `DateTimeOffset.FromUnixTimeSeconds` throws outside its range. There's a scenario for it now.

## Not production code

Demo scope only: one algorithm, a minimal Structured Fields parser, an in-memory key directory, no nonce or replay cache, no Content-Digest. Web Bot Auth is still an IETF draft and can change.

## Sources

- OpenAI, Introducing ChatGPT Wallet (13 Nov 2026): https://openai.com/index/introducing-chatgpt-wallet/
- Web Bot Auth, IETF draft: https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/
- RFC 9421, HTTP Message Signatures: https://www.rfc-editor.org/rfc/rfc9421.html
- RFC 7638, JWK Thumbprint: https://www.rfc-editor.org/rfc/rfc7638.html
- Cloudflare, why IP and User-Agent are not enough (24 Oct 2025): https://blog.cloudflare.com/secure-agentic-commerce/
- ASP.NET Core rate limiting middleware: https://learn.microsoft.com/aspnet/core/performance/rate-limit
- Python `http-message-signatures`: https://pypi.org/project/http-message-signatures/

## License

MIT
