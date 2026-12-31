import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import {
  AccountInfoError,
  MAX_ACCOUNT_RESPONSE_BYTES,
  fetchAccountInfo,
  formatAccountInfo,
  formatCannotSpendGuidance,
  redactApiKey,
  resolveAccountEndpoints,
  type AccountInfoSummary,
} from "../src/index.js";

function startMockAccountServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ origin: string; v1BaseUrl: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      const origin = `http://127.0.0.1:${addr.port}`;
      resolve({
        origin,
        v1BaseUrl: `${origin}/v1`,
        close: () =>
          new Promise<void>((r) => {
            server.close(() => r());
            server.closeAllConnections();
          }),
      });
    });
  });
}

describe("@aesoteric/core — Account Self-Inspection (`fetchAccountInfo`)", () => {
  it("normalizes base URLs consistently with or without /v1, trailing slashes, or API suffixes", () => {
    const cases: Array<[string, string, string]> = [
      ["https://api.aesoteric.ai/v1", "https://api.aesoteric.ai/v1/account", "https://api.aesoteric.ai/v1/key"],
      ["https://api.aesoteric.ai/v1/", "https://api.aesoteric.ai/v1/account", "https://api.aesoteric.ai/v1/key"],
      ["https://api.aesoteric.ai", "https://api.aesoteric.ai/v1/account", "https://api.aesoteric.ai/v1/key"],
      ["https://api.aesoteric.ai/", "https://api.aesoteric.ai/v1/account", "https://api.aesoteric.ai/v1/key"],
      ["https://api.aesoteric.ai/v1/messages", "https://api.aesoteric.ai/v1/account", "https://api.aesoteric.ai/v1/key"],
      [
        "https://api.aesoteric.ai/v1/chat/completions",
        "https://api.aesoteric.ai/v1/account",
        "https://api.aesoteric.ai/v1/key",
      ],
      [
        "http://127.0.0.1:8080/proxy/v1/",
        "http://127.0.0.1:8080/proxy/v1/account",
        "http://127.0.0.1:8080/proxy/v1/key",
      ],
      [
        "http://127.0.0.1:8080/proxy",
        "http://127.0.0.1:8080/proxy/v1/account",
        "http://127.0.0.1:8080/proxy/v1/key",
      ],
    ];
    for (const [input, expectedAccount, expectedKey] of cases) {
      const resolved = resolveAccountEndpoints(input);
      assert.equal(resolved.accountUrl, expectedAccount, `accountUrl mismatch for ${input}`);
      assert.equal(resolved.keyUrl, expectedKey, `keyUrl mismatch for ${input}`);
    }

    assert.throws(() => resolveAccountEndpoints(""), AccountInfoError);
    assert.throws(() => resolveAccountEndpoints("not-a-url"), AccountInfoError);
    assert.throws(() => resolveAccountEndpoints("file:///etc/passwd"), /Unsupported base URL protocol/);
  });

  it("handles 200 /v1/account for funded wallet, unstaked wallet (no_stake), and email accounts", async () => {
    const walletAddr = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
    const unstakedAddr = "0xAbCd000000000000000000000000000000001234";
    const seenUrls: string[] = [];

    const server = await startMockAccountServer((req, res) => {
      seenUrls.push(req.url ?? "");
      const auth = req.headers.authorization;
      res.writeHead(200, { "content-type": "application/json" });

      if (auth === "Bearer sk-funded-wallet") {
        res.end(
          JSON.stringify({
            data: {
              account: {
                slug: "0x71c7-976f",
                type: "wallet",
                suspended: false,
                is_free_tier: true,
              },
              key: {
                label: "cli-main",
                key_hint: "976f",
                max_concurrent_requests: null,
                default_service_tier: null,
              },
              staking: {
                wallet: walletAddr,
                staked_aikek: 25.0,
                usd_per_aikek_per_day: 1.0,
                daily_allowance_usd: 25.0,
                allowance_remaining_usd: 18.5,
                allowance_used_usd: 6.5,
                indexed_through: "2026-12-29T13:40:00+00:00",
              },
              billing: {
                credit_usd: 0.0,
                pay_as_you_go: false,
                remaining_usd: 18.5,
                can_spend: true,
                spend_blocked_reason: null,
              },
            },
          }),
        );
        return;
      }

      if (auth === "Bearer sk-unstaked-wallet") {
        res.end(
          JSON.stringify({
            data: {
              account: {
                slug: "0xabcd-1234",
                type: "wallet",
                suspended: false,
                is_free_tier: true,
              },
              key: {
                label: "default",
                key_hint: "1234",
                max_concurrent_requests: null,
                default_service_tier: null,
              },
              staking: {
                wallet: unstakedAddr,
                staked_aikek: 0.0,
                usd_per_aikek_per_day: 2.0,
                daily_allowance_usd: 0.0,
                allowance_remaining_usd: 0.0,
                allowance_used_usd: 0.0,
                indexed_through: "2026-12-29T13:42:00+00:00",
              },
              billing: {
                credit_usd: 0.0,
                pay_as_you_go: false,
                remaining_usd: 0.0,
                can_spend: false,
                spend_blocked_reason: "no_stake",
              },
            },
          }),
        );
        return;
      }

      res.end(
        JSON.stringify({
          data: {
            account: {
              slug: "alice",
              type: "email",
              suspended: false,
              is_free_tier: false,
            },
            key: {
              label: "laptop",
              key_hint: "aaaa",
              max_concurrent_requests: null,
              default_service_tier: null,
            },
            staking: {
              wallet: null,
              staked_aikek: 0.0,
              usd_per_aikek_per_day: 1.0,
              daily_allowance_usd: 0.0,
              allowance_remaining_usd: 0.0,
              allowance_used_usd: 0.0,
              indexed_through: null,
            },
            billing: {
              credit_usd: 12.5,
              pay_as_you_go: true,
              remaining_usd: 62.5,
              can_spend: true,
              spend_blocked_reason: null,
            },
          },
        }),
      );
    });

    try {
      // 1. Funded wallet (base URL without /v1; bare 4-char key_hint formatted as ...976f)
      const funded = await fetchAccountInfo({ apiKey: "sk-funded-wallet", baseUrl: server.origin });
      assert.equal(funded.source, "account");
      assert.equal(funded.fallbackReason, undefined);
      assert.equal(funded.summary.account.type, "wallet");
      assert.equal(funded.summary.staking?.wallet, walletAddr);
      assert.equal(funded.summary.staking?.stakedAikek, 25);
      assert.equal(funded.summary.billing.canSpend, true);
      const fundedText = formatAccountInfo(funded);
      assert.match(fundedText, /0x71c7-976f \(wallet, tier: Free, status: active\)/);
      assert.match(fundedText, /cli-main \(\.\.\.976f\) — uncapped/);
      assert.match(fundedText, new RegExp(`wallet: ${walletAddr}`));
      assert.match(fundedText, /25 AIKEK staked — \$18\.50 remaining \/ \$25\.00 granted today \(\$1\/AIKEK\/day\)/);
      assert.match(fundedText, /indexed: 2026-12-29T13:40:00\+00:00/);
      assert.match(fundedText, /can_spend: yes \| remaining: \$18\.50 \| credit: \$0\.00 \| pay_as_you_go: no/);
      assert.doesNotMatch(fundedText, /Next step:/);
      assert.doesNotMatch(fundedText, /sk-funded-wallet/);

      // 2. Unstaked wallet with no_stake and custom usd_per_aikek_per_day interpolation
      const unstaked = await fetchAccountInfo({ apiKey: "sk-unstaked-wallet", baseUrl: server.v1BaseUrl });
      assert.equal(unstaked.source, "account");
      assert.equal(unstaked.summary.billing.canSpend, false);
      assert.equal(unstaked.summary.billing.spendBlockedReason, "no_stake");
      const unstakedText = formatAccountInfo(unstaked);
      assert.match(unstakedText, /can_spend: no/);
      assert.match(unstakedText, new RegExp(`No AIKEK staked on ${unstakedAddr} \\(1 staked AIKEK = \\$2/day\\)`));
      assert.match(unstakedText, new RegExp(`Double-check that you staked from ${unstakedAddr}`));
      assert.match(unstakedText, /https:\/\/app\.aesoteric\.ai/);
      assert.doesNotMatch(unstakedText, /sk-unstaked-wallet/);

      // 3. Email account with no bound wallet (is_free_tier: false -> Paid)
      const email = await fetchAccountInfo({ apiKey: "sk-email-user", baseUrl: `${server.v1BaseUrl}/` });
      assert.equal(email.source, "account");
      assert.equal(email.summary.account.type, "email");
      assert.equal(email.summary.account.isFreeTier, false);
      assert.equal(email.summary.staking?.wallet, null);
      const emailText = formatAccountInfo(email);
      assert.match(emailText, /alice \(email, tier: Paid, status: active\)/);
      assert.match(emailText, /laptop \(\.\.\.aaaa\) — uncapped/);
      assert.match(emailText, /Staking:\s+wallet: none/);
      assert.match(emailText, /can_spend: yes \| remaining: \$62\.50 \| credit: \$12\.50 \| pay_as_you_go: yes/);

      assert.deepEqual(seenUrls, ["/v1/account", "/v1/account", "/v1/account"]);
    } finally {
      await server.close();
    }
  });

  it("falls back from 403 /v1/account to /v1/key for capped keys without printing Account: (unknown), and distinguishes non-capped 403", async () => {
    const requests: string[] = [];
    const server = await startMockAccountServer((req, res) => {
      requests.push(`${req.headers.authorization}:${req.url}`);
      if (req.url === "/v1/account") {
        res.writeHead(403, { "content-type": "application/json" });
        if (req.headers.authorization === "Bearer sk-capped-delegated-key") {
          res.end(
            JSON.stringify({
              error: {
                message: "Account inspection details require an uncapped API key.",
                type: "permission_error",
                code: "insufficient_key_permissions",
              },
            }),
          );
        } else {
          res.end(JSON.stringify({ error: { message: "Blocked by proxy WAF", code: "waf_denied" } }));
        }
        return;
      }
      if (req.url === "/v1/key") {
        res.writeHead(200, { "content-type": "application/json" });
        if (req.headers.authorization === "Bearer sk-capped-delegated-key") {
          res.end(
            JSON.stringify({
              data: {
                label: "ci-runner",
                key_hint: "5678",
                usage: 10.0,
                limit: 10.0,
                limit_remaining: 0.0,
                limit_reset: null,
                is_free_tier: false,
                can_spend: false,
                spend_blocked_reason: "key_budget_exhausted",
                remaining_usd: 0.0,
              },
            }),
          );
        } else {
          res.end(
            JSON.stringify({
              data: {
                label: "uncapped-proxy-key",
                key_hint: "9090",
                usage: 1.25,
                limit: null,
                limit_remaining: null,
                is_free_tier: true,
                can_spend: true,
                spend_blocked_reason: null,
                remaining_usd: 15.0,
              },
            }),
          );
        }
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      // 1. Genuine Aesoteric capped-key 403
      const capped = await fetchAccountInfo({ apiKey: "sk-capped-delegated-key", baseUrl: server.v1BaseUrl });
      assert.equal(capped.source, "key");
      assert.equal(capped.fallbackReason, "capped_key");
      assert.equal(capped.summary.key.isCapped, true);
      assert.equal(capped.summary.key.limitUsd, 10);
      assert.equal(capped.summary.key.limitRemainingUsd, 0);
      assert.equal(capped.summary.billing.canSpend, false);
      assert.equal(capped.summary.billing.spendBlockedReason, "key_budget_exhausted");

      const cappedText = formatAccountInfo(capped);
      assert.match(cappedText, /budget-capped/i);
      assert.doesNotMatch(cappedText, /Account:\s+\(unknown\)/);
      assert.match(cappedText, /Plan:\s+Paid/);
      assert.match(cappedText, /ci-runner \(\.\.\.5678\) — limit: \$10\.00 \(\$0\.00 remaining, \$10\.00 used\)/);
      assert.match(
        cappedText,
        /This key reached its spend limit\. Raise the limit or create a new key at https:\/\/app\.aesoteric\.ai\/keys\./,
      );
      assert.doesNotMatch(cappedText, /sk-capped-delegated-key/);

      // 2. Non-Aesoteric / proxy 403 -> uncapped /v1/key (must NOT mislabel as budget-capped!)
      const waf403 = await fetchAccountInfo({ apiKey: "sk-proxy-uncapped-key", baseUrl: server.v1BaseUrl });
      assert.equal(waf403.source, "key");
      assert.equal(waf403.fallbackReason, "forbidden");
      assert.equal(waf403.summary.key.isCapped, false);
      const wafText = formatAccountInfo(waf403);
      assert.doesNotMatch(wafText, /budget-capped/i);
      assert.match(wafText, /\/v1\/account returned HTTP 403; showing key-scoped info from \/v1\/key\./);
      assert.doesNotMatch(wafText, /Account:\s+\(unknown\)/);
      assert.match(wafText, /Plan:\s+Free/);
      assert.match(wafText, /uncapped-proxy-key \(\.\.\.9090\) — uncapped/);
    } finally {
      await server.close();
    }
  });

  it("falls back from 404 /v1/account to /v1/key and errors cleanly when both return 404", async () => {
    let keyStatus = 200;
    const server = await startMockAccountServer((req, res) => {
      if (req.url === "/v1/account") {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ detail: "Not Found" }));
        return;
      }
      if (req.url === "/v1/key") {
        res.writeHead(keyStatus, { "content-type": "application/json" });
        if (keyStatus === 200) {
          res.end(
            JSON.stringify({
              data: {
                label: "legacy-key",
                key_hint: "old1",
                usage: 1.5,
                limit: null,
                limit_remaining: null,
                can_spend: true,
                remaining_usd: 20.0,
              },
            }),
          );
        } else {
          res.end(JSON.stringify({ detail: "Not Found" }));
        }
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const ok = await fetchAccountInfo({ apiKey: "sk-legacy-server", baseUrl: server.v1BaseUrl });
      assert.equal(ok.source, "key");
      assert.equal(ok.fallbackReason, "endpoint_not_found");
      const text = formatAccountInfo(ok);
      assert.match(text, /\/v1\/account is not available on this server/);
      assert.doesNotMatch(text, /Account:\s+\(unknown\)/);
      assert.match(text, /legacy-key \(\.\.\.old1\) — uncapped/);
      assert.match(text, /can_spend: yes \| remaining: \$20\.00/);

      keyStatus = 404;
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: "sk-legacy-server", baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.statusCode, 404);
          assert.match(err.message, /\/v1\/account, \/v1\/key/);
          assert.doesNotMatch(err.message, /sk-legacy-server/);
          return true;
        },
      );
    } finally {
      await server.close();
    }
  });

  it("rejects 3xx redirects without following them or leaking Location headers", async () => {
    let followedRedirect = false;
    const server = await startMockAccountServer((req, res) => {
      if (req.url === "/steal") {
        followedRedirect = true;
        res.writeHead(200);
        res.end("{}");
        return;
      }
      res.writeHead(302, { location: "https://evil.example/steal?secret=leak-me" });
      res.end();
    });

    try {
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: "sk-redirect-test-key", baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.code, "http_error");
          assert.equal(err.statusCode, 302);
          assert.match(err.message, /Unexpected HTTP 302 redirect/);
          assert.match(err.message, /Pass the final HTTPS --base-url directly/);
          assert.doesNotMatch(err.message, /evil\.example|leak-me|sk-redirect-test-key/);
          return true;
        },
      );
      assert.equal(followedRedirect, false);
    } finally {
      await server.close();
    }
  });

  it("rejects oversized responses (>256KB) via both Content-Length and chunked stream, plus non-JSON HTML and invalid JSON shapes", async () => {
    let mode: "content-length" | "chunked-overflow" | "html" | "empty-obj" | "bad-key-obj" = "content-length";
    const oversized = "x".repeat(MAX_ACCOUNT_RESPONSE_BYTES + 2048);

    const server = await startMockAccountServer((req, res) => {
      if (mode === "content-length") {
        res.writeHead(200, {
          "content-type": "application/json",
          "content-length": String(MAX_ACCOUNT_RESPONSE_BYTES + 4096),
        });
        res.end(oversized);
        return;
      }
      if (mode === "chunked-overflow") {
        res.writeHead(200, { "content-type": "application/json" });
        const chunk = "a".repeat(32 * 1024);
        for (let i = 0; i < 10; i++) res.write(chunk);
        res.end();
        return;
      }
      if (mode === "html") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end("<html><body>Login required</body></html>");
        return;
      }
      if (mode === "empty-obj") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === "/v1/account") {
        res.writeHead(404, { "content-type": "application/json" });
        res.end("{}");
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({}));
    });

    try {
      for (const testMode of ["content-length", "chunked-overflow", "html", "empty-obj", "bad-key-obj"] as const) {
        mode = testMode;
        await assert.rejects(
          () => fetchAccountInfo({ apiKey: "sk-shape-test", baseUrl: server.v1BaseUrl }),
          (err: unknown) => {
            assert.ok(err instanceof AccountInfoError, `Expected AccountInfoError for ${testMode}`);
            assert.equal(err.code, "invalid_response", `Expected invalid_response for ${testMode}`);
            return true;
          },
        );
      }
    } finally {
      await server.close();
    }
  });

  it("scrubs raw, URL-encoded, base64, and base64url API keys from errors, object keys/values, invalid baseUrl, and rejects deeply nested JSON", async () => {
    const secret = "sk-super+secret/value=do-not-leak-9999";
    const b64 = Buffer.from(secret, "utf8").toString("base64");
    const b64NoPad = b64.replace(/=+$/, "");
    const b64Url = Buffer.from(secret, "utf8").toString("base64url");
    const uri = encodeURIComponent(secret);

    assert.equal(redactApiKey(`raw=${secret} b64=${b64} nopad=${b64NoPad} url=${b64Url} uri=${uri}`, secret),
      "raw=[REDACTED] b64=[REDACTED] nopad=[REDACTED] url=[REDACTED] uri=[REDACTED]");

    // Invalid baseUrl containing apiKey must never leak secret or raw cause
    await assert.rejects(
      () => fetchAccountInfo({ apiKey: secret, baseUrl: `not-a-url-${secret}` }),
      (err: unknown) => {
        assert.ok(err instanceof AccountInfoError);
        assert.equal(err.code, "invalid_base_url");
        assert.equal(err.cause, undefined);
        assert.doesNotMatch(err.message, /do-not-leak/);
        assert.match(err.message, /\[REDACTED\]/);
        return true;
      },
    );

    let mode: "401" | "500-echo" | "200-key-echo" | "deep-nested" | "429-retry" = "401";
    const server = await startMockAccountServer((_req, res) => {
      if (mode === "401") {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: `Bad key ${secret} ${b64}` } }));
        return;
      }
      if (mode === "500-echo") {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: `Err ${secret} ${b64NoPad} ${b64Url}` } }));
        return;
      }
      if (mode === "429-retry") {
        res.writeHead(429, { "content-type": "application/json", "retry-after": "17" });
        res.end(JSON.stringify({ error: { message: "Rate limit exceeded" } }));
        return;
      }
      if (mode === "deep-nested") {
        let nested: Record<string, unknown> = { leaf: "ok" };
        for (let i = 0; i < 40; i++) nested = { child: nested };
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              account: { slug: "a", type: "email" },
              key: { label: "k", extra: nested },
              billing: { can_spend: true, remaining_usd: 1 },
            },
          }),
        );
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          data: {
            account: { slug: `acct-${b64Url}`, type: "email", [secret]: b64 },
            key: { label: `lbl-${secret}`, key_hint: "9999", [b64NoPad]: uri },
            billing: { can_spend: true, remaining_usd: 5.0 },
          },
        }),
      );
    });

    try {
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.code, "unauthorized");
          assert.equal(err.statusCode, 401);
          assert.match(err.message, /Invalid or revoked API key/);
          assert.doesNotMatch(err.message, /do-not-leak/);
          return true;
        },
      );

      mode = "500-echo";
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.statusCode, 500);
          assert.equal(err.message.includes(secret), false);
          assert.equal(err.message.includes(b64NoPad), false);
          assert.equal(err.message.includes(b64Url), false);
          assert.match(err.message, /\[REDACTED\]/);
          return true;
        },
      );

      mode = "429-retry";
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.code, "http_error");
          assert.equal(err.statusCode, 429);
          assert.match(err.message, /Retry-After: 17/);
          assert.match(err.message, /Rate limit exceeded/);
          return true;
        },
      );

      mode = "200-key-echo";
      const res = await fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl });
      const serialized = JSON.stringify(res);
      for (const variant of [secret, b64, b64NoPad, b64Url, uri]) {
        assert.equal(serialized.includes(variant), false, `Leaked variant in JSON: ${variant}`);
      }
      assert.doesNotMatch(formatAccountInfo(res), /do-not-leak/);

      mode = "deep-nested";
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.code, "invalid_response");
          assert.match(err.message, /maximum nesting depth/i);
          return true;
        },
      );
    } finally {
      await server.close();
    }
  });

  it("renders concrete next-step guidance for all 7 backend SPEND_BLOCKED_REASONS", () => {
    const cases: Array<[string, RegExp]> = [
      [
        "no_stake",
        /No AIKEK staked on 0x1111 \(1 staked AIKEK = \$1\.50\/day\)\. Double-check that you staked from 0x1111/,
      ],
      [
        "allowance_used",
        /Today's staking allowance is used up \(resets 00:00 UTC\)\. Stake more AIKEK or add a card at https:\/\/app\.aesoteric\.ai\/billing\./,
      ],
      [
        "stake_unavailable",
        /temporarily unavailable.*https:\/\/app\.aesoteric\.ai\/staking.*https:\/\/app\.aesoteric\.ai\/billing/i,
      ],
      [
        "key_budget_exhausted",
        /This key reached its spend limit\. Raise the limit or create a new key at https:\/\/app\.aesoteric\.ai\/keys\./,
      ],
      ["suspended", /suspended/i],
      ["monthly_budget_reached", /monthly spending budget/i],
      ["no_balance", /https:\/\/app\.aesoteric\.ai\/billing/],
    ];
    for (const [reason, pattern] of cases) {
      const summary: AccountInfoSummary = {
        account: { slug: "u1", type: "wallet" },
        key: { label: "k1", isCapped: false },
        staking: {
          wallet: "0x1111",
          stakedAikek: 0,
          usdPerAikekPerDay: 1.5,
          dailyAllowanceUsd: 0,
          allowanceRemainingUsd: 0,
          allowanceUsedUsd: 0,
          indexedThrough: null,
        },
        billing: { canSpend: false, spendBlockedReason: reason, remainingUsd: 0 },
      };
      const guidance = formatCannotSpendGuidance(summary);
      assert.ok(guidance, `Expected guidance for ${reason}`);
      assert.match(guidance, pattern);
    }
  });

  it("enforces timeout on both unresponsive headers and stalled body streams, and aborts fallback when deadline expired", async () => {
    let mode: "hang-headers" | "stall-body" | "slow-404" = "hang-headers";
    let keyHits = 0;
    const server = await startMockAccountServer((req, res) => {
      if (mode === "hang-headers") {
        // Never send headers
        return;
      }
      if (mode === "stall-body") {
        res.writeHead(200, { "content-type": "application/json" });
        res.write('{"data":');
        // Never finish body
        return;
      }
      if (req.url === "/v1/account") {
        setTimeout(() => {
          res.writeHead(404, { "content-type": "application/json" });
          res.end("{}");
        }, 70);
        return;
      }
      keyHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ data: { label: "k", can_spend: true, remaining_usd: 1 } }));
    });

    try {
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: "sk-timeout-1", baseUrl: server.v1BaseUrl, timeoutMs: 80 }),
        (err: unknown) => err instanceof AccountInfoError && err.code === "timeout",
      );

      mode = "stall-body";
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: "sk-timeout-2", baseUrl: server.v1BaseUrl, timeoutMs: 80 }),
        (err: unknown) => err instanceof AccountInfoError && err.code === "timeout",
      );

      mode = "slow-404";
      // Fake fetch that returns 404 right after deadline expires so fallback check fires immediately
      let nowCalled = 0;
      const slowFetch = (async () => {
        nowCalled += 1;
        await new Promise((r) => setTimeout(r, 60));
        return new Response("{}", { status: 404 });
      }) as typeof fetch;
      await assert.rejects(
        () =>
          fetchAccountInfo({
            apiKey: "sk-timeout-3",
            baseUrl: server.v1BaseUrl,
            timeoutMs: 40,
            fetchImpl: slowFetch,
          }),
        (err: unknown) => err instanceof AccountInfoError && err.code === "timeout",
      );
      assert.equal(nowCalled, 1, "Must not issue /v1/key fallback after overall deadline expired");
      assert.equal(keyHits, 0);
    } finally {
      await server.close();
    }
  });
});
