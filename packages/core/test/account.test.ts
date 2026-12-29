import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import {
  AccountInfoError,
  fetchAccountInfo,
  formatAccountInfo,
  formatCannotSpendGuidance,
  normalizeAccountSummary,
  redactApiKey,
  resolveAccountEndpoints,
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
        close: () => new Promise<void>((r) => server.close(() => r())),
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
                key_hint: "sk-...976f",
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
                key_hint: "sk-...1234",
              },
              staking: {
                wallet: unstakedAddr,
                staked_aikek: 0.0,
                usd_per_aikek_per_day: 1.0,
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
              tier: "Build",
              suspended: false,
              is_free_tier: false,
            },
            key: {
              label: "laptop",
              key_hint: "sk-...aaaa",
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
      // 1. Funded wallet (passed base URL WITHOUT /v1)
      const funded = await fetchAccountInfo({
        apiKey: "sk-funded-wallet",
        baseUrl: server.origin,
      });
      assert.equal(funded.source, "account");
      assert.equal(funded.fallbackReason, undefined);
      assert.equal(funded.summary.account.type, "wallet");
      assert.equal(funded.summary.staking?.wallet, walletAddr);
      assert.equal(funded.summary.staking?.stakedAikek, 25);
      assert.equal(funded.summary.billing.canSpend, true);
      const fundedText = formatAccountInfo(funded);
      assert.match(fundedText, /0x71c7-976f \(wallet, tier: Free, status: active\)/);
      assert.match(fundedText, /cli-main \(sk-\.\.\.976f\) — uncapped/);
      assert.match(fundedText, new RegExp(`wallet: ${walletAddr}`));
      assert.match(fundedText, /25 AIKEK staked — \$18\.50 remaining \/ \$25\.00 granted today \(\$1\/AIKEK\/day\)/);
      assert.match(fundedText, /indexed: 2026-12-29T13:40:00\+00:00/);
      assert.match(fundedText, /can_spend: yes \| remaining: \$18\.50 \| credit: \$0\.00 \| pay_as_you_go: no/);
      assert.doesNotMatch(fundedText, /Next step:/);
      assert.doesNotMatch(fundedText, /sk-funded-wallet/);

      // 2. Unstaked wallet with no_stake
      const unstaked = await fetchAccountInfo({
        apiKey: "sk-unstaked-wallet",
        baseUrl: server.v1BaseUrl,
      });
      assert.equal(unstaked.source, "account");
      assert.equal(unstaked.summary.billing.canSpend, false);
      assert.equal(unstaked.summary.billing.cannotSpendReason, "no_stake");
      const unstakedText = formatAccountInfo(unstaked);
      assert.match(unstakedText, /can_spend: no/);
      assert.match(unstakedText, new RegExp(`No AIKEK staked on ${unstakedAddr} \\(1 staked AIKEK = \\$1/day\\)`));
      assert.match(unstakedText, new RegExp(`Double-check that you staked from ${unstakedAddr}`));
      assert.match(unstakedText, /https:\/\/app\.aesoteric\.ai/);
      assert.doesNotMatch(unstakedText, /sk-unstaked-wallet/);

      // 3. Email account with no bound wallet
      const email = await fetchAccountInfo({
        apiKey: "sk-email-user",
        baseUrl: `${server.v1BaseUrl}/`,
      });
      assert.equal(email.source, "account");
      assert.equal(email.summary.account.type, "email");
      assert.equal(email.summary.account.tier, "Build");
      assert.equal(email.summary.staking?.wallet, null);
      const emailText = formatAccountInfo(email);
      assert.match(emailText, /alice \(email, tier: Build, status: active\)/);
      assert.match(emailText, /Staking:\s+wallet: none/);
      assert.match(emailText, /can_spend: yes \| remaining: \$62\.50 \| credit: \$12\.50 \| pay_as_you_go: yes/);

      assert.deepEqual(seenUrls, ["/v1/account", "/v1/account", "/v1/account"]);
    } finally {
      await server.close();
    }
  });

  it("falls back from 403 /v1/account to /v1/key for budget-capped keys and reports exhausted limit guidance", async () => {
    const requests: string[] = [];
    const server = await startMockAccountServer((req, res) => {
      requests.push(req.url ?? "");
      if (req.url === "/v1/account") {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: {
              message: "Account inspection details require an uncapped API key.",
              type: "permission_error",
              code: "insufficient_key_permissions",
            },
          }),
        );
        return;
      }
      if (req.url === "/v1/key") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              label: "ci-runner",
              key_hint: "sk-...5678",
              usage: 10.0,
              usage_daily: 2.5,
              usage_weekly: 10.0,
              usage_monthly: 10.0,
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
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const res = await fetchAccountInfo({
        apiKey: "sk-capped-delegated-key",
        baseUrl: server.v1BaseUrl,
      });
      assert.deepEqual(requests, ["/v1/account", "/v1/key"]);
      assert.equal(res.source, "key");
      assert.equal(res.fallbackReason, "capped_key");
      assert.equal(res.summary.key.isCapped, true);
      assert.equal(res.summary.key.limitUsd, 10);
      assert.equal(res.summary.key.limitRemainingUsd, 0);
      assert.equal(res.summary.billing.canSpend, false);
      assert.equal(res.summary.billing.cannotSpendReason, "key_budget_exhausted");

      const formatted = formatAccountInfo(res);
      assert.match(formatted, /budget-capped/i);
      assert.match(formatted, /ci-runner \(sk-\.\.\.5678\) — limit: \$10\.00 \(\$0\.00 remaining, \$10\.00 used\)/);
      assert.match(formatted, /This key reached its spend limit\. Raise the limit or create a new key at https:\/\/app\.aesoteric\.ai\/keys\./);
      assert.doesNotMatch(formatted, /sk-capped-delegated-key/);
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
                key_hint: "sk-...old1",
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
      assert.match(text, /legacy-key \(sk-\.\.\.old1\) — uncapped/);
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

  it("returns crisp 401 unauthorized error and scrubs raw API keys from hostile server errors and payloads", async () => {
    const secret = "sk-super-secret-value-do-not-leak-9999";
    let mode: "401" | "500-echo" | "200-echo" = "401";
    const server = await startMockAccountServer((req, res) => {
      if (mode === "401") {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: `Bad key ${secret}` } }));
        return;
      }
      if (mode === "500-echo") {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: `Internal error for token ${secret}` } }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          data: {
            account: { slug: `acct-${secret}`, type: "email" },
            key: { label: `lbl-${secret}`, key_hint: "sk-...9999" },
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
          assert.doesNotMatch(err.message, new RegExp(secret));
          return true;
        },
      );

      mode = "500-echo";
      await assert.rejects(
        () => fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.statusCode, 500);
          assert.doesNotMatch(err.message, new RegExp(secret));
          assert.match(err.message, /\[REDACTED\]/);
          return true;
        },
      );

      mode = "200-echo";
      const res = await fetchAccountInfo({ apiKey: secret, baseUrl: server.v1BaseUrl });
      assert.doesNotMatch(JSON.stringify(res), new RegExp(secret));
      assert.doesNotMatch(formatAccountInfo(res), new RegExp(secret));
      assert.equal(redactApiKey(`Bearer ${secret}`, secret), "Bearer [REDACTED]");
    } finally {
      await server.close();
    }
  });

  it("renders concrete next-step guidance for allowance_used, suspended, monthly_budget_reached, and no_balance", () => {
    const reasons: Array<[string, RegExp]> = [
      ["allowance_used", /Today's staking allowance is used up \(resets 00:00 UTC\)\. Stake more AIKEK or add a card at https:\/\/app\.aesoteric\.ai\/billing\./],
      ["key_budget_exhausted", /This key reached its spend limit\. Raise the limit or create a new key at https:\/\/app\.aesoteric\.ai\/keys\./],
      ["suspended", /suspended/i],
      ["monthly_budget_reached", /monthly spending budget/i],
      ["no_balance", /https:\/\/app\.aesoteric\.ai\/billing/],
    ];
    for (const [reason, pattern] of reasons) {
      const summary = normalizeAccountSummary("account", {
        account: { slug: "u1", type: "wallet" },
        key: { label: "k1" },
        billing: { can_spend: false, spend_blocked_reason: reason, remaining_usd: 0 },
      });
      const guidance = formatCannotSpendGuidance(summary);
      assert.ok(guidance, `Expected guidance for ${reason}`);
      assert.match(guidance, pattern);
    }
  });

  it("enforces request timeout cleanly", async () => {
    const server = await startMockAccountServer((_req, _res) => {
      // Intentionally hang without responding
    });
    try {
      await assert.rejects(
        () =>
          fetchAccountInfo({
            apiKey: "sk-timeout-test",
            baseUrl: server.v1BaseUrl,
            timeoutMs: 80,
          }),
        (err: unknown) => {
          assert.ok(err instanceof AccountInfoError);
          assert.equal(err.code, "timeout");
          assert.match(err.message, /timed out/i);
          return true;
        },
      );
    } finally {
      await server.close();
    }
  });
});
