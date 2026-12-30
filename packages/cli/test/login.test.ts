import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  EXIT_ERROR,
  EXIT_OK,
  loadCliConfig,
  runCli,
  runLoginCommand,
  type LoginCommandDeps,
} from "../src/index.js";

interface MockAuthServerOptions {
  mintedKey?: string;
  accountHandler?: (req: http.IncomingMessage, res: http.ServerResponse) => void;
  keyHandler?: (req: http.IncomingMessage, res: http.ServerResponse) => void;
}

async function startMockLoginServer(options: MockAuthServerOptions = {}): Promise<{
  origin: string;
  baseUrl: string;
  deviceBodies: Array<Record<string, unknown>>;
  tokenPolls: number;
  accountCalls: number;
  keyCalls: number;
  close: () => Promise<void>;
}> {
  const mintedKey = options.mintedKey ?? "sk-minted-login-secret-9876543210";
  const deviceBodies: Array<Record<string, unknown>> = [];
  let tokenPolls = 0;
  let accountCalls = 0;
  let keyCalls = 0;

  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const rawBody = Buffer.concat(chunks).toString("utf8");

    if (req.method === "POST" && req.url === "/auth/cli/device") {
      const parsed = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : {};
      deviceBodies.push(parsed);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          device_code: "dev_code_login_123",
          user_code: "ABCD-EFGH",
          verification_uri: "https://app.aesoteric.ai/cli-auth",
          verification_uri_complete: "https://app.aesoteric.ai/cli-auth?code=ABCD-EFGH",
          expires_in: 600,
          interval: 1,
        }),
      );
      return;
    }

    if (req.method === "POST" && req.url === "/auth/cli/token") {
      tokenPolls += 1;
      if (tokenPolls === 1) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "authorization_pending" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          api_key: mintedKey,
          key_name: "aesoteric-cli",
          key_hint: mintedKey.slice(-4),
        }),
      );
      return;
    }

    if (req.method === "GET" && req.url === "/v1/account") {
      accountCalls += 1;
      if (options.accountHandler) {
        options.accountHandler(req, res);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          data: {
            account: { slug: "dev-user", type: "wallet", suspended: false, is_free_tier: false },
            key: { label: "aesoteric-cli", key_hint: mintedKey.slice(-4) },
            staking: {
              wallet: "0x111122223333444455556666777788889999AaBb",
              staked_aikek: 250,
              usd_per_aikek_per_day: 1,
              daily_allowance_usd: 250,
              allowance_remaining_usd: 245.5,
              allowance_used_usd: 4.5,
              indexed_through: "2026-12-30T22:00:00Z",
            },
            billing: {
              can_spend: true,
              spend_blocked_reason: null,
              remaining_usd: 245.5,
              credit_usd: 0,
              pay_as_you_go: false,
            },
          },
        }),
      );
      return;
    }

    if (req.method === "GET" && req.url === "/v1/key") {
      keyCalls += 1;
      if (options.keyHandler) {
        options.keyHandler(req, res);
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          data: {
            label: "capped-cli",
            key_hint: mintedKey.slice(-4),
            usage: 2.0,
            limit: 10.0,
            limit_remaining: 8.0,
            is_free_tier: false,
            can_spend: true,
            spend_blocked_reason: null,
            remaining_usd: 8.0,
          },
        }),
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  const origin = `http://127.0.0.1:${addr.port}`;

  return {
    origin,
    baseUrl: `${origin}/v1`,
    deviceBodies,
    get tokenPolls() {
      return tokenPolls;
    },
    get accountCalls() {
      return accountCalls;
    },
    get keyCalls() {
      return keyCalls;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("@aesoteric/cli — `aesoteric login` 1-click browser auth & non-interactive flows", () => {
  it("runs 1-click browser device-code login by default in interactive TTY, saves config (chmod 0600), and verifies /v1/account", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-login-tty-"));
    const cfgPath = path.join(tmpDir, "config.json");
    const mintedKey = "sk-browser-minted-secret-11112222";
    const srv = await startMockLoginServer({ mintedKey });
    const openedUrls: string[] = [];

    try {
      let stdout = "";
      let stderr = "";
      const code = await runCli(["login", "--base-url", srv.baseUrl, "--config", cfgPath], {
        io: { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
        loginDeps: {
          isTTY: true,
          env: { PATH: process.env.PATH ?? "" },
          openBrowserImpl: async (url) => {
            openedUrls.push(url);
            return true;
          },
          sleepImpl: async () => {},
        },
      });

      assert.equal(code, EXIT_OK);
      assert.equal(srv.deviceBodies.length, 1);
      assert.equal(srv.deviceBodies[0].client_label, "aesoteric-cli");
      assert.equal(srv.tokenPolls, 2);
      assert.equal(srv.accountCalls, 1);
      assert.deepEqual(openedUrls, ["https://app.aesoteric.ai/cli-auth?code=ABCD-EFGH"]);

      assert.match(stdout, /ABCD-EFGH/);
      assert.match(stdout, /Saved Aesoteric configuration to .* \(mode 0600\)/);
      assert.match(stdout, /Verified Aesoteric API key \(account=dev-user/);
      assert.equal(stderr, "");
      assert.doesNotMatch(stdout, new RegExp(mintedKey));
      assert.doesNotMatch(stderr, new RegExp(mintedKey));

      if (process.platform !== "win32") {
        assert.equal(fs.statSync(cfgPath).mode & 0o777, 0o600);
      }
      const saved = loadCliConfig(cfgPath);
      assert.equal(saved.apiKey, mintedKey);
      assert.equal(saved.baseUrl, srv.baseUrl);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports explicit `--browser` even in non-TTY mode and when AESOTERIC_API_KEY env is set, stripping secrets from browser env", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-login-browser-flag-"));
    const cfgPath = path.join(tmpDir, "config.json");
    const mintedKey = "sk-explicit-browser-secret-33334444";
    const envKey = "sk-existing-env-secret-00001111";
    const srv = await startMockLoginServer({ mintedKey });
    let capturedBrowserEnv: NodeJS.ProcessEnv | undefined;

    try {
      let stdout = "";
      let stderr = "";
      const code = await runCli(
        ["login", "--browser", "--base-url", srv.baseUrl, "--config", cfgPath],
        {
          io: { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
          loginDeps: {
            isTTY: false,
            env: { AESOTERIC_API_KEY: envKey, INPUT_API_KEY: envKey, DISPLAY: ":0" },
            openBrowserImpl: async (_url, opts) => {
              capturedBrowserEnv = opts?.env;
              return true;
            },
            sleepImpl: async () => {},
          },
        },
      );

      assert.equal(code, EXIT_OK);
      assert.equal(srv.deviceBodies.length, 1);
      assert.equal(capturedBrowserEnv?.AESOTERIC_API_KEY, undefined);
      assert.equal(capturedBrowserEnv?.INPUT_API_KEY, undefined);
      assert.equal(loadCliConfig(cfgPath).apiKey, mintedKey);
      assert.doesNotMatch(stdout + stderr, new RegExp(mintedKey));
      assert.doesNotMatch(stdout + stderr, new RegExp(envKey));
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("prints a crisp 2-line warning with staking & billing links when /v1/account reports can_spend === false", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-login-canspend-"));
    const cfgPath = path.join(tmpDir, "config.json");
    const mintedKey = "sk-unstaked-secret-55556666";
    const wallet = "0xAaBbCcDdEeFf0011223344556677889900112233";
    const srv = await startMockLoginServer({
      mintedKey,
      accountHandler: (_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              account: { slug: "new-wallet", type: "wallet", suspended: false, is_free_tier: true },
              key: { label: "aesoteric-cli", key_hint: "6666" },
              staking: {
                wallet,
                staked_aikek: 0,
                usd_per_aikek_per_day: 1,
                daily_allowance_usd: 0,
                allowance_remaining_usd: 0,
                allowance_used_usd: 0,
                indexed_through: "2026-12-30T22:00:00Z",
              },
              billing: {
                can_spend: false,
                spend_blocked_reason: "no_stake",
                remaining_usd: 0,
                credit_usd: 0,
                pay_as_you_go: false,
              },
            },
          }),
        );
      },
    });

    try {
      let stdout = "";
      let stderr = "";
      const code = await runCli(
        ["login", "--browser", "--base-url", srv.baseUrl, "--config", cfgPath],
        {
          io: { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
          loginDeps: {
            isTTY: true,
            env: {},
            openBrowserImpl: async () => true,
            sleepImpl: async () => {},
          },
        },
      );

      assert.equal(code, EXIT_OK);
      assert.equal(loadCliConfig(cfgPath).apiKey, mintedKey);
      const warningLines = stderr.trim().split("\n");
      assert.equal(warningLines.length, 2, `Expected crisp 2-line warning, got: ${stderr}`);
      assert.match(stderr, new RegExp(wallet));
      assert.match(stderr, /https:\/\/app\.aesoteric\.ai\/staking/);
      assert.match(stderr, /https:\/\/app\.aesoteric\.ai\/billing/);
      assert.doesNotMatch(stdout + stderr, new RegExp(mintedKey));
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("falls back to /v1/key when /v1/account returns 403 capped-key during browser login", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-login-fallback-"));
    const cfgPath = path.join(tmpDir, "config.json");
    const mintedKey = "sk-capped-fallback-77778888";
    const srv = await startMockLoginServer({
      mintedKey,
      accountHandler: (_req, res) => {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: {
              message: "Account inspection details require an uncapped API key.",
              code: "insufficient_key_permissions",
            },
          }),
        );
      },
      keyHandler: (_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            data: {
              label: "capped-key",
              key_hint: "8888",
              usage: 10.0,
              limit: 10.0,
              limit_remaining: 0.0,
              is_free_tier: false,
              can_spend: false,
              spend_blocked_reason: "key_budget_exhausted",
              remaining_usd: 0.0,
            },
          }),
        );
      },
    });

    try {
      let stdout = "";
      let stderr = "";
      const code = await runCli(
        ["login", "--browser", "--base-url", srv.baseUrl, "--config", cfgPath],
        {
          io: { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) },
          loginDeps: {
            isTTY: true,
            env: {},
            openBrowserImpl: async () => true,
            sleepImpl: async () => {},
          },
        },
      );

      assert.equal(code, EXIT_OK);
      assert.equal(srv.accountCalls, 1);
      assert.equal(srv.keyCalls, 1);
      assert.match(stdout, /Verified Aesoteric API key \(key=capped-key \(\.\.\.8888\)\)/);
      assert.match(stderr, /reached its spend cap/);
      assert.match(stderr, /https:\/\/app\.aesoteric\.ai\/keys/);
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("preserves non-interactive `--api-key` and `AESOTERIC_API_KEY` login while checking can_spend without failing on offline/401", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-login-apikey-"));
    const cfgPath = path.join(tmpDir, "config.json");
    const directKey = "sk-direct-key-99990000";
    const envKey = "sk-env-key-12345678";
    const srv = await startMockLoginServer({
      accountHandler: (req, res) => {
        if (req.headers.authorization === `Bearer ${directKey}`) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              data: {
                account: { slug: "cash-zero", type: "email", suspended: false, is_free_tier: false },
                key: { label: "direct-key", key_hint: "0000" },
                billing: {
                  can_spend: false,
                  spend_blocked_reason: "no_balance",
                  remaining_usd: 0,
                  credit_usd: 0,
                  pay_as_you_go: false,
                },
              },
            }),
          );
          return;
        }
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: { message: "Invalid or missing API key." } }));
      },
    });

    try {
      // 1. --api-key with can_spend: false saves key, verifies, and prints 2-line warning
      let stdout1 = "";
      let stderr1 = "";
      const code1 = await runCli(
        ["login", "--api-key", directKey, "--base-url", srv.baseUrl, "--config", cfgPath],
        {
          io: { stdout: (s) => (stdout1 += s), stderr: (s) => (stderr1 += s) },
          loginDeps: { isTTY: true, env: {} },
        },
      );
      assert.equal(code1, EXIT_OK);
      assert.equal(srv.deviceBodies.length, 0);
      assert.equal(loadCliConfig(cfgPath).apiKey, directKey);
      assert.match(stdout1, /mode 0600/);
      assert.match(stdout1, /Verified Aesoteric API key \(account=cash-zero/);
      assert.match(stderr1, /https:\/\/app\.aesoteric\.ai\/staking/);
      assert.match(stderr1, /https:\/\/app\.aesoteric\.ai\/billing/);
      assert.doesNotMatch(stdout1 + stderr1, new RegExp(directKey));

      // 2. AESOTERIC_API_KEY env with 401 still saves config (EXIT_OK) and prints redacted warning
      let stdout2 = "";
      let stderr2 = "";
      const code2 = await runCli(["login", "--base-url", srv.baseUrl, "--config", cfgPath], {
        io: { stdout: (s) => (stdout2 += s), stderr: (s) => (stderr2 += s) },
        loginDeps: { isTTY: false, env: { AESOTERIC_API_KEY: envKey } },
      });
      assert.equal(code2, EXIT_OK);
      assert.equal(srv.deviceBodies.length, 0);
      assert.equal(loadCliConfig(cfgPath).apiKey, envKey);
      assert.match(stdout2, /mode 0600/);
      assert.match(stderr2, /could not be verified/i);
      assert.doesNotMatch(stdout2 + stderr2, new RegExp(envKey));
    } finally {
      await srv.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("fails cleanly with actionable instructions in non-TTY mode and handles --no-browser & invalid flags safely", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aesoteric-login-nontty-"));
    const cfgPath = path.join(tmpDir, "config.json");
    let fetchCalled = false;
    const guardDeps: Partial<LoginCommandDeps> = {
      isTTY: false,
      env: {},
      fetchImpl: (async () => {
        fetchCalled = true;
        throw new Error("Should not call fetch");
      }) as typeof fetch,
    };

    try {
      // 1. Non-TTY with no key and no --browser
      let errNonTty = "";
      const rcNonTty = await runCli(["login", "--config", cfgPath], {
        io: { stdout: () => {}, stderr: (s) => (errNonTty += s) },
        loginDeps: guardDeps,
      });
      assert.equal(rcNonTty, EXIT_ERROR);
      assert.match(errNonTty, /Non-interactive terminal/i);
      assert.match(errNonTty, /--api-key/);
      assert.match(errNonTty, /AESOTERIC_API_KEY/);
      assert.match(errNonTty, /--browser/);
      assert.equal(fetchCalled, false);
      assert.equal(fs.existsSync(cfgPath), false);

      // 2. Non-TTY with --base-url alone still fails cleanly
      let errNonTtyBase = "";
      const rcNonTtyBase = await runCli(
        ["login", "--base-url", "https://api.aesoteric.ai/v1", "--config", cfgPath],
        {
          io: { stdout: () => {}, stderr: (s) => (errNonTtyBase += s) },
          loginDeps: guardDeps,
        },
      );
      assert.equal(rcNonTtyBase, EXIT_ERROR);
      assert.match(errNonTtyBase, /Non-interactive terminal/i);

      // 3. --no-browser in TTY without key fails cleanly
      let errNoBrowser = "";
      const rcNoBrowser = await runCli(["login", "--no-browser", "--config", cfgPath], {
        io: { stdout: () => {}, stderr: (s) => (errNoBrowser += s) },
        loginDeps: { ...guardDeps, isTTY: true },
      });
      assert.equal(rcNoBrowser, EXIT_ERROR);
      assert.match(errNoBrowser, /--no-browser/);
      assert.match(errNoBrowser, /--api-key/);

      // 4. --no-browser with config-only updates (--model / --effort) works without browser or network
      let outCfgOnly = "";
      const rcCfgOnly = await runCli(
        ["login", "--no-browser", "--model", "custom-model", "--effort", "low", "--config", cfgPath],
        {
          io: { stdout: (s) => (outCfgOnly += s), stderr: () => {} },
          loginDeps: { ...guardDeps, isTTY: true },
        },
      );
      assert.equal(rcCfgOnly, EXIT_OK);
      assert.match(outCfgOnly, /mode 0600/);
      assert.equal(loadCliConfig(cfgPath).model, "custom-model");
      assert.equal(loadCliConfig(cfgPath).effort, "low");

      // 5. Conflicting and invalid flags fail pre-flight before any network calls
      for (const [args, pattern] of [
        [["--browser", "--no-browser"], /Cannot combine --browser and --no-browser/],
        [["--browser", "--api-key", "sk-123"], /Cannot combine --browser and --api-key/],
        [["--api-key", ""], /Invalid --api-key/],
        [["--base-url", "   "], /Invalid --base-url/],
        [["--browser", "--effort", "bogus"], /Invalid reasoning effort/],
        [["--browser", "--base-url", "not-a-url"], /Invalid base URL/],
      ] as const) {
        await assert.rejects(
          () => runLoginCommand([...args, "--config", cfgPath], {}, undefined, guardDeps),
          pattern,
        );
      }
      assert.equal(fetchCalled, false);

      // 6. Help output documents browser & non-interactive flags
      let helpOut = "";
      assert.equal(
        await runCli(["login", "--help"], { io: { stdout: (s) => (helpOut += s), stderr: () => {} } }),
        EXIT_OK,
      );
      assert.match(helpOut, /--browser/);
      assert.match(helpOut, /--no-browser/);
      assert.match(helpOut, /--base-url/);
      assert.match(helpOut, /--api-key/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
