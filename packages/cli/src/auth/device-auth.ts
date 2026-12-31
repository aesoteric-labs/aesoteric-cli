import { spawn, type ChildProcess, type SpawnOptions } from "node:child_process";
import os from "node:os";

const UNSAFE_SHELL_CHARS =
  /[\s&|<>^"%!;'`$()\\\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
const MAX_CONSECUTIVE_ERRORS = 5;
const REQUEST_TIMEOUT_MS = 15_000;
// Token polls mint the API key on demand when approved; allow ample headroom so a slow
// router key-generation call does not cause the CLI to abort and strand a consumed session.
const TOKEN_POLL_TIMEOUT_MS = 60_000;
const MAX_AUTH_RESPONSE_BYTES = 65_536;
const FALLBACK_KEYS_URL = "https://app.aesoteric.ai/keys";

export type DeviceAuthErrorCode =
  | "device_auth_error"
  | "unsupported"
  | "cancelled"
  | "timeout"
  | "network_error"
  | "rate_limited"
  | "not_supported"
  | "server_error"
  | "access_denied"
  | "expired_token"
  | "invalid_grant"
  | "bad_request";

export class DeviceAuthError extends Error {
  readonly code: DeviceAuthErrorCode | string;

  constructor(message: string, code: DeviceAuthErrorCode | string = "device_auth_error") {
    super(message);
    this.name = "DeviceAuthError";
    this.code = code;
  }
}

export interface BrowserDeviceAuthResult {
  apiKey: string;
  keyName: string;
  keyHint: string;
  keysUrl: string;
}

export type SpawnBrowserImpl = (
  command: string,
  args: readonly string[],
  options: SpawnOptions,
) => ChildProcess;

export interface OpenBrowserOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  spawnImpl?: SpawnBrowserImpl;
}

export interface RunBrowserDeviceAuthOptions {
  apiOrigin: string;
  fetchImpl?: typeof fetch;
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  openBrowserImpl?: (url: string, options?: OpenBrowserOptions) => Promise<boolean> | boolean;
  sleepImpl?: (ms: number, signal?: AbortSignal) => Promise<void>;
  signal?: AbortSignal;
  clientLabel?: string;
  commandHint?: string;
  nowImpl?: () => number;
}

function sanitizeServerText(value: unknown): string {
  if (typeof value !== "string") return "";
  return value
    .replace(/(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, "")
    .trim();
}

function deriveKeysUrl(verificationUri: string): string {
  try {
    return new URL("/keys", verificationUri).href;
  } catch {
    return FALLBACK_KEYS_URL;
  }
}

export function buildDeviceClientLabel(options?: {
  context?: string;
  hostname?: string;
}): string {
  const cleanContext = String(options?.context ?? "aesoteric-cli")
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const cleanHost = String(options?.hostname ?? os.hostname())
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const prefix = cleanContext || "aesoteric-cli";
  const raw = cleanHost ? `${prefix} on ${cleanHost}` : prefix;
  return raw.slice(0, 80);
}

export function isSafeBrowserUrl(
  rawUrl: unknown,
  options?: { requireHttps?: boolean },
): rawUrl is string {
  if (typeof rawUrl !== "string" || !rawUrl || UNSAFE_SHELL_CHARS.test(rawUrl)) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      return false;
    }
    if (parsed.protocol === "https:") {
      return true;
    }
    if (parsed.protocol === "http:" && !options?.requireHttps) {
      const host = parsed.hostname.toLowerCase();
      return host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1";
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Best-effort OS default browser opener with zero external dependencies.
 * Never throws on headless / SSH / Docker / missing-opener environments.
 */
export async function openBrowser(
  url: string,
  options: OpenBrowserOptions = {},
): Promise<boolean> {
  if (!isSafeBrowserUrl(url)) {
    return false;
  }

  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const spawnImpl = options.spawnImpl ?? spawn;

  let command: string;
  let args: string[];
  let spawnOpts: SpawnOptions = { stdio: "ignore", detached: true, env };

  if (platform === "darwin") {
    command = "open";
    args = [url];
  } else if (platform === "win32") {
    command = "cmd";
    args = ["/c", "start", "", url];
    spawnOpts = { stdio: "ignore", detached: true, windowsHide: true, env };
  } else {
    const hasDisplay = Boolean(
      env?.DISPLAY || env?.WAYLAND_DISPLAY || env?.WSL_DISTRO_NAME || env?.WSL_INTEROP,
    );
    if (!hasDisplay) {
      return false;
    }
    command = "xdg-open";
    args = [url];
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolve(ok);
    };
    let child: ChildProcess;
    try {
      child = spawnImpl(command, args, spawnOpts);
    } catch {
      finish(false);
      return;
    }
    if (!child || typeof child.on !== "function") {
      finish(Boolean(child));
      return;
    }
    child.on("error", () => finish(false));
    child.on("spawn", () => {
      child.unref?.();
      finish(true);
    });
  });
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DeviceAuthError("Browser login cancelled.", "cancelled"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DeviceAuthError("Browser login cancelled.", "cancelled"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function readBoundedJson(resp: Response, url: string): Promise<Record<string, unknown> | null> {
  const declared = Number(resp.headers.get("content-length"));
  if (
    resp.headers.get("content-length") !== null &&
    Number.isFinite(declared) &&
    declared > MAX_AUTH_RESPONSE_BYTES
  ) {
    await resp.body?.cancel().catch(() => {});
    throw new DeviceAuthError(
      `Response from ${url} exceeded maximum size (${MAX_AUTH_RESPONSE_BYTES} bytes).`,
      "server_error",
    );
  }

  let text: string;
  if (!resp.body) {
    text = await resp.text();
    if (Buffer.byteLength(text, "utf8") > MAX_AUTH_RESPONSE_BYTES) {
      throw new DeviceAuthError(
        `Response from ${url} exceeded maximum size (${MAX_AUTH_RESPONSE_BYTES} bytes).`,
        "server_error",
      );
    }
  } else {
    const reader = resp.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        totalBytes += value.byteLength;
        if (totalBytes > MAX_AUTH_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw new DeviceAuthError(
            `Response from ${url} exceeded maximum size (${MAX_AUTH_RESPONSE_BYTES} bytes).`,
            "server_error",
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    text = Buffer.concat(chunks, totalBytes).toString("utf8");
  }

  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function postJson(
  url: string,
  body: Record<string, unknown>,
  options: { fetchImpl: typeof fetch; signal?: AbortSignal; timeoutMs?: number },
): Promise<Response> {
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const controller = new AbortController();
  const onOuterAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) {
      throw new DeviceAuthError("Browser login cancelled.", "cancelled");
    }
    options.signal.addEventListener("abort", onOuterAbort, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  try {
    const response = await options.fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(body),
      redirect: "manual",
      signal: controller.signal,
    });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => {});
      throw new DeviceAuthError(
        `Unexpected HTTP ${response.status} redirect from ${url}. Pass the final HTTPS --base-url directly.`,
        "server_error",
      );
    }
    return response;
  } catch (err) {
    if (err instanceof DeviceAuthError) throw err;
    if (options.signal?.aborted) {
      throw new DeviceAuthError("Browser login cancelled.", "cancelled");
    }
    if (err instanceof Error && err.name === "AbortError") {
      throw new DeviceAuthError(`Timed out contacting ${url} after ${timeoutMs}ms`, "timeout");
    }
    throw err;
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", onOuterAbort);
  }
}

/**
 * Execute RFC 8628 browser device-code login against `${apiOrigin}/auth/cli/{device,token}`.
 * Returns `{ apiKey, keyName, keyHint, keysUrl }` once the user approves in the browser.
 */
export async function runBrowserDeviceAuth(
  options: RunBrowserDeviceAuthOptions,
): Promise<BrowserDeviceAuthResult> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new DeviceAuthError("Global fetch is unavailable (Node.js >= 22 required).", "unsupported");
  }

  const out = options.stdout ?? ((s: string) => process.stdout.write(s));
  const errOut = options.stderr ?? ((s: string) => process.stderr.write(s));
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const openBrowserImpl = options.openBrowserImpl ?? openBrowser;
  const sleepImpl = options.sleepImpl ?? defaultSleep;
  const nowImpl = options.nowImpl ?? (() => Date.now());
  const clientLabel = options.clientLabel ?? buildDeviceClientLabel();
  const commandHint = options.commandHint ?? "aesoteric install-github-action";

  const cleanOrigin = options.apiOrigin.trim().replace(/\/+$/, "");
  let requireHttps = true;
  try {
    const parsedOrigin = new URL(cleanOrigin);
    requireHttps = parsedOrigin.protocol === "https:";
  } catch {
    throw new DeviceAuthError(`Invalid API origin: ${cleanOrigin}`, "bad_request");
  }
  const deviceUrl = `${cleanOrigin}/auth/cli/device`;
  const tokenUrl = `${cleanOrigin}/auth/cli/token`;

  const abortController = new AbortController();
  let onSignalAbort: (() => void) | undefined;
  if (options.signal) {
    if (options.signal.aborted) {
      abortController.abort();
    } else {
      onSignalAbort = () => abortController.abort();
      options.signal.addEventListener("abort", onSignalAbort, { once: true });
    }
  }

  try {
    let startResp: Response;
    try {
      startResp = await postJson(
        deviceUrl,
        clientLabel ? { client_label: clientLabel } : {},
        { fetchImpl, signal: abortController.signal },
      );
    } catch (err) {
      if (err instanceof DeviceAuthError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      throw new DeviceAuthError(`Failed to reach ${deviceUrl}: ${msg}`, "network_error");
    }

    const startPayload = await readBoundedJson(startResp, deviceUrl);
    const safeStartDetail = sanitizeServerText(startPayload?.detail);
    if (startResp.status === 429) {
      throw new DeviceAuthError(
        safeStartDetail || "Too many login requests from this network. Wait a few minutes and try again.",
        "rate_limited",
      );
    }
    if (startResp.status === 404 || startResp.status === 405) {
      throw new DeviceAuthError(
        `Browser login is not supported by ${cleanOrigin} (HTTP ${startResp.status}).`,
        "not_supported",
      );
    }
    if (!startResp.ok) {
      const detail = safeStartDetail ? ` (${safeStartDetail})` : "";
      throw new DeviceAuthError(
        `Could not start browser login (HTTP ${startResp.status} from ${deviceUrl})${detail}`,
        "server_error",
      );
    }

    const deviceCode =
      typeof startPayload?.device_code === "string" ? startPayload.device_code.trim() : "";
    const userCode = sanitizeServerText(startPayload?.user_code);
    const verificationUri = startPayload?.verification_uri;
    const rawVerificationUriComplete = startPayload?.verification_uri_complete;

    if (
      !deviceCode ||
      /[\x00-\x1f\x7f]/.test(deviceCode) ||
      !userCode ||
      typeof verificationUri !== "string"
    ) {
      throw new DeviceAuthError(
        `Unexpected response from ${deviceUrl}: missing or invalid device_code, user_code, or verification_uri.`,
        "server_error",
      );
    }
    if (!isSafeBrowserUrl(verificationUri, { requireHttps })) {
      throw new DeviceAuthError(
        `Refusing unsafe verification_uri returned by ${deviceUrl}.`,
        "server_error",
      );
    }
    if (
      rawVerificationUriComplete !== undefined &&
      rawVerificationUriComplete !== null &&
      rawVerificationUriComplete !== ""
    ) {
      if (!isSafeBrowserUrl(rawVerificationUriComplete, { requireHttps })) {
        throw new DeviceAuthError(
          `Refusing unsafe verification_uri_complete returned by ${deviceUrl}.`,
          "server_error",
        );
      }
      if (new URL(rawVerificationUriComplete).origin !== new URL(verificationUri).origin) {
        throw new DeviceAuthError(
          `Refusing verification_uri_complete with mismatched origin from ${deviceUrl}.`,
          "server_error",
        );
      }
    }

    const verificationUriComplete =
      typeof rawVerificationUriComplete === "string" && rawVerificationUriComplete
        ? rawVerificationUriComplete
        : verificationUri;

    const rawInterval = Number(startPayload?.interval);
    let intervalMs =
      (Number.isFinite(rawInterval) && rawInterval > 0
        ? Math.min(60, Math.max(1, rawInterval))
        : 5) * 1000;
    const rawExpiresIn = Number(startPayload?.expires_in);
    const expiresInS =
      Number.isFinite(rawExpiresIn) && rawExpiresIn > 0
        ? Math.min(3600, Math.max(10, rawExpiresIn))
        : 600;
    const deadline = nowImpl() + expiresInS * 1000;

    out(`\nConfirm this code in your browser:  ${userCode}\n`);
    out(`Verification URL: ${verificationUriComplete}\n`);

    const opened = await Promise.resolve(
      openBrowserImpl(verificationUriComplete, { platform, env }),
    ).catch(() => false);

    if (opened) {
      out("Opening your browser… Waiting for approval (press Ctrl+C to cancel).\n");
    } else {
      out(
        "Could not open a browser automatically. Open the URL above on any device to approve (press Ctrl+C to cancel).\n",
      );
    }

    let consecutiveErrors = 0;
    let nextWaitMs = intervalMs;

    while (nowImpl() < deadline) {
      const remainingMs = deadline - nowImpl();
      if (remainingMs <= 0) break;
      await sleepImpl(Math.min(nextWaitMs, remainingMs), abortController.signal);
      if (abortController.signal.aborted) {
        throw new DeviceAuthError("Browser login cancelled.", "cancelled");
      }
      if (nowImpl() >= deadline) break;

      let pollResp: Response;
      let payload: Record<string, unknown> | null;
      try {
        pollResp = await postJson(
          tokenUrl,
          { device_code: deviceCode },
          { fetchImpl, signal: abortController.signal, timeoutMs: TOKEN_POLL_TIMEOUT_MS },
        );
        payload = await readBoundedJson(pollResp, tokenUrl);
      } catch (err) {
        if (err instanceof DeviceAuthError && (err.code === "cancelled" || err.code === "server_error")) {
          throw err;
        }
        consecutiveErrors += 1;
        if (consecutiveErrors > MAX_CONSECUTIVE_ERRORS) {
          const msg = err instanceof Error ? err.message : String(err);
          throw new DeviceAuthError(
            `Lost connection while waiting for browser approval: ${msg}`,
            "network_error",
          );
        }
        nextWaitMs = Math.max(intervalMs, Math.min(intervalMs * 2 ** consecutiveErrors, 30_000));
        errOut("Temporary network error while checking approval status; retrying…\n");
        continue;
      }

      if (pollResp.status === 200) {
        const apiKey = typeof payload?.api_key === "string" ? payload.api_key.trim() : "";
        if (!apiKey || /[\s\x00-\x1f\x7f]/.test(apiKey)) {
          throw new DeviceAuthError(
            "Server approved the request but did not return a valid API key.",
            "server_error",
          );
        }
        const keyName = sanitizeServerText(payload?.key_name) || "cli-setup";
        const keyHint =
          sanitizeServerText(payload?.key_hint) || sanitizeServerText(apiKey.slice(-4)) || "****";
        const keysUrl = deriveKeysUrl(verificationUri);
        out(`Approved! Minted API key ${keyName} (sk-…${keyHint})\n`);
        return { apiKey, keyName, keyHint, keysUrl };
      }

      if (pollResp.status === 400) {
        consecutiveErrors = 0;
        nextWaitMs = intervalMs;
        const errCode = sanitizeServerText(payload?.error);
        if (errCode === "authorization_pending") {
          continue;
        }
        if (errCode === "slow_down") {
          const serverInterval = Number(payload?.interval);
          const serverIntervalMs =
            Number.isFinite(serverInterval) && serverInterval > 0
              ? Math.min(60, Math.max(1, serverInterval)) * 1000
              : 0;
          intervalMs = Math.min(60_000, Math.max(intervalMs + 5000, serverIntervalMs));
          nextWaitMs = intervalMs;
          continue;
        }
        if (errCode === "access_denied") {
          throw new DeviceAuthError("Authorization was denied in your browser.", "access_denied");
        }
        if (errCode === "expired_token") {
          throw new DeviceAuthError(
            `Authorization code expired. Re-run \`${commandHint}\` to try again.`,
            "expired_token",
          );
        }
        if (errCode === "invalid_grant") {
          const keysUrl = deriveKeysUrl(verificationUri);
          throw new DeviceAuthError(
            `Authorization session is no longer valid. Re-run \`${commandHint}\` to try again (if your connection dropped right after approving, check ${keysUrl} for an unused key).`,
            "invalid_grant",
          );
        }
        throw new DeviceAuthError(
          `Browser authorization failed (${errCode || "bad_request"}).`,
          errCode || "bad_request",
        );
      }

      if (pollResp.status === 429 || pollResp.status >= 500) {
        consecutiveErrors += 1;
        if (consecutiveErrors > MAX_CONSECUTIVE_ERRORS) {
          throw new DeviceAuthError(
            `Browser login failed with HTTP ${pollResp.status} from ${tokenUrl}.`,
            "server_error",
          );
        }
        nextWaitMs = Math.max(intervalMs, Math.min(intervalMs * 2 ** consecutiveErrors, 30_000));
        continue;
      }

      throw new DeviceAuthError(
        `Unexpected HTTP ${pollResp.status} from ${tokenUrl}.`,
        "server_error",
      );
    }

    throw new DeviceAuthError(
      `Authorization code expired before approval completed. Re-run \`${commandHint}\` to try again.`,
      "expired_token",
    );
  } finally {
    if (onSignalAbort && options.signal) {
      options.signal.removeEventListener("abort", onSignalAbort);
    }
  }
}
