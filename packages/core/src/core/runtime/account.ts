import { DEFAULT_AESOTERIC_BASE_URL } from "./models.js";

export const DEFAULT_ACCOUNT_INFO_TIMEOUT_MS = 15_000;
export const MAX_ACCOUNT_RESPONSE_BYTES = 262_144; // 256 KiB
const MAX_REDACTION_DEPTH = 32;

export type AccountInfoSource = "account" | "key";
export type AccountFallbackReason = "capped_key" | "forbidden" | "endpoint_not_found";
export type SpendBlockedReason =
  | "suspended"
  | "key_budget_exhausted"
  | "no_stake"
  | "allowance_used"
  | "stake_unavailable"
  | "monthly_budget_reached"
  | "no_balance";
export type AccountInfoErrorCode =
  | "missing_api_key"
  | "invalid_base_url"
  | "unauthorized"
  | "timeout"
  | "network_error"
  | "invalid_response"
  | "http_error";

export class AccountInfoError extends Error {
  readonly code: AccountInfoErrorCode;
  readonly statusCode?: number;

  constructor(message: string, options: { code: AccountInfoErrorCode; statusCode?: number }) {
    super(message);
    this.name = "AccountInfoError";
    this.code = options.code;
    this.statusCode = options.statusCode;
  }
}

export interface FetchAccountInfoOptions {
  apiKey: string;
  baseUrl?: string;
  timeoutMs?: number;
  abortSignal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

export interface AccountInfoSummary {
  account: { slug?: string; type?: string; isFreeTier?: boolean; suspended?: boolean };
  key: { label?: string; keyHint?: string; limitUsd?: number | null; limitRemainingUsd?: number | null; usageUsd?: number; isCapped: boolean };
  staking?: {
    wallet: string | null;
    stakedAikek: number;
    usdPerAikekPerDay: number;
    dailyAllowanceUsd: number;
    allowanceRemainingUsd: number;
    allowanceUsedUsd: number;
    indexedThrough: string | null;
  };
  billing: {
    canSpend?: boolean;
    spendBlockedReason: SpendBlockedReason | string | null;
    remainingUsd?: number | null;
    creditUsd?: number | null;
    payAsYouGo?: boolean | null;
  };
}

export interface AccountInfoResult {
  source: AccountInfoSource;
  endpoint: string;
  fallbackReason?: AccountFallbackReason;
  data: Record<string, unknown>;
  summary: AccountInfoSummary;
}

export interface ResolvedAccountEndpoints {
  originBase: string;
  accountUrl: string;
  keyUrl: string;
}

const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const asString = (v: unknown): string | undefined => (typeof v === "string" && v.trim().length > 0 ? v.trim() : undefined);
const asFiniteNumber = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const asBoolean = (v: unknown): boolean | undefined => (typeof v === "boolean" ? v : undefined);

function expandSecretVariants(secret: string): string[] {
  const variants = new Set<string>([secret]);
  const uri = encodeURIComponent(secret);
  if (uri !== secret) variants.add(uri);
  const b64 = Buffer.from(secret, "utf8").toString("base64");
  const b64NoPad = b64.replace(/=+$/, "");
  const b64Url = Buffer.from(secret, "utf8").toString("base64url");
  const b64UrlPadded = b64.replace(/\+/g, "-").replace(/\//g, "_");
  variants.add(b64);
  if (b64NoPad.length >= 8) variants.add(b64NoPad);
  variants.add(b64Url);
  if (b64UrlPadded !== b64Url) variants.add(b64UrlPadded);
  return [...variants].sort((a, b) => b.length - a.length);
}

/** Scrubs raw API keys and URL/base64/base64url variants so errors and outputs never leak credentials. */
export function redactApiKey(text: string, apiKey: string): string {
  const secret = apiKey.trim();
  if (!secret || !text) return text;
  let out = text;
  for (const variant of expandSecretVariants(secret)) {
    if (out.includes(variant)) out = out.split(variant).join("[REDACTED]");
  }
  return out;
}

function redactSecretDeep<T>(value: T, apiKey: string, depth = 0): T {
  if (depth > MAX_REDACTION_DEPTH) {
    throw new AccountInfoError("Response JSON exceeded maximum nesting depth.", { code: "invalid_response" });
  }
  const secret = apiKey.trim();
  if (!secret) return value;
  if (typeof value === "string") return redactApiKey(value, secret) as T;
  if (Array.isArray(value)) return value.map((item) => redactSecretDeep(item, secret, depth + 1)) as T;
  if (isPlainObject(value)) {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      cleaned[redactApiKey(k, secret)] = redactSecretDeep(v, secret, depth + 1);
    }
    return cleaned as T;
  }
  return value;
}

/** Normalizes an API base URL so `/v1/account` and `/v1/key` resolve accurately with or without `/v1`. */
export function resolveAccountEndpoints(baseUrl: string = DEFAULT_AESOTERIC_BASE_URL): ResolvedAccountEndpoints {
  const trimmed = baseUrl.trim();
  if (!trimmed) throw new AccountInfoError("Base URL must not be empty.", { code: "invalid_base_url" });
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AccountInfoError(`Invalid base URL: ${trimmed}`, { code: "invalid_base_url" });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new AccountInfoError(`Unsupported base URL protocol '${parsed.protocol}' (expected http: or https:).`, {
      code: "invalid_base_url",
    });
  }
  const pathname = parsed.pathname
    .replace(/\/+$/, "")
    .replace(/\/v1\/(?:chat\/completions|messages\/count_tokens|messages|responses|account|key|credits)$/i, "")
    .replace(/\/(?:chat\/completions|messages\/count_tokens|messages|responses)$/i, "")
    .replace(/\/v1$/i, "")
    .replace(/\/+$/, "");
  const originBase = `${parsed.origin}${pathname}`;
  return { originBase, accountUrl: `${originBase}/v1/account`, keyUrl: `${originBase}/v1/key` };
}

function parseSpendBlockedReason(value: unknown): SpendBlockedReason | string | null {
  const s = asString(value)?.toLowerCase();
  return s ?? null;
}

function parseAccountSummary(data: Record<string, unknown>): AccountInfoSummary {
  const acct = data.account as Record<string, unknown>;
  const key = data.key as Record<string, unknown>;
  const billing = data.billing as Record<string, unknown>;
  const stakingRaw = isPlainObject(data.staking) ? data.staking : undefined;

  const suspended = asBoolean(acct.suspended);
  const canSpend = asBoolean(billing.can_spend);
  const creditUsd = billing.credit_usd === null ? null : asFiniteNumber(billing.credit_usd);
  const payAsYouGo = billing.pay_as_you_go === null ? null : asBoolean(billing.pay_as_you_go);
  const remainingUsd = billing.remaining_usd === null ? null : asFiniteNumber(billing.remaining_usd);

  const staking = stakingRaw
    ? {
        wallet: stakingRaw.wallet === null ? null : (asString(stakingRaw.wallet) ?? null),
        stakedAikek: asFiniteNumber(stakingRaw.staked_aikek) ?? 0,
        usdPerAikekPerDay: asFiniteNumber(stakingRaw.usd_per_aikek_per_day) ?? 1,
        dailyAllowanceUsd: asFiniteNumber(stakingRaw.daily_allowance_usd) ?? 0,
        allowanceRemainingUsd: asFiniteNumber(stakingRaw.allowance_remaining_usd) ?? 0,
        allowanceUsedUsd: asFiniteNumber(stakingRaw.allowance_used_usd) ?? 0,
        indexedThrough: stakingRaw.indexed_through === null ? null : (asString(stakingRaw.indexed_through) ?? null),
      }
    : undefined;

  let spendBlockedReason = parseSpendBlockedReason(billing.spend_blocked_reason);
  if (canSpend === false && spendBlockedReason === null) {
    if (suspended === true) spendBlockedReason = "suspended";
    else if (staking && staking.wallet !== null && payAsYouGo !== true && (creditUsd ?? 0) <= 0) {
      spendBlockedReason =
        staking.stakedAikek <= 0 || staking.dailyAllowanceUsd <= 0
          ? "no_stake"
          : staking.allowanceRemainingUsd <= 0
            ? "allowance_used"
            : "no_balance";
    } else spendBlockedReason = "no_balance";
  }

  return {
    account: {
      ...(asString(acct.slug) !== undefined ? { slug: asString(acct.slug) } : {}),
      ...(asString(acct.type) !== undefined ? { type: asString(acct.type)?.toLowerCase() } : {}),
      ...(asBoolean(acct.is_free_tier) !== undefined ? { isFreeTier: asBoolean(acct.is_free_tier) } : {}),
      ...(suspended !== undefined ? { suspended } : {}),
    },
    key: {
      ...(asString(key.label) !== undefined ? { label: asString(key.label) } : {}),
      ...(asString(key.key_hint) !== undefined ? { keyHint: asString(key.key_hint) } : {}),
      isCapped: false,
    },
    ...(staking ? { staking } : {}),
    billing: {
      ...(canSpend !== undefined ? { canSpend } : {}),
      spendBlockedReason,
      ...(remainingUsd !== undefined ? { remainingUsd } : {}),
      ...(creditUsd !== undefined ? { creditUsd } : {}),
      ...(payAsYouGo !== undefined ? { payAsYouGo } : {}),
    },
  };
}

function parseKeySummary(data: Record<string, unknown>, fallbackReason?: AccountFallbackReason): AccountInfoSummary {
  const limitUsd = data.limit === null ? null : asFiniteNumber(data.limit);
  const limitRemainingUsd = data.limit_remaining === null ? null : asFiniteNumber(data.limit_remaining);
  const usageUsd = asFiniteNumber(data.usage);
  const canSpend = asBoolean(data.can_spend);
  const remainingUsd = data.remaining_usd === null ? null : asFiniteNumber(data.remaining_usd);
  const isFreeTier = asBoolean(data.is_free_tier);
  const hasLimit = limitUsd !== null && limitUsd !== undefined;

  let spendBlockedReason = parseSpendBlockedReason(data.spend_blocked_reason);
  if (canSpend === false && spendBlockedReason === null) {
    spendBlockedReason =
      hasLimit && limitRemainingUsd !== null && limitRemainingUsd !== undefined && limitRemainingUsd <= 0
        ? "key_budget_exhausted"
        : "no_balance";
  }

  return {
    account: { ...(isFreeTier !== undefined ? { isFreeTier } : {}) },
    key: {
      ...(asString(data.label) !== undefined ? { label: asString(data.label) } : {}),
      ...(asString(data.key_hint) !== undefined ? { keyHint: asString(data.key_hint) } : {}),
      ...(limitUsd !== undefined ? { limitUsd } : {}),
      ...(limitRemainingUsd !== undefined ? { limitRemainingUsd } : {}),
      ...(usageUsd !== undefined ? { usageUsd } : {}),
      isCapped: fallbackReason === "capped_key" || hasLimit,
    },
    billing: {
      ...(canSpend !== undefined ? { canSpend } : {}),
      spendBlockedReason,
      ...(remainingUsd !== undefined ? { remainingUsd } : {}),
    },
  };
}

function extractErrorInfo(bodyText: string): { message?: string; code?: string } {
  const trimmed = bodyText.trim();
  if (!trimmed) return {};
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (isPlainObject(parsed)) {
      if (isPlainObject(parsed.error)) {
        return { message: asString(parsed.error.message), code: asString(parsed.error.code) };
      }
      return { message: asString(parsed.detail) ?? asString(parsed.message), code: asString(parsed.code) };
    }
  } catch {
    // Plain-text error body
  }
  return { message: trimmed.slice(0, 240) };
}

async function readBoundedBody(response: Response, url: string): Promise<string> {
  const oversizeErr = () =>
    new AccountInfoError(`Response from ${url} exceeded maximum size (${MAX_ACCOUNT_RESPONSE_BYTES} bytes).`, {
      code: "invalid_response",
    });
  const declared = Number(response.headers.get("content-length"));
  if (response.headers.get("content-length") !== null && Number.isFinite(declared) && declared > MAX_ACCOUNT_RESPONSE_BYTES) {
    await response.body?.cancel().catch(() => {});
    throw oversizeErr();
  }
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > MAX_ACCOUNT_RESPONSE_BYTES) throw oversizeErr();
    return text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_ACCOUNT_RESPONSE_BYTES) {
        await reader.cancel().catch(() => {});
        throw oversizeErr();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, totalBytes).toString("utf8");
}

async function fetchJsonEndpoint(params: {
  url: string;
  apiKey: string;
  deadlineMs: number;
  abortSignal?: AbortSignal;
  fetchImpl: typeof fetch;
}): Promise<{ status: number; bodyText: string; retryAfter?: string }> {
  const remainingMs = params.deadlineMs - Date.now();
  if (remainingMs <= 0) {
    throw new AccountInfoError(`Request to ${params.url} timed out. Check your network connection or --base-url.`, {
      code: "timeout",
    });
  }
  const timeoutController = new AbortController();
  const timer = setTimeout(() => timeoutController.abort(new Error(`Request timed out after ${remainingMs}ms`)), remainingMs);
  timer.unref?.();
  const signal = params.abortSignal ? AbortSignal.any([params.abortSignal, timeoutController.signal]) : timeoutController.signal;

  try {
    const response = await params.fetchImpl(params.url, {
      method: "GET",
      headers: { authorization: `Bearer ${params.apiKey}`, accept: "application/json" },
      redirect: "manual",
      signal,
    });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => {});
      throw new AccountInfoError(
        `Unexpected HTTP ${response.status} redirect from ${params.url}. Pass the final HTTPS --base-url directly.`,
        { code: "http_error", statusCode: response.status },
      );
    }
    const bodyText = await readBoundedBody(response, params.url);
    return { status: response.status, bodyText, retryAfter: response.headers.get("retry-after")?.trim() || undefined };
  } catch (err) {
    if (err instanceof AccountInfoError) throw err;
    if (timeoutController.signal.aborted && !params.abortSignal?.aborted) {
      throw new AccountInfoError(`Request to ${params.url} timed out. Check your network connection or --base-url.`, {
        code: "timeout",
      });
    }
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new AccountInfoError(`Failed to reach ${params.url}: ${redactApiKey(rawMsg, params.apiKey)}`, {
      code: "network_error",
    });
  } finally {
    clearTimeout(timer);
  }
}

function parseDataPayload(source: AccountInfoSource, url: string, bodyText: string, apiKey: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    throw new AccountInfoError(`Received invalid JSON from ${url}.`, { code: "invalid_response" });
  }
  if (!isPlainObject(parsed)) {
    throw new AccountInfoError(`Expected a JSON object from ${url}.`, { code: "invalid_response" });
  }
  const inner = isPlainObject(parsed.data) ? parsed.data : parsed;
  if (source === "account") {
    if (!isPlainObject(inner.account) || !isPlainObject(inner.key) || !isPlainObject(inner.billing)) {
      throw new AccountInfoError(
        `Unexpected /v1/account response shape from ${url} (expected account, key, and billing objects).`,
        { code: "invalid_response" },
      );
    }
  } else if (typeof inner.can_spend !== "boolean" && typeof inner.remaining_usd !== "number" && typeof inner.label !== "string") {
    throw new AccountInfoError(`Unexpected /v1/key response shape from ${url} (expected key status fields).`, {
      code: "invalid_response",
    });
  }
  return redactSecretDeep(inner, apiKey);
}

function buildHttpError(url: string, status: number, bodyText: string, apiKey: string, retryAfter?: string): AccountInfoError {
  const { message } = extractErrorInfo(bodyText);
  const safeDetail = message ? `: ${redactApiKey(message, apiKey)}` : "";
  const retryPart = status === 429 && retryAfter ? ` (Retry-After: ${redactApiKey(retryAfter, apiKey)})` : "";
  return new AccountInfoError(`Account lookup failed (GET ${url} returned HTTP ${status})${retryPart}${safeDetail}`, {
    code: "http_error",
    statusCode: status,
  });
}

/** Fetches account, staking, and billing status via `GET /v1/account` with `403`/`404` fallback to `GET /v1/key`. */
export async function fetchAccountInfo(options: FetchAccountInfoOptions): Promise<AccountInfoResult> {
  const apiKey = options.apiKey?.trim() ?? "";
  if (!apiKey) {
    throw new AccountInfoError("No API key configured. Run 'aesoteric login --api-key <key>' or set AESOTERIC_API_KEY.", {
      code: "missing_api_key",
    });
  }
  if (/[\s\r\n]/.test(apiKey)) {
    throw new AccountInfoError("Invalid API key format (must not contain whitespace).", { code: "unauthorized" });
  }

  let endpoints: ResolvedAccountEndpoints;
  try {
    endpoints = resolveAccountEndpoints(options.baseUrl ?? DEFAULT_AESOTERIC_BASE_URL);
  } catch (err) {
    throw new AccountInfoError(redactApiKey(err instanceof Error ? err.message : String(err), apiKey), {
      code: "invalid_base_url",
    });
  }

  const timeoutMs =
    options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_ACCOUNT_INFO_TIMEOUT_MS;
  const deadlineMs = Date.now() + timeoutMs;
  const fetchImpl = options.fetchImpl ?? fetch;

  const accountResp = await fetchJsonEndpoint({ url: endpoints.accountUrl, apiKey, deadlineMs, abortSignal: options.abortSignal, fetchImpl });

  if (accountResp.status >= 200 && accountResp.status < 300) {
    const data = parseDataPayload("account", endpoints.accountUrl, accountResp.bodyText, apiKey);
    return { source: "account", endpoint: endpoints.accountUrl, data, summary: parseAccountSummary(data) };
  }
  if (accountResp.status === 401) {
    throw new AccountInfoError("Invalid or revoked API key. Manage keys at https://app.aesoteric.ai/keys", {
      code: "unauthorized",
      statusCode: 401,
    });
  }

  if (accountResp.status === 403 || accountResp.status === 404) {
    const accountErrCode = accountResp.status === 403 ? extractErrorInfo(accountResp.bodyText).code : undefined;
    const keyResp = await fetchJsonEndpoint({ url: endpoints.keyUrl, apiKey, deadlineMs, abortSignal: options.abortSignal, fetchImpl });

    if (keyResp.status >= 200 && keyResp.status < 300) {
      const data = parseDataPayload("key", endpoints.keyUrl, keyResp.bodyText, apiKey);
      const hasKeyLimit = data.limit !== null && asFiniteNumber(data.limit) !== undefined;
      const fallbackReason: AccountFallbackReason =
        accountResp.status === 404
          ? "endpoint_not_found"
          : accountErrCode === "insufficient_key_permissions" || hasKeyLimit
            ? "capped_key"
            : "forbidden";
      return { source: "key", endpoint: endpoints.keyUrl, fallbackReason, data, summary: parseKeySummary(data, fallbackReason) };
    }
    if (keyResp.status === 401) {
      throw new AccountInfoError("Invalid or revoked API key. Manage keys at https://app.aesoteric.ai/keys", {
        code: "unauthorized",
        statusCode: 401,
      });
    }
    if (keyResp.status === 404 && accountResp.status === 404) {
      throw new AccountInfoError(
        `Account inspection endpoints (/v1/account, /v1/key) were not found at ${endpoints.originBase}. Check --base-url or AESOTERIC_BASE_URL.`,
        { code: "http_error", statusCode: 404 },
      );
    }
    throw buildHttpError(endpoints.keyUrl, keyResp.status, keyResp.bodyText, apiKey, keyResp.retryAfter);
  }

  throw buildHttpError(endpoints.accountUrl, accountResp.status, accountResp.bodyText, apiKey, accountResp.retryAfter);
}

const formatUsd = (n: number): string => (!Number.isFinite(n) ? "$0.00" : n < 0 ? `-$${Math.abs(n).toFixed(2)}` : `$${n.toFixed(2)}`);
const formatUsdCompact = (n: number): string => (!Number.isFinite(n) ? "$1" : Number.isInteger(n) ? `$${n}` : formatUsd(n));
const formatAikek = (n: number): string => (!Number.isFinite(n) ? "0" : Number.isInteger(n) ? String(n) : Number(n.toFixed(4)).toString());
const formatKeyHint = (hint: string): string => (hint.startsWith("...") || hint.startsWith("sk-") ? hint : `...${hint}`);

export function formatCannotSpendGuidance(summary: AccountInfoSummary): string | undefined {
  if (summary.billing.canSpend !== false) return undefined;
  const wallet = summary.staking?.wallet ?? undefined;
  const rateUsd = formatUsdCompact(summary.staking?.usdPerAikekPerDay ?? 1);

  switch (summary.billing.spendBlockedReason ?? "unknown") {
    case "no_stake":
      return wallet
        ? `No AIKEK staked on ${wallet} (1 staked AIKEK = ${rateUsd}/day). Double-check that you staked from ${wallet} — if you staked from a different wallet, sign in at https://app.aesoteric.ai with that wallet (or link it under Account) and create a key there.`
        : `No AIKEK staked on this account (1 staked AIKEK = ${rateUsd}/day). Sign in at https://app.aesoteric.ai with your staking wallet (or link it under Account) and create a key there.`;
    case "allowance_used":
      return "Today's staking allowance is used up (resets 00:00 UTC). Stake more AIKEK or add a card at https://app.aesoteric.ai/billing.";
    case "stake_unavailable":
      return "Staking allowance verification is temporarily unavailable and no active billing balance is on file. Check your staking status at https://app.aesoteric.ai/staking or add a billing method at https://app.aesoteric.ai/billing.";
    case "key_budget_exhausted":
      return "This key reached its spend limit. Raise the limit or create a new key at https://app.aesoteric.ai/keys.";
    case "suspended":
      return "This account is suspended and cannot make API requests. Check your account status or contact support at https://app.aesoteric.ai.";
    case "monthly_budget_reached":
      return "This account reached its monthly spending budget. Raise the monthly budget at https://app.aesoteric.ai/billing.";
    case "no_balance":
      return "Your available balance is $0.00. Add a card or credit at https://app.aesoteric.ai/billing, or stake AIKEK at https://app.aesoteric.ai.";
    default:
      return "This key cannot currently spend. Check your balance, staking allowance, and key limits at https://app.aesoteric.ai/billing.";
  }
}

/** Formats an `AccountInfoResult` into a crisp, scannable human-readable summary. */
export function formatAccountInfo(result: AccountInfoResult): string {
  const { summary, source, fallbackReason } = result;
  const lines: string[] = [];

  if (source === "key" && fallbackReason === "capped_key") {
    lines.push("Note:      This API key is budget-capped (limited to key-scoped info; use an uncapped key for full account & staking details).");
  } else if (source === "key" && fallbackReason === "forbidden") {
    lines.push("Note:      /v1/account returned HTTP 403; showing key-scoped info from /v1/key.");
  } else if (source === "key" && fallbackReason === "endpoint_not_found") {
    lines.push("Note:      /v1/account is not available on this server; showing key-scoped info from /v1/key.");
  }

  const tierLabel = summary.account.isFreeTier === true ? "Free" : summary.account.isFreeTier === false ? "Paid" : undefined;
  if (source === "account" || summary.account.slug) {
    const acctParts: string[] = [];
    if (summary.account.type) acctParts.push(summary.account.type);
    if (tierLabel) acctParts.push(`tier: ${tierLabel}`);
    if (summary.account.suspended !== undefined) acctParts.push(`status: ${summary.account.suspended ? "suspended" : "active"}`);
    lines.push(`Account:   ${summary.account.slug ?? "(unknown)"}${acctParts.length > 0 ? ` (${acctParts.join(", ")})` : ""}`);
  } else if (tierLabel) {
    lines.push(`Plan:      ${tierLabel}`);
  }

  const keyName = summary.key.label ?? "(unnamed)";
  const keyHintPart = summary.key.keyHint ? ` (${formatKeyHint(summary.key.keyHint)})` : "";
  if (summary.key.limitUsd !== null && summary.key.limitUsd !== undefined) {
    const details: string[] = [];
    if (summary.key.limitRemainingUsd !== null && summary.key.limitRemainingUsd !== undefined) details.push(`${formatUsd(summary.key.limitRemainingUsd)} remaining`);
    if (summary.key.usageUsd !== undefined) details.push(`${formatUsd(summary.key.usageUsd)} used`);
    lines.push(`API Key:   ${keyName}${keyHintPart} — limit: ${formatUsd(summary.key.limitUsd)}${details.length > 0 ? ` (${details.join(", ")})` : ""}`);
  } else {
    const usagePart = summary.key.usageUsd !== undefined ? ` (usage: ${formatUsd(summary.key.usageUsd)})` : "";
    lines.push(`API Key:   ${keyName}${keyHintPart} — uncapped${usagePart}`);
  }

  if (summary.staking) {
    lines.push(`Staking:   wallet: ${summary.staking.wallet ?? "none"}`);
    if (summary.staking.wallet || summary.staking.stakedAikek > 0 || summary.staking.dailyAllowanceUsd > 0 || summary.staking.allowanceRemainingUsd > 0) {
      const rateLabel = `${formatUsdCompact(summary.staking.usdPerAikekPerDay)}/AIKEK/day`;
      lines.push(
        `           ${formatAikek(summary.staking.stakedAikek)} AIKEK staked — ` +
          `${formatUsd(summary.staking.allowanceRemainingUsd)} remaining / ${formatUsd(summary.staking.dailyAllowanceUsd)} granted today (${rateLabel})`,
      );
      if (summary.staking.indexedThrough) lines.push(`           indexed: ${summary.staking.indexedThrough}`);
    }
  }

  const billingParts: string[] = [];
  if (summary.billing.canSpend !== undefined) billingParts.push(`can_spend: ${summary.billing.canSpend ? "yes" : "no"}`);
  if (summary.billing.remainingUsd !== null && summary.billing.remainingUsd !== undefined) billingParts.push(`remaining: ${formatUsd(summary.billing.remainingUsd)}`);
  if (summary.billing.creditUsd !== null && summary.billing.creditUsd !== undefined) billingParts.push(`credit: ${formatUsd(summary.billing.creditUsd)}`);
  if (summary.billing.payAsYouGo !== null && summary.billing.payAsYouGo !== undefined) billingParts.push(`pay_as_you_go: ${summary.billing.payAsYouGo ? "yes" : "no"}`);
  if (billingParts.length > 0) lines.push(`Billing:   ${billingParts.join(" | ")}`);

  const guidance = formatCannotSpendGuidance(summary);
  if (guidance) lines.push("", `Next step: ${guidance}`);
  return lines.join("\n");
}
