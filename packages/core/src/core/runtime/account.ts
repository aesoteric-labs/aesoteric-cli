import { DEFAULT_AESOTERIC_BASE_URL } from "./models.js";

export const DEFAULT_ACCOUNT_INFO_TIMEOUT_MS = 15_000;

export type AccountInfoSource = "account" | "key";
export type AccountFallbackReason = "capped_key" | "endpoint_not_found";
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

  constructor(
    message: string,
    options: { code: AccountInfoErrorCode; statusCode?: number; cause?: unknown },
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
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
  account: {
    slug?: string;
    type?: string;
    tier?: string;
    status?: string;
    suspended?: boolean;
  };
  key: {
    label?: string;
    keyHint?: string;
    limitUsd?: number | null;
    limitRemainingUsd?: number | null;
    usageUsd?: number;
    usageDailyUsd?: number;
    usageWeeklyUsd?: number;
    usageMonthlyUsd?: number;
    isCapped: boolean;
  };
  staking?: {
    wallet?: string | null;
    stakedAikek?: number | null;
    allowanceRemainingUsd?: number | null;
    allowanceGrantedUsd?: number | null;
    allowanceUsedUsd?: number | null;
    usdPerAikekPerDay?: number;
    resetsAt?: string | null;
    indexedAt?: string | null;
    stakeStatus?: string | null;
  };
  billing: {
    canSpend?: boolean;
    cannotSpendReason?: string | null;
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

const TIER_NAMES: Readonly<Record<number, string>> = {
  1: "Free",
  2: "Build",
  3: "Launch",
  4: "Grow",
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function asNullableString(value: unknown): string | null | undefined {
  if (value === null) return null;
  return asString(value);
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function asNullableFiniteNumber(value: unknown): number | null | undefined {
  if (value === null) return null;
  return asFiniteNumber(value);
}

function asBoolean(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

function asNullableBoolean(value: unknown): boolean | null | undefined {
  if (value === null) return null;
  return asBoolean(value);
}

function firstDefined<T>(...values: Array<T | undefined>): T | undefined {
  for (const v of values) {
    if (v !== undefined) return v;
  }
  return undefined;
}

/**
 * Scrubs raw API keys from strings so error messages and outputs can never leak credentials.
 */
export function redactApiKey(text: string, apiKey: string): string {
  const secret = apiKey.trim();
  if (!secret || !text) return text;
  let out = text.split(secret).join("[REDACTED]");
  const encoded = encodeURIComponent(secret);
  if (encoded !== secret) {
    out = out.split(encoded).join("[REDACTED]");
  }
  return out;
}

function redactSecretDeep<T>(value: T, apiKey: string): T {
  const secret = apiKey.trim();
  if (!secret) return value;
  if (typeof value === "string") {
    return redactApiKey(value, secret) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSecretDeep(item, secret)) as T;
  }
  if (isPlainObject(value)) {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      cleaned[k] = redactSecretDeep(v, secret);
    }
    return cleaned as T;
  }
  return value;
}

/**
 * Normalizes an Aesoteric or OpenAI-compatible API base URL so `/v1/account` and `/v1/key`
 * resolve accurately whether `baseUrl` is `https://api.aesoteric.ai/v1`, `https://api.aesoteric.ai/`,
 * `https://api.aesoteric.ai/v1/messages`, or a custom host/prefix.
 */
export function resolveAccountEndpoints(
  baseUrl: string = DEFAULT_AESOTERIC_BASE_URL,
): ResolvedAccountEndpoints {
  const trimmed = baseUrl.trim();
  if (!trimmed) {
    throw new AccountInfoError("Base URL must not be empty.", { code: "invalid_base_url" });
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    throw new AccountInfoError(`Invalid base URL: ${trimmed}`, {
      code: "invalid_base_url",
      cause: err,
    });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new AccountInfoError(
      `Unsupported base URL protocol '${parsed.protocol}' (expected http: or https:).`,
      { code: "invalid_base_url" },
    );
  }

  let pathname = parsed.pathname.replace(/\/+$/, "");
  pathname = pathname.replace(
    /\/v1\/(?:chat\/completions|messages\/count_tokens|messages|responses|account|key|credits)$/i,
    "",
  );
  pathname = pathname.replace(/\/(?:chat\/completions|messages\/count_tokens|messages|responses)$/i, "");
  pathname = pathname.replace(/\/v1$/i, "");
  pathname = pathname.replace(/\/+$/, "");

  const originBase = `${parsed.origin}${pathname}`;
  return {
    originBase,
    accountUrl: `${originBase}/v1/account`,
    keyUrl: `${originBase}/v1/key`,
  };
}

function normalizeTier(rawTier: unknown, rawTierName: unknown, isFreeTier: boolean | undefined): string | undefined {
  const explicitName = asString(rawTierName);
  if (explicitName) return explicitName;

  if (typeof rawTier === "string" && rawTier.trim()) {
    const trimmed = rawTier.trim();
    const numeric = Number(trimmed);
    if (Number.isInteger(numeric) && TIER_NAMES[numeric]) {
      return TIER_NAMES[numeric];
    }
    return trimmed;
  }
  if (typeof rawTier === "number" && Number.isInteger(rawTier)) {
    return TIER_NAMES[rawTier] ?? `Tier ${rawTier}`;
  }
  if (isPlainObject(rawTier)) {
    const nestedName = asString(rawTier.name) ?? asString(rawTier.label);
    if (nestedName) return nestedName;
    const nestedLevel = asFiniteNumber(rawTier.level) ?? asFiniteNumber(rawTier.tier);
    if (nestedLevel !== undefined && Number.isInteger(nestedLevel)) {
      return TIER_NAMES[nestedLevel] ?? `Tier ${nestedLevel}`;
    }
  }
  if (isFreeTier === true) return "Free";
  if (isFreeTier === false) return "Paid";
  return undefined;
}

function normalizeAccountType(rawType: unknown): string | undefined {
  const s = asString(rawType)?.toLowerCase();
  if (!s) return undefined;
  if (s === "usual") return "email";
  return s;
}

function normalizeCannotSpendReason(raw: unknown): string | null | undefined {
  if (raw === null) return null;
  const s = asString(raw)?.toLowerCase();
  if (!s) return undefined;
  switch (s) {
    case "no_stake":
    case "unstaked":
      return "no_stake";
    case "allowance_used":
    case "staking_allowance_used":
    case "daily_allowance_used":
      return "allowance_used";
    case "key_budget_exhausted":
    case "key_limit":
    case "key_limit_reached":
    case "key_budget_reached":
      return "key_budget_exhausted";
    case "suspended":
    case "account_suspended":
      return "suspended";
    case "no_balance":
    case "insufficient_balance":
      return "no_balance";
    case "monthly_budget":
    case "monthly_budget_reached":
      return "monthly_budget_reached";
    default:
      return s;
  }
}

export function normalizeAccountSummary(
  source: AccountInfoSource,
  data: Record<string, unknown>,
  fallbackReason?: AccountFallbackReason,
): AccountInfoSummary {
  const acctObj = isPlainObject(data.account) ? data.account : undefined;
  const keyObj = isPlainObject(data.key) ? data.key : undefined;
  const stakingObj = isPlainObject(data.staking) ? data.staking : undefined;
  const allowanceObj = isPlainObject(data.allowance) ? data.allowance : undefined;
  const stakeNested =
    (stakingObj && isPlainObject(stakingObj.stake) ? stakingObj.stake : undefined) ??
    (allowanceObj && isPlainObject(allowanceObj.stake) ? allowanceObj.stake : undefined) ??
    (isPlainObject(data.stake) ? data.stake : undefined);
  const billingObj = isPlainObject(data.billing) ? data.billing : undefined;

  const isFreeTier = firstDefined(
    asBoolean(acctObj?.is_free_tier),
    asBoolean(keyObj?.is_free_tier),
    asBoolean(data.is_free_tier),
  );

  const slug = firstDefined(
    asString(acctObj?.slug),
    asString(data.account_slug),
    asString(data.slug),
  );

  const rawType = firstDefined(
    acctObj?.type,
    acctObj?.account_type,
    acctObj?.owner_kind,
    acctObj?.owner_type,
    data.account_type,
    data.owner_kind,
    data.owner_type,
    data.type,
    acctObj?.kind,
  );
  const accountType = normalizeAccountType(rawType);

  const tier = normalizeTier(
    firstDefined(acctObj?.tier, data.tier),
    firstDefined(acctObj?.tier_name, data.tier_name),
    isFreeTier,
  );

  const suspended = firstDefined(
    asBoolean(acctObj?.suspended),
    asBoolean(billingObj?.suspended),
    asBoolean(data.suspended),
  );

  const explicitStatus = firstDefined(asString(acctObj?.status), asString(data.status));
  const status =
    explicitStatus ??
    (suspended === true ? "suspended" : suspended === false ? "active" : undefined);

  const keyLabel = firstDefined(
    asString(keyObj?.label),
    asString(keyObj?.name),
    asString(data.label),
    asString(data.key_name),
  );
  const keyHint = firstDefined(asString(keyObj?.key_hint), asString(data.key_hint));
  const limitUsd = firstDefined(
    asNullableFiniteNumber(keyObj?.limit),
    asNullableFiniteNumber(keyObj?.max_budget_usd),
    asNullableFiniteNumber(keyObj?.limit_usd),
    asNullableFiniteNumber(data.limit),
    asNullableFiniteNumber(data.max_budget_usd),
  );
  const limitRemainingUsd = firstDefined(
    asNullableFiniteNumber(keyObj?.limit_remaining),
    asNullableFiniteNumber(keyObj?.limit_remaining_usd),
    asNullableFiniteNumber(data.limit_remaining),
  );
  const usageUsd = firstDefined(asFiniteNumber(keyObj?.usage), asFiniteNumber(data.usage));
  const usageDailyUsd = firstDefined(asFiniteNumber(keyObj?.usage_daily), asFiniteNumber(data.usage_daily));
  const usageWeeklyUsd = firstDefined(asFiniteNumber(keyObj?.usage_weekly), asFiniteNumber(data.usage_weekly));
  const usageMonthlyUsd = firstDefined(asFiniteNumber(keyObj?.usage_monthly), asFiniteNumber(data.usage_monthly));
  const isCapped =
    fallbackReason === "capped_key" ||
    (limitUsd !== null && limitUsd !== undefined);

  const stakingWallet = firstDefined(
    asNullableString(stakingObj?.wallet),
    asNullableString(stakingObj?.address),
    asNullableString(allowanceObj?.wallet),
    asNullableString(data.staking_wallet),
    asNullableString(data.wallet),
  );
  const stakedAikek = firstDefined(
    asNullableFiniteNumber(stakingObj?.staked_aikek),
    asNullableFiniteNumber(stakingObj?.aikek),
    asNullableFiniteNumber(stakeNested?.aikek),
    asNullableFiniteNumber(data.staked_aikek),
  );
  const allowanceGrantedUsd = firstDefined(
    asNullableFiniteNumber(stakingObj?.allowance_granted_usd),
    asNullableFiniteNumber(stakingObj?.granted_usd),
    asNullableFiniteNumber(stakingObj?.daily_allowance_usd),
    asNullableFiniteNumber(allowanceObj?.granted_usd),
    asNullableFiniteNumber(allowanceObj?.daily_allowance_usd),
    asNullableFiniteNumber(data.allowance_granted_usd),
    asNullableFiniteNumber(data.daily_allowance_usd),
  );
  const allowanceUsedUsd = firstDefined(
    asNullableFiniteNumber(stakingObj?.allowance_used_usd),
    asNullableFiniteNumber(stakingObj?.used_usd),
    asNullableFiniteNumber(allowanceObj?.used_usd),
    asNullableFiniteNumber(data.allowance_used_usd),
  );
  const rawAllowanceRemainingUsd = firstDefined(
    asNullableFiniteNumber(stakingObj?.allowance_remaining_usd),
    asNullableFiniteNumber(stakingObj?.allowance_left_usd),
    asNullableFiniteNumber(stakingObj?.left_usd),
    asNullableFiniteNumber(stakingObj?.remaining_usd),
    asNullableFiniteNumber(allowanceObj?.left_usd),
    asNullableFiniteNumber(allowanceObj?.remaining_usd),
    asNullableFiniteNumber(data.allowance_remaining_usd),
    asNullableFiniteNumber(data.allowance_left_usd),
  );
  const allowanceRemainingUsd =
    rawAllowanceRemainingUsd !== undefined
      ? rawAllowanceRemainingUsd
      : allowanceGrantedUsd !== null &&
          allowanceGrantedUsd !== undefined &&
          allowanceUsedUsd !== null &&
          allowanceUsedUsd !== undefined
        ? Math.max(0, allowanceGrantedUsd - allowanceUsedUsd)
        : undefined;
  const usdPerAikekPerDay = firstDefined(
    asFiniteNumber(stakingObj?.usd_per_aikek_per_day),
    asFiniteNumber(allowanceObj?.usd_per_aikek_per_day),
    asFiniteNumber(data.usd_per_aikek_per_day),
  );
  const resetsAt = firstDefined(
    asNullableString(stakingObj?.resets_at),
    asNullableString(allowanceObj?.resets_at),
    asNullableString(data.resets_at),
  );
  const indexedAt = firstDefined(
    asNullableString(stakingObj?.indexed_through),
    asNullableString(stakingObj?.indexed_at),
    asNullableString(stakingObj?.last_indexed_at),
    asNullableString(stakingObj?.read_at),
    asNullableString(stakingObj?.updated_at),
    asNullableString(stakeNested?.indexed_through),
    asNullableString(stakeNested?.indexed_at),
    asNullableString(stakeNested?.read_at),
    asNullableString(data.indexed_through),
    asNullableString(data.stake_indexed_at),
    asNullableString(data.stake_read_at),
    asNullableString(data.indexed_at),
  );
  const stakeStatus = firstDefined(
    asNullableString(stakingObj?.status),
    asNullableString(stakeNested?.status),
    asNullableString(data.stake_status),
  );

  const hasStakingSection =
    source === "account" ||
    stakingObj !== undefined ||
    allowanceObj !== undefined ||
    stakingWallet !== undefined ||
    stakedAikek !== undefined ||
    allowanceRemainingUsd !== undefined ||
    allowanceGrantedUsd !== undefined;

  const staking = hasStakingSection
    ? {
        wallet: stakingWallet,
        stakedAikek,
        allowanceRemainingUsd,
        allowanceGrantedUsd,
        allowanceUsedUsd,
        usdPerAikekPerDay,
        resetsAt,
        indexedAt,
        stakeStatus,
      }
    : undefined;

  const canSpend = firstDefined(
    asBoolean(billingObj?.can_spend),
    asBoolean(data.can_spend),
  );
  const remainingUsd = firstDefined(
    asNullableFiniteNumber(billingObj?.remaining_usd),
    asNullableFiniteNumber(data.remaining_usd),
  );
  const creditUsd = firstDefined(
    asNullableFiniteNumber(billingObj?.credit_usd),
    asNullableFiniteNumber(data.credit_usd),
  );
  const payAsYouGo = firstDefined(
    asNullableBoolean(billingObj?.pay_as_you_go),
    asNullableBoolean(data.pay_as_you_go),
  );

  let cannotSpendReason = firstDefined(
    normalizeCannotSpendReason(billingObj?.spend_blocked_reason),
    normalizeCannotSpendReason(billingObj?.cannot_spend_reason),
    normalizeCannotSpendReason(billingObj?.spend_block_reason),
    normalizeCannotSpendReason(billingObj?.block_reason),
    normalizeCannotSpendReason(billingObj?.refusal_reason),
    normalizeCannotSpendReason(billingObj?.reason),
    normalizeCannotSpendReason(data.spend_blocked_reason),
    normalizeCannotSpendReason(data.cannot_spend_reason),
    normalizeCannotSpendReason(data.spend_block_reason),
    normalizeCannotSpendReason(data.block_reason),
    normalizeCannotSpendReason(data.refusal_reason),
    normalizeCannotSpendReason(data.reason),
  );

  // Defensively infer reason if the server returned can_spend=false without an explicit code.
  if (canSpend === false && !cannotSpendReason) {
    if (suspended === true || status?.toLowerCase() === "suspended") {
      cannotSpendReason = "suspended";
    } else if (
      limitUsd !== null &&
      limitUsd !== undefined &&
      limitRemainingUsd !== null &&
      limitRemainingUsd !== undefined &&
      limitRemainingUsd <= 0
    ) {
      cannotSpendReason = "key_budget_exhausted";
    } else if (
      source === "account" &&
      accountType === "wallet" &&
      (stakedAikek === 0 || stakedAikek === null || stakedAikek === undefined) &&
      (allowanceGrantedUsd ?? 0) <= 0 &&
      (creditUsd ?? 0) <= 0
    ) {
      cannotSpendReason = "no_stake";
    } else if (
      source === "account" &&
      (allowanceGrantedUsd ?? 0) > 0 &&
      (allowanceRemainingUsd ?? 0) <= 0 &&
      payAsYouGo !== true &&
      (creditUsd ?? 0) <= 0
    ) {
      cannotSpendReason = "allowance_used";
    } else {
      cannotSpendReason = "no_balance";
    }
  }

  return {
    account: {
      ...(slug !== undefined ? { slug } : {}),
      ...(accountType !== undefined ? { type: accountType } : {}),
      ...(tier !== undefined ? { tier } : {}),
      ...(status !== undefined ? { status } : {}),
      ...(suspended !== undefined ? { suspended } : {}),
    },
    key: {
      ...(keyLabel !== undefined ? { label: keyLabel } : {}),
      ...(keyHint !== undefined ? { keyHint } : {}),
      ...(limitUsd !== undefined ? { limitUsd } : {}),
      ...(limitRemainingUsd !== undefined ? { limitRemainingUsd } : {}),
      ...(usageUsd !== undefined ? { usageUsd } : {}),
      ...(usageDailyUsd !== undefined ? { usageDailyUsd } : {}),
      ...(usageWeeklyUsd !== undefined ? { usageWeeklyUsd } : {}),
      ...(usageMonthlyUsd !== undefined ? { usageMonthlyUsd } : {}),
      isCapped,
    },
    ...(staking ? { staking } : {}),
    billing: {
      ...(canSpend !== undefined ? { canSpend } : {}),
      ...(cannotSpendReason !== undefined ? { cannotSpendReason } : {}),
      ...(remainingUsd !== undefined ? { remainingUsd } : {}),
      ...(creditUsd !== undefined ? { creditUsd } : {}),
      ...(payAsYouGo !== undefined ? { payAsYouGo } : {}),
    },
  };
}

function extractErrorMessage(bodyText: string): string | undefined {
  const trimmed = bodyText.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (isPlainObject(parsed)) {
      if (isPlainObject(parsed.error) && typeof parsed.error.message === "string") {
        return parsed.error.message.trim();
      }
      if (typeof parsed.detail === "string") {
        return parsed.detail.trim();
      }
      if (typeof parsed.message === "string") {
        return parsed.message.trim();
      }
    }
  } catch {
    // Plain-text error body
  }
  return trimmed.slice(0, 240);
}

async function fetchJsonEndpoint(params: {
  url: string;
  apiKey: string;
  deadlineMs: number;
  abortSignal?: AbortSignal;
  fetchImpl: typeof fetch;
}): Promise<{ status: number; bodyText: string }> {
  const remainingMs = Math.max(1, params.deadlineMs - Date.now());
  const timeoutController = new AbortController();
  const timer = setTimeout(() => {
    timeoutController.abort(new Error(`Request timed out after ${remainingMs}ms`));
  }, remainingMs);
  timer.unref?.();

  const signal = params.abortSignal
    ? AbortSignal.any([params.abortSignal, timeoutController.signal])
    : timeoutController.signal;

  try {
    const response = await params.fetchImpl(params.url, {
      method: "GET",
      headers: {
        authorization: `Bearer ${params.apiKey}`,
        accept: "application/json",
      },
      signal,
    });
    const bodyText = await response.text();
    return { status: response.status, bodyText };
  } catch (err) {
    if (timeoutController.signal.aborted && !params.abortSignal?.aborted) {
      throw new AccountInfoError(
        `Request to ${params.url} timed out. Check your network connection or --base-url.`,
        { code: "timeout", cause: err },
      );
    }
    const rawMsg = err instanceof Error ? err.message : String(err);
    throw new AccountInfoError(
      `Failed to reach ${params.url}: ${redactApiKey(rawMsg, params.apiKey)}`,
      { code: "network_error", cause: err },
    );
  } finally {
    clearTimeout(timer);
  }
}

function parseDataPayload(
  url: string,
  bodyText: string,
  apiKey: string,
): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch (err) {
    throw new AccountInfoError(
      `Received invalid JSON from ${url}.`,
      { code: "invalid_response", cause: err },
    );
  }
  if (!isPlainObject(parsed)) {
    throw new AccountInfoError(
      `Expected a JSON object from ${url}.`,
      { code: "invalid_response" },
    );
  }
  const inner = isPlainObject(parsed.data) ? parsed.data : parsed;
  return redactSecretDeep(inner, apiKey);
}

/**
 * Fetches account, staking, and billing status via `GET /v1/account`, gracefully falling back
 * to `GET /v1/key` when `/v1/account` returns `403` (budget-capped delegated key) or `404`
 * (older server or custom OpenAI-compatible base URL).
 */
export async function fetchAccountInfo(
  options: FetchAccountInfoOptions,
): Promise<AccountInfoResult> {
  const apiKey = options.apiKey?.trim() ?? "";
  if (!apiKey) {
    throw new AccountInfoError(
      "No API key configured. Run 'aesoteric login --api-key <key>' or set AESOTERIC_API_KEY.",
      { code: "missing_api_key" },
    );
  }
  if (/[\s\r\n]/.test(apiKey)) {
    throw new AccountInfoError("Invalid API key format (must not contain whitespace).", {
      code: "unauthorized",
    });
  }

  const endpoints = resolveAccountEndpoints(options.baseUrl ?? DEFAULT_AESOTERIC_BASE_URL);
  const timeoutMs =
    options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_ACCOUNT_INFO_TIMEOUT_MS;
  const deadlineMs = Date.now() + timeoutMs;
  const fetchImpl = options.fetchImpl ?? fetch;

  const accountResp = await fetchJsonEndpoint({
    url: endpoints.accountUrl,
    apiKey,
    deadlineMs,
    abortSignal: options.abortSignal,
    fetchImpl,
  });

  if (accountResp.status >= 200 && accountResp.status < 300) {
    const data = parseDataPayload(endpoints.accountUrl, accountResp.bodyText, apiKey);
    return {
      source: "account",
      endpoint: endpoints.accountUrl,
      data,
      summary: normalizeAccountSummary("account", data),
    };
  }

  if (accountResp.status === 401) {
    throw new AccountInfoError(
      "Invalid or revoked API key. Manage keys at https://app.aesoteric.ai/keys",
      { code: "unauthorized", statusCode: 401 },
    );
  }

  if (accountResp.status === 403 || accountResp.status === 404) {
    const fallbackReason: AccountFallbackReason =
      accountResp.status === 403 ? "capped_key" : "endpoint_not_found";

    const keyResp = await fetchJsonEndpoint({
      url: endpoints.keyUrl,
      apiKey,
      deadlineMs,
      abortSignal: options.abortSignal,
      fetchImpl,
    });

    if (keyResp.status >= 200 && keyResp.status < 300) {
      const data = parseDataPayload(endpoints.keyUrl, keyResp.bodyText, apiKey);
      return {
        source: "key",
        endpoint: endpoints.keyUrl,
        fallbackReason,
        data,
        summary: normalizeAccountSummary("key", data, fallbackReason),
      };
    }

    if (keyResp.status === 401) {
      throw new AccountInfoError(
        "Invalid or revoked API key. Manage keys at https://app.aesoteric.ai/keys",
        { code: "unauthorized", statusCode: 401 },
      );
    }

    if (keyResp.status === 404 && accountResp.status === 404) {
      throw new AccountInfoError(
        `Account inspection endpoints (/v1/account, /v1/key) were not found at ${endpoints.originBase}. Check --base-url or AESOTERIC_BASE_URL.`,
        { code: "http_error", statusCode: 404 },
      );
    }

    const detail = extractErrorMessage(keyResp.bodyText);
    const safeDetail = detail ? `: ${redactApiKey(detail, apiKey)}` : "";
    throw new AccountInfoError(
      `Account lookup failed (GET ${endpoints.keyUrl} returned HTTP ${keyResp.status})${safeDetail}`,
      { code: "http_error", statusCode: keyResp.status },
    );
  }

  const detail = extractErrorMessage(accountResp.bodyText);
  const safeDetail = detail ? `: ${redactApiKey(detail, apiKey)}` : "";
  throw new AccountInfoError(
    `Account lookup failed (GET ${endpoints.accountUrl} returned HTTP ${accountResp.status})${safeDetail}`,
    { code: "http_error", statusCode: accountResp.status },
  );
}

function formatUsd(amount: number): string {
  if (!Number.isFinite(amount)) return "$0.00";
  const abs = Math.abs(amount).toFixed(2);
  return amount < 0 ? `-$${abs}` : `$${abs}`;
}

function formatAikek(amount: number): string {
  if (!Number.isFinite(amount)) return "0";
  if (Number.isInteger(amount)) return String(amount);
  return Number(amount.toFixed(4)).toString();
}

function formatRate(usdPerAikekPerDay: number): string {
  if (!Number.isFinite(usdPerAikekPerDay)) return "$1/AIKEK/day";
  const label = Number.isInteger(usdPerAikekPerDay)
    ? `$${usdPerAikekPerDay}`
    : formatUsd(usdPerAikekPerDay);
  return `${label}/AIKEK/day`;
}

export function formatCannotSpendGuidance(summary: AccountInfoSummary): string | undefined {
  if (summary.billing.canSpend !== false) return undefined;

  const reason = summary.billing.cannotSpendReason ?? "unknown";
  const wallet = summary.staking?.wallet ?? undefined;

  switch (reason) {
    case "no_stake":
      if (wallet) {
        return (
          `No AIKEK staked on ${wallet} (1 staked AIKEK = $1/day). ` +
          `Double-check that you staked from ${wallet} — if you staked from a different wallet, ` +
          `sign in at https://app.aesoteric.ai with that wallet (or link it under Account) and create a key there.`
        );
      }
      return (
        "No AIKEK staked on this account (1 staked AIKEK = $1/day). " +
        "Sign in at https://app.aesoteric.ai with your staking wallet (or link it under Account) and create a key there."
      );
    case "allowance_used":
      return (
        "Today's staking allowance is used up (resets 00:00 UTC). " +
        "Stake more AIKEK or add a card at https://app.aesoteric.ai/billing."
      );
    case "key_budget_exhausted":
      return (
        "This key reached its spend limit. " +
        "Raise the limit or create a new key at https://app.aesoteric.ai/keys."
      );
    case "suspended":
      return (
        "This account is suspended and cannot make API requests. " +
        "Check your account status or contact support at https://app.aesoteric.ai."
      );
    case "monthly_budget":
    case "monthly_budget_reached":
      return (
        "This account reached its monthly spending budget. " +
        "Raise the monthly budget at https://app.aesoteric.ai/billing."
      );
    case "payment_needed":
      return (
        "An open invoice requires payment before making more requests. " +
        "Pay your invoice at https://app.aesoteric.ai/billing."
      );
    case "card_processing":
      return (
        "Your card payment is currently processing. " +
        "Retry in a few minutes or check status at https://app.aesoteric.ai/billing."
      );
    case "card_needs_update":
    case "card_cancelling":
      return (
        "Your payment card needs attention. " +
        "Update or add a card at https://app.aesoteric.ai/billing."
      );
    case "dispute":
      return (
        "Your payment method has an active billing dispute. " +
        "Review billing details at https://app.aesoteric.ai/billing."
      );
    case "no_balance":
      return (
        "Your available balance is $0.00. " +
        "Add a card or credit at https://app.aesoteric.ai/billing, or stake AIKEK at https://app.aesoteric.ai."
      );
    default:
      return (
        "This key cannot currently spend. " +
        "Check your balance, staking allowance, and key limits at https://app.aesoteric.ai/billing."
      );
  }
}

/**
 * Formats an `AccountInfoResult` into a crisp, scannable human-readable summary.
 */
export function formatAccountInfo(result: AccountInfoResult): string {
  const { summary, source, fallbackReason } = result;
  const lines: string[] = [];

  if (source === "key" && fallbackReason === "capped_key") {
    lines.push(
      "Note:      This API key is budget-capped (limited to key-scoped info; use an uncapped key for full account & staking details).",
    );
  } else if (source === "key" && fallbackReason === "endpoint_not_found") {
    lines.push(
      "Note:      /v1/account is not available on this server; showing key-scoped info from /v1/key.",
    );
  }

  // Account line
  const acctParts: string[] = [];
  if (summary.account.type) acctParts.push(summary.account.type);
  if (summary.account.tier) acctParts.push(`tier: ${summary.account.tier}`);
  if (summary.account.status) acctParts.push(`status: ${summary.account.status}`);
  if (summary.account.slug || acctParts.length > 0) {
    const slugLabel = summary.account.slug ?? "(unknown)";
    const detail = acctParts.length > 0 ? ` (${acctParts.join(", ")})` : "";
    lines.push(`Account:   ${slugLabel}${detail}`);
  }

  // API Key line
  const keyName = summary.key.label ?? "(unnamed)";
  const keyHintPart = summary.key.keyHint ? ` (${summary.key.keyHint})` : "";
  let keyLimitPart: string;
  if (summary.key.limitUsd !== null && summary.key.limitUsd !== undefined) {
    const limitDetails: string[] = [];
    if (summary.key.limitRemainingUsd !== null && summary.key.limitRemainingUsd !== undefined) {
      limitDetails.push(`${formatUsd(summary.key.limitRemainingUsd)} remaining`);
    }
    if (summary.key.usageUsd !== undefined) {
      limitDetails.push(`${formatUsd(summary.key.usageUsd)} used`);
    }
    const suffix = limitDetails.length > 0 ? ` (${limitDetails.join(", ")})` : "";
    keyLimitPart = ` — limit: ${formatUsd(summary.key.limitUsd)}${suffix}`;
  } else {
    const usageSuffix =
      summary.key.usageUsd !== undefined ? ` (usage: ${formatUsd(summary.key.usageUsd)})` : "";
    keyLimitPart = ` — uncapped${usageSuffix}`;
  }
  lines.push(`API Key:   ${keyName}${keyHintPart}${keyLimitPart}`);

  // Staking lines (when present / account source)
  if (summary.staking) {
    const walletDisplay = summary.staking.wallet ? summary.staking.wallet : "none";
    lines.push(`Staking:   wallet: ${walletDisplay}`);
    if (
      summary.staking.wallet ||
      (summary.staking.stakedAikek ?? 0) > 0 ||
      (summary.staking.allowanceGrantedUsd ?? 0) > 0 ||
      (summary.staking.allowanceRemainingUsd ?? 0) > 0
    ) {
      const rateLabel = formatRate(summary.staking.usdPerAikekPerDay ?? 1);
      const stakeParts: string[] = [];
      if (summary.staking.stakedAikek !== null && summary.staking.stakedAikek !== undefined) {
        stakeParts.push(`${formatAikek(summary.staking.stakedAikek)} AIKEK staked`);
      }
      if (
        summary.staking.allowanceRemainingUsd !== null &&
        summary.staking.allowanceRemainingUsd !== undefined &&
        summary.staking.allowanceGrantedUsd !== null &&
        summary.staking.allowanceGrantedUsd !== undefined
      ) {
        stakeParts.push(
          `${formatUsd(summary.staking.allowanceRemainingUsd)} remaining / ${formatUsd(summary.staking.allowanceGrantedUsd)} granted today (${rateLabel})`,
        );
      } else if (
        summary.staking.allowanceRemainingUsd !== null &&
        summary.staking.allowanceRemainingUsd !== undefined
      ) {
        stakeParts.push(`${formatUsd(summary.staking.allowanceRemainingUsd)} remaining today (${rateLabel})`);
      } else if (
        summary.staking.allowanceGrantedUsd !== null &&
        summary.staking.allowanceGrantedUsd !== undefined
      ) {
        stakeParts.push(`${formatUsd(summary.staking.allowanceGrantedUsd)} granted today (${rateLabel})`);
      }
      if (stakeParts.length > 0) {
        lines.push(`           ${stakeParts.join(" — ")}`);
      }
      if (summary.staking.indexedAt) {
        lines.push(`           indexed: ${summary.staking.indexedAt}`);
      }
    }
  }

  // Billing line
  const billingParts: string[] = [];
  if (summary.billing.canSpend !== undefined) {
    billingParts.push(`can_spend: ${summary.billing.canSpend ? "yes" : "no"}`);
  }
  if (summary.billing.remainingUsd !== null && summary.billing.remainingUsd !== undefined) {
    billingParts.push(`remaining: ${formatUsd(summary.billing.remainingUsd)}`);
  }
  if (summary.billing.creditUsd !== null && summary.billing.creditUsd !== undefined) {
    billingParts.push(`credit: ${formatUsd(summary.billing.creditUsd)}`);
  }
  if (summary.billing.payAsYouGo !== null && summary.billing.payAsYouGo !== undefined) {
    billingParts.push(`pay_as_you_go: ${summary.billing.payAsYouGo ? "yes" : "no"}`);
  }
  if (billingParts.length > 0) {
    lines.push(`Billing:   ${billingParts.join(" | ")}`);
  }

  // Actionable guidance when can_spend is false
  const guidance = formatCannotSpendGuidance(summary);
  if (guidance) {
    lines.push("");
    lines.push(`Next step: ${guidance}`);
  }

  return lines.join("\n");
}
