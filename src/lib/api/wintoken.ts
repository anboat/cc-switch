import { invoke } from "@tauri-apps/api/core";
import type { AppId } from "./types";
import type { Provider } from "@/types";
import {
  generateThirdPartyAuth,
  generateThirdPartyConfig,
} from "@/config/codexProviderPresets";

export interface WinTokenAuthUser {
  id: number;
  email?: string;
  username?: string;
  role?: string;
}

export interface WinTokenAuthResponse {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  token_type?: string;
  user: WinTokenAuthUser;
}

export interface WinTokenTotpResponse {
  requires_2fa: true;
  temp_token: string;
  user?: WinTokenAuthUser;
}

export interface WinTokenApiKey {
  id: number;
  key?: string;
  api_key?: string;
  masked_key?: string;
  name: string;
  group_id?: number | null;
  status?: string;
  created_at?: string;
  group?: WinTokenGroup | null;
}

export interface WinTokenGroup {
  id: number;
  name: string;
  description?: string;
  platform?: string;
  rate_multiplier?: number;
  subscription_type?: string;
}

export interface WinTokenKeyListResponse {
  items: WinTokenApiKey[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface WinTokenStoredSession {
  baseUrl: string;
  accessToken: string;
  refreshToken?: string;
  expiresAt?: number;
  user?: WinTokenAuthUser;
}

export const WINTOKEN_SESSION_STORAGE_KEY = "cc-switch-wintoken-session";

interface ApiEnvelope<T> {
  code?: number;
  message?: string;
  data?: T;
}

interface TauriWinTokenResponse {
  status: number;
  statusText: string;
  body: string;
}

export interface WinTokenAuthCallback {
  code?: string;
  state?: string;
  baseUrl?: string;
  error?: string;
}

export interface WinTokenPKCE {
  state: string;
  codeVerifier: string;
  codeChallenge: string;
}

export interface WinTokenCCSwitchExchangeResponse {
  access_token: string;
  expires_in: number;
  token_type?: string;
  user?: WinTokenAuthUser;
}

function normalizeBaseUrl(raw: string): string {
  const value = raw.trim();
  if (!value) {
    throw new Error("WinToken 服务地址不能为空");
  }

  const withProtocol = /^https?:\/\//i.test(value) ? value : `https://${value}`;
  const url = new URL(withProtocol);
  return url.origin;
}

function apiUrl(baseUrl: string, path: string): string {
  const base = normalizeBaseUrl(baseUrl);
  return `${base}/api/v1${path}`;
}

function defaultWinTokenBaseUrl(): string {
  const configured = import.meta.env.VITE_WINTOKEN_DEFAULT_BASE_URL?.trim();
  if (configured) {
    return configured;
  }
  return import.meta.env.DEV ? "http://localhost:3000" : "";
}

function wintokenAuthRedirectUri(): string {
  return import.meta.env.DEV
    ? "ccswitch-dev://wintoken-auth"
    : "ccswitch://wintoken-auth";
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256Base64Url(value: string): Promise<string> {
  const input = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", input);
  const bytes = new Uint8Array(digest);
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function request<T>(
  baseUrl: string,
  path: string,
  options: RequestInit & { token?: string } = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }

  const url = apiUrl(baseUrl, path);
  const response = await requestViaTauri(url, {
    ...options,
    headers,
  });

  let payload: unknown;
  const text = await response.text();
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = text;
    }
  }

  if (!response.ok) {
    const message = formatHttpErrorMessage(response, payload);
    throw new Error(message || `HTTP ${response.status}`);
  }

  if (payload && typeof payload === "object" && "code" in payload) {
    const envelope = payload as ApiEnvelope<T>;
    if (envelope.code !== 0) {
      throw new Error(envelope.message || "WinToken 请求失败");
    }
    return envelope.data as T;
  }

  return payload as T;
}

function formatHttpErrorMessage(
  response: Pick<Response, "status" | "statusText">,
  payload: unknown,
): string {
  if (typeof payload === "object" && payload && "message" in payload) {
    return String((payload as { message?: unknown }).message);
  }

  if (typeof payload === "string") {
    const text = payload.trim();
    if (
      response.status === 403 &&
      (text.includes("<title>Just a moment...</title>") ||
        text.includes("cf-browser-verification") ||
        text.includes("challenge-platform"))
    ) {
      return "WinToken 登录被 Cloudflare 挑战拦截：桌面端后端请求无法通过生产站的人机校验。需要改为网页登录授权回调，或在 WinToken 侧提供 CC Switch 专用授权入口。";
    }
    if (response.status === 403 && text.toLowerCase() === "forbidden") {
      return "WinToken 返回 forbidden：请求可能没有经过正确的生产入口，或被生产入口拦截。请确认 WinToken 服务地址填写正确，且本机 DNS/代理没有直连源站。";
    }
    return text || response.statusText;
  }

  return response.statusText;
}

async function requestViaTauri(
  url: string,
  options: RequestInit,
): Promise<Pick<Response, "ok" | "status" | "statusText" | "text">> {
  if (!isTauriRuntime()) {
    try {
      return await fetch(url, options);
    } catch (fetchError) {
      throw new Error(describeNetworkError(fetchError));
    }
  }

  const headers = new Headers(options.headers);
  const headerRecord: Record<string, string> = {};
  headers.forEach((value, key) => {
    headerRecord[key] = value;
  });

  try {
    const result = await invoke<TauriWinTokenResponse>("wintoken_request", {
      request: {
        url,
        method: options.method || "GET",
        headers: headerRecord,
        body: typeof options.body === "string" ? options.body : undefined,
      },
    });
    return {
      ok: result.status >= 200 && result.status < 300,
      status: result.status,
      statusText: result.statusText,
      text: async () => result.body,
    };
  } catch (error) {
    if (isTauriUnavailable(error)) {
      try {
        return await fetch(url, options);
      } catch (fetchError) {
        throw new Error(describeNetworkError(fetchError));
      }
    }
    throw new Error(describeNetworkError(error));
  }
}

function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    Boolean(
      (window as Window & { __TAURI_INTERNALS__?: unknown })
        .__TAURI_INTERNALS__,
    )
  );
}

function isTauriUnavailable(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return (
    message.includes("__TAURI_INTERNALS__") ||
    message.includes("not found") ||
    message.includes("not implemented") ||
    message.includes("ipc")
  );
}

function describeNetworkError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  if (message === "Failed to fetch" || message.includes("Failed to fetch")) {
    return "WinToken 请求失败：浏览器直连被网络或跨域策略拦截。请使用 CC Switch 桌面调试版，或检查服务地址是否可访问。";
  }
  return message || "WinToken 请求失败";
}

export function loadWinTokenSession(): WinTokenStoredSession | null {
  try {
    const raw = localStorage.getItem(WINTOKEN_SESSION_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as WinTokenStoredSession) : null;
  } catch {
    return null;
  }
}

export function saveWinTokenSession(session: WinTokenStoredSession): void {
  localStorage.setItem(WINTOKEN_SESSION_STORAGE_KEY, JSON.stringify(session));
}

export function clearWinTokenSession(): void {
  localStorage.removeItem(WINTOKEN_SESSION_STORAGE_KEY);
}

export function getApiKeyValue(apiKey: WinTokenApiKey): string {
  return (apiKey.key || apiKey.api_key || "").trim();
}

export const winTokenApi = {
  normalizeBaseUrl,
  defaultBaseUrl: defaultWinTokenBaseUrl,
  authRedirectUri: wintokenAuthRedirectUri,

  async createPKCE(): Promise<WinTokenPKCE> {
    const codeVerifier = randomBase64Url(32);
    return {
      state: randomBase64Url(24),
      codeVerifier,
      codeChallenge: await sha256Base64Url(codeVerifier),
    };
  },

  buildAuthorizeUrl(
    baseUrl: string,
    pkce: WinTokenPKCE,
    redirectUri = wintokenAuthRedirectUri(),
  ): string {
    const url = new URL("/cc-switch/authorize", normalizeBaseUrl(baseUrl));
    url.searchParams.set("state", pkce.state);
    url.searchParams.set("redirect_uri", redirectUri);
    url.searchParams.set("code_challenge", pkce.codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    return url.toString();
  },

  async exchangeAuthCode(
    baseUrl: string,
    code: string,
    state: string,
    codeVerifier: string,
  ): Promise<WinTokenCCSwitchExchangeResponse> {
    return request(baseUrl, "/cc-switch/auth/exchange", {
      method: "POST",
      body: JSON.stringify({
        code,
        state,
        code_verifier: codeVerifier,
      }),
    });
  },

  async listCCSwitchKeys(
    baseUrl: string,
    token: string,
  ): Promise<WinTokenKeyListResponse> {
    return request(baseUrl, "/cc-switch/api-keys", {
      method: "GET",
      token,
    });
  },

  async createCCSwitchKey(
    baseUrl: string,
    token: string,
    name: string,
    groupId?: number | null,
  ): Promise<WinTokenApiKey> {
    return request(baseUrl, "/cc-switch/api-keys", {
      method: "POST",
      token,
      body: JSON.stringify({
        name,
        ...(groupId ? { group_id: groupId } : {}),
      }),
    });
  },

  async updateCCSwitchKey(
    baseUrl: string,
    token: string,
    keyId: number,
    groupId: number | null,
  ): Promise<WinTokenApiKey> {
    return request(baseUrl, `/cc-switch/api-keys/${keyId}`, {
      method: "PUT",
      token,
      body: JSON.stringify({ group_id: groupId ?? 0 }),
    });
  },

  async listCCSwitchGroups(
    baseUrl: string,
    token: string,
  ): Promise<WinTokenGroup[]> {
    return request(baseUrl, "/cc-switch/groups", {
      method: "GET",
      token,
    });
  },

  async login(
    baseUrl: string,
    email: string,
    password: string,
  ): Promise<WinTokenAuthResponse | WinTokenTotpResponse> {
    return request(baseUrl, "/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
  },

  async login2FA(
    baseUrl: string,
    tempToken: string,
    code: string,
  ): Promise<WinTokenAuthResponse> {
    return request(baseUrl, "/auth/login/2fa", {
      method: "POST",
      body: JSON.stringify({ temp_token: tempToken, totp_code: code }),
    });
  },

  async refresh(
    baseUrl: string,
    refreshToken: string,
  ): Promise<WinTokenAuthResponse> {
    return request(baseUrl, "/auth/refresh", {
      method: "POST",
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
  },

  async me(
    baseUrl: string,
    token: string,
  ): Promise<{ user?: WinTokenAuthUser } | WinTokenAuthUser> {
    return request(baseUrl, "/auth/me", { method: "GET", token });
  },

  async listKeys(
    baseUrl: string,
    token: string,
  ): Promise<WinTokenKeyListResponse> {
    return request(baseUrl, "/api-keys?page=1&page_size=100&status=active", {
      method: "GET",
      token,
    });
  },

  async createKey(
    baseUrl: string,
    token: string,
    name: string,
  ): Promise<WinTokenApiKey> {
    return request(baseUrl, "/api-keys", {
      method: "POST",
      token,
      body: JSON.stringify({ name }),
    });
  },
};

export function createWinTokenProvider(
  appId: AppId,
  baseUrl: string,
  apiKey: string,
): Omit<Provider, "id"> | null {
  const normalizedBaseUrl = normalizeBaseUrl(baseUrl);
  const endpoint = `${normalizedBaseUrl}/v1`;
  const common = {
    name: "WinToken",
    websiteUrl: normalizedBaseUrl,
    category: "aggregator" as const,
    icon: "key",
    iconColor: "#0EA5E9",
    notes: "Created from WinToken account integration.",
    meta: {
      custom_endpoints: {
        [endpoint]: {
          url: endpoint,
          addedAt: Date.now(),
        },
      },
      source: "wintoken",
    } as Provider["meta"] & { source?: string },
  };

  if (appId === "claude" || appId === "claude-desktop") {
    return {
      ...common,
      settingsConfig: {
        env: {
          ANTHROPIC_BASE_URL: normalizedBaseUrl,
          ANTHROPIC_AUTH_TOKEN: apiKey,
        },
      },
    };
  }

  if (appId === "codex") {
    return {
      ...common,
      settingsConfig: {
        auth: generateThirdPartyAuth(apiKey),
        config: generateThirdPartyConfig("wintoken", endpoint, "gpt-5.5"),
      },
      meta: {
        ...common.meta,
        apiFormat: "openai_responses",
      },
    };
  }

  if (appId === "gemini") {
    return {
      ...common,
      settingsConfig: {
        env: {
          GOOGLE_GEMINI_BASE_URL: normalizedBaseUrl,
          GEMINI_API_KEY: apiKey,
          GEMINI_MODEL: "gemini-3.5-flash",
        },
      },
    };
  }

  return null;
}
