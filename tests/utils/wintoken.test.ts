import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createWinTokenProvider,
  getApiKeyValue,
  winTokenApi,
} from "@/lib/api/wintoken";

describe("WinToken integration helpers", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function jsonResponse(data: unknown) {
    return {
      ok: true,
      text: async () => JSON.stringify({ code: 0, message: "success", data }),
    };
  }

  it("normalizes service URLs", () => {
    expect(winTokenApi.normalizeBaseUrl("example.com/")).toBe(
      "https://example.com",
    );
    expect(winTokenApi.normalizeBaseUrl("http://localhost:8080///")).toBe(
      "http://localhost:8080",
    );
    expect(
      winTokenApi.normalizeBaseUrl("https://wintoken.example.com/login"),
    ).toBe("https://wintoken.example.com");
  });

  it("logs in through the WinToken auth endpoint", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        access_token: "access-token",
        refresh_token: "refresh-token",
        expires_in: 3600,
        user: { id: 1, email: "user@example.com" },
      }),
    );

    const result = await winTokenApi.login(
      "token.example.com/",
      "user@example.com",
      "password",
    );
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;

    expect(fetchMock).toHaveBeenCalledWith(
      "https://token.example.com/api/v1/auth/login",
      expect.objectContaining({ method: "POST" }),
    );
    expect(JSON.parse(request.body as string)).toEqual({
      email: "user@example.com",
      password: "password",
    });
    expect(result).toMatchObject({
      access_token: "access-token",
      refresh_token: "refresh-token",
    });
  });

  it("loads active WinToken keys with bearer auth", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        items: [{ id: 1, name: "CC Switch", key: "sk-wt" }],
        total: 1,
        page: 1,
        page_size: 100,
        pages: 1,
      }),
    );

    const result = await winTokenApi.listKeys(
      "https://token.example.com",
      "access-token",
    );
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;

    expect(fetchMock).toHaveBeenCalledWith(
      "https://token.example.com/api/v1/api-keys?page=1&page_size=100&status=active",
      expect.objectContaining({ method: "GET" }),
    );
    expect((request.headers as Headers).get("Authorization")).toBe(
      "Bearer access-token",
    );
    expect(result.items[0]).toMatchObject({ id: 1, key: "sk-wt" });
  });

  it("creates a WinToken key with bearer auth", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ id: 2, name: "CC Switch", key: "sk-created" }),
    );

    const result = await winTokenApi.createKey(
      "https://token.example.com",
      "access-token",
      "CC Switch",
    );
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;

    expect(fetchMock).toHaveBeenCalledWith(
      "https://token.example.com/api/v1/api-keys",
      expect.objectContaining({ method: "POST" }),
    );
    expect((request.headers as Headers).get("Authorization")).toBe(
      "Bearer access-token",
    );
    expect(JSON.parse(request.body as string)).toEqual({ name: "CC Switch" });
    expect(result.key).toBe("sk-created");
  });

  it("loads CC Switch scoped groups", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse([{ id: 10, name: "Pro", rate_multiplier: 1.2 }]),
    );

    const result = await winTokenApi.listCCSwitchGroups(
      "https://token.example.com",
      "scoped-token",
    );
    const request = fetchMock.mock.calls[0]?.[1] as RequestInit;

    expect(fetchMock).toHaveBeenCalledWith(
      "https://token.example.com/api/v1/cc-switch/groups",
      expect.objectContaining({ method: "GET" }),
    );
    expect((request.headers as Headers).get("Authorization")).toBe(
      "Bearer scoped-token",
    );
    expect(result[0]).toMatchObject({ id: 10, name: "Pro" });
  });

  it("creates and updates CC Switch scoped keys with group selection", async () => {
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({ id: 3, name: "CC Switch", key: "sk-group", group_id: 10 }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ id: 3, name: "CC Switch", key: "sk-group", group_id: null }),
      );

    await winTokenApi.createCCSwitchKey(
      "https://token.example.com",
      "scoped-token",
      "CC Switch",
      10,
    );
    await winTokenApi.updateCCSwitchKey(
      "https://token.example.com",
      "scoped-token",
      3,
      null,
    );

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "https://token.example.com/api/v1/cc-switch/api-keys",
      expect.objectContaining({ method: "POST" }),
    );
    expect(
      JSON.parse((fetchMock.mock.calls[0]?.[1] as RequestInit).body as string),
    ).toEqual({ name: "CC Switch", group_id: 10 });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "https://token.example.com/api/v1/cc-switch/api-keys/3",
      expect.objectContaining({ method: "PUT" }),
    );
    expect(
      JSON.parse((fetchMock.mock.calls[1]?.[1] as RequestInit).body as string),
    ).toEqual({ group_id: 0 });
  });

  it("builds the authorization URL with the dev callback scheme", () => {
    const url = new URL(
      winTokenApi.buildAuthorizeUrl("http://localhost:3000/login", {
        state: "state-1",
        codeVerifier: "verifier",
        codeChallenge: "challenge-1",
      }),
    );

    expect(url.origin).toBe("http://localhost:3000");
    expect(url.pathname).toBe("/cc-switch/authorize");
    expect(url.searchParams.get("state")).toBe("state-1");
    expect(url.searchParams.get("redirect_uri")).toBe(
      "ccswitch-dev://wintoken-auth",
    );
    expect(url.searchParams.get("code_challenge")).toBe("challenge-1");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  });

  it("shows a readable message when browser fetch is blocked", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));

    await expect(
      winTokenApi.login("https://token.example.com", "user@example.com", "pw"),
    ).rejects.toThrow("浏览器直连被网络或跨域策略拦截");
  });

  it("explains plain forbidden responses from the production entry", async () => {
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 403,
      statusText: "Forbidden",
      text: async () => "forbidden",
    });

    await expect(
      winTokenApi.login("https://wintoken.example.com", "user@example.com", "pw"),
    ).rejects.toThrow("WinToken 服务地址填写正确");
  });

  it("explains Cloudflare challenge pages from the production entry", async () => {
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 403,
      statusText: "Forbidden",
      text: async () =>
        "<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>",
    });

    await expect(
      winTokenApi.login("https://wintoken.example.com", "user@example.com", "pw"),
    ).rejects.toThrow("Cloudflare 挑战拦截");
  });

  it("builds Claude-compatible provider config", () => {
    const provider = createWinTokenProvider(
      "claude",
      "https://token.example.com/",
      "sk-wt",
    );

    expect(provider?.settingsConfig.env).toMatchObject({
      ANTHROPIC_BASE_URL: "https://token.example.com",
      ANTHROPIC_AUTH_TOKEN: "sk-wt",
    });
    expect(provider?.category).toBe("aggregator");
  });

  it("builds Codex provider config against the v1 gateway", () => {
    const provider = createWinTokenProvider(
      "codex",
      "https://token.example.com",
      "sk-wt",
    );

    expect(provider?.settingsConfig.auth).toEqual({ OPENAI_API_KEY: "sk-wt" });
    expect(provider?.settingsConfig.config).toContain(
      'base_url = "https://token.example.com/v1"',
    );
  });

  it("builds Gemini provider config and reads key aliases", () => {
    const provider = createWinTokenProvider(
      "gemini",
      "https://token.example.com",
      "sk-wt",
    );

    expect(provider?.settingsConfig.env).toMatchObject({
      GOOGLE_GEMINI_BASE_URL: "https://token.example.com",
      GEMINI_API_KEY: "sk-wt",
    });
    expect(getApiKeyValue({ id: 1, name: "key", api_key: "sk-alias" })).toBe(
      "sk-alias",
    );
  });
});
