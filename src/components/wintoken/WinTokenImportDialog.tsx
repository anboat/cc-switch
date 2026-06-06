import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { useTranslation } from "react-i18next";
import { ExternalLink, KeyRound, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";
import type { Provider } from "@/types";
import type { AppId } from "@/lib/api";
import { settingsApi } from "@/lib/api/settings";
import {
  clearWinTokenSession,
  createWinTokenProvider,
  getApiKeyValue,
  loadWinTokenSession,
  saveWinTokenSession,
  winTokenApi,
  type WinTokenApiKey,
  type WinTokenAuthCallback,
  type WinTokenGroup,
  type WinTokenPKCE,
  type WinTokenStoredSession,
} from "@/lib/api/wintoken";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

interface WinTokenImportDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  appId: AppId;
  onAddProvider: (provider: Omit<Provider, "id">) => Promise<Provider | void>;
  onSwitchProvider: (provider: Provider) => Promise<void> | void;
}

const NO_GROUP_VALUE = "__none__";
const BASE_URL_PLACEHOLDER = "https://example.com";

function groupValue(groupId?: number | null): string {
  return groupId ? String(groupId) : NO_GROUP_VALUE;
}

function parseGroupValue(value: string): number | null {
  return value === NO_GROUP_VALUE ? null : Number(value);
}

function buildSession(
  baseUrl: string,
  response: {
    access_token: string;
    expires_in?: number;
    user?: WinTokenStoredSession["user"];
  },
): WinTokenStoredSession {
  return {
    baseUrl: winTokenApi.normalizeBaseUrl(baseUrl),
    accessToken: response.access_token,
    expiresAt: response.expires_in
      ? Date.now() + response.expires_in * 1000
      : undefined,
    user: response.user,
  };
}

export function WinTokenImportDialog({
  open,
  onOpenChange,
  appId,
  onAddProvider,
  onSwitchProvider,
}: WinTokenImportDialogProps) {
  const { t } = useTranslation();
  const [baseUrl, setBaseUrl] = useState("");
  const [session, setSession] = useState<WinTokenStoredSession | null>(null);
  const [availableKeys, setAvailableKeys] = useState<WinTokenApiKey[]>([]);
  const [availableGroups, setAvailableGroups] = useState<WinTokenGroup[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [selectedGroupId, setSelectedGroupId] = useState(NO_GROUP_VALUE);
  const [apiKeyName, setApiKeyName] = useState("CC Switch");
  const [isAuthorizing, setIsAuthorizing] = useState(false);
  const [isWaitingCallback, setIsWaitingCallback] = useState(false);
  const [isLoadingKeys, setIsLoadingKeys] = useState(false);
  const [isCreating, setIsCreating] = useState(false);
  const [isUsingExisting, setIsUsingExisting] = useState(false);
  const pendingPKCE = useRef<WinTokenPKCE | null>(null);

  const supported = useMemo(
    () =>
      appId === "claude" ||
      appId === "claude-desktop" ||
      appId === "codex" ||
      appId === "gemini",
    [appId],
  );
  const selectedKey = useMemo(
    () => availableKeys.find((key) => String(key.id) === selectedKeyId),
    [availableKeys, selectedKeyId],
  );
  const groupNameById = useMemo(
    () => new Map(availableGroups.map((group) => [group.id, group.name])),
    [availableGroups],
  );

  useEffect(() => {
    if (!open) return;

    const saved = loadWinTokenSession();
    if (saved) {
      setSession(saved);
      setBaseUrl(saved.baseUrl);
    } else {
      setBaseUrl((current) => current || winTokenApi.defaultBaseUrl());
    }
    const deviceSuffix =
      typeof navigator !== "undefined" && navigator.platform
        ? ` - ${navigator.platform}`
        : "";
    setApiKeyName(`CC Switch${deviceSuffix}`);
  }, [open]);

  const loadKeys = async (current: WinTokenStoredSession) => {
    setIsLoadingKeys(true);
    try {
      const [result, groups] = await Promise.all([
        winTokenApi.listCCSwitchKeys(current.baseUrl, current.accessToken),
        winTokenApi.listCCSwitchGroups(current.baseUrl, current.accessToken),
      ]);
      const keys = result.items.filter((key) => Boolean(getApiKeyValue(key)));
      setAvailableKeys(keys);
      setAvailableGroups(groups);
      setSelectedKeyId((previous) =>
        previous && keys.some((key) => String(key.id) === previous)
          ? previous
          : keys[0]
            ? String(keys[0].id)
            : "",
      );
    } catch (error) {
      setAvailableKeys([]);
      setAvailableGroups([]);
      setSelectedKeyId("");
      setSelectedGroupId(NO_GROUP_VALUE);
      toast.error(
        error instanceof Error
          ? error.message
          : t("wintoken.loadKeysFailed", {
              defaultValue: "拉取 WinToken 密钥失败",
            }),
      );
    } finally {
      setIsLoadingKeys(false);
    }
  };

  useEffect(() => {
    if (!open || !session) return;
    void loadKeys(session);
  }, [open, session?.baseUrl, session?.accessToken]);

  useEffect(() => {
    if (!selectedKeyId) return;
    setSelectedGroupId(groupValue(selectedKey?.group_id));
  }, [selectedKeyId, selectedKey?.group_id]);

  useEffect(() => {
    if (!open) return;

    const unlisten = listen<WinTokenAuthCallback>(
      "wintoken-auth-callback",
      async (event) => {
        const payload = event.payload;
        if (payload.error) {
          setIsWaitingCallback(false);
          toast.error(payload.error);
          return;
        }

        const pkce = pendingPKCE.current;
        if (!pkce || payload.state !== pkce.state) {
          setIsWaitingCallback(false);
          toast.error(
            t("wintoken.stateMismatch", {
              defaultValue: "WinToken 授权状态不匹配，请重新授权",
            }),
          );
          return;
        }
        if (!payload.code) {
          setIsWaitingCallback(false);
          toast.error(
            t("wintoken.missingCode", {
              defaultValue: "WinToken 授权回调缺少 code",
            }),
          );
          return;
        }

        const callbackBaseUrl = payload.baseUrl || baseUrl;
        try {
          const exchange = await winTokenApi.exchangeAuthCode(
            callbackBaseUrl,
            payload.code,
            pkce.state,
            pkce.codeVerifier,
          );
          const nextSession = buildSession(callbackBaseUrl, exchange);
          saveWinTokenSession(nextSession);
          setBaseUrl(nextSession.baseUrl);
          setSession(nextSession);
          pendingPKCE.current = null;
          toast.success(
            t("wintoken.loginSuccess", {
              defaultValue: "WinToken 授权成功",
            }),
          );
          void loadKeys(nextSession);
        } catch (error) {
          toast.error(
            error instanceof Error
              ? error.message
              : t("wintoken.loginFailed", {
                  defaultValue: "WinToken 授权失败",
                }),
          );
        } finally {
          setIsWaitingCallback(false);
        }
      },
    );

    return () => {
      unlisten.then((fn) => fn());
    };
  }, [open, baseUrl, t]);

  const handleLogout = () => {
    clearWinTokenSession();
    pendingPKCE.current = null;
    setSession(null);
    setAvailableKeys([]);
    setAvailableGroups([]);
    setSelectedKeyId("");
    setSelectedGroupId(NO_GROUP_VALUE);
    setIsWaitingCallback(false);
  };

  const handleAuthorize = async () => {
    setIsAuthorizing(true);
    try {
      const pkce = await winTokenApi.createPKCE();
      pendingPKCE.current = pkce;
      const authorizeUrl = winTokenApi.buildAuthorizeUrl(baseUrl, pkce);
      await settingsApi.openExternal(authorizeUrl);
      setIsWaitingCallback(true);
      toast.info(
        t("wintoken.waitBrowser", {
          defaultValue: "请在浏览器中完成 WinToken 授权",
        }),
      );
    } catch (error) {
      pendingPKCE.current = null;
      toast.error(
        error instanceof Error
          ? error.message
          : t("wintoken.loginFailed", {
              defaultValue: "WinToken 授权失败",
            }),
      );
    } finally {
      setIsAuthorizing(false);
    }
  };

  const addAndSwitchProvider = async (
    providerBaseUrl: string,
    apiKey: string,
  ) => {
    const provider = createWinTokenProvider(appId, providerBaseUrl, apiKey);
    if (!provider) {
      throw new Error(
        t("wintoken.unsupportedApp", {
          defaultValue: "当前应用暂不支持 WinToken 一键配置",
        }),
      );
    }

    const created = await onAddProvider(provider);
    if (created) {
      await onSwitchProvider(created);
    }

    toast.success(
      t("wintoken.providerReady", {
        defaultValue: "WinToken 供应商已创建并启用",
      }),
    );
    onOpenChange(false);
  };

  const handleUseExistingProvider = async () => {
    if (!session) return;
    if (!selectedKey) return;

    setIsUsingExisting(true);
    try {
      const nextGroupId = parseGroupValue(selectedGroupId);
      if ((selectedKey.group_id ?? null) !== nextGroupId) {
        await winTokenApi.updateCCSwitchKey(
          session.baseUrl,
          session.accessToken,
          selectedKey.id,
          nextGroupId,
        );
      }

      const apiKey = getApiKeyValue(selectedKey);
      if (!apiKey) {
        throw new Error(
          t("wintoken.keyHidden", {
            defaultValue: "服务端没有返回完整密钥，无法自动配置。",
          }),
        );
      }

      await addAndSwitchProvider(session.baseUrl, apiKey);
    } catch (error) {
      toast.error(
        error instanceof Error
          ? error.message
          : t("wintoken.createFailed", {
              defaultValue: "创建 WinToken 供应商失败",
            }),
      );
    } finally {
      setIsUsingExisting(false);
    }
  };

  const handleCreateProvider = async () => {
    if (!session) return;

    setIsCreating(true);
    try {
      const key = await winTokenApi.createCCSwitchKey(
        session.baseUrl,
        session.accessToken,
        apiKeyName.trim() || "CC Switch",
        parseGroupValue(selectedGroupId),
      );
      const apiKey = getApiKeyValue(key);
      if (!apiKey) {
        throw new Error(
          t("wintoken.keyHidden", {
            defaultValue: "服务端没有返回完整密钥，无法自动配置。",
          }),
        );
      }

      await addAndSwitchProvider(session.baseUrl, apiKey);
    } catch (error) {
      toast.error(
        error instanceof Error
          ? error.message
          : t("wintoken.createFailed", {
              defaultValue: "创建 WinToken 供应商失败",
            }),
      );
    } finally {
      setIsCreating(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {t("wintoken.title", { defaultValue: "WinToken 一键配置" })}
          </DialogTitle>
          <DialogDescription>
            {t("wintoken.description", {
              defaultValue:
                "通过浏览器授权 WinToken，然后在 CC Switch 中选择已有密钥或创建新密钥。",
            })}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-5 px-6 py-5 overflow-y-auto">
          {!supported && (
            <Alert>
              <AlertDescription>
                {t("wintoken.unsupportedHint", {
                  defaultValue:
                    "MVP 版本暂只支持 Claude、Claude Desktop、Codex 和 Gemini。",
                })}
              </AlertDescription>
            </Alert>
          )}

          <div className="space-y-2">
            <Label htmlFor="wintoken-base-url">
              {t("wintoken.baseUrl", { defaultValue: "WinToken 服务地址" })}
            </Label>
            <Input
              id="wintoken-base-url"
              value={baseUrl}
              disabled={Boolean(session) || isWaitingCallback}
              placeholder={winTokenApi.defaultBaseUrl() || BASE_URL_PLACEHOLDER}
              onChange={(event) => setBaseUrl(event.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              {t("wintoken.baseUrlHint", {
                defaultValue:
                  "填写 WinToken 站点首页地址即可，不需要手动添加 /v1；模型接口会在配置时自动使用 /v1。",
              })}
            </p>
          </div>

          {session ? (
            <div className="flex items-center justify-between rounded-md border border-border-default bg-muted/20 px-3 py-2">
              <div className="min-w-0">
                <div className="truncate text-sm font-medium">
                  {session.user?.email ||
                    session.user?.username ||
                    t("wintoken.authorized", { defaultValue: "已授权" })}
                </div>
                <div className="truncate text-xs text-muted-foreground">
                  {session.baseUrl}
                </div>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={handleLogout}
                title={t("common.logout", { defaultValue: "退出授权" })}
              >
                <Trash2 className="h-4 w-4" />
              </Button>
            </div>
          ) : (
            <Alert>
              <AlertDescription>
                {isWaitingCallback
                  ? t("wintoken.waitingCallback", {
                      defaultValue: "正在等待浏览器授权回调...",
                    })
                  : t("wintoken.browserAuthHint", {
                      defaultValue:
                        "点击网页登录后，会在浏览器中打开 WinToken。登录并授权后会自动回到 CC Switch。",
                    })}
              </AlertDescription>
            </Alert>
          )}

          {session && (
            <>
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="wintoken-existing-key">
                    {t("wintoken.existingKey", {
                      defaultValue: "已有密钥",
                    })}
                  </Label>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => void loadKeys(session)}
                    disabled={isLoadingKeys}
                    title={t("common.refresh", { defaultValue: "刷新" })}
                  >
                    {isLoadingKeys ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                      <RefreshCw className="h-4 w-4" />
                    )}
                  </Button>
                </div>
                <Select
                  value={selectedKeyId}
                  onValueChange={setSelectedKeyId}
                  disabled={isLoadingKeys || availableKeys.length === 0}
                >
                  <SelectTrigger id="wintoken-existing-key">
                    <SelectValue
                      placeholder={
                        isLoadingKeys
                          ? t("common.refreshing", {
                              defaultValue: "刷新中...",
                            })
                          : t("wintoken.noKeys", {
                              defaultValue: "暂无可用密钥",
                            })
                      }
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {availableKeys.map((key) => (
                      <SelectItem key={key.id} value={String(key.id)}>
                        {key.name || `#${key.id}`}
                        {key.group_id
                          ? ` · ${key.group?.name || groupNameById.get(key.group_id) || `#${key.group_id}`}`
                          : ""}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label htmlFor="wintoken-key-group">
                  {t("wintoken.keyGroup", { defaultValue: "密钥分组" })}
                </Label>
                <Select
                  value={selectedGroupId}
                  onValueChange={setSelectedGroupId}
                  disabled={isLoadingKeys}
                >
                  <SelectTrigger id="wintoken-key-group">
                    <SelectValue
                      placeholder={t("wintoken.noGroup", {
                        defaultValue: "不指定分组",
                      })}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={NO_GROUP_VALUE}>
                      {t("wintoken.noGroup", {
                        defaultValue: "不指定分组",
                      })}
                    </SelectItem>
                    {availableGroups.map((group) => (
                      <SelectItem key={group.id} value={String(group.id)}>
                        {group.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label htmlFor="wintoken-key-name">
                  {t("wintoken.keyName", { defaultValue: "新密钥名称" })}
                </Label>
                <Input
                  id="wintoken-key-name"
                  value={apiKeyName}
                  onChange={(event) => setApiKeyName(event.target.value)}
                />
              </div>
            </>
          )}
        </div>

        <DialogFooter>
          <Button
            variant="ghost"
            onClick={() => onOpenChange(false)}
            disabled={isAuthorizing || isCreating || isUsingExisting}
          >
            {t("common.cancel", { defaultValue: "取消" })}
          </Button>
          {session ? (
            <>
              <Button
                variant="outline"
                onClick={() => void handleUseExistingProvider()}
                disabled={
                  !supported || isUsingExisting || isCreating || !selectedKeyId
                }
              >
                {isUsingExisting ? (
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                ) : (
                  <KeyRound className="mr-2 h-4 w-4" />
                )}
                {t("wintoken.useExisting", {
                  defaultValue: "使用已有密钥",
                })}
              </Button>
              <Button
                onClick={() => void handleCreateProvider()}
                disabled={!supported || isCreating || isUsingExisting}
              >
                {isCreating ? (
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                ) : (
                  <KeyRound className="mr-2 h-4 w-4" />
                )}
                {t("wintoken.createAndUse", {
                  defaultValue: "创建密钥并启用",
                })}
              </Button>
            </>
          ) : (
            <Button
              onClick={() => void handleAuthorize()}
              disabled={
                isAuthorizing ||
                isWaitingCallback ||
                !supported ||
                !baseUrl.trim()
              }
            >
              {isAuthorizing ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <ExternalLink className="mr-2 h-4 w-4" />
              )}
              {t("wintoken.browserLogin", {
                defaultValue: "网页登录 WinToken",
              })}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
