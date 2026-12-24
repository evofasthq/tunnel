// The Settings window: Cloudflare connection, custom domain provisioning, and
// recovery entries for interrupted provisioning or deletion. State lives in
// Rust (`Tunnel`); TSX renders the snapshot and sends commands. The API token
// never passes through this screen: Connect Cloudflare opens the OS credential
// dialog in Rust.
import { appInfo, Clipboard, effect, openUrl, Scroll, signal, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { AlertDialog, Button, Input, Select, Switch } from "nsh/base";
import { Application, GlobalShortcut, Window } from "nsh/desktop";
import { Tunnel } from "tunnel-native";
import { applyTheme } from "./theme";
import type {
  IntegrationView,
  OperationView,
  ProfileView,
  ZoneView,
} from "tunnel-native";
import { AiErrorText, AuditList, formatDate, RenewalCard, runAiAction } from "./AI";

const state = await Tunnel.snapshot();

async function confirmDialog(
  title: string,
  description: string,
  confirmLabel: string,
  cancelLabel: string,
  destructive = false,
): Promise<boolean> {
  const { action } = await AlertDialog.show({
    title,
    description,
    actions: [
      { id: "cancel", label: cancelLabel, role: "cancel" },
      { id: "confirm", label: confirmLabel, role: destructive ? "destructive" : "default" },
    ],
  });
  return action === "confirm";
}

function RecoveryRow(props: { entry: () => OperationView }) {
  const entry = props.entry;
  return (
    <View class="gap-1 border-b border-border py-2.5 last:border-b-0">
      <View class="flex-row items-center justify-between gap-2">
        <Text class="text-sm text-foreground">
          {entry().kind === "delete"
            ? t("recovery.delete", { name: entry().displayName })
            : t("recovery.provision", { name: entry().displayName })}
        </Text>
        <Text class="text-xs text-amber-600 dark:text-amber-400">
          {entry().status === "needsAttention"
            ? t("recovery.statusNeedsAttention")
            : t("recovery.statusInProgress")}
        </Text>
      </View>
      <Text class="font-mono text-xs text-muted-foreground">{entry().hostname}</Text>
      <If when={entry().error}>
        {(message) => <Text class="text-xs text-muted-foreground">{message()}</Text>}
      </If>
      <View class="flex-row items-center gap-2 pt-1">
        <If when={entry().kind === "provision" && entry().status !== "needsAttention"}>
          <Button
            class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
            onPress={() => Tunnel.recoverOperation(entry().id)}
          >
            <Text class="text-xs text-primary-foreground">{t("recovery.recover")}</Text>
          </Button>
        </If>
        <If when={entry().status === "needsAttention" && entry().kind === "provision"}>
          <Button
            class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
            onPress={() => Tunnel.cleanupOperation(entry().id)}
          >
            <Text class="text-xs text-primary-foreground">{t("recovery.cleanup")}</Text>
          </Button>
        </If>
        <If when={entry().kind === "delete" && entry().status === "needsAttention"}>
          <Button
            class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
            onPress={() => Tunnel.cleanupOperation(entry().id)}
          >
            <Text class="text-xs text-primary-foreground">{t("recovery.cleanup")}</Text>
          </Button>
        </If>
        <Text class="text-xs text-muted-foreground">{formatDate(entry().createdAtMs)}</Text>
      </View>
    </View>
  );
}

function IntegrationRow(props: { integration: () => IntegrationView }) {
  const revoked = () => props.integration().status === "revoked";
  const scopeItems = () => [
    { value: "selectedApps", title: t("settingsAi.scopeSelected") },
    { value: "allEligible", title: t("settingsAi.scopeAll") },
  ];
  const revoke = async () => {
    const { action } = await AlertDialog.show({
      title: t("settingsAi.revokeTitle", { name: props.integration().name }),
      description: t("settingsAi.revokeBody"),
      actions: [
        { id: "cancel", label: t("settingsAi.revokeCancel"), role: "cancel" },
        { id: "revoke", label: t("settingsAi.revokeConfirm"), role: "destructive" },
      ],
    });
    if (action !== "revoke") return;
    runAiAction(() => Tunnel.revokeIntegration(props.integration().id));
  };
  return (
    <View class="gap-2 border-b border-border py-2.5 last:border-b-0">
      <View class="flex-row items-center justify-between gap-2">
        <View class="min-w-0 flex-1 gap-0.5">
          <Text class="text-sm text-foreground">{props.integration().name}</Text>
          <Text class="text-xs text-muted-foreground">
            {t("settingsAi.integrationCreated", {
              date: formatDate(props.integration().createdAtMs),
            })}
            {" · "}
            {t("settingsAi.lastActivity", {
              date: formatDate(props.integration().lastActivityAtMs),
            })}
            {props.integration().activeTunnels > 0
              ? ` · ${t("settingsAi.activeCount", { count: props.integration().activeTunnels })}`
              : ""}
          </Text>
        </View>
        <If
          when={!revoked()}
          else={
            <Text class="text-xs text-muted-foreground">
              {t("settingsAi.revoked")}
            </Text>
          }
        >
          <Button
            class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            onPress={() => void revoke()}
          >
            <Text class="text-xs text-destructive">{t("settingsAi.revoke")}</Text>
          </Button>
        </If>
      </View>
      <If when={!revoked()}>
        <View class="flex-row items-center gap-2">
          <Text class="w-16 text-xs text-muted-foreground">
            {t("settingsAi.scopeLabel")}
          </Text>
          <Select
            items={scopeItems()}
            value={props.integration().scope}
            onChange={({ value }) => {
              if (value) {
                runAiAction(() =>
                  Tunnel.setIntegrationScope(props.integration().id, value),
                );
              }
            }}
            accessibilityLabel={t("settingsAi.scopeLabel")}
            class="w-56 rounded-(--radius) border border-input px-3 py-1.5 text-foreground"
          />
        </View>
      </If>
      <If when={!revoked()}>
        <View class="gap-1">
          <Text class="text-xs text-muted-foreground">
            {t("settingsAi.allowedApps")}
          </Text>
          <If
            when={props.integration().allowedApps.length > 0}
            else={
              <Text class="text-xs text-muted-foreground">
                {t("settingsAi.allowedEmpty")}
              </Text>
            }
          >
            <View>
              <Each of={props.integration().allowedApps} key={(a) => a.target}>
                {(app) => (
                  <View class="flex-row items-center justify-between gap-2 py-1">
                    <Text class="min-w-0 flex-1 truncate font-mono text-xs text-foreground">
                      {app().target}
                      <Text class="text-muted-foreground">
                        {" · "}
                        {app().appName}
                      </Text>
                    </Text>
                    <Button
                      class="rounded-(--radius) px-2 py-1 active:bg-muted"
                      onPress={() =>
                        runAiAction(() =>
                          Tunnel.removeAllowedApp(
                            props.integration().id,
                            app().target,
                          ),
                        )
                      }
                    >
                      <Text class="text-xs text-muted-foreground">
                        {t("settingsAi.removeApp")}
                      </Text>
                    </Button>
                  </View>
                )}
              </Each>
            </View>
          </If>
        </View>
      </If>
    </View>
  );
}

/// MCP client configuration text for the picked client. Only the absolute
/// bridge path is substituted; nothing is written to any client config file.
function connectSnippet(client: string, path: string): string {
  if (client === "claudeCode") {
    return `claude mcp add --scope user evofast-tunnel -- "${path}"`;
  }
  return JSON.stringify(
    {
      mcpServers: {
        "evofast-tunnel": {
          command: path,
          args: [],
        },
      },
    },
    null,
    2,
  );
}

const settingsState = await Tunnel.snapshot();

export function Settings() {
  const zone = signal<string | null>(null);
  const sub = signal("");
  const name = signal("");
  const target = signal("");
  const localError = signal("");
  const connecting = signal(false);
  const client = signal("claudeCode");
  const copied = signal(false);
  const generalError = signal("");
  const shortcutInput = signal("");
  const shortcutError = signal("");
  const launchBusy = signal(false);
  const updateMessage = signal("");
  const updateBusy = signal(false);
  const updateStarted = signal(0);
  const privacyNotice = signal("");
  const diagnosticsCopied = signal(false);
  const previewOpen = signal(false);

  const applyLaunchAtLogin = async (enabled: boolean) => {
    generalError.set("");
    launchBusy.set(true);
    try {
      await Application.setLaunchAtLogin(enabled);
      Tunnel.setLaunchAtLogin(enabled);
    } catch {
      generalError.set(t("general.launchUnsupported"));
    } finally {
      launchBusy.set(false);
    }
  };

  const applyShortcut = async () => {
    generalError.set("");
    shortcutError.set("");
    const wanted = shortcutInput().trim().toLowerCase();
    if (!wanted) {
      const current = settingsState().general.globalShortcut;
      if (current) GlobalShortcut.unregister(current);
      Tunnel.setGlobalShortcut(null);
      return;
    }
    const ok = await GlobalShortcut.register(wanted, () => {
      const w = Window.get("main");
      w?.show();
      w?.focus();
    });
    if (!ok) {
      shortcutError.set(t("general.shortcutConflict"));
      return;
    }
    const current = settingsState().general.globalShortcut;
    if (current && current !== wanted) GlobalShortcut.unregister(current);
    Tunnel.setGlobalShortcut(wanted);
    shortcutInput.set("");
  };

  const clearShortcut = () => {
    const current = settingsState().general.globalShortcut;
    if (current) GlobalShortcut.unregister(current);
    Tunnel.setGlobalShortcut(null);
    shortcutError.set("");
  };

  const checkUpdates = () => {
    updateMessage.set("");
    updateBusy.set(true);
    updateStarted.set(Date.now());
    Tunnel.checkForUpdate(appInfo().version ?? "0.0.0");
  };

  // The core runs the check on a worker thread; show its outcome when the
  // snapshot changes (version found, up to date, or error).
  effect(() => {
    if (!updateBusy()) return;
    const diagnostics = settingsState().diagnostics;
    if (diagnostics.updateAvailableVersion) {
      updateMessage.set(
        t("diagnostics.updateFound", {
          version: diagnostics.updateAvailableVersion,
        }),
      );
      updateBusy.set(false);
    } else if (diagnostics.updateError) {
      updateMessage.set(t("diagnostics.updateFailed"));
      updateBusy.set(false);
    } else if (diagnostics.lastUpdateCheckMs >= updateStarted()) {
      updateMessage.set(t("diagnostics.upToDate"));
      updateBusy.set(false);
    }
  });

  const previewDiagnostics = () => {
    diagnosticsCopied.set(false);
    Tunnel.prepareDiagnostics(appInfo().version ?? "0.0.0");
    previewOpen.set(true);
  };

  const copyDiagnostics = async () => {
    const text = settingsState().diagnostics.diagnosticsPreview;
    if (!text) return;
    const result = await Clipboard.writeText(text);
    if (result === "failed") return;
    diagnosticsCopied.set(true);
    setTimeout(() => diagnosticsCopied.set(false), 1500);
  };

  const closePreview = () => {
    previewOpen.set(false);
    Tunnel.clearDiagnosticsPreview();
  };

  const clearLogs = async () => {
    const ok = await confirmDialog(
      t("privacy.clearLogsTitle"),
      t("privacy.clearLogsBody"),
      t("privacy.clearLogsConfirm"),
      t("privacy.clearLogsCancel"),
      true,
    );
    if (!ok) return;
    Tunnel.clearConnectorLogs();
    privacyNotice.set(t("privacy.logsCleared"));
  };

  const restoreEngine = async () => {
    const ok = await confirmDialog(
      t("diagnostics.restoreTitle"),
      t("diagnostics.restoreBody"),
      t("diagnostics.restoreConfirm"),
      t("settings.close"),
      true,
    );
    if (!ok) return;
    Tunnel.restoreBundledEngine();
  };

  const resetLocal = async () => {
    const ok = await confirmDialog(
      t("privacy.resetTitle"),
      t("privacy.resetBody"),
      t("privacy.resetConfirm"),
      t("privacy.resetCancel"),
      true,
    );
    if (!ok) return;
    privacyNotice.set("");
    // Reset must clear OS registrations before wiping local preferences.
    try {
      await Application.setLaunchAtLogin(false);
    } catch {
      // The OS entry may not exist; continue with the local reset.
    }
    const current = settingsState().general.globalShortcut;
    if (current) GlobalShortcut.unregister(current);
    try {
      const message = Tunnel.resetLocalData();
      privacyNotice.set(message);
      launchBusy.set(false);
    } catch (e) {
      privacyNotice.set(e instanceof Error ? e.message : String(e));
    }
  };

  const profileItems = () =>
    settingsState().profiles.filter(
      (p: ProfileView) => p.kind === "quick" && p.emailRestricted,
    );

  const reenterEmails = async (profile: ProfileView) => {
    const { action, value } = await AlertDialog.show({
      title: t("profiles.reenterTitle", { name: profile.name }),
      description: t("profiles.reenterBody"),
      actions: [
        { id: "cancel", label: t("privacy.resetCancel"), role: "cancel" },
        { id: "save", label: t("profiles.reenterConfirm"), role: "default" },
      ],
    });
    if (action !== "save" || !value || !value.trim()) return;
    try {
      Tunnel.setProfileEmails(profile.id, value);
      localError.set("");
    } catch (e) {
      localError.set(e instanceof Error ? e.message : String(e));
    }
  };

  const clientItems = () => [
    { value: "claudeCode", title: t("settingsAi.clientClaudeCode") },
    { value: "cursor", title: t("settingsAi.clientCursor") },
    { value: "claudeDesktop", title: t("settingsAi.clientClaudeDesktop") },
    { value: "generic", title: t("settingsAi.clientGeneric") },
  ];

  const snippet = () => {
    const path = settingsState().bridge.path;
    return path ? connectSnippet(client(), path) : null;
  };

  const copySnippet = async () => {
    const text = snippet();
    if (!text) return;
    const result = await Clipboard.writeText(text);
    if (result === "failed") return;
    copied.set(true);
    setTimeout(() => copied.set(false), 1500);
  };

  const toggleAi = (enabled: boolean) => {
    if (enabled) {
      const management = settingsState().ai.management;
      if (management === "paused") {
        Tunnel.resumeAi();
      } else {
        Tunnel.setAiManagement(true);
      }
    } else {
      Tunnel.setAiManagement(false);
    }
  };

  const zoneItems = () =>
    settingsState().cloudflare.zones.map((z: ZoneView) => ({
      value: z.id,
      title: z.name,
    }));

  const hostnamePreview = () => {
    const chosen = settingsState().cloudflare.zones.find((z) => z.id === zone());
    const label = sub().trim().toLowerCase();
    if (!chosen || !label) return "";
    return t("settings.hostnamePreview", { hostname: `${label}.${chosen.name}` });
  };

  const connect = () => {
    localError.set("");
    Tunnel.connectCloudflare();
  };

  const disconnect = async () => {
    localError.set("");
    const ok = await confirmDialog(
      t("settings.disconnectTitle"),
      t("settings.disconnectBody"),
      t("settings.disconnectConfirm"),
      t("settings.disconnectCancel"),
      true,
    );
    if (!ok) return;
    try {
      Tunnel.disconnectCloudflare();
    } catch (e) {
      localError.set(e instanceof Error ? e.message : String(e));
    }
  };

  const createDomain = () => {
    localError.set("");
    const chosenZone = zone();
    if (!chosenZone) {
      localError.set(t("settings.selectZone"));
      return;
    }
    if (!name().trim()) {
      localError.set(t("settings.namePlaceholder"));
      return;
    }
    try {
      Tunnel.provisionNamed(chosenZone, sub().trim(), name().trim(), target().trim());
      sub.set("");
      name.set("");
      target.set("");
    } catch (e) {
      localError.set(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <View class="flex-1 gap-4 bg-background p-6">
      <View class="flex-row items-center justify-between">
        <Text role="header" class="text-lg font-semibold text-foreground">
          {t("settings.title")}
        </Text>
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => Window.get("settings")?.close()}
        >
          <Text class="text-xs text-muted-foreground">{t("settings.close")}</Text>
        </Button>
      </View>

      <Scroll class="min-h-0 flex-1">
        <View class="gap-6">
          <If when={settingsState().operations.length > 0}>
            <View class="gap-1">
              <Text role="header" class="text-sm font-medium text-amber-600 dark:text-amber-400">
                {t("recovery.title")}
              </Text>
              <View>
                <Each of={settingsState().operations} key={(op) => op.id}>
                  {(op) => <RecoveryRow entry={op} />}
                </Each>
              </View>
            </View>
          </If>

          <View class="gap-2">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("settings.cloudflareSection")}
            </Text>
            <View class="flex-row items-center gap-2">
              <Text class="text-sm text-foreground">
                {settingsState().cloudflare.connected
                  ? t("settings.connectedZones", { count: settingsState().cloudflare.zones.length })
                  : t("settings.notConnected")}
              </Text>
              <If when={settingsState().cloudflare.busy}>
                <Text class="text-xs text-muted-foreground">{t("settings.connecting")}</Text>
              </If>
            </View>
            <If when={settingsState().cloudflare.message}>
              {(message) => (
                <Text class="text-xs text-destructive">{message()}</Text>
              )}
            </If>
            <Text class="text-xs text-muted-foreground">{t("settings.tokenNote")}</Text>
            <Text class="text-xs text-muted-foreground">{t("settings.tokenPermissions")}</Text>
            <View class="flex-row flex-wrap items-center gap-2">
              <If
                when={!settingsState().cloudflare.connected}
                else={
                  <Button
                    class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
                    onPress={() => void disconnect()}
                  >
                    <Text class="text-xs text-foreground">{t("settings.disconnect")}</Text>
                  </Button>
                }
              >
                <Button
                  class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
                  disabled={settingsState().cloudflare.busy}
                  onPress={() => connect()}
                >
                  <Text class="text-xs text-primary-foreground">{t("settings.connect")}</Text>
                </Button>
              </If>
              <Button
                class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                onPress={() => {
                  const url = t("settings.createTokenUrl");
                  if (url) void openUrl(url);
                }}
              >
                <Text class="text-xs text-foreground">{t("settings.createToken")}</Text>
              </Button>
              <If when={settingsState().cloudflare.connected}>
                <Button
                  class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
                  disabled={settingsState().cloudflare.busy}
                  onPress={() => Tunnel.refreshCloudflare()}
                >
                  <Text class="text-xs text-muted-foreground">{t("settings.refreshZones")}</Text>
                </Button>
              </If>
            </View>
            <Text class="text-xs text-muted-foreground">{t("settings.disconnectNote")}</Text>
          </View>

          <If when={settingsState().cloudflare.connected}>
            <View class="gap-2">
              <Text role="header" class="text-sm font-medium text-foreground">
                {t("settings.domainSection")}
              </Text>
              <Text class="text-xs text-muted-foreground">{t("settings.domainIntro")}</Text>
              <View class="gap-1">
                <Text class="text-xs text-muted-foreground">{t("settings.zoneLabel")}</Text>
                <Select
                  items={zoneItems()}
                  value={zone()}
                  onChange={({ value }) => zone.set(value)}
                  placeholder={t("settings.zonePlaceholder")}
                  accessibilityLabel={t("settings.zoneLabel")}
                  testID="zone"
                  empty={<Text class="text-xs text-muted-foreground">{t("settings.noZones")}</Text>}
                  class="w-64 rounded-(--radius) border border-input px-3 py-1.5 text-foreground"
                />
              </View>
              <View class="flex-row items-end gap-2">
                <View class="gap-1">
                  <Text class="text-xs text-muted-foreground">{t("settings.subdomainLabel")}</Text>
                  <Input
                    value={sub()}
                    onChange={({ value }) => sub.set(value)}
                    placeholder={t("settings.subdomainPlaceholder")}
                    accessibilityLabel={t("settings.subdomainLabel")}
                    testID="subdomain"
                    class="w-40 rounded-(--radius) border border-input px-3 py-1.5 font-mono text-foreground"
                  />
                </View>
                <View class="gap-1">
                  <Text class="text-xs text-muted-foreground">{t("settings.nameLabel")}</Text>
                  <Input
                    value={name()}
                    onChange={({ value }) => name.set(value)}
                    placeholder={t("settings.namePlaceholder")}
                    accessibilityLabel={t("settings.nameLabel")}
                    testID="named-name"
                    class="w-48 rounded-(--radius) border border-input px-3 py-1.5 text-foreground"
                  />
                </View>
              </View>
              <View class="flex-row items-end gap-2">
                <View class="gap-1">
                  <Text class="text-xs text-muted-foreground">{t("settings.targetLabel")}</Text>
                  <Input
                    value={target()}
                    onChange={({ value }) => target.set(value)}
                    placeholder={t("settings.targetPlaceholder")}
                    accessibilityLabel={t("settings.targetLabel")}
                    testID="named-target"
                    class="w-48 rounded-(--radius) border border-input px-3 py-1.5 font-mono text-foreground"
                  />
                </View>
                <Button
                  class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
                  disabled={settingsState().provisioning}
                  onPress={() => createDomain()}
                >
                  <Text class="text-xs text-primary-foreground">
                    {settingsState().provisioning
                      ? t("settings.creating")
                      : t("settings.createDomain")}
                  </Text>
                </Button>
              </View>
              <If when={hostnamePreview()}>
                {(hostname) => (
                  <Text class="font-mono text-xs text-muted-foreground">{hostname()}</Text>
                )}
              </If>
              <If when={localError()}>
                {(message) => <Text class="text-xs text-destructive">{message()}</Text>}
              </If>
            </View>
          </If>

          <View class="gap-3">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("general.section")}
            </Text>
            <View class="flex-row items-center justify-between gap-2">
              <Switch
                checked={settingsState().general.launchAtLogin}
                disabled={launchBusy()}
                onChange={({ checked }) => void applyLaunchAtLogin(checked)}
                accessibilityLabel={t("general.launchAtLogin")}
                class="flex-row items-center gap-2"
                trackClass="w-9 rounded-full bg-muted p-0.5 checked:bg-primary"
                thumbClass="size-4 rounded-full bg-background checked:translate-x-4"
              >
                <Text class="text-sm text-foreground">{t("general.launchAtLogin")}</Text>
              </Switch>
            </View>
            <Text class="text-xs text-muted-foreground">
              {t("general.launchAtLoginNote")}
            </Text>
            <View class="flex-row items-center justify-between gap-2">
              <Switch
                checked={settingsState().general.closeToTray}
                onChange={({ checked }) => Tunnel.setCloseToTray(checked)}
                accessibilityLabel={t("general.closeToTray")}
                class="flex-row items-center gap-2"
                trackClass="w-9 rounded-full bg-muted p-0.5 checked:bg-primary"
                thumbClass="size-4 rounded-full bg-background checked:translate-x-4"
              >
                <Text class="text-sm text-foreground">{t("general.closeToTray")}</Text>
              </Switch>
            </View>
            <Text class="text-xs text-muted-foreground">
              {t("general.closeToTrayNote")}
            </Text>
            <View class="flex-row items-center justify-between gap-2">
              <Text class="text-sm text-foreground">{t("general.theme")}</Text>
              <Select
                items={[
                  { value: "system", title: t("general.themeSystem") },
                  { value: "light", title: t("general.themeLight") },
                  { value: "dark", title: t("general.themeDark") },
                ]}
                value={settingsState().general.theme}
                onChange={({ value }) => {
                  if (value) {
                    try {
                      Tunnel.setTheme(value);
                      applyTheme(value);
                    } catch (e) {
                      generalError.set(e instanceof Error ? e.message : String(e));
                    }
                  }
                }}
                accessibilityLabel={t("general.theme")}
                testID="theme"
                class="w-40 rounded-(--radius) border border-input px-3 py-1.5 text-foreground"
              />
            </View>
            <View class="gap-1">
              <View class="flex-row items-end gap-2">
                <View class="gap-1">
                  <Text class="text-xs text-muted-foreground">
                    {t("general.shortcut")}
                  </Text>
                  <Input
                    value={shortcutInput()}
                    onChange={({ value }) => shortcutInput.set(value)}
                    placeholder={t("general.shortcutPlaceholder")}
                    testID="shortcut"
                    accessibilityLabel={t("general.shortcut")}
                    class="w-48 rounded-(--radius) border border-input px-3 py-1.5 font-mono text-foreground"
                  />
                </View>
                <Button
                  class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                  onPress={() => void applyShortcut()}
                >
                  <Text class="text-xs text-foreground">{t("general.shortcutApply")}</Text>
                </Button>
                <If when={settingsState().general.globalShortcut}>
                  <Button
                    class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
                    onPress={() => clearShortcut()}
                  >
                    <Text class="text-xs text-muted-foreground">
                      {t("general.shortcutNone")}
                    </Text>
                  </Button>
                </If>
              </View>
              <Text class="text-xs text-muted-foreground">{t("general.shortcutNote")}</Text>
              <If when={shortcutError()}>
                {(message) => (
                  <Text class="text-xs text-destructive">{message()}</Text>
                )}
              </If>
              <If when={settingsState().general.globalShortcut}>
                {(sc) => (
                  <Text class="font-mono text-xs text-muted-foreground">
                    {t("general.shortcut")}: {sc()}
                  </Text>
                )}
              </If>
            </View>
            <If when={generalError()}>
              {(message) => (
                <Text class="text-xs text-destructive">{message()}</Text>
              )}
            </If>
          </View>

          <View class="gap-3">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("settingsAi.section")}
            </Text>
            <Text class="text-xs text-muted-foreground">
              {t("settingsAi.intro")}
            </Text>
            <View class="flex-row items-center justify-between gap-2">
              <Switch
                checked={settingsState().ai.management === "enabled"}
                onChange={({ checked }) => toggleAi(checked)}
                accessibilityLabel={t("settingsAi.management")}
                class="flex-row items-center gap-2"
                trackClass="w-9 rounded-full bg-muted p-0.5 checked:bg-primary"
                thumbClass="size-4 rounded-full bg-background checked:translate-x-4"
              >
                <Text class="text-sm text-foreground">
                  {t("settingsAi.management")}
                </Text>
              </Switch>
              <Text class="text-xs text-muted-foreground">
                {settingsState().ai.management === "off"
                  ? t("settingsAi.stateOff")
                  : settingsState().ai.management === "paused"
                    ? t("settingsAi.statePaused")
                    : t("settingsAi.stateOn")}
              </Text>
            </View>
            <If when={settingsState().ai.management === "paused"}>
              <View class="gap-2 rounded-(--radius) border border-border bg-muted/40 p-3">
                <Text class="text-xs text-muted-foreground">
                  {t("settingsAi.pausedNote")}
                </Text>
                <Button
                  class="self-start rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
                  onPress={() => Tunnel.resumeAi()}
                >
                  <Text class="text-xs text-primary-foreground">
                    {t("settingsAi.resume")}
                  </Text>
                </Button>
              </View>
            </If>
            <If when={settingsState().ai.management === "off"}>
              <Text class="text-xs text-muted-foreground">
                {t("settingsAi.offNote")}
              </Text>
            </If>
            <Text class="text-xs text-muted-foreground">
              {t("settingsAi.pairingPermissions")}
            </Text>

            <If when={settingsState().ai.integrations.length > 0}>
              <View>
                <Each
                  of={settingsState().ai.integrations}
                  key={(i) => i.id}
                >
                  {(integration) => <IntegrationRow integration={integration} />}
                </Each>
              </View>
            </If>
            <If when={settingsState().ai.integrations.length === 0}>
              <Text class="text-xs text-muted-foreground">
                {t("settingsAi.integrationsEmpty")}
              </Text>
            </If>

            <If when={settingsState().ai.renewals.length > 0}>
              <View class="gap-2">
                <Each
                  of={settingsState().ai.renewals}
                  key={(r) => `${r.integrationId}:${r.target}`}
                >
                  {(renewal) => (
                    <RenewalCard renewal={renewal} />
                  )}
                </Each>
              </View>
            </If>

            <View class="gap-2 border-t border-border pt-3">
              <View class="flex-row items-center justify-between">
                <Text role="header" class="text-sm font-medium text-foreground">
                  {t("settingsAi.connectTitle")}
                </Text>
                <Button
                  class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
                  onPress={() => connecting.set(!connecting())}
                >
                  <Text class="text-xs text-muted-foreground">
                    {connecting()
                      ? t("settings.close")
                      : t("settingsAi.connectTitle")}
                  </Text>
                </Button>
              </View>
              <If when={connecting()}>
                <View class="gap-2 rounded-(--radius) border border-border p-3">
                  <Text class="text-xs text-muted-foreground">
                    {t("settingsAi.connectIntro")}
                  </Text>
                  <View class="flex-row items-center gap-2">
                    <Text class="w-16 text-xs text-muted-foreground">
                      {t("settingsAi.clientLabel")}
                    </Text>
                    <Select
                      items={clientItems()}
                      value={client()}
                      onChange={({ value }) => {
                        if (value) client.set(value);
                      }}
                      accessibilityLabel={t("settingsAi.clientLabel")}
                      testID="ai-client"
                      class="w-48 rounded-(--radius) border border-input px-3 py-1.5 text-foreground"
                    />
                  </View>
                  <Text class="text-xs text-muted-foreground">
                    {t("settingsAi.configLabel")}
                  </Text>
                  <If
                    when={snippet()}
                    else={
                      <Text class="text-xs text-destructive">
                        {t("settingsAi.bridgeMissing")}
                      </Text>
                    }
                  >
                    {(text) => (
                      <View class="gap-2">
                        <View class="rounded-(--radius) bg-muted/60 p-2">
                          <Text class="font-mono text-xs text-foreground">
                            {text()}
                          </Text>
                        </View>
                        <View class="flex-row items-center gap-2">
                          <Button
                            class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                            onPress={() => void copySnippet()}
                            testID="copy-ai-config"
                          >
                            <Text class="text-xs text-foreground">
                              {copied()
                                ? t("settingsAi.copied")
                                : t("settingsAi.copyConfig")}
                            </Text>
                          </Button>
                          <Button
                            class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
                            disabled={settingsState().bridge.testing}
                            onPress={() => Tunnel.testBridgeConnection()}
                            testID="test-bridge"
                          >
                            <Text class="text-xs text-primary-foreground">
                              {settingsState().bridge.testing
                                ? t("settingsAi.testing")
                                : t("settingsAi.testConnection")}
                            </Text>
                          </Button>
                        </View>
                      </View>
                    )}
                  </If>
                  <Text class="text-xs text-muted-foreground">
                    {t("settingsAi.testHint")}
                  </Text>
                  <If when={settingsState().bridge.testMessage}>
                    {(message) => (
                      <View class="gap-1">
                        <Text
                          class={`text-xs ${
                            settingsState().bridge.testOk
                              ? "text-emerald-600 dark:text-emerald-400"
                              : "text-destructive"
                          }`}
                        >
                          {settingsState().bridge.testOk
                            ? t("settingsAi.testOk")
                            : t("settingsAi.testFailed")}
                        </Text>
                        <Text class="text-xs text-muted-foreground">
                          {message()}
                        </Text>
                      </View>
                    )}
                  </If>
                </View>
              </If>
            </View>

            <AiErrorText />
            <AuditList
              entries={() => settingsState().ai.audit}
              onClear={() => runAiAction(() => Tunnel.clearAudit())}
            />
          </View>

          <View class="gap-3">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("privacy.section")}
            </Text>
            <Text class="text-xs text-muted-foreground">{t("privacy.intro")}</Text>
            <View class="flex-row items-center justify-between gap-2">
              <View class="min-w-0 flex-1">
                <Text class="text-sm text-foreground">{t("privacy.logsTitle")}</Text>
                <Text class="text-xs text-muted-foreground">
                  {t("privacy.logsSize", {
                    kb: Math.round(settingsState().diagnostics.logBytes / 1024),
                  })}
                </Text>
              </View>
              <Button
                class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                disabled={settingsState().diagnostics.logBytes === 0}
                onPress={() => void clearLogs()}
                testID="clear-logs"
              >
                <Text class="text-xs text-foreground">{t("privacy.clearLogs")}</Text>
              </Button>
            </View>
            <View class="flex-row items-center justify-between gap-2 border-t border-border pt-2">
              <View class="min-w-0 flex-1">
                <Text class="text-sm text-foreground">{t("privacy.resetTitle")}</Text>
                <Text class="text-xs text-muted-foreground">{t("privacy.resetBody")}</Text>
              </View>
              <Button
                class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
                onPress={() => void resetLocal()}
                testID="reset-local"
              >
                <Text class="text-xs text-destructive">{t("privacy.resetAction")}</Text>
              </Button>
            </View>
            <If when={profileItems().length > 0}>
              <View class="gap-1 border-t border-border pt-2">
                <Text class="text-xs text-muted-foreground">
                  {t("profiles.emailListsTitle")}
                </Text>
                <Each of={profileItems()} key={(p) => p.id}>
                  {(profile) => (
                    <View class="flex-row items-center justify-between gap-2 py-1">
                      <Text class="min-w-0 flex-1 text-xs text-foreground">
                        {profile().name}
                        {" · "}
                        <Text class="text-muted-foreground">
                          {profile().emailsReady
                            ? t("profiles.emailRestricted")
                            : t("profiles.emailListMissing")}
                        </Text>
                      </Text>
                      <Button
                        class="rounded-(--radius) px-2 py-1 active:bg-muted"
                        onPress={() => void reenterEmails(profile())}
                      >
                        <Text class="text-xs text-foreground">
                          {t("profiles.reenterAction")}
                        </Text>
                      </Button>
                    </View>
                  )}
                </Each>
              </View>
            </If>
            <If when={privacyNotice()}>
              {(message) => (
                <Text class="text-xs text-muted-foreground">{message()}</Text>
              )}
            </If>
          </View>

          <View class="gap-3">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("diagnostics.section")}
            </Text>
            <Text class="text-xs text-muted-foreground">
              {t("diagnostics.appVersion", {
                version: appInfo().version ?? settingsState().diagnostics.appVersion,
              })}
            </Text>
            <Text class="text-xs text-muted-foreground">
              {settingsState().diagnostics.engineVersion
                ? t("diagnostics.engineVersion", {
                    version: settingsState().diagnostics.engineVersion ?? "",
                  })
                : t("diagnostics.engineMissing")}
            </Text>
            <If when={settingsState().diagnostics.enginePath}>
              {(path) => (
                <Text class="truncate font-mono text-xs text-muted-foreground">
                  {t("diagnostics.enginePath", { path: path() })}
                </Text>
              )}
            </If>
            <View class="flex-row flex-wrap items-center gap-2">
              <Button
                class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                disabled={updateBusy()}
                onPress={() => void checkUpdates()}
                testID="check-updates"
              >
                <Text class="text-xs text-foreground">
                  {updateBusy()
                    ? t("diagnostics.checking")
                    : t("diagnostics.checkUpdates")}
                </Text>
              </Button>
              <Button
                class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                onPress={() => previewDiagnostics()}
                testID="preview-diagnostics"
              >
                <Text class="text-xs text-foreground">
                  {t("diagnostics.copyDiagnostics")}
                </Text>
              </Button>
              <Button
                class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
                disabled={!settingsState().diagnostics.restoreAvailable || settingsState().provisioning}
                onPress={() => void restoreEngine()}
                testID="restore-engine"
              >
                <Text class="text-xs text-foreground">
                  {t("diagnostics.restoreEngine")}
                </Text>
              </Button>
              <Button
                class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
                onPress={() => void openUrl("https://github.com/evofasthq/tunnel")}
              >
                <Text class="text-xs text-muted-foreground">
                  {t("diagnostics.openHomepage")}
                </Text>
              </Button>
            </View>
            <If when={updateMessage()}>
              {(message) => (
                <Text class="text-xs text-muted-foreground">{message()}</Text>
              )}
            </If>
            <View class="flex-row items-center justify-between gap-2">
              <Switch
                checked={settingsState().general.updateCheckEnabled}
                onChange={({ checked }) => Tunnel.setUpdateCheckEnabled(checked)}
                accessibilityLabel={t("diagnostics.updateAuto")}
                class="flex-row items-center gap-2"
                trackClass="w-9 rounded-full bg-muted p-0.5 checked:bg-primary"
                thumbClass="size-4 rounded-full bg-background checked:translate-x-4"
              >
                <Text class="text-sm text-foreground">{t("diagnostics.updateAuto")}</Text>
              </Switch>
            </View>
            <Text class="text-xs text-muted-foreground">
              {t("diagnostics.updateAutoNote")}
            </Text>
            <If when={settingsState().diagnostics.engineMessage}>
              {(message) => (
                <Text class="text-xs text-emerald-600 dark:text-emerald-400">
                  {message()}
                </Text>
              )}
            </If>
            <If when={previewOpen() && settingsState().diagnostics.diagnosticsPreview}>
              {(preview) => (
                <View class="gap-2 rounded-(--radius) border border-border bg-muted/40 p-3">
                  <Text class="text-sm font-medium text-foreground">
                    {t("diagnostics.copyDiagnosticsTitle")}
                  </Text>
                  <Text class="text-xs text-muted-foreground">
                    {t("diagnostics.copyDiagnosticsBody")}
                  </Text>
                  <View class="max-h-48 rounded-(--radius) bg-background p-2">
                    <Scroll class="max-h-44">
                      <Text class="font-mono text-xs text-foreground">{preview()}</Text>
                    </Scroll>
                  </View>
                  <View class="flex-row items-center gap-2">
                    <Button
                      class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
                      onPress={() => void copyDiagnostics()}
                      testID="copy-diagnostics"
                    >
                      <Text class="text-xs text-primary-foreground">
                        {diagnosticsCopied()
                          ? t("diagnostics.copyDone")
                          : t("diagnostics.copyAction")}
                      </Text>
                    </Button>
                    <Button
                      class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
                      onPress={() => closePreview()}
                    >
                      <Text class="text-xs text-muted-foreground">
                        {t("diagnostics.closePreview")}
                      </Text>
                    </Button>
                  </View>
                </View>
              )}
            </If>
            <View class="gap-1 border-t border-border pt-3">
              <Text class="text-xs font-medium text-foreground">
                {t("diagnostics.licensesTitle")}
              </Text>
              <Text class="text-xs text-muted-foreground">
                {t("diagnostics.licensesBody")}
              </Text>
              <Text class="text-xs text-muted-foreground">
                {t("diagnostics.licensesEngine")}
              </Text>
            </View>
            <View class="gap-1 border-t border-border pt-3">
              <Text class="text-xs text-muted-foreground">
                {t("diagnostics.logsTitle")}
              </Text>
              <If
                when={settingsState().diagnostics.logs.length > 0}
                else={
                  <Text class="text-xs text-muted-foreground">
                    {t("activity.empty")}
                  </Text>
                }
              >
                <View class="max-h-40 rounded-(--radius) bg-muted/50 p-2">
                  <Scroll class="max-h-36">
                    <View class="gap-0.5">
                      <Each of={settingsState().diagnostics.logs} key={(line, index) => `${index}:${line}`}>
                        {(line) => (
                          <Text class="font-mono text-xs text-muted-foreground">
                            {line()}
                          </Text>
                        )}
                      </Each>
                    </View>
                  </Scroll>
                </View>
              </If>
            </View>
          </View>

          <Text class="text-xs text-muted-foreground">{t("settings.pendingNote")}</Text>
          <If when={settingsState().provisionMessage}>
            {(message) => (
              <Text class="text-xs text-muted-foreground">{message()}</Text>
            )}
          </If>
        </View>
      </Scroll>
    </View>
  );
}
