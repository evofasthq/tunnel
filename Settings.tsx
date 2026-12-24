// The Settings window: Cloudflare connection, custom domain provisioning, and
// recovery entries for interrupted provisioning or deletion. State lives in
// Rust (`Tunnel`); TSX renders the snapshot and sends commands. The API token
// never passes through this screen: Connect Cloudflare opens the OS credential
// dialog in Rust.
import { openUrl, Scroll, signal, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { AlertDialog, Button, Input, Select } from "nsh/base";
import { Window } from "nsh/desktop";
import { Tunnel } from "tunnel-native";
import type { OperationView, ZoneView } from "tunnel-native";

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

function formatDate(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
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

const settingsState = await Tunnel.snapshot();

export function Settings() {
  const zone = signal<string | null>(null);
  const sub = signal("");
  const name = signal("");
  const target = signal("");
  const localError = signal("");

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
