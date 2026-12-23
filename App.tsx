// The Evofast Tunnel main window: publish a local port with a quick tunnel,
// watch it go Live, copy/open/stop it, and stop everything.
// All tunnel state and lifecycle live in Rust (`Tunnel`), which owns the
// engine and mirrors its snapshot into a signal this screen reads.
import { effect, mount, signal, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { AlertDialog, Button, Input } from "nsh/base";
import { Application, Tray, Window } from "nsh/desktop";
import { Clipboard, openUrl } from "nsh";
import { Tunnel, type TunnelView } from "tunnel-native";
import trayIcon from "./tray-icon.svg";

const state = await Tunnel.snapshot();

// Closing the window hides it to the tray; the app stays alive so links
// remain active. Quit (tray, Cmd/Ctrl+Q) stops every tunnel first.
Application.setQuitMode("explicit");

function activeCount(): number {
  return state().tunnels.filter(
    (tun) => tun.phase !== "stopped" && tun.phase !== "failed",
  ).length;
}

function showMainWindow() {
  const w = Window.get("main");
  w?.show();
  w?.focus();
}

effect(() => {
  const count = activeCount();
  Tray.set({
    icon: trayIcon,
    tooltip:
      count > 0 ? t("tray.tooltipActive", { count }) : t("tray.tooltip"),
    onClick: showMainWindow,
    menu: [
      { label: t("tray.open"), onSelect: showMainWindow },
      {
        label: t("tray.stopAll"),
        disabled: count === 0,
        onSelect: () => Tunnel.stopAll(),
      },
      { type: "separator" },
      { role: "quit" },
    ],
  });
});

// Quit stops every connector; the crash watchdog (Job Object) covers hard kills.
Application.on("quit", () => {
  Tunnel.stopAll();
});

function phaseLabel(phase: string): string {
  switch (phase) {
    case "starting":
      return t("active.starting");
    case "verifying":
      return t("active.verifying");
    case "live":
      return t("active.live");
    case "suspended":
      return t("active.suspended");
    case "reviewRequired":
      return t("active.reviewRequired");
    case "failed":
      return t("active.failed");
    default:
      return t("active.stopped");
  }
}

function phaseClass(phase: string): string {
  switch (phase) {
    case "live":
      return "text-emerald-600 dark:text-emerald-400";
    case "suspended":
    case "reviewRequired":
    case "verifying":
      return "text-amber-600 dark:text-amber-400";
    case "failed":
      return "text-destructive";
    default:
      return "text-muted-foreground";
  }
}

const lastCopied = signal("");

async function copyUrl(url: string) {
  const result = await Clipboard.writeText(url);
  if (result === "failed") return;
  lastCopied.set(url);
  setTimeout(() => {
    if (lastCopied() === url) lastCopied.set("");
  }, 1500);
}

function TunnelRow(props: { tunnel: () => TunnelView }) {
  return (
    <View class="flex-row items-center gap-3 border-b border-border py-2.5 last:border-b-0">
      <View class="min-w-0 flex-1 gap-0.5">
        <View class="flex-row items-center gap-2">
          <Text class="font-mono text-foreground">:{props.tunnel().port}</Text>
          <Text class={`text-xs ${phaseClass(props.tunnel().phase)}`}>
            {phaseLabel(props.tunnel().phase)}
          </Text>
        </View>
        <If when={props.tunnel().url}>
          {(url) => (
            <Text class="truncate font-mono text-xs text-muted-foreground">
              {url()}
            </Text>
          )}
        </If>
        <If when={props.tunnel().message}>
          {(message) => (
            <Text class="text-xs text-muted-foreground">{message()}</Text>
          )}
        </If>
      </View>
      <If
        when={
          props.tunnel().url &&
          props.tunnel().phase !== "stopped" &&
          props.tunnel().phase !== "failed"
        }
      >
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => {
            const url = props.tunnel().url;
            if (url) void copyUrl(url);
          }}
        >
          <Text class="text-xs text-foreground">
            {lastCopied() === props.tunnel().url
              ? t("active.copied")
              : t("active.copy")}
          </Text>
        </Button>
      </If>
      <If when={props.tunnel().phase === "live"}>
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => {
            const url = props.tunnel().url;
            if (url) void openUrl(url);
          }}
        >
          <Text class="text-xs text-foreground">{t("active.open")}</Text>
        </Button>
      </If>
      <Button
        class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
        onPress={() => Tunnel.stop(props.tunnel().id)}
      >
        <Text class="text-xs text-foreground">{t("active.stop")}</Text>
      </Button>
    </View>
  );
}

const closingNoticeShown = signal(false);

function App() {
  const port = signal("");
  const error = signal("");

  const create = async () => {
    error.set("");
    const value = Number(port().trim());
    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      error.set(t("create.invalidPort"));
      return;
    }
    if (!Tunnel.engineAvailable()) {
      error.set(t("create.noEngine"));
      return;
    }
    if (!Tunnel.consentGranted()) {
      const { action } = await AlertDialog.show({
        title: t("create.consentTitle"),
        description: t("create.consentBody", { port: value }),
        actions: [
          { id: "cancel", label: t("create.consentCancel"), role: "cancel" },
          { id: "create", label: t("create.consentConfirm"), role: "default" },
        ],
      });
      if (action !== "create") return;
      Tunnel.giveConsent();
    }
    try {
      Tunnel.startQuick(value);
      port.set("");
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <View class="flex-1 gap-6 bg-background p-6">
      <View class="gap-1">
        <Text class="text-lg font-semibold text-foreground">
          {t("app.name")}
        </Text>
        <Text class="text-sm text-muted-foreground">{t("app.tagline")}</Text>
      </View>

      <View class="gap-3">
        <Text class="text-sm font-medium text-foreground">
          {t("create.section")}
        </Text>
        <View class="flex-row items-center gap-2">
          <Input
            value={port()}
            onChange={({ value }) => port.set(value)}
            onSubmit={() => void create()}
            placeholder={t("create.portPlaceholder")}
            testID="port"
            keyboardType="numeric"
            class="w-40 rounded-(--radius) border border-input px-3 py-2 font-mono text-foreground"
          />
          <Button
            onPress={() => void create()}
            class="rounded-(--radius) bg-primary px-4 py-2 active:opacity-80"
          >
            <Text class="text-primary-foreground">{t("create.action")}</Text>
          </Button>
        </View>
        <If when={error()}>
          {(message) => (
            <Text class="text-xs text-destructive">{message()}</Text>
          )}
        </If>
      </View>

      <View class="min-h-0 flex-1 gap-2">
        <View class="flex-row items-center justify-between">
          <Text class="text-sm font-medium text-foreground">
            {t("active.section")}
          </Text>
          <If when={activeCount() > 0}>
            <Button
              onPress={() => Tunnel.stopAll()}
              class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            >
              <Text class="text-xs text-muted-foreground">
                {t("active.stopAll")}
              </Text>
            </Button>
          </If>
        </View>
        <If
          when={state().tunnels.length > 0}
          else={
            <Text class="text-sm text-muted-foreground">
              {t("active.empty")}
            </Text>
          }
        >
          <View class="overflow-hidden">
            <Each of={state().tunnels} key={(tun) => tun.id}>
              {(tun) => <TunnelRow tunnel={tun} />}
            </Each>
          </View>
        </If>
      </View>

      <View class="gap-1 border-t border-border pt-3">
        <Text class="text-xs text-muted-foreground">
          {Tunnel.engineAvailable()
            ? t("footer.engineRunning")
            : t("footer.engineMissing")}
        </Text>
        <Text class="text-xs text-muted-foreground">
          {t("footer.quickNote")}
        </Text>
      </View>
    </View>
  );
}

// Closing the window hides it to the tray (the app keeps running, links stay
// active); the tray menu's Quit ends the app, which stops every tunnel.
mount(() => (
  <Window
    id="main"
    title="Evofast Tunnel"
    defaultSize={{ width: 760, height: 620 }}
    minSize={{ width: 520, height: 420 }}
    restoreBounds
    closeOnPress={false}
    onClosePress={() => Window.get("main")?.hide()}
  >
    <App />
  </Window>
));
