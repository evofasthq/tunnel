// The Evofast Tunnel main window: discovered local web apps, manual loopback
// input, active quick tunnels, and saved quick profiles.
// All tunnel state and lifecycle live in Rust (`Tunnel`), which owns the
// engine, discovery, and saved profiles, and mirrors its snapshot into a
// signal this screen reads.
import { effect, mount, signal, Scroll, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { AlertDialog, Button, Input } from "nsh/base";
import { Application, Tray, Window } from "nsh/desktop";
import { Settings } from "./Settings";
import { Clipboard, openUrl } from "nsh";
import { Tunnel, type AppView, type ProfileView, type TunnelView } from "tunnel-native";
import trayIcon from "./tray-icon.svg";

const state = await Tunnel.snapshot();
const settingsOpen = signal(false);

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
  Tunnel.shutdown();
});

function phaseLabel(phase: string): string {
  switch (phase) {
    case "starting":
      return t("active.starting");
    case "verifying":
      return t("active.verifying");
    case "pendingVerification":
      return t("active.pendingVerification");
    case "live":
      return t("active.live");
    case "suspended":
      return t("active.suspended");
    case "reviewRequired":
      return t("active.reviewRequired");
    case "configurationChanged":
      return t("active.configurationChanged");
    case "tokenNeeded":
      return t("active.tokenNeeded");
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
    case "pendingVerification":
    case "configurationChanged":
    case "tokenNeeded":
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

function SectionHeader(props: { title: string; action?: () => unknown }) {
  return (
    <View class="flex-row items-center justify-between">
      <Text role="header" class="text-sm font-medium text-foreground">
        {props.title}
      </Text>
      <If when={props.action}>
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => props.action?.()}
        >
          <Text class="text-xs text-muted-foreground">{t("local.refresh")}</Text>
        </Button>
      </If>
    </View>
  );
}

function AppRow(props: { app: () => AppView; onCreate: (app: AppView) => void }) {
  return (
    <View class="flex-row items-center gap-3 border-b border-border py-2.5 last:border-b-0">
      <View class="min-w-0 flex-1 gap-0.5">
        <View class="flex-row items-center gap-2">
          <Text class="text-sm text-foreground">
            {props.app().framework ?? t("local.webApp")}
          </Text>
          <If when={props.app().title}>
            {(title) => (
              <Text class="truncate text-xs text-muted-foreground">
                {title()} · {props.app().target}
              </Text>
            )}
          </If>
          <If when={!props.app().title}>
            <Text class="font-mono text-xs text-muted-foreground">
              {props.app().target}
            </Text>
          </If>
        </View>
      </View>
      <Button
        class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
        onPress={() => props.onCreate(props.app())}
      >
        <Text class="text-xs text-primary-foreground">{t("local.createLink")}</Text>
      </Button>
    </View>
  );
}

function TunnelRow(props: { tunnel: () => TunnelView }) {
  return (
    <View class="flex-row items-center gap-3 border-b border-border py-2.5 last:border-b-0">
      <View class="min-w-0 flex-1 gap-0.5">
        <View class="flex-row items-center gap-2">
          <Text class="font-mono text-foreground">{props.tunnel().target}</Text>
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
      <If when={props.tunnel().phase === "pendingVerification"}>
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => {
            void Tunnel.retryVerify(props.tunnel().id);
          }}
        >
          <Text class="text-xs text-foreground">{t("active.retryVerify")}</Text>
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

function ProfileRow(props: {
  profile: () => ProfileView;
  onStart: (profile: ProfileView) => void;
  onRemove: (profile: ProfileView) => void;
  onDelete: (profile: ProfileView) => void;
}) {
  const named = () => props.profile().kind === "named";
  const needsToken = () => named() && !props.profile().tokenReady;
  return (
    <View class="flex-row items-center gap-3 border-b border-border py-2.5 last:border-b-0">
      <View class="min-w-0 flex-1 gap-0.5">
        <Text class="text-sm text-foreground">{props.profile().name}</Text>
        <If
          when={named()}
          else={
            <Text class="font-mono text-xs text-muted-foreground">
              {props.profile().target}
            </Text>
          }
        >
          <Text class="font-mono text-xs text-muted-foreground">
            {props.profile().hostname} → {props.profile().target}
          </Text>
        </If>
        <If when={needsToken()}>
          <Text class="text-xs text-amber-600 dark:text-amber-400">
            {t("profiles.namedTokenNeeded")}
          </Text>
        </If>
      </View>
      <Button
        class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
        disabled={!Tunnel.engineAvailable() || needsToken()}
        onPress={() => props.onStart(props.profile())}
      >
        <Text class="text-xs text-primary-foreground">{t("profiles.start")}</Text>
      </Button>
      <If
        when={named()}
        else={
          <Button
            class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            onPress={() => props.onRemove(props.profile())}
          >
            <Text class="text-xs text-muted-foreground">{t("profiles.remove")}</Text>
          </Button>
        }
      >
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          disabled={false}
          onPress={() => props.onRemove(props.profile())}
        >
          <Text class="text-xs text-muted-foreground">{t("profiles.remove")}</Text>
        </Button>
        <Button
          class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => props.onDelete(props.profile())}
        >
          <Text class="text-xs text-destructive">{t("profiles.namedDeleteAction")}</Text>
        </Button>
      </If>
    </View>
  );
}

function App() {
  const target = signal("");
  const profileName = signal("");
  const error = signal("");
  const notice = signal("");

  const requireEngine = (): boolean => {
    if (!Tunnel.engineAvailable()) {
      error.set(t("create.noEngine"));
      return false;
    }
    return true;
  };

  const requireConsent = async (targetLabel: string): Promise<boolean> => {
    if (Tunnel.consentGranted()) return true;
    const { action } = await AlertDialog.show({
      title: t("create.consentTitle"),
      description: t("create.consentBody", { target: targetLabel }),
      actions: [
        { id: "cancel", label: t("create.consentCancel"), role: "cancel" },
        { id: "create", label: t("create.consentConfirm"), role: "default" },
      ],
    });
    if (action !== "create") return false;
    Tunnel.giveConsent();
    return true;
  };

  const run = (op: () => string) => {
    error.set("");
    notice.set("");
    if (!requireEngine()) return;
    try {
      op();
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
    }
  };

  const createManual = async () => {
    error.set("");
    notice.set("");
    const input = target().trim();
    if (!input) {
      error.set(t("create.emptyTarget"));
      return;
    }
    if (!requireEngine()) return;
    try {
      Tunnel.validateTarget(input);
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
      return;
    }
    if (!(await requireConsent(input))) return;
    run(() => Tunnel.startTarget(input));
    if (!error()) target.set("");
  };

  const createApp = async (app: AppView) => {
    error.set("");
    notice.set("");
    if (!requireEngine()) return;
    try {
      Tunnel.validateTarget(app.target);
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
      return;
    }
    if (!(await requireConsent(app.target))) return;
    run(() => Tunnel.startQuick(app.port));
  };

  const startProfile = async (profile: ProfileView) => {
    error.set("");
    notice.set("");
    if (!requireEngine()) return;
    try {
      Tunnel.validateProfile(profile.id);
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
      return;
    }
    if (!(await requireConsent(profile.target))) return;
    run(() => Tunnel.startProfile(profile.id));
  };

  const saveProfile = () => {
    const name = profileName().trim();
    const input = target().trim();
    error.set("");
    notice.set("");
    if (!name) {
      error.set(t("create.profileNamePlaceholder"));
      return;
    }
    if (!input) {
      error.set(t("create.emptyTarget"));
      return;
    }
    try {
      Tunnel.saveProfile(name, input);
      notice.set(t("create.profileSaved"));
      profileName.set("");
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
    }
  };

  const removeProfile = async (profile: ProfileView) => {
    const named = profile.kind === "named";
    const { action } = await AlertDialog.show({
      title: named ? t("profiles.namedRemoveTitle") : t("profiles.removeTitle"),
      description: named
        ? t("profiles.namedRemoveBody", { name: profile.name })
        : t("profiles.removeBody", { name: profile.name }),
      actions: [
        { id: "cancel", label: t("profiles.removeCancel"), role: "cancel" },
        { id: "remove", label: t("profiles.removeConfirm"), role: "destructive" },
      ],
    });
    if (action !== "remove") return;
    try {
      Tunnel.deleteProfile(profile.id);
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
    }
  };

  const deleteNamedPermanently = async (profile: ProfileView) => {
    const { action } = await AlertDialog.show({
      title: t("profiles.namedDeleteTitle"),
      description: t("profiles.namedDeleteBody", { hostname: profile.hostname ?? "" }),
      actions: [
        { id: "cancel", label: t("profiles.namedDeleteCancel"), role: "cancel" },
        { id: "delete", label: t("profiles.namedDeleteConfirm"), role: "destructive" },
      ],
    });
    if (action !== "delete") return;
    try {
      Tunnel.deleteNamedPermanently(profile.id);
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
    }
  };

  const openSettings = () => {
    settingsOpen.set(true);
    Window.get("settings")?.focus();
  };

  return (
    <View class="flex-1 gap-4 bg-background p-6">
      <View class="flex-row items-start justify-between gap-3">
        <View class="min-w-0 flex-1 gap-1">
          <Text class="text-lg font-semibold text-foreground">
            {t("app.name")}
          </Text>
          <Text class="text-sm text-muted-foreground">{t("app.tagline")}</Text>
        </View>
        <Button
          class="shrink-0 rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
          onPress={() => openSettings()}
          testID="open-settings"
          accessibilityLabel={t("app.settings")}
        >
          <Text class="text-xs text-muted-foreground">{t("app.settings")}</Text>
        </Button>
      </View>

      <Scroll class="min-h-0 flex-1">
        <View class="gap-6">
          <View class="gap-2">
            <SectionHeader title={t("local.section")} action={() => Tunnel.refreshApps()} />
            <If
              when={state().apps.length > 0}
              else={
                <Text class="text-sm text-muted-foreground">{t("local.empty")}</Text>
              }
            >
              <View>
                <Each of={state().apps} key={(app) => app.target}>
                  {(app) => <AppRow app={app} onCreate={(a) => void createApp(a)} />}
                </Each>
              </View>
            </If>
          </View>

          <View class="gap-2">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("create.section")}
            </Text>
            <View class="flex-row items-center gap-2">
              <Input
                value={target()}
                onChange={({ value }) => target.set(value)}
                onSubmit={() => void createManual()}
                placeholder={t("create.targetPlaceholder")}
                testID="target"
                accessibilityLabel={t("create.targetLabel")}
                class="w-56 rounded-(--radius) border border-input px-3 py-2 font-mono text-foreground"
              />
              <Button
                onPress={() => void createManual()}
                class="rounded-(--radius) bg-primary px-4 py-2 active:opacity-80"
              >
                <Text class="text-primary-foreground">{t("create.action")}</Text>
              </Button>
            </View>
            <View class="flex-row items-center gap-2">
              <Input
                value={profileName()}
                onChange={({ value }) => profileName.set(value)}
                placeholder={t("create.profileNamePlaceholder")}
                testID="profile-name"
                accessibilityLabel={t("create.profileNameLabel")}
                class="w-56 rounded-(--radius) border border-input px-3 py-2 text-foreground"
              />
              <Button
                onPress={() => saveProfile()}
                class="rounded-(--radius) border border-border px-3 py-2 active:bg-muted"
              >
                <Text class="text-xs text-foreground">{t("create.saveProfile")}</Text>
              </Button>
            </View>
            <If when={error()}>
              {(message) => (
                <Text class="text-xs text-destructive">{message()}</Text>
              )}
            </If>
            <If when={notice()}>
              {(message) => (
                <Text class="text-xs text-muted-foreground">{message()}</Text>
              )}
            </If>
          </View>

          <View class="gap-2">
            <View class="flex-row items-center justify-between">
              <Text role="header" class="text-sm font-medium text-foreground">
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
              <View>
                <Each of={state().tunnels} key={(tun) => tun.id}>
                  {(tun) => <TunnelRow tunnel={tun} />}
                </Each>
              </View>
            </If>
          </View>

          <View class="gap-2">
            <Text role="header" class="text-sm font-medium text-foreground">
              {t("profiles.section")}
            </Text>
            <If
              when={state().profiles.length > 0}
              else={
                <Text class="text-sm text-muted-foreground">
                  {t("profiles.empty")}
                </Text>
              }
            >
              <View>
                <Each of={state().profiles} key={(profile) => profile.id}>
                  {(profile) => (
                    <ProfileRow
                      profile={profile}
                      onStart={(p) => void startProfile(p)}
                      onRemove={(p) => void removeProfile(p)}
                      onDelete={(p) => void deleteNamedPermanently(p)}
                    />
                  )}
                </Each>
              </View>
            </If>
          </View>
        </View>
      </Scroll>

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
  <View class="flex-1">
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
    <Window
      id="settings"
      kind="dialog"
      parent="main"
      modal
      title={t("settings.title")}
      defaultSize={{ width: 600, height: 520 }}
      minSize={{ width: 480, height: 360 }}
      resizable
      open={settingsOpen()}
      onOpenChange={(event) => settingsOpen.set(event.open)}
    >
      <Settings />
    </Window>
  </View>
));
