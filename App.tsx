// The Evofast Tunnel main window: discovered local web apps, manual loopback
// input, active quick tunnels, and saved quick profiles.
// All tunnel state and lifecycle live in Rust (`Tunnel`), which owns the
// engine, discovery, and saved profiles, and mirrors its snapshot into a
// signal this screen reads.
import { effect, mount, signal, Scroll, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { AlertDialog, Button, Checkbox, Input, Switch } from "nsh/base";
import { Application, GlobalShortcut, Tray, Window } from "nsh/desktop";
import { Settings } from "./Settings";
import {
  AiErrorText,
  aiError,
  clock,
  leaseLabel,
  PendingInbox,
  RenewalCard,
  runAiAction,
} from "./AI";
import { appInfo, Clipboard, openUrl } from "nsh";
import {
  Tunnel,
  type AppView,
  type ProfileView,
  type TunnelView,
} from "tunnel-native";
import trayIcon from "./tray-icon.svg";
import { applyTheme } from "./theme";

const state = await Tunnel.snapshot();
const settingsOpen = signal(false);
const trayOpen = signal(false);
let registeredShortcut: string | null = null;

// Closing the window hides it to the tray; the app stays alive so links
// remain active. Quit (tray, Cmd/Ctrl+Q) stops every tunnel first.
Application.setQuitMode("explicit");

function activeCount(): number {
  return state().tunnels.filter(
    (tun) => tun.phase !== "stopped" && tun.phase !== "failed",
  ).length;
}

function showMainWindow() {
  trayOpen.set(false);
  const w = Window.get("main");
  w?.show();
  w?.focus();
}

function openTray(event: { bounds: { origin: { x: number; y: number }; size: { width: number; height: number } } | null }) {
  const opening = !trayOpen();
  trayOpen.set(opening);
  const w = Window.get("tray");
  if (!w) return;
  if (!opening) {
    w.hide();
    return;
  }
  if (event.bounds) {
    // Place the popover near the tray icon, kept inside the display.
    const b = event.bounds;
    const width = 360;
    const height = 480;
    const x = Math.max(8, Math.round(b.origin.x + b.size.width / 2 - width / 2));
    const aboveIcon = b.origin.y - height - 8;
    const y = aboveIcon >= 8 ? aboveIcon : Math.round(b.origin.y + b.size.height + 8);
    w.setBounds({ origin: { x, y }, size: { width, height } });
  }
  w.show();
  w.focus();
}

function pendingRequestCount(): number {
  const ai = state().ai;
  return ai.pendingPairings.length + ai.pendingApprovals.length;
}

effect(() => {
  const count = activeCount();
  const pending = pendingRequestCount();
  const paused = state().ai.management === "paused";
  Tray.set({
    icon: trayIcon,
    tooltip: pending > 0
      ? t("tray.tooltipApproval")
      : paused
        ? t("tray.tooltipPaused")
        : count > 0
          ? t("tray.tooltipActive", { count })
          : t("tray.tooltip"),
    onClick: openTray,
    menu: [
      { label: t("tray.open"), onSelect: showMainWindow },
      {
        label: t("tray.stopAll"),
        disabled: count === 0,
        onSelect: () => Tunnel.stopAll(),
      },
      {
        label:
          state().ai.management === "paused"
            ? t("tray.resumeAi")
            : t("tray.aiManagement"),
        checked: state().ai.management === "enabled",
        onSelect: () => {
          if (state().ai.management === "paused") {
            Tunnel.resumeAi();
          } else {
            Tunnel.setAiManagement(state().ai.management === "off");
          }
        },
      },
      { type: "separator" },
      { role: "quit" },
    ],
  });
});

// Quit stops every connector; the crash watchdog (Job Object) covers hard kills.
Application.on("quit", () => {
  if (registeredShortcut) {
    GlobalShortcut.unregister(registeredShortcut);
    registeredShortcut = null;
  }
  Tunnel.shutdown();
});

// Theme follows the user's preference, defaulting to the OS appearance.
applyTheme(state().general.theme);

// Global shortcut: default off, registered only when the user turned it on.
effect(() => {
  const shortcut = state().general.globalShortcut;
  if (shortcut === registeredShortcut) return;
  if (registeredShortcut) {
    GlobalShortcut.unregister(registeredShortcut);
    registeredShortcut = null;
  }
  if (!shortcut) return;
  const wanted = shortcut;
  registeredShortcut = wanted;
  void GlobalShortcut.register(wanted, showMainWindow).then((ok) => {
    if (!ok && registeredShortcut === wanted) {
      registeredShortcut = null;
      // Defer the state write outside the reactive run.
      setTimeout(() => Tunnel.setGlobalShortcut(null), 0);
    }
  });
});

// Update check: opt-in, at most once per 24 hours, notification only. Runs on
// a timer, not an effect, so the state write never re-enters a reactive run.
function maybeCheckForUpdates() {
  const general = state().general;
  if (!general.updateCheckEnabled) return;
  const now = Date.now();
  if (general.lastUpdateCheckMs && now - general.lastUpdateCheckMs < 24 * 60 * 60 * 1000) return;
  // The core records the check time and runs it on a worker thread; a
  // failed check never disturbs tunnels or shows an error.
  Tunnel.checkForUpdate(appInfo().version ?? "0.0.0");
}
maybeCheckForUpdates();
setInterval(maybeCheckForUpdates, 60 * 60 * 1000);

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
    case "renewalRequired":
      return t("active.renewalRequired");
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
    case "renewalRequired":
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
  const expiry = () => {
    const expires = props.tunnel().aiExpiresAtMs;
    const phase = props.tunnel().phase;
    if (!expires || phase === "stopped" || phase === "failed" || phase === "renewalRequired") {
      return null;
    }
    return leaseLabel(expires, clock());
  };
  const isAi = () => !!props.tunnel().aiIntegration;
  const canExtend = () =>
    isAi() &&
    props.tunnel().phase !== "stopped" &&
    props.tunnel().phase !== "failed" &&
    props.tunnel().phase !== "renewalRequired";
  return (
    <View class="gap-2 border-b border-border py-2.5 last:border-b-0">
      <View class="flex-row items-center gap-3">
        <View class="min-w-0 flex-1 gap-0.5">
          <View class="flex-row items-center gap-2">
            <Text class="font-mono text-foreground">{props.tunnel().target}</Text>
            <Text class={`text-xs ${phaseClass(props.tunnel().phase)}`}>
              {props.tunnel().phase === "live" && props.tunnel().emailRestricted
                ? t("active.liveEmailRestricted")
                : phaseLabel(props.tunnel().phase)}
            </Text>
            <If when={props.tunnel().aiIntegration}>
              {(integration) => (
                <Text class="text-xs text-muted-foreground">
                  {expiry()
                    ? t("active.viaAiLabel", {
                        integration: integration(),
                        expiry: expiry() ?? "",
                      })
                    : t("active.viaAi")}
                </Text>
              )}
            </If>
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
        <If when={canExtend()}>
          <Button
            class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            onPress={() => {
              runAiAction(() => Tunnel.extendAiTunnel(props.tunnel().id));
            }}
          >
            <Text class="text-xs text-foreground">{t("active.extend")}</Text>
          </Button>
        </If>
        <If when={props.tunnel().phase !== "stopped"}>
          <Button
            class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            onPress={() => Tunnel.stop(props.tunnel().id)}
          >
            <Text class="text-xs text-foreground">{t("active.stop")}</Text>
          </Button>
        </If>
      </View>
      <If when={props.tunnel().phase === "renewalRequired" && isAi()}>
        <RenewalCard
          renewal={() => ({
            integrationId: props.tunnel().aiIntegrationId ?? "",
            integrationName: props.tunnel().aiIntegration ?? "",
            target: props.tunnel().target,
            port: props.tunnel().port,
            expiredAtMs: 0,
          })}
        />
      </If>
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
        <If when={props.profile().emailRestricted}>
          <Text class="text-xs text-muted-foreground">
            {props.profile().emailsReady
              ? t("profiles.emailRestricted")
              : t("profiles.emailListMissing")}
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

function TrayPopover() {
  const latest = () => state().tunnels.filter((tun) =>
    tun.phase !== "stopped" && tun.phase !== "failed"
  );
  const shown = () => latest().slice(0, 4);
  const more = () => Math.max(0, latest().length - shown().length);
  const aiOn = () => state().ai.management === "enabled";
  const latestUrl = (tun: TunnelView) => {
    if (!tun.url) return null;
    if (tun.phase !== "live" && tun.phase !== "verifying" && tun.phase !== "suspended") {
      return null;
    }
    return tun.url;
  };

  return (
    <View class="flex-1 gap-2 bg-background p-3">
      <View class="flex-row items-center justify-between gap-2">
        <Text class="text-sm font-semibold text-foreground">
          {t("trayPopover.title")}
        </Text>
        <Text class="text-xs text-muted-foreground">
          {latest().length > 0
            ? t("trayPopover.activeCount", { count: latest().length })
            : t("trayPopover.empty")}
        </Text>
      </View>
      <Scroll class="min-h-0 flex-1">
        <View class="gap-2">
          <Each of={shown()} key={(tun) => tun.id}>
            {(tun) => (
              <View class="gap-1 border-b border-border pb-2 last:border-b-0">
                <View class="flex-row items-center justify-between gap-2">
                  <Text class="min-w-0 flex-1 truncate font-mono text-xs text-foreground">
                    {tun().target}
                  </Text>
                  <Text class={`shrink-0 text-xs ${phaseClass(tun().phase)}`}>
                    {tun().phase === "live" && tun().emailRestricted
                      ? t("trayPopover.liveEmailRestricted")
                      : tun().aiIntegration
                        ? t("trayPopover.viaAi")
                        : phaseLabel(tun().phase)}
                  </Text>
                </View>
                <View class="flex-row items-center gap-1">
                  <If when={latestUrl(tun())}>
                    <Button
                      class="rounded-(--radius) px-2 py-1 active:bg-muted"
                      onPress={() => {
                        const url = latestUrl(tun());
                        if (url) void copyUrl(url);
                      }}
                    >
                      <Text class="text-xs text-foreground">
                        {lastCopied() === latestUrl(tun())
                          ? t("trayPopover.copied")
                          : t("trayPopover.copy")}
                      </Text>
                    </Button>
                  </If>
                  <If when={tun().phase !== "stopped"}>
                    <Button
                      class="rounded-(--radius) px-2 py-1 active:bg-muted"
                      onPress={() => Tunnel.stop(tun().id)}
                    >
                      <Text class="text-xs text-foreground">
                        {t("trayPopover.stop")}
                      </Text>
                    </Button>
                  </If>
                  <If when={tun().aiIntegration}>
                    <Text class="min-w-0 flex-1 truncate text-xs text-muted-foreground">
                      {tun().aiIntegration}
                      {" · "}
                      {tun().aiExpiresAtMs
                        ? leaseLabel(tun().aiExpiresAtMs ?? 0, clock())
                        : ""}
                    </Text>
                  </If>
                </View>
              </View>
            )}
          </Each>
          <If when={more() > 0}>
            <Text class="text-xs text-muted-foreground">
              {t("trayPopover.more", { count: more() })}
            </Text>
          </If>
        </View>
      </Scroll>
      <View class="gap-1 border-t border-border pt-2">
        <Button
          class="rounded-(--radius) px-2 py-1.5 active:bg-muted"
          onPress={() => showMainWindow()}
        >
          <Text class="text-xs text-foreground">{t("trayPopover.createLink")}</Text>
        </Button>
        <Button
          class="rounded-(--radius) px-2 py-1.5 active:bg-muted"
          onPress={() => showMainWindow()}
        >
          <Text class="text-xs text-foreground">{t("trayPopover.open")}</Text>
        </Button>
        <Button
          class="rounded-(--radius) px-2 py-1.5 active:bg-muted"
          disabled={latest().length === 0}
          onPress={() => Tunnel.stopAll()}
        >
          <Text class="text-xs text-foreground">{t("trayPopover.stopAll")}</Text>
        </Button>
        <View class="flex-row items-center justify-between gap-2 px-2 py-1">
          <Text class="text-xs text-foreground">{t("trayPopover.aiManagement")}</Text>
          <Switch
            checked={aiOn()}
            onChange={({ checked }) => {
              if (checked) {
                if (state().ai.management === "paused") Tunnel.resumeAi();
                else Tunnel.setAiManagement(true);
              } else {
                Tunnel.setAiManagement(false);
              }
            }}
            accessibilityLabel={t("trayPopover.aiManagement")}
            class="flex-row items-center gap-2"
            trackClass="w-9 rounded-full bg-muted p-0.5 checked:bg-primary"
            thumbClass="size-4 rounded-full bg-background checked:translate-x-4"
          />
        </View>
      </View>
    </View>
  );
}

function aiStatusLabel(management: string): string {
  switch (management) {
    case "enabled":
      return t("footer.aiEnabled");
    case "paused":
      return t("footer.aiPaused");
    default:
      return t("footer.aiOff");
  }
}

function App() {
  const target = signal("");
  const profileName = signal("");
  const error = signal("");
  const notice = signal("");
  const emailMode = signal(false);
  const emails = signal("");
  const emailError = signal("");

  const requireEngine = (): boolean => {
    if (!Tunnel.engineAvailable()) {
      error.set(t("create.noEngine"));
      return false;
    }
    return true;
  };

  const requireConsent = async (targetLabel: string, restricted = false): Promise<boolean> => {
    if (Tunnel.consentGranted()) return true;
    const { action } = await AlertDialog.show({
      title: t("create.consentTitle"),
      description: restricted
        ? t("create.consentBodyRestricted", { target: targetLabel })
        : t("create.consentBody", { target: targetLabel }),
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

  const checkEmails = (): boolean => {
    if (!emailMode()) return true;
    emailError.set("");
    try {
      Tunnel.validateMails(emails());
      return true;
    } catch (e) {
      emailError.set(e instanceof Error ? e.message : String(e));
      return false;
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
    const restricted = emailMode();
    if (!checkEmails()) return;
    if (!requireEngine()) return;
    try {
      Tunnel.validateTarget(input);
    } catch (e) {
      error.set(e instanceof Error ? e.message : String(e));
      return;
    }
    if (!(await requireConsent(input, restricted))) return;
    if (restricted) {
      run(() => Tunnel.startTargetMail(input, emails()));
    } else {
      run(() => Tunnel.startTarget(input));
    }
    if (!error()) {
      target.set("");
      if (restricted) {
        emailMode.set(false);
        emails.set("");
      }
    }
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
    if (emailMode()) {
      if (!checkEmails()) return;
      if (!(await requireConsent(app.target, true))) return;
      run(() => Tunnel.startQuickMail(app.port, emails()));
      if (!error()) {
        emailMode.set(false);
        emails.set("");
      }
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
    if (emailMode() && !checkEmails()) return;
    try {
      if (emailMode()) {
        Tunnel.saveProfileMail(name, input, emails());
        notice.set(t("create.profileSavedRestricted"));
      } else {
        Tunnel.saveProfile(name, input);
        notice.set(t("create.profileSaved"));
      }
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

      <If when={state().diagnostics.updateAvailableVersion}>
        {(version) => (
          <View class="flex-row items-center justify-between gap-2 rounded-(--radius) border border-border bg-muted/40 px-3 py-2">
            <Text class="min-w-0 flex-1 text-xs text-foreground">
              {t("diagnostics.updateFound", { version: version() })}
            </Text>
            <Button
              class="rounded-(--radius) border border-border px-2.5 py-1 active:bg-muted"
              onPress={() => {
                const url = state().diagnostics.updateAvailableUrl;
                if (url) void openUrl(url);
              }}
            >
              <Text class="text-xs text-foreground">{t("diagnostics.openRelease")}</Text>
            </Button>
            <Button
              class="rounded-(--radius) px-2 py-1 active:bg-muted"
              onPress={() => Tunnel.dismissUpdate()}
              accessibilityLabel={t("diagnostics.dismissUpdate")}
            >
              <Text class="text-xs text-muted-foreground">{t("diagnostics.dismissUpdate")}</Text>
            </Button>
          </View>
        )}
      </If>
      <Scroll class="min-h-0 flex-1">
        <View class="gap-6">
          <PendingInbox state={state} now={clock} />
          <AiErrorText />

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
                testID="create-manual"
                class="rounded-(--radius) bg-primary px-4 py-2 active:opacity-80"
              >
                <Text class="text-primary-foreground">{t("create.action")}</Text>
              </Button>
            </View>
            <Checkbox
              checked={emailMode()}
              onChange={({ checked }) => emailMode.set(checked)}
              accessibilityLabel={t("create.emailLabel")}
              testID="email-mode"
              class="flex-row items-center gap-2"
              indicatorClass="size-4 rounded border border-input checked:bg-primary checked:border-primary"
            >
              <Text class="text-xs text-foreground">{t("create.emailLabel")}</Text>
            </Checkbox>
            <If when={emailMode()}>
              <View class="gap-1">
                <Input
                  value={emails()}
                  onChange={({ value }) => emails.set(value)}
                  placeholder={t("create.emailPlaceholder")}
                  testID="emails"
                  accessibilityLabel={t("create.emailLabel")}
                  class="w-full rounded-(--radius) border border-input px-3 py-2 font-mono text-xs text-foreground"
                />
                <Text class="text-xs text-muted-foreground">
                  {t("create.emailHint")}
                </Text>
                <If when={emailError()}>
                  {(message) => (
                    <Text class="text-xs text-destructive">{message()}</Text>
                  )}
                </If>
              </View>
            </If>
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
        <View class="flex-row items-center justify-between gap-2">
          <Text class="text-xs text-muted-foreground">
            {Tunnel.engineAvailable()
              ? t("footer.engineRunning")
              : t("footer.engineMissing")}
            {" · "}
            {aiStatusLabel(state().ai.management)}
          </Text>
          <Button
            class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            onPress={() => openSettings()}
            testID="open-activity"
          >
            <Text class="text-xs text-muted-foreground">
              {t("footer.activity")}
            </Text>
          </Button>
        </View>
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
      onClosePress={() => {
        if (state().general.closeToTray) {
          Window.get("main")?.hide();
        } else {
          Application.quit();
        }
      }}
    >
      <App />
    </Window>
    <Window
      id="tray"
      kind="panel"
      title={t("trayPopover.title")}
      defaultSize={{ width: 360, height: 480 }}
      minSize={{ width: 320, height: 300 }}
      resizable={false}
      closeOnBlur
      open={trayOpen()}
      onOpenChange={(event) => trayOpen.set(event.open)}
    >
      <TrayPopover />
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
