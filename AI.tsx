// Shared AI surfaces: the pending-request inbox shown in the main window and
// the activity history used by Settings. State lives in Rust (`Tunnel`);
// these components only render it and send commands.
import { signal, Text, View } from "nsh";
import { t } from "nsh/i18n";
import { Button } from "nsh/base";
import { Tunnel } from "tunnel-native";
import type {
  AuditView,
  PendingApprovalView,
  PendingPairingView,
  RenewalView,
  TunnelState,
} from "tunnel-native";

/// Shared one-second clock so pairing countdowns and lease labels refresh
/// without each window polling the core.
export const clock = signal(Date.now());
setInterval(() => clock.set(Date.now()), 1000);

/// The last AI answer or action error, shown next to the AI sections. A
/// stale row (expired or already answered elsewhere) reports here instead of
/// throwing into the event loop.
export const aiError = signal("");

export function runAiAction(action: () => void) {
  aiError.set("");
  try {
    action();
  } catch (e) {
    aiError.set(e instanceof Error ? e.message : String(e));
  }
}

export function AiErrorText() {
  return (
    <If when={aiError()}>
      {(message) => <Text class="text-xs text-destructive">{message()}</Text>}
    </If>
  );
}

export function formatDate(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/// Minutes left on an AI lease, rounded up so a fresh one-hour lease reads
/// "Expires in 60 min" and the last minute never reads zero.
export function leaseMinutes(expiresAtMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((expiresAtMs - nowMs) / 60000));
}

/// "Expires in 45 min" or "Expires in under a minute".
export function leaseLabel(expiresAtMs: number, nowMs: number): string {
  const minutes = leaseMinutes(expiresAtMs, nowMs);
  if (minutes <= 0) return t("active.expiresSoon");
  if (minutes === 1) return t("active.expiresSoon");
  return t("active.expiresIn", { min: minutes });
}

function actionLabel(action: string): string {
  switch (action) {
    case "pairing":
      return t("activity.actionPairing");
    case "approval":
      return t("activity.actionApproval");
    case "aiManagement":
      return t("activity.actionAiManagement");
    case "pause":
      return t("activity.actionPause");
    case "stop":
      return t("activity.actionStop");
    case "scope":
      return t("activity.actionScope");
    case "scopeStop":
      return t("activity.actionScopeStop");
    case "allowedApp":
      return t("activity.actionAllowedApp");
    case "revoke":
      return t("activity.actionRevoke");
    case "leaseExpired":
      return t("activity.actionLeaseExpired");
    case "leaseExtend":
      return t("activity.actionLeaseExtend");
    case "renewal":
      return t("activity.actionRenewal");
    case "autoStop":
      return t("activity.actionAutoStop");
    case "operation":
      return t("activity.actionOperation");
    case "credentialCleanup":
      return t("activity.actionCredentialCleanup");
    case "list_ports":
      return t("activity.actionListPorts");
    case "list_tunnels":
      return t("activity.actionListTunnels");
    case "create_tunnel":
      return t("activity.actionCreateTunnel");
    case "get_tunnel_status":
      return t("activity.actionGetTunnelStatus");
    case "stop_tunnel":
      return t("activity.actionStopTunnel");
    default:
      return action;
  }
}

function resultLabel(result: string): string {
  switch (result) {
    case "ok":
      return t("activity.resultOk");
    case "denied":
      return t("activity.resultDenied");
    case "error":
      return t("activity.resultError");
    default:
      return t("activity.resultInfo");
  }
}

function PendingPairingCard(props: {
  pairing: () => PendingPairingView;
  now: () => number;
}) {
  const remaining = () => {
    const ms = props.pairing().expiresAtMs - props.now();
    return Math.max(0, Math.ceil(ms / 1000));
  };
  return (
    <View class="gap-2 rounded-(--radius) border border-border bg-muted/40 p-3">
      <Text class="text-sm font-medium text-foreground">
        {t("ai.pairingTitle", {
          client: props.pairing().clientLabel,
        })}
      </Text>
      <Text class="text-xs text-muted-foreground">{t("ai.pairingBody")}</Text>
      <Text class="text-xs text-muted-foreground">
        {t("ai.pairingExpires", { sec: remaining() })}
      </Text>
      <View class="flex-row items-center gap-2">
        <Button
          class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
          onPress={() =>
            runAiAction(() => Tunnel.resolvePairing(props.pairing().id, true))
          }
        >
          <Text class="text-xs text-primary-foreground">{t("ai.allow")}</Text>
        </Button>
        <Button
          class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
          onPress={() =>
            runAiAction(() => Tunnel.resolvePairing(props.pairing().id, false))
          }
        >
          <Text class="text-xs text-muted-foreground">{t("ai.decline")}</Text>
        </Button>
      </View>
    </View>
  );
}

function approvalReason(kind: string, appName: string, target: string): string {
  switch (kind) {
    case "identityChanged":
      return t("ai.approvalIdentity", { app: appName, target });
    case "stoppedByUser":
      return t("ai.approvalStopped", { target });
    case "renewal":
      return t("ai.approvalRenewal", { target });
    default:
      return t("ai.approvalNew", { app: appName });
  }
}

function PendingApprovalCard(props: { approval: () => PendingApprovalView }) {
  return (
    <View class="gap-2 rounded-(--radius) border border-border bg-muted/40 p-3">
      <Text class="text-sm font-medium text-foreground">
        {t("ai.approvalTitle", {
          integration: props.approval().integrationName,
          target: props.approval().target,
        })}
      </Text>
      <Text class="text-xs text-muted-foreground">
        {approvalReason(
          props.approval().kind,
          props.approval().appName,
          props.approval().target,
        )}
      </Text>
      <View class="flex-row flex-wrap items-center gap-2">
        <Button
          class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
          onPress={() =>
            runAiAction(() => Tunnel.resolveApproval(props.approval().id, "allowOnce"))
          }
        >
          <Text class="text-xs text-primary-foreground">{t("ai.allowOnce")}</Text>
        </Button>
        <Button
          class="rounded-(--radius) border border-border px-3 py-1.5 active:bg-muted"
          onPress={() =>
            runAiAction(() => Tunnel.resolveApproval(props.approval().id, "allowAlways"))
          }
        >
          <Text class="text-xs text-foreground">{t("ai.allowAlways")}</Text>
        </Button>
        <Button
          class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
          onPress={() =>
            runAiAction(() => Tunnel.resolveApproval(props.approval().id, "decline"))
          }
        >
          <Text class="text-xs text-muted-foreground">{t("ai.decline")}</Text>
        </Button>
      </View>
    </View>
  );
}

/// The pending AI requests that need an answer. Renders nothing when there
/// are none. Used only in the main window so requests never hide behind a
/// closed Settings dialog.
export function PendingInbox(props: { state: () => TunnelState; now: () => number }) {
  const pending = () => props.state().ai.pendingPairings.length > 0 || props.state().ai.pendingApprovals.length > 0;
  return (
    <If when={pending()}>
      <View class="gap-3">
        <Text role="header" class="text-sm font-medium text-foreground">
          {t("ai.section")}
        </Text>
        <Each of={props.state().ai.pendingPairings} key={(p) => p.id}>
          {(p) => <PendingPairingCard pairing={p} now={props.now} />}
        </Each>
        <Each of={props.state().ai.pendingApprovals} key={(a) => a.id}>
          {(a) => <PendingApprovalCard approval={a} />}
        </Each>
        <AiErrorText />
      </View>
    </If>
  );
}

/// An expired AI lease waiting for the user's renewal answer. Used in both
/// the main window and Settings, so the same rows and commands apply.
export function RenewalCard(props: { renewal: () => RenewalView }) {
  return (
    <View class="gap-2 rounded-(--radius) border border-border bg-muted/40 p-3">
      <Text class="text-sm font-medium text-foreground">
        {t("ai.renewalTitle", {
          integration: props.renewal().integrationName,
          target: props.renewal().target,
        })}
      </Text>
      <Text class="text-xs text-muted-foreground">{t("ai.renewalBody")}</Text>
      <If when={props.renewal().expiredAtMs > 0}>
        <Text class="text-xs text-muted-foreground">
          {formatDate(props.renewal().expiredAtMs)}
        </Text>
      </If>
      <View class="flex-row items-center gap-2">
        <Button
          class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
          onPress={() =>
            runAiAction(() =>
              Tunnel.approveRenewal(
                props.renewal().integrationId,
                props.renewal().target,
              ),
            )
          }
        >
          <Text class="text-xs text-primary-foreground">
            {t("ai.approveRenewal")}
          </Text>
        </Button>
        <Button
          class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
          onPress={() =>
            runAiAction(() =>
              Tunnel.declineRenewal(
                props.renewal().integrationId,
                props.renewal().target,
              ),
            )
          }
        >
          <Text class="text-xs text-muted-foreground">
            {t("ai.declineRenewal")}
          </Text>
        </Button>
      </View>
    </View>
  );
}

function AuditRow(props: { entry: () => AuditView }) {
  return (
    <View class="flex-row items-start gap-3 border-b border-border py-2 last:border-b-0">
      <Text class="w-32 shrink-0 font-mono text-xs text-muted-foreground">
        {formatDate(props.entry().atMs)}
      </Text>
      <View class="min-w-0 flex-1 gap-0.5">
        <Text class="text-xs text-foreground">
          {actionLabel(props.entry().action)} · {props.entry().integrationName}
        </Text>
        <If when={props.entry().target}>
          {(target) => (
            <Text class="truncate font-mono text-xs text-muted-foreground">
              {target()}
            </Text>
          )}
        </If>
        <If when={props.entry().reason}>
          {(reason) => (
            <Text class="text-xs text-muted-foreground">{reason()}</Text>
          )}
        </If>
      </View>
      <Text class="shrink-0 text-xs text-muted-foreground">
        {resultLabel(props.entry().result)}
      </Text>
    </View>
  );
}

const clearConfirmOpen = signal(false);

/// The local activity history list with Clear history. The confirmation is
/// inline so it works from the Settings dialog without a nested modal.
export function AuditList(props: {
  entries: () => AuditView[];
  onClear: () => void;
}) {
  return (
    <View class="gap-2">
      <View class="flex-row items-center justify-between">
        <Text role="header" class="text-sm font-medium text-foreground">
          {t("activity.title")}
        </Text>
        <If when={props.entries().length > 0}>
          <Button
            class="rounded-(--radius) px-2.5 py-1.5 active:bg-muted"
            onPress={() => clearConfirmOpen.set(true)}
          >
            <Text class="text-xs text-muted-foreground">{t("activity.clear")}</Text>
          </Button>
        </If>
      </View>
      <If when={clearConfirmOpen()}>
        <View class="gap-2 rounded-(--radius) border border-border bg-muted/40 p-3">
          <Text class="text-sm font-medium text-foreground">
            {t("activity.clearTitle")}
          </Text>
          <Text class="text-xs text-muted-foreground">{t("activity.clearBody")}</Text>
          <View class="flex-row items-center gap-2">
            <Button
              class="rounded-(--radius) bg-primary px-3 py-1.5 active:opacity-80"
              onPress={() => {
                props.onClear();
                clearConfirmOpen.set(false);
              }}
            >
              <Text class="text-xs text-primary-foreground">
                {t("activity.clearConfirm")}
              </Text>
            </Button>
            <Button
              class="rounded-(--radius) px-3 py-1.5 active:bg-muted"
              onPress={() => clearConfirmOpen.set(false)}
            >
              <Text class="text-xs text-muted-foreground">
                {t("activity.clearCancel")}
              </Text>
            </Button>
          </View>
        </View>
      </If>
      <If
        when={props.entries().length > 0}
        else={
          <Text class="text-xs text-muted-foreground">{t("activity.empty")}</Text>
        }
      >
        <View>
          <Each of={props.entries()} key={(entry) => entry.id}>
            {(entry) => <AuditRow entry={entry} />}
          </Each>
        </View>
      </If>
    </View>
  );
}
