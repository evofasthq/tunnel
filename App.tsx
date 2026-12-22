import { mount, signal, Text, View } from "nsh";
import { Tray, Window } from "nsh/desktop";
import { Badge, Counter, Format } from "tunnel-native";
import trayIcon from "./tray-icon.svg";

// Its count lives in Rust (`ext/tunnel-native/src/lib.rs`).
const counter = new Counter();

// M0.3: native tray. Clicking it (or the menu item) focuses the main window,
// which is the fallback control surface when no tray is available.
Tray.set({
  icon: trayIcon,
  tooltip: "Evofast Tunnel",
  onClick: () => Window.get("main")?.focus(),
  menu: [
    { label: "Open Evofast Tunnel", onSelect: () => Window.get("main")?.focus() },
    { type: "separator" },
    { role: "quit" },
  ],
});

function App() {
  const count = signal(counter.count);
  return (
    <View
      style={{
        flex: 1,
        paddingTop: "env(safe-area-inset-top)",
        paddingRight: "env(safe-area-inset-right)",
        paddingBottom: "env(safe-area-inset-bottom)",
        paddingLeft: "env(safe-area-inset-left)",
        alignItems: "center", justifyContent: "center", gap: 16,
      }}
    >
      <Text class="text-foreground" style={{ fontSize: 22 }}>{count() ? `Pressed ${Format.times(count())}` : "Not pressed yet"}</Text>
      <Badge label="Press me" onPress={() => count.set(counter.increment())} />
    </View>
  );
}

mount(() => <Window id="main">{App}</Window>);
