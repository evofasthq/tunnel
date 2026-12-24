// The main window's flows, headless: manual loopback input validation,
// IPv4/IPv6 parsing, the honest "nothing running" error before consent, saved
// quick profiles, and opening Settings. The live quick tunnel lifecycle is
// covered by `crates/tunnel-core/tests/quick_tunnel.rs`; named provisioning
// by `crates/tunnel-core/tests/named_tunnel.rs`.
import { expect, open, test } from "nsh/test";
import { Tunnel } from "tunnel-native";

test("validates manual input, reports a missing app, and manages saved profiles", async () => {
  const app = await open("./App.tsx");
  expect(app.texts()).toContain("Local apps");
  expect(app.texts()).toContain("Create a link");
  // The bundled engine must be present for create to proceed past the check.
  expect(Tunnel.engineAvailable()).toBe(true);

  // Not a port or a loopback address.
  await app.type("id:target", "abc");
  await app.press("Create link");
  await app.waitFor("Enter a port or a loopback address, for example 5173 or [::1]:5173.");

  // A loopback address with nothing listening: the honest error appears
  // before any public-exposure consent is asked.
  await app.clear("id:target");
  await app.type("id:target", "59999");
  await app.press("Create link");
  await app.waitFor("Nothing is running on localhost:59999. Start your app to continue.");

  // IPv6 loopback is parsed and reported with its bracketed form.
  await app.clear("id:target");
  await app.type("id:target", "[::1]:59999");
  await app.press("Create link");
  await app.waitFor("Nothing is running on [::1]:59999. Start your app to continue.");

  // Save a quick profile for a loopback endpoint, see it listed, remove it.
  await app.clear("id:target");
  await app.type("id:target", "localhost:59999");
  await app.type("id:profile-name", "Demo");
  await app.press("Save profile");
  await app.waitFor("Profile saved. Starting it creates a new link.");
  await app.waitFor("Demo");
  await app.waitFor("text:localhost:59999");

  await app.onDialog((dialog) => {
    return dialog.buttons.includes("Remove") ? "Remove" : null;
  });
  await app.press("Remove");
  await app.waitUntil(() => !app.texts().includes("Demo"));
});

test("opens Settings with the Cloudflare connection state and no custom domain form", async () => {
  const app = await open("./App.tsx", { platform: "windows" });
  await app.press("id:open-settings");
  await app.waitFor("Cloudflare");
  expect(app.texts()).toContain("Not connected");
  expect(app.texts()).toContain("Connect Cloudflare");
  // The custom domain form only appears once Cloudflare is connected.
  expect(app.texts()).not.toContain("Custom domain");
  expect(app.windowIds()).toContain("settings");
});

test("shows AI status, settings integrations, and the connect-an-agent guide", async () => {
  const app = await open("./App.tsx", { platform: "windows" });
  // Fresh install: AI management is off and the footer says so.
  expect(app.texts().some((line) => line.includes("AI off"))).toBe(true);
  await app.press("id:open-activity");
  await app.waitFor("AI integrations");
  expect(app.texts()).toContain("Allow AI management");
  expect(app.texts()).toContain("No agent is connected yet. Use Connect another agent to add one.");
  expect(app.texts()).toContain("Connect another agent");
  expect(app.texts()).toContain("Activity");
  expect(app.texts()).toContain("No AI activity yet.");

  // The guided setup shows a configuration for this computer, not edits.
  await app.press("Connect another agent");
  await app.waitFor("Configuration for this computer");
  expect(app.texts()).toContain("Test connection");
  expect(app.texts()).toContain("Copy configuration");
});

test("offers email-restricted links and explains the missing list instead of going public", async () => {
  const app = await open("./App.tsx", { platform: "windows" });
  // Turn on the restriction and check the field appears with the hint.
  await app.press("Restrict access by email (Cloudflare OTP)");
  await app.waitFor("Enter email addresses or *@domain, separated by commas. Visitors enter a code sent by Cloudflare. Changing recipients needs a new link.");
  // An empty list while restricted is refused with an actionable error, not a
  // silent public link.
  await app.type("id:target", "59999");
  await app.press("id:create-manual");
  await app.waitFor("Enter at least one email address or *@domain for the people who may open this link.");
});

test("shows General, Privacy and About sections in Settings", async () => {
  const app = await open("./App.tsx", { platform: "windows" });
  await app.press("id:open-settings");
  await app.waitFor("General");
  expect(app.texts()).toContain("Launch at login");
  expect(app.texts()).toContain("Close button hides to tray");
  expect(app.texts()).toContain("Theme");
  expect(app.texts()).toContain("Global shortcut");
  expect(app.texts()).toContain("Privacy and data");
  expect(app.texts()).toContain("Reset local data");
  expect(app.texts()).toContain("About and diagnostics");
  expect(app.texts()).toContain("Check for updates");
  expect(app.texts()).toContain("Restore bundled engine");
  expect(app.texts().some((line) => line.includes("Open-source licenses"))).toBe(true);
  expect(app.texts().some((line) => line.includes("MIT-licensed"))).toBe(true);

  // Diagnostics preview shows the redacted report before copying.
  await app.press("Copy diagnostics");
  await app.waitFor("Diagnostics preview");
  expect(app.texts().some((line) => line.includes("Evofast Tunnel diagnostics"))).toBe(true);
  expect(app.texts().some((line) => line.includes("App version:"))).toBe(true);
});
