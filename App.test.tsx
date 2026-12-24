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
