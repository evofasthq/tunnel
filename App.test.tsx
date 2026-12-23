// The first window's UI flows, headless: the empty state, port validation,
// and the first-use public exposure notice before any publication attempt.
// The live quick tunnel lifecycle (real engine, URL, stop) is covered by
// `crates/tunnel-core/tests/quick_tunnel.rs`.
import { expect, open, test } from "nsh/test";
import { Tunnel } from "tunnel-native";

test("validates the port, asks for consent once, and reports a missing app", async () => {
  const app = await open("./App.tsx");
  expect(app.texts()).toContain(
    "No active tunnels yet. Enter a port to create a public link.",
  );
  // The bundled engine must be present for create to proceed past the check.
  expect(Tunnel.engineAvailable()).toBe(true);

  await app.type("id:port", "0");
  await app.press("Create link");
  await app.waitFor("Enter a port between 1 and 65535.");

  // Nothing listens on 59999: consent is asked once, then the honest error.
  await app.clear("id:port");
  await app.type("id:port", "59999");
  await app.onDialog((dialog) => {
    return dialog.buttons.includes("Create link") ? "Create link" : null;
  });
  await app.press("Create link");
  await app.waitFor("Nothing is running on port 59999. Start your app to continue.");
  expect(Tunnel.consentGranted()).toBe(true);

  // With consent given, the next attempt goes straight to the error.
  await app.press("Create link");
  await app.waitFor("Nothing is running on port 59999. Start your app to continue.");
});
