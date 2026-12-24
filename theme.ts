// Applies the persisted theme to NSH's color scheme. Called at startup and
// from Settings after the preference changes, outside any reactive run.
import { setColorScheme } from "nsh";

export function applyTheme(theme: string) {
  if (theme === "light" || theme === "dark") {
    setColorScheme(theme);
  } else {
    setColorScheme("system");
  }
}
