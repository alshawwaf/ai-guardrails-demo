// Light and dark theme, and presentation mode (larger type for a projector).
// Both send a "themechange" event on document: charts read the tokens again.

import { readPref, writePref } from "./store.js";

const root = document.documentElement;
const changed = () => document.dispatchEvent(new CustomEvent("themechange", { detail: { theme: getTheme(), presenting: isPresenting() } }));

export const getTheme = () => (root.dataset.theme === "light" ? "light" : "dark");
export const isPresenting = () => "present" in root.dataset;

function applyTheme(theme) {
  if (theme === getTheme()) return;
  if (theme === "light") root.dataset.theme = "light";
  else delete root.dataset.theme;
  changed();
}

export function setTheme(theme) {
  writePref("theme", theme);
  applyTheme(theme);
}

export function setPresenting(on) {
  writePref("present", on ? "on" : null);
  if (on) root.dataset.present = "";
  else delete root.dataset.present;
  changed();
}

/** Follow the system until the user has chosen a theme, and print on white. */
export function watchTheme() {
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", (event) => {
    if (!readPref("theme")) applyTheme(event.matches ? "light" : "dark");
  });
  let onScreen = null;
  window.addEventListener("beforeprint", () => {
    onScreen = getTheme();
    applyTheme("light");
  });
  window.addEventListener("afterprint", () => {
    if (onScreen) applyTheme(onScreen);
    onScreen = null;
  });
}
