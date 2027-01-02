// The header on every page: menus, the navigation on small screens, theme and presentation mode.

import { getTheme, isPresenting, setPresenting, setTheme } from "../core/theme.js";
import { announce } from "../core/dom.js";
import { initMenus } from "./menu.js";

function initNavigation() {
  const toggle = document.getElementById("site-nav-toggle");
  const nav = document.getElementById("site-nav");
  if (!toggle || !nav) return;
  const setOpen = (open) => {
    nav.classList.toggle("is-open", open);
    toggle.setAttribute("aria-expanded", String(open));
  };
  const isOpen = () => toggle.getAttribute("aria-expanded") === "true";

  toggle.addEventListener("click", () => setOpen(!isOpen()));
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !isOpen()) return;
    setOpen(false);
    toggle.focus();
  });
  // The open list covers the page, so it must not stay when the focus moves on.
  for (const part of [toggle, nav]) {
    part.addEventListener("focusout", (event) => {
      const to = event.relatedTarget;
      if (to && !nav.contains(to) && to !== toggle) setOpen(false);
    });
  }
  document.addEventListener("pointerdown", (event) => {
    if (isOpen() && !nav.contains(event.target) && !toggle.contains(event.target)) setOpen(false);
  });
}

function initThemeButton() {
  const button = document.getElementById("theme-toggle");
  if (!button) return;
  const label = () => {
    const text = getTheme() === "light" ? "Change to dark theme" : "Change to light theme";
    button.setAttribute("aria-label", text);
    button.title = text;
  };
  button.addEventListener("click", () => setTheme(getTheme() === "light" ? "dark" : "light"));
  document.addEventListener("themechange", label);
  label();
}

function initPresentButton() {
  const button = document.getElementById("present-toggle");
  if (!button) return;
  const show = () => button.setAttribute("aria-pressed", String(isPresenting()));
  button.addEventListener("click", () => {
    setPresenting(!isPresenting());
    announce(isPresenting() ? "Presentation mode on" : "Presentation mode off");
  });
  document.addEventListener("themechange", show);
  show();
}

export function initHeader() {
  initMenus(document.querySelector(".site-header") || document);
  initNavigation();
  initThemeButton();
  initPresentButton();
}
