// A button that opens a panel of links or actions. Works by click, touch and keyboard:
// Enter or Space opens, arrow keys move, Escape closes and returns to the button.

import { qsa } from "../core/dom.js";

/** Index after a key press, or null when the key does not move. */
export function nextIndex(key, current, count) {
  if (count === 0) return null;
  switch (key) {
    case "ArrowDown": return (current + 1) % count;
    case "ArrowUp": return current <= 0 ? count - 1 : current - 1;
    case "Home": return 0;
    case "End": return count - 1;
    default: return null;
  }
}

/**
 * @param {HTMLElement} button has aria-controls; aria-expanded is kept up to date here and CSS shows the panel
 * @param {HTMLElement} panel
 */
export function initMenu(button, panel) {
  const items = () => qsa("a[href], button:not(:disabled)", panel);
  const isOpen = () => button.getAttribute("aria-expanded") === "true";
  const setOpen = (open) => button.setAttribute("aria-expanded", String(open));
  setOpen(false);

  button.addEventListener("click", () => setOpen(!isOpen()));
  button.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    setOpen(true);
    items().at(event.key === "ArrowDown" ? 0 : -1)?.focus();
  });
  panel.addEventListener("keydown", (event) => {
    const list = items();
    const next = nextIndex(event.key, list.indexOf(document.activeElement), list.length);
    if (next === null) return;
    event.preventDefault();
    list[next].focus();
  });
  for (const part of [button, panel]) {
    part.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || !isOpen()) return;
      event.stopPropagation();
      setOpen(false);
      button.focus();
    });
    part.addEventListener("focusout", (event) => {
      const to = event.relatedTarget;
      if (to && !panel.contains(to) && to !== button) setOpen(false);
    });
  }
  panel.addEventListener("click", (event) => {
    if (event.target.closest("button")) {
      setOpen(false);
      button.focus();
    }
  });
  document.addEventListener("pointerdown", (event) => {
    if (isOpen() && !button.contains(event.target) && !panel.contains(event.target)) setOpen(false);
  });
}

/** Every <button data-menu aria-controls="panel-id"> in `scope`. */
export function initMenus(scope = document) {
  for (const button of qsa("[data-menu]", scope)) {
    const panel = document.getElementById(button.getAttribute("aria-controls"));
    if (panel) initMenu(button, panel);
  }
}
