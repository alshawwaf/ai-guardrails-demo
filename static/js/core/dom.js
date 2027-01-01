// Build DOM nodes without markup strings. Text is always set as text, so data from the
// server, a prompt or a model can never become HTML.

/**
 * el("button", { class: "btn", type: "button", onclick: run }, icon("check"), "Save")
 *
 * props: `class`, `text`, `dataset: {}`, `onclick` and other handlers as functions, and any
 * attribute. An attribute that is false, null or undefined is left out; true sets it empty.
 * children: nodes, strings, numbers, arrays of those. null, undefined and false are skipped.
 */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === "class") node.className = value;
    else if (name === "text") node.textContent = String(value);
    else if (name === "dataset") Object.assign(node.dataset, value);
    else if (name.startsWith("on")) {
      if (typeof value !== "function") throw new TypeError(`${name} must be a function`);
      node.addEventListener(name.slice(2), value);
    } else if (name === "style") throw new TypeError("Use a class or node.style.setProperty, not a style attribute");
    else node.setAttribute(name, value === true ? "" : String(value));
  }
  append(node, children);
  return node;
}

export function append(node, children) {
  for (const child of [children].flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

export const qs = (selector, scope = document) => scope.querySelector(selector);
export const qsa = (selector, scope = document) => [...scope.querySelectorAll(selector)];

let counter = 0;
export const uniqueId = (prefix = "id") => `${prefix}-${++counter}`;

export const prefersReducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Scroll the page until the node is in view, at once when the reader wants no motion. */
export const bringIntoView = (node, block = "nearest") => node.scrollIntoView({ block, behavior: prefersReducedMotion() ? "auto" : "smooth" });

/**
 * Show that a button is working, and keep it from starting the same work twice. It is not disabled, so
 * the keyboard focus stays where it is. Returns false when nothing changed: a click handler starts
 * with `if (!setBusy(button, true)) return;`.
 */
export function setBusy(button, busy) {
  const isBusy = button.getAttribute("aria-busy") === "true";
  if (busy === isBusy) return false;
  if (busy) {
    button.setAttribute("aria-busy", "true");
    button.prepend(el("span", { class: "spinner", "aria-hidden": "true" }));
  } else {
    button.removeAttribute("aria-busy");
    button.querySelector(":scope > .spinner")?.remove();
  }
  return true;
}

/** Keep a region of messages where it is seen and heard: an open modal dialog makes everything outside it unreachable. */
export function placeMessages(region) {
  const dialog = [...document.querySelectorAll("dialog:modal")].pop();
  const home = dialog || document.body;
  if (region.parentElement !== home) home.append(region);
  dialog?.addEventListener("close", () => placeMessages(region), { once: true });
}

/** Say something to screen readers without showing it. */
export function announce(message, { urgent = false } = {}) {
  const id = urgent ? "announce-now" : "announce";
  const region = document.getElementById(id) ?? el("div", { id, class: "sr-only", "aria-live": urgent ? "assertive" : "polite" });
  placeMessages(region);
  region.textContent = "";
  // A new text node after a pause: the same message twice is read twice.
  setTimeout(() => { region.textContent = message; }, 50);
}
