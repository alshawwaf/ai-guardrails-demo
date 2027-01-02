// Single keys for the presenter. A control says which key it has with aria-keyshortcuts, and the
// key presses that control, so a key can never do something the page does not offer.
// Single keys get in the way of some people, for example with speech input, so they can be turned off.

import { el } from "../core/dom.js";
import { readPref, writePref } from "../core/store.js";
import { openDialog } from "./dialog.js";

const PREF = "single_keys"; // "off" or nothing
const areOn = () => readPref(PREF) !== "off";

/** What every page calls the same. `press` is the value of aria-keyshortcuts. */
export const SHORTCUT = Object.freeze({
  inspect: { key: "i", press: "I", label: "Inspect requests and answers" },
  reveal: { key: "h", press: "H", label: "Show the hidden part of a document, or hide it again" },
});

const NO_TEXT = ["checkbox", "radio", "button", "submit", "reset", "range"];
/** Keys belong to a field while somebody writes in it. */
export function isWriting(target) {
  const tag = target?.tagName;
  return tag === "TEXTAREA" || tag === "SELECT" || (tag === "INPUT" && !NO_TEXT.includes(target.type)) || Boolean(target?.isContentEditable);
}

/** The newest control that has this key and can be pressed: a result comes after the input on the page. */
function controlOf(press) {
  return [...document.querySelectorAll(`[aria-keyshortcuts="${press}"]`)]
    .filter((node) => node.getClientRects().length > 0 && !node.disabled && node.getAttribute("aria-busy") !== "true").at(-1);
}

function pressControl(press) {
  const control = controlOf(press);
  if (!control) return false;
  control.focus({ preventScroll: true }); // a dialog gives the focus back to it
  control.click();
  return true;
}

/**
 * @param {{key: string, press?: string, run?: () => void, label: string, shown?: string}[]} shortcuts
 *   `key` is KeyboardEvent.key in small letters; `press` names a control, or `run` does the work
 * @returns {{openHelp: () => void}}
 */
export function createShortcuts(shortcuts) {
  const openHelp = () => {
    const toggle = el("input", { type: "checkbox", role: "switch", onchange: () => writePref(PREF, toggle.checked ? null : "off") });
    toggle.checked = areOn();
    const keys = (names) => names.split(" ").map((name) => (name === "+" || name === "or" ? ` ${name} ` : el("kbd", { class: "key" }, name)));
    openDialog({
      title: "Keys for the presenter",
      size: "sm",
      body: [
        el("dl", { class: "keys" }, shortcuts.map(({ key, shown, label }) => el("div", {}, el("dt", {}, keys(shown ?? key.toUpperCase())), el("dd", {}, label)))),
        el("p", { class: "small muted" }, "They work while you are not writing in a field. Escape closes a dialog."),
        el("label", { class: "switch" }, toggle, el("span", { class: "switch__track" }), el("span", { class: "switch__text" }, "Use single keys", el("small", {}, "kept in this browser"))),
      ],
    });
  };
  document.addEventListener("keydown", (event) => {
    if (event.defaultPrevented || event.repeat || event.isComposing || event.ctrlKey || event.metaKey || event.altKey) return;
    if (isWriting(event.target) || document.querySelector("dialog[open]")) return;
    const key = event.key.toLowerCase();
    if (!areOn()) return;
    if (key === "?") { event.preventDefault(); openHelp(); return; }
    const shortcut = shortcuts.find((candidate) => candidate.key === key);
    if (!shortcut) return;
    if (shortcut.run) shortcut.run();
    else if (!pressControl(shortcut.press)) return;
    event.preventDefault();
  });
  return { openHelp };
}
