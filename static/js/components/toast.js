// Short messages in the corner. An error stays until it is closed; the others leave on their own.

import { el } from "../core/dom.js";
import { icon } from "./icons.js";

const KINDS = {
  success: { tone: "ok", icon: "check", ms: 5000 },
  info: { tone: "info", icon: "info", ms: 6000 },
  warning: { tone: "warn", icon: "alert", ms: 9000 },
  error: { tone: "bad", icon: "error", ms: 0 },
};
const MAX_VISIBLE = 4;

let region = null;

// An open modal dialog makes everything outside it unreachable, so the messages move into it.
function placeRegion() {
  region ??= el("div", { class: "toasts", role: "region", "aria-label": "Messages" });
  const dialog = [...document.querySelectorAll("dialog:modal")].pop();
  const home = dialog || document.body;
  if (region.parentElement !== home) home.append(region);
  dialog?.addEventListener("close", () => document.body.append(region), { once: true });
  return region;
}

/**
 * @param {string} message
 * @param {"info"|"success"|"warning"|"error"} [kind]
 * @returns {() => void} closes the message
 */
export function toast(message, kind = "info") {
  const look = KINDS[kind] || KINDS.info;
  let timer = null;
  const close = () => {
    clearTimeout(timer);
    node.remove();
  };
  const wait = () => {
    clearTimeout(timer);
    if (look.ms) timer = setTimeout(close, look.ms);
  };
  const node = el("div", {
    class: `toast tone-${look.tone}`,
    role: kind === "error" ? "alert" : "status",
    onmouseenter: () => clearTimeout(timer),
    onmouseleave: wait,
    onfocusin: () => clearTimeout(timer),
    onfocusout: wait,
  },
  icon(look.icon),
  el("p", { class: "toast__text" }, message),
  el("button", { class: "btn btn--ghost btn--icon btn--sm", type: "button", "aria-label": "Close this message", onclick: close }, icon("close")));

  const list = placeRegion();
  while (list.childElementCount >= MAX_VISIBLE) list.firstElementChild.remove();
  list.append(node);
  wait();
  return close;
}
