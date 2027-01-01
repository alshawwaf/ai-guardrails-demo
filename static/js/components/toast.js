// Short messages in the corner. An error stays until it is closed; the others leave on their own.

import { el, placeMessages } from "../core/dom.js";
import { icon } from "./icons.js";

const KINDS = {
  success: { tone: "ok", icon: "check", ms: 5000 },
  info: { tone: "info", icon: "info", ms: 6000 },
  warning: { tone: "warn", icon: "alert", ms: 9000 },
  error: { tone: "bad", icon: "error", ms: 0 },
};
const MAX_VISIBLE = 4;

let region = null;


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

  region ??= el("div", { class: "toasts", role: "region", "aria-label": "Messages" });
  placeMessages(region);
  while (region.childElementCount >= MAX_VISIBLE) region.firstElementChild.remove();
  region.append(node);
  wait();
  return close;
}
