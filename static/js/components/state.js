// What a list or a panel shows when it has no data: loading, empty, or failed.

import { el } from "../core/dom.js";
import { icon } from "./icons.js";

export function loadingState(text = "Loading") {
  return el("div", { class: "state", role: "status" }, el("span", { class: "spinner spinner--lg", "aria-hidden": "true" }), el("p", {}, text));
}

export function emptyState(title, text, action = null) {
  return el("div", { class: "state" }, el("p", { class: "state__title" }, title), text && el("p", {}, text), action);
}

export function errorState(title, text, onRetry = null) {
  return el("div", { class: "state", role: "alert" },
    icon("error", { large: true }),
    el("p", { class: "state__title" }, title),
    text && el("p", {}, text),
    onRetry && el("button", { class: "btn", type: "button", onclick: onRetry }, icon("refresh"), "Try again"));
}
