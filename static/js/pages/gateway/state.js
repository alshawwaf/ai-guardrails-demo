// What all Gateway Mode pages share: the page element, the last status of the server, and the
// links between the steps.

import { qs } from "../../core/dom.js";
import { get, setApiBase } from "./api.js";

let root = null;
let status = null;
const listeners = new Set();

export function openPage(element) {
  root = element;
  setApiBase(element.dataset.api);
}

export const currentStatus = () => status;

/** The element with data-gw="name". */
export const hook = (name) => qs(`[data-gw="${name}"]`, root);

/** Show or hide an element. */
export const show = (node, visible = true) => { node.hidden = !visible; };

let asked = 0;
let answered = 0;

export function setStatus(next) {
  answered = ++asked;
  status = next;
  listeners.forEach((listener) => listener(status));
  return status;
}

/** Call `listener` now and after every new status. */
export function onStatus(listener) {
  listeners.add(listener);
  if (status) listener(status);
}

/** Two requests can answer in the wrong order: an older answer never replaces a newer one. */
export async function refreshStatus() {
  const mine = ++asked;
  const next = await get("status");
  return mine < answered ? status : setStatus(next);
}

/** Address of a step: pageUrl("preflight", "run=1") */
export function pageUrl(step, query = "") {
  const url = root.dataset.api.replace(/api\/$/, step);
  return query ? `${url}?${query}` : url;
}

/** Read one value from the address and take the query away, so that a reload does not repeat it. */
export function takeQuery(name) {
  const value = new URLSearchParams(window.location.search).get(name);
  if (value !== null) window.history.replaceState(null, "", window.location.pathname + window.location.hash);
  return value;
}
