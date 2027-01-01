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

export function setStatus(next) {
  status = next;
  listeners.forEach((listener) => listener(status));
  return status;
}

/** Call `listener` now and after every new status. */
export function onStatus(listener) {
  listeners.add(listener);
  if (status) listener(status);
}

export const refreshStatus = async () => setStatus(await get("status"));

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
