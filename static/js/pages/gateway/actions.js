// The buttons of an error or a check. The server names the actions; this file knows what each does.

import { callout } from "../../components/status.js";
import { el, setBusy } from "../../core/dom.js";
import { post } from "./api.js";
import { errorBlock } from "./blocks.js";
import { openRollback } from "./rollback.js";
import { pageUrl, setStatus } from "./state.js";

let httpsFix = null;
/** Preflight opens its HTTPS Inspection card in place; the other pages go there. */
export const onHttpsFix = (open) => { httpsFix = open; };

function openHttpsFix(addRule) {
  if (httpsFix) httpsFix(addRule);
  else window.location.assign(pageUrl("preflight", `fix=${addRule ? "https-rule" : "https"}`));
}

/** Trust the gateway's outbound CA, read from the management server, for the prompts of this app. */
async function trustOutboundCa() {
  const data = await post("outbound-ca", { from_management: true });
  setStatus(data.status);
  const cert = data.certificate || {};
  return callout("ok", "The outbound CA of the gateway is trusted now",
    el("p", {}, [cert.name, cert["valid-to"] && `valid to ${cert["valid-to"]}`].filter(Boolean).join(", ")));
}

async function discardChanges() {
  const data = await post("discard");
  setStatus(data.status);
  return callout("ok", data.discarded ? "The unpublished changes are discarded" : "There was nothing to discard");
}

/** A button that runs `task` and shows what it returns, or its error, in `output`. */
function taskButton(action, task, output, onDone) {
  const button = el("button", { class: "btn", type: "button", dataset: { action: action.id }, onclick: async () => {
    if (!setBusy(button, true)) return;
    output.replaceChildren();
    try {
      output.replaceChildren(await task());
      onDone?.();
    } catch (error) {
      output.replaceChildren(errorBlock(error, { actions: false }));
    } finally {
      setBusy(button, false);
    }
  } }, action.label);
  return button;
}

/** One button, or null for an action this page does not know. */
export function actionButton(action, output, onDone) {
  const button = (onclick) => el("button", { class: "btn", type: "button", dataset: { action: action.id }, onclick }, action.label);
  switch (action.id) {
    case "rollback":
      return action.rollback_id ? button(() => openRollback(action.rollback_id)) : null;
    case "https_fix":
      return button(() => openHttpsFix(false));
    case "https_rule":
      return button(() => openHttpsFix(true));
    case "outbound_ca":
      return taskButton(action, trustOutboundCa, output, onDone);
    case "discard":
      return taskButton(action, discardChanges, output, onDone);
    case "configure":
    case "connect":
      return el("a", { class: "btn", href: pageUrl(action.id) }, action.label);
    default:
      return null;
  }
}

/** All buttons of an error with the place for their answer, or null when there are none. */
export function actionButtons(actions, onDone) {
  const output = el("div", { class: "gw-output" });
  const buttons = (actions || []).map((action) => actionButton(action, output, onDone)).filter(Boolean);
  return buttons.length > 0 && el("div", { class: "stack stack--tight" }, el("div", { class: "cluster" }, buttons), output);
}
