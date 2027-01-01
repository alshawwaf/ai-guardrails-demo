// Gateway Mode: the six steps under /gateway/. This file reads the status and starts the module of
// the step that is open. The steps are in js/pages/gateway/, one file each.

import { callout } from "../components/status.js";
import { el, qs, qsa } from "../core/dom.js";
import { errorBlock } from "./gateway/blocks.js";
import { startConfigure } from "./gateway/configure.js";
import { startConnect } from "./gateway/connect.js";
import { startDemo } from "./gateway/demo.js";
import { startDiagnostics } from "./gateway/diagnostics.js";
import { startInstall } from "./gateway/install.js";
import { startPreflight } from "./gateway/preflight.js";
import { hook, onStatus, openPage, refreshStatus } from "./gateway/state.js";

const PAGES = {
  connect: startConnect, preflight: startPreflight, configure: startConfigure,
  install: startInstall, demo: startDemo, diagnostics: startDiagnostics,
};
const ORDER = ["connect", "preflight", "configure", "install", "demo"];

/** The line of steps: which are done, and which need attention. */
function drawSteps(status) {
  const reached = ORDER.indexOf(status.step);
  const isBlocked = Boolean(status.preflight) && !status.preflight.ok;
  qsa("[data-step-link]").forEach((link) => {
    const index = ORDER.indexOf(link.dataset.stepLink);
    let state = index >= 0 && index < reached ? "done" : "";
    if (link.dataset.stepLink === "preflight") state = isBlocked ? "attention" : status.preflight ? state : "";
    link.dataset.state = state;
    qs("[data-step-state]", link).textContent = { done: " (done)", attention: " (needs attention)" }[state] || "";
  });
}

function drawWhere(status) {
  const connection = status.connection || {};
  hook("where").textContent = status.connected
    ? [connection.server, connection.domain, status.gateway ? status.gateway.name : "no gateway chosen"].filter(Boolean).join(" › ")
    : "Not connected";
}

function drawNotices(status) {
  const warnings = [...new Set([...(status.web.warnings || []), ...(status.warnings || [])])];
  hook("page-notices").replaceChildren(...warnings.map((warning) => callout("warn", null, el("p", {}, warning))));
}

export async function init() {
  const root = qs(".gateway-page");
  openPage(root);
  try {
    await refreshStatus();
  } catch (error) {
    hook("page-notices").replaceChildren(errorBlock(error), el("div", {}, el("button", { class: "btn", type: "button", onclick: () => window.location.reload() }, "Try again")));
    return;
  }
  onStatus(drawSteps);
  onStatus(drawWhere);
  onStatus(drawNotices);
  qs("[data-step-link][aria-current]", root).scrollIntoView({ block: "nearest", inline: "center" }); // on a phone the line scrolls
  PAGES[root.dataset.step]();
}
