// Gateway Mode: the six steps under /gateway/. This file reads the status and starts the module of
// the step that is open. The steps are in js/pages/gateway/, one file each.

import { loadingState } from "../components/state.js";
import { callout } from "../components/status.js";
import { el, qs } from "../core/dom.js";
import { errorBlock } from "./gateway/blocks.js";
import { startConfigure } from "./gateway/configure.js";
import { startConnect } from "./gateway/connect.js";
import { startDemo } from "./gateway/demo.js";
import { startDiagnostics } from "./gateway/diagnostics.js";
import { startInstall } from "./gateway/install.js";
import { startPreflight } from "./gateway/preflight.js";
import { drawRail } from "./gateway/rail.js";
import { hook, onStatus, openPage, refreshStatus } from "./gateway/state.js";

const PAGES = {
  connect: startConnect, preflight: startPreflight, configure: startConfigure,
  install: startInstall, demo: startDemo, diagnostics: startDiagnostics,
};
const SLOW_MS = 400;

function drawNotices(status) {
  const warnings = [...new Set([...(status.web.warnings || []), ...(status.warnings || [])])];
  hook("page-notices").replaceChildren(...warnings.map((warning) => callout("warn", null, el("p", {}, warning))));
}

export async function init() {
  const root = qs(".gateway-page");
  openPage(root);
  const waiting = setTimeout(() => hook("page-notices").replaceChildren(loadingState("Reading the state of the console")), SLOW_MS);
  try {
    await refreshStatus();
  } catch (error) {
    hook("page-notices").replaceChildren(errorBlock(error), el("div", {}, el("button", { class: "btn", type: "button", onclick: () => window.location.reload() }, "Try again")));
    return;
  } finally {
    clearTimeout(waiting);
  }
  onStatus(drawRail);
  onStatus(drawNotices);
  qs("[data-step-link][aria-current]", root).scrollIntoView({ block: "nearest", inline: "center" }); // on a phone the line scrolls
  PAGES[root.dataset.step]();
}
