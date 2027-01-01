// Starts every page: the header, then the module named by <body data-page="…">.
// A page module exports init(). A page without a module (sign-in) has an empty data-page.

import { el } from "./core/dom.js";
import { watchTheme } from "./core/theme.js";
import { initHeader } from "./components/header.js";
import { callout } from "./components/status.js";

const PAGES = {
  playground: () => import("./pages/playground.js"),
  dashboard: () => import("./pages/dashboard.js"),
  logs: () => import("./pages/logs.js"),
  benchmarking: () => import("./pages/benchmarking.js"),
  gateway: () => import("./pages/gateway.js"),
  settings: () => import("./pages/settings.js"),
  run: () => import("./pages/run.js"),
  apidocs: () => import("./pages/apidocs.js"),
};

function showStartError() {
  document.getElementById("main")?.prepend(callout("bad", "This page did not start",
    el("p", {}, "A part of the page could not be loaded. Reload it. If that does not help, check that the app is running."),
    el("div", {}, el("button", { class: "btn btn--sm", type: "button", onclick: () => window.location.reload() }, "Reload the page"))));
}

async function start() {
  watchTheme();
  initHeader();
  const page = document.body.dataset.page;
  if (!page) return;
  try {
    if (!Object.hasOwn(PAGES, page)) throw new Error(`No page module named "${page}"`);
    const { init } = await PAGES[page]();
    await init();
  } catch (error) {
    console.error(error);
    showStartError();
  }
}

start();
