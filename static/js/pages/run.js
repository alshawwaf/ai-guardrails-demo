// The page of one saved run: to look at it again, to send the address to a colleague, and to
// print it for the customer. Playground runs are drawn by components/trace/.
//
//   run/about.js    title and facts, without any DOM
//   run/summary.js  a run without a trace

import { ApiError, api, isSignedOut } from "../core/api.js";
import { el } from "../core/dom.js";
import { icon } from "../components/icons.js";
import { SHORTCUT, createShortcuts } from "../components/shortcuts.js";
import { errorState } from "../components/state.js";
import { createComparison } from "../components/trace/compare.js";
import { copyButton } from "../components/trace/copy.js";
import { whatCameIn } from "../components/trace/flow.js";
import { createRunView } from "../components/trace/run.js";
import { factsOf, playgroundUrl, titleOf } from "./run/about.js";
import { createSummary } from "./run/summary.js";

const BOTH = "#both"; // the address of a comparison: both of its runs on one page

const loadRun = (id) => api.get(`/api/runs/${encodeURIComponent(id)}`);
// The made-up codes of the system prompts, so that one that leaked can be named.
const loadSecrets = async () => (await api.get("/api/scenarios")).system_prompts.map((preset) => preset.secret).filter(Boolean);

function head(title, kind, facts, { again }) {
  return [
    el("a", { class: "run__back", href: "/logs" }, icon("left"), "All runs in Logs"),
    el("header", { class: "run__head" },
      el("div", { class: "run__name" },
        el("p", { class: "only-print run__maker" }, "AI Guardrails Playground"),
        el("p", { class: "run__kind" }, kind),
        el("h1", {}, title)),
      el("div", { class: "run__actions" },
        again && el("a", { class: "btn", href: again }, icon("play"), "Open in the Playground"),
        copyButton("Copy the link", () => window.location.href, { small: false }),
        el("button", { class: "btn btn--primary", type: "button", title: "The print window can also save a PDF", onclick: () => window.print() }, icon("document"), "Print or save as PDF"))),
    el("dl", { class: "run__facts" }, facts.map(([name, value]) => el("div", {}, el("dt", {}, name), el("dd", {}, value)))),
  ];
}

/** Paper cannot be opened: unfold what is folded, and fold it again afterwards. */
function unfoldForPrint(root) {
  let opened = [];
  window.addEventListener("beforeprint", () => {
    opened = [...root.querySelectorAll("details.fold:not([open])")];
    for (const details of opened) details.open = true;
  });
  window.addEventListener("afterprint", () => { for (const details of opened) details.open = false; });
}

function single(run, other) {
  const { trace } = run;
  return [
    head(titleOf(run), "Report of one run", factsOf(run), { again: playgroundUrl(run) }),
    other && el("nav", { class: "run__sides", "aria-label": "Comparison" },
      el("p", {}, `One side of a comparison: ${trace.compare.side === "protected" ? "with" : "without"} AI Guardrails.`),
      el("a", { href: `/runs/${encodeURIComponent(other)}` }, "See the other side"),
      el("a", { href: BOTH }, "See both")),
    el("div", { class: "card run__body" }, trace ? [el("h2", { class: "sr-only" }, "What happened"), createRunView(trace, { revealed: true }).element] : createSummary(run)),
  ];
}

function pair(runs, secrets) {
  const [unprotected, guarded] = ["unprotected", "protected"].map((side) => runs.find((run) => run.trace.compare.side === side));
  const sameForBoth = factsOf(guarded).filter(([name]) => !["Source", "Scans", "Run ID"].includes(name));
  const view = createComparison({ unprotected, protected: guarded }, { secrets }).element;
  // The playground has the input in the composer. Here it follows the two paths.
  view.querySelector(".sides").after(el("section", { class: "run__input" }, el("h3", {}, "What came in"), whatCameIn(guarded.trace, true)));
  return [
    head(titleOf(guarded), "Report of a comparison", [...sameForBoth, ["Run ID, without", unprotected.id], ["Run ID, with", guarded.id]], { again: playgroundUrl(guarded) }),
    el("nav", { class: "run__sides", "aria-label": "Comparison" },
      el("p", {}, "The same input, sent twice."),
      el("a", { href: `/runs/${encodeURIComponent(unprotected.id)}` }, "Only the run without AI Guardrails"),
      el("a", { href: `/runs/${encodeURIComponent(guarded.id)}` }, "Only the run with AI Guardrails")),
    el("div", { class: "card run__body" },
      el("h2", { class: "sr-only" }, "What happened"),
      view),
  ];
}

export async function init() {
  const root = document.getElementById("run");
  const { run: id, otherSide } = root.dataset;
  const loading = [...root.childNodes];
  let run = null;

  const draw = async () => {
    try {
      run ??= await loadRun(id);
      const both = otherSide && window.location.hash === BOTH;
      const content = both ? pair([run, await loadRun(otherSide)], await loadSecrets()) : single(run, otherSide);
      root.replaceChildren(...content.flat().filter(Boolean));
      document.title = `${root.querySelector("h1").textContent} - AI Guardrails Playground`; // also the name of the PDF
    } catch (error) {
      if (isSignedOut(error)) return;
      if (!(error instanceof ApiError)) console.error(error);
      root.replaceChildren(el("h1", {}, "Run"), errorState("The run could not be loaded", error.message, () => {
        root.replaceChildren(...loading);
        draw();
      }));
    }
  };

  window.addEventListener("hashchange", draw);
  unfoldForPrint(root);
  createShortcuts([SHORTCUT.inspect, SHORTCUT.reveal]);
  await draw();
}
