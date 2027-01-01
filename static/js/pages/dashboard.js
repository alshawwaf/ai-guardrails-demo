// Dashboard: what happened in the chosen time. The database counts; this page shows it, and
// asks again while it is open.

import { icon } from "../components/icons.js";
import { emptyState, errorState, loadingState } from "../components/state.js";
import { api, isSignedOut, messageOf } from "../core/api.js";
import { announce, el, qs } from "../core/dom.js";
import { latestOnly, poll } from "../core/poll.js";
import { createActivity } from "./dashboard/activity.js";
import { createFindings } from "./dashboard/findings.js";
import { createLatest } from "./dashboard/latest.js";
import { RANGES, clock, describePeriod, periodParams, readPeriod, savedStart, startDemo, writePeriod } from "./dashboard/period.js";
import { createHeadline, createResults } from "./dashboard/results.js";
import { createModels, createStepTimes } from "./dashboard/speed.js";
import { reportPeriod, reportTitle, sources } from "./dashboard/words.js";

const REFRESH_EVERY = 10000;

export function init() {
  let period = readPeriod(window.location.search);
  let data = null; // the last answer, null while there is none to show
  let shownAt = null;

  const root = qs("#dashboard");
  const lead = qs("#dashboard-sources");
  const freshness = qs("#dashboard-fresh");
  const print = el("button", { class: "btn", type: "button", onclick: () => window.print() }, icon("download"), "Export report");
  const times = createTimes({ onPick: show, onStart: () => show(startDemo()) });
  const headline = createHeadline();
  const results = createResults();
  const activity = createActivity();
  const speed = createStepTimes();
  const parts = [headline, results, activity, createFindings(), speed, createModels(), createLatest()];
  const [, , , findings, , models, latest] = parts;
  const reportHead = el("div", { class: "dash-report" });
  const numbers = el("div", { class: "dash", hidden: true }, reportHead,
    el("section", { class: "card dash-first", "aria-label": "Summary" }, headline.element, results.element),
    activity.element, findings.element, speed.element, models.element, latest.element);
  const notice = el("div", { tabindex: "-1" }, loadingState("Counting the runs"));

  print.hidden = true;
  qs("#dashboard-actions").append(print);
  qs("#dashboard-times").append(times.element, freshness);
  root.append(numbers, el("div", { class: "card dash-notice" }, notice));

  // ---- loading

  const fetchNumbers = latestOnly((signal) => api.get("/api/analytics", { params: periodParams(period), signal }));

  function show(next) {
    period = next;
    history.pushState(null, "", `${window.location.pathname}${writePeriod(period)}`);
    return load().then((isDrawn) => isDrawn && announce(`Numbers ${describePeriod(period)}`));
  }

  /** Resolves to true when new numbers were drawn. */
  async function load({ quietly = false } = {}) {
    times.update(period);
    if (!quietly) numbers.setAttribute("aria-busy", "true");
    let isDrawn = false;
    try {
      const answer = await fetchNumbers();
      if (!answer) return false; // a newer request is on its way
      shownAt = new Date();
      await draw(answer);
      showFreshness(`Updated ${clock(shownAt)}`);
      isDrawn = true;
    } catch (error) {
      if (isSignedOut(error)) return false;
      // The numbers stay, and the page says how old they are.
      if (quietly && data) showFreshness(`Not up to date since ${clock(shownAt)}`, messageOf(error));
      else showFailure(error);
    }
    numbers.removeAttribute("aria-busy");
    return isDrawn;
  }

  /** How old the numbers are. `problem`: why they are not newer. */
  function showFreshness(text, problem = "") {
    freshness.className = problem ? "pill pill--failed tone-warn" : "dash-fresh";
    freshness.title = problem;
    freshness.replaceChildren(...(problem ? [icon("error")] : []), text);
  }

  function showFailure(error) {
    data = null;
    showFreshness("");
    lead.textContent = "";
    lead.hidden = true;
    showNotice(errorState("Could not load the numbers", messageOf(error), () => {
      showNotice(loadingState("Counting the runs"));
      notice.focus(); // the button is gone
      load();
    }));
  }

  function showNotice(node) {
    const next = el("div", { tabindex: "-1" }, node);
    // Every refresh comes here. Drawing the same again would take the focus from a button.
    if (!next.isEqualNode(notice)) notice.replaceChildren(...next.childNodes);
    notice.parentElement.hidden = !node;
    numbers.hidden = print.hidden = Boolean(node);
  }

  // ---- drawing

  async function draw(next) {
    const before = data;
    data = next;
    lead.textContent = sources(next.kinds);
    lead.hidden = !lead.textContent;
    qs("#dashboard-times").hidden = !next.saved_runs && !period.since; // nothing to choose from yet
    if (!next.total_runs) {
      showNotice(await emptyNotice(next));
      return;
    }
    showNotice(null);
    reportHead.replaceChildren(el("p", { class: "dash-report__title" }, "AI Guardrails report"),
      el("p", {}, `${reportPeriod(next.period)}. ${sources(next.kinds)}`));
    // Drawing the same again would close a tooltip and take the focus from a link.
    if (before && sameNumbers(before, next) && !numbers.hasAttribute("aria-busy")) return;
    const focused = numbers.contains(document.activeElement) ? document.activeElement.getAttribute("href") : null;
    await Promise.all(parts.map((part) => part.update(next, period)));
    if (focused && !numbers.contains(document.activeElement)) {
      [...numbers.querySelectorAll("a")].find((link) => link.getAttribute("href") === focused)?.focus();
    }
  }

  async function emptyNotice({ saved_runs: saved }) {
    const playground = el("a", { class: "btn btn--primary", href: "/playground" }, "Open the Playground");
    if (period.since) {
      return emptyState("Ready for your demo", `Every run from ${clock(period.since)} on is counted here. This page updates by itself. Earlier runs are still in Logs.`, playground);
    }
    if (saved) {
      const actions = el("div", { class: "cluster" }, playground,
        period.range !== "30d" && el("button", { class: "btn", type: "button", onclick: () => show({ range: "30d" }) }, "Show the last 30 days"));
      return emptyState(`No runs ${describePeriod(period)}`, "Choose a longer time, or send a prompt.", actions);
    }
    return firstNotice(await api.get("/api/readiness").catch(() => null), playground);
  }

  // ---- the report

  window.addEventListener("beforeprint", () => {
    if (!data?.total_runs) return;
    const title = document.title;
    document.title = reportTitle(data); // the browser suggests it as the name of the file
    setPrinting(true);
    window.addEventListener("afterprint", () => { document.title = title; setPrinting(false); }, { once: true });
  });
  // A picture does not grow or shrink with the paper, so the boxes get the width of the paper first.
  function setPrinting(on) {
    numbers.classList.toggle("is-printing", on);
    activity.resize();
    speed.resize();
  }

  window.addEventListener("popstate", () => {
    period = readPeriod(window.location.search);
    load();
  });
  poll(() => load({ quietly: true }), REFRESH_EVERY);
  return load();
}

/** True when nothing but the end of the period moved on. */
export function sameNumbers(before, after) {
  const counted = ({ period, recent_logs: logs, ...rest }) => JSON.stringify([rest, period.step_seconds]);
  return counted(before) === counted(after);
}

/** Nothing was ever saved. Says what is missing first. */
function firstNotice(readiness, playground) {
  if (readiness && !readiness.can_scan) {
    playground.classList.remove("btn--primary");
    return [emptyState("No runs yet", "Add a key for AI Guardrails, then send a prompt in the Playground. Its result is counted here.",
      el("div", { class: "cluster" }, el("a", { class: "btn btn--primary", href: "/settings#guardrails" }, "Add a key"), playground)), previewOfPage()];
  }
  return [emptyState("No runs yet", "Send a prompt in the Playground. Its result is counted here, and this page updates by itself.", playground), previewOfPage()];
}

/** In words and not as an empty chart: zeros would look like a result. */
function previewOfPage() {
  const item = (name, title, text) => el("li", {}, icon(name, { large: true }), el("div", {}, el("p", { class: "dash-preview__title" }, title), el("p", { class: "muted small" }, text)));
  return el("ul", { class: "dash-preview" },
    item("blocked", "What was stopped", "Blocked, masked and passed runs, and where a threat was stopped."),
    item("search", "What was found", "Every detector, with a link to the runs in which it found something."),
    item("guard", "What scanning costs", "The time of each scan next to the time of the model."));
}

/** The row above the numbers: the demo, when there is one, and the ranges. */
function createTimes({ onPick, onStart }) {
  const group = el("div", { class: "segmented", role: "group", "aria-label": "Time" });
  const start = el("button", { class: "btn btn--ghost", type: "button", onclick: onStart, title: "Count from now on. Nothing is deleted." }, icon("play"), "Start a demo");
  return {
    element: el("div", { class: "dash-times" }, group, start),
    update(period) {
      const since = period.since || savedStart();
      const choices = [...(since ? [[`Since ${clock(since)}`, { since }]] : []), ...Object.entries(RANGES).map(([range, label]) => [label, { range }])];
      const focused = group.contains(document.activeElement);
      group.replaceChildren(...choices.map(([label, value]) => {
        const on = value.since ? value.since === period.since : value.range === period.range;
        return el("button", { class: "btn", type: "button", "aria-pressed": String(on), onclick: () => onPick(value) }, label);
      }));
      if (focused) group.querySelector("[aria-pressed=true]").focus();
    },
  };
}
