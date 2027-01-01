// Parts that several Gateway Mode pages show: errors, steps of a job, and the changes of a plan.

import { callout } from "../../components/status.js";
import { icon } from "../../components/icons.js";
import { el } from "../../core/dom.js";
import { actionButtons } from "./actions.js";
import { errorDetail } from "./api.js";
import { pageUrl } from "./state.js";
import { clockTime, readableTimes, stepState } from "./words.js";

const paragraph = (text) => text && el("p", {}, text);

export const textList = (items) => el("ul", { class: "gw-list" }, items.map((item) => el("li", {}, item)));

/** What another program said, word for word. */
export const quote = (text, title = "The server said") =>
  text && el("figure", { class: "gw-quote" }, el("figcaption", {}, title), el("blockquote", {}, String(text)));

/** Facts as term and value. `facts` is a list of [term, value]; empty values are left out. */
export function factList(facts) {
  const shown = facts.filter(([, value]) => ![null, undefined, false, ""].includes(value));
  return shown.length > 0 && el("dl", { class: "gw-facts" }, shown.map(([term, value]) => [el("dt", {}, term), el("dd", {}, value)]));
}

/** How to fix it: one sentence, or numbered steps. */
export function fixSteps(fix) {
  const steps = [fix || []].flat().filter(Boolean);
  if (!steps.length) return null;
  return el("div", { class: "gw-fix" }, el("p", { class: "gw-fix__title" }, "What to do"),
    steps.length === 1 ? el("p", {}, steps[0]) : el("ol", {}, steps.map((step) => el("li", {}, step))));
}

const JOB_PAGES = { preflight: ["preflight", "Preflight"], scene: ["demo", "Run the demo"], apply: ["install", "Approve and install"], rollback: ["install", "Approve and install"] };

/** "Another job is running": the page that shows that job. */
function jobLink(detail) {
  const job = detail.code === "web.job_running" && (detail.details || {}).job;
  const page = job && (job.label === "HTTPS fix" ? JOB_PAGES.preflight : JOB_PAGES[job.kind]);
  return page && el("p", {}, el("a", { href: pageUrl(page[0]) }, `See its progress on ${page[1]}`));
}

/**
 * An error: what happened, why, what to do next and whether something was changed.
 * @param {*} error what was thrown, or the error of a job
 * @param {{tone?: string, actions?: boolean, onAction?: () => void}} [options]
 */
export function errorBlock(error, { tone = "bad", actions = true, onAction } = {}) {
  const detail = errorDetail(error);
  const technical = factList([
    ["Error code", detail.code], ["While", detail.operation], ["Time", clockTime(detail.at)],
    ["Log", detail.log_file && `${detail.log_file}${detail.log_line ? `, line ${detail.log_line}` : ""}`],
  ]);
  return callout(tone, detail.what,
    paragraph(detail.why),
    quote(detail.server_said),
    fixSteps(detail.fix),
    detail.state && el("p", { class: "gw-state" }, el("strong", {}, "State: "), readableTimes(detail.state)),
    jobLink(detail),
    actions && actionButtons(detail.actions, onAction),
    technical && el("details", { class: "gw-more" }, el("summary", {}, "Technical details"), technical));
}

export const showError = (container, error, options) => container.replaceChildren(errorBlock(error, options));

// ------------------------------------------------------------------ steps of a job

export function stepList(steps) {
  return el("ol", { class: "gw-steps" }, (steps || []).map((step) => {
    const { label, tone, icon: name } = stepState(step.status);
    const isRunning = step.status === "running";
    return el("li", { class: `gw-step tone-${tone}`, dataset: { status: step.status || "pending" } },
      el("span", { class: "gw-step__mark" }, isRunning ? el("span", { class: "spinner", "aria-hidden": "true" }) : name && icon(name)),
      el("div", { class: "gw-step__body" },
        el("p", { class: "gw-step__title" }, step.title || step.id, el("span", { class: "sr-only" }, ` (${label})`)),
        step.message && el("p", { class: "gw-step__text" }, step.status === "manual" ? `You do this: ${step.message}` : step.message),
        isRunning && Number.isFinite(step.pct) && step.pct > 0 && el("progress", { class: "progress", max: "100", value: step.pct, "aria-label": step.title })),
      !["pending", undefined].includes(step.status) && step.at && el("time", { class: "gw-step__time", datetime: step.at }, clockTime(step.at)));
  }));
}

// ------------------------------------------------------------------ small parts

/** "Connect first" with the link to the page that helps. */
export function needCard(title, text, href, label) {
  return el("section", { class: "card state" }, el("p", { class: "state__title" }, title), el("p", {}, text),
    el("a", { class: "btn btn--primary", href }, label));
}

/** Turn a link into text that cannot be followed, and back. */
export function enableLink(link, enabled) {
  if (enabled) {
    link.setAttribute("href", link.dataset.href);
    link.removeAttribute("aria-disabled");
    link.removeAttribute("role");
  } else {
    link.removeAttribute("href");
    link.setAttribute("role", "link");
    link.setAttribute("aria-disabled", "true");
  }
}
