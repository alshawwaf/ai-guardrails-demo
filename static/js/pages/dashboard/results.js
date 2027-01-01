// The first card: how many runs were blocked, and how all runs ended.

import { icon } from "../../components/icons.js";
import { append, el } from "../../core/dom.js";
import { formatCount, plural } from "../../core/format.js";
import { verdictInfo } from "../../domain/verdicts.js";
import { logsUrl } from "./links.js";
import { blockedPlaces, headline, share } from "./words.js";

// Blocked first. Red and green are never neighbours, so the parts stay apart for everyone.
export const RESULT_ORDER = ["blocked", "masked", "detected_only", "scan_error", "model_error", "unknown", "not_scanned", "passed"];

export function createHeadline() {
  const element = el("div", { class: "dash-headline" });
  return {
    element,
    update(data) {
      const { count, title, text, tone, icon: name } = headline(data);
      const places = blockedPlaces(data.blocked_at);
      element.className = `dash-headline tone-${tone}`;
      element.replaceChildren();
      append(element, [
        el("div", { class: "dash-headline__icon" }, icon(name)),
        el("h2", { class: "dash-headline__title" },
          count !== null && el("span", { class: "dash-headline__count" }, formatCount(count)), count !== null && " ", title),
        el("p", { class: "dash-headline__text" }, text),
        places.length > 0 && el("ul", { class: "dash-headline__places" }, places.map((place) => el("li", {}, place))),
      ]);
    },
  };
}

/** A bar of all runs, and one line for each result that leads to its runs. */
export function createResults() {
  const title = el("h2", { class: "dash-title" });
  const bar = el("div", { class: "dash-split", "aria-hidden": "true" }); // the list below says the same
  const list = el("ul", { class: "dash-results" });
  return {
    element: el("div", { class: "dash-outcome" }, title, bar, list),
    update(data, period) {
      const total = data.total_runs;
      const present = RESULT_ORDER.filter((id) => data.verdicts[id]);
      title.textContent = `How ${total === 1 ? "1 run" : `${formatCount(total)} runs`} ended`;
      bar.replaceChildren(...present.map((id) => {
        const part = el("span", { class: partClass(id), title: `${verdictInfo(id).label}: ${formatCount(data.verdicts[id])}` });
        part.style.flexGrow = data.verdicts[id];
        return part;
      }));
      list.replaceChildren(...present.map((id) => {
        const info = verdictInfo(id);
        const runs = data.verdicts[id];
        return el("li", {}, el("a", { class: `dash-result tone-${info.tone}`, href: logsUrl(period, { verdict: [id] }), dataset: { verdict: id } },
          el("span", { class: partClass(id) }), el("span", { class: "dash-result__label" }, info.label),
          el("span", { class: "dash-result__count" }, formatCount(runs), el("span", { class: "sr-only" }, ` of ${plural(total, "run")},`)),
          el("span", { class: "dash-result__share" }, share(runs, total))));
      }));
    },
  };
}

function partClass(id) {
  const info = verdictInfo(id);
  return `dash-part tone-${info.tone}${info.failed ? " dash-part--failed" : ""}${id === "passed" ? " dash-part--quiet" : ""}`;
}
