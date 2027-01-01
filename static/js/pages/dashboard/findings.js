// What the detectors found. A list of links with a bar in each, and not a picture: every line
// leads to its runs, also with the keyboard, and the numbers are always there to read.

import { emptyState } from "../../components/state.js";
import { detectorTag } from "../../components/status.js";
import { el } from "../../core/dom.js";
import { formatCount } from "../../core/format.js";
import { detectorInfo } from "../../domain/detectors.js";
import { logsUrl } from "./links.js";
import { findingsText, nothingFound } from "./words.js";

const SHOWN = 7;

export function createFindings() {
  const text = el("p", { class: "card__lead" });
  const body = el("div");
  let all = false;
  let last = null;

  function update(data, period) {
    last = [data, period];
    const threats = data.top_threats;
    text.textContent = findingsText(threats);
    text.hidden = !threats.length;
    if (!threats.length) {
      const nothing = nothingFound(data);
      body.replaceChildren(emptyState(nothing.title, nothing.text));
      return;
    }
    const most = threats[0].runs;
    // A button that reveals a single line would take the place of that line.
    const shown = all || threats.length <= SHOWN + 1 ? threats.length : SHOWN;
    body.replaceChildren(
      // Paper has no button, so it gets every line.
      el("ol", { class: "dash-bars" }, threats.map((threat, index) => line(threat, most, period, index < shown ? null : "dash-only-print"))),
      threats.length > shown
        ? el("button", { class: "btn btn--ghost btn--sm dash-more", type: "button", onclick: showAll }, `Show ${threats.length - SHOWN} more`) : "");
  }

  function showAll() {
    all = true;
    update(...last);
    body.querySelectorAll("a")[SHOWN].focus();
  }

  return {
    element: el("section", { class: "card dash-findings" },
      el("div", { class: "dash-card-head" }, el("h2", { class: "dash-title" }, "What was found"), text), body),
    update,
  };
}

function line({ name, runs }, most, period, className) {
  const bar = el("span", { class: "dash-bar__fill", dataset: { family: detectorInfo(name).family } });
  bar.style.width = `${(100 * runs) / most}%`;
  return el("li", { class: className }, el("a", { class: "dash-bar", href: logsUrl(period, { attack_vector: name }) },
    detectorTag(name), el("span", { class: "dash-bar__track" }, bar),
    el("span", { class: "dash-bar__value" }, formatCount(runs), el("span", { class: "sr-only" }, runs === 1 ? " run" : " runs"))));
}
