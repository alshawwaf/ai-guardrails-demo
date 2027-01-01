// Example runs for a start without a key, or for a meeting in which AI Guardrails does not answer.
// Every one is labelled, in the list and in its result.

import { isSignedOut, messageOf } from "../../core/api.js";
import { el } from "../../core/dom.js";
import { callout, verdictBadge } from "../../components/status.js";
import { errorState, loadingState } from "../../components/state.js";
import { createAgentView } from "../../components/trace/agent.js";
import { createComparison } from "../../components/trace/compare.js";
import { createTraceView } from "../../components/trace/view.js";
import { loadSample, loadSamples } from "./calls.js";

// How to show each kind of sample. A kind that is not in here is not offered.
const VIEWS = {
  run: (sample) => createTraceView(sample.result.trace).element,
  comparison: (sample, secrets) => el("div", { class: "stack" }, el("p", {}, sample.description), createComparison(sample.result, { secrets }).element),
  agent: (sample) => el("div", { class: "stack" }, el("p", {}, sample.description), createAgentView(sample.result.trace).element),
};

/** Why there are samples and no live scan: what the list says above them. */
const REASON = {
  missing: ["info", "There is no key for AI Guardrails yet, so nothing can be scanned", "Look at a sample to see what a run shows.", "Add a key", "to scan for real."],
  failed: ["warn", "AI Guardrails does not work at the moment, so a live scan will fail", "These samples need no service.", "Check the settings", "to scan for real."],
};

/** @param {{secrets: string[], onChosen: (scenarioId: string) => void, onBusy: () => void, onList: (list: HTMLElement, scenario: object|null) => void, onOpen: (content: HTMLElement, about: object) => void}} options */
export function createSamples({ secrets, onChosen, onBusy, onList, onOpen }) {
  let all = null;
  let wanted = 0; // only the newest request may draw

  /** @param {object|null} scenario the one that is chosen in the library
      @param {"missing"|"failed"} reason why there is no live scan */
  const list = async (scenario, reason) => {
    const mine = ++wanted;
    try {
      if (!all) {
        onList(loadingState("Loading the samples"), scenario);
        all = (await loadSamples()).filter((sample) => Object.hasOwn(VIEWS, sample.kind));
      }
      if (mine === wanted) onList(draw(scenario, reason), scenario);
    } catch (error) {
      if (mine === wanted && !isSignedOut(error)) onList(errorState("Could not load the samples", messageOf(error), () => list(scenario, reason)), scenario);
    }
  };

  const open = async (sample) => {
    if (sample.scenario_id) onChosen(sample.scenario_id); // first, because it lists the samples again
    const mine = ++wanted;
    onBusy();
    try {
      const full = await loadSample(sample.id);
      if (mine === wanted) onOpen(VIEWS[full.kind](full, secrets), { title: full.title });
    } catch (error) {
      if (mine === wanted && !isSignedOut(error)) onOpen(errorState("Could not load the sample", messageOf(error), () => open(sample)), { title: sample.title });
    }
  };

  const card = (sample) => el("button", { class: "card card--tight card--action sample", type: "button", dataset: { sample: sample.id }, onclick: () => open(sample) },
    el("span", { class: "sample__title" }, sample.title),
    el("span", { class: "small muted" }, sample.description),
    el("span", { class: "cluster" }, sample.verdicts.map(verdictBadge)),
    el("span", { class: "sample__label" }, sample.label));

  const draw = (scenario, reason) => {
    const [tone, title, text, link, rest] = REASON[reason];
    const isFirstVisit = reason === "missing" && !scenario; // the steps of start.js say it then, with more room
    const own = all.filter((sample) => scenario && sample.scenario_id === scenario.id);
    const others = all.filter((sample) => !own.includes(sample));
    return el("div", { class: "stack" },
      !isFirstVisit && callout(tone, title, el("p", {}, `${text} `, el("a", { href: "/settings#guardrails" }, link), ` ${rest}`)),
      own.length > 0 && [el("h3", {}, "For this scenario"), el("div", { class: "samples" }, own.map(card))],
      el("h3", {}, own.length ? "Other samples" : isFirstVisit ? "Or look at a sample first, without a key" : "Samples"),
      el("div", { class: "samples" }, others.map(card)));
  };

  /** Something else is shown now, so an answer that is still on its way must not replace it. */
  const cancel = () => { wanted += 1; };

  return { list, cancel };
}
