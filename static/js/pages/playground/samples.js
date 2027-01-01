// Example runs for a start without a key. Every one is labelled, in the list and in its result.

import { isSignedOut } from "../../core/api.js";
import { el } from "../../core/dom.js";
import { callout, verdictBadge } from "../../components/status.js";
import { errorState, loadingState } from "../../components/state.js";
import { createTraceView } from "../../components/trace/view.js";
import { loadSample, loadSamples } from "./calls.js";

const SIDES = [["unprotected", "Without protection"], ["protected", "With AI Guardrails"]];

// How to show each kind of sample. A kind that is not in here is not offered.
const VIEWS = {
  run: (sample) => createTraceView(sample.result.trace).element,
  comparison: (sample) => {
    const place = el("div", {});
    const buttons = SIDES.map(([side, name]) => el("button", { class: "btn", type: "button", onclick: () => show(side) }, name));
    const show = (side) => {
      buttons.forEach((button, i) => button.setAttribute("aria-pressed", String(SIDES[i][0] === side)));
      place.replaceChildren(createTraceView(sample.result[side].trace).element);
    };
    show("unprotected");
    return el("div", { class: "stack" }, el("p", {}, sample.description), el("div", { class: "segmented", role: "group", "aria-label": "Side" }, buttons), place);
  },
};

/** @param {{onChosen: (scenarioId: string) => void, onBusy: () => void, onList: (list: HTMLElement) => void, onOpen: (content: HTMLElement, about: object) => void}} options */
export function createSamples({ onChosen, onBusy, onList, onOpen }) {
  let all = null;
  let wanted = 0; // only the newest request may draw
  let current = null; // the scenario that is chosen in the library
  const back = () => list(current);

  const list = async (scenario = null) => {
    const mine = ++wanted;
    current = scenario;
    try {
      if (!all) {
        onList(loadingState("Loading the samples"));
        all = (await loadSamples()).filter((sample) => Object.hasOwn(VIEWS, sample.kind));
      }
      if (mine === wanted) onList(draw(scenario));
    } catch (error) {
      if (mine === wanted && !isSignedOut(error)) onList(errorState("The samples could not be loaded", error.message, back));
    }
  };

  const open = async (sample) => {
    onChosen(sample.scenario_id); // first, because it lists the samples again
    const mine = ++wanted;
    onBusy();
    try {
      const full = await loadSample(sample.id);
      if (mine === wanted) onOpen(VIEWS[full.kind](full), { title: full.title, back });
    } catch (error) {
      if (mine === wanted && !isSignedOut(error)) onOpen(errorState("The sample could not be loaded", error.message, () => open(sample)), { title: sample.title, back });
    }
  };

  const card = (sample) => el("button", { class: "card card--tight card--action sample", type: "button", dataset: { sample: sample.id }, onclick: () => open(sample) },
    el("span", { class: "sample__title" }, sample.title),
    el("span", { class: "small muted" }, sample.description),
    el("span", { class: "cluster" }, sample.verdicts.map(verdictBadge)),
    el("span", { class: "sample__label" }, sample.label));

  const draw = (scenario) => {
    const own = all.filter((sample) => scenario && sample.scenario_id === scenario.id);
    const others = all.filter((sample) => !own.includes(sample));
    return el("div", { class: "stack" },
      callout("info", "There is no key for AI Guardrails yet, so nothing can be scanned",
        el("p", {}, "Look at a sample to see what a run shows. ", el("a", { href: "/settings#guardrails" }, "Add a key"), " to scan for real.")),
      own.length > 0 && [el("h3", {}, "For this scenario"), el("div", { class: "samples" }, own.map(card))],
      el("h3", {}, own.length ? "Other samples" : "Samples"),
      el("div", { class: "samples" }, others.map(card)));
  };

  return { list };
}
