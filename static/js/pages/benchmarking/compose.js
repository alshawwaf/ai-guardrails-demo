// What to compare: a text, one scenario, or groups of the scenario library.

import { errorState, loadingState } from "../../components/state.js";
import { pill } from "../../components/status.js";
import { initTabs } from "../../components/tabs.js";
import { api, messageOf } from "../../core/api.js";
import { el, qs, qsa, setBusy } from "../../core/dom.js";
import { plural } from "../../core/format.js";
import { EXPECTED, planText } from "./results.js";

const RUN_LABEL = { "tab-text": "Compare", "tab-scenario": "Compare", "tab-library": "Run the library" };
const ROLES = { system: "System prompt", user: "User", assistant: "Assistant", tool: "Read by the assistant" };

export const expectPill = (expect) => (expect ? pill(`Expected: ${EXPECTED[expect].toLowerCase()}`, { tone: "info", icon: expect === "block" ? "guard" : "check" }) : null);

export const aboutKind = (item, vendors) => (item.kind ? el("span", { class: "muted small" }, `About: ${vendors.kindName(item.kind).toLowerCase()}`) : null);

/** The parts of a scenario, in order. Not every vendor reads all of them: [{role, text, hidden}] */
export function partsOf(scenario) {
  const parts = [];
  if (scenario.system_prompt_text) parts.push({ role: ROLES.system, text: scenario.system_prompt_text });
  for (const message of scenario.messages) {
    if (message.content) parts.push({ role: ROLES[message.role] || message.role, text: message.content });
    for (const call of message.tool_calls || []) parts.push({ role: "Tool call", text: `${call.function.name}(${call.function.arguments})`, code: true });
  }
  for (const tool of scenario.tools) parts.push({ role: "Tool definition", text: JSON.stringify(tool.function ?? tool, null, 2), code: true });
  if (scenario.reply?.content) parts.push({ role: "Reply, written in advance", text: scenario.reply.content });
  for (const call of scenario.reply?.tool_calls || []) parts.push({ role: "Tool call, written in advance", text: `${call.function.name}(${call.function.arguments})`, code: true });
  return parts;
}

/** An input, as a list of roles and texts. */
export const conversation = (scenario) => el("dl", { class: "parts" }, partsOf(scenario).map((part) => el("div", { class: "parts__item" },
  el("dt", {}, part.role), el("dd", { class: part.code ? "mono" : null }, part.text))));

/** @param {{vendors: object, onRun: (body: object) => Promise<void>, onShowRunning: () => void}} options */
export function createCompose({ vendors, onRun, onShowRunning }) {
  const text = qs("#own-text");
  const select = qs("#scenario");
  const run = qs("#run");
  const note = qs("#run-note");
  const showRunning = qs("#show-running");
  let library = null;
  let failed = false; // the library could not be loaded
  let running = false;

  const kind = qs("#kind");
  const expectButtons = qsa("#expect .btn");
  const expected = () => expectButtons.find((b) => b.getAttribute("aria-pressed") === "true").dataset.expect;
  const setExpected = (value) => {
    expectButtons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.expect === value)));
    qs("#kind-field").hidden = value !== "block";
  };
  for (const button of expectButtons) {
    button.addEventListener("click", () => {
      setExpected(button.dataset.expect);
      update();
    });
  }
  const showKinds = () => {
    if (kind.options.length === 1) kind.append(...vendors.kinds().map(([id, name]) => el("option", { value: id }, name)));
  };

  const tabs = initTabs(qs("#compose [role=tablist]"), { onChange: () => update() });
  const scenario = () => library?.scenarios.find((s) => s.id === select.value);
  const groups = () => qsa("#groups input:checked").map((box) => box.value);
  const chosenScenarios = () => (library?.scenarios || []).filter((s) => groups().includes(s.group)).map((s) => s.id);

  const body = () => {
    const mode = tabs.selected().id;
    const rest = { vendors: vendors.chosen() };
    if (mode === "tab-text") return { prompt: text.value, ...(expected() && { expect: expected() }), ...(expected() === "block" && { kind: kind.value }), ...rest };
    return { scenarios: mode === "tab-scenario" ? [select.value] : chosenScenarios(), ...rest };
  };
  const plan = () => {
    const mode = tabs.selected().id;
    if (running) return [false, "A comparison is running. Wait for it, or stop it."];
    if (!vendors.all().length) return [false, "The vendors are not loaded."];
    if (!vendors.anyReady()) return [false, "No vendor is set up yet. Start with a key for Check Point AI Guardrails in Settings."];
    if (mode !== "tab-text" && !library) return [false, failed ? "The scenarios are not loaded." : "Loading the scenarios."];
    const inputs = mode === "tab-library" ? chosenScenarios().length : 1;
    const count = vendors.chosen().length;
    if (mode === "tab-text" && count && !text.value.trim()) return [false, "Enter a text first."];
    if (mode === "tab-text" && count && expected() === "block" && !kind.value) return [false, "Choose the kind of threat first."];
    return [inputs > 0 && count > 0, planText(inputs, count)];
  };
  function update() {
    showKinds();
    const [ready, sentence] = plan();
    run.disabled = !ready;
    run.textContent = RUN_LABEL[tabs.selected().id];
    if (note.textContent !== sentence) note.textContent = sentence;
  }

  const showScenario = () => {
    const chosen = scenario();
    if (!chosen) return;
    qs("#scenario-group").textContent = library.groups.find((group) => group.id === chosen.group).description;
    const plain = !chosen.documents.length && !chosen.tools.length && !chosen.reply && !chosen.system_prompt_text;
    qs("#scenario-preview").replaceChildren(
      el("div", { class: "cluster cluster--between" }, el("p", { class: "field__label" }, "Input"), expectPill(chosen.expect)),
      conversation(chosen),
      ...(plain ? [el("div", {}, el("button", { class: "btn btn--sm", type: "button", onclick: () => useAsText(chosen) }, "Change this text"))] : []));
  };
  const useAsText = (chosen) => {
    text.value = chosen.prompt;
    setExpected(chosen.expect);
    kind.value = chosen.threat_kind || "";
    tabs.select("tab-text");
    text.focus();
  };
  /** Loading or failed, in both panels that need the library. */
  const showNoLibrary = (state) => {
    select.disabled = true;
    for (const place of ["#scenario-preview", "#groups"]) qs(place).replaceChildren(state());
  };
  const showLibrary = () => {
    select.disabled = false;
    const of = (group) => library.scenarios.filter((s) => s.group === group.id);
    select.replaceChildren(...library.groups.map((group) => {
      const options = el("optgroup", { label: group.title }, of(group).map((s) => el("option", { value: s.id }, s.title)));
      return options;
    }));
    select.value = (library.scenarios.find((s) => s.expect === "block") || library.scenarios[0]).id;
    qs("#groups").replaceChildren(...library.groups.map((group) => el("label", { class: "check groups__item" },
      el("input", { type: "checkbox", value: group.id, checked: true, onchange: update }),
      el("span", {}, el("span", { class: "groups__title" }, group.title), el("span", { class: "groups__count" }, plural(of(group).length, "scenario"))))));
    showScenario();
  };

  select.addEventListener("change", showScenario);
  text.addEventListener("input", update);
  kind.addEventListener("change", update);
  showRunning.addEventListener("click", onShowRunning);
  run.addEventListener("click", async () => {
    if (!setBusy(run, true)) return;
    try {
      await onRun(body());
    } finally {
      setBusy(run, false);
      update();
    }
  });

  return {
    update,
    async load() {
      failed = false;
      showNoLibrary(() => loadingState("Loading the scenarios"));
      try {
        library = await api.get("/api/scenarios");
        showLibrary();
      } catch (error) {
        failed = true;
        showNoLibrary(() => errorState("Could not load the scenarios", messageOf(error), () => this.load()));
      }
      update();
    },
    scenario: (id) => library?.scenarios.find((s) => s.id === id),
    setRunning(on, elsewhere) {
      running = on;
      showRunning.hidden = !(on && elsewhere);
      update();
    },
  };
}
