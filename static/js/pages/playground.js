// The playground: choose a scenario, send it, and see what AI Guardrails does with it.
//
//   playground/state.js      the input and the request, without any DOM
//   playground/readiness.js  the strip on top
//   playground/library.js    the scenarios and the notes for the presenter
//   playground/composer.js   prompt, context, scans and model
//   playground/result.js     the run or the comparison; components/trace/ draws the trace
//   playground/samples.js    example runs, and start.js the way to a first scan, both without a key
//   playground/batch.js      Run all
//   playground/agent.js      the agent, step by step

import { isSignedOut, messageOf } from "../core/api.js";
import { bringIntoView, qs } from "../core/dom.js";
import { SHORTCUT, createShortcuts } from "../components/shortcuts.js";
import { errorState } from "../components/state.js";
import { createAgent } from "./playground/agent.js";
import { createBatch } from "./playground/batch.js";
import { loadLibrary, loadProviders, loadWalkthroughs } from "./playground/calls.js";
import { createComposer } from "./playground/composer.js";
import { createLibrary } from "./playground/library.js";
import { createModelPicker } from "./playground/model-picker.js";
import { createReadiness } from "./playground/readiness.js";
import { createResult } from "./playground/result.js";

const place = (id) => document.getElementById(id);

/** What the address names, or "" when it is broken, for example "#%". */
function keyInAddress() {
  try {
    return decodeURIComponent(window.location.hash.slice(1));
  } catch {
    return "";
  }
}

/** Why the second note may not fit: the result differs from what the scenario expects, or it is another input now. */
function noteProblem({ scenario }, chosen) {
  if (!chosen || scenario?.outcome === "as_expected") return null;
  return scenario ? "ended_otherwise" : "changed";
}

export async function init() {
  const composerRoot = place("composer");
  const start = async () => {
    try {
      const [library, offer, walkthroughs] = await Promise.all([loadLibrary(), loadProviders(), loadWalkthroughs()]);
      build({ ...library, walkthroughs }, offer);
    } catch (error) {
      if (isSignedOut(error)) return;

      place("library").replaceChildren();
      composerRoot.replaceChildren(errorState("Could not load the Playground", messageOf(error), start));
    }
  };
  await start();
}

function build(library, offer) {
  let scenario = null;
  let scenarios = null;
  let startsWithResult = false;

  // Without a key there is nothing to send yet, so the first steps and the samples come before the composer.
  const arrange = () => {
    const [first, second] = startsWithResult && !scenario ? ["result", "composer"] : ["composer", "result"];
    if (place(first).nextElementSibling !== place(second)) place(second).before(place(first));
  };

  const readiness = createReadiness(place("readiness"), {
    onChange: (state) => {
      const hasKey = state.checks.find((check) => check.id === "guard")?.state !== "missing";
      composer.setKey(hasKey);
      result.setReadiness(state, composer.setup, scenario);
      startsWithResult = !hasKey;
      arrange();
      batch.setKey(hasKey);
      agent.setKey(hasKey);
      scenarios.setCovers(state.checks.find((check) => check.id === "project_mode")?.covers ?? null);
    },
  });
  const result = createResult(place("result"), {
    secrets: library.system_prompts.map((preset) => preset.secret).filter(Boolean),
    onSample: (id) => { if (id !== scenario?.id) scenarios.select(id); },
    onFinished: (data) => {
      scenarios.setRan(true, noteProblem((data.protected ?? data).trace, scenario));
      readiness.load(); // the run has shown whether the key and the model work
    },
  });
  const batch = createBatch(place("batch"), {
    scenarios: library.scenarios,
    onProgress: (text) => scenarios?.setProgress(text),
    onFinished: () => { scenarios.setRan(true); readiness.load(); },
  });
  const agent = createAgent(place("agent"), {
    onStart: () => scenarios.setRan(false),
    onFinished: () => { scenarios.setRan(true); readiness.load(); },
  });
  const picker = createModelPicker(offer, {
    onChange: (choice) => {
      readiness.setModel(choice);
      if (composer) result.plan(composer.setup, scenario);
    },
  });
  let composer = null;
  composer = createComposer(place("composer"), {
    presets: library.system_prompts,
    picker,
    onSetup: () => composer && result.plan(composer.setup, scenario),
    onSend: async (run) => {
      composer.setBusy(run.isComparison ? "comparison" : "run");
      scenarios.setRan(false);
      await result.run(run, scenario);
      composer.setBusy(null);
    },
  });
  const VIEWS = { prompt: ["composer", "result"], scenario: ["composer", "result"], agent: ["agent"], all: ["batch"] };
  scenarios = createLibrary(place("library"), library, {
    onSelect: ({ key, kind, item }) => {
      for (const id of new Set(Object.values(VIEWS).flat())) place(id).hidden = !VIEWS[kind].includes(id);
      // The choice is in the address, so a guide can link to it.
      history.replaceState(null, "", key ? `#${key}` : window.location.pathname);
      const main = qs(".playground__main");
      if (main.getBoundingClientRect().top < 0) bringIntoView(main, "start"); // the page still shows the last result
      if (kind === "all") batch.show();
      if (kind === "agent") agent.open(item);
      if (!VIEWS[kind].includes("composer")) return;
      scenario = item;
      arrange();
      composer.open(item);
      result.reset(composer.setup, scenario);
      if (!item) composer.focus();
    },
  });

  const openFromAddress = () => scenarios.select(keyInAddress());
  window.addEventListener("hashchange", openFromAddress);
  if (!openFromAddress()) result.reset(composer.setup, null);
  readiness.load();
  batch.look(); // it may still run, and its button says so
  picker.start();

  const { openHelp } = createShortcuts([
    { key: "n", label: "Next scenario", run: () => scenarios.step(1) },
    { key: "p", label: "Previous scenario", run: () => scenarios.step(-1) },
    { key: "/", label: "Search the scenarios", run: () => scenarios.search() },
    { key: "s", press: "S", shown: "S or Ctrl + Enter", label: "Send, or start the agent or Run all" },
    { key: "c", press: "C", label: "Compare without and with AI Guardrails" },
    { key: "arrowright", press: "ArrowRight", shown: "→", label: "Next step of the agent" },
    SHORTCUT.inspect,
    SHORTCUT.reveal,
    { key: "r", press: "R", label: "Open the page of this run, to print it" },
    { key: "?", label: "Show these keys" },
  ]);
  place("keys").addEventListener("click", openHelp);
}
