// The playground: choose a scenario, send it, and see what AI Guardrails does with it.
//
//   playground/state.js      the input and the request, without any DOM
//   playground/readiness.js  the strip on top
//   playground/library.js    the scenarios and the notes for the presenter
//   playground/composer.js   prompt, context, scans and model
//   playground/result.js     the run; components/trace/ draws the trace

import { isSignedOut } from "../core/api.js";
import { errorState } from "../components/state.js";
import { loadLibrary, loadProviders } from "./playground/calls.js";
import { createComposer } from "./playground/composer.js";
import { createLibrary } from "./playground/library.js";
import { createModelPicker } from "./playground/model-picker.js";
import { createReadiness } from "./playground/readiness.js";
import { createResult } from "./playground/result.js";

const place = (id) => document.getElementById(id);

export async function init() {
  const composerRoot = place("composer");
  const start = async () => {
    try {
      const [library, offer] = await Promise.all([loadLibrary(), loadProviders()]);
      build(library, offer);
    } catch (error) {
      if (isSignedOut(error)) return;
      place("library").replaceChildren();
      composerRoot.replaceChildren(errorState("The playground could not be loaded", error.message, start));
    }
  };
  await start();
}

function build(library, offer) {
  let scenario = null;

  const readiness = createReadiness(place("readiness"), {
    onChange: (state) => {
      const hasKey = state.checks.find((check) => check.id === "guard")?.state !== "missing";
      composer.setKey(hasKey);
      result.setKey(hasKey, composer.setup, scenario);
      scenarios.setCovers(state.checks.find((check) => check.id === "project_mode")?.covers ?? null);
    },
  });
  const result = createResult(place("result"), {
    onSample: (id) => { if (id !== scenario?.id) scenarios.select(id); },
    onFinished: () => {
      scenarios.setRan(true);
      readiness.load(); // the run has shown whether the key and the model work
    },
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
      composer.setBusy(true);
      scenarios.setRan(false);
      await result.run(run, scenario);
      composer.setBusy(false);
    },
  });
  const scenarios = createLibrary(place("library"), library, {
    onSelect: (next) => {
      scenario = next;
      composer.open(next);
      result.reset(composer.setup, scenario);
      // The scenario is in the address, so a guide can link to it.
      history.replaceState(null, "", next ? `#${next.id}` : window.location.pathname);
      if (!next) composer.focus();
    },
  });

  const openFromAddress = () => scenarios.select(decodeURIComponent(window.location.hash.slice(1)));
  window.addEventListener("hashchange", openFromAddress);
  if (!openFromAddress()) result.reset(composer.setup, null);
  readiness.load();
  picker.start();
}
