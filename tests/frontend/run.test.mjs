// What the page of one run says, the steps of a first start, and when a key is not a shortcut.
import assert from "node:assert/strict";
import { test } from "node:test";

import { factsOf, playgroundUrl, savedReply, titleOf, whyNoTrace } from "../../static/js/pages/run/about.js";
import { delivery } from "../../static/js/pages/logs/details.js";
import { readyProviders } from "../../static/js/pages/playground/start.js";
import { isWriting } from "../../static/js/components/shortcuts.js";

const GUARD = { kind: "guard", status: "done", mode: "enforce" };
const trace = (changes = {}) => ({
  mode: "chat", on_personal_data: "mask", scenario: { id: "made-up", title: "Invoice by email" },
  stages: [{ ...GUARD, id: "inbound" }, { id: "model", kind: "model", status: "done", provider_name: "OpenAI", model: "demo-model" }, { ...GUARD, id: "outbound" }],
  ...changes,
});
const RUN = { id: "run-1", kind: "playground", created_at: "2026-01-02T03:04:05", prompt: "Summarise it.", total_ms: 120 };
const facts = (run) => Object.fromEntries(factsOf(run));

test("a run is called after its scenario, its agent or its prompt", () => {
  assert.equal(titleOf({ ...RUN, trace: trace() }), "Invoice by email");
  assert.equal(titleOf({ ...RUN, trace: trace({ walkthrough: { id: "w", title: "An agent" } }) }), "An agent");
  assert.equal(titleOf({ prompt: " two\n lines " }), "two lines");
  assert.equal(titleOf({ prompt: null }), "Run without a prompt");
  assert.ok(titleOf({ prompt: "word ".repeat(100) }).length <= 91);
});

test("only a scenario or an agent can be opened in the playground", () => {
  assert.equal(playgroundUrl({ trace: trace() }), "/#made-up");
  assert.equal(playgroundUrl({ trace: trace({ walkthrough: { id: "w" } }) }), "/#agent-w");
  assert.equal(playgroundUrl({ trace: null }), null);
});

test("facts of a run with a trace", () => {
  const known = facts({ ...RUN, trace: trace() });
  assert.equal(known.Model, "OpenAI, demo-model");
  assert.equal(known.Scans, "Inbound and outbound");
  assert.equal(known["Personal data"], "Masked when found");
  assert.equal("Time taken" in known, false); // the trace shows it
});

test("facts without a trace are only what was saved", () => {
  const known = facts({ ...RUN, kind: "gateway", provider: "openai", model: "demo-model", trace: null });
  assert.deepEqual(Object.keys(known), ["Time", "Source", "Model", "Time taken", "Run ID"]);
  assert.equal(known.Source, "Gateway Mode");
  assert.equal(known.Model, "OpenAI, demo-model");
});

test("every kind of run without a trace says why", () => {
  const reasons = ["benchmark", "gateway", "playground"].map((kind) => whyNoTrace({ kind }));
  assert.equal(new Set(reasons).size, 3);
});

test("the reply of a blocked old run is not shown as received", () => {
  const result = { openai_response: "a secret" };
  assert.equal("text" in savedReply({ kind: "playground", verdict: "blocked", result }), false);
  assert.deepEqual(savedReply({ kind: "playground", verdict: "passed", result }), { text: "a secret" });
  assert.equal(savedReply({ kind: "benchmark", result }), null);
});

test("a gateway run says the same about the reply here and in the quick view", () => {
  for (const verdict of ["blocked", "model_error", "passed", "not_scanned"]) {
    assert.deepEqual(savedReply({ kind: "gateway", verdict }), delivery({ kind: "gateway", verdict }));
  }
  assert.match(savedReply({ kind: "gateway", verdict: "blocked" }).note, /^Nothing from the model\./);
});

test("an Ollama address counts as a model only after it answered", () => {
  const providers = (state) => ({ providers: { ollama: { name: "Model: Ollama", state }, openai: { name: "Model: OpenAI", state: "missing" } } });
  assert.deepEqual(readyProviders(providers("untested")), []);
  assert.deepEqual(readyProviders(providers("ready")), ["Ollama"]);
  assert.deepEqual(readyProviders(null), []);
});

test("a key is no shortcut while somebody writes", () => {
  for (const target of [{ tagName: "TEXTAREA" }, { tagName: "INPUT", type: "search" }, { tagName: "SELECT" }, { tagName: "DIV", isContentEditable: true }]) assert.equal(isWriting(target), true);
  for (const target of [{ tagName: "INPUT", type: "checkbox" }, { tagName: "BUTTON" }, null]) assert.equal(isWriting(target), false);
});
