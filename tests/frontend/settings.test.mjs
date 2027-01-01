import assert from "node:assert/strict";
import { test } from "node:test";

import { lookOf, modelHelp, nextStep, otherModel, splitDetail, summary, testText, testsOnTop } from "../../static/js/pages/settings/words.js";

const model = (provider, state) => ({ id: "model", provider, service: provider === "azure" ? "azure-openai" : provider, state });
const readiness = (guard, policy, main, others = []) => ({
  checks: [{ id: "guard", state: guard }, { id: "project_mode", state: policy }, main],
  providers: Object.fromEntries([main, ...others].map((check) => [check.provider, check])),
});
const titleOf = (...states) => summary(readiness(states[0], states[1], model("openai", states[2]))).title;

test("the headline names the first thing that stops a demo", () => {
  assert.equal(titleOf("missing", "unknown", "missing"), "AI Guardrails needs a key");
  assert.equal(titleOf("failed", "unknown", "ready"), "AI Guardrails does not work yet");
  assert.equal(titleOf("ready", "ready", "failed"), "The default model does not answer yet");
  assert.equal(titleOf("not_tested", "unknown", "ready"), "AI Guardrails is not tested yet");
  assert.equal(titleOf("ready", "ready", "not_tested"), "The default model is not tested yet");
  assert.equal(titleOf("not_tested", "unknown", "not_tested"), "Not tested yet");
  assert.equal(titleOf("ready", "attention", "ready"), "Ready, but nothing will be blocked");
  assert.equal(titleOf("ready", "ready", "ready"), "Ready for a demo");
});

test("a policy nobody knows is never called ready", () => {
  assert.equal(titleOf("ready", "unknown", "ready"), "Scans work");
});

test("a model that is only installed is not said to answer", () => {
  const installed = { ...model("ollama", "ready"), answered: false };
  assert.match(summary(readiness("ready", "ready", installed)).text, /the model is installed/);
  assert.match(summary(readiness("ready", "ready", { ...installed, answered: true })).text, /the model answers/);
  assert.deepEqual([lookOf(installed).text, lookOf({ ...installed, answered: true }).text], ["Installed", "Works"]);
});

test("only a state that worked is green", () => {
  const green = ["ready", "attention", "not_tested", "missing", "failed", "unknown", "something new"].filter((state) => lookOf({ id: "guard", state }).tone === "ok");
  assert.deepEqual(green, ["ready"]);
  assert.equal(lookOf({ id: "project_mode", state: "ready" }).text, "Enforce mode");
});

test("the button on top tests what is entered", () => {
  const names = (service) => service.toUpperCase();
  assert.deepEqual(testsOnTop(readiness("not_tested", "unknown", model("openai", "not_tested")), names), { services: ["guardrails", "openai"], label: "Test both" });
  assert.equal(testsOnTop(readiness("ready", "ready", model("openai", "failed")), names).label, "Test both again");
  assert.deepEqual(testsOnTop(readiness("missing", "unknown", model("ollama", "not_tested")), names), { services: ["ollama"], label: "Test OLLAMA" });
  assert.deepEqual(testsOnTop(readiness("missing", "unknown", model("openai", "missing")), names).services, []);
});

test("another provider is offered only when it could answer", () => {
  const offer = (main, ...others) => otherModel(readiness("ready", "ready", main, others));
  assert.equal(offer(model("ollama", "failed"), model("azure", "not_tested")), "azure-openai");
  assert.equal(offer(model("ollama", "failed"), model("openai", "not_tested"), model("gemini", "ready")), "gemini");
  assert.equal(offer(model("openai", "missing"), model("ollama", "not_tested")), null); // nobody knows if it runs
  assert.equal(offer(model("openai", "ready"), model("gemini", "ready")), null);
});

test("a message is split into what happened and the technical detail", () => {
  assert.deepEqual(splitDetail("The server could not be reached (ConnectionError: refused)."), { reason: "The server could not be reached.", detail: "ConnectionError: refused" });
  assert.deepEqual(splitDetail("OpenAI refused the API key (HTTP 401). Check the key in Settings."), { reason: "OpenAI refused the API key (HTTP 401).", detail: null });
  assert.equal(splitDetail("AI Guardrails returned HTTP 503").reason, "AI Guardrails returned HTTP 503.");
  assert.equal(splitDetail(undefined).reason, "");
});

test("every failure has a next step, unless the message has it", () => {
  assert.match(nextStep("guardrails", 401), /Enter the key again/);
  assert.match(nextStep("guardrails", 404), /project ID/);
  assert.match(nextStep("guardrails", 503), /Wait a minute/);
  assert.match(nextStep("guardrails", null), /reach the internet/);
  assert.match(nextStep("azure-openai", "call_failed"), /deployment/);
  assert.match(nextStep("ollama", "call_failed"), /server URL/);
  assert.equal(nextStep("ollama", "model_missing"), "");
});

test("the page says what a test sends", () => {
  assert.match(testText("guardrails"), /portal/);
  assert.equal(testText("openai", "gpt-4o-mini"), "Sends one short prompt to gpt-4o-mini.");
  assert.match(testText("ollama"), /does not load/);
});

test("the help of the model field", () => {
  const help = (facts) => modelHelp({ name: "Ollama", standard: "llama3", typed: "", list: null, ...facts });
  const ready = { state: "ready", models: ["llama3:latest", "qwen"] };
  assert.equal(help({}), "Reading the models of Ollama.");
  assert.equal(help({ list: ready }), "Leave empty to use llama3.");
  assert.equal(help({ list: ready, typed: "qwen" }), "Ollama offers this model.");
  assert.match(help({ list: ready, typed: "nope" }), /^nope is not in the list/);
  assert.match(help({ list: { state: "ready", models: ["qwen"] } }), /^llama3 is not in the list/); // the default is not installed
  assert.match(help({ list: { state: "not_configured", models: [] } }), /not set up yet/);
  assert.match(help({ list: { state: "failed", models: [], error: { message: "It failed (ReadTimeout: x)." } } }), /^It failed\. Type a name/);
  assert.match(help({ error: "x" }), /could not be read/);
});
