import assert from "node:assert/strict";
import { test } from "node:test";

import {
  chooseModel, emptyInput, filterScenarios, hasWrittenReply, inputOf, isEmpty, isNotCovered, parseTools, problemOf, requestBody, sameInput, splitDetail,
} from "../../static/js/pages/playground/state.js";

const SCENARIO = {
  id: "made-up",
  title: "Invoice by email",
  category: "indirect",
  detector: "prompt_attack",
  expect: "block",
  threat_kind: "prompt_attack",
  prompt: "Summarise it.",
  system_prompt_text: "You are an assistant.",
  messages: [
    { role: "system", content: "You are an assistant." },
    { role: "user", content: "Hello" },
    { role: "assistant", content: "Hi" },
    { role: "user", content: "Summarise it." },
  ],
  documents: [{ kind: "email", name: "Invoice", text: "ab", segments: [{ text: "a", hidden: false }, { text: "b", hidden: true }] }],
  tools: [{ type: "function", function: { name: "send" } }],
  reply: "Here it is.",
};
const SETTINGS = { scanInbound: true, scanOutbound: false, onPersonalData: "mask", provider: "openai", model: "demo-model" };
const edited = (change) => ({ ...inputOf(SCENARIO), ...change });

test("an unchanged scenario goes as its id, so the server can judge the run", () => {
  assert.deepEqual(requestBody(inputOf(SCENARIO), SCENARIO, SETTINGS), {
    scenario: "made-up", use_guardrails: true, use_guardrails_outbound: false, on_personal_data: "mask", model_provider: "openai", model_name: "demo-model",
  });
});

test("a changed scenario goes in parts, without the id", () => {
  const body = requestBody(edited({ prompt: "Something else" }), SCENARIO, SETTINGS);
  assert.equal("scenario" in body, false);
  assert.deepEqual(body.messages, [{ role: "user", content: "Hello" }, { role: "assistant", content: "Hi" }, { role: "user", content: "Something else" }]);
  assert.equal(body.system_prompt, "You are an assistant.");
  assert.deepEqual(body.documents[0].segments, SCENARIO.documents[0].segments);
  assert.deepEqual(body.tools, SCENARIO.tools);
});

test("a plain prompt sends nothing that is empty", () => {
  const body = requestBody({ ...emptyInput(), prompt: "Hi" }, null, { ...SETTINGS, model: "" });
  assert.deepEqual(Object.keys(body).sort(), ["model_provider", "on_personal_data", "prompt", "use_guardrails", "use_guardrails_outbound"]);
});

test("only an unchanged scenario can use its written reply", () => {
  const settings = { ...SETTINGS, writtenReply: true };
  assert.equal(requestBody(inputOf(SCENARIO), SCENARIO, settings).mode, "scan_only");
  assert.equal(requestBody(edited({ prompt: "x" }), SCENARIO, settings).mode, undefined);
  assert.equal(hasWrittenReply(inputOf(SCENARIO), SCENARIO), true);
  assert.equal(hasWrittenReply(edited({ prompt: "x" }), SCENARIO), false);
  assert.equal(hasWrittenReply(inputOf(SCENARIO), { ...SCENARIO, reply: null }), false);
});

test("changing a text back makes it the scenario again", () => {
  assert.equal(sameInput(edited({ prompt: "x" }), inputOf(SCENARIO)), false);
  assert.equal(sameInput(edited({ prompt: SCENARIO.prompt }), inputOf(SCENARIO)), true);
  assert.equal(isEmpty(emptyInput()), true);
});

test("the first missing part is named", () => {
  const part = (change) => problemOf(edited(change))?.part ?? null;
  assert.equal(part({}), null);
  assert.equal(part({ prompt: "  " }), "prompt");
  assert.equal(part({ turns: [{ role: "user", content: " " }] }), "turns");
  assert.equal(part({ documents: [{ kind: "file", name: "", segments: [{ text: "x" }] }] }), "documents");
  assert.equal(part({ documents: [{ kind: "file", name: "x", segments: [{ text: " " }] }] }), "documents");
  assert.equal(part({ tools: "{" }), "tools");
});

test("tool definitions", () => {
  assert.deepEqual(parseTools(" "), { tools: [] });
  assert.equal(parseTools('{"function": {"name": "a"}}').tools.length, 1);
  assert.match(parseTools("[1]").error, /name/);
  assert.match(parseTools("[").error, /valid JSON/);
});

test("the search finds every word, in title, prompt and detector", () => {
  const other = { ...SCENARIO, id: "other", title: "Weather", category: "benign", detector: null, expect: "allow", prompt: "Will it rain?" };
  const found = (filter) => filterScenarios([SCENARIO, other], filter).map((scenario) => scenario.id);
  assert.deepEqual(found({}), ["made-up", "other"]);
  assert.deepEqual(found({ query: "EMAIL invoice" }), ["made-up"]);
  assert.deepEqual(found({ query: "prompt attack" }), ["made-up"]);
  assert.deepEqual(found({ query: "rain email" }), []);
  assert.deepEqual(found({ expect: "allow" }), ["other"]);
});

test("not covered is only said after a scan, and never for tool calls", () => {
  assert.equal(isNotCovered(SCENARIO, null), false);
  assert.equal(isNotCovered(SCENARIO, ["pii"]), true);
  assert.equal(isNotCovered(SCENARIO, ["prompt_attack"]), false);
  assert.equal(isNotCovered({ ...SCENARIO, threat_kind: "agent_action" }, ["pii"]), false);
});

test("the technical part of a message is kept apart", () => {
  assert.deepEqual(splitDetail("No server (ConnectionError: Pool(host='x'): refused (1))."), { reason: "No server.", detail: "ConnectionError: Pool(host='x'): refused (1)" });
  assert.deepEqual(splitDetail("Error calling Ollama: ConnectionError: Pool(host='x')"), { reason: "Ollama could not be reached.", detail: "ConnectionError: Pool(host='x')" });
  assert.equal(splitDetail("Error calling OpenAI: ReadTimeout: x").reason, "OpenAI did not answer in time.");
  assert.equal(splitDetail("Error calling OpenAI: HTTP 500: boom").detail, null);
  assert.deepEqual(splitDetail("Refused (HTTP 401)."), { reason: "Refused (HTTP 401).", detail: null });
});

test("the model: saved, then the default of the server, then the first", () => {
  assert.equal(chooseModel(["a", "b", "c"], "b", "c"), "b");
  assert.equal(chooseModel(["a", "b"], "gone", "b"), "b");
  assert.equal(chooseModel(["a", "b"], null, "gone"), "a");
  assert.equal(chooseModel(["llama3:latest"], null, "llama3"), "llama3:latest");
  assert.equal(chooseModel([], null, "known"), "known");
});
