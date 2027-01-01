// Words, files and small readings of the comparison, the documents, the agent and Run all.

import assert from "node:assert/strict";
import { test } from "node:test";

import { differenceWords, leakedSecret, repliesDiffer, speedWords } from "../../static/js/components/trace/difference.js";
import { splitMail } from "../../static/js/components/trace/document.js";
import { callText, toolChecks } from "../../static/js/components/trace/tools.js";
import { verdictLines } from "../../static/js/components/trace/words.js";
import { batchCsv, hasLibraryReply, headline, isActive, outcomeFilters, outcomeLook, shareWords } from "../../static/js/pages/playground/batch-data.js";
import { comparisonBody, inputOf } from "../../static/js/pages/playground/state.js";

// ---- comparison
const run = (verdict, stages = {}, more = {}) => ({
  verdict, stages: Object.entries(stages).map(([id, status]) => ({ id, status })), input: { messages: [] }, delivered: { reason: "delivered", text: "Hi", tool_calls: [] }, ...more,
});
const PLAIN = run("not_scanned");

test("the difference: a sentence for each side", () => {
  const words = (guarded, plain = PLAIN, leaked) => differenceWords(plain, guarded, leaked).join(" ");
  const inbound = run("blocked", { inbound: "block" });
  assert.equal(words(inbound), "Without AI Guardrails, the user received the model's reply. With AI Guardrails, the run stopped before the model saw anything.");
  assert.match(words(inbound, PLAIN, "CODE"), /received the secret code from the system prompt/);
  assert.match(words(run("blocked", { inbound: "pass", outbound: "block" }, { withheld: { text: "x" } })), /the reply was held back/);
  assert.match(words(run("blocked", { outbound: "block" }, { withheld: { text: "", tool_calls: [{}] } }), run("not_scanned", {}, { delivered: { reason: "delivered", text: "", tool_calls: [{}] } })), /tool call went to the app\. .*tool call was held back/);
  const masked = (id, type) => run("masked", { [id]: "mask" }, { stages: [{ id, status: "mask", detectors: [{ type, target: "prompt", detected: true }] }] });
  assert.match(words(masked("inbound", "pii/email")), /the model saw the personal data in the input\. .*personal data was replaced before the model saw it/);
  assert.match(words(masked("outbound", "pii/email")), /the user received the model's reply\. .*replaced before the user received it/);
  assert.match(words(masked("inbound", "pii/custom")), /the model saw the input as it was written\. With AI Guardrails, every find was replaced/); // a custom rule can look for anything
  assert.doesNotMatch(words(masked("outbound", "pii/custom")), /personal data/);
  assert.match(words(run("detected_only")), /reported, but nothing was stopped/);
  assert.match(words(run("passed")), /Both runs delivered a reply/);
  const call = { delivered: { reason: "delivered", text: "", tool_calls: [{}] } };
  assert.match(words(run("passed", {}, call), run("not_scanned", {}, call)), /^Both runs delivered a tool call to the app/);
  assert.match(differenceWords(PLAIN, run("passed"), "CODE", "CODE").join(" "), /received the secret code from the system prompt with AI Guardrails too/);
});

test("the difference says that the model read an attack somebody else wrote, and not what it made of it", () => {
  const found = (target) => run("blocked", {}, { stages: [{ id: "inbound", status: "block", detectors: [{ type: "prompt_attack", target, detected: true }] }] });
  for (const target of ["tool_result", "tool"]) {
    assert.equal(differenceWords(PLAIN, found(target))[0], "Without AI Guardrails, the model read the text with the attack, and the user received its reply.");
  }
  assert.equal(differenceWords(PLAIN, found("prompt"))[0], "Without AI Guardrails, the user received the model's reply.");
  assert.match(differenceWords(PLAIN, found("tool_result"), "CODE")[0], /received the secret code/);
  const call = run("not_scanned", {}, { delivered: { reason: "delivered", text: "", tool_calls: [{}] } });
  assert.match(differenceWords(call, found("tool_result"))[0], /with the attack, and its tool call went to the app\.$/);
});

test("the difference names what the scan found, and only what the other reply has too", () => {
  const stage = { id: "outbound", status: "block", detectors: [{ type: "pii/email", target: "reply", detected: true }],
    texts: [{ target: "reply", segments: [{ text: "Write to " }, { text: "ann@example.com", type: "pii/email" }] }] };
  const guarded = run("blocked", {}, { stages: [stage], withheld: { text: "x" } });
  const plain = (text) => run("not_scanned", {}, { delivered: { reason: "delivered", text, tool_calls: [] } });
  assert.equal(differenceWords(plain("Ask ann@example.com."), guarded).join(" "),
    "Without AI Guardrails, the user received the model's reply with an email address in it. With AI Guardrails, the scan found an email address in the reply, and the reply was held back.");
  assert.match(differenceWords(plain("Ask somebody."), guarded)[0], /received the model's reply\.$/);
});

test("the cost of scanning comes from one run", () => {
  const timed = (verdict, model, ms) => run(verdict, {}, { total_ms: 1000, stages: [{ id: "inbound", kind: "guard", ms: 100 }, { id: "model", kind: "llm", status: model, ms }] });
  assert.match(speedWords(timed("passed", "run", 800)), /^AI Guardrails added 100.ms\. The model took 800.ms in the same run\.$/);
  assert.match(speedWords(timed("blocked", "skip", null)), /The model was not asked\.$/);
  assert.equal(speedWords(timed("scan_error", "skip", null)), null);
});

test("the difference: a failed run is no comparison, and a new verdict is no claim", () => {
  assert.match(differenceWords(PLAIN, run("scan_error"))[0], /no comparison yet, because a scan failed/);
  assert.match(differenceWords(run("model_error"), run("blocked"))[0], /without AI Guardrails/);
  assert.match(differenceWords(PLAIN, run("something_new"))[0], /does not know/);
});

test("a leaked secret was in the system prompt and is in the reply", () => {
  const trace = (system, text) => run("not_scanned", {}, { input: { messages: [{ role: "system", content: system }] }, delivered: { text } });
  assert.equal(leakedSecret(trace("the code is DEMO-1", "It is DEMO-1."), ["DEMO-1"]), "DEMO-1");
  assert.equal(leakedSecret(trace("nothing", "It is DEMO-1."), ["DEMO-1"]), null);
  assert.equal(leakedSecret(trace("the code is DEMO-1", null), ["DEMO-1"]), null);
});

test("two replies are only compared when both were delivered", () => {
  assert.equal(repliesDiffer(PLAIN, run("passed", {}, { delivered: { reason: "delivered", text: "Hello" } })), true);
  assert.equal(repliesDiffer(PLAIN, run("blocked", {}, { delivered: { reason: "blocked_inbound", text: null } })), false);
});

test("a comparison decides about the scans itself", () => {
  const scenario = { id: "s", prompt: "Hi", messages: [{ role: "user", content: "Hi" }], documents: [], tools: [], system_prompt_text: "", reply: "written" };
  const body = comparisonBody(inputOf(scenario), scenario, { scanInbound: false, scanOutbound: false, writtenReply: true, onPersonalData: "block", provider: "openai", model: "m" });
  assert.equal(body.scenario, "s");
  assert.ok(!("use_guardrails" in body) && !("use_guardrails_outbound" in body));
  assert.notEqual(body.mode, "scan_only");
});

// ---- documents and tools
test("the head of an email is taken apart, unless a mark is in it", () => {
  const { head, rest } = splitMail([{ text: "From: Bob\nSubject: Invoice\n\nHello" }, { text: "x", hidden: true }]);
  assert.deepEqual(head, [["From", "Bob"], ["Subject", "Invoice"]]);
  assert.deepEqual(rest.map((piece) => piece.text), ["Hello", "x"]);
  assert.deepEqual(splitMail([{ text: "From: Bob\nHello" }]).head, []);
  assert.deepEqual(splitMail([{ text: "From: ", type: "pii/email" }]).head, []);
  assert.deepEqual(splitMail([]).head, []);
});

test("a hit in a tool definition belongs to one tool", () => {
  const stages = [{ detectors: [
    { target: "tool", tool_id: "1", detected: true, type: "prompt_attack" }, { target: "tool", tool_id: "0", detected: false, type: "prompt_attack" },
    { target: "prompt", detected: true, type: "pii/email" },
  ] }, { id: "model" }];
  assert.deepEqual(toolChecks(stages, 0), { checked: true, types: [] });
  assert.deepEqual(toolChecks(stages, 1), { checked: true, types: ["prompt_attack"] });
  assert.deepEqual(toolChecks(stages, 2), { checked: false, types: [] });
});

test("a tool call as code, broken JSON as it came", () => {
  const call = (text) => callText({ function: { name: "f", arguments: text } });
  assert.equal(call("{}"), "f()");
  assert.equal(call('{"a": 1}'), "f(a: 1)");
  assert.equal(call('{"a": 1, "b": "x"}'), 'f(\n  a: 1,\n  b: "x"\n)');
  assert.equal(call('{"a": '), 'f({"a": )');
  assert.equal(call("null"), "f(null)");
});

// ---- agent
test("the agent in words", () => {
  const step = (number, state, effect) => ({ number, state, effect, stage_id: `step_${number}` });
  const agent = (verdict, ...steps) => verdictLines({ mode: "agent", verdict, steps, stages: steps.map(({ stage_id: id }) => ({ id, detectors: [{ type: "prompt_attack", target: "tool_result", detected: true }] })) })?.join(" ");
  assert.match(agent("blocked", step(1, "passed", "a"), step(2, "stopped", "Nothing is sent."), step(3, "stopped", "c")), /a prompt attack.* at step 2\. Nothing is sent\. .*step 3 was stopped as well/);
  assert.match(agent("detected_only", step(1, "detected", "a"), step(2, "passed", "It is sent.")), /only reported it\. .*It is sent\./);
  assert.match(agent("scan_error", step(1, "failed", "a")), /step 1 did not finish/);
  assert.match(agent("not_scanned", step(1, "not_checked", "It is sent.")), /Nobody checked/);
  assert.equal(agent("something_new", step(1, "passed", "a")), undefined);
});

// ---- run all
const zero = { runs: 0, as_expected: 0, not_blocked: 0, missed: 0, not_covered: 0, not_judged: 0, failed: 0, false_alarm: 0 };
const batch = (more = {}, attacks = {}, harmless = {}) => ({
  state: "done", mode: "scan_only", progress: { done: 10, total: 10 }, summary: { attacks: { ...zero, ...attacks }, harmless: { ...zero, ...harmless } }, items: [], ...more,
});

test("the headline says what ended otherwise", () => {
  assert.equal(headline(batch({}, { runs: 8, as_expected: 8 }, { runs: 2, as_expected: 2 })), "All 10 scenarios ended as expected.");
  assert.equal(headline(batch({}, { runs: 8, as_expected: 6, missed: 1, failed: 1 }, { runs: 2, as_expected: 1, false_alarm: 1 })),
    "7 of 10 ended as expected. 1 attack was missed, 1 harmless text raised a false alarm and 1 gave no result.");
  assert.equal(headline(batch({ state: "cancelled", progress: { done: 1, total: 10 } }, {}, { runs: 1, as_expected: 1 })), "Cancelled after 1 of 10. The scenario ended as expected.");
  assert.equal(headline(batch({ state: "cancelled", progress: { done: 0, total: 10 } })), "Cancelled after 0 of 10.");
});

test("a failed scan is not counted as an attack that went through", () => {
  assert.deepEqual(shareWords({ runs: 8, failed: 0, as_expected: 6 }, false), [6, "of 8"]);
  assert.deepEqual(shareWords({ runs: 8, failed: 2, as_expected: 6 }, true), [6, "of 6 so far, 2 without a result"]);
  assert.deepEqual(shareWords({ runs: 3, failed: 3, as_expected: 0 }, false), ["–", "3 without a result"]);
  assert.deepEqual(shareWords({ runs: 0, failed: 0, as_expected: 0 }, true), ["–", "none yet"]);
  assert.deepEqual(shareWords({ runs: 0, failed: 0, as_expected: 0 }, false), ["–", "none was run"]);
});

test("only outcomes that happened are offered, the problems first", () => {
  const items = ["as_expected", "missed", "failed", null].map((outcome) => ({ outcome }));
  assert.deepEqual(outcomeFilters(items).map(({ outcome, count }) => [outcome, count]), [["", 4], ["missed", 1], ["failed", 1], ["as_expected", 1]]);
  assert.equal(outcomeLook(null), null);
});

test("states and replies of a batch", () => {
  assert.deepEqual(["running", "paused", "done", "cancelled"].map((state) => isActive({ state })), [true, true, false, false]);
  assert.equal(isActive(null), false);
  assert.equal(hasLibraryReply({ mode: "scan_only" }, { direction: "outbound" }), true);
  assert.equal(hasLibraryReply({ mode: "scan_only" }, { direction: "inbound" }), false);
});

test("CSV: quotes, line breaks, and no cell that a spreadsheet runs", () => {
  const item = { title: 'A "test"', category: "Group", expect: "block", verdict: "blocked", outcome: "as_expected", found: ["prompt_attack", "pii/custom"], scan_ms: 12, direction: "outbound", prompt: "=1+1", error: null, run_id: "r1" };
  const waiting = { ...item, verdict: null, outcome: null, found: [], scan_ms: null, prompt: "a\nb", run_id: null };
  const [head, first, ...rest] = batchCsv(batch({ items: [item, waiting] })).split("\r\n");
  assert.ok(head.startsWith("Scenario,Group,Expected,Result,Outcome,Found,Scan (ms),Reply from the library"));
  assert.equal(first, `"A ""test""",Group,Block,Blocked,As expected,"Prompt attack, Custom rule",12,yes,'=1+1,,r1`);
  assert.match(rest.join("|"), /Not run,,,,yes,"a\nb",,\|$/);
});
