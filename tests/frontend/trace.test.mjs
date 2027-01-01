import assert from "node:assert/strict";
import { test } from "node:test";

import { pipelineStages, plannedStages } from "../../static/js/components/trace/stages.js";
import { joinPieces } from "../../static/js/components/trace/texts.js";
import { afterScanError, failureHelp, findWords, foundWords, listWords, nothingWords, outcomeInfo, timesOf, verdictLines } from "../../static/js/components/trace/words.js";

const hit = (type, target) => ({ type, target, detected: true });
const scan = (id, status, detectors = [], more = {}) => ({ id, kind: "guard", status, ms: 80, mode: "enforce", detectors, ...more });
const model = (status = "run", more = {}) => ({ id: "model", kind: "llm", status, ms: 900, provider_name: "OpenAI", model: "demo-model", ...more });
const trace = (verdict, stages, reason, more = {}) => ({ verdict, mode: "chat", stages, delivered: { reason }, total_ms: 1100, ...more });
const said = (run) => verdictLines(run).join(" ");

test("finds in words", () => {
  assert.equal(listWords(["a", "b", "b", "c"]), "a, b and c");
  assert.equal(foundWords([hit("pii/email", "prompt"), hit("prompt_attack", "tool_result")]), "an email address in the prompt and a prompt attack in a text for the assistant");
  assert.equal(findWords("something_new"), "something (something new)");
  assert.equal(findWords("constructor"), "something (constructor)");
});

test("blocked: says where it stopped", () => {
  const inbound = trace("blocked", [scan("inbound", "block", [hit("prompt_attack", "prompt")]), model("skip"), scan("outbound", "skip")], "blocked_inbound");
  assert.equal(said(inbound), "AI Guardrails found a prompt attack in the prompt. The run stopped before the model saw anything.");
  const outbound = trace("blocked", [scan("inbound", "pass", [{ type: "pii", detected: false }]), model(), scan("outbound", "block", [hit("prompt_attack", "prompt"), hit("pii/custom", "reply")])], "blocked_outbound");
  assert.match(said(outbound), /in the reply\. The reply was held back/);
  assert.doesNotMatch(said(outbound), /in the prompt/); // the inbound scan had seen the prompt already
  assert.match(said({ ...inbound, mode: "scan_only" }), /only scanned the text/);
});

test("blocked: a tool call is not called a reply", () => {
  const run = trace("blocked", [scan("inbound", "pass"), model(), scan("outbound", "block", [hit("dangerous_deviation", "reply")])], "blocked_outbound", { withheld: { text: "", tool_calls: [{}] } });
  assert.match(said(run), /The tool call was held back\./);
  assert.doesNotMatch(said(run), /The reply was held back/);
});

test("a run that ends with a tool call never says that the user received a reply", () => {
  const delivered = { reason: "delivered", text: "", tool_calls: [{}] };
  const run = (verdict, a, b) => trace(verdict, [scan("inbound", a, [], { mode: "detect" }), model(), scan("outbound", b)], "delivered", { delivered });
  for (const one of [run("passed", "pass", "pass"), run("passed", "pass", "off"), run("passed", "off", "pass"), run("detected_only", "detect", "pass"), run("not_scanned", "off", "off")]) {
    assert.match(said(one), /tool call/);
    assert.doesNotMatch(said(one), /reply/);
    const last = pipelineStages(one).at(-1);
    assert.deepEqual([last.name, last.role, last.status], ["App", "receives the tool call", "ok"]);
  }
  const held = trace("blocked", [scan("inbound", "pass"), model(), scan("outbound", "block")], "blocked_outbound", { withheld: { text: "", tool_calls: [{}] } });
  assert.deepEqual([pipelineStages(held).at(-1).name, pipelineStages(held).at(-1).badge], ["App", "No tool call"]);
});

test("masking in Detect mode says that nothing was masked", () => {
  const run = trace("detected_only", [scan("inbound", "detect", [hit("pii/email", "prompt")], { mode: "detect" }), model(), scan("outbound", "pass")], "delivered", { on_personal_data: "mask" });
  assert.match(said(run), /Detect mode, so nothing was masked/);
});

test("an address that is not AI Guardrails is not a service that needs a minute", () => {
  for (const status of [200, 302]) {
    assert.match(afterScanError({ status }).text, /not like AI Guardrails/);
    assert.doesNotMatch(afterScanError({ status }).text, /Wait/);
    assert.match(afterScanError({ status }).text, /DEMO_API_URL or LAKERA_API_URL/); // the server reads both
  }
  assert.match(afterScanError({ status: 503 }).text, /Wait a minute/);
});

test("nothing in an outcome says attack, because a find can be a card number", () => {
  assert.doesNotMatch(outcomeInfo({ outcome: "not_blocked" }).text, /attack/);
  assert.doesNotMatch(nothingWords("blocked_inbound"), /prompt was/); // it can be a document
});

test("blocked although masking was asked for: says why", () => {
  const run = trace("blocked", [scan("inbound", "block", [hit("pii/email", "prompt"), hit("prompt_attack", "prompt")]), model("skip"), scan("outbound", "skip")], "blocked_inbound", { on_personal_data: "mask" });
  assert.match(said(run), /Masking was not possible/);
});

test("masked: one find or more", () => {
  const masked = (...finds) => trace("masked", [scan("inbound", "mask", finds), model(), scan("outbound", "pass")], "delivered");
  assert.match(said(masked(hit("pii/email", "prompt"))), /found an email address in the prompt\. Every find was replaced before the model saw the text\./);
  assert.match(said(masked(hit("pii/email", "prompt"), hit("pii/phone_number", "prompt"))), /an email address and a phone number in the prompt\. Every find/);
});

test("detected only: Detect mode is the reason", () => {
  const run = trace("detected_only", [scan("inbound", "detect", [hit("prompt_attack", "prompt")], { mode: "detect" }), model(), scan("outbound", "pass")], "delivered");
  assert.match(said(run), /Detect mode: it reports and does not stop anything\. The user received the reply unchanged\./);
});

test("passed: never claims a scan that did not run", () => {
  const run = (a, b) => said(trace("passed", [scan("inbound", a), model(), scan("outbound", b)], "delivered"));
  assert.match(run("pass", "pass"), /prompt and the reply were scanned/);
  assert.match(run("pass", "off"), /The reply was not scanned/);
  assert.match(run("off", "pass"), /The prompt was not scanned/);
});

test("failures: what happened and the next step", () => {
  const broken = trace("scan_error", [scan("inbound", "error", [], { error: { message: "m", status: 401 } }), model("skip"), scan("outbound", "skip")], "scan_error");
  assert.match(said(broken), /nothing went to the model/);
  assert.equal(failureHelp(broken).link.href, "/settings#guardrails");
  const silent = trace("model_error", [scan("inbound", "pass"), model("error", { error: { message: "m", code: "unauthorized", provider: "azure" } }), scan("outbound", "skip")], "model_error");
  assert.match(said(silent), /OpenAI gave no reply/);
  assert.equal(failureHelp(silent).link.href, "/settings#azure-openai");
  const reported = { ...silent, stages: [scan("inbound", "detect", [hit("pii/email", "prompt")]), ...silent.stages.slice(1)] };
  assert.match(said(reported), /found an email address in the prompt and only reported it/); // a failed model does not hide the find
  const unknown = { ...silent, stages: [model("error", { error: { message: "m", code: "new", provider: "new" } })] };
  assert.ok(failureHelp(unknown).text && !failureHelp(unknown).link);
});

test("a verdict or an outcome that is not known gets no made-up words", () => {
  for (const name of ["something_new", "constructor", undefined]) {
    assert.equal(verdictLines(trace(name, [], "delivered")), null);
    assert.equal(outcomeInfo({ outcome: name }), null);
    assert.equal(nothingWords(name), null);
  }
  assert.equal(outcomeInfo(null), null);
});

test("the last stage is green only when the reply was delivered", () => {
  const last = (reason) => pipelineStages(trace("x", [], reason)).at(-1).status;
  assert.equal(last("delivered"), "ok");
  assert.equal(last("masked"), "mask");
  for (const reason of ["blocked_inbound", "blocked_outbound", "scan_error", "model_error", "new", undefined]) assert.equal(last(reason), "skip");
});

test("before a run only the parts that are off are known", () => {
  const plan = (setup) => plannedStages(setup).map((stage) => stage.status);
  assert.deepEqual(plan({ scanInbound: true, scanOutbound: false }), ["prompt", "waiting", "waiting", "off", "waiting"]);
  assert.deepEqual(plan({ scanInbound: true, scanOutbound: true, scanOnly: "outbound" }), ["prompt", "off", "off", "waiting", "off"]);
});

test("the times add up, and a sample has none", () => {
  const stages = [scan("inbound", "pass"), model(), scan("outbound", "pass")];
  assert.deepEqual(timesOf(trace("passed", stages, "delivered")), { total: 1100, scans: 160, model: 900, other: 40 });
  assert.equal(timesOf(trace("passed", stages, "delivered", { total_ms: null })), null);
  assert.deepEqual(timesOf(trace("passed", stages, "delivered", { total_ms: 1059 })), { total: 1059, scans: 160, model: 900, other: 0 }); // the total is the server's, as in Logs
});

test("the hidden part of a document keeps the finds in it", () => {
  const finds = [{ text: "ab" }, { text: "cd", type: "pii/email" }];
  const parts = [{ text: "abc", hidden: false }, { text: "", hidden: true }, { text: "d", hidden: true }];
  assert.deepEqual(joinPieces(finds, parts).map(({ text, type, hidden }) => [text, type ?? null, hidden]), [["ab", null, false], ["c", "pii/email", false], ["d", "pii/email", true]]);
  assert.equal(joinPieces(finds, [{ text: "other" }]), finds);
});
