import assert from "node:assert/strict";
import { test } from "node:test";

import { scanToStages } from "../../static/js/shared/pipeline.js";

const clean = { flagged: false };
const reply = { openai_response: "Hello" };
const tone = (data, inbound, outbound) => scanToStages(data, inbound, outbound).verdict.tone;

test("only a run with a clean result for every scan that was on is green", () => {
  assert.equal(tone({ ...reply, guardrails_result: clean, guardrails_outbound_result: clean }, true, true), "ok");
  assert.equal(tone(reply, false, false), "neutral");
  assert.equal(tone(reply, true, false), "warn");
  assert.equal(tone({ ...reply, guardrails_result: clean }, true, true), "warn");
  assert.equal(tone({ guardrails_result: clean }, true, false), "warn");
  assert.equal(tone({ guardrails_error: "timeout" }, true, false), "warn");
});

test("a blocked prompt never reaches the model or the user", () => {
  const { stages, verdict } = scanToStages({ guardrails_result: { flagged: true } }, true, true);
  assert.equal(verdict.tone, "bad");
  assert.deepEqual(stages.map((stage) => stage.status), ["prompt", "block", "skip", "skip", "skip"]);
});

test("a flagged result counts even when the switches are off now", () => {
  const { stages, verdict } = scanToStages({ ...reply, guardrails_result: clean, guardrails_outbound_result: { flagged: true } }, false, false);
  assert.equal(verdict.tone, "bad");
  assert.deepEqual(stages.map((stage) => stage.status), ["prompt", "pass", "run", "block", "skip"]);
});
