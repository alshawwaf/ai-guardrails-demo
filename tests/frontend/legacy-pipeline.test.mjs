import assert from "node:assert/strict";
import { test } from "node:test";

import { scanToStages } from "../../static/js/shared/pipeline.js";

const answer = (verdict, reason, inbound, model, outbound) => ({
  trace: {
    verdict,
    stages: [{ id: "inbound", status: inbound }, { id: "model", status: model }, { id: "outbound", status: outbound }],
    delivered: { reason },
  },
});
const statuses = (data) => scanToStages(data).stages.map((stage) => stage.status);

test("a blocked prompt never reaches the model or the user", () => {
  const data = answer("blocked", "blocked_inbound", "block", "skip", "skip");
  assert.equal(scanToStages(data).verdict.tone, "bad");
  assert.deepEqual(statuses(data), ["prompt", "block", "skip", "skip", "skip"]);
});

test("a stopped reply shows that the model did answer", () => {
  assert.deepEqual(statuses(answer("blocked", "blocked_outbound", "pass", "run", "block")), ["prompt", "pass", "run", "block", "skip"]);
});

test("the verdict is the one of the server", () => {
  const detected = scanToStages(answer("detected_only", "delivered", "detect", "run", "pass"));
  assert.equal(detected.verdict.title, "Detected, not blocked");
  assert.equal(detected.stages.at(-1).status, "ok");
  assert.equal(scanToStages(answer("model_error", "model_error", "pass", "error", "skip")).verdict.tone, "warn");
  assert.equal(scanToStages(answer("something new", "delivered", "pass", "run", "pass")).verdict.tone, "warn");
});

test("an answer without a trace is never green", () => {
  const { stages, verdict } = scanToStages({ error: "Prompt is required" });
  assert.equal(verdict.tone, "warn");
  assert.ok(stages.every((stage) => !["pass", "run", "ok"].includes(stage.status)));
});
