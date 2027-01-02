import assert from "node:assert/strict";
import { test } from "node:test";

import { splitDetail } from "../../static/js/domain/messages.js";

test("the technical part of a message is kept apart", () => {
  assert.deepEqual(splitDetail("No server (ConnectionError: Pool(host='x'): refused (1))."), { reason: "No server.", detail: "ConnectionError: Pool(host='x'): refused (1)" });
  assert.deepEqual(splitDetail("Error calling Ollama: ConnectionError: Pool(host='x')"), { reason: "Ollama could not be reached.", detail: "ConnectionError: Pool(host='x')" });
  assert.equal(splitDetail("Error calling OpenAI: ReadTimeout: x").reason, "OpenAI did not answer in time.");
  assert.equal(splitDetail("Error calling OpenAI: HTTP 500: boom").detail, null);
});

test("a message without a technical part is one sentence", () => {
  assert.deepEqual(splitDetail("Refused (HTTP 401)."), { reason: "Refused (HTTP 401).", detail: null });
  assert.equal(splitDetail("AI Guardrails returned HTTP 503").reason, "AI Guardrails returned HTTP 503.");
  assert.equal(splitDetail(undefined).reason, "");
});
