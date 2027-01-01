import assert from "node:assert/strict";
import { test } from "node:test";

import { isAbort } from "../../static/js/core/api.js";
import { withinTime } from "../../static/js/core/patience.js";

const never = (signal) => new Promise((_, reject) => { signal.addEventListener("abort", () => reject(signal.reason)); });

test("an answer in time is passed on", async () => {
  assert.equal(await withinTime(async () => "answer", { ms: 5 }), "answer");
});

test("a request without an answer ends, and not as one that was stopped on purpose", async () => {
  await assert.rejects(withinTime(never, { ms: 5 }), (error) => error.name === "TimeoutError" && !isAbort(error));
});

test("a newer request still stops it", async () => {
  const newer = new AbortController();
  const waiting = withinTime(never, { signal: newer.signal, ms: 5000 });
  newer.abort();
  await assert.rejects(waiting, isAbort);
});
