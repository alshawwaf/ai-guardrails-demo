// The parts of Gateway Mode that need no browser: following a job, lost connections, the wording.

import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import { GatewayError, get, post } from "../../static/js/pages/gateway/api.js";
import { followJob, jobInTheWay } from "../../static/js/pages/gateway/jobs.js";
import * as words from "../../static/js/pages/gateway/words.js";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const caught = async (promise) => {
  try { await promise; } catch (error) { return error; }
  throw new Error("expected an error");
};
const lost = () => new GatewayError({ what: "lost" }, 0);

// ------------------------------------------------------------------ calls

test("a read that nobody answers is a lost connection", async () => {
  globalThis.fetch = async () => { throw new TypeError("Failed to fetch"); };
  const error = await caught(get("status"));
  assert.equal(error.isLost, true);
  assert.match(error.detail.what, /lost its connection/);
});

test("a change that nobody answers may have arrived", async () => {
  globalThis.fetch = async () => { throw new TypeError("Failed to fetch"); };
  const error = await caught(post("apply"));
  assert.equal(error.detail.what, "The console did not answer");
  assert.match(error.detail.why, /may have arrived/);
  assert.match(error.detail.state, /not known/);
});

test("the page of a proxy counts as no answer, an answer of the console does not", async () => {
  for (const status of [502, 503, 504]) {
    globalThis.fetch = async () => new Response("<html>Bad gateway</html>", { status });
    assert.equal((await caught(post("apply"))).isLost, true, String(status));
  }
  globalThis.fetch = async () => new Response(JSON.stringify({ error: { what: "Wrong key", state: "Nothing was changed." } }), { status: 502 });
  const error = await caught(post("connect"));
  assert.equal(error.isLost, false);
  assert.equal(error.detail.what, "Wrong key");
});

// ------------------------------------------------------------------ jobs

test("polling waits longer after each failure and goes on until the job ends", async () => {
  const answers = [lost(), lost(), lost(), lost(), lost(), { status: "running" }, lost(), { status: "done" }];
  const waits = [];
  const connection = [];
  const job = await followJob("j1", {
    read: async () => { const next = answers.shift(); if (next instanceof Error) throw next; return next; },
    wait: async (ms) => { waits.push(ms); },
    onConnection: (isConnected) => connection.push(isConnected),
  });
  assert.equal(job.status, "done");
  assert.deepEqual(waits, [1000, 2000, 5000, 10000, 10000, 1000, 1000]);
  assert.deepEqual(connection, [false, true, false, true]);
});

test("polling stops when the console no longer knows the job", async () => {
  const gone = new GatewayError({ what: "Unknown job", state: "It is not known how it ended." }, 404);
  const error = await caught(followJob("j1", { read: async () => { throw gone; }, wait: async () => assert.fail("no second try") }));
  assert.equal(error, gone);
});

test("the running job is read from the refusal", () => {
  const job = { id: "j2" };
  assert.equal(jobInTheWay(new GatewayError({ what: "Busy", code: "web.job_running", details: { job } }, 409)), job);
  assert.equal(jobInTheWay(new GatewayError({ what: "No" }, 400)), null);
});

// ------------------------------------------------------------------ never more certain than the data

test("enforcement is confirmed only by the confirmed flag", () => {
  assert.equal(words.enforcementOutcome({ confirmed: true, verdict: "BLOCKED" }).tone, "ok");
  const open = words.enforcementOutcome({ confirmed: false, verdict: "BLOCKED", diagnosis: ["no gateway log"] });
  assert.equal(open.title, "Enforcement not confirmed");
  assert.doesNotMatch(JSON.stringify(open), /BLOCKED/);
  assert.deepEqual(open.reasons, ["No gateway log"]);
});

test("a blocked prompt without proof is not called blocked", () => {
  const names = { provider: "OpenAI", gateway: "HQ-GW" };
  assert.equal(words.resultVerdict({ verdict: "BLOCKED", proven: false }, names).title, "Connection ended");
  assert.equal(words.resultVerdict({ verdict: "BLOCKED", proven: true }, names).title, "Blocked");
});

test("a log that may belong to another prompt is not shown as proof", () => {
  assert.equal(words.logProof({ log_match: { note: "Another prompt is closer", delta_s: 2 } }, true).state, "other");
  assert.equal(words.logProof({ log_match: { timely: false, delta_s: 400 } }, true).state, "other");
  const match = words.logProof({ log_match: { action: "Prevent", delta_s: 3 } }, true);
  assert.equal(match.state, "match");
  assert.equal(match.text, "Written 3 seconds from the prompt.");
  assert.equal(words.logProof({}, false).title, "Gateway logs not checked");
});

test("a rollback that left something is partly done", () => {
  assert.equal(words.rollbackOutcome({ ok: true }).title, "Rolled back");
  assert.equal(words.rollbackOutcome({ ok: true, complete: false }).title, "Partly rolled back");
  assert.equal(words.rollbackOutcome({ ok: false }).tone, "bad");
  assert.equal(words.rollbackState("rollback-partial").label, "Partly rolled back");
  assert.equal(words.rollbackState("something-new").canRollBack, true);
});

test("published is not the same as installed", () => {
  assert.equal(words.applyOutcome({ published: true, installed: true }).title, "Published and installed");
  assert.match(words.applyOutcome({ published: true }, { steps: [{ kind: "install" }] }).text, /still enforces the policy it had before/);
  assert.match(words.applyOutcome({ published: true }, { steps: [] }).text, /You chose not to install/);
  assert.equal(words.applyOutcome({}).title, "Nothing had to be changed");
});

test("the verdict of preflight counts what blocks", () => {
  const check = (id, status, blocking = true) => ({ id, status, blocking });
  assert.equal(words.preflightVerdict({ ok: false, checks: [check("a", "fail"), check("b", "fail")] }).title, "2 things block the demo");
  assert.match(words.preflightVerdict({ ok: true, checks: [check("a", "warn")] }).text, /1 warning/);
  assert.equal(words.preflightVerdict({ ok: false, checks: [check("a", "pass")] }).title, "Not ready");
});

test("the policy is described with the options of the form", () => {
  const options = { profile_name: "P", rule_name: "R", scope: "client", install: false, package: "" };
  const text = words.policySummary(options, { address: "192.0.2.5", gatewayPackage: "Standard" });
  assert.match(text, /this server \(192\.0\.2\.5\) to the policy package Standard/);
  assert.match(text, /does not install the policy/);
});
